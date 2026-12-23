// SPDX-License-Identifier: GPL-3.0-or-later

//! FIDO security keys: `sk-ssh-ed25519@openssh.com` and
//! `sk-ecdsa-sha2-nistp256@openssh.com`, as OpenSSH's `PROTOCOL.u2f` describes them.
//!
//! The device derives the private key from a handle it once gave out; the key never leaves
//! it. An `id_*_sk` file holds that handle, the application the key was made for
//! (normally `ssh:`), the flags chosen at creation and the public key. None of it is
//! secret: whoever copies the file still needs the device, and a touch, to sign.
//!
//! A signature is a FIDO assertion. The device signs its authenticator data (the SHA-256
//! of the application, a flags byte and a 32-bit counter) followed by the client data
//! hash, which OpenSSH sets to the SHA-256 of the data to sign. The SSH signature carries
//! the device's signature with the flags byte and the counter after it, so the verifier
//! can rebuild what the device signed and check that the user was present.
//!
//! [`SecurityKeySource`] reads the file, builds the request as OpenSSH's `sk-api` does, and
//! asks an [`Authenticator`] for the assertion: `webauthn.dll` on Windows, CTAP2 over HID
//! elsewhere, a scripted fake in tests.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chaveiro_ssh_parse::wire::Writer;
use chaveiro_ssh_parse::{SignData, SignFlags};
use sha2::{Digest, Sha256};
use signature::Verifier;
use ssh_key::private::KeypairData;
use ssh_key::{PrivateKey, PublicKey, Signature};

use crate::device::{DeviceError, SigningSource, ecdsa_signature_blob};
use crate::key::{KeyError, PublicKeyInfo, read_key_file_bytes};
use pin::{NobodyToAsk, PinAsker};

/// The algorithm name of an Ed25519 security key and of its signatures.
pub const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
/// The algorithm name of an ECDSA P-256 security key and of its signatures.
pub const SK_ECDSA_P256: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// Key flag: a signature needs the user's touch (`SSH_SK_USER_PRESENCE_REQD`). Clear for a
/// key made with `-O no-touch-required`.
pub const FLAG_USER_PRESENCE_REQUIRED: u8 = 0x01;
/// Key flag: a signature needs the device's PIN or biometric
/// (`SSH_SK_USER_VERIFICATION_REQD`), for a key made with `-O verify-required`.
pub const FLAG_USER_VERIFICATION_REQUIRED: u8 = 0x04;

/// Bit of the authenticator data's flags that says the user touched the device (`UP`).
pub const AUTHENTICATOR_DATA_USER_PRESENT: u8 = 0x01;
/// Bit of the authenticator data's flags that says the device checked its PIN or
/// biometric (`UV`).
pub const AUTHENTICATOR_DATA_USER_VERIFIED: u8 = 0x04;

/// How long the device is given to be touched before the request gives up.
pub const TOUCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Length of the authenticator data an SSH signature carries: the application hash, the
/// flags byte and the counter. A device may add extensions after them, which the SSH
/// signature has no room for.
const AUTHENTICATOR_DATA_LENGTH: usize = 32 + 1 + 4;

/// The two kinds of security key OpenSSH makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityKeyAlgorithm {
    /// `sk-ssh-ed25519@openssh.com`.
    Ed25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com`.
    EcdsaP256,
}

impl SecurityKeyAlgorithm {
    /// The algorithm's SSH name, which its keys and signatures both carry.
    #[must_use]
    pub const fn ssh_name(self) -> &'static str {
        match self {
            Self::Ed25519 => SK_ED25519,
            Self::EcdsaP256 => SK_ECDSA_P256,
        }
    }
}

/// What an `id_*_sk` file holds. Nothing in it is secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SecurityKeyFile {
    /// The public half, as the agent lists it.
    pub public: PublicKeyInfo,
    /// Which kind of key.
    pub algorithm: SecurityKeyAlgorithm,
    /// The FIDO application (relying party ID) the key was made for, normally `ssh:`.
    pub application: String,
    /// The flags chosen when the key was made: see [`FLAG_USER_PRESENCE_REQUIRED`] and
    /// [`FLAG_USER_VERIFICATION_REQUIRED`].
    pub flags: u8,
    /// The credential ID the device derives the private key from.
    pub key_handle: Vec<u8>,
}

impl fmt::Debug for SecurityKeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeyFile")
            .field("fingerprint", &self.public.fingerprint)
            .field("algorithm", &self.algorithm)
            .field("application", &self.application)
            .field("flags", &format_args!("{:#04x}", self.flags))
            .field("key_handle_length", &self.key_handle.len())
            .finish()
    }
}

impl SecurityKeyFile {
    /// Reads the security key file at `path`, with the same checks as a private key file:
    /// a regular file, at most [`crate::key::MAX_KEY_FILE_SIZE`] bytes, private to the user.
    ///
    /// # Errors
    ///
    /// [`KeyError`] for a file that cannot be read, is not a security key file, or has a
    /// passphrase.
    pub fn read(path: &Path) -> Result<Self, KeyError> {
        Self::parse(&read_key_file_bytes(path)?)
    }

    /// Parses the OpenSSH private key format in `pem`, which `ssh-keygen -t ed25519-sk` and
    /// `-t ecdsa-sk` write.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] for text that is not an OpenSSH key,
    /// [`KeyError::NotSecurityKeyFile`] for a key of another kind, and
    /// [`KeyError::EncryptedSecurityKeyFile`] for one with a passphrase.
    pub fn parse(pem: &[u8]) -> Result<Self, KeyError> {
        let private_key = PrivateKey::from_openssh(pem)
            .map_err(|error| KeyError::Malformed(error.to_string()))?;
        let public = match PublicKeyInfo::of_security_key(private_key.public_key()) {
            Ok(public) => public,
            // The format leaves the public half in the clear, so this is the algorithm
            // of an encrypted key too.
            Err(_) => {
                return Err(KeyError::NotSecurityKeyFile(
                    private_key.public_key().algorithm().as_str().to_owned(),
                ));
            }
        };
        let (algorithm, application, flags, key_handle) = match private_key.key_data() {
            KeypairData::SkEd25519(key) => (
                SecurityKeyAlgorithm::Ed25519,
                key.public().application(),
                key.flags(),
                key.key_handle(),
            ),
            KeypairData::SkEcdsaSha2NistP256(key) => (
                SecurityKeyAlgorithm::EcdsaP256,
                key.public().application(),
                key.flags(),
                key.key_handle(),
            ),
            KeypairData::Encrypted(_) => return Err(KeyError::EncryptedSecurityKeyFile),
            _ => {
                return Err(KeyError::NotSecurityKeyFile(
                    private_key.algorithm().as_str().to_owned(),
                ));
            }
        };
        Ok(Self {
            public,
            algorithm,
            application: application.to_owned(),
            flags,
            key_handle: key_handle.to_vec(),
        })
    }

    /// Whether a signature must carry the device's proof that the user touched it.
    #[must_use]
    pub const fn requires_user_presence(&self) -> bool {
        self.flags & FLAG_USER_PRESENCE_REQUIRED != 0
    }

    /// Whether the device must check its PIN or biometric before it signs.
    #[must_use]
    pub const fn requires_user_verification(&self) -> bool {
        self.flags & FLAG_USER_VERIFICATION_REQUIRED != 0
    }

    /// The assertion request for a signature over `data`, as OpenSSH's `sk-api` builds it:
    /// this key's application and handle, the SHA-256 of `data` as the client data hash,
    /// and a touch required unless the key was made without that requirement.
    #[must_use]
    pub fn assertion_request<'a>(&'a self, data: &'a [u8]) -> AssertionRequest<'a> {
        AssertionRequest {
            application: &self.application,
            client_data: data,
            key_handle: &self.key_handle,
            user_presence: self.requires_user_presence(),
            user_verification: self.requires_user_verification(),
            timeout: TOUCH_TIMEOUT,
        }
    }
}

/// One FIDO assertion to ask of a device.
#[derive(Clone, PartialEq, Eq)]
pub struct AssertionRequest<'a> {
    /// The relying party ID: the key's application.
    pub application: &'a str,
    /// The data whose SHA-256 is the client data hash: the bytes the ssh-agent request
    /// asks to sign. Windows hashes it itself; CTAP2 takes [`Self::client_data_hash`].
    pub client_data: &'a [u8],
    /// The credential ID: the key handle of the file.
    pub key_handle: &'a [u8],
    /// Whether the device must see a touch.
    pub user_presence: bool,
    /// Whether the device must check its PIN or biometric.
    pub user_verification: bool,
    /// How long the device is given.
    pub timeout: Duration,
}

impl AssertionRequest<'_> {
    /// The client data hash the device signs: the SHA-256 of [`Self::client_data`].
    #[must_use]
    pub fn client_data_hash(&self) -> [u8; 32] {
        Sha256::digest(self.client_data).into()
    }
}

impl fmt::Debug for AssertionRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionRequest")
            .field("application", &self.application)
            .field("client_data_length", &self.client_data.len())
            .field("key_handle_length", &self.key_handle.len())
            .field("user_presence", &self.user_presence)
            .field("user_verification", &self.user_verification)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// What a device answers to an [`AssertionRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The authenticator data: the application hash, the flags byte, the counter, and any
    /// extensions.
    pub authenticator_data: Vec<u8>,
    /// The device's signature over the authenticator data and the client data hash: 64
    /// bytes for Ed25519, DER for ECDSA.
    pub signature: Vec<u8>,
}

/// Why a device gave no assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatorError {
    /// No security key is plugged in.
    NoDevice,
    /// Security keys answered, and none holds this key.
    CredentialNotFound,
    /// The user cancelled the system prompt, or the device refused.
    Cancelled,
    /// Nobody touched the device in time.
    TimedOut,
    /// Anything else, as the device or the system put it.
    Failed(String),
}

/// Something that asks a FIDO device for an assertion.
pub trait Authenticator: Send + Sync {
    /// Asks for an assertion. May wait for a touch, up to [`AssertionRequest::timeout`].
    /// `cancelled` returns true once the client has gone: an authenticator that can cancel
    /// its request polls it and gives up, answering [`AuthenticatorError::Cancelled`].
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError`] says what kept the device from answering.
    fn get_assertion(
        &self,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, AuthenticatorError>;

    /// [`Self::get_assertion`] for a caller that can ask the user for the device's PIN, through
    /// `pins`: a key made with `verify-required` on a device that checks the user with a PIN.
    /// An authenticator whose system asks for the PIN itself (Windows) keeps this default.
    ///
    /// # Errors
    ///
    /// As [`Self::get_assertion`].
    fn get_assertion_asking(
        &self,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
        _pins: &dyn PinAsker,
    ) -> Result<Assertion, AuthenticatorError> {
        self.get_assertion(request, cancelled)
    }

    /// An assertion by whichever credential a device holds: the one of `request` or one of
    /// `others`. Returns the id of the credential that signed with it.
    ///
    /// The default asks for one after another, which suits a device that says it does not
    /// hold a credential without a touch.
    ///
    /// # Errors
    ///
    /// As [`Self::get_assertion`]; [`AuthenticatorError::CredentialNotFound`] when no device
    /// holds any of them.
    fn get_assertion_of_any(
        &self,
        request: &AssertionRequest<'_>,
        others: &[Vec<u8>],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<u8>, Assertion), AuthenticatorError> {
        for key_handle in
            std::iter::once(request.key_handle).chain(others.iter().map(Vec::as_slice))
        {
            let one = AssertionRequest { key_handle, ..request.clone() };
            match self.get_assertion(&one, cancelled) {
                Err(AuthenticatorError::CredentialNotFound) => {}
                answered => return answered.map(|assertion| (key_handle.to_vec(), assertion)),
            }
        }
        Err(AuthenticatorError::CredentialNotFound)
    }
}

/// The SSH signature, in wire encoding, that `assertion` makes for the key of `file`.
///
/// The authenticator data has to be for the key's application, has to show a touch when
/// the key requires one and the PIN or biometric check when the key requires that, and
/// has to carry no extensions, which the SSH signature has no room for: `sshd` would
/// refuse the signature otherwise, so it is refused here with the reason.
///
/// # Errors
///
/// [`DeviceError::Failed`] for an assertion that is not one for this key.
pub fn signature_from_assertion(
    file: &SecurityKeyFile,
    assertion: &Assertion,
) -> Result<Vec<u8>, DeviceError> {
    let failed = |expected: &str, received: String| {
        DeviceError::Failed(format!(
            "(security key assertion): expected {expected} | received: {received}"
        ))
    };
    let data = &assertion.authenticator_data;
    // The device signed all of it, and the SSH signature carries only these 37 bytes:
    // with extensions after them, no verifier could rebuild what was signed.
    if data.len() != AUTHENTICATOR_DATA_LENGTH {
        return Err(failed(
            "authenticator data of 37 bytes (no extensions)",
            format!("{} bytes", data.len()),
        ));
    }
    let (Some(application_hash), Some(&flags), Some(counter)) =
        (data.get(..32), data.get(32), data.get(33..AUTHENTICATOR_DATA_LENGTH))
    else {
        return Err(failed("authenticator data of 37 bytes", format!("{} bytes", data.len())));
    };
    let application = &file.application;
    if application_hash != Sha256::digest(application.as_bytes()).as_slice() {
        return Err(failed(
            &format!("the hash of the application {application:?}"),
            "the hash of another application".to_owned(),
        ));
    }
    if file.requires_user_presence() && flags & AUTHENTICATOR_DATA_USER_PRESENT == 0 {
        return Err(failed(
            "the user-present flag",
            format!("flags {flags:#04x} (the device signed without a touch)"),
        ));
    }
    if file.requires_user_verification() && flags & AUTHENTICATOR_DATA_USER_VERIFIED == 0 {
        return Err(failed(
            "the user-verified flag",
            format!("flags {flags:#04x} (the device signed without its PIN or biometric check)"),
        ));
    }
    let algorithm = file.algorithm;
    let inner = match algorithm {
        SecurityKeyAlgorithm::Ed25519 => {
            if assertion.signature.len() != 64 {
                return Err(failed(
                    "a 64-byte Ed25519 signature",
                    format!("{} bytes", assertion.signature.len()),
                ));
            }
            assertion.signature.clone()
        }
        SecurityKeyAlgorithm::EcdsaP256 => {
            let (r, s) = der_ecdsa_signature(&assertion.signature).ok_or_else(|| {
                failed("a DER ECDSA signature", "bytes that do not parse".to_owned())
            })?;
            ecdsa_signature_blob(r, s)
        }
    };
    let mut signature = Vec::new();
    Writer::new(&mut signature)
        .string(algorithm.ssh_name().as_bytes())
        .string(&inner)
        .u8(flags)
        .raw(counter);
    Ok(signature)
}

/// The integers `r` and `s` of a DER `ECDSA-Sig-Value` (`SEQUENCE { INTEGER, INTEGER }`),
/// big-endian as DER has them (with a zero byte in front when the top bit is set), or
/// `None` for anything else.
fn der_ecdsa_signature(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (sequence, rest) = der_element(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, after_r) = der_element(sequence, 0x02)?;
    let (s, after_s) = der_element(after_r, 0x02)?;
    after_s.is_empty().then_some((r, s))
}

/// The contents of the DER element of `tag` at the start of `input`, and what follows it.
/// Lengths up to 255 bytes, in the short form or the one-byte long form: a P-256
/// signature never needs more.
fn der_element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&length, rest) = rest.split_first()?;
            (usize::from(length), rest)
        }
        _ => return None,
    };
    let contents = rest.get(..length)?;
    Some((contents, rest.get(length..)?))
}

/// `integer`, an unsigned big-endian value, as the body of an SSH `mpint`: no leading zero
/// bytes, and one zero byte in front when the top bit is set so it does not read as
/// negative.
pub(crate) fn mpint(integer: &[u8]) -> Vec<u8> {
    let first_nonzero = integer.iter().position(|&byte| byte != 0).unwrap_or(integer.len());
    let digits = integer.get(first_nonzero..).unwrap_or_default();
    let mut encoded = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_some_and(|&byte| byte & 0x80 != 0) {
        encoded.push(0);
    }
    encoded.extend_from_slice(digits);
    encoded
}

/// A security key served from its `id_*_sk` file, signing through an [`Authenticator`].
///
/// What the file said when the key was listed is what each signature is asked with. The
/// file is read again for each signature, as a key file is at each unlock, and refused if
/// it now says anything else: another public key, another handle, other flags or another
/// application. The device's answer is then checked against the listed public key, so a
/// signature from another credential is never returned under this key's name.
///
/// A key made for an application other than `ssh:` signs only an SSH login or an
/// `ssh-keygen -Y` signature, as `ssh-agent` does by default: such a key may be one a web
/// site also uses, whose challenges must not be signed through the agent.
pub struct SecurityKeySource {
    path: PathBuf,
    listed: SecurityKeyFile,
    authenticator: Arc<dyn Authenticator>,
}

impl fmt::Debug for SecurityKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeySource").field("path", &self.path).finish_non_exhaustive()
    }
}

impl SecurityKeySource {
    /// Reads the security key file at `path`, to serve through `authenticator`.
    ///
    /// # Errors
    ///
    /// See [`SecurityKeyFile::read`].
    pub fn open(
        path: &Path,
        authenticator: Arc<dyn Authenticator>,
    ) -> Result<(Self, PublicKeyInfo), KeyError> {
        Ok(Self::listing(path, SecurityKeyFile::read(path)?, authenticator))
    }

    /// Serves `listed`, which was read from the file at `path`, through `authenticator`.
    /// For a caller that read the file before it had an authenticator to give.
    #[must_use]
    pub fn listing(
        path: &Path,
        listed: SecurityKeyFile,
        authenticator: Arc<dyn Authenticator>,
    ) -> (Self, PublicKeyInfo) {
        let public = listed.public.clone();
        (Self { path: path.to_path_buf(), listed, authenticator }, public)
    }

    /// Checks that the file still says what it said when the key was listed.
    fn check_file(&self) -> Result<(), DeviceError> {
        let path = self.path.display();
        let file = SecurityKeyFile::read(&self.path).map_err(|error| {
            DeviceError::KeyUnavailable(format!("(security key file {path}): {error}"))
        })?;
        let listed = &self.listed;
        let changed: Vec<&str> = [
            ("public key", file.public.blob != listed.public.blob),
            ("key handle", file.key_handle != listed.key_handle),
            ("flags", file.flags != listed.flags),
            ("application", file.application != listed.application),
        ]
        .into_iter()
        .filter_map(|(part, differs)| differs.then_some(part))
        .collect();
        if changed.is_empty() {
            return Ok(());
        }
        Err(DeviceError::KeyChanged(format!(
            "(security key file {path}): expected the key that was listed | received: a file whose {} changed",
            changed.join(", ")
        )))
    }

    /// Refuses data that a key made for a web application must not sign.
    fn check_data(&self, data: &[u8]) -> Result<(), DeviceError> {
        let application = &self.listed.application;
        if application.starts_with("ssh:") {
            return Ok(());
        }
        match SignData::classify(data) {
            SignData::UserAuth(_) | SignData::SshSig(_) => Ok(()),
            SignData::Unrecognized => Err(DeviceError::NotSshData(format!(
                "(security key for {application:?}): expected an SSH login or an ssh-keygen -Y signature | received: other data, which a key made for an application other than ssh: does not sign"
            ))),
        }
    }

    /// Checks `signature` over `data` with the listed public key, as `sshd` will.
    fn check_signature(&self, data: &[u8], signature: &[u8]) -> Result<(), DeviceError> {
        let listed = &self.listed.public;
        let verified = PublicKey::from_bytes(&listed.blob)
            .map_err(|error| error.to_string())
            .and_then(|public_key| {
                let signature =
                    Signature::try_from(signature).map_err(|error| error.to_string())?;
                public_key.key_data().verify(data, &signature).map_err(|error| error.to_string())
            });
        verified.map_err(|error| {
            DeviceError::KeyChanged(format!(
                "(security key signature): expected one the listed key {} verifies | received: one it does not ({error}); the device signed with another credential",
                listed.fingerprint
            ))
        })
    }
}

impl SigningSource for SecurityKeySource {
    fn sign(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeviceError> {
        self.sign_asking(data, flags, cancelled, &NobodyToAsk)
    }

    fn sign_asking(
        &self,
        data: &[u8],
        _flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
    ) -> Result<Vec<u8>, DeviceError> {
        self.check_data(data)?;
        self.check_file()?;
        let request = self.listed.assertion_request(data);
        let assertion = self
            .authenticator
            .get_assertion_asking(&request, cancelled, pins)
            .map_err(|error| device_error(&error, request.timeout))?;
        let signature = signature_from_assertion(&self.listed, &assertion)?;
        self.check_signature(data, &signature)?;
        Ok(signature)
    }
}

/// The authenticator this system offers for security keys, or the reason it offers none,
/// worded for the user.
///
/// # Errors
///
/// The reason, in the form `(what): expected X | received: Y`.
pub fn platform_authenticator() -> Result<Arc<dyn Authenticator>, String> {
    platform::authenticator()
}

#[cfg(windows)]
mod platform {
    use std::sync::{Arc, OnceLock};

    use chaveiro_platform::webauthn::{SystemWebAuthn, WebAuthnApi};

    use super::Authenticator;
    use super::webauthn::WebAuthnAuthenticator;

    /// Windows' WebAuthn service, loaded at the first security key and kept: a reload asks
    /// again, and the library stays loaded either way.
    pub(super) fn authenticator() -> Result<Arc<dyn Authenticator>, String> {
        static SERVICE: OnceLock<Result<Arc<dyn WebAuthnApi>, String>> = OnceLock::new();
        let service = SERVICE.get_or_init(|| {
            SystemWebAuthn::load().map(|service| Arc::new(service) as Arc<dyn WebAuthnApi>)
        });
        match service {
            Ok(service) => Ok(Arc::new(WebAuthnAuthenticator::new(Arc::clone(service)))),
            Err(reason) => Err(format!(
                "(security key): expected the Windows WebAuthn service | received: {reason}"
            )),
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::sync::{Arc, OnceLock};

    use super::Authenticator;
    use super::ctap::authenticator::HidAuthenticator;
    use super::ctap::system::system_authenticator;

    /// The FIDO devices of this system, spoken to over hidraw. One authenticator serves
    /// every key, so that its one-request-at-a-time guard covers them all: the devices
    /// are shared, and a second request would find them busy.
    pub(super) fn authenticator() -> Result<Arc<dyn Authenticator>, String> {
        static SYSTEM: OnceLock<Arc<HidAuthenticator>> = OnceLock::new();
        let system = SYSTEM.get_or_init(|| Arc::new(system_authenticator()));
        Ok(Arc::clone(system) as Arc<dyn Authenticator>)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::Authenticator;
    use super::ctap::authenticator::HidAuthenticator;
    use super::ctap::iokit::system_authenticator;

    /// The FIDO devices of this Mac, through one `IOHIDManager` that starts with the first
    /// security key. One authenticator serves every key, so that its one-request-at-a-time
    /// guard covers them all: the devices are shared, and a second request would find them
    /// busy. A manager that did not start is tried again at the next key, once the user
    /// has allowed the agent under Input Monitoring.
    pub(super) fn authenticator() -> Result<Arc<dyn Authenticator>, String> {
        static SYSTEM: Mutex<Option<Arc<HidAuthenticator>>> = Mutex::new(None);
        let mut slot = SYSTEM.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(system) = &*slot {
            return Ok(Arc::clone(system) as Arc<dyn Authenticator>);
        }
        let system = Arc::new(system_authenticator().map_err(|error| {
            format!(
                "(security key): expected the IOKit HID manager to start | received: {error}; \
                 see \"Security keys on macOS\" in docs/security.md"
            )
        })?);
        *slot = Some(Arc::clone(&system));
        Ok(system as Arc<dyn Authenticator>)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    use std::sync::Arc;

    use super::Authenticator;

    pub(super) fn authenticator() -> Result<Arc<dyn Authenticator>, String> {
        Err(format!(
            "(security key): expected an authenticator for this system | received: none on {}; \
             security keys are served on Windows, Linux and macOS only",
            std::env::consts::OS
        ))
    }
}

/// Marks a request to a device as open, from the moment it is accepted until the device's
/// call has ended, which can be well after the client stopped waiting for it. A device
/// serves one request at a time, so an authenticator refuses another while one is open.
pub(crate) struct OpenRequest(Arc<AtomicBool>);

impl OpenRequest {
    /// The mark, or `None` when a request is still open.
    pub(crate) fn take(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then(|| Self(Arc::clone(flag)))
    }

    /// The refusal of a request that finds one open.
    pub(crate) fn refusal() -> AuthenticatorError {
        AuthenticatorError::Failed(
            "(security key request): expected no earlier request open | received: a previous \
             security key request is still open"
                .to_owned(),
        )
    }
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The [`DeviceError`] for `error`, worded for the user. `timeout` is the one the request
/// gave the device.
fn device_error(error: &AuthenticatorError, timeout: Duration) -> DeviceError {
    match error {
        AuthenticatorError::NoDevice => DeviceError::Missing(
            "(security key): expected a security key plugged in | received: none found".to_owned(),
        ),
        AuthenticatorError::CredentialNotFound => DeviceError::Missing(
            "(security key): expected the security key this key was made on | received: security keys that do not hold it".to_owned(),
        ),
        AuthenticatorError::Cancelled => DeviceError::Refused(
            "(security key): expected a touch | received: the request was cancelled".to_owned(),
        ),
        AuthenticatorError::TimedOut => DeviceError::TimedOut(format!(
            "(security key): expected a touch within {} s | received: none",
            timeout.as_secs()
        )),
        AuthenticatorError::Failed(reason) => DeviceError::Failed(format!(
            "(security key): expected an assertion | received: {reason}"
        )),
    }
}

pub mod ctap;
pub mod pin;
pub mod webauthn;

/// A fake security key for the tests of this crate and of the crates that serve keys.
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

#[cfg(test)]
pub(crate) mod tests;
