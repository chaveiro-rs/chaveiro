// SPDX-License-Identifier: GPL-3.0-or-later

//! A fake FIDO device and what checks it, for the tests of this crate and of the crates that
//! serve keys: [`ScriptedAuthenticator`] holds a real key and signs as a security key does,
//! so a test can serve an `sk-` key without hardware.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test fixtures: a failure here is a broken test, and the message says what"
)]

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use chaveiro_ssh_parse::wire::Reader;
use sha2::{Digest, Sha256};
use signature::{Signer, Verifier};
use ssh_key::private::KeypairData;
use ssh_key::public::EcdsaPublicKey;
use ssh_key::{LineEnding, PrivateKey, PublicKey, Signature};

use super::{
    AUTHENTICATOR_DATA_USER_PRESENT, AUTHENTICATOR_DATA_USER_VERIFIED, Assertion, AssertionRequest,
    Authenticator, AuthenticatorError, SecurityKeyAlgorithm,
};

/// The passphrase of the encrypted key fixtures under `tests/fixtures`.
const FIXTURE_PASSPHRASE: &str = "correct horse battery staple";

/// The key handle every scripted device gives out.
pub const KEY_HANDLE: &[u8] = b"scripted key handle: opaque to everyone but the device";

/// What the next request to a [`ScriptedAuthenticator`] gets instead of a signature with a
/// touch.
#[derive(Debug, Clone)]
pub enum Scripted {
    /// The device answers with this error.
    Fails(AuthenticatorError),
    /// The device signs without seeing a touch, as one does for `up = false`.
    SignsWithoutTouch,
    /// The device signs for another application.
    SignsFor(&'static str),
    /// The device signs without its PIN or biometric check, though one was asked for.
    SignsWithoutVerification,
    /// The device adds extensions to its authenticator data, and signs them too.
    SignsWithExtensions,
    /// The device signs with another credential: the key of this fixture.
    SignsWithKeyOf(&'static str),
    /// The client goes away while the device waits for its touch; the device notices
    /// through `cancelled` and gives up.
    ClientLeaves,
}

/// One request as the scripted device saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRequest {
    /// The application the request was made for.
    pub application: String,
    /// The client data hash the device was asked to sign.
    pub client_data_hash: [u8; 32],
    /// The credential ID the request named.
    pub key_handle: Vec<u8>,
    /// Whether the request asked for a touch.
    pub user_presence: bool,
    /// Whether the request asked for the PIN or biometric check.
    pub user_verification: bool,
    /// How long the request gave the device.
    pub timeout: Duration,
}

/// A FIDO device that holds a real Ed25519 or P-256 key and answers as a security key
/// does: it signs its authenticator data and the client data hash, counts signatures, and
/// gives an ECDSA signature in DER. The test scripts the exceptions.
pub struct ScriptedAuthenticator {
    key: PrivateKey,
    algorithm: SecurityKeyAlgorithm,
    script: Mutex<VecDeque<Scripted>>,
    seen: Mutex<Vec<SeenRequest>>,
    counter: AtomicU32,
}

impl ScriptedAuthenticator {
    /// A device holding the Ed25519 key of the fixture `id_ed25519_plain`.
    pub fn ed25519() -> Self {
        Self::holding(fixture_private_key("id_ed25519_plain"), SecurityKeyAlgorithm::Ed25519)
    }

    /// A device holding the P-256 key of the fixture `id_ecdsa_p256`.
    pub fn ecdsa_p256() -> Self {
        Self::holding(fixture_private_key("id_ecdsa_p256"), SecurityKeyAlgorithm::EcdsaP256)
    }

    fn holding(key: PrivateKey, algorithm: SecurityKeyAlgorithm) -> Self {
        Self {
            key,
            algorithm,
            script: Mutex::default(),
            seen: Mutex::default(),
            counter: AtomicU32::new(41),
        }
    }

    /// Answers the next request as `scripted` says.
    pub fn next(&self, scripted: Scripted) {
        self.script.lock().unwrap().push_back(scripted);
    }

    /// The requests the device has answered or refused so far, in order.
    pub fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().unwrap().clone()
    }

    /// The `id_*_sk` file `ssh-keygen` would have written for this device's key, made for
    /// the application `ssh:` with `flags`.
    pub fn key_file_text(&self, flags: u8) -> String {
        self.key_file_text_with(flags, "ssh:", KEY_HANDLE)
    }

    /// The `id_*_sk` file for this device's key made for `application` with `flags`, whose
    /// handle is `key_handle`.
    pub fn key_file_text_with(&self, flags: u8, application: &str, key_handle: &[u8]) -> String {
        let key_data = match self.key.key_data() {
            KeypairData::Ed25519(keypair) => {
                let public = ssh_key::public::SkEd25519::new(keypair.public, application);
                KeypairData::SkEd25519(
                    ssh_key::private::SkEd25519::new(public, flags, key_handle).unwrap(),
                )
            }
            KeypairData::Ecdsa(keypair) => {
                let public = EcdsaPublicKey::from_sec1_bytes(keypair.public_key_bytes()).unwrap();
                let EcdsaPublicKey::NistP256(point) = public else {
                    panic!("(scripted device key): expected P-256");
                };
                let public = ssh_key::public::SkEcdsaSha2NistP256::new(point, application);
                KeypairData::SkEcdsaSha2NistP256(
                    ssh_key::private::SkEcdsaSha2NistP256::new(public, flags, key_handle).unwrap(),
                )
            }
            other => {
                panic!("(scripted device key): expected Ed25519 or P-256 | received: {other:?}")
            }
        };
        let private_key = PrivateKey::new(key_data, "fido key").unwrap();
        private_key.to_openssh(LineEnding::LF).unwrap().to_string()
    }

    /// A device's authenticator data for `application`: the application hash, the flags,
    /// the counter, and `extensions`.
    fn authenticator_data(
        application: &str,
        flags: u8,
        counter: u32,
        extensions: &[u8],
    ) -> Vec<u8> {
        let mut data = Sha256::digest(application.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data.extend_from_slice(extensions);
        data
    }
}

/// A CBOR map an authenticator may append as extensions: `{"credProtect": 1}`.
pub(crate) const EXTENSIONS: &[u8] = b"\xa1\x6bcredProtect\x01";

impl Authenticator for ScriptedAuthenticator {
    fn get_assertion(
        &self,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, AuthenticatorError> {
        self.assert_hash(request, request.client_data_hash(), cancelled)
    }
}

impl ScriptedAuthenticator {
    /// Signs for `request` as a device does, over `hash` as the client data hash: what a
    /// device behind a transport sees, which carries the hash and not the data it came from.
    pub fn assert_hash(
        &self,
        request: &AssertionRequest<'_>,
        hash: [u8; 32],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, AuthenticatorError> {
        self.seen.lock().unwrap().push(SeenRequest {
            application: request.application.to_owned(),
            client_data_hash: hash,
            key_handle: request.key_handle.to_vec(),
            user_presence: request.user_presence,
            user_verification: request.user_verification,
            timeout: request.timeout,
        });
        let scripted = self.script.lock().unwrap().pop_front();
        match &scripted {
            Some(Scripted::Fails(error)) => return Err(error.clone()),
            // The touch never comes; the device polls until the client is gone.
            Some(Scripted::ClientLeaves) => {
                while !cancelled() {
                    std::thread::yield_now();
                }
                return Err(AuthenticatorError::Cancelled);
            }
            _ => {}
        }
        // A device that was not asked for a touch signs without one.
        let mut flags = match scripted {
            Some(Scripted::SignsWithoutTouch) => 0,
            _ if !request.user_presence => 0,
            _ => AUTHENTICATOR_DATA_USER_PRESENT,
        };
        if request.user_verification
            && !matches!(scripted, Some(Scripted::SignsWithoutVerification))
        {
            flags |= AUTHENTICATOR_DATA_USER_VERIFIED;
        }
        let application = match scripted {
            Some(Scripted::SignsFor(other)) => other,
            _ => request.application,
        };
        let extensions = match scripted {
            Some(Scripted::SignsWithExtensions) => EXTENSIONS,
            _ => &[],
        };
        let other_key;
        let key = match scripted {
            Some(Scripted::SignsWithKeyOf(fixture)) => {
                other_key = fixture_private_key(fixture);
                &other_key
            }
            _ => &self.key,
        };
        let counter = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let authenticator_data = Self::authenticator_data(application, flags, counter, extensions);
        let message = [authenticator_data.as_slice(), &hash].concat();
        let ssh_signature: Signature = key.key_data().try_sign(&message).unwrap();
        let signature = match self.algorithm {
            SecurityKeyAlgorithm::Ed25519 => ssh_signature.as_bytes().to_vec(),
            // A device gives DER; SSH carries two mpints, whose bodies are DER's integers.
            SecurityKeyAlgorithm::EcdsaP256 => {
                let mut reader = Reader::new(ssh_signature.as_bytes());
                let r = reader.string("r").unwrap();
                let s = reader.string("s").unwrap();
                der_sequence(&[der_integer(r), der_integer(s)])
            }
        };
        Ok(Assertion { authenticator_data, signature })
    }
}

pub(crate) fn der_integer(body: &[u8]) -> Vec<u8> {
    let mut element = vec![0x02, u8::try_from(body.len()).unwrap()];
    element.extend_from_slice(body);
    element
}

pub(crate) fn der_sequence(elements: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = elements.concat();
    let mut element = vec![0x30, u8::try_from(body.len()).unwrap()];
    element.extend_from_slice(&body);
    element
}

/// The decrypted private key of a fixture.
pub fn fixture_private_key(name: &str) -> PrivateKey {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    let key = PrivateKey::from_openssh(fs::read(path).unwrap()).unwrap();
    if key.is_encrypted() { key.decrypt(FIXTURE_PASSPHRASE).unwrap() } else { key }
}

/// Checks `signature` over `data` with the public key in `key_blob` as `sshd` and
/// `ssh-keygen -Y verify` do (`ssh_ed25519_sk_verify`, `ssh_ecdsa_sk_verify`): the device's
/// signature over the application hash, the flags, the counter and the hash of `data`, and
/// a touch unless the key allows none. Returns the flags and the counter.
pub fn verify_as_sshd(
    key_blob: &[u8],
    data: &[u8],
    signature: &[u8],
    touch_required: bool,
) -> Result<(u8, u32), String> {
    let public_key = PublicKey::from_bytes(key_blob).map_err(|error| error.to_string())?;
    let mut reader = Reader::new(signature);
    let algorithm = reader.utf8("algorithm").map_err(|error| error.to_string())?;
    let _device_signature = reader.string("signature").map_err(|error| error.to_string())?;
    let flags = reader.u8("flags").map_err(|error| error.to_string())?;
    let counter = reader.u32("counter").map_err(|error| error.to_string())?;
    reader.finish("signature").map_err(|error| error.to_string())?;
    if algorithm != public_key.algorithm().as_str() {
        return Err(format!(
            "(signature algorithm): expected {} | received: {algorithm}",
            public_key.algorithm()
        ));
    }
    let parsed = Signature::try_from(signature).map_err(|error| error.to_string())?;
    public_key.key_data().verify(data, &parsed).map_err(|error| error.to_string())?;
    if touch_required && flags & AUTHENTICATOR_DATA_USER_PRESENT == 0 {
        return Err(format!("(signature flags): expected user presence | received: {flags:#04x}"));
    }
    Ok((flags, counter))
}

/// A security key file written to a private temporary file, deleted on drop.
pub struct SecurityKeyFixture {
    /// Where the file is.
    pub path: PathBuf,
}

impl SecurityKeyFixture {
    /// Writes `text` to a new private file under the system temp dir, named after `label`.
    pub fn write(label: &str, text: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "chaveiro-ssh-test-sk-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self { path }
    }
}

impl Drop for SecurityKeyFixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
