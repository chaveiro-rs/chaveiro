// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::VecDeque;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use chaveiro_ssh_parse::wire::Reader;
use signature::{Signer, Verifier};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{LineEnding, PublicKey, Signature};

use super::*;
use crate::key::FileKeySource;
use crate::key::tests::{PASSPHRASE, fixture_public_blob};

/// The key handle every scripted device gives out.
pub(crate) const KEY_HANDLE: &[u8] = b"scripted key handle: opaque to everyone but the device";

/// What the next request to a [`ScriptedAuthenticator`] gets instead of a signature with a
/// touch.
#[derive(Debug, Clone)]
pub(crate) enum Scripted {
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
pub(crate) struct SeenRequest {
    pub(crate) application: String,
    pub(crate) client_data_hash: [u8; 32],
    pub(crate) key_handle: Vec<u8>,
    pub(crate) user_presence: bool,
    pub(crate) user_verification: bool,
    pub(crate) timeout: Duration,
}

/// A FIDO device that holds a real Ed25519 or P-256 key and answers as a security key
/// does: it signs its authenticator data and the client data hash, counts signatures, and
/// gives an ECDSA signature in DER. The test scripts the exceptions.
pub(crate) struct ScriptedAuthenticator {
    key: PrivateKey,
    algorithm: SecurityKeyAlgorithm,
    script: Mutex<VecDeque<Scripted>>,
    seen: Mutex<Vec<SeenRequest>>,
    counter: AtomicU32,
}

impl ScriptedAuthenticator {
    /// A device holding the Ed25519 key of the fixture `id_ed25519_plain`.
    pub(crate) fn ed25519() -> Self {
        Self::holding(fixture_private_key("id_ed25519_plain"), SecurityKeyAlgorithm::Ed25519)
    }

    /// A device holding the P-256 key of the fixture `id_ecdsa_p256`.
    pub(crate) fn ecdsa_p256() -> Self {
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
    pub(crate) fn next(&self, scripted: Scripted) {
        self.script.lock().unwrap().push_back(scripted);
    }

    pub(crate) fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().unwrap().clone()
    }

    /// The `id_*_sk` file `ssh-keygen` would have written for this device's key, made for
    /// the application `ssh:` with `flags`.
    pub(crate) fn key_file_text(&self, flags: u8) -> String {
        self.key_file_text_with(flags, "ssh:", KEY_HANDLE)
    }

    /// The `id_*_sk` file for this device's key made for `application` with `flags`, whose
    /// handle is `key_handle`.
    pub(crate) fn key_file_text_with(
        &self,
        flags: u8,
        application: &str,
        key_handle: &[u8],
    ) -> String {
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
const EXTENSIONS: &[u8] = b"\xa1\x6bcredProtect\x01";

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
    pub(crate) fn assert_hash(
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

fn der_integer(body: &[u8]) -> Vec<u8> {
    let mut element = vec![0x02, u8::try_from(body.len()).unwrap()];
    element.extend_from_slice(body);
    element
}

fn der_sequence(elements: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = elements.concat();
    let mut element = vec![0x30, u8::try_from(body.len()).unwrap()];
    element.extend_from_slice(&body);
    element
}

/// The decrypted private key of a fixture.
pub(crate) fn fixture_private_key(name: &str) -> PrivateKey {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    let key = PrivateKey::from_openssh(fs::read(path).unwrap()).unwrap();
    if key.is_encrypted() { key.decrypt(PASSPHRASE).unwrap() } else { key }
}

/// Checks `signature` over `data` with the public key in `key_blob` as `sshd` and
/// `ssh-keygen -Y verify` do (`ssh_ed25519_sk_verify`, `ssh_ecdsa_sk_verify`): the device's
/// signature over the application hash, the flags, the counter and the hash of `data`, and
/// a touch unless the key allows none. Returns the flags and the counter.
pub(crate) fn verify_as_sshd(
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
pub(crate) struct SecurityKeyFixture {
    pub(crate) path: PathBuf,
}

impl SecurityKeyFixture {
    pub(crate) fn write(label: &str, text: &str) -> Self {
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

/// A source over a fresh key file of `device` with `flags`, and the file.
fn source_for(
    label: &str,
    device: &Arc<ScriptedAuthenticator>,
    flags: u8,
) -> (SecurityKeySource, PublicKeyInfo, SecurityKeyFixture) {
    let fixture = SecurityKeyFixture::write(label, &device.key_file_text(flags));
    let authenticator: Arc<dyn Authenticator> = Arc::clone(device) as Arc<dyn Authenticator>;
    let (source, public) = SecurityKeySource::open(&fixture.path, authenticator).unwrap();
    (source, public, fixture)
}

#[test]
fn a_security_key_file_gives_its_handle_application_flags_and_public_key() {
    for (device, algorithm, name, fixture_name) in [
        (
            ScriptedAuthenticator::ed25519(),
            SecurityKeyAlgorithm::Ed25519,
            "ED25519-SK",
            "id_ed25519_plain",
        ),
        (
            ScriptedAuthenticator::ecdsa_p256(),
            SecurityKeyAlgorithm::EcdsaP256,
            "ECDSA-SK P-256",
            "id_ecdsa_p256",
        ),
    ] {
        let text =
            device.key_file_text(FLAG_USER_PRESENCE_REQUIRED | FLAG_USER_VERIFICATION_REQUIRED);

        let file = SecurityKeyFile::parse(text.as_bytes()).unwrap();

        assert_eq!(file.algorithm, algorithm);
        assert_eq!(file.application, "ssh:");
        assert_eq!(file.key_handle, KEY_HANDLE);
        assert_eq!(file.flags, 0x05, "({name} flags)");
        assert!(file.requires_user_presence() && file.requires_user_verification());
        assert_eq!(file.public.algorithm, name);
        assert_eq!(file.public.comment, "fido key");
        let blob = PublicKey::from_bytes(&file.public.blob).unwrap();
        assert_eq!(blob.algorithm().as_str(), algorithm.ssh_name());
        // The sk public key wraps the plain key's point, then names the application.
        let plain = fixture_public_blob(fixture_name);
        let plain_point = &plain[4 + Reader::new(&plain).string("type").unwrap().len()..];
        assert!(
            file.public.blob.windows(plain_point.len()).any(|window| window == plain_point),
            "({name} public key): expected the plain key's point inside"
        );
        assert!(
            file.public.blob.ends_with(b"\0\0\0\x04ssh:"),
            "({name}): expected the application last"
        );
    }
}

#[test]
fn a_file_of_another_kind_or_with_a_passphrase_is_refused_with_the_reason() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/id_ed25519_plain");
    let plain = fs::read(path).unwrap();
    let error = SecurityKeyFile::parse(&plain).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(key file): expected a FIDO security key file (sk-ssh-ed25519@openssh.com | sk-ecdsa-sha2-nistp256@openssh.com) | received: ssh-ed25519"
    );

    let device = ScriptedAuthenticator::ed25519();
    let text = device.key_file_text(FLAG_USER_PRESENCE_REQUIRED);
    let mut rng = ssh_key::rand_core::UnwrapErr(getrandom::SysRng);
    let encrypted = PrivateKey::from_openssh(&text)
        .unwrap()
        .encrypt(&mut rng, "a passphrase")
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap();
    let error = SecurityKeyFile::parse(encrypted.as_bytes()).unwrap_err();
    assert!(
        matches!(error, KeyError::EncryptedSecurityKeyFile),
        "(encrypted sk file): expected EncryptedSecurityKeyFile | received: {error:?}"
    );
    assert!(error.to_string().contains("ssh-keygen -p"), "received: {error}");

    let error = SecurityKeyFile::parse(b"not a key").unwrap_err();
    assert!(matches!(error, KeyError::Malformed(_)), "received: {error:?}");
}

#[test]
fn a_security_key_where_a_private_key_belongs_is_refused_in_words_true_everywhere() {
    // The same words for a key file, a vault item's text and a KeePass entry's: none of
    // them can name a source to serve it from.
    const REFUSAL: &str = "(private key): expected a key the agent signs with | received: a FIDO security key, whose private key stays on its device";
    let device = ScriptedAuthenticator::ed25519();
    for flags in [0, FLAG_USER_PRESENCE_REQUIRED] {
        let text = device.key_file_text(flags);
        let fixture = SecurityKeyFixture::write("as-file", &text);
        let error = FileKeySource::open(&fixture.path, true).unwrap_err();
        assert_eq!(error.to_string(), REFUSAL, "(key file, flags {flags})");

        let error = crate::key::inspect_private_key_text(&text).unwrap_err();
        assert_eq!(error.to_string(), REFUSAL, "(item text, flags {flags})");
        assert!(!REFUSAL.contains("source"), "(refusal): expected no source named");
    }
}

#[test]
fn the_request_carries_the_application_the_data_hash_and_the_flags_as_openssh_sets_them() {
    let device = ScriptedAuthenticator::ed25519();
    let file = SecurityKeyFile::parse(device.key_file_text(FLAG_USER_PRESENCE_REQUIRED).as_bytes())
        .unwrap();
    let request = file.assertion_request(b"data to sign");
    assert_eq!(request.application, "ssh:");
    assert_eq!(request.client_data, b"data to sign");
    assert_eq!(request.client_data_hash().to_vec(), Sha256::digest(b"data to sign").to_vec());
    assert_eq!(request.key_handle, KEY_HANDLE);
    assert!(request.user_presence && !request.user_verification);
    assert_eq!(request.timeout, TOUCH_TIMEOUT);

    // `-O no-touch-required` and `-O verify-required`.
    let file =
        SecurityKeyFile::parse(device.key_file_text(FLAG_USER_VERIFICATION_REQUIRED).as_bytes())
            .unwrap();
    let request = file.assertion_request(b"data");
    assert!(!request.user_presence && request.user_verification, "received: {request:?}");
}

#[test]
fn a_signature_of_each_algorithm_verifies_as_sshd_checks_it() {
    for (label, device) in [
        ("ed25519", ScriptedAuthenticator::ed25519()),
        ("p256", ScriptedAuthenticator::ecdsa_p256()),
    ] {
        let device = Arc::new(device);
        let (source, public, _fixture) = source_for(label, &device, FLAG_USER_PRESENCE_REQUIRED);
        let data = b"session id and userauth request";

        let signature = source.sign(data, SignFlags(0), &|| false).unwrap();

        let (flags, counter) = verify_as_sshd(&public.blob, data, &signature, true)
            .unwrap_or_else(|error| panic!("({label} signature): {error}"));
        assert_eq!((flags, counter), (AUTHENTICATOR_DATA_USER_PRESENT, 42), "({label})");
        assert!(
            verify_as_sshd(&public.blob, b"other data", &signature, true).is_err(),
            "({label}): expected no signature for other data"
        );
        let seen = device.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].application, "ssh:");
        assert_eq!(seen[0].client_data_hash.to_vec(), Sha256::digest(data).to_vec());
        assert_eq!(seen[0].key_handle, KEY_HANDLE);
        assert!(seen[0].user_presence, "({label}): expected a touch asked for");
    }
}

#[test]
fn a_device_that_signed_without_a_touch_is_refused_unless_the_key_allows_it() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, _fixture) = source_for("no-touch", &device, FLAG_USER_PRESENCE_REQUIRED);
    device.next(Scripted::SignsWithoutTouch);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert_eq!(
        error,
        DeviceError::Failed(
            "(security key assertion): expected the user-present flag | received: flags 0x00 (the device signed without a touch)"
                .to_owned()
        )
    );

    let (allowed, public, _allowed_fixture) = source_for("no-touch-allowed", &device, 0);
    device.next(Scripted::SignsWithoutTouch);
    let signature = allowed.sign(b"data", SignFlags(0), &|| false).unwrap();
    assert_eq!(verify_as_sshd(&public.blob, b"data", &signature, false).unwrap().0, 0);
    assert!(
        !device.seen().last().unwrap().user_presence,
        "(no-touch-required): expected up = false"
    );
}

#[test]
fn an_assertion_for_another_application_is_refused() {
    let device = Arc::new(ScriptedAuthenticator::ecdsa_p256());
    let (source, _, _fixture) = source_for("other-app", &device, FLAG_USER_PRESENCE_REQUIRED);
    device.next(Scripted::SignsFor("https://example.com"));
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(security key assertion): expected the hash of the application \"ssh:\" | received: the hash of another application"
    );
}

#[test]
fn a_missing_device_a_refused_touch_and_a_timeout_say_so() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, _fixture) = source_for("errors", &device, FLAG_USER_PRESENCE_REQUIRED);
    for (scripted, expected) in [
        (
            AuthenticatorError::NoDevice,
            DeviceError::Missing(
                "(security key): expected a security key plugged in | received: none found".into(),
            ),
        ),
        (
            AuthenticatorError::CredentialNotFound,
            DeviceError::Missing(
                "(security key): expected the security key this key was made on | received: security keys that do not hold it".into(),
            ),
        ),
        (
            AuthenticatorError::Cancelled,
            DeviceError::Refused(
                "(security key): expected a touch | received: the request was cancelled".into(),
            ),
        ),
        (
            AuthenticatorError::TimedOut,
            DeviceError::TimedOut(
                "(security key): expected a touch within 30 s | received: none".into(),
            ),
        ),
        (
            AuthenticatorError::Failed("CTAP2_ERR_PIN_REQUIRED".into()),
            DeviceError::Failed(
                "(security key): expected an assertion | received: CTAP2_ERR_PIN_REQUIRED".into(),
            ),
        ),
    ] {
        device.next(Scripted::Fails(scripted.clone()));
        assert_eq!(
            source.sign(b"data", SignFlags(0), &|| false),
            Err(expected),
            "(scripted {scripted:?})"
        );
    }
    // The device is still there for the next request.
    assert!(source.sign(b"data", SignFlags(0), &|| false).is_ok());
}

#[test]
fn a_client_that_leaves_while_the_device_waits_cancels_the_request() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, _fixture) = source_for("leaves", &device, FLAG_USER_PRESENCE_REQUIRED);
    device.next(Scripted::ClientLeaves);
    let polls = AtomicU32::new(0);
    // The client is there for the first polls, then gone.
    let cancelled = || polls.fetch_add(1, Ordering::SeqCst) >= 3;

    let error = source.sign(b"data", SignFlags(0), &cancelled).unwrap_err();

    assert!(matches!(error, DeviceError::Refused(_)), "received: {error:?}");
    assert!(
        polls.load(Ordering::SeqCst) >= 4,
        "(cancelled): expected the device to poll until the client left"
    );
}

#[test]
fn a_file_replaced_by_another_key_is_not_signed_with() {
    let ed25519 = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, fixture) = source_for("replaced", &ed25519, FLAG_USER_PRESENCE_REQUIRED);
    let other = ScriptedAuthenticator::ecdsa_p256();
    fs::write(&fixture.path, other.key_file_text(FLAG_USER_PRESENCE_REQUIRED)).unwrap();

    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();

    assert!(
        matches!(&error, DeviceError::KeyChanged(message) if message.ends_with("received: a file whose public key changed")),
        "received: {error:?}"
    );
    assert_eq!(ed25519.seen(), [], "(device): expected no request for a replaced file");

    fs::remove_file(&fixture.path).unwrap();
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert!(
        matches!(&error, DeviceError::KeyUnavailable(message) if message.contains("expected a readable file")),
        "(deleted file): expected KeyUnavailable naming the file | received: {error:?}"
    );
    assert_eq!(error.audit_reason(), "key-unavailable");
}

#[test]
fn a_file_whose_handle_or_flags_changed_is_not_signed_with() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, fixture) = source_for("rewritten", &device, FLAG_USER_PRESENCE_REQUIRED);
    for (label, text, changed) in [
        (
            "same public key, another handle",
            device.key_file_text_with(FLAG_USER_PRESENCE_REQUIRED, "ssh:", b"another handle"),
            "a file whose key handle changed",
        ),
        // Clearing the touch flag would have let a signature without a touch through.
        ("touch flag cleared", device.key_file_text(0), "a file whose flags changed"),
    ] {
        fs::write(&fixture.path, text).unwrap();

        let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();

        assert!(
            matches!(&error, DeviceError::KeyChanged(message) if message.ends_with(changed)),
            "({label}): expected KeyChanged ending in {changed:?} | received: {error:?}"
        );
    }
    assert_eq!(device.seen(), [], "(device): expected no request for a rewritten file");
}

#[test]
fn a_signature_from_another_credential_is_refused_as_a_changed_key() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, _fixture) = source_for("credential", &device, FLAG_USER_PRESENCE_REQUIRED);
    device.next(Scripted::SignsWithKeyOf("id_ed25519_plain_second"));

    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();

    assert!(
        matches!(&error, DeviceError::KeyChanged(message) if message.starts_with("(security key signature): expected one the listed key SHA256:")),
        "received: {error:?}"
    );
}

#[test]
fn a_verify_required_key_refuses_a_signature_without_the_check() {
    let device = Arc::new(ScriptedAuthenticator::ecdsa_p256());
    let flags = FLAG_USER_PRESENCE_REQUIRED | FLAG_USER_VERIFICATION_REQUIRED;
    let (source, public, _fixture) = source_for("verify", &device, flags);

    let signature = source.sign(b"data", SignFlags(0), &|| false).unwrap();
    let (signed_flags, _) = verify_as_sshd(&public.blob, b"data", &signature, true).unwrap();
    assert_eq!(signed_flags, AUTHENTICATOR_DATA_USER_PRESENT | AUTHENTICATOR_DATA_USER_VERIFIED);
    assert!(device.seen()[0].user_verification, "(request): expected uv asked for");

    device.next(Scripted::SignsWithoutVerification);
    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(security key assertion): expected the user-verified flag | received: flags 0x01 (the device signed without its PIN or biometric check)"
    );
}

#[test]
fn an_assertion_with_extensions_is_refused_since_no_verifier_could_check_it() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let (source, _, _fixture) = source_for("extensions", &device, FLAG_USER_PRESENCE_REQUIRED);
    device.next(Scripted::SignsWithExtensions);

    let error = source.sign(b"data", SignFlags(0), &|| false).unwrap_err();

    assert_eq!(
        error.to_string(),
        format!(
            "(security key assertion): expected authenticator data of 37 bytes (no extensions) | received: {} bytes",
            37 + EXTENSIONS.len()
        )
    );
}

#[test]
fn a_key_for_a_web_application_signs_only_logins_and_ssh_signatures() {
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let text =
        device.key_file_text_with(FLAG_USER_PRESENCE_REQUIRED, "webauthn.example", KEY_HANDLE);
    let fixture = SecurityKeyFixture::write("web", &text);
    let authenticator: Arc<dyn Authenticator> = Arc::clone(&device) as Arc<dyn Authenticator>;
    let (source, public) = SecurityKeySource::open(&fixture.path, authenticator).unwrap();

    // A web site's challenge, or anything else that is not SSH's, is refused unasked.
    let error = source.sign(b"a web site's challenge", SignFlags(0), &|| false).unwrap_err();
    assert_eq!(error.audit_reason(), "not-ssh-data");
    assert_eq!(
        error.to_string(),
        "(security key for \"webauthn.example\"): expected an SSH login or an ssh-keygen -Y signature | received: other data, which a key made for an application other than ssh: does not sign"
    );
    assert_eq!(device.seen(), [], "(device): expected no request for refused data");

    // A login and an ssh-keygen -Y signature are signed.
    let login = crate::origin::tests::login_data(b"session", "deploy", &public.blob, None);
    let sshsig = crate::origin::tests::sshsig_data("git");
    for data in [login, sshsig] {
        let signature = source.sign(&data, SignFlags(0), &|| false).unwrap();
        verify_as_sshd(&public.blob, &data, &signature, true).unwrap();
    }
    assert_eq!(device.seen().len(), 2);
    assert_eq!(device.seen()[0].application, "webauthn.example");

    // A key made for ssh: signs whatever it is asked to.
    let (ssh_source, _, _ssh_fixture) = source_for("ssh-app", &device, FLAG_USER_PRESENCE_REQUIRED);
    assert!(ssh_source.sign(b"a web site's challenge", SignFlags(0), &|| false).is_ok());
}

#[test]
fn a_der_signature_becomes_two_mpints() {
    // r with its top bit set keeps DER's zero byte; a short s stays short.
    let r = [0x00, 0x80, 0x01];
    let s = [0x05];
    let der = der_sequence(&[der_integer(&r), der_integer(&s)]);
    assert_eq!(der_ecdsa_signature(&der), Some((&r[..], &s[..])));
    assert_eq!(mpint(&r), [0x00, 0x80, 0x01]);
    assert_eq!(mpint(&[0x00, 0x00, 0x7f]), [0x7f]);
    assert_eq!(mpint(&[0x80]), [0x00, 0x80]);
    assert_eq!(mpint(&[0x00]), Vec::<u8>::new(), "(zero): an mpint of zero has no bytes");

    for broken in [
        &[][..],
        &[0x31, 0x00][..],
        &[0x30, 0x03, 0x02, 0x01][..],
        &[0x30, 0x03, 0x02, 0x01, 0x01, 0x00][..],
        &[0x30, 0x82, 0x00, 0x00][..],
    ] {
        assert_eq!(der_ecdsa_signature(broken), None, "(DER {broken:02x?}): expected no parse");
    }
    // The one-byte long form a parser may meet.
    let long = [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    assert_eq!(der_ecdsa_signature(&long), Some((&[1][..], &[2][..])));
}

#[test]
fn short_authenticator_data_or_a_wrong_length_signature_is_refused() {
    let parse = |device: ScriptedAuthenticator| {
        SecurityKeyFile::parse(device.key_file_text(FLAG_USER_PRESENCE_REQUIRED).as_bytes())
            .unwrap()
    };
    let ed25519 = parse(ScriptedAuthenticator::ed25519());
    let p256 = parse(ScriptedAuthenticator::ecdsa_p256());

    let short = Assertion { authenticator_data: vec![0; 36], signature: vec![0; 64] };
    let error = signature_from_assertion(&ed25519, &short).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(security key assertion): expected authenticator data of 37 bytes (no extensions) | received: 36 bytes"
    );

    let mut data = Sha256::digest(b"ssh:").to_vec();
    data.extend_from_slice(&[1, 0, 0, 0, 1]);
    let wrong = Assertion { authenticator_data: data.clone(), signature: vec![0; 63] };
    let error = signature_from_assertion(&ed25519, &wrong).unwrap_err();
    assert!(
        error.to_string().contains("expected a 64-byte Ed25519 signature"),
        "received: {error}"
    );

    let not_der = Assertion { authenticator_data: data, signature: vec![0; 64] };
    let error = signature_from_assertion(&p256, &not_der).unwrap_err();
    assert!(error.to_string().contains("expected a DER ECDSA signature"), "received: {error}");
}

#[test]
fn every_security_key_algorithm_has_its_ssh_name() {
    assert_eq!(SecurityKeyAlgorithm::Ed25519.ssh_name(), "sk-ssh-ed25519@openssh.com");
    assert_eq!(SecurityKeyAlgorithm::EcdsaP256.ssh_name(), "sk-ecdsa-sha2-nistp256@openssh.com");
}

#[test]
fn a_security_key_public_line_is_refused_where_a_private_key_must_back_it() {
    // A vault item stores a public key line next to its private key; an sk line there
    // could only fail after the master password was typed, so it is refused on load.
    for device in [ScriptedAuthenticator::ed25519(), ScriptedAuthenticator::ecdsa_p256()] {
        let file = SecurityKeyFile::parse(device.key_file_text(1).as_bytes()).unwrap();
        let line = file.public.authorized_keys_line("fido").unwrap();

        let error = PublicKeyInfo::from_openssh_line(&line).unwrap_err();

        assert!(
            matches!(&error, KeyError::UnsupportedAlgorithm(name) if name == file.algorithm.ssh_name()),
            "(sk public line {line}): expected UnsupportedAlgorithm | received: {error:?}"
        );
    }
}

#[test]
fn only_a_security_key_is_described_as_one() {
    let plain = PublicKey::from_bytes(&fixture_public_blob("id_ed25519_plain")).unwrap();
    let error = PublicKeyInfo::of_security_key(&plain).unwrap_err();
    assert!(
        matches!(&error, KeyError::NotSecurityKeyFile(name) if name == "ssh-ed25519"),
        "(plain Ed25519 key): expected NotSecurityKeyFile | received: {error:?}"
    );
}

/// The armored SSHSIG signature (`PROTOCOL.sshsig`) of `message` in `namespace`, made by
/// `source` for the key `key_blob`.
#[cfg(not(target_os = "macos"))]
fn sshsig_signature(
    source: &SecurityKeySource,
    key_blob: &[u8],
    namespace: &str,
    message: &[u8],
) -> String {
    use base64::Engine as _;
    let mut signed = b"SSHSIG".to_vec();
    Writer::new(&mut signed)
        .string(namespace.as_bytes())
        .string(b"")
        .string(b"sha512")
        .string(&sha2::Sha512::digest(message));
    let signature = source.sign(&signed, SignFlags(0), &|| false).unwrap();
    let mut blob = b"SSHSIG".to_vec();
    Writer::new(&mut blob)
        .u32(1)
        .string(key_blob)
        .string(namespace.as_bytes())
        .string(b"")
        .string(b"sha512")
        .string(&signature);
    let encoded = base64::engine::general_purpose::STANDARD.encode(blob);
    let lines: Vec<&str> =
        encoded.as_bytes().chunks(70).map(|chunk| std::str::from_utf8(chunk).unwrap()).collect();
    format!("-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n", lines.join("\n"))
}

/// The `ssh-keygen` on the path, when it is OpenSSH 8.2 or later (the first with security
/// keys). `ssh -V` prints the version for both.
#[cfg(not(target_os = "macos"))]
fn openssh_with_security_keys() -> Option<String> {
    let output = std::process::Command::new("ssh").arg("-V").output().ok()?;
    let version = String::from_utf8_lossy(&output.stderr).into_owned();
    let number = version.split("OpenSSH_").nth(1)?;
    let mut parts = number.split(|character: char| !character.is_ascii_digit());
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    ((major, minor) >= (8, 2)).then_some(version.trim().to_owned())
}

/// Interop: OpenSSH's own `ssh-keygen -Y verify` accepts what the scripted device signs
/// through [`SecurityKeySource`], for both algorithms, and refuses the same signature for
/// other data. Skipped where no OpenSSH 8.2+ is on the path. Not run on macOS, whose
/// system OpenSSH is not known here to verify security key signatures.
#[cfg(not(target_os = "macos"))]
#[test]
fn ssh_keygen_verifies_a_security_key_signature_made_through_the_source() {
    let Some(version) = openssh_with_security_keys() else {
        eprintln!("(ssh-keygen interop): skipped, no OpenSSH 8.2 or later on the path");
        return;
    };
    let directory =
        std::env::temp_dir().join(format!("chaveiro-ssh-test-sk-keygen-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    for (label, device) in [
        ("ed25519", ScriptedAuthenticator::ed25519()),
        ("p256", ScriptedAuthenticator::ecdsa_p256()),
    ] {
        let device = Arc::new(device);
        let (source, public, _fixture) = source_for(label, &device, FLAG_USER_PRESENCE_REQUIRED);
        let message = format!("a commit signed with the {label} security key\n");
        let signature = sshsig_signature(&source, &public.blob, "git", message.as_bytes());
        let signers = directory.join(format!("{label}-allowed_signers"));
        let line = public.authorized_keys_line("").unwrap();
        fs::write(&signers, format!("signer@example.com namespaces=\"git\" {line}\n")).unwrap();
        let signature_path = directory.join(format!("{label}.sig"));
        fs::write(&signature_path, signature).unwrap();

        let verify = |text: &str| {
            use std::io::Write as _;
            let mut child = std::process::Command::new("ssh-keygen")
                .args(["-Y", "verify", "-I", "signer@example.com", "-n", "git", "-f"])
                .arg(&signers)
                .arg("-s")
                .arg(&signature_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
            child.wait_with_output().unwrap()
        };
        let accepted = verify(&message);
        assert!(
            accepted.status.success(),
            "({label}, {version}): expected ssh-keygen to accept the signature | received: {}{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        let refused = verify("another message\n");
        assert!(
            !refused.status.success(),
            "({label}, {version}): expected ssh-keygen to refuse the signature for other data"
        );
    }
    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn ssh_key_reads_back_what_this_module_encodes() {
    let device = Arc::new(ScriptedAuthenticator::ecdsa_p256());
    let (source, public, _fixture) = source_for("roundtrip", &device, FLAG_USER_PRESENCE_REQUIRED);
    let signature = source.sign(b"data", SignFlags(0), &|| false).unwrap();
    let parsed = Signature::try_from(signature.as_slice()).unwrap();
    assert_eq!(parsed.algorithm().as_str(), SK_ECDSA_P256);
    assert!(matches!(
        PublicKey::from_bytes(&public.blob).unwrap().key_data(),
        KeyData::SkEcdsaSha2NistP256(_)
    ));
}

#[test]
fn only_a_system_with_an_authenticator_offers_one() {
    let offered = platform_authenticator();
    if cfg!(any(windows, target_os = "linux", target_os = "macos")) {
        assert!(
            offered.is_ok(),
            "(authenticator on {}): expected one | received: {:?}",
            std::env::consts::OS,
            offered.err()
        );
    } else {
        let reason = offered.err().unwrap_or_default();
        assert!(
            reason.starts_with("(security key): expected an authenticator for this system")
                && reason.contains(std::env::consts::OS)
                && reason.contains("Windows, Linux and macOS only"),
            "(authenticator off Windows): expected the reason | received: {reason}"
        );
    }
}
