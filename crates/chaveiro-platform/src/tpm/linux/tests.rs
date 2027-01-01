// SPDX-License-Identifier: GPL-3.0-or-later

//! The Linux TPM source against a software TPM (`swtpm`): the commands, the sessions and the
//! lockout are the TPM's own. The tests run when `CHAVEIRO_TEST_SWTPM` is set (see
//! [`crate::tpm::swtpm`]) and print a note otherwise.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::*;
use crate::scratch_directory::ScratchDirectory;
use crate::tpm::swtpm::{SocketTransport, Swtpm};

use super::commands::{TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT, TPM_CC_START_AUTH_SESSION};

const KEY_NAME: &str = "chaveiro-ssh-tester-laptop";
const PIN: &str = "correct horse battery staple";

/// Every command sent to the TPM, kept for a test to look at, and answered by the real
/// transport underneath.
struct RecordingTransport {
    inner: SocketTransport,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl TpmTransport for RecordingTransport {
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmFailure> {
        self.sent.lock().unwrap().push(command.to_vec());
        self.inner.exchange(command)
    }
}

/// A directory of the test's own that only the user reaches.
fn private_scratch(label: &str) -> ScratchDirectory {
    let scratch = ScratchDirectory::new(label);
    make_private_directory(scratch.path());
    scratch
}

/// A directory only the user reaches, whatever the umask: the store refuses to keep keys in
/// a directory others can write.
fn make_private_directory(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn store_over(swtpm: &Swtpm, keys: &Path) -> SystemTpm {
    SystemTpm::with_transport(Box::new(swtpm.transport()), keys.to_path_buf())
}

/// A store whose commands are recorded.
fn recording_store_over(swtpm: &Swtpm, keys: &Path) -> (SystemTpm, Arc<Mutex<Vec<Vec<u8>>>>) {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport { inner: swtpm.transport(), sent: Arc::clone(&sent) };
    (SystemTpm::with_transport(Box::new(transport), keys.to_path_buf()), sent)
}

/// Whether `signature` (`r || s`) is a valid ECDSA signature of `digest` by `point`.
fn verifies(point: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_sec1_bytes(point) else { return false };
    let Ok(signature) = Signature::from_slice(signature) else { return false };
    key.verify_prehash(digest, &signature).is_ok()
}

fn digest_of(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Whether any command contains `needle`.
fn on_the_bus(sent: &Mutex<Vec<Vec<u8>>>, needle: &[u8]) -> bool {
    sent.lock().unwrap().iter().any(|command| command.windows(needle.len()).any(|w| w == needle))
}

#[test]
fn a_key_made_in_the_tpm_signs_and_the_signature_verifies_with_its_public_key() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-sign");
    let store = store_over(&swtpm, scratch.path());

    let made = store.create_key(KEY_NAME, None).unwrap();
    assert_eq!(made.algorithm, ECDSA_P256);
    assert_eq!(made.export_policy, 0, "(export policy of a key made in the TPM)");
    assert!(!made.pin_required);
    assert_eq!(made.public_point.len(), 65);
    assert_eq!(made.public_point.first(), Some(&0x04));

    let opened = store.open_key(KEY_NAME).unwrap();
    assert_eq!(opened, made, "(a key read back): expected what creating it described");

    // Several messages: the r and s of each take every shape of leading byte.
    for index in 0..8 {
        let digest = digest_of(format!("message {index}").as_bytes());
        let signature = store.sign_digest(KEY_NAME, &digest, None).unwrap();
        assert!(
            verifies(&opened.public_point, &digest, &signature),
            "(signature {index}): expected one the key's public point verifies | received: one it does not"
        );
        assert!(
            !verifies(&opened.public_point, &digest_of(b"other"), &signature),
            "(signature {index}): expected one that fails for another digest"
        );
    }
}

#[test]
fn a_key_that_exists_is_not_made_again_and_a_deleted_one_is_gone() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-exists");
    let store = store_over(&swtpm, scratch.path());

    let first = store.create_key(KEY_NAME, None).unwrap();
    assert_eq!(store.create_key(KEY_NAME, None), Err(TpmFailure::KeyExists));
    assert_eq!(
        store.open_key(KEY_NAME).unwrap().public_point,
        first.public_point,
        "(a second create): expected the first key left alone"
    );

    store.delete_key(KEY_NAME).unwrap();
    assert_eq!(store.open_key(KEY_NAME), Err(TpmFailure::KeyMissing));
    assert_eq!(store.sign_digest(KEY_NAME, &digest_of(b"x"), None), Err(TpmFailure::KeyMissing));
    assert_eq!(store.delete_key(KEY_NAME), Err(TpmFailure::KeyMissing));
    let again = store.create_key(KEY_NAME, None).unwrap();
    assert_ne!(again.public_point, first.public_point, "(a key made again): expected a new key");
}

#[test]
fn a_key_with_a_pin_signs_only_with_it() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-pin");
    let (store, sent) = recording_store_over(&swtpm, scratch.path());

    let made = store.create_key(KEY_NAME, Some(PIN)).unwrap();
    assert!(made.pin_required);
    assert_eq!(store.open_key(KEY_NAME).unwrap(), made);

    let digest = digest_of(b"a login");
    let before = sent.lock().unwrap().len();
    assert_eq!(
        store.sign_digest(KEY_NAME, &digest, None),
        Err(TpmFailure::PinRequired),
        "(sign without the PIN of a key that has one)"
    );
    assert_eq!(
        sent.lock().unwrap().len(),
        before,
        "(sign without the PIN): expected no command sent, so no failed attempt counts toward the lockout"
    );
    assert_eq!(
        store.sign_digest(KEY_NAME, &digest, Some("a different PIN")),
        Err(TpmFailure::WrongPin)
    );
    let signature = store.sign_digest(KEY_NAME, &digest, Some(PIN)).unwrap();
    assert!(verifies(&made.public_point, &digest, &signature), "(signature with the PIN)");
}

#[test]
fn a_pin_never_crosses_the_bus_in_the_clear_or_as_its_hash() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-bus");
    let (store, sent) = recording_store_over(&swtpm, scratch.path());

    store.create_key(KEY_NAME, Some(PIN)).unwrap();
    store.sign_digest(KEY_NAME, &digest_of(b"data"), Some(PIN)).unwrap();
    store.sign_digest(KEY_NAME, &digest_of(b"data"), Some("wrong")).unwrap_err();

    let auth_value: [u8; 32] = Sha256::digest(PIN.as_bytes()).into();
    for (what, needle) in [
        ("the PIN's text", PIN.as_bytes()),
        ("the PIN's hash, which is the key's authorization value", &auth_value[..]),
        ("the wrong PIN's text", b"wrong"),
    ] {
        assert!(
            !on_the_bus(&sent, needle),
            "(commands sent to the TPM): expected {what} in none | received: it is in one"
        );
    }
    // The key was made and used through HMAC sessions, not the password session whose
    // password would be the authorization value itself: the first authorization of each
    // TPM2_Create and TPM2_Sign (after the 10-byte header, a handle and the area's size) names
    // a session the TPM started.
    const TPM_RS_PW: [u8; 4] = [0x40, 0x00, 0x00, 0x09];
    let sent = sent.lock().unwrap();
    let keyed: Vec<&Vec<u8>> = sent
        .iter()
        .filter(|command| matches!(command.get(6..10), Some([0, 0, 1, 0x53 | 0x5D])))
        .collect();
    assert_eq!(
        keyed.len(),
        3,
        "(TPM2_Create and TPM2_Sign commands): expected the create and the two signs"
    );
    let password_sessions: Vec<_> =
        keyed.iter().filter(|command| command.get(18..22) == Some(&TPM_RS_PW[..])).collect();
    assert!(
        password_sessions.is_empty(),
        "(authorization of a key with a PIN): expected an HMAC session | received: a password session in {} commands",
        password_sessions.len()
    );
}

#[test]
fn too_many_wrong_pins_are_named_as_the_tpms_lockout() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-lockout");
    let store = store_over(&swtpm, scratch.path());
    store.create_key(KEY_NAME, Some(PIN)).unwrap();

    let digest = digest_of(b"data");
    let mut refusals = Vec::new();
    for _ in 0..64 {
        match store.sign_digest(KEY_NAME, &digest, Some("wrong")) {
            Err(TpmFailure::WrongPin) => refusals.push("wrong"),
            Err(TpmFailure::LockedOut) => {
                refusals.push("lockout");
                break;
            }
            other => panic!(
                "(wrong PIN {}): expected WrongPin or LockedOut | received: {other:?}",
                refusals.len()
            ),
        }
    }
    assert_eq!(
        refusals.last(),
        Some(&"lockout"),
        "(wrong PINs): expected the TPM's lockout within 64 tries | received: {refusals:?}"
    );
    assert!(
        !refusals.is_empty() && refusals.len() > 1,
        "(lockout): expected some wrong PINs first"
    );

    // Locked out, even the right PIN is refused, and the refusal says why.
    let locked = store.sign_digest(KEY_NAME, &digest, Some(PIN)).unwrap_err();
    assert_eq!(locked, TpmFailure::LockedOut);
    assert!(
        locked.to_string().contains("TPM_RC_LOCKOUT"),
        "(lockout text): expected the response code named | received: {locked}"
    );
}

#[test]
fn a_wrapped_key_of_one_tpm_does_not_load_into_another() {
    let Some(first) = Swtpm::requested() else { return };
    let second = Swtpm::start();
    let scratch = private_scratch("tpm-elsewhere");
    let home = scratch.path().join("first");
    let elsewhere = scratch.path().join("second");
    let store = store_over(&first, &home);
    let made = store.create_key(KEY_NAME, None).unwrap();

    // The file is copied to a machine with another TPM, as a backup restored there would be.
    make_private_directory(&elsewhere);
    fs::copy(home.join(format!("{KEY_NAME}.tpmkey")), elsewhere.join(format!("{KEY_NAME}.tpmkey")))
        .unwrap();
    let other = store_over(&second, &elsewhere);

    // The other TPM's storage key is another one (another owner seed), so its Name is not
    // the one the file records: refused as that, before the blob is loaded.
    assert_eq!(
        other.open_key(KEY_NAME),
        Err(TpmFailure::StorageKeyChanged),
        "(open on the other TPM)"
    );
    assert_eq!(
        other.sign_digest(KEY_NAME, &digest_of(b"data"), None),
        Err(TpmFailure::StorageKeyChanged),
        "(sign on the other TPM)"
    );
    // Where it was made it still works.
    assert_eq!(store.open_key(KEY_NAME).unwrap(), made);
}

#[test]
fn a_key_file_changed_after_it_was_written_does_not_load() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-tampered");
    let store = store_over(&swtpm, scratch.path());
    store.create_key(KEY_NAME, None).unwrap();

    let path = scratch.path().join(format!("{KEY_NAME}.tpmkey"));
    let mut bytes = fs::read(&path).unwrap();
    // A byte inside the wrapped private part: after the 5-byte header, the flags, the storage
    // key's Name (a size and 34 bytes) and the private part's size.
    let target = 5 + 1 + 2 + 34 + 2 + 40;
    bytes[target] ^= 0x01;
    fs::write(&path, &bytes).unwrap();

    let error = store.open_key(KEY_NAME).unwrap_err();
    assert!(
        matches!(error, TpmFailure::KeyNotOfThisTpm | TpmFailure::ResponseCode { .. }),
        "(a changed key file): expected the TPM to refuse it | received: {error:?}"
    );
}

#[test]
fn a_key_that_is_not_the_one_listed_is_a_different_public_point() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-two-keys");
    let store = store_over(&swtpm, scratch.path());
    let first = store.create_key("chaveiro-ssh-tester-one", None).unwrap();
    let second = store.create_key("chaveiro-ssh-tester-two", Some(PIN)).unwrap();
    assert_ne!(first.public_point, second.public_point);
    // The storage key is the same for both: a key of this TPM loads whenever it is asked.
    assert_eq!(store.open_key("chaveiro-ssh-tester-one").unwrap(), first);
    assert_eq!(store.open_key("chaveiro-ssh-tester-two").unwrap(), second);
}

#[test]
fn nothing_stays_loaded_in_the_tpm_between_requests() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-flush");
    let store = store_over(&swtpm, scratch.path());
    store.create_key(KEY_NAME, Some(PIN)).unwrap();
    // A TPM without a resource manager holds three transient objects and three sessions; far
    // more requests than that only work when each one flushes what it loaded.
    for index in 0..12 {
        let digest = digest_of(format!("request {index}").as_bytes());
        store.sign_digest(KEY_NAME, &digest, Some(PIN)).unwrap();
        store.open_key(KEY_NAME).unwrap();
    }
    // A failing request flushes too.
    for _ in 0..2 {
        store.sign_digest(KEY_NAME, &digest_of(b"x"), Some("wrong")).unwrap_err();
    }
    store.sign_digest(KEY_NAME, &digest_of(b"x"), Some(PIN)).unwrap();
}

/// What an attacker on the bus between the program and the TPM could do: every command goes
/// to the real TPM, except `TPM2_CreatePrimary`, which another TPM (one with another owner
/// seed, so another storage key) answers. Records what it was sent.
struct ImpostorStorageKeyTransport {
    real: SocketTransport,
    impostor: SocketTransport,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl TpmTransport for ImpostorStorageKeyTransport {
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmFailure> {
        self.sent.lock().unwrap().push(command.to_vec());
        // The command code is the third field of the header: tag, size, code.
        if command.get(6..10) == Some(&TPM_CC_CREATE_PRIMARY.to_be_bytes()[..]) {
            self.impostor.exchange(command)
        } else {
            self.real.exchange(command)
        }
    }
}

#[test]
fn a_storage_key_that_is_not_the_recorded_one_is_refused_before_the_pin_goes_anywhere() {
    let Some(genuine) = Swtpm::requested() else { return };
    let impostor = Swtpm::start();
    let scratch = private_scratch("tpm-impostor-storage-key");
    let made = store_over(&genuine, scratch.path()).create_key(KEY_NAME, Some(PIN)).unwrap();

    let sent = Arc::new(Mutex::new(Vec::new()));
    let interposed = SystemTpm::with_transport(
        Box::new(ImpostorStorageKeyTransport {
            real: genuine.transport(),
            impostor: impostor.transport(),
            sent: Arc::clone(&sent),
        }),
        scratch.path().to_owned(),
    );

    assert_eq!(
        interposed.sign_digest(KEY_NAME, &digest_of(b"data"), Some(PIN)),
        Err(TpmFailure::StorageKeyChanged),
        "(sign under a swapped storage key): expected a refusal"
    );
    assert_eq!(interposed.open_key(KEY_NAME), Err(TpmFailure::StorageKeyChanged), "(open)");
    let commands: Vec<u32> = sent
        .lock()
        .unwrap()
        .iter()
        .map(|command| u32::from_be_bytes(command[6..10].try_into().unwrap()))
        .collect();
    assert!(
        !commands.contains(&TPM_CC_START_AUTH_SESSION),
        "(commands sent): expected no session started under a swapped storage key | received: {commands:#x?}"
    );
    assert!(
        commands.iter().all(|code| [TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT].contains(code)),
        "(commands sent): expected only CreatePrimary and FlushContext | received: {commands:#x?}"
    );
    let auth = auth_value_of(PIN);
    assert!(!on_the_bus(&sent, &auth), "(PIN on the bus): expected its hash never sent");

    // The same key over the genuine TPM still works. The software TPM takes one connection
    // at a time, so the interposed store lets go of it first.
    drop(interposed);
    assert_eq!(store_over(&genuine, scratch.path()).open_key(KEY_NAME).unwrap(), made);
}

#[test]
fn the_storage_key_name_is_recorded_when_a_key_is_made() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-recorded-name");
    store_over(&swtpm, scratch.path()).create_key(KEY_NAME, None).unwrap();
    let file = KeyDirectory::new(scratch.path().to_owned()).read(KEY_NAME).unwrap();
    // A Name is the algorithm (SHA-256) and the digest of the public area.
    assert_eq!(file.storage_name.len(), 34, "(storage key name length)");
    assert_eq!(file.storage_name.get(..2), Some(&[0x00, 0x0B][..]), "(storage key name algorithm)");
    // Another owner seed makes another storage key, so another Name.
    let again = Swtpm::start();
    let other = tempdir_key_name(&again);
    assert_ne!(other, file.storage_name, "(another TPM): expected another storage key");
}

/// The Name of the storage key a TPM makes.
fn tempdir_key_name(swtpm: &Swtpm) -> Vec<u8> {
    let scratch = private_scratch("tpm-name-of");
    store_over(swtpm, scratch.path()).create_key(KEY_NAME, None).unwrap();
    KeyDirectory::new(scratch.path().to_owned()).read(KEY_NAME).unwrap().storage_name
}

#[test]
fn a_sealed_secret_comes_back_with_its_pin_only() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-seal");
    let (store, sent) = recording_store_over(&swtpm, scratch.path());
    let secret = [0xa7_u8; 32];

    let sealed = store.seal(&secret, PIN).unwrap();
    let wrong = store.unseal(&sealed, "a different PIN").map(|_| ());
    let back = store.unseal(&sealed, PIN).unwrap();

    assert_eq!(wrong, Err(TpmFailure::WrongPin), "(unseal with another PIN)");
    assert_eq!(back.as_slice(), secret, "(unsealed secret)");
    // Neither on the way in nor in what the TPM kept for the caller.
    let hash: [u8; 32] = Sha256::digest(PIN.as_bytes()).into();
    for needle in [&secret[..], PIN.as_bytes(), &hash[..]] {
        assert!(!on_the_bus(&sent, needle), "(bus): expected no secret or PIN in a command");
        assert!(!sealed.windows(needle.len()).any(|window| window == needle), "(sealed blob)");
    }
}

/// Sets the authorization of the TPM's owner, as `tpm2_changeauth -c owner` does.
fn set_owner_password(swtpm: &Swtpm, password: &[u8]) {
    const HIERARCHY_CHANGE_AUTH: u32 = 0x129;
    let length = u16::try_from(password.len()).unwrap();
    let mut body = Vec::new();
    // TPM_RH_OWNER, then a 9-byte area with the password session and no password.
    body.extend([0x40, 0, 0, 0x01, 0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0]);
    body.extend(length.to_be_bytes());
    body.extend(password);
    // TPM_ST_SESSIONS, the size and the command.
    let mut command = vec![0x80, 0x02];
    command.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    command.extend(HIERARCHY_CHANGE_AUTH.to_be_bytes());
    command.extend(body);
    let answer = swtpm.transport().exchange(&command).unwrap();
    assert_eq!(answer.get(6..10), Some(&[0; 4][..]), "(TPM2_HierarchyChangeAuth): {answer:02x?}");
}

/// Regression: with a password on the TPM's owner, the right PIN was reported as a wrong one.
#[test]
fn an_owner_password_is_not_reported_as_a_wrong_pin() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let scratch = private_scratch("tpm-owner-password");
    // The software TPM takes one connection at a time, so each store goes before the next.
    let sealed = {
        let store = store_over(&swtpm, scratch.path());
        store.create_key(KEY_NAME, Some(PIN)).unwrap();
        store.seal(b"secret", PIN).unwrap()
    };
    set_owner_password(&swtpm, b"owned");

    let store = store_over(&swtpm, scratch.path());
    // TPM_RC_BAD_AUTH of the first session.
    let refused = TpmFailure::ResponseCode { call: "TPM2_CreatePrimary", code: 0x9A2 };
    let signed = store.sign_digest(KEY_NAME, &digest_of(b"data"), Some(PIN)).map(drop);
    assert_eq!(signed, Err(refused.clone()), "(sign with the right PIN)");
    assert_eq!(store.unseal(&sealed, PIN).map(drop), Err(refused.clone()), "(unseal)");
    let text = refused.to_string();
    assert!(
        text.contains("expected a TPM whose owner has no password")
            && text.contains("TPM_RC_BAD_AUTH"),
        "(message): expected the owner's password named | received: {text}"
    );
    assert_eq!(store.open_key(KEY_NAME).map(drop), Err(refused), "(open)");
}

#[test]
fn only_the_commands_that_prove_the_pin_find_it_wrong() {
    for code in [0x98E, 0x9A2] {
        let failure = |call, pin| failure_of(CommandError::Code { call, code }, pin);
        for call in ["TPM2_Sign", "TPM2_Unseal"] {
            assert_eq!(failure(call, true), TpmFailure::WrongPin, "({call} with a PIN)");
            let without = TpmFailure::ResponseCode { call, code };
            assert_eq!(failure(call, false), without, "({call} without a PIN)");
        }
        for call in ["TPM2_CreatePrimary", "TPM2_StartAuthSession", "TPM2_Load"] {
            let expected = TpmFailure::ResponseCode { call, code };
            assert_eq!(failure(call, true), expected, "({call} for a key with a PIN)");
        }
    }
}

#[test]
fn a_secret_sealed_by_one_tpm_does_not_open_in_another() {
    let Some(swtpm) = Swtpm::requested() else { return };
    let other = Swtpm::start();
    let scratch = private_scratch("tpm-seal-other");
    let sealed = store_over(&swtpm, scratch.path()).seal(&[1; 32], PIN).unwrap();

    let opened = store_over(&other, scratch.path()).unseal(&sealed, PIN).map(|_| ());

    assert_eq!(opened, Err(TpmFailure::StorageKeyChanged), "(unseal on another TPM)");
}
