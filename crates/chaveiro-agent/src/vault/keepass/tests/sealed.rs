// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of what an unlocked database keeps sealed between requests, and of when it stops
//! opening: a lock, a new read of the file.

use chaveiro_core::seal::SealError;

use super::*;

/// The fixture every test here unlocks: a recycle bin, a group path, logins and keys.
const FIXTURE: &str = "kdbx4-argon2d-aes.kdbx";

fn unlocked_fixture(label: &str) -> (Scratch, KeePassAccount) {
    let scratch = Scratch::new(label);
    scratch.hold_fixture(FIXTURE);
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    (scratch, account)
}

fn assert_session_ended(what: &str, error: &SealError) {
    assert!(
        matches!(error, SealError::SessionEnded { .. }),
        "({what}): expected SessionEnded | received: {error}"
    );
}

#[test]
fn the_keys_of_a_read_are_sealed_in_its_session_and_a_lock_ends_it() {
    let (_scratch, mut account) = unlocked_fixture("sealed-lock");
    let unlocked = account.unlocked.as_ref().unwrap();
    let session = unlocked._session.id();
    for (what, sealed) in
        [("composite key", &unlocked.key), ("transformed key", &unlocked.copy.transformed)]
    {
        assert_eq!(
            sealed.session_id(),
            session,
            "({what}): expected it sealed in the session of the read"
        );
        assert_eq!(sealed.len(), 32, "({what}): expected 32 bytes sealed");
    }
    let expected = CompositeKey::new(Some(FIXTURE_PASSWORD), None).unwrap();
    assert_eq!(
        unlocked.composite_key().unwrap().expose_digest(),
        expected.expose_digest(),
        "(composite key opened): expected the digest of the password"
    );

    let probe = account.sealing_probe().expect("(unlocked database): expected a probe");
    assert_eq!(probe.session_id(), session);
    account.lock();
    assert_session_ended("value of the read after a lock", &probe.unseal().unwrap_err());
    assert!(account.sealing_probe().is_none(), "(locked database): expected no session");
}

#[test]
fn every_key_of_a_read_stops_opening_once_its_session_ends() {
    let (_scratch, mut account) = unlocked_fixture("sealed-ended");
    let Unlocked { _session, key, canary, copy, entries, editable, file, read_at } =
        account.unlocked.take().unwrap();
    drop(_session);
    assert_session_ended("composite key", &key.unseal().unwrap_err());
    assert_session_ended("transformed key", &copy.transformed.unseal().unwrap_err());

    // What uses them says why, in the session's words.
    let orphaned = Unlocked {
        _session: SealingSession::start().unwrap(),
        key,
        canary,
        copy,
        entries,
        editable,
        file,
        read_at,
    };
    for (what, error) in [
        ("composite key", orphaned.composite_key().map(|_| ()).unwrap_err()),
        ("editor", orphaned.editor().map(|_| ()).unwrap_err()),
    ] {
        assert!(
            error.contains("expected its sealing session"),
            "({what} of an ended session): expected the session named | received: {error}"
        );
    }
}

#[test]
fn a_new_read_of_the_file_seals_in_a_new_session_and_ends_the_old_one() {
    let scratch = Scratch::new("sealed-reread");
    scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    let before = account.sealing_probe().unwrap();

    scratch.hold_fixture("kdbx4-aes-kdf-aes-resaved.kdbx");
    let reread = account.start_sync().unwrap()();
    account.finish_sync(reread).unwrap();

    assert_session_ended("value of the read before", &before.unseal().unwrap_err());
    let after = account.sealing_probe().unwrap();
    assert_ne!(after.session_id(), before.session_id(), "(reread): expected a new session");
    assert_eq!(after.unseal().unwrap().expose(), b"probe");
    // The composite key was sealed again in it, and still makes the same key.
    account.verify_password(FIXTURE_PASSWORD).unwrap();
}

#[test]
fn a_write_opens_an_editor_from_the_file_as_read_and_its_sealed_key() {
    let (_scratch, account) = unlocked_fixture("sealed-editor");
    let unlocked = account.unlocked.as_ref().unwrap();
    let editor = unlocked.editor().unwrap();
    let held = account.items().unwrap().len() + account.trashed_items().unwrap().len();
    assert_eq!(
        editor.entry_uuids().len(),
        held,
        "(editor opened at use): expected the entries that were read"
    );

    // What a write asks before it opens one was kept when the file was read.
    let editable = unlocked.editable.as_ref().unwrap();
    assert!(
        !editable.remove_deletes_for_good,
        "(file with a recycle bin): expected a removal to go to the bin"
    );
    let paths: Vec<String> = editable.groups.iter().map(|group| group.path.join("/")).collect();
    assert!(
        paths.contains(&"Work/Servers".to_owned()),
        "(groups kept): expected Work/Servers | received: {paths:?}"
    );
    assert_eq!(editable.groups, editor.groups(), "(groups kept): expected the editor's");
}

#[test]
fn a_write_and_a_key_change_open_the_file_in_their_job_and_not_under_the_account() {
    use crate::vault::{KeyFileChange, MasterKeyChange, VaultKeyChanging, VaultWrite};

    let (_scratch, mut account) = unlocked_fixture("sealed-open-in-job");
    // Bytes that do not decrypt: a start that opened them would refuse there, holding the
    // account while it decrypts and parses.
    account.unlocked.as_mut().unwrap().copy.bytes = b"not a database".to_vec().into();
    let not_opened = |what: &str, error: String| {
        assert!(
            error.starts_with("(database as read): ") && error.ends_with("; nothing was written"),
            "({what}): expected the job to say the file as read did not open | received: {error}"
        );
    };

    let login = write::a_login("opened in the job");
    let send = account
        .start_write(VaultWrite::CreateLogin(&login))
        .unwrap_or_else(|error| panic!("(start of a write): expected no decryption | {error}"));
    not_opened("write", account.finish_write(send()).unwrap_err().to_string());

    let change = MasterKeyChange {
        current_password: FIXTURE_PASSWORD,
        new_password: Some("another password"),
        key_file: KeyFileChange::Keep,
    };
    let send = account.start_key_change(&change).unwrap_or_else(|error| {
        panic!("(start of a key change): expected no decryption | {error}")
    });
    not_opened("key change", account.finish_key_change(send()).unwrap_err().error.to_string());
    assert!(account.state().is_unlocked(), "(after both failed): expected the vault as it was");
}

#[test]
fn an_unlock_whose_keys_do_not_seal_leaves_the_account_as_it_was() {
    let scratch = Scratch::new("sealed-unlock-refused");
    scratch.hold_fixture(FIXTURE);
    let sealer = FailingSealer::leaked();
    let mut account = scratch.account().with_memory_sealer(sealer);

    sealer.refuse_sessions(true);
    let error = account.unlock(FIXTURE_PASSWORD).unwrap_err().to_string();
    assert!(
        error.contains(FAILING_SEALER) && error.contains("start a session"),
        "(unlock with a sealer that fails): expected the sealer's error | received: {error}"
    );
    // A generation counted would supersede a reload or quick unlock on its way for nothing.
    assert_eq!(account.generation, 0, "(generation after an unlock that did not seal)");
    assert!(matches!(account.state(), VaultState::Locked { .. }));

    sealer.refuse_sessions(false);
    account.unlock(FIXTURE_PASSWORD).unwrap();
    assert_eq!(account.generation, 1, "(generation after the unlock that sealed)");
}

#[test]
fn a_key_change_whose_new_key_does_not_seal_locks_the_vault_and_says_why() {
    use crate::vault::{KeyFileChange, MasterKeyChange, VaultKeyChanging};

    let scratch = Scratch::new("sealed-rekey-refused");
    scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
    let log = scratch.directory.join("agent.log");
    diagnostics::log_to_file(&log).unwrap();
    let sealer = FailingSealer::leaked();
    let mut account = scratch.account().with_memory_sealer(sealer);
    account.unlock(FIXTURE_PASSWORD).unwrap();

    let change = MasterKeyChange {
        current_password: FIXTURE_PASSWORD,
        new_password: Some("another password"),
        key_file: KeyFileChange::Keep,
    };
    let send = account.start_key_change(&change).unwrap();
    let sent = send();
    // The file is saved under the new key; the read of it that follows does not seal.
    sealer.refuse_sessions(true);
    let changed = account.finish_key_change(sent).unwrap();
    assert!(changed.locked, "(key change whose read did not seal): expected the vault locked");
    assert!(!account.state().is_unlocked());

    let logged = fs::read_to_string(&log).unwrap();
    assert!(
        logged.contains("(database under its new master key): expected it sealed as read")
            && logged.contains("start a session"),
        "(log after the key change): expected why the vault locked | received: {logged}"
    );
    sealer.refuse_sessions(false);
    account.unlock("another password").unwrap();
}

#[test]
fn a_sealer_that_fails_while_unlocked_locks_the_vault_and_the_log_says_why() {
    use std::sync::mpsc;

    use crate::vault::{VaultChange, VaultService};

    let scratch = Scratch::new("sealed-sealer-fails");
    scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
    let log = scratch.directory.join("agent.log");
    diagnostics::log_to_file(&log).unwrap();
    let sealer = FailingSealer::leaked();
    let mut account = scratch.account().with_memory_sealer(sealer);
    account.unlock(FIXTURE_PASSWORD).unwrap();
    assert_eq!(account.sealer_failure(), None, "(working sealer): expected no failure");
    let (changed, changes) = mpsc::channel();
    let service = VaultService::new(Box::new(account), changed);
    let label = b"chaveiro test label";
    assert!(service.derived_key(label).is_some(), "(working sealer): expected a derived key");

    // CryptProtectMemory once its key is wiped, an AF_ALG request refused: nothing opens.
    sealer.refuse_operations(true);
    assert!(service.derived_key(label).is_none());
    assert!(
        !service.state().is_unlocked(),
        "(derived key with a failing sealer): expected the vault locked"
    );
    assert!(
        changes.try_iter().any(|change| change == VaultChange::Locked),
        "(derived key with a failing sealer): expected the lock announced"
    );
    let logged = fs::read_to_string(&log).unwrap();
    assert!(
        logged.contains("(memory sealing): expected the unlocked vault's values to open")
            && logged.contains(FAILING_SEALER),
        "(log after the sealer failed): expected why the vault locked | received: {logged}"
    );

    // Unlocked again, a password check that cannot open the key locks it too.
    sealer.refuse_operations(false);
    service.prove_password(FIXTURE_PASSWORD).unwrap();
    assert!(service.state().is_unlocked());
    sealer.refuse_operations(true);
    let error = service.prove_password(FIXTURE_PASSWORD).unwrap_err().to_string();
    assert!(error.contains(FAILING_SEALER), "(password check): expected the sealer's error");
    assert!(
        !service.state().is_unlocked(),
        "(password check with a failing sealer): expected the vault locked"
    );
}

#[test]
fn the_values_of_the_entries_are_sealed_in_the_session_of_the_read_and_kept_out_of_plain() {
    let (_scratch, account) = unlocked_fixture("sealed-values");
    let unlocked = account.unlocked.as_ref().unwrap();
    let session = unlocked._session.id();
    let sealed: Vec<&SealedValue> = unlocked.entries.sealed_values().collect();
    assert!(
        sealed.len() > 10,
        "(sealed values): expected the fixture's secrets | received: {}",
        sealed.len()
    );
    assert!(
        sealed.iter().all(|value| value.session_id() == session),
        "(sealed values): expected every one in the session of the read"
    );
    // The secrets the other tests reveal from this file are nowhere in what stays plain.
    for shape in unlocked.entries.shapes() {
        for field in &shape.fields {
            for secret in ["current-password-3", "first pet: Rex"] {
                assert!(
                    !field.value.expose().contains(secret),
                    "(plain string {} of \"{}\"): expected no secret | received: {secret}",
                    field.key,
                    shape.title().unwrap_or_default()
                );
            }
        }
        assert!(
            shape.attachments.iter().all(|attachment| attachment.data.is_empty()),
            "(attachments of \"{}\"): expected them all sealed",
            shape.title().unwrap_or_default()
        );
    }
    // What the listing shows still reads, and every secret it lists opens.
    let items = account.items().unwrap();
    let login = item_named(&items, "Example login");
    assert_eq!(login.username.as_deref(), Some("alice"));
    assert_eq!(
        revealed(&account, login, SecretField::Password).as_deref(),
        Some("current-password-3")
    );
}

#[test]
fn no_value_of_an_entry_opens_once_the_session_of_its_read_ended() {
    let (_scratch, mut account) = unlocked_fixture("sealed-values-ended");
    let items: Vec<VaultItem> =
        account.items().unwrap().into_iter().chain(account.trashed_items().unwrap()).collect();
    let Unlocked { _session, key, canary, copy, entries, editable, file, read_at } =
        account.unlocked.take().unwrap();
    drop(_session);
    account.unlocked = Some(Unlocked {
        _session: SealingSession::start().unwrap(),
        key,
        canary,
        copy,
        entries,
        editable,
        file,
        read_at,
    });

    let ended = |what: String, error: VaultError| {
        assert!(
            error.to_string().contains("expected its sealing session"),
            "({what}): expected the ended session named | received: {error}"
        );
    };
    let mut tried = 0;
    for item in &items {
        for field in
            item.stored_secrets.iter().filter(|field| **field != SecretField::SshPrivateKey)
        {
            let error = account.reveal(&item.id, *field, 1_700_000_000).unwrap_err();
            ended(format!("{} {field:?}", item.name), error);
            tried += 1;
        }
        if item.public_key.is_some() {
            ended(
                format!("{} private key", item.name),
                account.ssh_private_key(&item.id).unwrap_err(),
            );
            tried += 1;
        }
    }
    assert!(tried > 5, "(values tried): expected the fixture's secrets | received: {tried}");
    let login = item_named(&items, "Example login");
    ended("editable login".to_owned(), account.editable_item(&login.id).unwrap_err());
    // The listing holds no secret, and still lists.
    assert_eq!(
        account.items().unwrap().len(),
        items.len() - account.trashed_items().unwrap().len()
    );
}

#[test]
fn a_sealed_database_key_of_another_length_is_refused() {
    let session = SealingSession::start().unwrap();
    let short = session.seal(&[7; 16]).unwrap();
    assert_eq!(
        with_opened_key(&short, |_| ()).unwrap_err(),
        "(sealed database key): expected 32 bytes | received: 16"
    );
    let right = session.seal(&[7; 32]).unwrap();
    assert_eq!(with_opened_key(&right, |key| *key).unwrap(), [7; 32]);
}
