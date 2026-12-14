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

/// The secrets of [`every_kind_of_entry`], by the entry that holds them.
const LOGIN_SECRETS: [&str; 4] =
    ["login-password-7q", "login-notes-7q", "hidden-field-7q", "JBSWY3DPEHPK3PXP"];
/// A login's custom field shown as text: sealed while held, like the others.
const TEXT_FIELD_SECRET: &str = "text-field-7q";
const CARD_SECRETS: [&str; 2] = ["4111111111111111", "card-code-7q"];
const IDENTITY_SECRETS: [&str; 3] = ["078-05-1120", "X12345678Q", "D-1234-5678-90"];
const KEY_ENTRY_SECRET: &str = "key-entry-token-7q";

/// An unlocked database with a login, a card, an identity and an SSH key entry, each with
/// the secrets its kind holds.
fn every_kind_of_entry(label: &str) -> (Scratch, KeePassAccount) {
    let scratch = Scratch::new(label);
    let mut writer = Kdbx4Writer::new();
    let mut login = TestEntry::login(1, "site", "ana", LOGIN_SECRETS[0]);
    login.fields.extend([
        field("Notes", LOGIN_SECRETS[1], false),
        field("Recovery", LOGIN_SECRETS[2], true),
        field("otp", &format!("otpauth://totp/x?secret={}", LOGIN_SECRETS[3]), true),
        field("PIN", TEXT_FIELD_SECRET, false),
    ]);
    let mut card = TestEntry::login(2, "visa", "", "");
    card.fields.extend([
        field("chaveiro.type", "card", false),
        field("Brand", "Visa", false),
        field("Card number", CARD_SECRETS[0], true),
        field("Security code", CARD_SECRETS[1], true),
    ]);
    let mut identity = TestEntry::login(3, "papers", "ana", "");
    identity.fields.extend([
        field("chaveiro.type", "identity", false),
        field("First name", "Ana", false),
        field("Social security number", IDENTITY_SECRETS[0], true),
        field("Passport number", IDENTITY_SECRETS[1], true),
        field("License number", IDENTITY_SECRETS[2], true),
    ]);
    let key = ssh_entry(
        &mut writer,
        4,
        "deploy key",
        KEY_PASSPHRASE,
        &ssh_fixture("id_ed25519"),
        vec![field("chaveiro.gate", "none", false), field("Deploy token", KEY_ENTRY_SECRET, true)],
    );
    scratch.hold_bytes(&written_database(&writer, vec![login, card, identity, key]));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    (scratch, account)
}

/// Every secret [`every_kind_of_entry`] holds, the private key's text included.
fn every_secret() -> Vec<String> {
    let private_key = ssh_fixture("id_ed25519");
    // A line of the key's body: the armour lines are the same in every key.
    let key_body = private_key.lines().nth(2).unwrap().to_owned();
    LOGIN_SECRETS
        .into_iter()
        .chain([TEXT_FIELD_SECRET, KEY_ENTRY_SECRET, KEY_PASSPHRASE])
        .chain(CARD_SECRETS)
        .chain(IDENTITY_SECRETS)
        .map(str::to_owned)
        .chain([key_body])
        .collect()
}

#[test]
fn what_a_read_works_out_and_keeps_in_plain_holds_no_secret_of_any_kind_of_entry() {
    let (_scratch, account) = every_kind_of_entry("sealed-worked-out");
    let unlocked = account.unlocked.as_ref().unwrap();
    let items = account.items().unwrap();
    for (name, item_type) in [
        ("site", ItemType::Login),
        ("visa", ItemType::Card),
        ("papers", ItemType::Identity),
        ("deploy key", ItemType::SshKey),
    ] {
        let item = item_named(&items, name);
        assert_eq!(item.item_type, item_type, "(entry {name:?}): expected a {item_type:?}");
    }
    let shapes: Vec<String> = unlocked
        .entries
        .shapes()
        .flat_map(|shape| shape.fields.iter().map(|field| field.value.expose().to_owned()))
        .collect();
    let kept = [
        ("listing, keys and notes", unlocked.entries.worked_out()),
        ("what a write plans against", format!("{:?}", unlocked.editable)),
        ("plain strings", shapes.join("\n")),
    ];
    for secret in every_secret() {
        for (what, text) in &kept {
            assert!(
                !text.contains(&secret),
                "({what}): expected no secret | received: {secret} in\n{text}"
            );
        }
    }
    // The card's last four digits are listed by design, and only those.
    assert_eq!(item_named(&items, "visa").subtitle.as_deref(), Some("Visa, *1111"));
}

#[test]
fn opening_an_entry_for_an_edit_leaves_no_unwiped_copy_of_its_secrets() {
    use crate::test_support::freed_memory::unwiped_copies_freed;
    use crate::vault::VaultWriting;

    let (_scratch, account) = every_kind_of_entry("sealed-edit-wiped");
    let items = account.items().unwrap();
    let cases: [(&str, &[&str]); 4] = [
        ("site", &LOGIN_SECRETS),
        ("visa", &CARD_SECRETS),
        ("papers", &IDENTITY_SECRETS),
        ("deploy key", &[KEY_ENTRY_SECRET, KEY_PASSPHRASE]),
    ];
    for (name, secrets) in cases {
        let id = &item_named(&items, name).id;
        for secret in secrets {
            let freed = unwiped_copies_freed(secret.as_bytes(), || {
                drop(account.editable_item(id).unwrap());
            });
            assert_eq!(
                freed, 0,
                "(edit of {name:?}): expected no freed copy of {secret} that was not wiped | \
                 received: {freed}"
            );
        }
    }
    // A custom field shown as text is the exception: the item model holds its value as a
    // plain string, so the copy an edit makes of it is not wiped, as security.md says.
    let site = &item_named(&items, "site").id;
    let text_field = unwiped_copies_freed(TEXT_FIELD_SECRET.as_bytes(), || {
        drop(account.editable_item(site).unwrap());
    });
    assert!(
        text_field > 0,
        "(edit of a text custom field): expected its unwiped copy, which security.md \
         describes | received: none; the copy is wiped now, so say so there"
    );
}

#[test]
fn a_reveal_or_a_signature_whose_entry_does_not_open_locks_the_vault() {
    use std::sync::mpsc;

    use crate::vault::VaultService;

    let (_scratch, account) = every_kind_of_entry("sealed-entry-sealer-fails");
    let sealer = FailingSealer::leaked();
    let mut account = account.with_memory_sealer(sealer);
    account.lock();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    let (changed, _changes) = mpsc::channel();
    let service = VaultService::new(Box::new(account), changed);
    let items = service.items().unwrap();
    let card = item_named(&items, "visa").id.clone();
    let key = item_named(&items, "deploy key");
    let (key_id, key_blob) = (key.id.clone(), blob_of(key.public_key.as_deref().unwrap()));
    assert!(
        service.reveal(&card, SecretField::CardNumber, 0).unwrap().is_some(),
        "(card number with a working sealer): expected it revealed"
    );

    sealer.refuse_operations(true);
    let error = service.reveal(&card, SecretField::CardNumber, 0).unwrap_err().to_string();
    assert!(error.contains(FAILING_SEALER), "(reveal): expected the sealer's error | {error}");
    assert!(
        !service.state().is_unlocked(),
        "(reveal with a failing sealer): expected the vault locked"
    );

    sealer.refuse_operations(false);
    service.prove_password(WRITTEN_PASSWORD).unwrap();
    assert!(service.private_key(&key_id, &key_blob).is_ok(), "(working sealer): expected a key");
    sealer.refuse_operations(true);
    let error = service.private_key(&key_id, &key_blob).unwrap_err();
    assert!(
        !service.state().is_unlocked(),
        "(signature with a failing sealer): expected the vault locked | error: {error:?}"
    );
}
