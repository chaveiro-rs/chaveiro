// SPDX-License-Identifier: GPL-3.0-or-later

//! A vault whose source is only read, as a KeePass database is for an agent that does not
//! write to it: the window offers no login, sync, write or quick unlock for it, and the model
//! does nothing when asked for one. A database the agent does write to offers writes and
//! still no login.

use chaveiro_proto::{VaultKind, VaultSupport, VaultWarning};

use super::*;

/// A model that polled the fixture `name` and received its items.
fn database_model(name: &str) -> (AppModel, SharedFakeClipboard, Instant) {
    let (mut model, clipboard, now) = new_model();
    let daemon = fixture(name);
    let effects = beside_quick_unlock(model.apply(poll_once(&daemon), now));
    if effects.contains(&Effect::Run(Job::FetchItems)) {
        let items = daemon.call(&Request::VaultItems { search: None, prompt: true });
        model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    }
    (model, clipboard, now)
}

#[test]
fn an_unlocked_database_the_agent_writes_offers_writes_and_still_no_login_or_sync() {
    let (mut model, _, now) = database_model("keepass");
    let view = model.view(now);
    assert_eq!(view.vault.screen, VaultScreen::Unlocked);
    assert_eq!(
        (
            view.vault.writes.offered,
            view.vault.writes.can_create,
            view.vault.trash_offered,
            view.keys.create_offered,
            view.vault.sync_offered,
        ),
        (true, true, true, true, false),
        "(unlocked database the agent writes): expected the New menu, trash and new key offered \
         and no sync | received: {:?}",
        view.vault.writes
    );
    select_named(&mut model, "intranet");
    let view = model.view(now);
    assert!(
        view.vault.writes.blocked.is_empty(),
        "(login of a database the agent writes): expected no reason line | received: {:?}",
        view.vault.writes.blocked
    );
    assert_eq!(
        view.vault.writes.can_create_kinds,
        ItemKind::ALL.map(|_| true),
        "(unlocked database the agent writes): expected a note, a card and an identity offered"
    );
    // A login has no place on a file.
    assert!(model.login("").is_empty(), "(database): expected no login to start");
    assert!(model.sync().is_empty(), "(database): expected no sync to start");
    model.open_new_login();
    assert!(
        model.view(now).vault.editor.is_some(),
        "(database the agent writes): expected the New login form to open"
    );
}

/// An agent that writes to the database but lists no `vault-database-cards` refuses cards
/// and identities there: the window offers a note alone.
#[test]
fn a_database_offers_no_card_or_identity_to_an_agent_that_does_not_write_them_there() {
    let daemon = fixture("keepass");
    let (mut model, _, now) = database_model("keepass");
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != capability::DATABASE_CARDS);
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    assert_eq!(
        model.view(now).vault.writes.can_create_kinds,
        ItemKind::ALL.map(|kind| kind == ItemKind::Note),
        "(database, older agent): expected a note offered, and no card or identity"
    );
}

/// An SSH key entry of a database opens the SSH key form, whose save sends the key's own
/// edit, to an agent that lists it.
#[test]
fn an_ssh_key_entry_of_a_database_opens_its_form_and_saves_by_its_own_request() {
    let daemon = fixture("keepass");
    let (mut model, _, now) = database_model("keepass");
    select_named(&mut model, "deploy");
    let view = model.view(now);
    assert!(
        view.vault.writes.can_edit && view.vault.writes.blocked.is_empty(),
        "(SSH key entry of a database): expected Edit usable | received: {:?}",
        view.vault.writes
    );
    model.open_edit();
    let form = model.view(now).vault.item_editor.expect("(edit): expected the item form");
    assert_eq!((form.kind, form.editing), (ItemKind::SshKey, true));
    assert!(!form.favorite_shown && !form.custom_shown);
    let gate = form.fields.iter().position(|field| field.key == "gate").unwrap();
    model.edit_item(ItemEdit::Choose(gate, 1));
    let effects = model.save_form();
    let Job::WriteItem { what, .. } = the_job(&effects) else {
        panic!("(save): expected a write | received: {effects:?}");
    };
    let request = what.request();
    let Request::VaultEditSshKey { changes, .. } = &request else {
        panic!("(SSH key edit): expected vault-edit-ssh-key | received: {:?}", request.name());
    };
    assert_eq!(changes.policy.gate.as_deref(), Some("none"));
    assert!(daemon.call(&request).is_ok(), "(fixture): expected the edit taken");

    // An agent older than the SSH key edit offers no form for the entry.
    let (mut older, _, now) = database_model("keepass");
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != "vault-edit-ssh-key");
    }
    older.apply(Event::Polled { status, keys, items: None }, now);
    select_named(&mut older, "deploy");
    assert!(!older.view(now).vault.writes.can_edit, "(older agent): expected Edit unusable");
}

/// An account's SSH key item stays unedited, with the account's refusal, which names the
/// kinds it edits.
#[test]
fn an_accounts_ssh_key_item_is_blocked_with_the_refusal_of_its_type() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "deploy");
    let view = model.view(now);
    assert!(
        !view.vault.writes.can_edit && view.vault.writes.blocked.contains("a type 5 item"),
        "(account's SSH key): expected the type refusal | received: {:?}",
        view.vault.writes
    );
}

#[test]
fn an_unlocked_database_an_older_agent_reads_offers_no_write_sync_login_or_quick_unlock() {
    let (mut model, _, now) = database_model("keepass-read-only");
    let view = model.view(now);
    assert_eq!(view.vault.screen, VaultScreen::Unlocked);
    assert_eq!(
        (
            view.vault.writes.offered,
            view.vault.sync_offered,
            view.vault.trash_offered,
            view.keys.create_offered,
            view.vault.quick_unlock.shown,
        ),
        (false, false, false, false, false),
        "(unlocked database): expected writes, sync, trash, new key and quick unlock absent"
    );
    assert!(
        !view.vault.writes.can_create
            && view.vault.writes.can_create_kinds == [false; 3]
            && view.vault.writes.blocked.is_empty(),
        "(unlocked database): expected no New menu and no reason line | received: {:?}",
        view.vault.writes
    );
    assert!(
        view.vault.folder_choices.iter().all(|choice| choice != "Trash"),
        "(unlocked database): expected no Trash among the folders | received: {:?}",
        view.vault.folder_choices
    );
    assert!(
        view.footer.problems.is_empty(),
        "(unlocked database): expected nothing wrong in the footer | received: {:?}",
        view.footer.problems
    );
    assert_eq!(
        (view.footer.vault.text.as_str(), view.footer.vault.detail.as_str()),
        ("Vault unlocked", "KeePass · work.kdbx")
    );

    // What the controls and keys call does nothing, and sends nothing.
    let effects = [
        model.sync(),
        model.login(""),
        model.show_trash(true),
        model.restore_selected(),
        model.trash_selected(),
        model.switch_quick_unlock(),
    ];
    assert!(
        effects.iter().all(Vec::is_empty),
        "(database): expected no effect from sync, login, trash, restore or quick unlock | \
         received: {effects:?}"
    );
    model.open_new_login();
    model.open_new_item(ItemKind::Note);
    model.open_edit();
    model.open_key_creator();
    let view = model.view(now);
    assert!(
        view.vault.editor.is_none()
            && view.vault.item_editor.is_none()
            && view.keys.creator.is_none()
            && !view.vault.trash_shown,
        "(database): expected no form, no key form and no trash opened"
    );
}

#[test]
fn a_database_lists_its_items_and_keys_and_gives_a_field_up() {
    let (mut model, clipboard, now) = database_model("keepass");
    assert_eq!(model.keys().len(), 2, "(database): expected the two keys of the file");
    assert_eq!(model.view(now).vault.item_count, 5);
    select_named(&mut model, "intranet");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "kp-intranet-Zr4!mQ8w",
        None,
        Duration::ZERO,
        now,
    );
    assert_eq!(
        (clipboard.text().as_deref(), clipboard.sensitive()),
        (Some("kp-intranet-Zr4!mQ8w"), true),
        "(copy of the password): expected it on the clipboard, marked secret"
    );
    let view = model.view(now);
    let detail = view.vault.detail.expect("an item is selected");
    assert!(
        detail.fields.iter().any(|field| field.name == "totp"),
        "(Intranet): expected a one-time code field | received: {:?}",
        detail.fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn a_locked_database_names_its_file_and_asks_for_the_master_password_as_the_agent_does() {
    let (model, _, now) = database_model("keepass-locked");
    let vault = model.view(now).vault;
    assert_eq!(vault.screen, VaultScreen::Locked);
    assert_eq!(vault.source, "KeePass database ~/work.kdbx");
    assert!(
        vault.explanation.contains("the master password"),
        "(locked database): expected the password named as the agent's dialog names it | \
         received: {:?}",
        vault.explanation
    );
    assert_eq!(model.view(now).footer.vault.detail, "KeePass · work.kdbx");
}

#[test]
fn a_database_that_cannot_be_read_is_unavailable_with_its_reason_and_has_no_login() {
    let (mut model, _, now) = database_model("keepass-missing");
    let view = model.view(now);
    assert_eq!(view.vault.screen, VaultScreen::Unavailable);
    assert_eq!(view.vault.heading, "The database is unavailable");
    assert!(
        view.vault.explanation.starts_with("The file does not exist."),
        "(missing database): expected the daemon's reason first | received: {:?}",
        view.vault.explanation
    );
    assert_eq!(view.footer.vault.text, "Vault unavailable");
    assert_eq!(model.tray_view().status, "Vault unavailable");
    assert!(model.login("").is_empty(), "(missing database): expected no login to start");
    assert!(model.unlock().is_empty(), "(missing database): expected no unlock to start");
}

#[test]
fn a_database_shows_its_key_derivation_warnings_and_why_a_change_was_not_read() {
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&fixture("keepass")) else {
        panic!("expected a poll")
    };
    let weak = VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() };
    if let Some(vault) = &mut status.vault {
        vault.warnings = vec![
            weak.clone(),
            VaultWarning::KdfWeakened { before: "Argon2id".into(), now: "AES-KDF".into() },
        ];
        // There is no login to renew here, whatever a daemon sends; what it says of the
        // file's latest change is shown.
        vault.login_required = true;
        vault.sync_problem = Some("(database ~/work.kdbx): expected the key in memory".into());
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    let view = model.view(now);
    let problems = view.footer.problems;
    assert_eq!(
        problems.len(),
        3,
        "(database with two warnings and a failed reload): expected the three shown | \
         received: {problems:?}"
    );
    assert_eq!(
        problems[0],
        ("sync".to_owned(), "(database ~/work.kdbx): expected the key in memory".to_owned())
    );
    assert!(
        problems[1].1.starts_with(&sentence(&weak)[..20]),
        "(first warning): expected the weak settings named | received: {:?}",
        problems[1]
    );
    assert_eq!(
        (view.footer.vault.text.as_str(), view.footer.vault.detail.as_str()),
        ("Vault unlocked", "reload failed")
    );
}

#[test]
fn an_older_daemon_that_says_nothing_of_its_source_is_an_account_that_offers_everything() {
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&fixture("vault")) else {
        panic!("expected a poll")
    };
    if let Some(vault) = &mut status.vault {
        // What an older daemon's status deserializes to: the defaults.
        vault.kind = VaultKind::default();
        vault.supports = VaultSupport::default();
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    let view = model.view(now);
    assert!(
        view.vault.writes.offered && view.vault.sync_offered && view.keys.create_offered,
        "(daemon without kind): expected writes, sync and new key offered"
    );
}
