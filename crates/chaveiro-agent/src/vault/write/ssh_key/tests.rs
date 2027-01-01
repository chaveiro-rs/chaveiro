// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Arc;

use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_proto::{Request, Response};
use chaveiro_ssh::key::PublicKeyInfo;
use chaveiro_vault::model::{ItemType, NoteItem};

use super::*;
use crate::test_support::DialogAnswer;
use crate::vault::tests::{FakeVaultAccount, login_item};
use crate::vault::write::Changes;
use crate::vault::write::checks::check_changes;
use crate::vault::write::content::apply_ssh_key_changes;
use crate::vault::write::tests::{
    Running, named, names, refused, summary, unlocked_account, written,
};
use crate::vault::{SyncError, VaultItem};

/// An SSH key item's details: a policy carried in three fields, one of them under a
/// name the reader matches loosely, beside a field of the user's.
fn ssh_key_details() -> NoteItem {
    NoteItem {
        name: "deploy".into(),
        notes: None,
        fields: vec![
            CustomField::text("server", "build-01"),
            CustomField::text(" Chaveiro.Gate ", "master"),
            CustomField::hidden("chaveiro.retain", Zeroizing::new("8h".to_owned())),
            CustomField::text("chaveiro.prompt", "gui-only"),
        ],
        favorite: true,
        folder_id: None,
    }
}

fn policy_of(gate: Option<&str>, origins: Option<&[&str]>) -> VaultSshKeyPolicy {
    VaultSshKeyPolicy {
        gate: gate.map(str::to_owned),
        origins: origins.map(names),
        ..VaultSshKeyPolicy::default()
    }
}

#[test]
fn an_ssh_key_policy_change_rewrites_its_own_fields_and_keeps_every_other() {
    let changes = VaultSshKeyChanges {
        name: Some("deploy prod".into()),
        notes: Some(SecretText::new("rotated".into())),
        policy: policy_of(Some("confirm"), Some(&["local"])),
        reset_policy: names(&["prompt"]),
        ..VaultSshKeyChanges::default()
    };
    let edited = apply_ssh_key_changes(ssh_key_details(), &changes).unwrap();
    assert_eq!(edited.name, "deploy prod");
    assert_eq!(edited.notes.as_deref().map(String::as_str), Some("rotated"));
    assert!(edited.favorite, "(favorite): expected it kept");
    assert_eq!(
        edited.fields,
        [
            CustomField::text("server", "build-01"),
            // The field's own name stays: only its value changes.
            CustomField::text(" Chaveiro.Gate ", "confirm"),
            // Untouched, kind included.
            CustomField::hidden("chaveiro.retain", Zeroizing::new("8h".to_owned())),
            CustomField::text("chaveiro.origins", "local"),
        ],
        "(fields): expected the gate rewritten in place, prompt gone, origins added"
    );
    // A duplicate of a set setting goes, so the item carries the one value asked for.
    let mut twice = ssh_key_details();
    twice.fields.push(CustomField::text("chaveiro.gate", "none"));
    let only_gate =
        VaultSshKeyChanges { policy: policy_of(Some("confirm"), None), ..changes.clone() };
    let fields = with_policy_changes(twice.fields, &only_gate);
    let gates: Vec<_> = fields.iter().filter(|field| is_policy_field(field, "gate")).collect();
    assert_eq!(gates, [&CustomField::text(" Chaveiro.Gate ", "confirm")]);
    // A checkbox that carries burst stays a checkbox.
    let burst = vec![CustomField::boolean("chaveiro.burst", true)];
    let off = VaultSshKeyChanges {
        policy: VaultSshKeyPolicy { burst: Some(false), ..VaultSshKeyPolicy::default() },
        ..VaultSshKeyChanges::default()
    };
    assert_eq!(with_policy_changes(burst, &off), [CustomField::boolean("chaveiro.burst", false)]);
}

#[test]
fn policy_pairs_read_every_field_that_holds_a_value_and_policy_fields_match_loosely() {
    let mut fields = ssh_key_details().fields;
    fields.push(CustomField::boolean("chaveiro.burst", false));
    fields.push(CustomField {
        name: Some("chaveiro.origins".into()),
        value: CustomValue::Linked(Some(100)),
    });
    let pairs: Vec<(String, String)> = policy_pairs(&fields);
    assert_eq!(
        pairs,
        [
            ("server".to_owned(), "build-01".to_owned()),
            (" Chaveiro.Gate ".to_owned(), "master".to_owned()),
            ("chaveiro.retain".to_owned(), "8h".to_owned()),
            ("chaveiro.prompt".to_owned(), "gui-only".to_owned()),
            ("chaveiro.burst".to_owned(), "false".to_owned()),
        ]
    );
    assert!(is_policy_field(&fields[1], "gate") && !is_policy_field(&fields[0], "gate"));
    assert!(!is_policy_field(&fields[5], "origins"), "(linked field): expected no match");
}

#[test]
fn an_ssh_key_policy_edit_is_checked_before_the_dialog() {
    let mut found = login_item("key-1", "deploy");
    found.item_type = ItemType::SshKey;
    found.custom_fields =
        vec![summary("chaveiro.gate", FieldKind::Text), summary("server", FieldKind::Text)];
    let refusal = |changes: VaultSshKeyChanges| {
        check_changes(&found, Changes::SshKey(&changes))
            .map_err(|refusal| (refusal.reason, refusal.error.message))
    };
    let reset = |settings: &[&str]| VaultSshKeyChanges {
        reset_policy: names(settings),
        ..VaultSshKeyChanges::default()
    };
    assert_eq!(refusal(reset(&["gate"])), Ok(()));
    assert_eq!(refusal(reset(&["GATE"])), Ok(()), "(reset by name): expected any case");
    let (reason, message) = refusal(reset(&["retain"])).unwrap_err();
    assert_eq!(reason, "unknown-field");
    assert!(message.contains("which no chaveiro.retain field holds"), "{message}");
    let (reason, message) = refusal(reset(&["colour"])).unwrap_err();
    assert_eq!(reason, "invalid-policy");
    assert!(message.ends_with("received: \"colour\""), "{message}");
    let both = VaultSshKeyChanges { policy: policy_of(Some("none"), None), ..reset(&["gate"]) };
    assert_eq!(refusal(both).unwrap_err().0, "invalid-policy");
    let typo = VaultSshKeyChanges {
        policy: policy_of(Some("mastr"), None),
        ..VaultSshKeyChanges::default()
    };
    let (reason, message) = refusal(typo).unwrap_err();
    assert_eq!(reason, "invalid-policy");
    assert!(message.ends_with("nothing was saved"), "{message}");
    assert_eq!(refusal(VaultSshKeyChanges::default()).unwrap_err().0, "nothing-to-change");
}

#[test]
fn the_dialog_of_an_ssh_key_edit_words_each_policy_change_as_a_policy_edit_does() {
    let current = EditableItem::SshKey(ssh_key_details());
    let changes = VaultSshKeyChanges {
        policy: policy_of(Some("none"), None),
        reset_policy: names(&["retain"]),
        notes: Some(SecretText::new("rotated".into())),
        ..VaultSshKeyChanges::default()
    };
    let mut shown = Vec::new();
    ssh_key_edit_changes(&mut shown, &changes, Some(&current));
    let policy = |setting: &str, from: &str, to: &str, loosens: bool| prompt::LoginChange::Policy {
        setting: setting.into(),
        from: from.into(),
        to: to.into(),
        loosens,
    };
    // The effective policy before and after, as the agent reads it from the fields: a
    // master gate keeps nothing unlocked, so with it gone retain reads as the field
    // says and the reset one as the default.
    let pairs = |fields: &[(&str, &str)]| -> Vec<(String, String)> {
        fields.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
    };
    let before = ssh_key_policy(&pairs(&[
        ("chaveiro.gate", "master"),
        ("chaveiro.retain", "8h"),
        ("chaveiro.prompt", "gui-only"),
    ]))
    .0;
    let after =
        ssh_key_policy(&pairs(&[("chaveiro.gate", "none"), ("chaveiro.prompt", "gui-only")])).0;
    let mut expected: Vec<prompt::LoginChange> = policy_changes(&before, &after)
        .into_iter()
        .map(|change| policy(change.setting.as_str(), &change.from, &change.to, change.loosens))
        .collect();
    assert_eq!(expected[0], policy("gate", "master", "none", true));
    expected.push(named("notes"));
    assert_eq!(shown, expected);
    // A value the item already carries changes nothing, and the dialog still says
    // the policy is written.
    let same = VaultSshKeyChanges {
        policy: policy_of(Some("master"), None),
        ..VaultSshKeyChanges::default()
    };
    let mut shown = Vec::new();
    ssh_key_edit_changes(&mut shown, &same, Some(&current));
    assert_eq!(shown, [named("policy")]);
    assert!(matches!(
        Changes::SshKey(&same).dialog(None, Some(&current)),
        prompt::Action::SaveItem { kind: prompt::ItemKind::SshKey, new: false, .. }
    ));
}

#[test]
fn an_ssh_key_without_its_key_is_never_created() {
    let error = EditableItem::SshKey(ssh_key_details()).create().map(drop).unwrap_err();
    assert!(error.to_string().contains("ssh new"), "(create): received: {error}");
}

fn new_ssh_key(name: &str, material: SshKeyMaterial) -> Request {
    Request::VaultCreateSshKey {
        key: VaultNewSshKey {
            name: name.into(),
            material,
            notes: None,
            favorite: false,
            policy: VaultSshKeyPolicy {
                gate: Some("none".into()),
                origins: Some(vec!["local".into(), "wsl".into()]),
                ..VaultSshKeyPolicy::default()
            },
            folder: None,
        },
    }
}

/// [`new_ssh_key`] asking for `folder`.
fn new_ssh_key_in(name: &str, material: SshKeyMaterial, folder: &str) -> Request {
    let Request::VaultCreateSshKey { key } = new_ssh_key(name, material) else {
        unreachable!("(new_ssh_key): expected a vault-create-ssh-key request");
    };
    Request::VaultCreateSshKey { key: VaultNewSshKey { folder: Some(folder.into()), ..key } }
}

fn generate_ed25519() -> SshKeyMaterial {
    SshKeyMaterial::Generate { algorithm: "ed25519".into() }
}

fn import(fixture_name: &str) -> SshKeyMaterial {
    SshKeyMaterial::Import {
        private_key: SecretText::new(crate::vault::tests::fixture(fixture_name)),
    }
}

fn created(response: Response) -> VaultSshKeyCreated {
    match response {
        Response::VaultSshKeyCreated(created) => created,
        other => panic!("(response): expected vault-ssh-key-created | received: {other:?}"),
    }
}

/// The policy the agent serves `name` with, when it serves it.
fn served_policy(running: &Running, name: &str) -> Option<KeyPolicy> {
    let statuses = running.daemon.state().agent.statuses();
    statuses.into_iter().find(|key| key.name == name).map(|key| key.policy)
}

#[test]
fn a_generated_key_is_made_after_the_approval_saved_and_served_with_its_policy() {
    let running = Running::start("ssh-new", "", unlocked_account(), &[DialogAnswer::Approve]);

    let created = created(running.call(&new_ssh_key("laptop", generate_ed25519())));

    let shown = running.dialog.shown();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].subject, prompt::Subject::VaultItem { item: "laptop".into() });
    let prompt::Action::SaveSshKey { algorithm, fingerprint, policy, folder } = &shown[0].action
    else {
        panic!("(dialog): expected a new SSH key | received: {:?}", shown[0].action);
    };
    assert_eq!((algorithm.as_str(), fingerprint), ("ED25519", &None));
    // No folder asked for: none shown and none written.
    assert_eq!(folder, &None, "(dialog folder of a key asked for none)");
    assert_eq!(running.server.written_ssh_key(&created.item_id).unwrap().folder_id, None);
    // Every setting, defaults included; the two the request loosens are marked.
    let shown_policy: Vec<(&str, &str, bool)> = policy
        .iter()
        .map(|setting| (setting.setting.as_str(), setting.value.as_str(), setting.caution))
        .collect();
    let default = KeyPolicy::vault_default();
    let retain = default.retain.to_string();
    let max_retain = default.max_retain.to_string();
    let prompt_mode = default.prompt.to_string();
    let burst = default.burst.to_string();
    let relock_on = format!(
        "[{}]",
        default.relock_on.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    );
    assert_eq!(
        shown_policy,
        [
            ("gate", "none", true),
            ("retain", retain.as_str(), false),
            ("max_retain", max_retain.as_str(), false),
            ("relock_on", relock_on.as_str(), false),
            ("origins", "[local, wsl]", true),
            ("prompt", prompt_mode.as_str(), false),
            ("burst", burst.as_str(), false),
            ("sign_session", "off", false),
        ]
    );
    assert!(created.served && created.not_served.is_none(), "received: {created:?}");
    let sent = running.server.written_ssh_key(&created.item_id).unwrap();
    assert!(sent.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert_eq!(
        (sent.public_key.as_str(), sent.fingerprint.as_str()),
        (created.public_key.as_str(), created.fingerprint.as_str())
    );
    assert_eq!(
        sent.fields,
        [
            CustomField::text("chaveiro.gate", "none"),
            CustomField::text("chaveiro.origins", "local,wsl")
        ]
    );
    assert!(created.public_key.starts_with("ssh-ed25519 ") && created.algorithm == "ED25519");
    // Served at once, under the item's policy.
    let served = served_policy(&running, "laptop").unwrap_or_else(|| {
        panic!("(served keys): expected laptop | received: {:?}", running.served_keys())
    });
    assert_eq!(served.gate, Gate::None);
    assert_eq!(
        served.origins,
        [chaveiro_core::policy::OriginRule::Local, chaveiro_core::policy::OriginRule::Wsl]
    );
    let audit = running.writes_audited();
    assert_eq!(audit.len(), 1, "received: {audit:?}");
    let purpose = format!(r#""purpose":"create ssh-key {}""#, created.fingerprint);
    for part in [r#""outcome":"allowed""#, r#""subject":"laptop""#, purpose.as_str()] {
        assert!(audit[0].contains(part), "(audit): expected {part} | received: {}", audit[0]);
    }
    assert!(!audit[0].contains("PRIVATE"), "(audit): expected no key | {}", audit[0]);
}

#[test]
fn a_new_key_in_a_folder_shows_the_folder_and_is_saved_in_it() {
    let running = Running::start(
        "ssh-new-folder",
        "",
        unlocked_account().with_folders(&["Servers"]),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );

    let created = created(running.call(&new_ssh_key_in("laptop", generate_ed25519(), "Servers")));

    let shown = running.dialog.shown();
    let prompt::Action::SaveSshKey { folder, .. } = &shown[0].action else {
        panic!("(dialog): expected a new SSH key | received: {:?}", shown[0].action);
    };
    assert_eq!(folder.as_deref(), Some("Servers"), "(dialog folder)");
    let sent = running.server.written_ssh_key(&created.item_id).unwrap();
    assert_eq!(sent.folder_id.as_deref(), Some("Servers"), "(written key folder id)");

    // An empty folder is none, as for the other kinds.
    let unfiled = created_in_no_folder(
        &running,
        new_ssh_key_in("desk", import("id_ed25519_plain_second"), ""),
    );
    assert_eq!(unfiled.0, None, "(dialog folder of a key asked for an empty one)");
    assert_eq!(unfiled.1, None, "(written folder id of a key asked for an empty one)");
}

/// What a request for a new key shows and writes as its folder: the dialog's and the
/// item's `folder_id`.
fn created_in_no_folder(running: &Running, request: Request) -> (Option<String>, Option<String>) {
    let created = created(running.call(&request));
    let shown = running.dialog.shown();
    let prompt::Action::SaveSshKey { folder, .. } = &shown.last().unwrap().action else {
        panic!("(dialog): expected a new SSH key");
    };
    let written = running.server.written_ssh_key(&created.item_id).unwrap();
    (folder.clone(), written.folder_id)
}

/// #385: the first of two folders of one name is no answer, for a generated key
/// (`ssh new --folder`) and an imported one (`ssh import --folder`) alike.
#[test]
fn a_new_key_in_a_folder_two_folders_have_is_refused_before_the_dialog() {
    let running = Running::start(
        "ssh-new-folder-twice",
        "",
        unlocked_account().with_folder_ids(&[("folder-1", "Servers"), ("folder-2", "Servers")]),
        &[DialogAnswer::Approve],
    );

    for (what, material) in
        [("ssh new", generate_ed25519()), ("ssh import", import("id_ed25519_plain_second"))]
    {
        let error = refused(
            running.call(&new_ssh_key_in("laptop", material, "Servers")),
            ErrorCode::Failed,
            "ambiguous-folder",
        );
        assert!(
            error.message.contains(
                "(folder \"Servers\"): expected a name that one folder has | received: \
                 2 folders with it"
            ),
            "({what} --folder): expected the folder and the count | received: {error:?}"
        );
    }
    assert!(running.dialog.shown().is_empty(), "(ambiguous folder): expected no dialog");
    assert_eq!(running.server.writes(), Vec::<String>::new(), "(ambiguous folder)");
}

#[test]
fn a_new_key_in_a_folder_the_vault_lacks_is_refused_before_the_dialog() {
    let running = Running::start(
        "ssh-new-folder-missing",
        "",
        unlocked_account().with_folders(&["Servers"]),
        &[DialogAnswer::Approve],
    );

    let error = refused(
        running.call(&new_ssh_key_in("laptop", generate_ed25519(), "Nowhere")),
        ErrorCode::Failed,
        "invalid-folder",
    );

    assert!(error.message.contains("(folder \"Nowhere\")"), "received: {error:?}");
    assert!(running.dialog.shown().is_empty(), "(missing folder): expected no dialog");
    assert_eq!(running.server.writes(), Vec::<String>::new(), "(missing folder)");
}

#[test]
fn a_key_name_an_item_has_is_refused_before_the_folder_is_looked_up_or_asked_about() {
    let running = Running::start(
        "ssh-new-folder-name-taken",
        "",
        unlocked_account().with_folders(&["Servers"]),
        &[DialogAnswer::Approve],
    );

    // `deploy` is the SSH key item `unlocked_account` holds.
    refused(
        running.call(&new_ssh_key_in("deploy", generate_ed25519(), "Servers")),
        ErrorCode::Failed,
        "name-taken",
    );

    assert!(running.dialog.shown().is_empty(), "(name taken): expected no dialog");
}

#[test]
fn a_denied_generation_makes_and_writes_nothing() {
    let running = Running::start("ssh-new-denied", "", unlocked_account(), &[DialogAnswer::Deny]);

    refused(
        running.call(&new_ssh_key("laptop", generate_ed25519())),
        ErrorCode::NotApproved,
        "user-denied",
    );

    assert_eq!(running.server.writes(), Vec::<String>::new());
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1 && audit[0].contains(r#""purpose":"create ssh-key""#),
        "(audit): expected one denied record without a fingerprint | received: {audit:?}"
    );
}

#[test]
fn an_imported_key_shows_its_fingerprint_and_keeps_its_comment() {
    let running = Running::start("ssh-import", "", unlocked_account(), &[DialogAnswer::Approve]);

    let created = created(running.call(&new_ssh_key("second", import("id_ed25519_plain_second"))));

    let fingerprint = PublicKeyInfo::from_openssh_line(&crate::vault::tests::fixture(
        "id_ed25519_plain_second.pub",
    ))
    .unwrap()
    .fingerprint;
    assert_eq!(created.fingerprint, fingerprint);
    let prompt::Action::SaveSshKey { fingerprint: shown, .. } = &running.dialog.shown()[0].action
    else {
        panic!("(dialog): expected a new SSH key");
    };
    assert_eq!(shown.as_deref(), Some(fingerprint.as_str()));
    assert!(served_policy(&running, "second").is_some(), "{:?}", running.served_keys());
}

#[test]
fn a_key_file_is_decrypted_before_the_dialog_and_a_wrong_passphrase_opens_none() {
    let running = Running::start(
        "ssh-import-file",
        "",
        unlocked_account(),
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let file = |passphrase: Option<&str>| SshKeyMaterial::ImportFile {
        contents: SecretText::new(crate::vault::tests::fixture("id_ed25519_gcm")),
        passphrase: passphrase.map(|text| SecretText::new(text.into())),
        file_name: Some("id_ed25519".into()),
    };

    for (passphrase, received) in
        [(Some("not it"), "received: one that does not decrypt it"), (None, "received: none")]
    {
        let error = refused(
            running.call(&new_ssh_key("", file(passphrase))),
            ErrorCode::WrongPassphrase,
            "wrong-passphrase",
        );
        assert!(error.message.contains(received), "({passphrase:?}): {error:?}");
        assert!(!error.message.contains("not it"), "(message): {error:?}");
    }
    assert!(running.dialog.shown().is_empty(), "(wrong passphrase): expected no dialog");

    let decrypted =
        created(running.call(&new_ssh_key("", file(Some("correct horse battery staple")))));
    let fingerprint =
        PublicKeyInfo::from_openssh_line(&crate::vault::tests::fixture("id_ed25519_gcm.pub"))
            .unwrap()
            .fingerprint;
    assert_eq!(decrypted.fingerprint, fingerprint);
    let shown = running.dialog.shown();
    let prompt::Action::SaveSshKey { fingerprint: in_dialog, .. } = &shown[0].action else {
        panic!("(dialog): expected a new SSH key | received: {:?}", shown[0].action);
    };
    assert_eq!(in_dialog.as_deref(), Some(fingerprint.as_str()));
    assert_eq!(decrypted.item, "fixture gcm", "(no name): expected the key's comment");

    // A key without a comment, sent without a name, is named after its file.
    let plain = NewKey::generate(NewKeyAlgorithm::Ed25519, &mut system_rng()).unwrap();
    assert_eq!(plain.comment(), "", "(generated key): expected no comment");
    let uncommented = SshKeyMaterial::ImportFile {
        contents: SecretText::new(plain.private_key().to_owned()),
        passphrase: None,
        file_name: Some("laptop".into()),
    };
    let named_after_file = created(running.call(&new_ssh_key(" ", uncommented)));
    assert_eq!(named_after_file.item, "laptop", "(no name, no comment): expected the file's name");
}

#[test]
fn what_a_new_ssh_key_can_be_refused_for_never_opens_the_dialog() {
    let invalid_policy = Request::VaultCreateSshKey {
        key: VaultNewSshKey {
            policy: VaultSshKeyPolicy {
                gate: Some("mastr".into()),
                ..VaultSshKeyPolicy::default()
            },
            ..match new_ssh_key("x", generate_ed25519()) {
                Request::VaultCreateSshKey { key } => key,
                _ => unreachable!(),
            }
        },
    };
    let garbage = SshKeyMaterial::Import {
        private_key: SecretText::new("-----BEGIN RSA PRIVATE KEY-----\nc2VjcmV0\n".into()),
    };
    let cases: [(&str, Request, &str, &str); 5] = [
        ("no name", new_ssh_key(" ", generate_ed25519()), "invalid-item", "expected a name"),
        (
            "rsa generation",
            new_ssh_key("x", SshKeyMaterial::Generate { algorithm: "rsa".into() }),
            "unsupported-algorithm",
            "(ssh new) (key type): expected ed25519",
        ),
        ("bad policy", invalid_policy, "invalid-policy", "(chaveiro.gate): expected none"),
        (
            "pem key",
            new_ssh_key("x", garbage),
            "invalid-key",
            "a RSA PRIVATE KEY PEM file; `ssh-keygen -p -f <file>`",
        ),
        (
            "duplicate",
            new_ssh_key("again", import("id_ed25519_plain")),
            "duplicate-key",
            "expected a key the vault does not hold | received: SHA256:",
        ),
    ];
    for (label, request, reason, words) in cases {
        let running = Running::start(
            &format!("ssh-refused-{}", label.replace(' ', "-")),
            "",
            unlocked_account(),
            &[DialogAnswer::Approve],
        );
        let error = refused(running.call(&request), ErrorCode::Failed, reason);
        assert!(
            error.message.contains(words) && !error.message.contains("c2VjcmV0"),
            "({label}): expected {words:?} and no key material | received: {}",
            error.message
        );
        assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
        assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
    }
    let duplicate = Running::start("ssh-refused-dup-name", "", unlocked_account(), &[]);
    let error = refused(
        duplicate.call(&new_ssh_key("again", import("id_ed25519_plain"))),
        ErrorCode::Failed,
        "duplicate-key",
    );
    assert!(error.message.ends_with("the key of \"deploy\""), "received: {}", error.message);

    let locked = Running::start("ssh-refused-locked", "", FakeVaultAccount::locked(), &[]);
    refused(
        locked.call(&new_ssh_key("x", generate_ed25519())),
        ErrorCode::VaultLocked,
        "vault-locked",
    );
}

#[test]
fn a_rename_away_from_or_to_a_name_a_configured_entry_uses_is_refused_before_the_dialog() {
    let entry = |name: &str| {
        format!("[keys.{name}]\nsource = \"vault\"\nitem = \"{name}\"\ngate = \"master\"\n")
    };
    let rename = |item: &str, to: &str| Request::VaultEditSshKey {
        item: item.into(),
        changes: VaultSshKeyChanges { name: Some(to.into()), ..VaultSshKeyChanges::default() },
    };
    // An SSH key item the account would edit, as a KeePass database does.
    let editable_key = || {
        FakeVaultAccount::locked().already_unlocked().with_item_of(
            VaultItem { item_type: ItemType::SshKey, ..login_item("item-1", "deploy") },
            &[],
        )
    };
    for (label, configured, to, words) in [
        (
            "away",
            "deploy",
            "renamed",
            "(vault edit \"deploy\"): expected a rename of an item no configured key \
             names | received: [keys.deploy] names it with item = \"deploy\"",
        ),
        (
            "onto",
            "infra",
            "infra",
            "(vault edit \"deploy\"): expected a name no configured key names | \
             received: \"infra\", which [keys.infra] names with item = \"infra\"",
        ),
    ] {
        let running = Running::start(
            &format!("ssh-rename-entry-{label}"),
            &entry(configured),
            editable_key(),
            &[DialogAnswer::Approve],
        );
        let error = refused(running.call(&rename("item-1", to)), ErrorCode::Failed, "name-taken");
        assert!(
            error.message.starts_with(words),
            "(rename {label}): expected {words:?} | received: {}",
            error.message
        );
        assert!(running.dialog.shown().is_empty(), "(rename {label}): expected no dialog");
    }
}

/// Regression: an entry for one vault kept its item's name from the keys of every
/// other vault.
#[test]
fn a_name_is_held_only_by_the_entries_of_its_own_vault() {
    let running = Running::start("ssh-name-scope", "", unlocked_account(), &[]);
    let vault = running.daemon.state().default_vault().unwrap();
    for (held_by, expected) in [("default", Some("name-taken")), ("work", None)] {
        let config: Config = format!(
            "[vaults.default]\nserver = \"https://vault.example.com\"\n\
             [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
             [keys.infra]\nsource = \"vault\"\nvault = \"{held_by}\"\nitem = \"infra\"\n"
        )
        .parse()
        .unwrap();
        let refusals = [
            check_name_free("ssh new", "infra", vault, &config),
            check_rename_keeps_entries("infra", "other", vault, &config),
            check_rename_keeps_entries("other", "infra", vault, &config),
        ]
        .map(|checked| checked.err().map(|refusal| refusal.reason));
        assert_eq!(
            refusals, [expected; 3],
            "(new, renamed from, renamed to, entry of vault {held_by})"
        );
    }
}

#[test]
fn a_name_an_item_or_a_configured_entry_uses_is_refused_before_the_dialog() {
    // The configured entry would name two items once a second "infra" existed, and
    // its restrictions would no longer single out the key it means.
    let entry = "[keys.infra]\nsource = \"vault\"\nitem = \"infra\"\ngate = \"master\"\n";
    for (label, name, words) in [
        (
            "item",
            "deploy",
            "(ssh new): expected a name no SSH key item has | received: \"deploy\", the \
             name of item deploy (item-1); choose another name (for ssh import, with \
             --name)",
        ),
        (
            "entry",
            "infra",
            "(ssh new): expected a name no configured key names | received: \"infra\", \
             which [keys.infra] names with item = \"infra\"; choose another name (for \
             ssh import, with --name)",
        ),
    ] {
        let running = Running::start(
            &format!("ssh-name-taken-{label}"),
            entry,
            unlocked_account(),
            &[DialogAnswer::Approve],
        );
        let error = refused(
            running.call(&new_ssh_key(name, generate_ed25519())),
            ErrorCode::Failed,
            "name-taken",
        );
        assert_eq!(error.message, words, "({label})");
        assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
        assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
    }
}

#[test]
fn a_name_taken_while_the_dialog_is_open_is_refused_after_the_approval() {
    let running =
        Running::start("ssh-name-taken-late", "", unlocked_account(), &[DialogAnswer::Approve]);
    let server = Arc::clone(&running.server);
    let service = Arc::clone(&running.daemon.state().default_vault().unwrap().service);
    // A sync while the dialog is open brings an item of the same name.
    running.dialog.while_open(move || {
        server.hold_only_the_rsa_key("item-9", "laptop", KeyPolicy::vault_default());
        service.sync().unwrap();
    });

    let error = refused(
        running.call(&new_ssh_key("laptop", generate_ed25519())),
        ErrorCode::Failed,
        "name-taken",
    );

    assert!(error.message.contains("the name of item laptop (item-9)"), "{}", error.message);
    assert_eq!(running.server.writes(), Vec::<String>::new());
    let audit = running.writes_audited();
    assert!(
        audit.len() == 1
            && audit[0].contains(r#""outcome":"refused""#)
            && audit[0].contains(r#""approval":"#),
        "(audit): expected one refusal that records the approval | received: {audit:?}"
    );
}

#[test]
fn a_key_the_agent_serves_from_a_file_is_refused_as_a_duplicate() {
    let running = Running::start("ssh-dup-file", "", unlocked_account(), &[]);
    // The key behind the file key "work", decrypted as `chaveiro ssh import` does.
    let decrypted = KeyFile::read(&running.sandbox.key_file())
        .unwrap()
        .into_new_key(Some("correct horse battery staple"))
        .unwrap();
    let import =
        SshKeyMaterial::Import { private_key: SecretText::new(decrypted.private_key().to_owned()) };

    let error =
        refused(running.call(&new_ssh_key("copy", import)), ErrorCode::Failed, "duplicate-key");

    assert!(
        error.message.starts_with(
            "(ssh import): expected a key the agent does not serve already | received: \
             SHA256:"
        ) && error.message.ends_with("the key of file key \"work\""),
        "received: {}",
        error.message
    );
    assert!(running.dialog.shown().is_empty());
}

#[test]
fn a_key_whose_sync_failed_is_saved_but_said_not_served() {
    let running =
        Running::start("ssh-not-served", "", unlocked_account(), &[DialogAnswer::Approve]);
    running.server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));

    let created = created(running.call(&new_ssh_key("laptop", generate_ed25519())));

    assert!(!created.served, "received: {created:?}");
    assert_eq!(
        created.not_served.as_deref(),
        Some("the sync after the write did not go through: (sync): offline")
    );
    assert!(!running.served_keys().contains(&"laptop".to_owned()));
}

#[test]
fn a_trash_whose_sync_failed_stops_serving_the_key_until_a_sync_agrees() {
    let running =
        Running::start("ssh-trash-offline", "", unlocked_account(), &[DialogAnswer::Approve]);
    assert!(running.served_keys().contains(&"deploy".to_owned()));
    running.server.fail_syncs_with(Some(SyncError::Unavailable("(sync): offline".into())));

    let written = written(running.call(&Request::VaultTrash { item: "deploy".into() }));

    assert!(written.sync_problem.is_some(), "received: {written:?}");
    assert!(
        !running.served_keys().contains(&"deploy".to_owned()),
        "(served keys): expected deploy gone at once | received: {:?}",
        running.served_keys()
    );
    // A sync that applies says what the server holds: here, the item restored.
    running.server.fail_syncs_with(None);
    running.server.hold_only_the_rsa_key("item-1", "deploy", KeyPolicy::vault_default());
    running.daemon.state().default_vault().unwrap().service.sync().unwrap();
    running.daemon.state().rebuild_keys();
    assert!(running.served_keys().contains(&"deploy".to_owned()));
}

#[test]
fn an_ssh_key_item_goes_to_the_trash_and_out_of_the_served_keys() {
    let running = Running::start("ssh-trash", "", unlocked_account(), &[DialogAnswer::Approve]);
    assert!(running.served_keys().contains(&"deploy".to_owned()));

    let written = written(running.call(&Request::VaultTrash { item: "deploy".into() }));

    assert_eq!(written.item_id, "item-1");
    assert_eq!(running.server.writes(), ["trash item-1"]);
    assert!(
        !running.served_keys().contains(&"deploy".to_owned()),
        "(served keys): expected deploy gone | received: {:?}",
        running.served_keys()
    );
}

/// The gate setting of the policy in restore dialog `action`: (value, caution).
fn restored_gate(action: &prompt::Action) -> (String, bool) {
    let prompt::Action::RestoreSshKey { policy, .. } = action else {
        panic!("(dialog): expected a restore of an SSH key | received: {action:?}");
    };
    let gate = policy.iter().find(|setting| setting.setting == "gate").unwrap();
    (gate.value.clone(), gate.caution)
}

#[test]
fn a_restored_gate_none_key_shows_its_key_and_loose_policy_then_is_served_again() {
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_key("item-1", "deploy", free)
        .with_trashed("item-1");
    let running = Running::start("ssh-restore", "", account, &[DialogAnswer::Approve]);
    assert!(!running.served_keys().contains(&"deploy".to_owned()));

    let restored = written(running.call(&Request::VaultRestore { item: "deploy".into() }));

    assert_eq!(restored.item_id, "item-1");
    let shown = running.dialog.shown();
    // Regression: the dialog said "Restore “deploy” from the trash?" and nothing of
    // the key, and one click put a gate-none key back into service.
    let prompt::Action::RestoreSshKey { algorithm, fingerprint, .. } = &shown[0].action else {
        panic!("(dialog): expected a restore of an SSH key | received: {shown:?}");
    };
    let public =
        PublicKeyInfo::from_openssh_line(&crate::vault::tests::fixture("id_ed25519_plain.pub"))
            .unwrap();
    assert_eq!((algorithm.as_str(), fingerprint), ("ED25519", &public.fingerprint));
    assert_eq!(restored_gate(&shown[0].action), ("none".to_owned(), true));
    assert_eq!(running.server.writes(), ["restore item-1"]);
    assert!(
        running.served_keys().contains(&"deploy".to_owned()),
        "(served keys): expected deploy back | received: {:?}",
        running.served_keys()
    );
}

#[test]
fn a_restored_key_shows_the_policy_a_configured_entry_tightens_it_to() {
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_key("item-1", "deploy", free)
        .with_trashed("item-1");
    let entry = "[keys.pinned]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n";
    let running = Running::start("ssh-restore-tight", entry, account, &[DialogAnswer::Approve]);

    written(running.call(&Request::VaultRestore { item: "deploy".into() }));

    assert_eq!(restored_gate(&running.dialog.shown()[0].action), ("master".to_owned(), false));
    assert!(running.served_keys().contains(&"pinned".to_owned()));
}

#[test]
fn a_restore_beside_a_live_key_of_that_name_or_that_key_is_refused_before_the_dialog() {
    let default = KeyPolicy::vault_default();
    let second = VaultSshKey {
        id: "item-2".into(),
        name: "deploy".into(),
        public_key: Some(crate::vault::tests::fixture("id_ed25519_plain_second.pub")),
        policy: Some(default.clone()),
    };
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_key("item-1", "deploy", default.clone())
        .with_item(second, &crate::vault::tests::fixture("id_ed25519_plain_second"))
        .with_trashed("item-2")
        // The live key again, under another name, in the trash.
        .with_key("item-3", "spare", default)
        .with_trashed("item-3");
    let running = Running::start("ssh-restore-taken", "", account, &[]);

    let error = refused(
        running.call(&Request::VaultRestore { item: "item-2".into() }),
        ErrorCode::Failed,
        "name-taken",
    );
    assert_eq!(
        error.message,
        "(vault restore): expected a name no SSH key item has | received: \"deploy\", \
         the name of item item-1; rename or trash that item first"
    );
    let error = refused(
        running.call(&Request::VaultRestore { item: "spare".into() }),
        ErrorCode::Failed,
        "duplicate-key",
    );
    assert!(error.message.ends_with("the key of \"deploy\""), "received: {error:?}");
    assert!(running.dialog.shown().is_empty(), "(refused restores): expected no dialog");
    assert!(running.server.writes().is_empty());
}

#[test]
fn a_restore_is_not_served_in_place_of_a_key_a_configured_entry_claims() {
    let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    let account = FakeVaultAccount::locked()
        .already_unlocked()
        .with_key("item-1", "deploy", KeyPolicy::vault_default())
        .with_key("item-2", "a-spare", free)
        .with_trashed("item-2");
    // The entry tightens the live key; the trashed copy sorts first by name, and
    // would have been served under its own loose policy instead.
    let entry = "[keys.pinned]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n";
    let running = Running::start("ssh-restore-claimed", entry, account, &[]);
    assert!(running.served_keys().contains(&"pinned".to_owned()));

    refused(
        running.call(&Request::VaultRestore { item: "a-spare".into() }),
        ErrorCode::Failed,
        "duplicate-key",
    );

    assert!(running.dialog.shown().is_empty());
    let served = running.served_keys();
    assert!(
        served.contains(&"pinned".to_owned()) && !served.contains(&"a-spare".to_owned()),
        "(served keys): expected the entry's key only | received: {served:?}"
    );
}
