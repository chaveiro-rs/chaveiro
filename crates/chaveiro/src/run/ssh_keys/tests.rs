// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_proto::{DaemonStatus, ProblemKind, SshEnclaveAccess, SshKey, VaultState, capability};

use super::*;
use crate::cli::{KeyFileToAdd, KeysFormat};
use crate::run::test_support::{
    NOT_WRITTEN_TO, Said, ScriptedDaemon, a_problem, converse, converse_in_terminal, database,
    in_json, passphrase_ask, sample_key, status_with_dialog,
};
use crate::test_support::{sample_database, sample_status, sample_vault, status_with};

fn keys_with_work(state: SshKeyState) -> Response {
    Response::SshKeys { keys: vec![SshKey { state, ..sample_key() }] }
}

#[test]
fn ssh_unlock_asks_in_the_terminal_when_no_dialog_can_open() {
    let unlock = Command::SshUnlock { key: "work".into(), keep_for: Some("1h".into()) };
    let unlocked =
        Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: Some(3600) };
    let script = [
        Said::Response(keys_with_work(SshKeyState::Locked)),
        Said::Response(status_with_dialog(false)),
        Said::Ask(passphrase_ask()),
        Said::Response(unlocked.clone()),
    ];

    let (result, sent, notices, asked) = converse_in_terminal(&unlock, &script, "s3cret");

    assert_eq!(result.unwrap(), "Unlocked work for 1h.\n");
    assert!(notices.is_empty(), "(no dialog): expected no dialog notice | received: {notices:?}");
    assert_eq!(asked, [passphrase_ask()]);
    assert!(
        sent.ends_with(
            "{\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"request\":\"ssh-unlock\",\"key\":\"work\",\"for\":\"1h\"}\n\
             {\"answer\":\"secret\",\"secret\":\"s3cret\"}\n"
        ),
        "received: {sent}"
    );

    // A dialog that can open is announced, and the request still offers the terminal.
    let script = [
        Said::Response(keys_with_work(SshKeyState::Locked)),
        Said::Response(status_with_dialog(true)),
        Said::Response(unlocked.clone()),
    ];
    let (_, _, notices, asked) = converse_in_terminal(&unlock, &script, "unused");
    assert_eq!(notices, ["Type the passphrase of work in the chaveiro dialog."]);
    assert!(asked.is_empty());

    // An unlocked key: no notice and no question about the dialog.
    let already =
        Response::SshUnlocked { key: "work".into(), already: true, remaining_seconds: None };
    let unlocked_state = SshKeyState::Unlocked { remaining_seconds: None };
    let script = [Said::Response(keys_with_work(unlocked_state)), Said::Response(already)];
    let (result, sent, notices, _) = converse_in_terminal(&unlock, &script, "unused");
    assert_eq!(result.unwrap(), "work was already unlocked, until it is locked.\n");
    assert!(notices.is_empty());
    assert!(!sent.contains("\"status\""), "received: {sent}");
}

#[test]
fn without_a_terminal_ssh_unlock_announces_the_dialog_and_offers_nothing() {
    let unlock = Command::SshUnlock { key: "work".into(), keep_for: None };
    let unlocked =
        Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: None };
    let (result, sent, notices) =
        converse(&unlock, &[keys_with_work(SshKeyState::Locked), unlocked]);
    assert_eq!(result.unwrap(), "Unlocked work until it is locked.\n");
    assert_eq!(notices, ["Type the passphrase of work in the chaveiro dialog."]);
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"ssh-keys\"}\n{\"version\":1,\"request\":\"ssh-unlock\",\"key\":\"work\"}\n"
    );
}

#[test]
fn a_key_is_not_made_or_imported_in_a_database_and_no_passphrase_is_typed() {
    let new = crate::cli::parse(["ssh", "new", "laptop"].map(Into::into)).unwrap();
    for command in [new, import("id_ed25519", None)] {
        let (result, sent, notices, prompts) =
            converse_new_key(&command, &[database(VaultState::Unlocked)], "unused");
        assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO, "({command:?})");
        assert!(
            prompts.is_empty() && notices.is_empty(),
            "(key in a database): expected no prompt or notice | received: {prompts:?}, \
             {notices:?}"
        );
        assert_eq!(sent.lines().count(), 1, "(key in a database): received: {sent}");
    }
}

#[test]
fn no_keys_from_an_unreadable_database_does_not_offer_a_login() {
    let unavailable = Response::Status(Box::new(DaemonStatus {
        vault: Some(sample_database(VaultState::LoggedOut)),
        ..sample_status()
    }));
    let (result, _, _) = converse(
        &Command::SshKeys { format: KeysFormat::Table },
        &[Response::SshKeys { keys: Vec::new() }, unavailable],
    );
    let text = result.unwrap();
    assert!(
        text.contains("the vault is unavailable") && !text.contains("vault login"),
        "(ssh keys, database missing): expected no login hint | received: {text}"
    );
}

#[test]
fn the_tpm_key_commands_send_their_request_and_say_the_dialog_asks() {
    let key = sample_key();
    let created = Response::SshTpmCreated { key: Box::new(key.clone()), pin: true };
    let make = Command::SshTpmNew { name: key.name.clone(), pin: true };
    let (result, sent, notices) = converse(&make, std::slice::from_ref(&created));
    let text = result.unwrap();
    let sent: Request = serde_json::from_str(&sent).unwrap();
    assert_eq!(
        sent,
        Request::SshTpmCreate { name: key.name.clone(), pin: true },
        "(ssh new --source tpm --pin): request sent"
    );
    assert_eq!(notices, [new_tpm_key_notice(true)], "(ssh new --source tpm --pin): notices");
    assert!(
        text.contains(&key.fingerprint) && text.ends_with(&format!("{}\n", key.public_key)),
        "(ssh new --source tpm): expected the fingerprint and the public key last | received:\n{}",
        text
    );
    assert!(text.contains("PIN"), "(--pin): expected the PIN reminder | received:\n{}", text);

    let json = Command::SshTpmNew { name: key.name.clone(), pin: false };
    let (result, _, _) = converse(
        in_json(&json),
        &[Response::SshTpmCreated { key: Box::new(key.clone()), pin: false }],
    );
    let text = result.unwrap();
    let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        printed["key"]["fingerprint"], key.fingerprint,
        "(ssh new --source tpm --json): received:\n{}",
        text
    );

    let deleted = Response::SshTpmDeleted {
        name: key.name.clone(),
        fingerprint: key.fingerprint.clone(),
        kept_key_name: None,
    };
    let remove = Command::SshTpmRemove { name: key.name.clone() };
    let (result, sent, notices) = converse(&remove, std::slice::from_ref(&deleted));
    let text = result.unwrap();
    let sent: Request = serde_json::from_str(&sent).unwrap();
    assert_eq!(sent, Request::SshTpmDelete { name: key.name.clone() }, "(ssh rm): request sent");
    assert_eq!(notices, [delete_device_key_notice()], "(ssh rm): notices");
    assert!(
        text.starts_with(&format!("Deleted the TPM key {}", key.name)),
        "(ssh rm): expected the deletion said | received:\n{}",
        text
    );

    // A TPM key that was not the entry's is left alone, and the output says so.
    let kept = Response::SshTpmDeleted {
        name: key.name.clone(),
        fingerprint: key.fingerprint.clone(),
        kept_key_name: Some("chaveiro-ssh-ana-laptop".into()),
    };
    let (result, _, _) = converse(&remove, std::slice::from_ref(&kept));
    let text = result.unwrap();
    assert!(
        text.starts_with(&format!("Removed the entry {}", key.name))
            && text.contains("chaveiro-ssh-ana-laptop")
            && text.contains("left in the TPM")
            && !text.contains("Deleted"),
        "(ssh rm, key kept): expected the entry removed and the key said to stay | received:\n{}",
        text
    );
    let json = Command::SshTpmRemove { name: key.name.clone() };
    let (result, _, _) = converse(in_json(&json), std::slice::from_ref(&kept));
    let text = result.unwrap();
    let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        printed["kept_key_name"], "chaveiro-ssh-ana-laptop",
        "(ssh rm --json, key kept): received:\n{}",
        text
    );
}

#[test]
fn the_secure_enclave_key_commands_send_their_request_and_say_what_each_signature_asks() {
    let key = sample_key();
    let created = Response::SshEnclaveCreated {
        key: Box::new(key.clone()),
        access: SshEnclaveAccess::Biometry,
    };
    let make =
        Command::SshEnclaveNew { name: key.name.clone(), access: SshEnclaveAccess::Biometry };
    let (result, sent, notices) = converse(&make, std::slice::from_ref(&created));
    let text = result.unwrap();
    let sent: Request = serde_json::from_str(&sent).unwrap();
    assert_eq!(
        sent,
        Request::SshEnclaveCreate { name: key.name.clone(), access: SshEnclaveAccess::Biometry },
        "(ssh new --source secure-enclave --access biometry): request sent"
    );
    assert_eq!(notices, [new_enclave_key_notice()], "(ssh new --source secure-enclave): notices");
    assert!(
        text.contains(&key.fingerprint)
            && text.contains("Touch ID only")
            && text.ends_with(&format!("{}\n", key.public_key)),
        "(ssh new --source secure-enclave): expected the fingerprint, the access and the public key last | received:\n{}",
        text
    );
    let presence = Response::SshEnclaveCreated {
        key: Box::new(key.clone()),
        access: SshEnclaveAccess::Presence,
    };
    let (result, _, _) = converse(&make, std::slice::from_ref(&presence));
    let text = result.unwrap();
    assert!(
        text.contains("Touch ID or the login password"),
        "(access presence): expected it said | received:\n{}",
        text
    );

    let json =
        Command::SshEnclaveNew { name: key.name.clone(), access: SshEnclaveAccess::Presence };
    let (result, _, _) = converse(in_json(&json), std::slice::from_ref(&presence));
    let text = result.unwrap();
    let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (printed["key"]["fingerprint"].as_str(), printed["access"].as_str()),
        (Some(key.fingerprint.as_str()), Some("presence")),
        "(ssh new --source secure-enclave --json): received:\n{}",
        text
    );

    // `ssh rm` sends the one request and words the answer of a Secure Enclave key.
    let deleted = Response::SshEnclaveDeleted {
        name: key.name.clone(),
        fingerprint: key.fingerprint.clone(),
    };
    let remove = Command::SshTpmRemove { name: key.name.clone() };
    let (result, sent, _) = converse(&remove, std::slice::from_ref(&deleted));
    let text = result.unwrap();
    let sent: Request = serde_json::from_str(&sent).unwrap();
    assert_eq!(sent, Request::SshTpmDelete { name: key.name.clone() }, "(ssh rm): request sent");
    assert!(
        text.starts_with(&format!("Removed the Secure Enclave key {}", key.name)),
        "(ssh rm, Secure Enclave): expected the removal said | received:\n{}",
        text
    );
    let json = Command::SshTpmRemove { name: key.name.clone() };
    let (result, _, _) = converse(in_json(&json), std::slice::from_ref(&deleted));
    let text = result.unwrap();
    let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        printed["fingerprint"], key.fingerprint,
        "(ssh rm --json, Secure Enclave): received:\n{}",
        text
    );
}

#[test]
fn ssh_add_sends_the_entry_and_prints_what_was_written() {
    let add = Command::SshAdd(KeyFileToAdd {
        file: "~/.ssh/work".into(),
        name: Some("work".into()),
        gate: Some("none".into()),
        ..KeyFileToAdd::default()
    });
    let added = Response::SshKeyAdded {
        key: Box::new(sample_key()),
        config_file: "/home/ana/.config/chaveiro/config.toml".into(),
    };
    let (result, sent, notices) = converse(&add, &[added]);
    let text = result.unwrap();
    assert!(
        text.contains("[keys.work]\npath = \"~/.ssh/work\"\ngate = \"none\"\n")
            && text.contains("The agent serves work, SHA256:abc."),
        "(ssh add): expected the entry and the served key | received: {text}"
    );
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"ssh-add\",\"name\":\"work\",\
         \"path\":\"~/.ssh/work\",\"gate\":\"none\"}\n"
    );
    assert_eq!(notices, [add_key_notice()], "(ssh add --gate): expected the dialog notice");
}

#[test]
fn ssh_rm_of_a_key_file_says_the_file_stays() {
    let remove = Command::SshTpmRemove { name: "work".into() };
    let removed = Response::SshEntryRemoved { name: "work".into(), path: "~/.ssh/work".into() };
    let (result, _, _) = converse(&remove, &[removed]);
    assert_eq!(
        result.unwrap(),
        "Removed the entry work from the configuration. The key file ~/.ssh/work stays.\n"
    );
}

#[test]
fn an_empty_key_list_says_whether_configured_keys_failed_to_load() {
    let table = Command::SshKeys { format: KeysFormat::Table };
    let none_served = Response::SshKeys { keys: Vec::new() };
    // No key configured: add one.
    let (result, sent, _) =
        converse(&table, &[none_served.clone(), Response::Status(Box::new(sample_status()))]);
    assert!(
        result.unwrap().starts_with("No SSH keys are served. Add a key file"),
        "(nothing configured): expected the advice to add a key"
    );
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"ssh-keys\"}\n{\"version\":1,\"request\":\"status\"}\n"
    );

    // A key and a vault that failed: the hardening problem is not one of them.
    let failed = DaemonStatus {
        problems: vec![
            a_problem(Some(ProblemKind::Key), "work"),
            a_problem(Some(ProblemKind::Hardening), "hardening"),
            a_problem(Some(ProblemKind::Vault), "vault"),
        ],
        ..sample_status()
    };
    let (result, _, _) = converse(&table, &[none_served, Response::Status(Box::new(failed))]);
    assert_eq!(
        result.unwrap(),
        "No SSH keys are served: the agent reported 2 problems loading the configured keys. \
         `chaveiro status` shows them.\n"
    );
}

/// What `ssh keys` prints for a daemon that serves no key and reports `status`.
fn no_keys_with(status: DaemonStatus) -> String {
    let (result, _, _) = converse(
        &Command::SshKeys { format: KeysFormat::Table },
        &[Response::SshKeys { keys: Vec::new() }, Response::Status(Box::new(status))],
    );
    result.unwrap()
}

#[test]
fn notices_of_the_daemon_are_not_counted_as_failed_keys() {
    // A reload that wants a restart, and weakened protection: none of them is a key.
    let notices = DaemonStatus {
        problems: vec![
            a_problem(Some(ProblemKind::Agent), "agent.prompter"),
            a_problem(Some(ProblemKind::Agent), "vault.server"),
            a_problem(Some(ProblemKind::Hardening), "hardening"),
            // A certificate that is not offered leaves its key served.
            a_problem(Some(ProblemKind::Certificate), "work"),
            // A kind from an agent newer than this client is no key either.
            a_problem(Some(ProblemKind::Other), "proxy"),
        ],
        ..sample_status()
    };
    assert!(
        no_keys_with(notices).starts_with("No SSH keys are served. Add a key file"),
        "(only notices): expected the advice to add a key"
    );
}

#[test]
fn keys_named_like_notices_are_counted_by_their_kind() {
    // A key named "hardening" failed and so did a protection measure. Keys carry the
    // other subjects the agent uses for its own problems too, a vault key whose item
    // has such a name among them, though no entry of the file names it.
    let status = DaemonStatus {
        problems: vec![
            a_problem(Some(ProblemKind::Key), "hardening"),
            a_problem(Some(ProblemKind::Hardening), "hardening"),
            a_problem(Some(ProblemKind::Agent), "agent.prompter"),
            a_problem(Some(ProblemKind::Key), "vault.server"),
            a_problem(Some(ProblemKind::Key), "agent.prompter"),
        ],
        ..sample_status()
    };

    assert_eq!(
        no_keys_with(status),
        "No SSH keys are served: the agent reported 3 problems loading the configured keys. \
         `chaveiro status` shows them.\n"
    );
}

#[test]
fn an_agent_without_kinds_is_judged_by_the_subjects_it_used_to_give() {
    let older = DaemonStatus {
        problems: vec![
            a_problem(None, "work"),
            a_problem(None, "vault"),
            a_problem(None, "hardening"),
            a_problem(None, "agent.prompter"),
            a_problem(None, "vault.server"),
        ],
        ..sample_status()
    };

    assert_eq!(
        no_keys_with(older),
        "No SSH keys are served: the agent reported 2 problems loading the configured keys. \
         `chaveiro status` shows them.\n"
    );
}

#[test]
fn a_vault_that_is_locked_or_logged_out_is_why_no_key_is_served() {
    let with_vault = |state| DaemonStatus { vault: Some(sample_vault(state)), ..sample_status() };
    let locked = no_keys_with(with_vault(VaultState::Locked));
    assert!(locked.contains("vault is locked") && locked.contains("chaveiro vault unlock"));
    let logged_out = no_keys_with(with_vault(VaultState::LoggedOut));
    assert!(logged_out.contains("chaveiro vault login"), "received: {logged_out}");
    // Unlocked and empty is a vault without keys: nothing to unlock.
    let unlocked = no_keys_with(with_vault(VaultState::Unlocked));
    assert!(unlocked.starts_with("No SSH keys are served. Add a key file"), "received: {unlocked}");

    // The default vault is open and another one is not: that one is named.
    let row = |name: &str, state| chaveiro_proto::VaultRow {
        name: name.into(),
        status: sample_vault(state),
        lock_after: "never".into(),
        relock_on: Vec::new(),
        quick_unlock: None,
    };
    let several = |second| DaemonStatus {
        vaults: vec![row("default", VaultState::Unlocked), row("work", second)],
        ..with_vault(VaultState::Unlocked)
    };
    for (state, command) in [
        (VaultState::Locked, "`chaveiro vault unlock --vault work`"),
        (VaultState::LoggedOut, "`chaveiro vault login --vault work`"),
    ] {
        let text = no_keys_with(several(state));
        assert!(text.contains(command), "(second vault {state:?}): received: {text}");
    }

    // Failed keys come first: a vault to open does not explain them.
    let failed = DaemonStatus {
        problems: vec![a_problem(Some(ProblemKind::Key), "work")],
        ..with_vault(VaultState::Locked)
    };
    assert!(no_keys_with(failed).contains("1 problem"), "(failed key and locked vault)");
}

#[test]
fn a_json_list_of_no_keys_asks_nothing_more() {
    let (result, sent, _) = converse(
        &Command::SshKeys { format: KeysFormat::Json },
        &[Response::SshKeys { keys: Vec::new() }],
    );
    assert_eq!(result.unwrap(), "[]\n");
    assert_eq!(sent, "{\"version\":1,\"request\":\"ssh-keys\"}\n");
}

/// The passphrase of the encrypted fixture keys.
const FIXTURE_PASSPHRASE: &str = "correct horse battery staple";

/// A private copy of a fixture key, readable by its owner only. The checkout's own mode
/// is not to be relied on: a tree on a Windows drive under WSL shows every file as 0777,
/// which `ssh import` rightly refuses. One directory per thread keeps the path the same
/// within a test and the copies of parallel tests apart, and goes when the test's thread
/// ends. A name with no fixture behind it stays missing in the copy too.
fn fixture_path(name: &str) -> String {
    thread_local! {
        static COPIES: ScratchDirectory = ScratchDirectory::created("cli-fixtures");
    }
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures").join(name);
    let copy = COPIES.with(|directory| directory.path().join(name));
    if !fixture.exists() {
        return copy.display().to_string();
    }
    std::fs::copy(fixture, &copy).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    copy.display().to_string()
}

fn key_created(item: &str, sync_problem: Option<&str>) -> Response {
    Response::VaultSshKeyCreated(chaveiro_proto::VaultSshKeyCreated {
        item: item.into(),
        item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        public_key:
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtN3knaqS2yUOzTVnplbwOSc3uUmzcPBhy63wrecRcE"
                .into(),
        fingerprint: "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8".into(),
        algorithm: "ED25519".into(),
        sync_problem: sync_problem.map(str::to_owned),
        served: sync_problem.is_none(),
        not_served: sync_problem.map(|problem| format!("the sync failed: {problem}")),
    })
}

#[test]
fn a_key_the_agent_does_not_serve_is_never_said_served_and_says_why() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let new = crate::cli::parse(["ssh", "new", "laptop"].map(Into::into)).unwrap();
    let Response::VaultSshKeyCreated(mut shadowed) = key_created("laptop", None) else {
        unreachable!()
    };
    shadowed.served = false;
    shadowed.not_served = Some("it is the key of \"work\", which the agent serves instead".into());

    let (result, _, _, _) =
        converse_new_key(&new, &[unlocked, Response::VaultSshKeyCreated(shadowed)], "");

    let text = result.unwrap();
    assert!(!text.contains("serves it now"), "received: {text}");
    assert!(
        text.contains(
            "The agent does not serve it: it is the key of \"work\", which the agent serves \
             instead. Its public key:\n"
        ),
        "received: {text}"
    );
}

fn import(file: &str, name: Option<&str>) -> Command {
    Command::SshImport {
        file: fixture_path(file),
        name: name.map(str::to_owned),
        notes: None,
        favorite: false,
        policy: chaveiro_proto::VaultSshKeyPolicy::default(),
        folder: None,
    }
}

/// `ssh new` or `ssh import` with `--folder Work/Servers`, and the status of an agent
/// that lists `capabilities`.
fn new_key_in_folder_commands() -> [Command; 2] {
    let new =
        crate::cli::parse(["ssh", "new", "laptop", "--folder", "Work/Servers"].map(Into::into))
            .unwrap();
    let import = Command::SshImport {
        file: fixture_path("id_ed25519_plain"),
        name: None,
        notes: None,
        favorite: false,
        policy: chaveiro_proto::VaultSshKeyPolicy::default(),
        folder: Some("Work/Servers".into()),
    };
    [new, import]
}

#[test]
fn a_new_keys_folder_is_sent_to_an_agent_that_lists_it() {
    for command in new_key_in_folder_commands() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let status = status_with(Some(chaveiro_proto::capabilities()));

        let (result, sent, _, _) =
            converse_new_key(&command, &[unlocked, status, key_created("laptop", None)], "");

        assert!(result.is_ok(), "({command:?}): received {result:?}");
        assert!(
            sent.contains(r#""folder":"Work/Servers""#),
            "({command:?}): expected the folder sent | received: {sent}"
        );
    }
}

#[test]
fn a_new_keys_folder_is_not_sent_to_an_agent_that_does_not_list_it() {
    // An agent with `vault-folder` files what `vault add` and `vault edit` write, but
    // saves a new key in no folder.
    let without_the_feature: Vec<String> = chaveiro_proto::capabilities()
        .into_iter()
        .filter(|name| name != capability::NEW_KEY_FOLDER)
        .collect();
    assert!(
        without_the_feature.iter().any(|name| name == capability::FOLDER),
        "(agent under test): expected one that lists {}",
        capability::FOLDER
    );
    for command in new_key_in_folder_commands() {
        for capabilities in [Some(without_the_feature.clone()), None] {
            let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
            let status = status_with(capabilities.clone());

            // An import would ask for no passphrase here: the fixture has none.
            let (result, sent, _, prompts) = converse_new_key(&command, &[unlocked, status], "");

            let error = result.unwrap_err().to_string();
            assert!(
                error.starts_with(
                    "(--folder): expected an agent that lists vault-new-key-folder | \
                     received: one that does not"
                ),
                "(agent listing {capabilities:?}): received {error}"
            );
            assert!(
                !sent.contains("vault-create-ssh-key") && prompts.is_empty(),
                "(agent listing {capabilities:?}): expected nothing sent | received: {sent}"
            );
        }
    }
}

#[test]
fn a_new_key_without_a_folder_asks_the_agent_nothing_about_folders() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let new = crate::cli::parse(["ssh", "new", "laptop"].map(Into::into)).unwrap();

    let (result, sent, _, _) = converse_new_key(&new, &[unlocked, key_created("laptop", None)], "");

    assert!(result.is_ok(), "received {result:?}");
    assert!(
        !sent.contains(r#""request":"status""#) && !sent.contains("folder"),
        "(no folder): expected no status request and no folder | received: {sent}"
    );
}

/// Runs `ssh new` or `ssh import` `command` against a daemon that gives `responses`,
/// with a user who types `typed` when asked for a passphrase. Returns the result, what
/// the daemon was sent, what the user was told, and the prompts the user saw.
fn converse_new_key(
    command: &Command,
    responses: &[Response],
    typed: &str,
) -> (Result<String, Failure>, String, Vec<String>, Vec<String>) {
    let mut client = ScriptedDaemon::answering_each(responses);
    let (mut notices, mut prompts) = (Vec::new(), Vec::new());
    let result = create_ssh_key(
        command,
        false,
        &mut client,
        &mut |prompt, _| {
            prompts.push(prompt.to_owned());
            Ok(SecretText::new(typed.to_owned()))
        },
        &mut |text| notices.push(text.to_owned()),
        None,
    )
    .map(|text| String::clone(&text));
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices, prompts)
}

#[test]
fn ssh_new_sends_the_key_to_make_and_prints_the_public_key_it_got() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let new =
        crate::cli::parse(["ssh", "new", "laptop", "--gate", "none"].map(Into::into)).unwrap();

    let (result, sent, notices, prompts) =
        converse_new_key(&new, &[unlocked.clone(), key_created("laptop", None)], "");

    assert_eq!(
        result.unwrap(),
        "Saved the new ED25519 key laptop (3f1c2a9e), \
         SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8.\nThe agent serves it now. Its \
         public key:\nssh-ed25519 \
         AAAAC3NzaC1lZDI1NTE5AAAAIGtN3knaqS2yUOzTVnplbwOSc3uUmzcPBhy63wrecRcE\n"
    );
    assert!(prompts.is_empty());
    assert_eq!(notices, [new_key_notice()]);
    assert!(
        sent.contains(
            r#""request":"vault-create-ssh-key","key":{"name":"laptop","material":{"generate":{"algorithm":"ed25519"}}"#
        ) && sent.contains(r#""policy":{"gate":"none"}"#),
        "(request): expected the key to generate and its policy | received: {sent}"
    );

    let lagging = key_created("laptop", Some("(sync): offline"));
    let (result, _, _, _) = converse_new_key(&new, &[unlocked, lagging], "");
    assert!(
        result.unwrap().contains(
            "this device does not show it yet: (sync): offline. `chaveiro vault sync` brings \
             it, and the agent serves it then."
        ),
        "(lagging sync): expected the advice to sync"
    );
}

#[test]
fn ssh_import_decrypts_the_file_here_and_sends_the_key_unencrypted_under_its_comment() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, _, prompts) = converse_new_key(
        &import("id_ed25519", None),
        &[unlocked.clone(), key_created("fixture ed25519", None)],
        FIXTURE_PASSPHRASE,
    );

    result.unwrap();
    assert_eq!(prompts, [format!("Passphrase for {}: ", fixture_path("id_ed25519"))]);
    let line = sent.lines().find(|line| line.contains("vault-create-ssh-key")).unwrap();
    let request: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(request["key"]["name"], "fixture ed25519");
    let private_key = request["key"]["material"]["import"]["private_key"].as_str().unwrap();
    // Decrypted: the vault stores the key without a passphrase of its own.
    let decrypted = NewKey::from_openssh_text(private_key).unwrap();
    assert_eq!(
        decrypted.public_key(),
        std::fs::read_to_string(fixture_path("id_ed25519.pub")).unwrap().trim()
    );
    assert!(!sent.contains(FIXTURE_PASSPHRASE), "(request): expected no passphrase sent");

    // An unencrypted file asks nothing; --name wins over the comment.
    let (result, sent, _, prompts) = converse_new_key(
        &import("id_ed25519_plain", Some("work")),
        &[unlocked, key_created("work", None)],
        "",
    );
    result.unwrap();
    assert!(prompts.is_empty());
    assert!(sent.contains(r#""name":"work""#), "received: {sent}");
}

#[test]
fn a_key_file_that_cannot_be_read_or_decrypted_sends_nothing() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let file = fixture_path("id_ed25519");

    let (result, sent, _, _) =
        converse_new_key(&import("id_ed25519", None), std::slice::from_ref(&unlocked), "wrong");
    let failure = result.unwrap_err();
    assert_eq!(
        failure.to_string(),
        format!(
            "(ssh import {file}): expected the passphrase of the key | received: one that \
             does not decrypt it; nothing was sent"
        )
    );
    assert!(!sent.contains("vault-create-ssh-key") && !failure.to_string().contains("wrong"));

    let (result, _, _, prompts) = converse_new_key(&import("missing_key", None), &[unlocked], "");
    let message = result.unwrap_err().to_string();
    assert!(
        message.starts_with(&format!(
            "(ssh import {}) (key file): expected a readable file at",
            fixture_path("missing_key")
        )),
        "received: {message}"
    );
    assert!(prompts.is_empty());

    // A locked vault is reported before any passphrase is typed.
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (result, _, _, prompts) = converse_new_key(&import("id_ed25519", None), &[locked], "");
    assert!(matches!(result, Err(Failure::VaultNotReady(_))), "received: {result:?}");
    assert!(prompts.is_empty());
}

#[test]
fn importing_a_security_key_file_points_to_the_configuration_entry_that_serves_it() {
    let words = unreadable_import_words("id_ed25519_sk", &KeyError::SecurityKey);
    assert!(
        words.starts_with(
            "(ssh import id_ed25519_sk) (private key): expected a key the agent signs with"
        ) && words.ends_with(
            "add a [keys.<name>] entry with source = \"security-key\" and path = \
                 \"id_ed25519_sk\" to the configuration"
        ),
        "(security key file): expected the refusal and the entry to add | received: {words}"
    );
    let other = unreadable_import_words("id_x", &KeyError::Unencrypted);
    assert!(
        !other.contains("security-key"),
        "(another read failure): expected no hint | received: {other}"
    );
}

#[test]
fn an_imported_key_without_a_comment_is_named_after_its_file() {
    let key = NewKey::from_openssh_text(
        &std::fs::read_to_string(fixture_path("id_ed25519_plain")).unwrap(),
    )
    .unwrap();
    assert_eq!(imported_key_name("keys/id_work.key", &key), "fixture unencrypted");
    let generated =
        NewKey::generate(chaveiro_ssh::new_key::NewKeyAlgorithm::Ed25519, &mut test_rng()).unwrap();
    assert_eq!(imported_key_name("keys/id_work.key", &generated), "id_work");
}

fn test_rng() -> impl rand_core::CryptoRng {
    rand_core::UnwrapErr(getrandom::SysRng)
}
