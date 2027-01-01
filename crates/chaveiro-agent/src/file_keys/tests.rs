// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Request, Response, SshKeySource};

use crate::daemon::tests::Sandbox;
use crate::test_support::{
    DialogAnswer, ScriptedDialog, ask, config_text, copy_key_fixture, expect_error, gate_of,
    policy_audit_lines, start,
};

const PLAIN_CONFIG: &str = "# my agent\n[agent]\nprompter = \"{prompter}\"\n";

fn add(name: &str, path: &str, gate: Option<&str>, allow_unencrypted: bool) -> Request {
    Request::SshAdd {
        name: name.into(),
        path: path.into(),
        gate: gate.map(str::to_owned),
        retain: None,
        origins: Vec::new(),
        allow_unencrypted,
    }
}

#[test]
fn adding_a_key_with_the_defaults_writes_the_entry_and_serves_it_without_a_dialog() {
    let sandbox = Sandbox::new("ssh-add", PLAIN_CONFIG);
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);

    let response = ask(&daemon, &add("work", "~/id_ed25519", None, false));

    let Response::SshKeyAdded { key, .. } = response else {
        panic!("(response): expected SshKeyAdded | received: {response:?}");
    };
    assert_eq!((key.name.as_str(), key.source), ("work", SshKeySource::File));
    let text = config_text(&sandbox);
    assert!(text.starts_with("# my agent\n"), "(file): expected comments kept | received: {text}");
    assert!(text.ends_with("[keys.work]\npath = \"~/id_ed25519\"\n"), "received: {text}");
    assert!(dialog.shown().is_empty(), "(dialog): expected none for a default entry");
    assert!(!daemon.state().file_is_held_back(), "(baseline): expected the entry approved");
    let audit = policy_audit_lines(&sandbox);
    assert!(audit.last().unwrap().contains("added the key file"), "received: {audit:?}");
}

#[test]
fn adding_a_looser_key_asks_and_a_refusal_writes_nothing() {
    let sandbox = Sandbox::new("ssh-add-deny", PLAIN_CONFIG);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog);
    let before = config_text(&sandbox);

    let response = ask(&daemon, &add("work", "~/id_ed25519", Some("none"), false));

    expect_error(&response, ErrorCode::NotApproved, "user-denied");
    assert_eq!(config_text(&sandbox), before, "(file): expected it untouched");
    assert!(daemon.state().agent.statuses().is_empty());
    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "received: {shown:?}");
    assert!(matches!(shown[0].action, prompt::Action::ReloadConfiguration { .. }));
}

#[test]
fn an_approved_looser_key_is_written() {
    let sandbox = Sandbox::new("ssh-add-approve", PLAIN_CONFIG);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);

    let response = ask(&daemon, &add("work", "~/id_ed25519", Some("none"), false));

    assert!(matches!(response, Response::SshKeyAdded { .. }), "received: {response:?}");
    assert!(config_text(&sandbox).contains("gate = \"none\""));
}

#[test]
fn a_key_that_would_not_load_is_refused_before_anything_is_written() {
    let sandbox = Sandbox::new("ssh-add-unusable", PLAIN_CONFIG);
    let home = sandbox.options.home.clone();
    copy_key_fixture("id_ed25519_plain", &home);
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);
    let made = ask(&daemon, &add("work", "~/id_ed25519", None, false));
    assert!(matches!(made, Response::SshKeyAdded { .. }), "(setup): received: {made:?}");
    let before = config_text(&sandbox);

    let cases = [
        (add("other", "~/missing", None, false), "key-unusable"),
        // Unencrypted, and nobody said that is wanted.
        (add("plain", "~/id_ed25519_plain", None, false), "key-unusable"),
        // The same key as `work`.
        (add("twin", "~/id_ed25519", None, false), "key-unusable"),
        (add("work", "~/id_ed25519_plain", None, true), "entry-exists"),
        (add("rel", "id_ed25519", None, false), "relative-path"),
    ];
    for (request, reason) in cases {
        let response = ask(&daemon, &request);
        match &response {
            Response::Error(error) => assert_eq!(
                error.reason.as_deref(),
                Some(reason),
                "(add {request:?}): received: {error:?}"
            ),
            other => panic!("(add {request:?}): expected {reason} | received: {other:?}"),
        }
    }
    assert_eq!(config_text(&sandbox), before);
}

#[test]
fn a_file_edited_since_the_agent_loaded_it_is_not_added_to() {
    let sandbox = Sandbox::new("ssh-add-stale", PLAIN_CONFIG);
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);
    let edited = format!("{}# later\n", config_text(&sandbox));
    fs::write(&sandbox.options.config_file, &edited).unwrap();

    let response = ask(&daemon, &add("work", "~/id_ed25519", None, false));

    expect_error(&response, ErrorCode::Failed, "config-changed");
    assert_eq!(config_text(&sandbox), edited);
}

#[test]
fn the_first_key_creates_the_configuration_file() {
    let sandbox = Sandbox::new("ssh-add-first", PLAIN_CONFIG);
    fs::remove_dir_all(sandbox.options.config_file.parent().unwrap()).unwrap();
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);

    let response = ask(&daemon, &add("work", "~/id_ed25519", None, false));

    assert!(matches!(response, Response::SshKeyAdded { .. }), "received: {response:?}");
    assert_eq!(config_text(&sandbox), "[keys.work]\npath = \"~/id_ed25519\"\n");
}

#[test]
fn removing_a_key_file_removes_its_entry_and_keeps_the_file() {
    let sandbox = Sandbox::new("ssh-rm-file", PLAIN_CONFIG);
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);
    let made = ask(&daemon, &add("work", "~/id_ed25519", None, false));
    assert!(matches!(made, Response::SshKeyAdded { .. }), "(setup): received: {made:?}");

    let response = ask(&daemon, &Request::SshTpmDelete { name: "work".into() });

    assert_eq!(
        response,
        Response::SshEntryRemoved { name: "work".into(), path: "~/id_ed25519".into() }
    );
    assert!(!config_text(&sandbox).contains("keys.work"));
    assert!(sandbox.key_file().is_file(), "(key file): expected it kept");
    assert!(daemon.state().agent.statuses().is_empty());
}

/// A key the file loosens while its key file is away loads only once the file is back. An
/// edit of another entry, which asks about that entry alone or nothing at all, must not
/// serve it as the file says.
#[test]
fn removing_an_entry_does_not_loosen_a_key_whose_file_came_back() {
    let sandbox = Sandbox::new(
        "ssh-rm-key-came-back",
        &format!(
            "{PLAIN_CONFIG}[keys.spare]\npath = \"~/id_ed25519\"\n\n[keys.loosened]\n\
             path = \"~/id_ed25519_plain\"\nallow_unencrypted = true\ngate = \"none\"\n"
        ),
    );
    let dialog = ScriptedDialog::answering(&[]);
    let daemon = start(&sandbox, &dialog);
    let served = || -> Vec<(String, String)> {
        let keys = daemon.state().agent.statuses();
        keys.iter().map(|key| (key.name.clone(), key.policy.gate.to_string())).collect()
    };
    assert_eq!(
        served(),
        [("spare".to_owned(), "confirm".to_owned())],
        "(start with a key file away): expected the other key alone"
    );
    copy_key_fixture("id_ed25519_plain", &sandbox.options.home);

    let response = ask(&daemon, &Request::SshTpmDelete { name: "spare".into() });

    assert!(matches!(response, Response::SshEntryRemoved { .. }), "received: {response:?}");
    assert_eq!(
        served(),
        [("loosened".to_owned(), "confirm".to_owned())],
        "(key whose file came back): expected the gate of a key nobody approved, not the file's"
    );
    assert!(dialog.shown().is_empty(), "(dialog): expected none");
}

/// `ssh-add` asks about the whole file it writes, and loads the keys once more after the
/// dialog.
#[test]
fn a_key_file_put_back_while_ssh_add_asks_is_not_served_as_the_file_says() {
    let sandbox = Sandbox::new(
        "ssh-add-key-came-back",
        &format!(
            "{PLAIN_CONFIG}\n[keys.back]\npath = \"~/id_ed25519_plain\"\n\
             allow_unencrypted = true\ngate = \"none\"\n"
        ),
    );
    let home = sandbox.options.home.clone();
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    dialog.while_open(move || drop(copy_key_fixture("id_ed25519_plain", &home)));

    let response = ask(&daemon, &add("work", "~/id_ed25519", Some("none"), false));

    assert!(matches!(response, Response::SshKeyAdded { .. }), "received: {response:?}");
    assert_eq!(gate_of(&daemon, "work"), "none", "(key shown)");
    assert_eq!(gate_of(&daemon, "back"), "confirm", "(key not shown): expected the default gate");
}
