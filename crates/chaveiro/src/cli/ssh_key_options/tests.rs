// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::SecretText;

use super::*;
use crate::cli::test_support::{parse_all, parse_line};

#[test]
fn ssh_new_and_import_take_a_name_or_file_their_policy_and_item_options() {
    let new = parse_all(&[
        "ssh",
        "new",
        "laptop",
        "--gate",
        "none",
        "--origins",
        "local, wsl",
        "--retain=8h",
        "--no-burst",
        "--favorite",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        new,
        Command::SshNew {
            key: VaultNewSshKey {
                name: "laptop".into(),
                material: SshKeyMaterial::Generate { algorithm: "ed25519".into() },
                notes: None,
                favorite: true,
                policy: VaultSshKeyPolicy {
                    gate: Some("none".into()),
                    retain: Some("8h".into()),
                    origins: Some(vec!["local".into(), "wsl".into()]),
                    burst: Some(false),
                    ..VaultSshKeyPolicy::default()
                },
                folder: None,
            },
        }
    );
    let Ok(Command::SshNew { key, .. }) = parse_line("ssh new x --type rsa") else {
        panic!("(ssh new --type rsa): expected the command, refused by the agent");
    };
    assert_eq!(key.material, SshKeyMaterial::Generate { algorithm: "rsa".into() });
    // `--source vault` is the default, said out loud.
    assert_eq!(
        parse_line("ssh new x --source vault").unwrap(),
        parse_line("ssh new x").unwrap(),
        "(ssh new --source vault): expected the same command as ssh new"
    );

    assert_eq!(
        parse_all(&[
            "ssh",
            "import",
            "~/.ssh/id_ed25519",
            "--name",
            "work",
            "--notes",
            "from the old laptop",
            "--relock-on",
            "lock,sleep",
            "--max-retain",
            "1d",
            "--prompt",
            "terminal",
            "--burst",
        ])
        .unwrap(),
        Command::SshImport {
            file: "~/.ssh/id_ed25519".into(),
            name: Some("work".into()),
            notes: Some(SecretText::new("from the old laptop".into())),
            favorite: false,
            policy: VaultSshKeyPolicy {
                max_retain: Some("1d".into()),
                relock_on: Some(vec!["lock".into(), "sleep".into()]),
                prompt: Some("terminal".into()),
                burst: Some(true),
                ..VaultSshKeyPolicy::default()
            },
            folder: None,
        }
    );
}

#[test]
fn ssh_new_and_import_take_a_folder_path_and_no_folder_stays_none() {
    let Ok(Command::SshNew { key, .. }) = parse_line("ssh new laptop --folder Work/Servers") else {
        panic!("(ssh new --folder): expected the command");
    };
    assert_eq!(key.folder.as_deref(), Some("Work/Servers"));
    let Ok(Command::SshImport { folder, .. }) = parse_line("ssh import key --folder=Home") else {
        panic!("(ssh import --folder): expected the command");
    };
    assert_eq!(folder.as_deref(), Some("Home"));
    let Ok(Command::SshNew { key, .. }) = parse_line("ssh new laptop") else {
        panic!("(ssh new): expected the command");
    };
    assert_eq!(key.folder, None, "(ssh new without --folder)");

    // `--no-folder` has nothing to undo on a new key.
    for words in ["ssh new laptop --no-folder", "ssh import k --no-folder"] {
        let error = parse_line(words).unwrap_err();
        assert!(
            error.starts_with("(--no-folder): expected it with vault edit or vault list"),
            "({words:?}): received {error}"
        );
    }
    let error = parse_line("ssh new laptop --folder").unwrap_err();
    assert_eq!(error, "(--folder): expected a folder after it | received: nothing");
}

#[test]
fn ssh_key_options_belong_to_ssh_new_and_import() {
    for (words, error) in [
        (
            "ssh keys --gate none",
            "(--gate): expected it with ssh new, ssh import or vault edit --type ssh-key | \
             received: it with ssh keys",
        ),
        (
            "ssh import key --type ed25519",
            "(--type): expected it with ssh new | received: it with ssh import, where the \
             file says the type",
        ),
        (
            "vault add Mail --type ed25519",
            "(--type): expected login | note | card | identity | ssh-key | received: \
             \"ed25519\"",
        ),
        (
            "vault rm Mail --type card",
            "(--type): expected it with ssh new, vault add or vault edit | received: it with \
             vault rm",
        ),
        (
            "ssh new laptop --name other",
            "(--name): expected it with vault edit or ssh import | received: it with ssh new",
        ),
        (
            "ssh new laptop --username ana",
            "(--username): expected it with vault add or vault edit | received: it with ssh \
             new",
        ),
        (
            "ssh import key --no-favorite",
            "(--no-favorite): expected it with vault edit | received: it with ssh import",
        ),
        ("ssh new", "(ssh new): expected <name> | received: none"),
        (
            "ssh import a b",
            "(ssh import): expected <file> | received: 2 more arguments; options that \
             carry a value take it as --option=value",
        ),
        ("ssh new x --gate", "(--gate): expected a gate after it | received: nothing"),
    ] {
        assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
    }
}

#[test]
fn an_ssh_key_edit_takes_its_name_notes_folder_and_policy_options() {
    assert_eq!(
        parse_all(&[
            "vault",
            "edit",
            "deploy",
            "--type",
            "ssh-key",
            "--name",
            "deploy prod",
            "--notes",
            "--folder",
            "Work/Servers",
            "--gate",
            "confirm",
            "--origins",
            "local, wsl",
            "--no-burst",
            "--reset-policy",
            "max-retain,relock-on",
            "--reset-policy",
            "prompt",
        ]),
        Ok(Command::VaultEditItem {
            item: "deploy".into(),
            changes: ItemChanges::SshKey(VaultSshKeyChanges {
                name: Some("deploy prod".into()),
                folder: Some("Work/Servers".into()),
                policy: VaultSshKeyPolicy {
                    gate: Some("confirm".into()),
                    origins: Some(vec!["local".into(), "wsl".into()]),
                    burst: Some(false),
                    ..VaultSshKeyPolicy::default()
                },
                reset_policy: vec!["max_retain".into(), "relock_on".into(), "prompt".into()],
                ..VaultSshKeyChanges::default()
            }),
            asked: vec![AskedSecret::Notes],
            secrets_stdin: false,
        })
    );
    // A script gives the notes on standard input, as for any other kind.
    let from_stdin = parse_line("vault edit k --type ssh-key --notes --secrets-stdin");
    assert!(
        matches!(
            &from_stdin,
            Ok(Command::VaultEditItem { asked, secrets_stdin: true, .. })
                if asked == &[AskedSecret::Notes]
        ),
        "(--notes --secrets-stdin): expected the notes read from standard input | received: \
         {from_stdin:?}"
    );
    let no_folder = parse_line("vault edit k --type ssh-key --no-folder");
    assert!(
        matches!(
            &no_folder,
            Ok(Command::VaultEditItem { changes: ItemChanges::SshKey(changes), .. })
                if changes.folder.as_deref() == Some("")
        ),
        "(--no-folder): expected the folder emptied | received: {no_folder:?}"
    );
    assert_eq!(
        parse_line("vault edit k --type ssh-key").unwrap_err(),
        "(vault edit k --type ssh-key): expected a field to change, such as --gate, \
         --reset-policy or --name | received: none"
    );
    assert!(
        parse_line("vault add k --type ssh-key")
            .unwrap_err()
            .contains("expected ssh new <name> or ssh import <file>"),
    );
    // What an SSH key item does not hold, and the policy on other kinds, are refused.
    let favorite = parse_line("vault edit k --type ssh-key --favorite");
    assert!(favorite.unwrap_err().contains("--favorite"));
    let on_note = parse_line("vault edit n --type note --name m --gate none");
    assert!(
        on_note.as_ref().unwrap_err().contains("vault edit --type ssh-key"),
        "(--gate on a note): received: {on_note:?}"
    );
    let on_new = parse_line("ssh new k --reset-policy gate");
    assert!(
        on_new.as_ref().unwrap_err().contains("vault edit --type ssh-key"),
        "(--reset-policy on ssh new): received: {on_new:?}"
    );
    assert!(parse_line("vault edit k --type key").unwrap_err().contains("ssh-key"));
}
