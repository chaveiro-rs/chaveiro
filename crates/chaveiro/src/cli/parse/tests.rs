// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::cli::KeyFileToAdd;
use crate::cli::test_support::{parse_all, parse_line};

#[test]
fn git_credential_takes_the_operation_git_appends() {
    let line = "git-credential --vault work get".split(' ').map(OsString::from);
    let invocation = parse_invocation(line).unwrap();
    assert_eq!(invocation.vault.as_deref(), Some("work"));
    assert_eq!(invocation.command, Command::GitCredential { operation: "get".into() });
    assert!(parse_line("git-credential").is_err(), "expected an operation");
    assert!(parse_line("git-credential get extra").is_err(), "expected one operation");
}

#[test]
fn run_takes_its_variables_then_the_program_with_its_own_options() {
    let line = [
        "run",
        "--env",
        "A=item/password",
        "--env-file",
        "env",
        "--vault",
        "work",
        "--",
        "gh",
        "--json",
        "--vault",
        "x",
        "--",
    ];
    let invocation = parse_invocation(line.iter().map(OsString::from)).unwrap();
    assert_eq!(invocation.vault.as_deref(), Some("work"));
    assert_eq!(
        invocation.command,
        Command::Run {
            env: vec!["A=item/password".into()],
            env_files: vec!["env".into()],
            program: ["gh", "--json", "--vault", "x", "--"].map(OsString::from).to_vec(),
        }
    );
    for (line, expected) in [
        (&["run", "--env", "A=i/password", "gh"][..], "no program after --"),
        (&["run", "--env", "A=i/password", "--"], "no program after --"),
        (&["run", "--", "gh"], "received: neither"),
        (&["run", "--env", "PATH=i/password", "--", "gh"], "what code programs load"),
        (&["run", "--env", "A=item", "--", "gh"], "NAME=<item>/<field>"),
        (&["run", "--json", "--env", "A=i/password", "--", "gh"], "--json"),
        (&["status", "--env", "A=i/password"], "--env"),
    ] {
        let error = parse_invocation(line.iter().map(OsString::from)).unwrap_err();
        assert!(error.contains(expected), "({line:?}): received: {error}");
    }
}

#[test]
fn vault_approve_takes_its_vault_by_name_once() {
    let invocation = |arguments: &str| {
        parse_invocation(arguments.split_whitespace().map(OsString::from))
            .map(|invocation| (invocation.command, invocation.vault))
    };
    assert_eq!(
        invocation("vault approve work --vault work"),
        Ok((Command::VaultApproveSource, Some("work".to_owned())))
    );
    assert_eq!(
        invocation("vault approve work --vault home"),
        Err("(vault approve): expected one vault, named once | received: \"work\" and \
             --vault \"home\""
            .to_owned())
    );
    let two = invocation("vault approve work home");
    assert!(
        matches!(&two, Err(message) if message.contains("expected [<vault>] | received: 2")),
        "(two vaults): expected the usage error | received: {two:?}"
    );
}

/// #208: `--vault <name>` goes anywhere on the line of a command that acts on a vault,
/// and is a usage error on one that does not.
#[test]
fn vault_names_the_vault_of_a_vault_command_and_nothing_else() {
    let invocation = |arguments: &str| {
        parse_invocation(arguments.split_whitespace().map(OsString::from))
            .map(|invocation| (invocation.command, invocation.vault))
    };
    let work = Some("work".to_owned());
    assert_eq!(invocation("vault unlock"), Ok((Command::VaultUnlock, None)));
    assert_eq!(invocation("--vault work vault lock"), Ok((Command::VaultLock, work.clone())));
    assert_eq!(invocation("vault lock --vault=work"), Ok((Command::VaultLock, work.clone())));
    for arguments in [
        "vault --vault work",
        "vault status --vault work",
        "vault login --vault work",
        "vault login --api-key --vault work",
        "vault logout --vault work",
        "vault sync --vault work",
        "vault approve --vault work",
        "vault approve work",
        "vault list --vault work",
        "vault get GitHub --vault work",
        "vault add GitHub --vault work",
        "vault edit GitHub --vault work --username ana",
        "vault edit deploy --type ssh-key --gate none --vault work",
        "vault rm GitHub --vault work",
        "vault restore GitHub --vault work",
        "vault quick-unlock --vault work",
        "vault quick-unlock enable --vault work",
        "vault quick-unlock disable --vault work",
        "vault keepass change-key --vault work",
        "ssh new laptop --vault work",
        "ssh import id_ed25519 --vault work",
    ] {
        let parsed = invocation(arguments);
        assert!(
            matches!(&parsed, Ok((_, vault)) if *vault == work),
            "({arguments:?}): expected the vault work | received: {parsed:?}"
        );
    }
    let vault_commands = one_of(&commands_that(|row| row.takes_vault));
    for (arguments, command) in [
        ("status --vault work", "status"),
        ("ssh keys --vault work", "ssh keys"),
        ("ssh lock --vault work", "ssh lock"),
        ("vault generate --vault work", "vault generate"),
        ("vault keepass create new.kdbx --vault work", "vault keepass create"),
        ("log --vault work", "log"),
    ] {
        assert_eq!(
            invocation(arguments),
            Err(format!(
                "(--vault): expected it with {vault_commands} | received: it with {command}"
            )),
            "({arguments:?})"
        );
    }
    assert_eq!(
        invocation("vault unlock --vault"),
        Err("(--vault): expected a vault's name after it | received: nothing".to_owned())
    );
    assert_eq!(
        invocation("vault unlock --vault="),
        Err("(--vault): expected the name of a vault, such as work | received: an empty name"
            .to_owned())
    );
}

#[test]
fn every_command_is_recognized() {
    let list = |search: Option<&str>, trash, folder: Option<&str>| Command::VaultList {
        search: search.map(str::to_owned),
        in_notes: false,
        trash,
        folder: folder.map(str::to_owned),
    };
    let get = |item: &str, field: &str| Command::VaultGet {
        item: item.into(),
        field: field.into(),
        copy: false,
        show: false,
        previous: None,
    };
    let unlock = |keep_for: Option<&str>| Command::SshUnlock {
        key: "work".into(),
        keep_for: keep_for.map(str::to_owned),
    };
    let cases: [(&str, Command); 66] = [
        ("stop --force", Command::ForceStop { ansi_code_page: false }),
        ("--force stop", Command::ForceStop { ansi_code_page: false }),
        ("stop --force --ansi-code-page", Command::ForceStop { ansi_code_page: true }),
        ("ssh unlock work", unlock(None)),
        ("ssh unlock work --for 1h", unlock(Some("1h"))),
        ("--for=90m ssh unlock work", unlock(Some("1h30m"))),
        ("ssh unlock work --for logout", unlock(Some("session"))),
        ("vault list", list(None, false, None)),
        ("vault list --trash git", list(Some("git"), true, None)),
        ("vault list --folder Work/Servers", list(None, false, Some("Work/Servers"))),
        ("vault list git --no-folder", list(Some("git"), false, Some(""))),
        ("vault restore GitHub --json", Command::VaultRestore { item: "GitHub".into() }),
        ("vault get GitHub", get("GitHub", DEFAULT_VAULT_FIELD)),
        ("vault get GitHub totp", get("GitHub", "totp")),
        ("--json vault get GitHub totp", get("GitHub", "totp")),
        ("vault login", Command::VaultLogin { email: None, accept_kdf_change: false }),
        (
            "vault login ana@example.com --accept-kdf-change",
            Command::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: true },
        ),
        ("vault logout", Command::VaultLogout),
        ("vault sync", Command::VaultSync),
        ("vault approve", Command::VaultApproveSource),
        ("vault quick-unlock", Command::VaultQuickUnlock(QuickUnlockAction::Status)),
        ("vault quick-unlock status --json", Command::VaultQuickUnlock(QuickUnlockAction::Status)),
        (
            "vault quick-unlock enable",
            Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes: false }),
        ),
        (
            "vault quick-unlock enable --yes",
            Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes: true }),
        ),
        ("vault quick-unlock disable", Command::VaultQuickUnlock(QuickUnlockAction::Disable)),
        ("vault", Command::VaultStatus),
        ("vault status", Command::VaultStatus),
        ("vault unlock", Command::VaultUnlock),
        ("vault lock", Command::VaultLock),
        ("autostart", Command::Autostart(AutostartAction::Status)),
        ("autostart enable", Command::Autostart(AutostartAction::Enable)),
        ("autostart disable", Command::Autostart(AutostartAction::Disable)),
        ("wsl install", Command::Wsl(WslAction::Install { distribution: None })),
        (
            "wsl install Ubuntu-24.04",
            Command::Wsl(WslAction::Install { distribution: Some("Ubuntu-24.04".into()) }),
        ),
        ("wsl status", Command::Wsl(WslAction::Status { distribution: None })),
        ("wsl uninstall", Command::Wsl(WslAction::Uninstall { distribution: None })),
        ("update check", Command::Update { action: UpdateAction::Check { channel: None } }),
        ("update stage", Command::Update { action: UpdateAction::Stage }),
        ("update apply", Command::Update { action: UpdateAction::Apply { yes: false } }),
        (
            "update apply --yes --json",
            Command::Update { action: UpdateAction::Apply { yes: true } },
        ),
        ("update check --json", Command::Update { action: UpdateAction::Check { channel: None } }),
        (
            "update check --channel beta",
            Command::Update { action: UpdateAction::Check { channel: Some(UpdateChannel::Beta) } },
        ),
        (
            "update check --channel=stable --json",
            Command::Update {
                action: UpdateAction::Check { channel: Some(UpdateChannel::Stable) },
            },
        ),
        ("", Command::Help),
        ("help", Command::Help),
        ("status", Command::Status),
        ("ssh", Command::SshKeys { format: KeysFormat::Table }),
        ("ssh keys", Command::SshKeys { format: KeysFormat::Table }),
        ("ssh status", Command::SshKeys { format: KeysFormat::Table }),
        ("ssh lock", Command::SshLock { key: None }),
        ("ssh lock work", Command::SshLock { key: Some("work".into()) }),
        ("ssh setup", Command::SshSetup),
        (
            "ssh add key",
            Command::SshAdd(KeyFileToAdd { file: "key".into(), ..KeyFileToAdd::default() }),
        ),
        (
            "ssh add key --name work --gate none --retain session --origins local,wsl --allow-unencrypted",
            Command::SshAdd(KeyFileToAdd {
                file: "key".into(),
                name: Some("work".into()),
                gate: Some("none".into()),
                retain: Some("session".into()),
                origins: vec!["local".into(), "wsl".into()],
                allow_unencrypted: true,
            }),
        ),
        ("ssh setup --apply", Command::SshSetupApply { yes: false, signing_key: None }),
        (
            "ssh setup --apply --yes --signing-key work",
            Command::SshSetupApply { yes: true, signing_key: Some("work".into()) },
        ),
        ("ssh setup --undo --yes", Command::SshSetupUndo { yes: true }),
        ("browser setup", Command::BrowserSetup),
        ("browser setup --apply", Command::BrowserSetupApply { yes: false }),
        ("browser setup --apply --yes", Command::BrowserSetupApply { yes: true }),
        ("browser setup --undo", Command::BrowserSetupUndo { yes: false }),
        ("log", Command::Log { lines: DEFAULT_LOG_LINES }),
        ("reload", Command::Reload),
        ("stop", Command::Stop),
        ("gui", Command::Gui),
        ("--version", Command::Version),
    ];
    for (arguments, expected) in cases {
        assert_eq!(parse_line(arguments), Ok(expected), "arguments {arguments:?}");
    }
    assert_eq!(
        parse_all(&["vault", "list", "git hub", "--json"]),
        Ok(list(Some("git hub"), false, None))
    );
    assert_eq!(parse_all(&["vault", "get", "Bank", "PIN code"]), Ok(get("Bank", "PIN code")));
}

#[test]
fn a_single_sign_on_takes_an_organization_identifier_and_no_other_way_in() {
    assert_eq!(
        parse_line("vault login --sso"),
        Ok(Command::VaultLoginSso { organization: None, accept_kdf_change: false })
    );
    assert_eq!(
        parse_line("vault login --sso acme --accept-kdf-change"),
        Ok(Command::VaultLoginSso {
            organization: Some("acme".to_owned()),
            accept_kdf_change: true
        })
    );
    assert_eq!(
        parse_line("vault login --sso --api-key").unwrap_err(),
        "(vault login): expected one of --api-key | --sso | received: both"
    );
    assert_eq!(
        parse_line("vault unlock --sso").unwrap_err(),
        "(--sso): expected it with vault login | received: it with vault unlock"
    );
}

#[test]
fn an_api_key_login_takes_no_email_and_the_flag_belongs_to_vault_login() {
    assert_eq!(
        parse_line("vault login --api-key"),
        Ok(Command::VaultLoginApiKey { accept_kdf_change: false })
    );
    assert_eq!(
        parse_line("--api-key --accept-kdf-change vault login"),
        Ok(Command::VaultLoginApiKey { accept_kdf_change: true })
    );
    assert_eq!(
        parse_line("vault login ana@example.com --api-key").unwrap_err(),
        "(vault login --api-key): expected no email, the key names the account | received: \
         an email"
    );
    assert_eq!(
        parse_line("vault unlock --api-key").unwrap_err(),
        "(--api-key): expected it with vault login | received: it with vault unlock"
    );
    // A key given as a value is not an option the parser knows how to take.
    assert!(parse_line("vault login --api-key=user.1").is_err());
}

#[test]
fn options_are_accepted_before_and_after_the_command() {
    assert_eq!(parse_line("--json status"), Ok(Command::Status));
    assert_eq!(parse_line("status --json"), Ok(Command::Status));
    assert_eq!(
        parse_line("ssh keys --public"),
        Ok(Command::SshKeys { format: KeysFormat::Public })
    );
    assert_eq!(parse_line("ssh --json keys"), Ok(Command::SshKeys { format: KeysFormat::Json }));
    for spelling in ["log -n 5", "log -n5", "log --lines=5"] {
        assert_eq!(parse_line(spelling), Ok(Command::Log { lines: 5 }));
    }
    assert_eq!(parse_line("log --json"), Ok(Command::Log { lines: 20 }));
    assert_eq!(parse_line("vault --json"), Ok(Command::VaultStatus));
}

#[test]
fn help_and_version_win_over_what_follows() {
    assert_eq!(parse_line("--help teleport"), Ok(Command::Help));
    assert_eq!(parse_line("-h"), Ok(Command::Help));
    assert_eq!(parse_line("-V"), Ok(Command::Version));
}

#[test]
fn unknown_command_names_the_known_ones() {
    assert_eq!(
        parse_line("ssh unlock").unwrap_err(),
        "(ssh unlock): expected <key> | received: none"
    );
    // A wrong `vault import` was said to name no command.
    assert_eq!(
        parse_line("vault import").unwrap_err(),
        "(vault import): expected <file> | received: none"
    );
    let error = parse_line("vault open").unwrap_err();
    assert!(
        error.starts_with("(vault): expected status, unlock, lock, ")
            && error.contains(" import <file>, export <file>, ")
            && error.ends_with(" | received: 1 more word that names no command"),
        "received: {error}"
    );
    let commands = every_command();
    assert!(commands.contains(" | git-credential get|store|erase | "), "{commands}");
    assert_eq!(
        parse_line("stauts now").unwrap_err(),
        format!("(command): expected {commands} | received: an unknown command of 2 words")
    );
    // One word is "1 word", not "1 words".
    assert_eq!(
        parse_line("stauts").unwrap_err(),
        format!("(command): expected {commands} | received: an unknown command of 1 word")
    );
    // An item is required, and one field at a time.
    assert_eq!(
        parse_line("vault get").unwrap_err(),
        "(vault get): expected <item> [<field>] | received: none"
    );
    assert_eq!(
        parse_line("vault get a b c").unwrap_err(),
        "(vault get): expected <item> [<field>] | received: 3 more arguments; options that \
         carry a value take it as --option=value"
    );
    assert!(parse_line("autostart now").unwrap_err().starts_with("(autostart): expected"));
    assert!(parse_line("wsl").unwrap_err().starts_with("(wsl): expected"));
    assert!(parse_line("wsl install one two").unwrap_err().starts_with("(wsl install): expected"));
    // `update` needs a word of its own.
    for words in ["update", "update apply now", "update now"] {
        let error = parse_line(words).unwrap_err();
        assert!(
            error.starts_with("(update"),
            "(update {words:?}): expected an error naming the command | received: {error}"
        );
    }
    assert!(parse_line("update stage --yes").unwrap_err().starts_with("(--yes): expected"),);
    assert_eq!(
        parse_line("vault logout x").unwrap_err(),
        "(vault logout): expected nothing after it | received: 1 more argument; options that \
         carry a value take it as --option=value"
    );
}

#[test]
fn a_word_that_is_not_utf8_is_refused_and_not_shown() {
    #[cfg(unix)]
    let path: OsString = std::os::unix::ffi::OsStringExt::from_vec(b"backup\xff.json".into());
    #[cfg(windows)]
    let path: OsString = {
        let units: Vec<u16> = "backup".encode_utf16().chain([0xd800]).collect();
        std::os::windows::ffi::OsStringExt::from_wide(&units)
    };
    for command in ["vault export", "vault import", "vault keepass create"] {
        let words = command.split(' ').map(OsString::from).chain([path.clone()]);
        assert_eq!(
            parse(words).unwrap_err(),
            "(argument): expected text | received: a word that is not UTF-8, not shown here",
            "({command})"
        );
    }
}

/// A secret given where an option's value was meant to go never reaches an error, in
/// any command.
#[test]
fn an_extra_argument_is_counted_never_shown() {
    const SECRET: &str = "JBSWY3DPEHPK3PXP-s3cr3t";
    let cases: [&[&str]; 9] = [
        &["vault", "add", "Mail", "--totp", SECRET],
        &["vault", "add", "Mail", SECRET],
        &["vault", "edit", "Mail", SECRET, "--username", "ana"],
        &["vault", "rm", "Mail", SECRET],
        &["vault", "get", "Mail", "password", SECRET],
        &["ssh", "unlock", "work", SECRET],
        &["status", SECRET],
        &[SECRET],
        &["vault", "unlock", SECRET, "--json"],
    ];
    for arguments in cases {
        let error = parse_all(arguments).unwrap_err();
        assert!(
            !error.contains(SECRET) && !error.contains("s3cr3t"),
            "({arguments:?}): expected an error without the extra argument | received: {error}"
        );
    }
    assert_eq!(
        parse_all(&["vault", "add", "Mail", "--totp", SECRET]).unwrap_err(),
        "(--totp): expected --totp alone to type it, or --secrets-stdin with a line \
         totp=<value> | received: a word right after it, not shown here"
    );
    assert_eq!(
        parse_all(&["vault", "add", "Mail", SECRET]).unwrap_err(),
        "(vault add): expected <name> | received: 2 more arguments; options that carry a \
         value take it as --option=value"
    );
    // After a bare --totp and another option, the hint points at --secrets-stdin.
    assert!(
        parse_all(&["vault", "add", "--totp", "--favorite", "Mail", SECRET])
            .unwrap_err()
            .ends_with(
                "a TOTP secret is typed after --totp alone, or read with --secrets-stdin \
                 with a line totp=<value>"
            )
    );
}

#[test]
fn unknown_option_and_bad_values_are_named() {
    let unknown = parse_line("status --verbose").unwrap_err();
    assert!(unknown.starts_with("(option): expected --json"), "received: {unknown}");
    assert!(unknown.contains("--verbose"), "received: {unknown}");
    assert_eq!(
        parse_line("log -n many").unwrap_err(),
        "(--lines): expected a number from 1 up | received: \"many\""
    );
    assert_eq!(
        parse_line("log -n 0").unwrap_err(),
        "(--lines): expected a number from 1 up | received: \"0\""
    );
    assert_eq!(
        parse_line("log -n").unwrap_err(),
        "(--lines): expected a number after it | received: nothing"
    );
    assert_eq!(
        parse_line("update check --channel nightly").unwrap_err(),
        "(--channel): expected \"stable\" or \"beta\" | received: \"nightly\""
    );
    assert_eq!(
        parse_line("update check --channel").unwrap_err(),
        "(--channel): expected stable or beta after it | received: nothing"
    );
    assert_eq!(
        parse_line("update stage --channel beta").unwrap_err(),
        "(--channel): expected it with update check | received: it with update stage"
    );
    for time in ["never", "0s", "soon", "-1h"] {
        assert_eq!(
            parse_all(&["ssh", "unlock", "work", "--for", time]).unwrap_err(),
            format!("(--for): expected a time such as 15m or 8h, or session | received: {time:?}")
        );
    }
    assert_eq!(
        parse_line("ssh unlock work --for").unwrap_err(),
        "(--for): expected a time after it | received: nothing"
    );
}

#[test]
fn vault_get_takes_copy_or_show_but_not_both_and_not_with_json() {
    let get = |copy, show| Command::VaultGet {
        item: "GitHub".into(),
        field: "password".into(),
        copy,
        show,
        previous: None,
    };
    assert_eq!(parse_line("vault get GitHub --copy"), Ok(get(true, false)));
    assert_eq!(parse_line("vault get --show GitHub"), Ok(get(false, true)));
    assert_eq!(parse_line("vault get GitHub --show --json"), Ok(get(false, true)));
    assert_eq!(
        parse_line("vault get GitHub --copy --show").unwrap_err(),
        "(--copy, --show): expected one way to release the field | received: both"
    );
    assert_eq!(
        parse_line("vault get GitHub --copy --json").unwrap_err(),
        "(--copy, --json): expected one way to release the field | received: both"
    );
}

/// Of two options a command ignores, the order of the checks decides which one is
/// reported, not the order of the arguments.
#[test]
fn of_two_misplaced_options_the_first_checked_is_reported() {
    for (line, reported) in [
        ("vault lock --into a --json", "--json"),
        ("vault lock --to b --top-level", "--top-level"),
        ("vault lock --keep password=both --to b", "--to"),
        ("vault lock --keep-password --key-file k", "--key-file"),
        ("vault lock --username a --cipher aes", "--cipher"),
        ("vault lock --gate none --username a", "--username"),
        ("vault lock --source tpm --gate none", "--gate"),
        ("vault lock --trash --pin --access presence --source tpm", "--source"),
        ("status --show --vault work --yes", "--yes"),
    ] {
        let error = parse_line(line).unwrap_err();
        assert!(
            error.starts_with(&format!("({reported}): expected it with ")),
            "({line}): expected {reported} reported | received: {error}"
        );
    }
}

#[test]
fn copy_and_show_belong_to_vault_get() {
    for option in ["--copy", "--show"] {
        assert_eq!(
            parse_all(&["vault", "list", option]).unwrap_err(),
            format!("({option}): expected it with vault get | received: it with vault list")
        );
    }
}

#[test]
fn a_tpm_key_is_made_and_deleted_by_name() {
    assert_eq!(
        parse_line("ssh new laptop --source tpm").unwrap(),
        Command::SshTpmNew { name: "laptop".into(), pin: false }
    );
    assert_eq!(
        parse_line("ssh new laptop --pin --source tpm --json").unwrap(),
        Command::SshTpmNew { name: "laptop".into(), pin: true }
    );
    assert_eq!(
        parse_line("ssh rm laptop").unwrap(),
        Command::SshTpmRemove { name: "laptop".into() }
    );
    assert_eq!(
        parse_line("ssh rm laptop --json").unwrap(),
        Command::SshTpmRemove { name: "laptop".into() }
    );
}

#[test]
fn a_secure_enclave_key_is_made_with_the_access_asked_and_presence_by_default() {
    assert_eq!(
        parse_line("ssh new mac --source secure-enclave").unwrap(),
        Command::SshEnclaveNew { name: "mac".into(), access: SshEnclaveAccess::Presence }
    );
    assert_eq!(
        parse_line("ssh new mac --access biometry --source secure-enclave --json").unwrap(),
        Command::SshEnclaveNew { name: "mac".into(), access: SshEnclaveAccess::Biometry }
    );
}

#[test]
fn a_secure_enclave_key_refuses_the_options_of_other_keys_and_a_bad_access() {
    for (arguments, expected) in [
        (
            "ssh new mac --source secure-enclave --access touch",
            "(--access): expected presence | biometry | received: \"touch\"",
        ),
        (
            "ssh new mac --access presence",
            "(--access): expected it with ssh new --source secure-enclave | received: it with ssh new",
        ),
        (
            "ssh new mac --source tpm --access presence",
            "(--access): expected it with ssh new --source secure-enclave | received: it with ssh new",
        ),
        (
            "ssh new mac --source secure-enclave --pin",
            "(--pin): expected it with ssh new --source tpm | received: it with ssh new",
        ),
        (
            "ssh new mac --source secure-enclave --gate none",
            "(--gate): expected it with ssh new for a key in a vault, ssh import or vault \
             edit --type ssh-key | received: it with ssh new",
        ),
        (
            "ssh new mac --source secure-enclave --folder Work",
            "(--folder): expected it with vault add, vault edit, vault list, ssh new or ssh \
             import | received: it with ssh new",
        ),
        (
            "ssh keys --access presence",
            "(--access): expected it with ssh new --source secure-enclave | received: it with ssh keys",
        ),
    ] {
        let error = parse_line(arguments).unwrap_err();
        assert!(
            error.starts_with(expected),
            "({arguments:?}): expected {expected:?} | received: {error}"
        );
    }
}

#[test]
fn a_tpm_key_refuses_the_options_of_a_vault_key_and_a_pin_elsewhere() {
    for (arguments, expected) in [
        (
            "ssh new laptop --source tpm --gate none",
            "(--gate): expected it with ssh new for a key in a vault, ssh import or vault \
             edit --type ssh-key | received: it with ssh new",
        ),
        (
            "ssh new laptop --source tpm --folder Work",
            "(--folder): expected it with vault add, vault edit, vault list, ssh new or ssh \
             import | received: it with ssh new",
        ),
        (
            "ssh new laptop --pin",
            "(--pin): expected it with ssh new --source tpm | received: it with ssh new",
        ),
        ("ssh new laptop --source tpm --vault work", "(--vault): expected it with"),
        (
            "ssh keys --source tpm",
            "(--source): expected it with ssh new | received: it with ssh keys",
        ),
        (
            "ssh new laptop --source enclave",
            "(--source): expected vault | tpm | secure-enclave | received: \"enclave\"",
        ),
        ("ssh rm", "(ssh rm): expected <name> | received: none"),
        ("browser", "(browser): expected list, revoke <name> or setup | received: none"),
        ("browser revoke", "(browser revoke): expected <name> | received: none"),
    ] {
        let error = parse_line(arguments).unwrap_err();
        assert!(
            error.starts_with(expected),
            "({arguments}): expected an error starting {expected:?} | received: {error:?}"
        );
    }
}

#[test]
fn the_setup_commands_refuse_options_that_do_not_go_with_them() {
    for (line, expected) in [
        ("ssh setup --yes", "(--yes): expected it with --apply or --undo"),
        ("ssh setup --apply --undo", "(--apply, --undo): expected one of them"),
        ("ssh setup --undo --signing-key work", "(--signing-key): expected it with ssh setup"),
        ("browser setup --yes", "(--yes): expected it with --apply or --undo"),
        ("browser setup --apply --undo", "(--apply, --undo): expected one of them"),
        ("browser setup --apply --signing-key work", "(--signing-key): expected it with ssh"),
        ("browser setup --vault work", "(--vault): expected it with"),
        ("browser setup --json", "(--json): expected it with"),
        ("browser list --apply", "(--apply): expected it with ssh setup or browser setup"),
    ] {
        let error = parse_line(line).unwrap_err();
        assert!(error.starts_with(expected), "({line}): received: {error}");
    }
}

#[test]
fn browser_commands_take_a_vault_and_json() {
    for (line, command) in [
        ("browser list", Command::BrowserList),
        ("browser revoke Edge", Command::BrowserRevoke { profile: "Edge".into() }),
    ] {
        let words = format!("{line} --vault work --json");
        let parsed = parse_invocation(words.split(' ').map(OsString::from)).unwrap();
        let expected = Invocation { command, vault: Some("work".into()), json: true };
        assert_eq!(parsed, expected, "({words})");
    }
}

#[test]
fn option_on_a_command_that_ignores_it_is_refused() {
    for command in ["stop", "vault unlock"] {
        assert_eq!(
            parse_line(&format!("{command} --json")).unwrap_err(),
            format!(
                "(--json): expected it with status, ssh keys, ssh status, ssh new, ssh import, ssh add, ssh rm, vault, vault status, vault list, vault get, vault add, vault edit, vault rm, vault import, vault export, vault move, vault restore, vault folder, vault trash, vault history, vault quick-unlock, vault keepass, browser list, browser revoke, log or update | received: it with {command}"
            )
        );
    }
    assert_eq!(
        parse_line("status --public").unwrap_err(),
        "(--public): expected it with ssh keys | received: it with status"
    );
    assert_eq!(
        parse_line("ssh lock -n 3").unwrap_err(),
        "(--lines): expected it with log | received: it with ssh lock"
    );
    assert_eq!(
        parse_line("vault unlock --accept-kdf-change").unwrap_err(),
        "(--accept-kdf-change): expected it with vault login | received: it with vault unlock"
    );
    assert_eq!(
        parse_line("ssh keys --json --public").unwrap_err(),
        "(--json, --public): expected one output format | received: both"
    );
    assert_eq!(
        parse_line("vault unlock --for 1h").unwrap_err(),
        "(--for): expected it with ssh unlock | received: it with vault unlock"
    );
    assert_eq!(
        parse_line("ssh lock --force").unwrap_err(),
        "(--force): expected it with stop or vault attachment get | received: it with ssh lock"
    );
    // The code page is a way of printing the forced stop, not of any other command.
    for arguments in ["stop --ansi-code-page", "ssh keys --ansi-code-page"] {
        let error = parse_line(arguments).unwrap_err();
        assert!(
            error.starts_with("(--ansi-code-page): expected it with stop --force"),
            "({arguments:?}): expected the option refused outside stop --force | received: {error}"
        );
    }
    // `stop` has no JSON output, forced or not.
    assert!(parse_line("stop --force --json").unwrap_err().starts_with("(--json)"));
    assert_eq!(
        parse_line("vault quick-unlock disable --yes").unwrap_err(),
        "(--yes): expected it with vault quick-unlock enable, update apply, or ssh setup or \
         browser setup with --apply or --undo | received: it with vault quick-unlock disable"
    );
    assert!(parse_line("vault quick-unlock enable --json").unwrap_err().starts_with("(--json)"));
}

#[test]
fn emptying_the_trash_is_recognized_and_refuses_what_it_cannot_take() {
    assert_eq!(parse_line("vault trash empty"), Ok(Command::VaultTrashEmpty));
    assert_eq!(
        parse_line("vault trash delete GitHub"),
        Ok(Command::VaultTrashDelete { item: "GitHub".into() })
    );
    assert_eq!(parse_line("vault trash empty --json"), Ok(Command::VaultTrashEmpty));
    // It writes to a vault, so `--vault` names it.
    let invocation =
        parse_invocation(["vault", "trash", "empty", "--vault", "home"].map(OsString::from))
            .unwrap();
    assert_eq!(invocation.vault.as_deref(), Some("home"));
    for (words, error) in [
        ("vault trash", "(vault trash): expected empty or delete <item> | received: none"),
        (
            "vault trash empty Old",
            "(vault trash empty): expected nothing after it | received: 1 more argument; \
             options that carry a value take it as --option=value",
        ),
        (
            "vault trash empty --trash",
            "(--trash): expected it with vault list or vault folder list | received: it with \
             vault trash empty",
        ),
    ] {
        assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
    }
}

#[test]
fn the_history_commands_are_recognized_with_their_numbers() {
    assert_eq!(
        parse_line("vault history GitHub"),
        Ok(Command::VaultHistory { item: "GitHub".into() })
    );
    assert_eq!(
        parse_line("vault history GitHub --json"),
        Ok(Command::VaultHistory { item: "GitHub".into() })
    );
    for (line, copy, show) in [
        ("vault history show GitHub 2", false, false),
        ("vault history show GitHub 2 --copy", true, false),
        ("vault history show GitHub 2 --show", false, true),
    ] {
        assert_eq!(
            parse_line(line),
            Ok(Command::VaultGet {
                item: "GitHub".into(),
                field: DEFAULT_VAULT_FIELD.into(),
                copy,
                show,
                previous: Some(2),
            }),
            "({line})"
        );
    }
    assert_eq!(
        parse_line("vault history restore GitHub 2"),
        Ok(Command::VaultHistoryRestore { item: "GitHub".into(), number: 2 })
    );
    assert_eq!(
        parse_line("vault history remove GitHub"),
        Ok(Command::VaultHistoryRemove { item: "GitHub".into(), number: None })
    );
    assert_eq!(
        parse_line("vault history remove GitHub 1 --json"),
        Ok(Command::VaultHistoryRemove { item: "GitHub".into(), number: Some(1) })
    );
    // They write to or read a vault, so `--vault` names it.
    let invocation =
        parse_invocation(["vault", "history", "GitHub", "--vault", "work"].map(OsString::from))
            .unwrap();
    assert_eq!(invocation.vault.as_deref(), Some("work"));
    for (words, error) in [
        ("vault history", "(vault history): expected <item> | received: none"),
        (
            "vault history restore",
            "(vault history restore): expected <item> <number> | received: none",
        ),
        (
            "vault history restore GitHub",
            "(vault history restore): expected <item> <number> | received: 1 more argument; \
             options that carry a value take it as --option=value",
        ),
        (
            "vault history remove",
            "(vault history remove): expected <item> [<number>] | received: none",
        ),
        (
            "vault history GitHub 2",
            "(vault history): expected <item> | received: 2 more arguments; options that \
             carry a value take it as --option=value",
        ),
        (
            "vault history restore GitHub 0",
            "(vault history restore): expected a version number from 1, as `chaveiro vault \
             history` lists them | received: a word that is not one",
        ),
        (
            "vault history remove GitHub last",
            "(vault history remove): expected a version number from 1, as `chaveiro vault \
             history` lists them | received: a word that is not one",
        ),
        (
            "vault history GitHub --trash",
            "(--trash): expected it with vault list or vault folder list | received: it with \
             vault history",
        ),
    ] {
        assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
    }
}

#[test]
fn the_folder_commands_are_recognized_with_their_options() {
    assert_eq!(parse_line("vault folder list"), Ok(Command::VaultFolderList { trash: false }));
    assert_eq!(
        parse_line("vault folder list --trash --json"),
        Ok(Command::VaultFolderList { trash: true })
    );
    assert_eq!(
        parse_line("vault folder rename Work/Servers Racks"),
        Ok(Command::VaultFolderRename { folder: "Work/Servers".into(), name: "Racks".into() })
    );
    assert_eq!(
        parse_line("vault folder move Servers --into Home"),
        Ok(Command::VaultFolderMove { folder: "Servers".into(), into: Some("Home".into()) })
    );
    assert_eq!(
        parse_line("vault folder move Work/Servers --top-level --json"),
        Ok(Command::VaultFolderMove { folder: "Work/Servers".into(), into: None })
    );
    assert_eq!(
        parse_line("vault folder remove Home"),
        Ok(Command::VaultFolderRemove { folder: "Home".into() })
    );
    assert_eq!(
        parse_line("vault folder restore Old --json"),
        Ok(Command::VaultFolderRestore { folder: "Old".into() })
    );
    // They write to a vault, so `--vault` names it.
    let invocation = parse_invocation(
        ["vault", "folder", "remove", "Home", "--vault", "work"].map(OsString::from),
    )
    .unwrap();
    assert_eq!(invocation.vault.as_deref(), Some("work"));
}

#[test]
fn the_folder_commands_refuse_what_they_cannot_do_and_say_what_was_expected() {
    for (words, error) in [
        (
            "vault folder move Servers",
            "(vault folder move): expected --into <folder>, or --top-level for the top \
             level | received: neither",
        ),
        (
            "vault folder move Servers --into Home --top-level",
            "(vault folder move): expected --into <folder> or --top-level | received: both",
        ),
        (
            "vault folder move Servers --into /",
            "(--into): expected the path of the folder the folder goes into, such as Work, or \
             the item vault move merges into | received: an empty name; vault folder move \
             --top-level moves a folder out of every folder",
        ),
        (
            "vault folder create Racks --into",
            "(--into): expected a folder's path or an item after it | received: nothing",
        ),
        (
            "vault folder rename Work",
            "(vault folder rename): expected <folder> <name> | received: 1 more argument; \
             options that carry a value take it as --option=value",
        ),
        ("vault folder remove", "(vault folder remove): expected <folder> | received: none"),
        (
            "vault folder list Work",
            "(vault folder list): expected nothing after it | received: 1 more argument; \
             options that carry a value take it as --option=value",
        ),
        (
            "vault folder",
            "(vault folder): expected list, create <name>, rename <folder> <name>, move <folder>, remove \
             <folder> or restore <folder> | received: none",
        ),
        (
            "vault folder mkdir Work",
            "(vault folder): expected list, create <name>, rename <folder> <name>, move <folder>, remove \
             <folder> or restore <folder> | received: 2 more words that name no command",
        ),
        (
            "vault rm GitHub --into Home",
            "(--into): expected it with vault folder create, vault folder move or vault move \
             | received: it with vault rm",
        ),
        (
            "vault folder remove Home --top-level",
            "(--top-level): expected it with vault folder move | received: it with vault \
             folder remove",
        ),
        (
            "vault folder remove Home --trash",
            "(--trash): expected it with vault list or vault folder list | received: it with \
             vault folder remove",
        ),
    ] {
        assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
    }
}

#[test]
fn vault_list_in_notes_needs_a_search_and_not_the_trash() {
    assert_eq!(
        parse_line("vault list pin --in-notes"),
        Ok(Command::VaultList {
            search: Some("pin".into()),
            in_notes: true,
            trash: false,
            folder: None,
        })
    );
    for line in ["vault list --in-notes", "vault list pin --in-notes --trash", "status --in-notes"]
    {
        let error = parse_line(line).unwrap_err();
        assert!(
            error.starts_with("(--in-notes): expected it with vault list <search>"),
            "({line}) received: {error}"
        );
    }
}

#[test]
fn vault_folder_create_takes_a_name_and_the_folder_it_goes_into() {
    assert_eq!(
        parse_line("vault folder create Work/Mail"),
        Ok(Command::VaultFolderCreate { name: "Work/Mail".into(), into: None })
    );
    assert_eq!(
        parse_line("vault folder create Racks --into Work"),
        Ok(Command::VaultFolderCreate { name: "Racks".into(), into: Some("Work".into()) })
    );
    assert_eq!(
        parse_line("vault folder create"),
        Err("(vault folder create): expected <name> | received: none".into())
    );
}

#[test]
fn vault_attachment_get_takes_an_item_a_name_and_an_output() {
    let get = |force| {
        Ok(Command::VaultAttachmentGet {
            item: "GitHub".into(),
            attachment: "codes.txt".into(),
            output: "saved.txt".into(),
            force,
        })
    };
    let line = "vault attachment get GitHub codes.txt --output saved.txt";
    assert_eq!(parse_line(line), get(false));
    assert_eq!(parse_line(&format!("{line} --force")), get(true));
    let error = parse_line("vault attachment get GitHub codes.txt").unwrap_err();
    assert!(error.contains("expected --output <file>"), "received: {error}");
    let error = parse_line("vault list --output saved.txt").unwrap_err();
    assert!(error.starts_with("(--output)"), "received: {error}");
}
