// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;
use chaveiro_proto::{ConfigurationStatus, ProblemKind, VaultState};

use super::*;
use crate::render::test_support::{assert_translated_around, rendered_in};
use crate::test_support::{sample_database, sample_status, sample_vault};

#[test]
fn status_has_a_line_for_the_vault_when_there_is_one() {
    let with = |state| DaemonStatus { vault: Some(sample_vault(state)), ..sample_status() };
    let unlocked = status(Style::PLAIN, &with(VaultState::Unlocked));
    assert!(
        unlocked.contains(
            "  keys      2 served, 1 unlocked\n  vault     unlocked · ana@example.com at https://vault.example.com\n  agent  "
        ),
        "received:\n{unlocked}"
    );
    let logged_out = status(Style::PLAIN, &with(VaultState::LoggedOut));
    assert!(
        logged_out.contains("  vault     logged out · https://vault.example.com\n"),
        "received:\n{logged_out}"
    );
}

/// #208: with several vaults, a row for each, named, with how it locks; the vault an
/// older agent sends alone keeps its one row.
#[test]
fn status_has_a_row_for_each_vault_with_its_name_timer_events_and_quick_unlock() {
    let home = VaultRow {
        name: "home".into(),
        status: sample_vault(VaultState::Unlocked),
        lock_after: "15m".into(),
        relock_on: vec!["screen-lock".into(), "suspend".into()],
        quick_unlock: Some(true),
    };
    let work = VaultRow {
        name: "work".into(),
        status: sample_database(VaultState::Locked),
        lock_after: "never".into(),
        relock_on: Vec::new(),
        quick_unlock: None,
    };
    let two = DaemonStatus {
        vault: Some(home.status.clone()),
        vaults: vec![home, work],
        ..sample_status()
    };
    let shown = status(Style::PLAIN, &two);
    assert!(
        shown.contains(
            "  vault     home · unlocked · ana@example.com at https://vault.example.com · \
             locks after 15m unused · locks on screen-lock, suspend · quick unlock on\n\
             \x20 vault     work · locked · KeePass database ~/work.kdbx · no lock timer · \
             no lock events\n"
        ),
        "(status with two vaults): expected a row for each | received:\n{shown}"
    );
    assert_eq!(shown.matches("  vault  ").count(), 2, "(rows): expected two | {shown}");
}

#[test]
fn status_shows_the_daemon_at_a_glance() {
    assert_eq!(
        status(Style::PLAIN, &sample_status()),
        "chaveiro-agent 0.1.0 · pid 4242 · up 3h 12m\n\
         \x20 keys      2 served, 1 unlocked\n\
         \x20 agent     /run/user/1000/chaveiro/agent.sock\n\
         \x20 config    /home/ana/.config/chaveiro/config.toml\n\
         \x20 prompter  /usr/bin/chaveiro-prompt\n\
         \x20 hardened  2 measures in effect\n"
    );
}

#[test]
fn status_says_whether_the_configuration_was_verified_and_why_not() {
    let unverified = DaemonStatus {
        configuration: Some(ConfigurationStatus {
            explanation: None,
            verified: false,
            detail: "not verified: no baseline of the configuration yet".into(),
        }),
        ..sample_status()
    };
    let text = status(Style::PLAIN, &unverified);
    assert!(
        text.contains("  baseline  not verified: no baseline of the configuration yet\n"),
        "(status of an unverified configuration): expected a baseline row with the reason | \
         received:\n{text}"
    );
    let verified = DaemonStatus {
        configuration: Some(ConfigurationStatus {
            explanation: None,
            verified: true,
            detail: "verified against the baseline at the first unlock".into(),
        }),
        ..sample_status()
    };
    assert!(
        status(Style::PLAIN, &verified)
            .contains("  baseline  verified against the baseline at the first unlock\n"),
        "(status of a verified configuration): expected a baseline row"
    );
    // The label is translated; the detail is the agent's sentence and stays as sent.
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &unverified));
    assert!(
        portuguese.contains("  referência  not verified: no baseline of the configuration yet\n"),
        "(status, pt-BR): expected the translated label | received:\n{portuguese}"
    );
    // An older daemon says nothing, and the row is left out rather than guessed.
    assert!(
        !status(Style::PLAIN, &sample_status()).contains("baseline"),
        "(status without the field): expected no baseline row"
    );
}

#[test]
fn status_says_where_the_vault_keeps_its_secrets() {
    let with_keyring = DaemonStatus {
        vault: Some(sample_vault(VaultState::Locked)),
        credential_store: Some("Secret Service, collection \"Login\"".into()),
        ..sample_status()
    };
    let text = status(Style::PLAIN, &with_keyring);
    let row = "  secrets   Secret Service, collection \"Login\"\n";
    let (vault, secrets, agent) = (text.find("  vault "), text.find(row), text.find("  agent "));
    assert!(
        matches!((vault, secrets, agent), (Some(v), Some(s), Some(a)) if v < s && s < a),
        "(status with a keyring): expected the store's row between the vault's and the \
         agent's | received:\n{text}"
    );
    // No vault, no secrets to place: the row is left out.
    assert!(
        !status(Style::PLAIN, &sample_status()).contains("secrets"),
        "(status without a vault): expected no row for the store"
    );
}

#[test]
fn status_says_whether_the_helpers_are_readable_only_when_it_is_known() {
    let unknown = DaemonStatus { helpers_readable: None, ..sample_status() };
    assert!(!status(Style::PLAIN, &unknown).contains("helpers"), "(not measured)");
    let readable = DaemonStatus { helpers_readable: Some(true), ..sample_status() };
    assert!(
        status(Style::PLAIN, &readable).contains(
            "\n  helpers   readable by your programs (open to attach to until they harden \
             themselves)\n"
        ),
        "(readable): received:\n{}",
        status(Style::PLAIN, &readable)
    );
    let sealed = DaemonStatus { helpers_readable: Some(false), ..sample_status() };
    assert!(
        status(Style::PLAIN, &sealed)
            .contains("\n  helpers   not readable by your programs (started non-dumpable)\n"),
        "(not readable): received:\n{}",
        status(Style::PLAIN, &sealed)
    );
}

#[test]
fn status_says_an_update_is_installed_as_a_row_and_not_as_a_problem() {
    let none = status(Style::PLAIN, &sample_status());
    assert!(!none.contains("update"), "(no update): expected no row | received:\n{none}");

    let installed = DaemonStatus { update_installed: true, ..sample_status() };
    let text = status(Style::PLAIN, &installed);
    assert!(
        text.contains(
            "\n  update    installed; restart needed: `chaveiro stop`, then start \
             `chaveiro-agent` again\n"
        ),
        "(update installed): expected the update row | received:\n{text}"
    );
    assert!(
        !text.contains("problems"),
        "(update installed): expected no problems section | received:\n{text}"
    );
    assert_translated_around("status with an installed update", &[], || {
        status(Style::PLAIN, &installed)
    });
}

#[test]
fn status_names_the_release_the_daily_check_found_without_calling_it_a_problem() {
    let found = DaemonStatus { update_available: Some("0.2.0".into()), ..sample_status() };
    let text = status(Style::PLAIN, &found);
    assert!(
        text.contains(
            "\n  update    0.2.0 is available: `chaveiro update check` says how to install it\n"
        ),
        "(update found): expected the update row | received:\n{text}"
    );
    assert!(
        !text.contains("problems"),
        "(update found): expected no problems section | received:\n{text}"
    );
    // An installed update waits for a restart, which matters more than the next one.
    let both = DaemonStatus { update_installed: true, ..found.clone() };
    let text = status(Style::PLAIN, &both);
    assert!(
        text.contains("installed; restart needed") && !text.contains("0.2.0 is available"),
        "(installed and found): expected only the installed row | received:\n{text}"
    );
    assert_translated_around("status with an update found", &[], || status(Style::PLAIN, &found));
}

#[test]
fn status_warns_when_the_daemon_is_not_hardened() {
    let unprotected = DaemonStatus { hardening: Vec::new(), ..sample_status() };
    let text = status(Style::PLAIN, &unprotected);
    assert!(
        text.contains("  hardened  no (other programs of yours can read the agent's memory)\n"),
        "received:\n{text}"
    );
    let one = DaemonStatus { hardening: vec!["not_dumpable".into()], ..sample_status() };
    assert!(status(Style::PLAIN, &one).contains("  hardened  1 measure in effect\n"));
}

#[test]
fn status_names_the_sealing_backend_and_warns_when_secrets_are_only_pinned() {
    let sealed = DaemonStatus { sealing: Some("CryptProtectMemory".into()), ..sample_status() };
    let text = status(Style::PLAIN, &sealed);
    assert!(text.contains("  sealed    yes, under CryptProtectMemory\n"), "received:\n{text}");

    let pinned = DaemonStatus {
        sealing: Some(chaveiro_proto::SEALING_IN_PROCESS.into()),
        ..sample_status()
    };
    let text = status(Style::PLAIN, &pinned);
    assert!(
        text.contains(
            "  sealed    no, only pinned (the key that seals unlocked secrets is in the \
             agent's memory)\n"
        ),
        "received:\n{text}"
    );
    // An older daemon says nothing, and gets no row.
    assert!(!status(Style::PLAIN, &sample_status()).contains("sealed"));
}

#[test]
fn status_points_out_what_does_not_work() {
    let broken = DaemonStatus {
        keys: 1,
        unlocked_keys: 0,
        wsl_endpoint: Some(r"\\.\pipe\chaveiro-ana-wsl".into()),
        prompter_available: false,
        problems: vec![Problem {
            explanation: None,
            kind: Some(ProblemKind::Key),
            subject: "old".into(),
            message: "(key file): expected a readable file | received: not found".into(),
        }],
        ..sample_status()
    };
    let text = status(Style::PLAIN, &broken);
    assert!(text.contains("  keys      1 served, all locked\n"), "received:\n{text}");
    assert!(text.contains("  wsl       \\\\.\\pipe\\chaveiro-ana-wsl\n"), "received:\n{text}");
    assert!(
        text.contains(
            "(no dialog can open: signatures that need an approval are refused; \
             `chaveiro ssh unlock <key>` (a key file) or `chaveiro vault unlock` (a key of \
             the vault) asks in this terminal"
        ),
        "received:\n{text}"
    );
    assert!(
        text.ends_with(
            "\nproblems\n  old  (key file): expected a readable file | received: not found\n"
        ),
        "received:\n{text}"
    );
    let none = DaemonStatus { keys: 0, unlocked_keys: 0, ..sample_status() };
    assert!(status(Style::PLAIN, &none).contains("  keys      none served\n"));
}

#[test]
fn status_gives_the_next_step_when_no_key_is_served() {
    let none = DaemonStatus { keys: 0, unlocked_keys: 0, ..sample_status() };
    let text = status(Style::PLAIN, &none);
    assert!(
        text.ends_with(&format!("\n\n{}\n", add_a_key_words())),
        "(status without keys): expected the next step of `ssh keys` | received: {text}"
    );
    let served = status(Style::PLAIN, &sample_status());
    assert!(
        !served.contains("No SSH keys"),
        "(status with keys): expected no next step | received: {served}"
    );
    let failed = DaemonStatus {
        problems: vec![Problem {
            explanation: None,
            kind: Some(ProblemKind::Key),
            subject: "work".into(),
            message: "not found".into(),
        }],
        ..none
    };
    let text = status(Style::PLAIN, &failed);
    assert!(
        !text.contains("Add a key file"),
        "(status with a key that failed): expected only the problem | received: {text}"
    );
}

#[test]
fn a_certificate_that_is_not_offered_is_listed_among_the_problems_of_the_status() {
    let status_with = DaemonStatus {
        problems: vec![Problem { explanation: None,
            kind: Some(ProblemKind::Certificate),
            subject: "work".into(),
            message: "(certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id \"alice\", serial 7)".into(),
        }],
        ..sample_status()
    };
    assert!(
        status(Style::PLAIN, &status_with).ends_with(
            "\nproblems\n  work  (certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id \"alice\", serial 7)\n"
        ),
        "(status text)"
    );
    // Programs read the kind, which stays the same word.
    let json = serde_json::to_string(&status_with.problems[0]).unwrap();
    assert!(json.starts_with(r#"{"kind":"certificate","subject":"work""#), "received: {json}");
}

#[test]
fn machine_notes_get_a_section_of_their_own_before_the_problems() {
    let note = |setting: &str, state: &str, exposes: bool, detail: &str| MachineNote {
        explanation: None,
        setting: setting.into(),
        state: state.into(),
        exposes,
        detail: detail.into(),
    };
    let with_notes = DaemonStatus {
        machine: vec![
            note("disk-encryption", "off", true, "BitLocker is off on C:\\"),
            note("hibernation", "unknown", false, "no answer"),
        ],
        problems: vec![Problem {
            explanation: None,
            kind: None,
            subject: "old".into(),
            message: "gone".into(),
        }],
        ..sample_status()
    };
    let text = status(Style::PLAIN, &with_notes);
    assert!(
        text.ends_with(
            "\nmachine  (notes: the agent runs the same either way)\n  \
             disk-encryption  off      BitLocker is off on C:\\\n  \
             hibernation      unknown  no answer\n\nproblems\n  old  gone\n"
        ),
        "(status with machine notes): expected the section before the problems | received: {text}"
    );
    assert!(!status(Style::PLAIN, &sample_status()).contains("machine"), "(no notes)");
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &with_notes));
    assert!(
        portuguese.contains("  disk-encryption  desligado"),
        "(pt-BR): expected the state translated and the setting kept | received: {portuguese}"
    );
}

/// Renders `output` in `language`, the way the process would after startup.
#[test]
fn the_status_words_the_agents_reasons_in_the_readers_language() {
    use chaveiro_proto::Explanation;
    let why = Explanation::BitLockerOff { root: r"C:\".to_owned() };
    let mut report = sample_status();
    report.configuration = Some(ConfigurationStatus {
        verified: false,
        detail: Explanation::BaselineMissing.english(),
        explanation: Some(Explanation::BaselineMissing),
    });
    report.machine = vec![MachineNote {
        setting: "disk-encryption".to_owned(),
        state: "off".to_owned(),
        exposes: true,
        detail: why.english(),
        explanation: Some(why),
    }];

    let text = rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &report));

    for expected in ["ainda não há referência", r"o BitLocker está desativado em C:\"] {
        assert!(text.contains(expected), "(status): expected {expected:?} | received: {text}");
    }
}

#[test]
fn the_rows_of_the_credential_store_and_the_helpers_read_in_each_language() {
    let status_with = DaemonStatus {
        credential_store: Some("Secret Service, collection \"Login\"".into()),
        helpers_readable: Some(true),
        ..sample_status()
    };
    assert_translated_around(
        "status with a store and readable helpers",
        &["Secret Service, collection \"Login\""],
        || status(Style::PLAIN, &status_with),
    );
    let sealed = DaemonStatus { helpers_readable: Some(false), ..sample_status() };
    assert_translated_around("status with sealed helpers", &[], || {
        helpers_readable_words(Style::PLAIN, false)
    });
    assert_translated_around("status row of sealed helpers", &[], || status(Style::PLAIN, &sealed));
}

#[test]
fn the_status_reads_in_each_language_around_the_same_facts() {
    let with_vault =
        DaemonStatus { vault: Some(sample_vault(VaultState::Unlocked)), ..sample_status() };
    assert_translated_around(
        "status",
        &["0.1.0", "4242", "3h 12", "/usr/bin/chaveiro-prompt", "ana@example.com"],
        || status(Style::PLAIN, &with_vault),
    );
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &with_vault));
    assert!(
        portuguese.starts_with("chaveiro-agent 0.1.0 · pid 4242 · ativo há 3h 12min\n"),
        "(status, pt-BR): expected the heading in Portuguese | received:\n{portuguese}"
    );
    assert!(
        portuguese.contains("  chaves    servidas: 2, desbloqueadas: 1\n"),
        "(status, pt-BR): expected the keys row | received:\n{portuguese}"
    );
    assert!(
        portuguese
            .contains("  cofre     desbloqueado · ana@example.com em https://vault.example.com\n"),
        "(status, pt-BR): expected the vault row | received:\n{portuguese}"
    );
}

#[test]
fn status_lists_the_sessions_in_force_and_nothing_without_one() {
    let session = SignSessionStatus {
        key: "git".into(),
        origin: "wsl".into(),
        namespace: "git".into(),
        program: "bash\u{1b}[31m".into(),
        pid: 42,
        remaining_seconds: 3000,
    };
    let listed = sessions_section(Style::PLAIN, &[session]);
    assert!(listed.contains("git: \"git\" files for bash"), "received: {listed:?}");
    assert!(!listed.contains('\u{1b}'), "(program name): expected no escape | {listed:?}");
    assert_eq!(sessions_section(Style::PLAIN, &[]), "");
}
