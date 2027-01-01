// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;
use chaveiro_proto::{DaemonStatus, VaultWarning};

use super::*;
use crate::render::test_support::{UnknownOffsets, assert_translated_around, rendered_in};
use crate::render::{status, window_opened};
use crate::test_support::{sample_database, sample_status, sample_vault};

#[test]
fn vault_status_shows_each_warning_on_a_line_of_its_own() {
    let warned = VaultStatus {
        warnings: vec![
            VaultWarning::KdfBelowRecommended { iterations: 5000 },
            VaultWarning::KdfChanged,
        ],
        ..sample_vault(VaultState::Unlocked)
    };
    assert_eq!(
        vault_status(Style::PLAIN, &warned),
        "vault https://vault.example.com\n\
         \x20 state     unlocked\n\
         \x20 account   ana@example.com\n\
         \x20 ssh keys  2 SSH keys served\n\
         \x20 warning   the master password is stretched with PBKDF2 at 5000 iterations, \
         fewer than recommended; raise them in the web vault's security settings\n\
         \x20 warning   the server's key derivation settings changed, and this device now \
         uses them\n"
    );
}

#[test]
fn vault_status_names_a_database_by_its_path_and_says_when_it_was_read() {
    // Whatever an odd daemon sends about a login, a source without one shows none; the
    // age and the problem are the file's.
    let odd = VaultStatus {
        login_method: Some(VaultLoginMethod::Password),
        synced_seconds_ago: Some(60),
        login_required: true,
        sync_problem: Some("offline".into()),
        warnings: vec![VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() }],
        ..sample_database(VaultState::Unlocked)
    };
    assert_eq!(
        vault_status(Style::PLAIN, &odd),
        "vault ~/work.kdbx\n\
         \x20 state     unlocked\n\
         \x20 source    KeePass database, read only\n\
         \x20 ssh keys  2 SSH keys served\n\
         \x20 read      1m ago\n\
         \x20 reload    failed: offline\n\
         \x20 warning   the database's key is derived with AES-KDF with 60000 rounds, weaker \
         than recommended; raise it in the database's security settings with your KeePass \
         client\n"
    );
}

#[test]
fn a_database_the_agent_writes_to_is_named_without_read_only() {
    let written = VaultStatus {
        supports: chaveiro_proto::VaultSupport {
            login: false,
            sync: true,
            write: true,
            quick_unlock: true,
        },
        ..sample_database(VaultState::Unlocked)
    };
    let text = vault_status(Style::PLAIN, &written);
    assert!(
        text.contains("  source    KeePass database\n") && !text.contains("read only"),
        "(vault status of a database the agent writes): expected the source without \
         read only | received:\n{text}"
    );
}

#[test]
fn a_database_that_cannot_be_read_is_unavailable_with_its_reason_not_logged_out() {
    assert_eq!(
        vault_status(Style::PLAIN, &sample_database(VaultState::LoggedOut)),
        "vault ~/work.kdbx\n\
         \x20 state     unavailable\n\
         \x20 source    KeePass database, read only\n\
         \x20 why       the file does not exist\n\
         \x20 ssh keys  2 SSH keys served\n"
    );
    let with = |vault| DaemonStatus { vault: Some(vault), ..sample_status() };
    let line = |vault| status(Style::PLAIN, &with(vault));
    let missing = line(sample_database(VaultState::LoggedOut));
    assert!(
        missing.contains("  vault     unavailable · KeePass database ~/work.kdbx\n"),
        "(status, missing file): expected unavailable and the source | received:\n{missing}"
    );
    let locked = line(sample_database(VaultState::Locked));
    assert!(
        locked.contains("  vault     locked · KeePass database ~/work.kdbx\n"),
        "(status, locked file): expected the source, not an account | received:\n{locked}"
    );
    assert_eq!(
        vault_locked(&sample_database(VaultState::LoggedOut)),
        "The vault is unavailable: there is nothing to lock.\n"
    );
}

#[test]
fn vault_status_says_how_the_session_was_opened_when_the_agent_tells() {
    let by_key = VaultStatus {
        login_method: Some(VaultLoginMethod::ApiKey),
        ..sample_vault(VaultState::Locked)
    };
    assert_eq!(
        vault_status(Style::PLAIN, &by_key),
        "vault https://vault.example.com\n\
         \x20 state     locked\n\
         \x20 account   ana@example.com\n\
         \x20 login     personal API key, kept to renew the session\n\
         \x20 ssh keys  2 SSH keys served\n"
    );
    for (method, words) in [
        (VaultLoginMethod::Password, "email and master password"),
        (VaultLoginMethod::Other, "another method"),
    ] {
        let vault = VaultStatus { login_method: Some(method), ..sample_vault(VaultState::Locked) };
        let shown = vault_status(Style::PLAIN, &vault);
        assert!(shown.contains(&format!("login     {words}\n")), "{method:?}: {shown}");
    }
}

#[test]
fn vault_status_shows_what_it_takes_to_use_it() {
    assert_eq!(
        vault_status(Style::PLAIN, &sample_vault(VaultState::Locked)),
        "vault https://vault.example.com\n\
         \x20 state     locked\n\
         \x20 account   ana@example.com\n\
         \x20 ssh keys  2 SSH keys served\n"
    );
    let stale =
        VaultStatus { login_required: true, ssh_keys: 1, ..sample_vault(VaultState::Unlocked) };
    assert_eq!(
        vault_status(Style::PLAIN, &stale),
        "vault https://vault.example.com\n\
         \x20 state     unlocked\n\
         \x20 account   ana@example.com\n\
         \x20 ssh keys  1 SSH key served\n\
         \x20 sync      the server wants a new login before it syncs again\n"
    );
    // A sync that failed leaves the copy usable, and says how old it is.
    let offline = VaultStatus {
        synced_seconds_ago: Some(2 * 3600 + 5 * 60),
        sync_problem: Some("(server): expected an answer | received: none".into()),
        ..sample_vault(VaultState::Unlocked)
    };
    assert_eq!(
        vault_status(Style::PLAIN, &offline),
        "vault https://vault.example.com\n\
         \x20 state     unlocked\n\
         \x20 account   ana@example.com\n\
         \x20 ssh keys  2 SSH keys served\n\
         \x20 synced    2h 5m ago\n\
         \x20 sync      failed: (server): expected an answer | received: none\n"
    );
    // The login that is due says more than the failure it caused.
    let both = VaultStatus { login_required: true, ..offline };
    assert!(vault_status(Style::PLAIN, &both).ends_with(
        "synced    2h 5m ago\n  sync      the server wants a new login before it syncs again\n"
    ));
    let ended = VaultStatus {
        reason: Some("the server ended the session".into()),
        ssh_keys: 0,
        ..sample_vault(VaultState::LoggedOut)
    };
    assert_eq!(
        vault_status(Style::PLAIN, &ended),
        "vault https://vault.example.com\n\
         \x20 state     logged out\n\
         \x20 why       the server ended the session\n\
         \x20 ssh keys  no SSH keys served\n"
    );
}

/// The agent could not read its tokens from a keyring it did not use: the server asked
/// for nothing, so the row must not say it did.
#[test]
fn a_login_wanted_for_a_keyring_that_was_not_in_use_does_not_blame_the_server() {
    let keyring = VaultStatus {
        login_required: true,
        keyring_problem: Some("(secret service collection \"Login\"): locked".into()),
        ..sample_vault(VaultState::Locked)
    };
    assert_eq!(
        vault_status(Style::PLAIN, &keyring),
        "vault https://vault.example.com\n\
         \x20 state     locked\n\
         \x20 account   ana@example.com\n\
         \x20 ssh keys  2 SSH keys served\n\
         \x20 sync      the keyring was not in use when the agent started, so its stored \
         login was not read; unlock the keyring and restart the agent, or log in again\n"
    );
    // A status from a daemon that does not know the keyring keeps the old words.
    let server = VaultStatus { keyring_problem: None, ..keyring.clone() };
    assert!(vault_status(Style::PLAIN, &server).contains("the server wants a new login"));
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || vault_status(Style::PLAIN, &keyring));
    assert!(
        portuguese.contains("o keyring do sistema não estava em uso quando o agente iniciou")
            && !portuguese.contains("servidor"),
        "(vault status with a keyring problem, pt-BR): expected the keyring and not the server | received:\n{portuguese}"
    );
}

#[test]
fn vault_changes_say_what_happened() {
    let unlocked = sample_vault(VaultState::Unlocked);
    assert_eq!(
        vault_unlocked(&unlocked, true),
        "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n"
    );
    assert_eq!(vault_unlocked(&unlocked, false), "The vault is already unlocked.\n");
    assert_eq!(vault_locked(&sample_vault(VaultState::Locked)), "The vault is locked.\n");
    assert_eq!(
        vault_locked(&sample_vault(VaultState::LoggedOut)),
        "No account is logged in: there is nothing to lock.\n"
    );
    assert_eq!(
        vault_logged_in(&unlocked, true, None),
        "Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.\n"
    );
    assert_eq!(vault_logged_in(&unlocked, false, None), "Already logged in as ana@example.com.\n");
    assert_eq!(
        vault_logged_in(&sample_vault(VaultState::Locked), false, None),
        "Already logged in as ana@example.com. The vault is locked; `chaveiro vault unlock` opens it.\n"
    );
    assert_eq!(
        vault_logged_out(),
        "Logged out: the account's offline copy, session and API key are off this device.\n"
    );
    assert_eq!(vault_synced(&unlocked), "Vault synced: 2 SSH keys at hand.\n");
}

#[test]
fn browser_profiles_are_listed_and_an_unchecked_list_says_so() {
    let edge = BrowserProfile {
        name: "Edge (Work)".into(),
        fingerprint: "SHA256:abc".into(),
        paired_at: 1_790_000_000,
    };
    let shown = |profiles: &[BrowserProfile], verified| {
        browser_profiles(Style::PLAIN, profiles, verified, &UnknownOffsets)
    };
    let checked = shown(std::slice::from_ref(&edge), true);
    for part in ["BROWSER", "Edge (Work)", "SHA256:abc", "2026-09-21"] {
        assert!(checked.contains(part), "({part}): expected it | received:\n{checked}");
    }
    assert!(!checked.contains("not checked"), "(unlocked) received:\n{checked}");
    assert!(shown(std::slice::from_ref(&edge), false).contains("not checked yet"));
    assert_eq!(shown(&[], true), "No browser is paired with the vault.\n");
    assert!(browser_revoked(&edge).starts_with("Revoked Edge (Work)."));
}

#[test]
fn the_vault_in_each_language_names_its_state_and_account() {
    let vault = sample_vault(VaultState::Locked);
    assert_translated_around(
        "vault status",
        &["https://vault.example.com", "ana@example.com"],
        || vault_status(Style::PLAIN, &vault),
    );
    assert_translated_around("vault unlocked", &["ana@example.com"], || {
        vault_unlocked(&vault, true)
    });
    assert_translated_around("vault already unlocked", &[], || vault_unlocked(&vault, false));
    assert_translated_around("vault logged in", &["ana@example.com"], || {
        vault_logged_in(&vault, true, None)
    });
    assert_translated_around("vault already logged in", &["ana@example.com"], || {
        vault_logged_in(&vault, false, None)
    });
    assert_translated_around("vault locked", &[], || vault_locked(&vault));
    assert_translated_around("vault synced", &[], || vault_synced(&vault));
    for recorded in [true, false] {
        let approved = VaultSourceApproved {
            approved: vec![chaveiro_proto::ApprovedVaultSource {
                vault: "work".into(),
                source: "vault.attacker.example (ana@example.com)".into(),
            }],
            recorded,
        };
        assert_translated_around(
            "vault sources approved",
            &["work", "vault.attacker.example (ana@example.com)"],
            || vault_sources_approved(&approved),
        );
    }
    assert_translated_around("vault logged out", &[], vault_logged_out);
    assert_translated_around("window opened", &[], || window_opened(true));
    assert_translated_around("window opened now", &[], || window_opened(false));
    let portuguese =
        rendered_in(Language::BrazilianPortuguese, || vault_status(Style::PLAIN, &vault));
    assert_eq!(
        portuguese,
        "cofre https://vault.example.com\n\
         \x20 estado      bloqueado\n\
         \x20 conta       ana@example.com\n\
         \x20 chaves ssh  2 chaves SSH servidas\n"
    );
}
