// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;
use chaveiro_proto::SshKeyCertificateDetails;

use super::*;
use crate::render::test_support::{assert_translated_around, key, rendered_in};

#[test]
fn no_keys_from_a_vault_that_cannot_be_read_do_not_point_at_a_login() {
    let text = no_keys_served(&NoKeys::VaultUnavailable(None));
    assert!(
        text.contains("the vault is unavailable") && !text.contains("login"),
        "(no keys, unavailable vault): expected no login hint | received: {text}"
    );
}

#[test]
fn ssh_unlock_says_for_how_long_the_key_is_kept() {
    assert_eq!(ssh_unlocked("work", false, Some(3600)), "Unlocked work for 1h.\n");
    assert_eq!(ssh_unlocked("work", false, None), "Unlocked work until it is locked.\n");
    assert!(ssh_unlocked("work", false, Some(0)).ends_with("it is locked again.\n"));
    assert_eq!(
        ssh_unlocked("work", true, Some(5400)),
        "work was already unlocked, for 1h 30m more.\n"
    );
    assert_eq!(
        ssh_unlocked("work", true, None),
        "work was already unlocked, until it is locked.\n"
    );
}

#[test]
fn keys_are_aligned_in_columns() {
    let keys = [
        key(
            "work",
            "ED25519",
            SshKeyState::Unlocked { remaining_seconds: Some(28_320) },
            &["local"],
        ),
        key("deploy-prod", "RSA 3072", SshKeyState::Locked, &["local", "forwarded:bastion"]),
        key("ci", "ECDSA P-256", SshKeyState::Unlocked { remaining_seconds: None }, &["wsl"]),
    ];
    assert_eq!(
        keys_table(Style::PLAIN, &keys),
        "NAME         TYPE         STATE            GATE     RETAIN  ORIGINS\n\
         work         ED25519      unlocked 7h 52m  confirm  8h      local\n\
         deploy-prod  RSA 3072     locked           confirm  8h      local, forwarded:bastion\n\
         ci           ECDSA P-256  unlocked         confirm  8h      wsl\n"
    );
}

#[test]
fn a_key_its_device_keeps_reads_as_on_device() {
    let keys = [key("fido", "ED25519-SK", SshKeyState::OnDevice, &["local"])];
    let table = keys_table(Style::PLAIN, &keys);
    assert!(
        table.contains("fido  ED25519-SK  on device"),
        "(device key row): expected the state \"on device\" | received: {table}"
    );
    let table = keys_table(Style::PLAIN, &[key("new", "ED25519", SshKeyState::Other, &[])]);
    assert!(
        table.contains("new   ED25519  unknown"),
        "(key in a state of a newer agent): expected \"unknown\" | received: {table}"
    );
}

fn certificate(
    state: SshKeyCertificateState,
    principals: &[&str],
    valid_before: Option<u64>,
) -> SshKeyCertificate {
    SshKeyCertificate {
        state,
        problem: None,
        details: Some(SshKeyCertificateDetails {
            key_id: "alice@example.com".into(),
            serial: 7,
            principals: principals.iter().map(|principal| (*principal).to_owned()).collect(),
            valid_after: 1_796_652_000,
            valid_before,
            authority: "SHA256:authority".into(),
        }),
    }
}

#[test]
fn a_certificate_column_appears_only_when_a_key_has_one() {
    let plain = key("work", "ED25519", SshKeyState::Locked, &["local"]);
    assert!(
        !keys_table(Style::PLAIN, std::slice::from_ref(&plain)).contains("CERTIFICATE"),
        "(keys with no certificate): expected the table as before"
    );

    let keys = [
        SshKey {
            certificate: Some(certificate(
                SshKeyCertificateState::Offered,
                &["alice", "deploy"],
                Some(1_796_738_400),
            )),
            ..key("laptop", "ED25519", SshKeyState::Locked, &["local"])
        },
        plain,
        SshKey {
            certificate: Some(certificate(
                SshKeyCertificateState::Expired,
                &[],
                Some(1_796_652_000),
            )),
            ..key("old", "ED25519", SshKeyState::Locked, &["local"])
        },
        SshKey {
            certificate: Some(SshKeyCertificate {
                state: SshKeyCertificateState::Unusable,
                problem: Some("p".into()),
                details: None,
            }),
            ..key("bad", "ED25519", SshKeyState::Locked, &["local"])
        },
    ];
    assert_eq!(
        keys_table(Style::PLAIN, &keys),
        "NAME    TYPE     STATE   GATE     RETAIN  ORIGINS  CERTIFICATE\n\
         laptop  ED25519  locked  confirm  8h      local    alice,deploy until 2026-12-08 14:00:00 UTC\n\
         work    ED25519  locked  confirm  8h      local    -\n\
         old     ED25519  locked  confirm  8h      local    any user expired 2026-12-07 14:00:00 UTC\n\
         bad     ED25519  locked  confirm  8h      local    unusable\n"
    );
}

#[test]
fn colors_do_not_shift_the_columns() {
    let keys = [
        key("work", "ED25519", SshKeyState::Unlocked { remaining_seconds: Some(60) }, &["local"]),
        key("deploy", "RSA 3072", SshKeyState::Locked, &["local"]),
    ];
    let colored = keys_table(Style { color: true }, &keys);
    assert!(colored.contains("\u{1b}[32munlocked 1m\u{1b}[0m"), "received: {colored:?}");
    // Without the escape sequences the text is the plain table.
    let mut stripped = String::new();
    let mut rest = colored.as_str();
    while let Some(start) = rest.find('\u{1b}') {
        stripped.push_str(&rest[..start]);
        rest = &rest[start..];
        rest = &rest[rest.find('m').unwrap() + 1..];
    }
    stripped.push_str(rest);
    assert_eq!(stripped, keys_table(Style::PLAIN, &keys));
}

#[test]
fn a_key_file_without_a_passphrase_is_not_called_locked() {
    let plain = SshKey {
        passphrase: Some(false),
        ..key("plain", "ED25519", SshKeyState::Locked, &["local"])
    };
    // An agent too old to say reads as before.
    let unknown =
        SshKey { passphrase: None, ..key("old", "ED25519", SshKeyState::Locked, &["local"]) };
    let table = keys_table(Style::PLAIN, &[plain, unknown]);
    let state_of = |name: &str| {
        let row = table.lines().find(|line| line.starts_with(name)).unwrap_or_default();
        row.split("ED25519").nth(1).unwrap_or_default().split("confirm").next().unwrap().trim()
    };
    assert_eq!(state_of("plain"), "no passphrase", "received: {table}");
    assert_eq!(state_of("old"), "locked", "received: {table}");
}

#[test]
fn a_key_added_without_an_agent_shows_the_entry_and_says_when_it_is_served() {
    assert_eq!(
        file_key_written("/c/config.toml", "[keys.a]\npath = \"~/a\"\n"),
        "Added to /c/config.toml:\n\n[keys.a]\npath = \"~/a\"\n\n\
         The agent serves it once it starts.\n"
    );
}

#[test]
fn no_keys_says_how_to_add_one() {
    let text = keys_table(Style::PLAIN, &[]);
    assert!(text.starts_with("No SSH keys are served."), "received: {text}");
    assert!(text.contains("`chaveiro ssh add <file>`"), "received: {text}");
}

#[test]
fn no_keys_with_problems_points_at_the_status_instead_of_advising_to_add_one() {
    assert_eq!(
        no_keys_served(&NoKeys::Failed(1)),
        "No SSH keys are served: the agent reported 1 problem loading the configured keys. \
         `chaveiro status` shows it.\n"
    );
    let several = no_keys_served(&NoKeys::Failed(3));
    assert!(several.contains("reported 3 problems") && several.contains("shows them"));
    assert!(!several.contains("Add a key file"), "received: {several}");
}

#[test]
fn no_keys_with_a_vault_to_open_says_how_to_open_it() {
    let locked = no_keys_served(&NoKeys::VaultLocked(None));
    assert!(locked.contains("vault is locked") && locked.contains("`chaveiro vault unlock`"));
    let logged_out = no_keys_served(&NoKeys::VaultLoggedOut(None));
    assert!(logged_out.contains("`chaveiro vault login`"), "received: {logged_out}");
    for text in [locked, logged_out] {
        assert!(!text.contains("Add a key file"), "received: {text}");
    }
}

#[test]
fn public_keys_are_authorized_keys_lines() {
    let keys = [
        key("work", "ED25519", SshKeyState::Locked, &["local"]),
        key("ci", "ED25519", SshKeyState::Locked, &["local"]),
    ];
    assert_eq!(public_keys(&keys), "ssh-ed25519 AAAA work\nssh-ed25519 AAAA ci\n");
    assert_eq!(public_keys(&[]), "");
}

#[test]
fn a_new_ssh_key_says_whether_the_agent_serves_it_in_each_language() {
    let answer =
        |sync_problem: Option<&str>, served, not_served: Option<&str>| VaultSshKeyCreated {
            item: "deploy".into(),
            item_id: "7f1e2d3c-0000-4000-8000-000000000001".into(),
            public_key: "ssh-ed25519 AAAA deploy".into(),
            fingerprint: "SHA256:xyz".into(),
            algorithm: "ED25519".into(),
            sync_problem: sync_problem.map(str::to_owned),
            served,
            not_served: not_served.map(str::to_owned),
        };
    let cases = [
        ("served", answer(None, true, None)),
        ("not synced", answer(Some("offline"), false, None)),
        ("not served, with a reason", answer(None, false, Some("another key is the same"))),
        ("not served, no reason", answer(None, false, None)),
    ];
    for (what, created) in cases {
        assert_translated_around(
            what,
            &["deploy", "7f1e2d3c", "SHA256:xyz", "ssh-ed25519 AAAA deploy\n"],
            || ssh_key_created(&created, None),
        );
    }
    // The pointer used when the agent gives no reason is translated like the rest.
    let text = rendered_in(Language::BrazilianPortuguese, || {
        ssh_key_created(&answer(None, false, None), None)
    });
    assert!(
        text.contains("O agente não a serve: `chaveiro status` diz por quê."),
        "(not served, pt-BR): expected the pointer in Portuguese | received:\n{text}"
    );
}
