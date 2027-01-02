// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_prompt_proto::{Origin, RetentionChoices, SignSessionOffer};

use super::*;
use crate::test_support::signature_request;
use crate::view::tests::{login_request, speaking, vault_write_request};
use crate::view::warnings::unknown_origin_warning;
use crate::view::{Emblem, describe};

#[test]
fn a_pin_request_names_the_key_and_asks_for_a_secret_that_stays_hidden() {
    let request = PromptRequest { ask: Ask::Pin, retention: None, ..login_request() };

    let view = describe(&request);

    assert_eq!(view.secret_label.as_deref(), Some("PIN for work"));
    assert!(!view.secret_shown, "(PIN field): expected the typing to be masked");
    assert_eq!(view.confirm_label, None, "(PIN field): expected a single field");
    assert!(view.retention.is_empty(), "(PIN): expected no retention to offer");
}

#[test]
fn a_pin_request_with_few_tries_left_says_how_many() {
    let label = |tries_left: Option<u8>| {
        describe(&PromptRequest {
            ask: Ask::Pin,
            retention: None,
            pin_tries_left: tries_left,
            ..login_request()
        })
        .secret_label
    };

    assert_eq!(label(Some(1)).as_deref(), Some("PIN for work (1 try left)"));
    assert_eq!(label(Some(3)).as_deref(), Some("PIN for work (3 tries left)"));
    assert_eq!(
        label(Some(4)).as_deref(),
        Some("PIN for work"),
        "(4 tries): expected no count while there is room"
    );
    assert_eq!(label(None).as_deref(), Some("PIN for work"));
}

#[test]
fn a_pin_for_a_device_that_may_not_hold_the_key_says_so_and_still_starts_in_the_field() {
    let view = |pin_device_may_lack_key, origin| {
        describe(&PromptRequest {
            ask: Ask::Pin,
            retention: None,
            pin_device_may_lack_key,
            origin,
            ..login_request()
        })
    };

    assert_eq!(view(false, Origin::Local).warning, "");
    let unsure = view(true, Origin::Local);
    assert!(
        unsure.warning.contains("does not say whether it holds this key"),
        "(warning): expected the doubt named | received: {:?}",
        unsure.warning
    );
    assert!(!unsure.starts_on_deny(), "(focus): expected it in the PIN field");
    let from_nowhere = view(true, Origin::Unknown).warning;
    assert!(
        from_nowhere.starts_with(&unsure.warning)
            && from_nowhere.ends_with(unknown_origin_warning()),
        "(unknown origin): expected both warnings | received: {from_nowhere:?}"
    );
}

#[test]
fn retention_choices_keep_their_order_and_select_the_default() {
    let view = describe(&login_request());

    let labels: Vec<&str> = view.retention.iter().map(|option| option.label.as_str()).collect();
    assert_eq!(labels, ["Just once", "15 min", "1 hour", "8 hours"]);
    assert_eq!(view.retention.get(view.retention_default).map(|o| o.value.as_str()), Some("8h"));
}

#[test]
fn default_that_is_not_on_offer_selects_the_shortest_retention() {
    let mut request = login_request();
    request.retention =
        Some(RetentionChoices { choices: vec!["never".into(), "1h".into()], default: "8h".into() });

    assert_eq!(describe(&request).retention_default, 0);
}

#[test]
fn request_without_a_choice_shows_no_retention() {
    let mut request = login_request();
    request.retention = None;

    assert_eq!(describe(&request).retention, []);
}

#[test]
fn retention_values_read_as_short_text() {
    let cases = [
        ("never", "Just once"),
        ("session", "Until locked"),
        ("30s", "30 s"),
        ("1m", "1 min"),
        ("15m", "15 min"),
        ("1h", "1 hour"),
        ("8h", "8 hours"),
        ("1d", "1 day"),
        ("2d", "2 days"),
        // Shapes the dialog does not know are shown as they came.
        ("fortnight", "fortnight"),
        ("3w", "3w"),
        ("", ""),
    ];
    for (value, label) in cases {
        assert_eq!(retention_label(value), label, "(retention {value:?})");
    }
}

#[test]
fn a_quick_unlock_notice_goes_above_a_password_field_only() {
    let notice = "Quick unlock turned off after 14 days. Turn it on again once unlocked.";
    let mut request = login_request();
    request.ask = Ask::MasterPassword;
    request.action = Action::Unlock;
    request.quick_unlock_notice = Some(format!(" {notice}\n"));
    assert_eq!(describe(&request).quick_unlock_notice, notice, "(unlock): expected it trimmed");

    request.quick_unlock = Some(chaveiro_prompt_proto::QuickUnlock {
        mode: QuickUnlockMode::Unlock,
        credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
        challenge: "AAEC".into(),
    });
    assert_eq!(describe(&request).quick_unlock_notice, notice, "(unlock with a check)");

    request.ask = Ask::Confirm;
    request.quick_unlock = None;
    assert_eq!(describe(&request).quick_unlock_notice, "", "(no password field): expected no line");
}

fn vault_login_request(ask: Ask, code_source: Option<CodeSource>) -> PromptRequest {
    PromptRequest {
        ask,
        action: Action::Login,
        subject: Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        },
        code_source,
        ..login_request()
    }
}

#[test]
fn vault_login_asks_for_the_master_password_and_can_be_cancelled() {
    let view = describe(&vault_login_request(Ask::MasterPassword, None));

    assert_eq!(view.headline, "Log in to vault.example.com?");
    assert_eq!(view.subject, "ana@example.com · vault.example.com");
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.secret_label.as_deref(), Some("Master password for ana@example.com"));
    assert_eq!(view.approve_label, "Log in");
    assert_eq!(view.decline_label, "Cancel");
}

#[test]
fn a_code_is_asked_for_by_where_it_comes_from_and_shown_as_typed() {
    let cases = [
        (Some(CodeSource::Authenticator), "Code from your authenticator app"),
        (
            Some(CodeSource::Email { address: Some("a***@example.com".into()) }),
            "Code sent to a***@example.com",
        ),
        (Some(CodeSource::Email { address: None }), "Code sent to your email"),
        (Some(CodeSource::NewDevice), "Code from the email about a new device"),
        (Some(CodeSource::YubiKey), "Touch your YubiKey to type its code"),
        (None, "Code"),
    ];
    for (source, label) in cases {
        let view = describe(&vault_login_request(Ask::Code, source.clone()));
        assert_eq!(view.secret_label.as_deref(), Some(label), "(code source {source:?})");
        assert!(view.secret_shown, "(code): expected it shown as it is typed");
        assert_eq!(view.headline, "Log in to vault.example.com?");
    }
}

#[test]
fn a_security_key_login_says_to_touch_the_key_and_names_the_relying_party() {
    let source = CodeSource::SecurityKey { relying_party: "vault.example.com".into() };

    let view = describe(&vault_login_request(Ask::Confirm, Some(source)));

    assert_eq!(view.approve_label, "Log in");
    assert_eq!(view.secret_label, None);
    let fact = view.facts.iter().find(|fact| fact.label == "Security key").unwrap();
    assert_eq!(fact.value, "after Log in, touch it: it signs in to vault.example.com");
}

#[test]
fn a_request_somebody_else_made_is_denied_not_cancelled() {
    assert_eq!(describe(&login_request()).decline_label, "Deny");
    let mut reveal = login_request();
    reveal.action = Action::Reveal;
    assert_eq!(describe(&reveal).decline_label, "Deny");
}

#[test]
fn an_unlock_with_a_quick_unlock_check_opens_on_windows_hello_only_when_active() {
    let check = chaveiro_prompt_proto::QuickUnlock {
        mode: QuickUnlockMode::Unlock,
        credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
        challenge: "AAEC".into(),
    };
    let request = PromptRequest {
        subject: Subject::Vault {
            account: "ana@example.com".into(),
            server: "https://vault.example.com".into(),
        },
        origin: Origin::Local,
        quick_unlock: Some(check),
        ..vault_write_request(Ask::MasterPassword, Action::Unlock)
    };
    let view = describe(&request);
    assert!(view.offers_hello);
    let active = (view.opens_on_hello(true), view.offers_hello_button(true));
    assert_eq!(active, (true, false), "(opened active): expected (starts at once, button)");
    let inactive = (view.opens_on_hello(false), view.offers_hello_button(false));
    assert_eq!(inactive, (false, true), "(opened inactive): expected (starts at once, button)");
    assert_eq!((view.headline.as_str(), view.approve_label), ("Unlock the vault?", "Unlock"));
    let plain = describe(&PromptRequest { quick_unlock: None, ..request });
    assert!(!plain.offers_hello);
    assert!(!plain.opens_on_hello(true) && !plain.offers_hello_button(false));
}

#[test]
fn the_use_of_a_key_never_starts_windows_hello_without_its_button() {
    let check = chaveiro_prompt_proto::QuickUnlock {
        mode: QuickUnlockMode::Unlock,
        credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
        challenge: "AAEC".into(),
    };
    let uses = [
        Action::SshSignature { namespace: "git".into() },
        Action::SshLogin {
            user: "git".into(),
            host: Some("github.com".into()),
            host_key_fingerprint: None,
            certificate: None,
        },
        Action::SshUnrecognized,
    ];
    for action in uses {
        let request = PromptRequest {
            ask: Ask::MasterPassword,
            quick_unlock: Some(check.clone()),
            retention: None,
            action: action.clone(),
            ..login_request()
        };
        let view = describe(&request);
        assert!(view.offers_hello, "({action:?}): expected Windows Hello offered");
        for opened_active in [true, false] {
            let opening =
                (view.opens_on_hello(opened_active), view.offers_hello_button(opened_active));
            assert_eq!(
                opening,
                (false, true),
                "({action:?}, opened active {opened_active}): expected (starts at once, \
                 button) | received: {opening:?}"
            );
        }
    }
}

/// Touch ID, which the daemon asks: the dialog offers a button for any request, in front
/// or not, even an unlock that Windows Hello would start by itself, since the system's
/// sheet does not say who asked.
#[test]
fn a_check_the_daemon_runs_is_a_button_that_nothing_starts_for_it() {
    let check = chaveiro_prompt_proto::QuickUnlock {
        mode: QuickUnlockMode::UnlockInDaemon,
        credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
        challenge: "AAEC".into(),
    };
    for action in
        [Action::Unlock, Action::SshSignature { namespace: "git".into() }, Action::SshUnrecognized]
    {
        let request = PromptRequest {
            ask: Ask::MasterPassword,
            quick_unlock: Some(check.clone()),
            retention: None,
            action: action.clone(),
            ..login_request()
        };
        let view = describe(&request);
        assert!(
            view.offers_hello && view.offers_touch_id,
            "({action:?}): expected Touch ID offered | received: hello {}, touch id {}",
            view.offers_hello,
            view.offers_touch_id
        );
        for opened_active in [true, false] {
            let opening =
                (view.opens_on_hello(opened_active), view.offers_hello_button(opened_active));
            assert_eq!(
                opening,
                (false, true),
                "({action:?}, opened active {opened_active}): expected (starts at once, \
                 button) | received: {opening:?}"
            );
        }
    }
    // The check of Windows Hello is not Touch ID.
    let windows = PromptRequest {
        quick_unlock: Some(chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            ..check
        }),
        ..vault_write_request(Ask::MasterPassword, Action::Unlock)
    };
    assert!(
        describe(&windows).offers_hello && !describe(&windows).offers_touch_id,
        "(Windows Hello check): expected no Touch ID"
    );
}

#[test]
fn revealing_a_field_of_a_locked_vault_asks_for_the_master_password() {
    let mut request = login_request();
    request.ask = Ask::MasterPassword;
    request.action = Action::Reveal;
    request.retention = None;
    request.subject = Subject::VaultField { item: "GitHub".into(), field: "TOTP code".into() };

    let view = describe(&request);

    assert_eq!(view.headline, "Reveal the TOTP code of “GitHub”?");
    assert_eq!(view.secret_label.as_deref(), Some("Master password"));
    assert!(!view.secret_shown, "(master password): expected it hidden as it is typed");
    assert_eq!(view.approve_label, "Reveal");
}

#[test]
fn burst_button_names_the_process_it_would_allow() {
    let mut request = login_request();
    request.burst_seconds = Some(30);
    assert_eq!(describe(&request).burst_label.as_deref(), Some("Allow ssh for 30 s"));

    request.process = None;
    assert_eq!(describe(&request).burst_label.as_deref(), Some("Allow for 30 s"));
}

/// A field is read by `chaveiro`; what the allowance covers runs under its parent.
#[test]
fn the_burst_button_of_a_field_names_the_program_that_runs_chaveiro() {
    let mut request = login_request();
    request.action = Action::Reveal;
    request.subject = Subject::VaultField { item: "GitHub".into(), field: "password".into() };
    request.burst_seconds = Some(30);
    let process = request.process.as_mut().unwrap();
    process.name = "chaveiro".into();
    process.ancestors = vec!["deploy.sh".into(), "bash".into()];
    assert_eq!(describe(&request).burst_label.as_deref(), Some("Allow deploy.sh for 30 s"));
}

/// The burst button says it uses Windows Hello only in the dialog of a key whose vault
/// is locked, with a check: there, pressed with the field empty, it starts it.
#[test]
fn the_burst_button_names_windows_hello_only_where_it_starts_it() {
    let check = chaveiro_prompt_proto::QuickUnlock {
        mode: QuickUnlockMode::Unlock,
        credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
        challenge: "AAEC".into(),
    };
    let key_use = PromptRequest {
        ask: Ask::MasterPassword,
        burst_seconds: Some(30),
        quick_unlock: Some(check.clone()),
        ..login_request()
    };
    let enrol =
        chaveiro_prompt_proto::QuickUnlock { mode: QuickUnlockMode::Enrol, ..check.clone() };
    let cases = [
        ("key use with a check", key_use.clone(), Some("Windows Hello \u{b7} allow ssh for 30 s")),
        ("key use without a check", PromptRequest { quick_unlock: None, ..key_use.clone() }, None),
        ("key use, no burst", PromptRequest { burst_seconds: None, ..key_use.clone() }, None),
        ("an enrolment", PromptRequest { quick_unlock: Some(enrol), ..key_use.clone() }, None),
        ("an unlock", PromptRequest { action: Action::Unlock, ..key_use.clone() }, None),
        (
            "key use with a check the daemon runs",
            PromptRequest {
                quick_unlock: Some(chaveiro_prompt_proto::QuickUnlock {
                    mode: QuickUnlockMode::UnlockInDaemon,
                    ..check
                }),
                ..key_use
            },
            Some("Touch ID \u{b7} allow ssh for 30 s"),
        ),
    ];
    for (place, request, expected) in cases {
        assert_eq!(
            describe(&request).burst_hello_label.as_deref(),
            expected,
            "({place}): burst button's Windows Hello label"
        );
    }
}

#[test]
fn approve_button_repeats_the_verb_of_the_headline() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("requests");
    let mut mismatches = Vec::new();
    for entry in std::fs::read_dir(&directory).unwrap() {
        let path = entry.unwrap().path();
        let file = std::fs::File::open(&path).unwrap();
        let request = chaveiro_prompt_proto::read_message::<PromptRequest>(
            &mut std::io::BufReader::new(file),
        )
        .unwrap()
        .unwrap();
        let view = describe(&request);
        // A policy edit asks to change it; the button saves the edit, as in any editor.
        let verb = match request.action {
            Action::ChangePolicy { .. } | Action::ChangeDatabaseSettings { .. } => "Change",
            _ => view.approve_label.split(' ').next().unwrap_or_default(),
        };
        if !view.headline.starts_with(verb) {
            mismatches.push(format!(
                "{}: button {:?}, headline {:?}",
                path.display(),
                view.approve_label,
                view.headline
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "(approve button): expected the headline's verb | received:\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn deny_button_counts_down_only_near_the_end() {
    assert_eq!(deny_label("Deny", 100), "Deny");
    assert_eq!(deny_label("Deny", 16), "Deny");
    assert_eq!(deny_label("Deny", 15), "Deny · 15 s");
    assert_eq!(deny_label("Deny", 0), "Deny · 0 s");
    assert_eq!(deny_label("Cancel", 100), "Cancel");
    assert_eq!(deny_label("Cancel", 3), "Cancel · 3 s");
}

/// The label the window shows with `left` before the end: the seconds rounded up.
fn label_at(left: Duration) -> String {
    let seconds = u64::try_from(left.as_millis().div_ceil(1000)).unwrap();
    deny_label("Deny", seconds)
}

#[test]
fn the_label_changes_exactly_when_it_is_said_to() {
    let millis = Duration::from_millis;
    for (left, expected) in [
        (millis(90_000), millis(75_000)),
        (millis(15_001), millis(1)),
        (millis(15_000), millis(1_000)),
        (millis(14_250), millis(250)),
        (millis(2_000), millis(1_000)),
        (millis(1_001), millis(1)),
        (millis(400), millis(400)),
        (Duration::ZERO, Duration::ZERO),
    ] {
        let received = label_changes_in(left);
        assert_eq!(
            received, expected,
            "(left {left:?}): expected the label to change in {expected:?} | received: {received:?}"
        );
    }
}

/// Walks the time left down in steps of 7 ms and checks the claim of `label_changes_in`
/// against the label itself: it holds for the whole wait and is another at its end.
#[test]
fn the_label_holds_until_the_wait_is_over_and_differs_after_it() {
    let mut checked = 0;
    for left_ms in (1..=40_000u64).step_by(7) {
        let left = Duration::from_millis(left_ms);
        let wait = label_changes_in(left);
        let (now, then) = (label_at(left), label_at(left - wait));
        assert_ne!(
            now, then,
            "(left {left:?}): expected the label to change after {wait:?} | received: {now:?} both times"
        );
        if wait > Duration::from_millis(1) {
            let before_the_end = label_at(left - (wait - Duration::from_millis(1)));
            assert_eq!(
                now, before_the_end,
                "(left {left:?}): expected the label to hold for the wait of {wait:?} | received: {before_the_end:?} 1 ms before its end instead of {now:?}"
            );
        }
        checked += 1;
    }
    assert!(checked > 5_000, "(walk): expected thousands of times checked | received: {checked}");
}

#[test]
fn a_span_is_counted_in_the_words_of_the_language() {
    use chaveiro_i18n::Language::{BrazilianPortuguese, English};
    let spans = [("30s", "30 s", "30 s"), ("15m", "15 min", "15 min")];
    for (value, english, portuguese) in spans {
        assert_eq!(speaking(English, || retention_label(value)), english, "(en {value})");
        assert_eq!(
            speaking(BrazilianPortuguese, || retention_label(value)),
            portuguese,
            "(pt-BR {value})"
        );
    }
    let counted = [
        ("1h", "1 hour", "1 hora"),
        ("2h", "2 hours", "2 horas"),
        ("1d", "1 day", "1 dia"),
        ("14d", "14 days", "14 dias"),
    ];
    for (value, english, portuguese) in counted {
        assert_eq!(speaking(English, || retention_label(value)), english, "(en {value})");
        assert_eq!(
            speaking(BrazilianPortuguese, || retention_label(value)),
            portuguese,
            "(pt-BR {value})"
        );
    }
    assert_eq!(
        speaking(BrazilianPortuguese, || retention_label("never")),
        "Só desta vez",
        "(pt-BR never)"
    );
}

#[test]
fn the_password_of_an_export_file_is_not_called_the_master_password() {
    let mut request = login_request();
    request.ask = Ask::NewPassword;
    request.action = Action::ExportPassword;

    let view = describe(&request);

    assert_eq!(
        (view.secret_label.as_deref(), view.confirm_label.as_deref()),
        (Some("Password for the export file"), Some("The same password again"))
    );
}

#[test]
fn the_session_button_names_what_is_signed_by_whom_and_for_how_long() {
    let request = |namespace: &str| PromptRequest {
        action: Action::SshSignature { namespace: namespace.into() },
        sign_session: Some(SignSessionOffer { seconds: 3600, program: "bash".into() }),
        ..signature_request()
    };
    let git = session_label(&request("git")).unwrap_or_default();
    assert!(git.contains("bash") && git.contains("Git") && git.contains('1'), "{git:?}");
    let other = session_label(&request("file")).unwrap_or_default();
    assert!(other.contains("file"), "received: {other:?}");
    let mut none = request("git");
    none.sign_session = None;
    assert_eq!(session_label(&none), None);
}
