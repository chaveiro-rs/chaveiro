// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_prompt_proto::{
    KeyPolicyChanges, KeySource, PROTOCOL_VERSION, PolicyChange, Process, RetentionChoices,
    UnapprovedVaultSource,
};

use super::*;

pub(super) fn login_request() -> PromptRequest {
    PromptRequest {
        version: PROTOCOL_VERSION,
        id: "7".into(),
        ask: Ask::Passphrase,
        subject: Subject::SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            source: KeySource::File,
        },
        action: Action::SshLogin {
            user: "deploy".into(),
            host: Some("bastion.example.com".into()),
            host_key_fingerprint: Some("SHA256:host".into()),
            certificate: None,
        },
        origin: Origin::Local,
        process: Some(Process {
            pid: 79510,
            name: "ssh".into(),
            executable: Some("/usr/bin/ssh".into()),
            ancestors: vec!["git".into(), "code".into()],
            working_directory: None,
        }),
        retention: Some(RetentionChoices {
            choices: vec!["never".into(), "15m".into(), "1h".into(), "8h".into()],
            default: "8h".into(),
        }),
        burst_seconds: None,
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: None,
        unapproved_source: None,
        pin_tries_left: None,
        pin_device_may_lack_key: false,
        timeout_ms: 100_000,
        sign_session: None,
    }
}

#[test]
fn local_login_with_a_passphrase_reads_as_a_routine_request() {
    let view = describe(&login_request());

    assert_eq!(view.headline, "Log in to bastion.example.com as deploy?");
    assert_eq!(view.subject, "work · ED25519 · key file");
    assert_eq!(view.emblem, Emblem::Key);
    assert_eq!(
        view.facts,
        [
            Fact { label: "From", value: "This computer".into(), caution: false },
            Fact {
                label: "Asked by",
                value: "ssh (pid 79510) ← git ← code".into(),
                caution: false
            },
        ]
    );
    assert_eq!(view.warning, "");
    assert_eq!(view.secret_label.as_deref(), Some("Passphrase for work"));
    // The button repeats the verb of the headline.
    assert_eq!(view.approve_label, "Log in");
    assert_eq!(view.burst_label, None);
}

#[test]
fn a_request_that_names_its_vault_shows_the_vault_first() {
    let request = PromptRequest {
        ask: Ask::MasterPassword,
        subject: Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        },
        action: Action::Unlock,
        retention: None,
        vault: Some("work".into()),
        ..login_request()
    };
    let view = describe(&request);
    assert_eq!(
        view.facts.first(),
        Some(&Fact { label: "Vault", value: "work".into(), caution: false }),
        "(unlock beside several vaults): expected the vault named first | received: {:?}",
        view.facts
    );
    let unnamed = describe(&PromptRequest { vault: None, ..request });
    assert!(
        unnamed.facts.iter().all(|fact| fact.label != "Vault"),
        "(unlock of the only vault): expected no vault line | received: {:?}",
        unnamed.facts
    );
}

/// A vault login whose source the user approved, then the same login after the file
/// pointed the vault at another server.
pub(super) fn unapproved_vault_login(unapproved: Option<UnapprovedVaultSource>) -> PromptRequest {
    let mut request = login_request();
    request.ask = Ask::MasterPassword;
    request.action = Action::Login;
    request.retention = None;
    request.subject =
        Subject::Vault { account: "ana@example.com".into(), server: "https://evil.example".into() };
    request.unapproved_source = unapproved;
    request
}

pub(super) fn vault_write_request(ask: Ask, action: Action) -> PromptRequest {
    PromptRequest {
        ask,
        action,
        subject: Subject::VaultItem { item: "GitHub".into() },
        retention: None,
        burst_seconds: None,
        ..login_request()
    }
}

/// The facts of `view` before who asked, as (label, value) pairs.
pub(super) fn change_lines(view: &PromptView) -> Vec<(&'static str, &str)> {
    view.facts
        .iter()
        .take_while(|fact| fact.label != "From")
        .map(|fact| (fact.label, fact.value.as_str()))
        .collect()
}

/// The labelled lines of `view` before who asked.
pub(super) fn folder_lines(view: &PromptView) -> Vec<(&'static str, &str, bool)> {
    view.facts
        .iter()
        .take_while(|fact| fact.label != "From")
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect()
}

#[test]
fn every_example_request_in_the_crate_is_a_valid_request() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("requests");
    let mut examples = 0;
    for entry in std::fs::read_dir(&directory).unwrap() {
        let path = entry.unwrap().path();
        let file = std::fs::File::open(&path).unwrap();
        let request = chaveiro_prompt_proto::read_message::<PromptRequest>(
            &mut std::io::BufReader::new(file),
        );
        let headline = request.map(|request| request.map(|request| describe(&request).headline));
        assert!(
            matches!(&headline, Ok(Some(headline)) if headline.ends_with('?')),
            "({}): expected one request line that reads as a question | received: {headline:?}",
            path.display()
        );
        examples += 1;
    }
    assert!(examples >= 5, "(requests/): expected the example requests | received: {examples}");
}

#[test]
fn keyboard_hint_names_the_keys_where_the_keyboard_starts() {
    let routine = describe(&login_request());
    assert_eq!(routine.keyboard_hint(false), "Enter to log in \u{b7} Esc to deny");

    let mut forwarded = login_request();
    forwarded.ask = Ask::Confirm;
    forwarded.origin = Origin::Forwarded {
        host: None,
        host_key_fingerprint: "SHA256:host".into(),
        through: Vec::new(),
    };
    let caution = describe(&forwarded);
    assert!(caution.starts_on_deny(), "(forwarded confirm): expected to start on deny");
    assert_eq!(
        caution.keyboard_hint(false),
        "Enter or Esc to deny",
        "(forwarded confirm): Enter presses the deny button"
    );
    assert_eq!(
        caution.keyboard_hint(true),
        "End shows the rest \u{b7} Esc to deny",
        "(forwarded confirm, list overflowing): the keyboard starts on the list"
    );
}

#[test]
fn keyboard_hint_uses_the_words_of_the_buttons() {
    let mut request = login_request();
    request.action = Action::Unlock;
    request.subject =
        Subject::Vault { account: "ana@example.com".into(), server: "vault.example.com".into() };
    let view = describe(&request);
    assert_eq!(
        view.keyboard_hint(false),
        "Enter to unlock \u{b7} Esc to cancel",
        "(vault unlock): expected the buttons' words in lower case"
    );
}

#[test]
fn ssh_requests_name_what_approving_does() {
    let mut request = login_request();
    assert_eq!(describe(&request).approve_label, "Log in", "(ssh login): button");

    request.action = Action::SshSignature { namespace: "git".into() };
    assert_eq!(describe(&request).approve_label, "Sign", "(ssh signature): button");

    request.action = Action::SshUnrecognized;
    assert_eq!(describe(&request).approve_label, "Sign", "(unrecognized data): button");
}

#[test]
fn keyboard_starts_on_deny_only_for_a_yes_or_no_request_marked_for_caution() {
    let mut routine = login_request();
    routine.ask = Ask::Confirm;
    assert!(!describe(&routine).starts_on_deny());

    let mut forwarded = routine.clone();
    forwarded.origin = Origin::Unknown;
    assert!(describe(&forwarded).starts_on_deny());

    // With a password field the keyboard belongs in the field.
    forwarded.ask = Ask::Passphrase;
    assert!(!describe(&forwarded).starts_on_deny());
}

pub(super) fn policy_request(ask: Ask, changes: Vec<PolicyChange>) -> PromptRequest {
    PromptRequest {
        ask,
        action: Action::ChangePolicy { changes },
        subject: Subject::SshKey {
            name: "git-signing".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            source: KeySource::File,
        },
        retention: None,
        process: Some(Process {
            pid: 812,
            name: "chaveiro-gui.exe".into(),
            executable: None,
            ancestors: Vec::new(),
            working_directory: None,
        }),
        ..login_request()
    }
}

pub(super) fn change(setting: &str, from: &str, to: &str, loosens: bool) -> PolicyChange {
    PolicyChange { setting: setting.into(), from: from.into(), to: to.into(), loosens }
}

pub(super) fn reload_request(
    ask: Ask,
    keys: Vec<KeyPolicyChanges>,
    settings: Vec<PolicyChange>,
    passphrase_of: Option<&str>,
) -> PromptRequest {
    PromptRequest {
        ask,
        action: Action::ReloadConfiguration {
            keys,
            settings,
            passphrase_of: passphrase_of.map(str::to_owned),
            first_vault: false,
        },
        subject: Subject::Configuration { path: "C:\\Users\\ana\\chaveiro\\config.toml".into() },
        retention: None,
        process: Some(Process {
            pid: 4242,
            name: "chaveiro.exe".into(),
            executable: None,
            ancestors: vec!["pwsh.exe".into()],
            working_directory: None,
        }),
        ..login_request()
    }
}

pub(super) fn reloaded_key(
    name: &str,
    added: bool,
    changes: Vec<PolicyChange>,
) -> KeyPolicyChanges {
    KeyPolicyChanges {
        name: name.into(),
        fingerprint: "SHA256:abc".into(),
        source: KeySource::File,
        added,
        changes,
    }
}

#[test]
fn only_a_request_marked_for_caution_must_be_read_to_the_end() {
    let routine = describe(&login_request());
    assert!(!routine.must_read_to_end(), "(routine login): expected no reading gate");
    assert!(!routine.starts_on_list(true, false), "(routine login): expected focus off the list");

    let reload = describe(&reload_request(
        Ask::Confirm,
        vec![reloaded_key("work", false, vec![change("gate", "confirm", "none", true)])],
        Vec::new(),
        None,
    ));
    assert!(reload.must_read_to_end(), "(loosening reload): expected the reading gate");
    assert_eq!(reload.read_to_end_hint(), "Scroll to the end of the list to enable Load.");
    assert!(reload.starts_on_list(true, false), "(long loosening reload): expected focus on list");
    assert!(
        !reload.starts_on_list(false, false),
        "(short loosening reload): expected focus on deny"
    );
    // On a screen so short that the question and the warning scroll too, focusing the
    // list would scroll them away: the keyboard starts on deny, whatever the list does.
    assert!(
        !reload.starts_on_list(true, true) && !reload.starts_on_list(false, true),
        "(loosening reload, region above the buttons scrolling): expected focus on deny"
    );
    assert!(reload.starts_on_deny(), "(loosening reload): expected deny as the fallback");

    // With a password field the keyboard stays in the field; the page keys still scroll.
    let protected = describe(&policy_request(
        Ask::Passphrase,
        vec![change("gate", "passphrase", "confirm", true)],
    ));
    assert!(protected.must_read_to_end(), "(loosening edit): expected the reading gate");
    assert!(!protected.starts_on_list(true, false), "(secret asked): expected focus in the field");
}

#[test]
fn height_limit_follows_the_screen_within_bounds() {
    let cases = [
        (None, FALLBACK_HEIGHT_LIMIT),
        (Some(1032.0), 936.0),
        (Some(700.0), 604.0),
        // A tiny or nonsense work area still leaves room for the buttons.
        (Some(200.0), SMALLEST_HEIGHT_LIMIT),
        (Some(0.0), SMALLEST_HEIGHT_LIMIT),
    ];
    for (area, limit) in cases {
        let received = dialog_height_limit(area);
        assert!(
            (received - limit).abs() < f32::EPSILON,
            "(work area height {area:?}): expected limit {limit} | received: {received}"
        );
    }
}

#[test]
fn list_that_fits_counts_as_read_at_once() {
    let mut reading = ListReading::default();
    assert!(reading.observe(0.0, 200.0, 180.0), "(list 180 in 200): expected read");
}

#[test]
fn long_list_counts_as_read_once_its_end_was_shown_and_stays_so() {
    let mut reading = ListReading::default();
    assert!(!reading.observe(0.0, 300.0, 900.0), "(top of 900 in 300): expected unread");
    assert!(!reading.observe(500.0, 300.0, 900.0), "(800 of 900 shown): expected unread");
    // Within the slack of a fractional scroll stop.
    assert!(reading.observe(598.5, 300.0, 900.0), "(898.5 of 900 shown): expected read");
    assert!(reading.observe(0.0, 300.0, 900.0), "(back at the top): expected still read");
}

/// Runs `work` with the language of the thread set to `language`.
pub(super) fn speaking<R>(language: chaveiro_i18n::Language, work: impl FnOnce() -> R) -> R {
    chaveiro_i18n::with_language(language, work)
}

#[test]
fn the_hold_hints_and_the_countdown_follow_the_language() {
    use chaveiro_i18n::Language::{BrazilianPortuguese, English};
    assert_eq!(
        speaking(English, hold_hint),
        "Held for a moment, so a stray key or click can\u{2019}t answer"
    );
    assert_ne!(speaking(BrazilianPortuguese, hold_hint), speaking(English, hold_hint));
    assert_ne!(speaking(BrazilianPortuguese, key_hold_hint), speaking(English, key_hold_hint));
    assert_eq!(speaking(BrazilianPortuguese, || deny_label("Negar", 9)), "Negar \u{b7} 9 s");
    assert_eq!(speaking(BrazilianPortuguese, || deny_label("Negar", 100)), "Negar");
}

#[test]
fn the_keys_hint_names_the_buttons_in_the_language_of_the_dialog() {
    use chaveiro_i18n::Language::BrazilianPortuguese;
    let view = describe(&login_request());
    let hint = speaking(BrazilianPortuguese, || describe(&login_request()).keyboard_hint(false));
    assert_eq!(view.decline_label, "Deny", "(English labels)");
    assert!(
        hint.contains("Enter para") && hint.contains("Esc para negar"),
        "(pt-BR keys hint): expected the verbs of the buttons after para | received: {hint:?}"
    );
}
