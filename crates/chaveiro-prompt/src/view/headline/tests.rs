// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_prompt_proto::{Ask, PromptRequest, UnapprovedVaultSource};

use super::*;
use crate::view::tests::{login_request, speaking, unapproved_vault_login, vault_write_request};
use crate::view::{Emblem, describe};

#[test]
fn signatures_are_named_by_their_purpose() {
    let cases = [
        ("git", "Sign a Git commit or tag?"),
        ("file", "Sign a file?"),
        ("mail", "Sign data for “mail”?"),
    ];
    for (namespace, headline) in cases {
        let mut request = login_request();
        request.action = Action::SshSignature { namespace: namespace.into() };
        assert_eq!(describe(&request).headline, headline, "(namespace {namespace:?})");
    }
}

#[test]
fn vault_unlock_asks_for_the_master_password_of_the_account() {
    let mut request = login_request();
    request.ask = Ask::MasterPassword;
    request.action = Action::Unlock;
    request.subject =
        Subject::Vault { account: "ana@example.com".into(), server: "vault.example.com".into() };

    let view = describe(&request);

    assert_eq!(view.headline, "Unlock the vault?");
    assert_eq!(view.subject, "ana@example.com · vault.example.com");
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.secret_label.as_deref(), Some("Master password for ana@example.com"));
    assert!(!view.secret_shown, "(master password): expected it hidden as it is typed");
    assert_eq!(view.approve_label, "Unlock");
    assert_eq!(view.decline_label, "Cancel");
    assert_eq!(view.quick_unlock_notice, "", "(no notice): expected no line");
    assert!(!view.source_unapproved && !view.starts_on_deny(), "(approved source)");
}

/// #323: the agent names a server in the words of `source_words`, so a look-alike host
/// reads in its ASCII form in the headline and the subject line, as in the warning, in
/// each language.
#[test]
fn a_homoglyph_server_reads_in_its_ascii_form_in_the_headline() {
    use chaveiro_core::source_words::{bitwarden_source_words, email_words};
    let server = "https://v\u{430}ult.example.com";
    let mut request = unapproved_vault_login(Some(UnapprovedVaultSource {
        source: bitwarden_source_words(server, Some("ana@example.com"), Fit::Cut),
        ..UnapprovedVaultSource::default()
    }));
    request.subject = Subject::Vault {
        account: email_words("ana@example.com", Fit::Cut),
        server: server_words(server, Fit::Cut),
    };
    assert!(describe(&request).subject_wraps, "(vault subject): expected it to wrap");
    let mut database = request.clone();
    database.subject = Subject::Database { path: "~/vault.kdbx".into() };
    assert!(!describe(&database).subject_wraps, "(database subject): expected one line");
    for (language, headline) in [
        (chaveiro_i18n::Language::English, "Log in to xn--vult-53d.example.com?"),
        (chaveiro_i18n::Language::BrazilianPortuguese, "Entrar em xn--vult-53d.example.com?"),
    ] {
        let view = chaveiro_i18n::with_language(language, || describe(&request));
        assert_eq!(view.headline, headline, "({language:?}): headline");
        assert_eq!(view.subject, "ana@example.com \u{b7} xn--vult-53d.example.com");
        assert_eq!(view.facts[0].value, "xn--vult-53d.example.com (ana@example.com)");
    }
}

#[test]
fn revealing_a_vault_field_names_the_field_and_the_item() {
    let mut request = login_request();
    request.ask = Ask::Confirm;
    request.action = Action::Reveal;
    request.subject = Subject::VaultField { item: "GitHub".into(), field: "password".into() };

    let view = describe(&request);

    assert_eq!(view.headline, "Reveal the password of “GitHub”?");
    assert_eq!(view.subject, "GitHub · password");
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.secret_label, None);
    assert_eq!((view.approve_label, view.decline_label), ("Reveal", "Deny"));
}

#[test]
fn trashing_an_item_names_it_and_the_trash() {
    let view = describe(&vault_write_request(Ask::Confirm, Action::TrashItem));
    assert_eq!(view.headline, "Move “GitHub” to the trash?");
    assert_eq!(view.subject, "GitHub · vault");
    assert_eq!((view.approve_label, view.decline_label), ("Move to trash", "Deny"));
    // Who asked is shown as for any request.
    assert!(view.facts.iter().any(|fact| fact.label == "From"), "received: {:?}", view.facts);
}

#[test]
fn each_subject_name_is_read_from_its_own_subjects_alone() {
    let names = |subject: &Subject| {
        [item_name, ssh_key_name, folder_name, database_name]
            .map(|read| read(subject).map(str::to_owned))
    };
    let named = |at: usize, name: &str| {
        let mut expected: [Option<String>; 4] = Default::default();
        expected[at] = Some(name.to_owned());
        expected
    };
    for (subject, expected) in [
        (Subject::VaultItem { item: "GitHub".into() }, named(0, "GitHub")),
        (Subject::VaultField { item: "GitHub".into(), field: "totp".into() }, named(0, "GitHub")),
        (
            Subject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:x".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            named(1, "work"),
        ),
        (Subject::VaultFolder { folder: "Work/Bank".into() }, named(2, "Work/Bank")),
        (Subject::Database { path: "/home/ana/home.kdbx".into() }, named(3, "home.kdbx")),
        (Subject::Vault { account: "ana".into(), server: "s".into() }, Default::default()),
        (Subject::Configuration { path: "config.toml".into() }, Default::default()),
    ] {
        assert_eq!(names(&subject), expected, "(names of {subject:?})");
    }
}

#[test]
fn a_history_write_without_an_item_still_says_what_it_does() {
    let about_nothing = |action| PromptRequest {
        subject: Subject::Vault { account: "ana".into(), server: "s".into() },
        ..vault_write_request(Ask::Confirm, action)
    };
    for (action, headline) in [
        (
            Action::RestoreHistory { number: 1, saved: None, fields: Vec::new() },
            "Restore an earlier version of an item?",
        ),
        (
            Action::RemoveHistory { number: Some(1), versions: 1, saved: None },
            "Delete an earlier version of an item for good?",
        ),
        (
            Action::RemoveHistory { number: None, versions: 2, saved: None },
            "Delete the earlier versions of an item for good?",
        ),
    ] {
        assert_eq!(describe(&about_nothing(action)).headline, headline);
    }
}

#[test]
fn restoring_an_item_names_it_and_the_trash() {
    let mut request = vault_write_request(Ask::Confirm, Action::RestoreItem);
    request.subject = Subject::VaultItem { item: "GitHub".into() };
    let view = describe(&request);
    assert_eq!(view.headline, "Restore “GitHub” from the trash?");
    assert_eq!((view.approve_label, view.decline_label), ("Restore", "Deny"));
    assert!(view.facts.iter().any(|fact| fact.label == "From"), "received: {:?}", view.facts);
}

/// Regression: the dialog of `git-credential` said neither Git nor the address.
#[test]
fn a_password_asked_for_git_names_git_and_the_address() {
    let mut request = unapproved_vault_login(None);
    request.action = Action::RevealForGit { address: "https://forge.example".to_owned() };
    for (item, headline) in [
        ("Forge", "Give Git the password of \u{201c}Forge\u{201d} for forge.example?"),
        ("https://forge.example", "Give Git a password for forge.example?"),
    ] {
        request.subject =
            Subject::VaultField { item: item.to_owned(), field: "password".to_owned() };
        let view = describe(&request);
        assert_eq!(view.headline, headline);
        assert_eq!(view.approve_label, "Allow");
    }
}

#[test]
fn a_browser_fill_names_the_login_the_site_and_the_profile() {
    let mut request = unapproved_vault_login(None);
    request.subject =
        Subject::VaultField { item: "Forge".to_owned(), field: "password".to_owned() };
    for until_locked in [true, false] {
        request.action = Action::FillInBrowser {
            site: "https://forge.example".to_owned(),
            profile: "Firefox (Personal)".to_owned(),
            until_locked,
        };
        let view = describe(&request);
        assert_eq!(view.headline, "Fill \u{201c}Forge\u{201d} on forge.example?");
        assert_eq!(view.approve_label, "Fill");
        let has = |label: &str| view.facts.iter().any(|fact| fact.label == label);
        assert!(
            view.facts.iter().any(|fact| fact.value.contains("Firefox (Personal)")),
            "(facts of a fill): expected the profile | received: {:?}",
            view.facts
        );
        assert_eq!(has("Allowed"), until_locked, "(until the vault locks: {until_locked})");
    }
}

#[test]
fn a_browser_pairing_names_the_profile_and_says_whom_it_trusts() {
    let mut request = unapproved_vault_login(None);
    request.action = Action::PairBrowser {
        profile: "Firefox (Personal)".to_owned(),
        fingerprint: "SHA256:abc".to_owned(),
    };
    let view = describe(&request);
    assert_eq!(
        view.headline,
        "Pair the browser \u{201c}Firefox (Personal)\u{201d} with the vault?"
    );
    assert_eq!(view.approve_label, "Pair");
    assert!(view.facts.iter().any(|fact| fact.value == "SHA256:abc"), "{:?}", view.facts);
    assert!(
        view.warning.contains("Pair only if you just asked for it"),
        "(pairing): expected the warning | received: {}",
        view.warning
    );
}

#[test]
fn every_kind_of_save_has_its_own_headline_in_both_languages() {
    use chaveiro_i18n::Language::{BrazilianPortuguese, English};
    let item = Subject::VaultItem { item: "Visa".into() };
    let none = Subject::Vault { account: "ana".into(), server: "vault.example.com".into() };
    let kinds = [
        (SavedKind::Login, "login", "login"),
        (SavedKind::SecureNote, "secure note", "nota segura"),
        (SavedKind::Card, "card", "cartão"),
        (SavedKind::Identity, "identity", "identidade"),
    ];
    for (kind, english, portuguese) in kinds {
        for new in [true, false] {
            let said = |language, subject: &Subject| {
                speaking(language, || save_headline(kind, new, subject))
            };
            let (en_named, pt_named) = (said(English, &item), said(BrazilianPortuguese, &item));
            let (en_bare, pt_bare) = (said(English, &none), said(BrazilianPortuguese, &none));
            assert!(
                en_named.contains(english) && en_named.contains("\u{201c}Visa\u{201d}"),
                "(en {kind:?}, new {new}): expected the kind and the name | received: {en_named:?}"
            );
            assert!(
                pt_named.contains(portuguese) && pt_named.contains("\u{201c}Visa\u{201d}"),
                "(pt-BR {kind:?}, new {new}): expected the kind and the name | received: {pt_named:?}"
            );
            assert!(
                en_bare.contains(english) && !en_bare.contains("Visa"),
                "(en {kind:?}, new {new}): expected the kind alone | received: {en_bare:?}"
            );
            assert!(
                pt_bare.contains(portuguese) && !pt_bare.contains("Visa"),
                "(pt-BR {kind:?}, new {new}): expected the kind alone | received: {pt_bare:?}"
            );
        }
    }
}
