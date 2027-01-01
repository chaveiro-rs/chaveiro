// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::{Language, with_language};

use super::*;

#[test]
fn the_prompt_for_an_identity_secret_names_the_item_in_each_language() {
    for language in Language::ALL {
        for secret in
            [IdentitySecret::Ssn, IdentitySecret::PassportNumber, IdentitySecret::LicenseNumber]
        {
            let prompt = with_language(language, || secret.prompt("Ana"));
            assert!(
                prompt.contains("Ana") && prompt.ends_with(": "),
                "({} {}): expected the item name and a colon | received: {prompt:?}",
                language.tag(),
                secret.name()
            );
        }
    }
    let english = with_language(Language::English, || IdentitySecret::Ssn.prompt("Ana"));
    let portuguese =
        with_language(Language::BrazilianPortuguese, || IdentitySecret::Ssn.prompt("Ana"));
    assert_eq!(english, "Social security number for Ana: ");
    assert_ne!(english, portuguese);
}

#[test]
fn each_asked_secret_names_its_option_and_its_stdin_line() {
    let ssn = AskedSecret::IdentityField(IdentitySecret::Ssn);
    assert_eq!(
        (ssn.option(), ssn.bare_form(), ssn.stdin_name()),
        ("--identity", "--identity ssn".to_owned(), "identity ssn".to_owned())
    );
    let pin = AskedSecret::HiddenField { name: "pin".into(), index: 0 };
    assert_eq!(pin.stdin_name(), "hidden-field pin");
    assert_eq!(pin.stdin_form(), "--secrets-stdin with a line hidden-field pin=<value>");
    for (secret, line) in [
        (AskedSecret::Totp, "totp"),
        (AskedSecret::CardNumber, "number"),
        (AskedSecret::CardCode, "code"),
        (AskedSecret::Notes, "notes"),
    ] {
        assert_eq!(secret.stdin_name(), line);
        assert_eq!(secret.bare_form(), secret.option());
    }
    assert_eq!(IdentitySecret::PassportNumber.name(), "passport-number");
}

#[test]
fn a_new_item_is_named_by_its_name_whatever_its_kind() {
    let note = NewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() });
    let card = NewItem::Card(VaultCard { name: "Visa".into(), ..VaultCard::default() });
    let identity = NewItem::Identity(Box::new(VaultIdentity {
        name: "Ana".into(),
        ..VaultIdentity::default()
    }));
    assert_eq!([note.name(), card.name(), identity.name()], ["Wifi", "Visa", "Ana"]);
}
