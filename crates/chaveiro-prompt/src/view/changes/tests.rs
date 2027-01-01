// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_prompt_proto::{
    Action, Ask, ItemKind, LeftBehind, PromptRequest, Rejection, Subject, VaultSourceApproval,
};

use super::*;
use crate::view::tests::{
    change, change_lines, login_request, policy_request, reload_request, reloaded_key, speaking,
    vault_write_request,
};
use crate::view::warnings::{
    loose_new_key_warning, loose_restored_key_warning, loosening_warning, reload_warning,
};
use crate::view::{Emblem, PromptView, describe, rejection_words};

#[test]
fn saving_a_login_shows_the_values_it_writes_and_names_the_secrets() {
    let new = Action::SaveLogin {
        new: true,
        changes: vec![
            LoginChange::Username { username: Some("ana".into()) },
            LoginChange::UriAdded { uri: "https://github.com".into() },
            LoginChange::Named { what: "password".into(), part: None },
            LoginChange::Named { what: "hidden field pin".into(), part: None },
        ],
    };
    let view = describe(&vault_write_request(Ask::Confirm, new));
    assert_eq!(view.headline, "Save the new login “GitHub”?");
    assert_eq!(view.subject, "GitHub · vault");
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.secret_label, None);
    assert_eq!((view.approve_label, view.decline_label), ("Save", "Deny"));
    assert_eq!(
        change_lines(&view),
        [
            ("User name", "“ana”"),
            ("Add URI", "https://github.com"),
            ("Also", "password, hidden field pin"),
        ]
    );

    let edit = Action::SaveLogin {
        new: false,
        changes: vec![
            LoginChange::Rename { name: "GitHub work".into() },
            LoginChange::Username { username: None },
            LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
            LoginChange::Named { what: "TOTP".into(), part: None },
            LoginChange::Named { what: "notes".into(), part: None },
        ],
    };
    let view = describe(&vault_write_request(Ask::MasterPassword, edit));
    assert_eq!(view.headline, "Save the changes to login “GitHub”?");
    assert_eq!(
        change_lines(&view),
        [
            ("Name", "“GitHub work”"),
            ("User name", "removed"),
            ("Remove URI", "https://gist.github.com"),
            ("Also", "TOTP, notes"),
        ]
    );
    assert_eq!(view.secret_label.as_deref(), Some("Master password"));
    assert_eq!(view.approve_label, "Save");
}

#[test]
fn a_field_changing_kind_leads_the_changes_and_a_hidden_one_shown_is_marked() {
    let edit = Action::SaveLogin {
        new: false,
        changes: vec![
            LoginChange::Named { what: "field PIN".into(), part: None },
            LoginChange::FieldKind {
                what: "hidden field PIN, now shown".into(),
                caution: true,
                field: None,
            },
            LoginChange::FieldKind {
                what: "field team, now a checkbox".into(),
                caution: false,
                field: None,
            },
        ],
    };
    let view = describe(&vault_write_request(Ask::Confirm, edit));
    let lines: Vec<(&str, &str, bool)> = view
        .facts
        .iter()
        .take_while(|fact| fact.label != "From")
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect();
    assert_eq!(
        lines,
        [
            ("Field", "hidden field PIN, now shown", true),
            ("Field", "field team, now a checkbox", false),
            ("Also", "field PIN", false),
        ]
    );
}

/// #397: a field that changes kind is worded from its values, with the name quoted as
/// written, and shown as the daemon said it when a value is not one the dialog knows.
#[test]
fn a_field_changing_kind_is_worded_in_the_language_of_the_dialog() {
    let change = |was, now| LoginChange::FieldKind {
        what: "the daemon's english".into(),
        caution: false,
        field: Some(FieldKindChange { was, now }),
    };
    let field = |name: &str| ItemPart::Field { name: name.into() };
    let hidden = |name: &str| ItemPart::HiddenField { name: name.into() };
    let checkbox = |name: &str| ItemPart::Checkbox { name: name.into() };
    let table = [
        (
            hidden("PIN"),
            FieldBecomes::Shown,
            "hidden field \u{201c}PIN\u{201d}, now shown",
            "campo oculto \u{201c}PIN\u{201d}, agora vis\u{ed}vel",
        ),
        (
            field("team"),
            FieldBecomes::Checkbox,
            "field \u{201c}team\u{201d}, now a checkbox",
            "campo \u{201c}team\u{201d}, agora uma caixa de sele\u{e7}\u{e3}o",
        ),
        (
            field("team"),
            FieldBecomes::Hidden,
            "field \u{201c}team\u{201d}, now hidden",
            "campo \u{201c}team\u{201d}, agora oculto",
        ),
        (
            checkbox("{x}"),
            FieldBecomes::TextField,
            "checkbox \u{201c}{x}\u{201d}, now a text field",
            "caixa de sele\u{e7}\u{e3}o \u{201c}{x}\u{201d}, agora um campo de texto",
        ),
    ];
    for (was, now, english, portuguese) in table {
        let request = |change| {
            vault_write_request(
                Ask::Confirm,
                Action::SaveLogin { new: false, changes: vec![change] },
            )
        };
        let view = describe(&request(change(was.clone(), now)));
        assert_eq!(value_of(&view, "Field"), [english], "(English dialog, {was:?} {now:?})");
        // The label is worded too, so the line is the first of the facts: changes of
        // kind lead.
        let worded =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&request(change(was.clone(), now))).facts[0].value.clone()
            });
        assert_eq!(worded, portuguese, "(pt-BR dialog, {was:?} {now:?})");
    }
    // A part that is no field, and a kind from a newer daemon, show the daemon's words.
    for (was, now) in [
        (ItemPart::Password, FieldBecomes::Hidden),
        (ItemPart::Other, FieldBecomes::Hidden),
        (field("team"), FieldBecomes::Other),
    ] {
        let view = describe(&vault_write_request(
            Ask::Confirm,
            Action::SaveLogin { new: false, changes: vec![change(was.clone(), now)] },
        ));
        assert_eq!(
            value_of(&view, "Field"),
            ["the daemon's english"],
            "(dialog, {was:?} {now:?}): expected the daemon's words"
        );
    }
}

#[test]
fn a_save_with_many_values_elides_long_uris_and_counts_the_rest() {
    let long = format!("https://login.example.com/{}/sign-in", "a".repeat(80));
    let mut changes = vec![LoginChange::UriAdded { uri: long.clone() }];
    changes
        .extend((1..=8).map(|n| LoginChange::UriAdded { uri: format!("https://site{n}.example") }));
    changes.push(LoginChange::Named { what: "password".into(), part: None });
    let view =
        describe(&vault_write_request(Ask::Confirm, Action::SaveLogin { new: true, changes }));
    let lines = change_lines(&view);

    assert_eq!(lines.len(), MAX_CHANGE_LINES + 2, "{lines:?}");
    let shown = lines[0].1;
    assert_eq!(shown.chars().count(), MAX_URI_CHARS, "(long URI): received {shown}");
    assert!(
        shown.starts_with("https://login.example.com/") && shown.ends_with("aaa/sign-in"),
        "(long URI): expected its start and end kept | received: {shown}"
    );
    assert!(shown.contains('\u{2026}'), "(long URI): expected an ellipsis | received: {shown}");
    assert_eq!(lines[MAX_CHANGE_LINES], ("", "and 3 more"));
    assert_eq!(lines[MAX_CHANGE_LINES + 1], ("Also", "password"));
    assert_eq!(elide_middle("short", 60), "short");
    assert_eq!(elide_middle("abcdefghij", 5), "ab\u{2026}ij");
}

#[test]
fn saving_a_new_ssh_key_shows_its_type_fingerprint_and_policy_in_words() {
    let setting = |setting: &str, value: &str, caution: bool| PolicySetting {
        setting: setting.into(),
        value: value.into(),
        caution,
    };
    let imported = Action::SaveSshKey {
        algorithm: "ED25519".into(),
        fingerprint: Some("SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8".into()),
        policy: vec![
            setting("gate", "none", true),
            setting("retain", "8h", false),
            setting("origins", "[local, wsl]", true),
            setting("colour", "red", false),
        ],
        folder: None,
    };
    let view = describe(&vault_write_request(Ask::Confirm, imported));
    assert_eq!(view.headline, "Save the new SSH key “GitHub”?");
    assert_eq!((view.approve_label, view.decline_label), ("Save", "Deny"));
    // Looser than the default: read before saving, so Enter denies.
    assert_eq!(view.emblem, Emblem::Caution);
    assert!(view.starts_on_deny());
    assert_eq!(view.warning, loose_new_key_warning());
    let cautioned: Vec<&str> =
        view.facts.iter().filter(|fact| fact.caution).map(|fact| fact.label).collect();
    assert_eq!(cautioned, ["Approval", "Answers"]);
    assert_eq!(
        change_lines(&view),
        [
            ("Type", "ED25519"),
            ("Fingerprint", "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8"),
            ("Approval", "no approval"),
            ("Kept for", "8 hours"),
            ("Answers", "this computer, WSL"),
            ("Setting", "colour: red"),
        ]
    );

    // The default policy, every setting shown and none cautioned.
    let generated = Action::SaveSshKey {
        algorithm: "ED25519".into(),
        fingerprint: None,
        policy: vec![setting("gate", "confirm", false), setting("burst", "false", false)],
        folder: None,
    };
    let view = describe(&vault_write_request(Ask::MasterPassword, generated));
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.warning, "");
    assert!(!view.starts_on_deny());
    assert_eq!(
        change_lines(&view),
        [
            ("Type", "ED25519"),
            ("Fingerprint", "made when you save"),
            ("Approval", "one click per use"),
            ("Burst", "not offered"),
        ]
    );
    assert_eq!(view.secret_label.as_deref(), Some("Master password"));
    let mut other_subject = vault_write_request(
        Ask::Confirm,
        Action::SaveSshKey {
            algorithm: "RSA 3072".into(),
            fingerprint: None,
            policy: Vec::new(),
            folder: None,
        },
    );
    other_subject.subject =
        Subject::Vault { account: "ana@example.com".into(), server: "vault.example".into() };
    assert_eq!(describe(&other_subject).headline, "Save a new SSH key?");
}

#[test]
fn saving_a_new_ssh_key_in_a_folder_shows_the_folder_between_the_key_and_its_policy() {
    let filed = Action::SaveSshKey {
        algorithm: "ED25519".into(),
        fingerprint: None,
        policy: vec![PolicySetting {
            setting: "gate".into(),
            value: "confirm".into(),
            caution: false,
        }],
        folder: Some("Work/Servers".into()),
    };
    let view = describe(&vault_write_request(Ask::Confirm, filed));
    assert_eq!(
        change_lines(&view),
        [
            ("Type", "ED25519"),
            ("Fingerprint", "made when you save"),
            ("Folder", "“Work/Servers”"),
            ("Approval", "one click per use"),
        ]
    );
}

#[test]
fn a_merge_names_the_target_item_and_what_changes_in_it_by_name_only() {
    let merge = Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: Some("GitHub (work)".into()),
        changes: vec![
            LoginChange::Named { what: "password".into(), part: None },
            LoginChange::Named { what: "password history".into(), part: None },
        ],
        left_behind: vec![LeftBehind::History { count: 2 }],
        deletes_for_good: false,
        looser: false,
    };
    let view = describe(&vault_write_request(Ask::Confirm, merge));
    assert_eq!(
        view.headline,
        "Merge \u{201c}GitHub\u{201d} into \u{201c}GitHub (work)\u{201d} in the vault work?"
    );
    assert_eq!((view.approve_label, view.decline_label), ("Merge", "Deny"));
    let lines: Vec<(&str, &str)> =
        view.facts.iter().map(|fact| (fact.label, fact.value.as_str())).take(3).collect();
    assert_eq!(
        lines,
        [
            ("From vault", "home"),
            ("To vault", "work"),
            ("Into item", "\u{201c}GitHub (work)\u{201d}"),
        ],
        "(merge): expected both vaults, then the item it goes into"
    );
    assert!(
        view.facts.iter().any(|fact| fact.value.contains("password history")),
        "(merge): expected the target's password history named | received: {:?}",
        view.facts
    );
    // A merge into a vault that guards less is marked as a move to it is.
    let looser = Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: Some("GitHub (work)".into()),
        changes: Vec::new(),
        left_behind: Vec::new(),
        deletes_for_good: false,
        looser: true,
    };
    let looser = describe(&vault_write_request(Ask::Confirm, looser));
    assert_eq!(looser.emblem, Emblem::Caution);
    assert!(looser.starts_on_deny(), "(looser merge): expected the keyboard on deny");
}

#[test]
fn a_value_a_merge_leaves_out_is_a_not_moved_line_naming_it() {
    let merge = Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: Some("GitHub (work)".into()),
        changes: Vec::new(),
        left_behind: vec![
            LeftBehind::LeftOut { what: "user name".into(), part: None },
            LeftBehind::LeftOut { what: "field \u{201c}team\u{201d}".into(), part: None },
        ],
        deletes_for_good: false,
        looser: false,
    };
    let view = describe(&vault_write_request(Ask::Confirm, merge));
    let left_out: Vec<(&str, &str, bool)> = view
        .facts
        .iter()
        .filter(|fact| fact.label == "Not moved")
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect();
    assert_eq!(
        left_out,
        [
            ("Not moved", "the user name; the item it merges into keeps its own", true),
            (
                "Not moved",
                "the field \u{201c}team\u{201d}; the item it merges into keeps its own",
                true
            ),
        ],
        "(merge): expected each value left out named | received: {:?}",
        view.facts
    );
    // The built-in field names follow the language of the dialog; a custom name is
    // shown as the user wrote it.
    let portuguese =
        chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
            describe(&vault_write_request(
                Ask::Confirm,
                Action::MoveItem {
                    from: "home".into(),
                    to: "work".into(),
                    into: Some("GitHub (work)".into()),
                    changes: Vec::new(),
                    left_behind: vec![
                        LeftBehind::LeftOut { what: "user name".into(), part: None },
                        LeftBehind::LeftOut { what: "notes".into(), part: None },
                        LeftBehind::LeftOut {
                            what: "field \u{201c}team\u{201d}".into(),
                            part: None,
                        },
                    ],
                    deletes_for_good: false,
                    looser: false,
                },
            ))
        });
    let values: Vec<&str> = portuguese
        .facts
        .iter()
        .filter(|fact| fact.caution)
        .map(|fact| fact.value.as_str())
        .collect();
    assert_eq!(
        values,
        [
            "o nome de usuário; o item em que é mesclado mantém o seu",
            "as notas; o item em que é mesclado mantém o seu",
            "o campo \u{201c}team\u{201d}; o item em que é mesclado mantém o seu",
        ],
        "(pt-BR merge): expected the field names translated | received: {:?}",
        portuguese.facts
    );
}

#[test]
fn a_secret_a_merge_replaces_is_a_replaced_line_naming_it_and_not_a_not_moved_one() {
    let merge = || Action::MoveItem {
        from: "home".into(),
        to: "work".into(),
        into: Some("Visa (work)".into()),
        changes: Vec::new(),
        left_behind: vec![
            LeftBehind::Replaced { what: "card number".into(), part: None },
            LeftBehind::Replaced { what: "field \u{201c}pin\u{201d}".into(), part: None },
            LeftBehind::LeftOut { what: "notes".into(), part: None },
        ],
        deletes_for_good: false,
        looser: false,
    };
    let lines = |view: &PromptView| -> Vec<(&'static str, String, bool)> {
        view.facts
            .iter()
            .filter(|fact| fact.caution)
            .map(|fact| (fact.label, fact.value.clone(), fact.caution))
            .collect()
    };
    let view = describe(&vault_write_request(Ask::Confirm, merge()));
    assert_eq!(
        lines(&view),
        [
            ("Replaced", "the card number; the old value is not kept anywhere".to_owned(), true),
            (
                "Replaced",
                "the field \u{201c}pin\u{201d}; the old value is not kept anywhere".to_owned(),
                true
            ),
            ("Not moved", "the notes; the item it merges into keeps its own".to_owned(), true),
        ],
        "(merge): expected each replaced secret named under its own label | received: {:?}",
        view.facts
    );
    let portuguese =
        chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
            describe(&vault_write_request(Ask::Confirm, merge()))
        });
    assert_eq!(
        lines(&portuguese),
        [
            (
                "Substituído",
                "o número do cartão; o valor antigo não é guardado em lugar nenhum".to_owned(),
                true
            ),
            (
                "Substituído",
                "o campo \u{201c}pin\u{201d}; o valor antigo não é guardado em lugar nenhum"
                    .to_owned(),
                true
            ),
            ("Não movido", "as notas; o item em que é mesclado mantém o seu".to_owned(), true),
        ],
        "(pt-BR merge): expected the replaced secrets translated | received: {:?}",
        portuguese.facts
    );
}

/// Every part of an item with the words of the dialog in English and in Brazilian
/// Portuguese: bare, then with its article.
fn every_part_in_both_languages()
-> Vec<(ItemPart, &'static str, &'static str, &'static str, &'static str)> {
    let part = |part, english: &'static str, the_english, portuguese, the_portuguese| {
        (part, english, the_english, portuguese, the_portuguese)
    };
    vec![
        part(
            ItemPart::UserName,
            "user name",
            "the user name",
            "nome de usuário",
            "o nome de usuário",
        ),
        part(ItemPart::Uri, "URI", "the URI", "URI", "o URI"),
        part(ItemPart::Password, "password", "the password", "senha", "a senha"),
        part(
            ItemPart::PasswordHistory,
            "password history",
            "the password history",
            "histórico de senhas",
            "o histórico de senhas",
        ),
        part(ItemPart::Totp, "TOTP code", "the TOTP code", "código TOTP", "o código TOTP"),
        part(ItemPart::Notes, "notes", "the notes", "notas", "as notas"),
        part(ItemPart::Favorite, "favorite", "the favorite", "favorito", "o favorito"),
        part(
            ItemPart::PrivateKey,
            "private key",
            "the private key",
            "chave privada",
            "a chave privada",
        ),
        part(
            ItemPart::CardNumber,
            "card number",
            "the card number",
            "número do cartão",
            "o número do cartão",
        ),
        part(
            ItemPart::CardSecurityCode,
            "card security code",
            "the card security code",
            "código de segurança do cartão",
            "o código de segurança do cartão",
        ),
        part(
            ItemPart::CardholderName,
            "cardholder name",
            "the cardholder name",
            "nome do titular",
            "o nome do titular",
        ),
        part(ItemPart::Brand, "brand", "the brand", "bandeira", "a bandeira"),
        part(
            ItemPart::ExpiryDate,
            "expiry date",
            "the expiry date",
            "data de expiração",
            "a data de expiração",
        ),
        part(ItemPart::Title, "title", "the title", "tratamento", "o tratamento"),
        part(ItemPart::FirstName, "first name", "the first name", "nome", "o nome"),
        part(
            ItemPart::MiddleName,
            "middle name",
            "the middle name",
            "nome do meio",
            "o nome do meio",
        ),
        part(ItemPart::LastName, "last name", "the last name", "sobrenome", "o sobrenome"),
        part(
            ItemPart::AddressLine1,
            "address line 1",
            "the address line 1",
            "endereço, linha 1",
            "o endereço, linha 1",
        ),
        part(
            ItemPart::AddressLine2,
            "address line 2",
            "the address line 2",
            "endereço, linha 2",
            "o endereço, linha 2",
        ),
        part(
            ItemPart::AddressLine3,
            "address line 3",
            "the address line 3",
            "endereço, linha 3",
            "o endereço, linha 3",
        ),
        part(ItemPart::City, "city", "the city", "cidade", "a cidade"),
        part(ItemPart::State, "state", "the state", "estado", "o estado"),
        part(
            ItemPart::PostalCode,
            "postal code",
            "the postal code",
            "código postal",
            "o código postal",
        ),
        part(ItemPart::Country, "country", "the country", "país", "o país"),
        part(ItemPart::Company, "company", "the company", "empresa", "a empresa"),
        part(ItemPart::Email, "email", "the email", "e-mail", "o e-mail"),
        part(ItemPart::Phone, "phone", "the phone", "telefone", "o telefone"),
        part(
            ItemPart::SocialSecurityNumber,
            "social security number",
            "the social security number",
            "número do seguro social",
            "o número do seguro social",
        ),
        part(
            ItemPart::PassportNumber,
            "passport number",
            "the passport number",
            "número do passaporte",
            "o número do passaporte",
        ),
        part(
            ItemPart::LicenceNumber,
            "licence number",
            "the licence number",
            "número da carteira de motorista",
            "o número da carteira de motorista",
        ),
        part(
            ItemPart::Field { name: "team".into() },
            "field \u{201c}team\u{201d}",
            "the field \u{201c}team\u{201d}",
            "campo \u{201c}team\u{201d}",
            "o campo \u{201c}team\u{201d}",
        ),
        part(
            ItemPart::HiddenField { name: "pin".into() },
            "hidden field \u{201c}pin\u{201d}",
            "the hidden field \u{201c}pin\u{201d}",
            "campo oculto \u{201c}pin\u{201d}",
            "o campo oculto \u{201c}pin\u{201d}",
        ),
        part(
            ItemPart::Checkbox { name: "ok".into() },
            "checkbox \u{201c}ok\u{201d}",
            "the checkbox \u{201c}ok\u{201d}",
            "caixa de seleção \u{201c}ok\u{201d}",
            "a caixa de seleção \u{201c}ok\u{201d}",
        ),
    ]
}

/// A merge of `home` into `GitHub (work)` with the given changes and left-behind lines.
fn merge_into_github(changes: Vec<LoginChange>, left_behind: Vec<LeftBehind>) -> PromptRequest {
    vault_write_request(
        Ask::Confirm,
        Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes,
            left_behind,
            deletes_for_good: false,
            looser: false,
        },
    )
}

/// The value of the fact the dialog labels `label` in its language.
fn value_of(view: &PromptView, label: &str) -> Vec<String> {
    view.facts.iter().filter(|fact| fact.label == label).map(|fact| fact.value.clone()).collect()
}

/// #397: what a merge changes is worded from the part in the language of the dialog,
/// whatever English words come beside it.
#[test]
fn the_parts_a_merge_changes_are_worded_in_the_language_of_the_dialog() {
    for (part, english, _, portuguese, _) in every_part_in_both_languages() {
        let request = merge_into_github(
            vec![LoginChange::Named {
                what: "the agent's english".into(),
                part: Some(part.clone()),
            }],
            Vec::new(),
        );
        assert_eq!(value_of(&describe(&request), "Also"), [english], "(English Also of {part:?})");
        let view =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&request)
            });
        assert_eq!(value_of(&view, "Também"), [portuguese], "(pt-BR Also of {part:?})");
    }
}

/// #397: what a merge leaves out and what it replaces are worded from the part too.
#[test]
fn the_parts_a_merge_leaves_out_or_replaces_are_worded_in_the_language_of_the_dialog() {
    for (part, _, the_english, _, the_portuguese) in every_part_in_both_languages() {
        let request = merge_into_github(
            Vec::new(),
            vec![
                LeftBehind::LeftOut { what: "english".into(), part: Some(part.clone()) },
                LeftBehind::Replaced { what: "english".into(), part: Some(part.clone()) },
            ],
        );
        let view = describe(&request);
        assert_eq!(
            value_of(&view, "Not moved"),
            [format!("{the_english}; the item it merges into keeps its own")],
            "(English left out of {part:?})"
        );
        assert_eq!(
            value_of(&view, "Replaced"),
            [format!("{the_english}; the old value is not kept anywhere")],
            "(English replaced of {part:?})"
        );
        let view =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&request)
            });
        assert_eq!(
            value_of(&view, "Não movido"),
            [format!("{the_portuguese}; o item em que é mesclado mantém o seu")],
            "(pt-BR left out of {part:?})"
        );
        assert_eq!(
            value_of(&view, "Substituído"),
            [format!("{the_portuguese}; o valor antigo não é guardado em lugar nenhum")],
            "(pt-BR replaced of {part:?})"
        );
    }
}

/// #397: a name with no part (an older daemon) and a part this dialog does not know are
/// shown by the daemon's English words, in place.
#[test]
fn a_merge_name_without_a_known_part_is_shown_by_the_daemons_english_words() {
    let request = merge_into_github(
        vec![
            LoginChange::Named { what: "password".into(), part: Some(ItemPart::Password) },
            LoginChange::Named { what: "a new thing".into(), part: Some(ItemPart::Other) },
            LoginChange::Named { what: "notes".into(), part: None },
        ],
        vec![LeftBehind::LeftOut { what: "a new thing".into(), part: Some(ItemPart::Other) }],
    );
    let view = chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
        describe(&request)
    });
    assert_eq!(
        value_of(&view, "Também"),
        ["senha, a new thing, notes"],
        "(pt-BR Also): expected the unknown and the part-less names in English, in place"
    );
    assert_eq!(
        value_of(&view, "Não movido"),
        ["o a new thing; o item em que é mesclado mantém o seu"],
        "(pt-BR left out): expected the unknown part by its English words"
    );
}

/// #397: what a save names is worded in the language of the dialog from its part, a name
/// without a part or with one this dialog lacks is the daemon's English, and a custom
/// field's name stays as written.
#[test]
fn the_names_a_save_writes_are_worded_in_the_language_of_the_dialog() {
    let named = |what: &str, part| LoginChange::Named { what: what.into(), part };
    let save = Action::SaveLogin {
        new: false,
        changes: vec![
            named("password", Some(ItemPart::Password)),
            named("TOTP", Some(ItemPart::Totp)),
            named("URI order", Some(ItemPart::UriOrder)),
            named("custom field order", Some(ItemPart::FieldOrder)),
            named("removal of field {x}", Some(ItemPart::FieldRemoval { name: "{x}".into() })),
            named("no longer a favorite", Some(ItemPart::NoLongerFavorite)),
            named("policy", Some(ItemPart::Policy)),
            named("hidden field pin", Some(ItemPart::HiddenField { name: "pin".into() })),
            named("notes", None),
            named("a new thing", Some(ItemPart::Other)),
        ],
    };
    let request = vault_write_request(Ask::MasterPassword, save);
    let also = |view: &PromptView| {
        change_lines(view)
            .into_iter()
            .find(|(label, _)| ["Also", "Também"].contains(label))
            .map(|(_, value)| value.to_owned())
    };
    assert_eq!(
        also(&describe(&request)).as_deref(),
        Some(
            "password, TOTP code, URI order, custom field order, removal of field \u{201c}{x}\u{201d}, no longer a favorite, policy, hidden field \u{201c}pin\u{201d}, notes, a new thing"
        ),
        "(English dialog): expected the parts worded as the daemon words them, in place"
    );
    let view = chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
        describe(&request)
    });
    assert_eq!(
        also(&view).as_deref(),
        Some(
            "senha, c\u{f3}digo TOTP, ordem dos URIs, ordem dos campos personalizados, remo\u{e7}\u{e3}o do campo \u{201c}{x}\u{201d}, n\u{e3}o \u{e9} mais favorito, pol\u{ed}tica, campo oculto \u{201c}pin\u{201d}, notes, a new thing"
        ),
        "(pt-BR dialog): expected the parts worded, the part-less and unknown names as the daemon words them"
    );
}

/// #397: the sentence of a refusal is worded in the language of the dialog when it is a
/// reason the daemon names, and shown as it came when it is not.
#[test]
fn a_refusal_the_daemon_names_is_worded_in_the_language_of_the_dialog() {
    let portuguese = |message: &str| {
        chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
            rejection_words(message)
        })
    };
    let mut worded = Vec::new();
    for (reason, expected) in [
        (Rejection::WrongPassphrase, "Frase secreta incorreta. Tente de novo."),
        (Rejection::WrongMasterPassword, "Senha mestra incorreta. Tente de novo."),
        (Rejection::WrongLoginSecret, "E-mail ou senha mestra incorretos. Tente de novo."),
        (Rejection::CodeNotAccepted, "Esse c\u{f3}digo n\u{e3}o foi aceito. Tente de novo."),
        (Rejection::TypeMasterPassword, "Digite a senha mestra."),
        (Rejection::TypePassphrase, "Digite a frase secreta."),
        (Rejection::TypeCode, "Digite o c\u{f3}digo."),
        (Rejection::TypeNewPassword, "Digite a nova senha, duas vezes."),
        (Rejection::EmptyNewPassword, "Digite uma senha: o banco de dados precisa de uma."),
        (Rejection::TypePin, "Digite o PIN."),
        (Rejection::WrongPin, "PIN incorreto. Tente de novo."),
        (Rejection::PinNotText, "O PIN n\u{e3}o \u{e9} texto. Tente de novo."),
        (Rejection::PinsDiffer, "Os PINs s\u{e3}o diferentes. Digite o mesmo PIN de novo."),
        (
            Rejection::QuickUnlockSpent,
            "O Windows Hello j\u{e1} respondeu uma vez. Digite a senha mestra.",
        ),
        (
            Rejection::SecretOwedAfterQuickUnlock,
            "O cofre est\u{e1} desbloqueado. Esta chave tamb\u{e9}m pede a senha mestra.",
        ),
        (Rejection::HelloCancelled, "O Windows Hello foi cancelado."),
        (Rejection::HelloCancelledTryAgain, "O Windows Hello foi cancelado. Tente de novo."),
        (
            Rejection::QuickUnlockTurnedOff,
            "O desbloqueio r\u{e1}pido foi desativado: n\u{e3}o p\u{f4}de mais ser usado.",
        ),
        (Rejection::QuickUnlockOff, "O desbloqueio r\u{e1}pido est\u{e1} desativado."),
        (
            Rejection::VaultChangedDuringHello,
            "O cofre mudou enquanto o Windows Hello estava aberto.",
        ),
        (Rejection::TouchIdCancelled, "O Touch ID foi cancelado."),
        (
            Rejection::TouchIdTurnedOff,
            "Desbloqueio r\u{e1}pido desativado: o Touch ID n\u{e3}o abre mais a chave, como \
             ap\u{f3}s uma nova digital. Ative-o de novo depois de desbloquear.",
        ),
        (Rejection::VaultChangedDuringTouchId, "O cofre mudou enquanto o Touch ID estava aberto."),
        (Rejection::PinTooShort, "O PIN precisa de pelo menos 6 caracteres."),
        (Rejection::TpmPinWrong, "O TPM n\u{e3}o desbloqueou: o PIN estava errado."),
        (Rejection::TpmPinCancelled, "O PIN do TPM n\u{e3}o foi digitado."),
        (
            Rejection::TpmPinTurnedOff,
            "Desbloqueio r\u{e1}pido desativado: este TPM n\u{e3}o abre mais o segredo dele, como depois de ser limpo. Ative de novo com o cofre desbloqueado.",
        ),
        (Rejection::VaultChangedDuringTpmPin, "O cofre mudou enquanto o PIN era pedido."),
        (
            Rejection::SingleSignOnRequired,
            "Esta conta precisa usar o login \u{fa}nico (SSO). Feche esta janela e execute `chaveiro vault login --sso`, com o identificador da sua organiza\u{e7}\u{e3}o se o servidor precisar.",
        ),
    ] {
        assert_eq!(portuguese(reason.english()), expected, "(pt-BR dialog, refusal {reason:?})");
        assert_eq!(
            rejection_words(reason.english()),
            reason.english(),
            "(English dialog, refusal {reason:?}): expected the sentence of the daemon"
        );
        worded.push(reason);
    }
    // A reason the daemon can send and this test does not word would reach the user in
    // English without anyone noticing.
    for reason in Rejection::KNOWN {
        assert!(
            worded.contains(&reason),
            "(refusals worded here): expected {reason:?} | received: {worded:?}"
        );
    }
    for message in ["Wrong PIN. Tries left: 7.", "Windows Hello did not unlock: busy", ""] {
        assert_eq!(
            portuguese(message),
            message,
            "(pt-BR dialog): expected a sentence no reason names to be shown as it came"
        );
    }
}

/// #397: a custom field's name is shown as the user wrote it, between quotes, whatever it
/// holds.
#[test]
fn a_custom_field_name_in_a_part_is_shown_as_written() {
    let name = "{team} \u{201d}\"x\"";
    let request = merge_into_github(
        vec![LoginChange::Named {
            what: "field x".into(),
            part: Some(ItemPart::Field { name: name.into() }),
        }],
        Vec::new(),
    );
    assert_eq!(
        value_of(&describe(&request), "Also"),
        [format!("field \u{201c}{name}\u{201d}")],
        "(Also): expected the name unchanged between the quotes"
    );
}

#[test]
fn restoring_an_ssh_key_says_it_is_served_again_and_shows_its_policy() {
    let setting = |setting: &str, value: &str, caution: bool| PolicySetting {
        setting: setting.into(),
        value: value.into(),
        caution,
    };
    let loose = Action::RestoreSshKey {
        algorithm: "ED25519".into(),
        fingerprint: "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8".into(),
        policy: vec![setting("gate", "none", true), setting("retain", "8h", false)],
    };
    let mut request = vault_write_request(Ask::Confirm, loose);
    request.subject = Subject::VaultItem { item: "deploy".into() };
    let view = describe(&request);
    assert_eq!(view.headline, "Restore the SSH key “deploy” from the trash and serve it again?");
    assert_eq!((view.approve_label, view.decline_label), ("Restore", "Deny"));
    // Regression: a gate-none key went back into service after one plain click.
    assert_eq!(view.emblem, Emblem::Caution);
    assert!(view.starts_on_deny());
    assert_eq!(view.warning, loose_restored_key_warning());
    assert_eq!(
        change_lines(&view),
        [
            ("Type", "ED25519"),
            ("Fingerprint", "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8"),
            ("Approval", "no approval"),
            ("Kept for", "8 hours"),
        ]
    );

    let default = Action::RestoreSshKey {
        algorithm: "ED25519".into(),
        fingerprint: "SHA256:abc".into(),
        policy: vec![setting("gate", "confirm", false)],
    };
    let view = describe(&vault_write_request(Ask::Confirm, default));
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.warning, "");
    assert!(!view.starts_on_deny());
}

#[test]
fn saving_a_card_shows_brand_last_four_and_expiry_and_names_the_code() {
    let mut request = vault_write_request(
        Ask::Confirm,
        Action::SaveItem {
            kind: ItemKind::Card,
            new: true,
            changes: vec![
                LoginChange::Brand { brand: Some("Visa".into()) },
                LoginChange::CardNumber { last_four: Some("1111".into()) },
                LoginChange::Expiry { expiry: Some("03/2031".into()) },
                LoginChange::Named { what: "security code".into(), part: None },
            ],
        },
    );
    request.subject = Subject::VaultItem { item: "Visa".into() };
    let view = describe(&request);
    assert_eq!(view.headline, "Save the new card “Visa”?");
    assert_eq!((view.approve_label, view.decline_label), ("Save", "Deny"));
    assert_eq!(
        change_lines(&view),
        [
            ("Brand", "“Visa”"),
            ("Number", "ending 1111"),
            ("Expires", "03/2031"),
            ("Also", "security code"),
        ]
    );
}

#[test]
fn saving_an_identity_or_note_shows_its_kind_and_what_is_removed() {
    let identity = Action::SaveItem {
        kind: ItemKind::Identity,
        new: false,
        changes: vec![
            LoginChange::PersonName { name: Some("Dr Ana Silva".into()) },
            LoginChange::Email { email: None },
            LoginChange::CardNumber { last_four: None },
            LoginChange::Brand { brand: None },
            LoginChange::Expiry { expiry: None },
            LoginChange::Named { what: "SSN".into(), part: None },
        ],
    };
    let view = describe(&vault_write_request(Ask::Confirm, identity));
    assert_eq!(view.headline, "Save the changes to identity “GitHub”?");
    assert_eq!(
        change_lines(&view),
        [
            ("Person", "“Dr Ana Silva”"),
            ("Email", "removed"),
            ("Number", "removed"),
            ("Brand", "removed"),
            ("Expires", "removed"),
            ("Also", "SSN"),
        ]
    );
    let note = Action::SaveItem { kind: ItemKind::SecureNote, new: true, changes: Vec::new() };
    let mut request = vault_write_request(Ask::Confirm, note);
    request.subject = Subject::Configuration { path: "chaveiro.toml".into() };
    assert_eq!(describe(&request).headline, "Save the new secure note?");
}

#[test]
fn an_ssh_key_item_edit_lists_each_policy_change_first_and_marks_a_loosening_one() {
    let policy = |setting: &str, from: &str, to: &str, loosens: bool| LoginChange::Policy {
        setting: setting.into(),
        from: from.into(),
        to: to.into(),
        loosens,
    };
    // More value lines than the dialog shows: the policy lines are never counted away.
    let mut changes: Vec<LoginChange> = (1..=7)
        .map(|n| LoginChange::UriAdded { uri: format!("https://site{n}.example") })
        .collect();
    changes.push(LoginChange::Rename { name: "laptop".into() });
    changes.push(policy("gate", "confirm", "none", true));
    changes.push(policy("retain", "8h", "never", false));
    changes.push(LoginChange::Named { what: "notes".into(), part: None });
    let edit = Action::SaveItem { kind: ItemKind::SshKey, new: false, changes };
    let mut request = vault_write_request(Ask::Confirm, edit);
    request.subject = Subject::VaultItem { item: "laptop".into() };
    let view = describe(&request);
    assert_eq!(view.headline, "Save the changes to SSH key “laptop”?");
    let lines = change_lines(&view);
    assert_eq!(
        lines[..2],
        [
            ("Approval", "one click per use \u{2192} no approval"),
            ("Kept for", "8 hours \u{2192} not kept unlocked"),
        ],
        "(policy lines): expected them first, worded as a policy edit; received: {lines:?}"
    );
    assert!(view.facts[0].caution && !view.facts[1].caution, "{:?}", view.facts);
    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.warning, loosening_warning());
    assert!(view.starts_on_deny());
    assert_eq!(lines.last(), Some(&("Also", "notes")));

    // A tightening edit asks as any other save.
    let tighter = Action::SaveItem {
        kind: ItemKind::SshKey,
        new: false,
        changes: vec![policy("gate", "none", "confirm", false)],
    };
    let view = describe(&vault_write_request(Ask::MasterPassword, tighter));
    assert_eq!(view.emblem, Emblem::Vault);
    assert_eq!(view.warning, "");
    assert_eq!(view.headline, "Save the changes to SSH key “GitHub”?");
}

#[test]
fn saving_an_item_shows_the_folder_it_goes_to_or_that_it_leaves_its_folder() {
    let moved = Action::SaveItem {
        kind: ItemKind::SecureNote,
        new: false,
        changes: vec![LoginChange::Folder { folder: Some("Work/Servers".into()) }],
    };
    let view = describe(&vault_write_request(Ask::Confirm, moved));
    assert_eq!(change_lines(&view), [("Folder", "“Work/Servers”")]);
    let unfiled =
        Action::SaveLogin { new: false, changes: vec![LoginChange::Folder { folder: None }] };
    let view = describe(&vault_write_request(Ask::Confirm, unfiled));
    assert_eq!(change_lines(&view), [("Folder", "no folder")]);
}

#[test]
fn a_tightening_policy_edit_reads_change_by_change_and_saves_on_enter() {
    let view = describe(&policy_request(
        Ask::Confirm,
        vec![
            change("gate", "none", "confirm", false),
            change("relock_on", "[]", "[screen-lock, suspend]", false),
            change("origins", "[local, wsl]", "[local]", false),
        ],
    ));

    assert_eq!(view.headline, "Change the policy of git-signing?");
    assert_eq!(view.emblem, Emblem::Key);
    assert_eq!(view.warning, "");
    assert_eq!(
        view.facts,
        [
            Fact {
                label: "Approval",
                value: "no approval → one click per use".into(),
                caution: false
            },
            Fact {
                label: "Locks on",
                value: "nothing → screen lock, suspend".into(),
                caution: false
            },
            Fact {
                label: "Answers",
                value: "this computer, WSL → this computer".into(),
                caution: false
            },
            Fact { label: "From", value: "This computer".into(), caution: false },
            Fact { label: "Asked by", value: "chaveiro-gui (pid 812)".into(), caution: false },
        ]
    );
    assert_eq!((view.approve_label, view.decline_label), ("Save", "Cancel"));
    assert!(!view.starts_on_deny(), "(tightening edit): expected Enter to save");
}

#[test]
fn a_loosening_policy_edit_is_marked_and_starts_on_cancel() {
    let view = describe(&policy_request(
        Ask::Confirm,
        vec![
            change("gate", "confirm", "none", true),
            change("retain", "8h", "session", true),
            change("max_retain", "8h", "1h", false),
            change("origins", "[local]", "[local, forwarded:*.example.com]", true),
            change("prompt", "gui-only", "any", true),
            change("burst", "false", "true", true),
        ],
    ));

    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.warning, loosening_warning());
    let lines: Vec<(&str, &str, bool)> =
        view.facts.iter().map(|fact| (fact.label, fact.value.as_str(), fact.caution)).collect();
    assert_eq!(
        lines[..6],
        [
            ("Approval", "one click per use → no approval", true),
            ("Kept for", "8 hours → until logout", true),
            ("At most", "8 hours → 1 hour", false),
            ("Answers", "this computer → this computer, forwarded from *.example.com", true),
            ("Dialog", "dialog only → dialog or terminal", true),
            ("Burst", "not offered → offered", true),
        ]
    );
    assert!(view.starts_on_deny(), "(loosening edit): expected Enter to cancel");
}

#[test]
fn a_policy_edit_that_lets_containers_in_says_containers() {
    let view = describe(&policy_request(
        Ask::Confirm,
        vec![change("origins", "[local]", "[local, container]", true)],
    ));

    let answers = view.facts.iter().find(|fact| fact.label == "Answers");
    assert_eq!(
        answers.map(|fact| fact.value.as_str()),
        Some("this computer → this computer, containers"),
        "(origins of the edit): expected the container origin in words"
    );
}

#[test]
fn a_loosening_edit_of_a_protected_key_asks_for_its_secret() {
    let view = describe(&policy_request(
        Ask::Passphrase,
        vec![change("gate", "passphrase", "confirm", true)],
    ));
    assert_eq!(view.secret_label.as_deref(), Some("Passphrase for git-signing"));
    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.facts[0].value, "passphrase every use → one click per use");
}

#[test]
fn a_loosening_reload_lists_each_key_then_its_changes_and_starts_on_cancel() {
    let view = describe(&reload_request(
        Ask::Confirm,
        vec![
            reloaded_key(
                "work",
                false,
                vec![
                    change("gate", "confirm", "none", true),
                    change("relock_on", "[]", "[screen-lock]", false),
                ],
            ),
            reloaded_key("scratch", true, vec![change("gate", "confirm", "none", true)]),
        ],
        vec![change("vault.cli_gate", "confirm", "none", true)],
        None,
    ));

    assert_eq!(view.headline, "Load a configuration that loosens several keys or settings?");
    assert_eq!(view.subject, "C:\\Users\\ana\\chaveiro\\config.toml");
    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.warning, reload_warning());
    let lines: Vec<(&str, &str, bool)> =
        view.facts.iter().map(|fact| (fact.label, fact.value.as_str(), fact.caution)).collect();
    assert_eq!(
        lines,
        [
            ("Key", "work · key file", false),
            ("Approval", "one click per use → no approval", true),
            ("Locks on", "nothing → screen lock", false),
            ("Key", "scratch · key file · new, compared with the defaults", false),
            ("Approval", "one click per use → no approval", true),
            ("Settings", "the agent and the vault", false),
            ("Vault reads", "one click per use → no approval", true),
            ("From", "This computer", false),
            ("Asked by", "chaveiro (pid 4242) ← pwsh", false),
        ]
    );
    assert_eq!((view.approve_label, view.decline_label), ("Load", "Cancel"));
    assert_eq!(view.secret_label, None);
    assert!(view.starts_on_deny(), "(loosening reload): expected Enter to cancel");
}

fn approval_request(sources: Vec<VaultSourceApproval>) -> PromptRequest {
    PromptRequest {
        ask: Ask::MasterPassword,
        action: Action::ApproveVaultSources { sources },
        subject: Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        },
        ..login_request()
    }
}

#[test]
fn an_approval_of_vault_sources_names_each_vault_with_the_source_it_would_read() {
    let one = describe(&approval_request(vec![VaultSourceApproval {
        vault: "work".into(),
        identity: "vault.attacker.example (ana@example.com)".into(),
        approved: Some("vault.work.example (ana@example.com)".into()),
    }]));
    assert_eq!(one.headline, "Approve the source of the vault work?");
    assert_eq!(one.emblem, Emblem::Caution);
    assert_eq!(
        one.facts
            .iter()
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .take(1)
            .collect::<Vec<_>>(),
        [("Vault", "work reads vault.attacker.example (ana@example.com)", true)]
    );
    assert_eq!((one.approve_label, one.decline_label), ("Approve", "Cancel"));
    assert_eq!(one.secret_label.as_deref(), Some("Master password for ana@example.com"));
    assert!(one.starts_on_deny(), "(approval of a source): expected Enter to cancel");

    let source = |vault: &str| VaultSourceApproval {
        vault: vault.into(),
        identity: "vault.attacker.example (ana@example.com)".into(),
        approved: None,
    };
    let several = describe(&approval_request(vec![source("work"), source("home")]));
    assert_eq!(several.headline, "Approve the sources of several vaults?");
    assert_eq!(
        several.facts.iter().filter(|fact| fact.label == "Vault").count(),
        2,
        "(several vaults): expected a line for each"
    );
}

#[test]
fn a_reload_that_needs_a_secret_names_whose_it_is() {
    let key = || reloaded_key("work", false, vec![change("gate", "passphrase", "none", true)]);
    let passphrase =
        describe(&reload_request(Ask::Passphrase, vec![key()], Vec::new(), Some("work")));
    assert_eq!(passphrase.headline, "Load a configuration that loosens work?");
    assert_eq!(passphrase.secret_label.as_deref(), Some("Passphrase for work"));
    let master = describe(&reload_request(Ask::MasterPassword, vec![key()], Vec::new(), None));
    assert_eq!(master.secret_label.as_deref(), Some("Master password"));
}

#[test]
fn a_loosened_vault_source_update_or_prompter_setting_reads_in_words() {
    let span = format!("{} \u{2192} {}", retention_label("12h"), retention_label("30d"));
    let named = format!("work \u{b7} {span}");
    let cases = [
        (("vaults.work.lock_after", "15m", "never"), "Vault idle", {
            "work \u{b7} 15 min \u{2192} never locks"
        }),
        // A vault's name may hold dots.
        (("vaults.home.old.cli_gate", "master", "none"), "Vault reads", {
            "home.old \u{b7} master password every use \u{2192} no approval"
        }),
        (("vault.quick_unlock_max_age", "12h", "30d"), "Quick unlock lasts", &span),
        (("vaults.work.quick_unlock_max_age", "12h", "30d"), "Quick unlock lasts", &named),
        (("vault.quick_unlock_after_restart", "false", "true"), "Quick unlock after restart", {
            "off \u{2192} on"
        }),
        (("vault.quick_unlock_login_password", "false", "true"), "Login password unlock", {
            "off \u{2192} on"
        }),
        (("update.check", "false", "true"), "Update check", "off \u{2192} on"),
        (("update.channel", "stable", "beta"), "Update channel", "stable \u{2192} beta"),
        (("update.install", "ask", "when-locked"), "Update install", {
            "asks first \u{2192} on its own, while locked"
        }),
        (("agent.prompter", "the bundled dialog", "C:\\t\\y\u{202E}es.exe"), "Approval program", {
            "the bundled dialog \u{2192} C:\\t\\yes.exe"
        }),
        (("vault", "none", "~/other.kdbx"), "Vault source", { "nothing \u{2192} ~/other.kdbx" }),
        (("vaults.w\u{202E}ork", "~/work.kdbx", "~/other.kdbx"), "Vault source", {
            "work \u{b7} ~/work.kdbx \u{2192} ~/other.kdbx"
        }),
        // The table of a vault named like a setting: what it reads is no duration.
        (("vaults.work.lock_after", "none", "~/other.kdbx"), "Vault source", {
            "work.lock_after \u{b7} nothing \u{2192} ~/other.kdbx"
        }),
        (("vaults.work.frobnicate", "1", "2"), "Setting", {
            "vaults.work.frobnicate: 1 \u{2192} 2"
        }),
    ];
    for ((setting, from, to), label, value) in cases {
        let fact = policy_change_fact(&change(setting, from, to, true));
        assert_eq!(
            (fact.label, fact.value.as_str(), fact.caution),
            (label, value, true),
            "({setting}): expected {label}: {value} | received: {fact:?}"
        );
    }
}

#[test]
fn the_settings_of_a_reload_read_in_words() {
    let cases = [
        (change("agent.burst", "30s", "5m", true), ("Burst lasts", "30 s → 5 min")),
        (change("vault.lock_after", "15m", "never", true), ("Vault idle", "15 min → never locks")),
        (
            change("vault.relock_on", "[screen-lock, suspend]", "[]", true),
            ("Vault locks", "screen lock, suspend → nothing"),
        ),
        (change("vault.clipboard_clear", "30s", "2m", true), ("Clipboard", "30 s → 2 min")),
        (
            change("agent.allow_screen_capture", "false", "true", true),
            ("Screen capture", "blocked → allowed"),
        ),
        (
            change("vault.cli_gate", "master", "confirm", true),
            ("Vault reads", "master password every use → one click per use"),
        ),
    ];
    for (setting, (label, value)) in cases {
        let fact = policy_change_fact(&setting);
        assert_eq!(
            (fact.label, fact.value.as_str()),
            (label, value),
            "({}): expected {label}: {value} | received: {fact:?}",
            setting.setting
        );
    }
    let only_settings = describe(&reload_request(
        Ask::Confirm,
        Vec::new(),
        vec![change("agent.burst", "30s", "5m", true)],
        None,
    ));
    assert_eq!(only_settings.headline, "Load a configuration that loosens the agent's settings?");
    // With no key before them the settings need no line to set them apart.
    assert_eq!(
        only_settings.facts.first().map(|fact| fact.label),
        Some("Burst lasts"),
        "(settings alone): expected the first setting to open the list"
    );
}

/// Regression: setting up the first vault asked whether to load an edited file, and
/// told a user who had edited nothing to load it only if they had.
#[test]
fn the_first_vault_is_asked_about_as_a_setup_and_not_as_an_edit() {
    let mut request = reload_request(
        Ask::Confirm,
        Vec::new(),
        vec![change("vault", "none", "~/vault.kdbx", true)],
        None,
    );
    let Action::ReloadConfiguration { first_vault, .. } = &mut request.action else {
        panic!("(request): expected a reload | received: {:?}", request.action);
    };
    *first_vault = true;
    let view = describe(&request);
    assert_eq!(
        (view.headline.as_str(), view.approve_label),
        ("Set up this vault?", "Set up"),
        "(first vault): expected the dialog to name the setup"
    );
    assert!(
        view.warning.contains("adds this vault") && !view.warning.contains("edited"),
        "(first vault): expected no word of an edit | received: {}",
        view.warning
    );
    assert_eq!(view.emblem, Emblem::Caution);
}

#[test]
fn an_unknown_policy_setting_is_named_with_its_raw_values() {
    let fact = policy_change_fact(&change("colour", "red", "blue", true));
    assert_eq!(fact, Fact { label: "Setting", value: "colour: red → blue".into(), caution: true });
}

#[test]
fn a_vault_field_reads_with_and_without_its_article() {
    use chaveiro_i18n::Language::{BrazilianPortuguese, English};
    let cases = [
        ("password", "password", "the password", "senha", "a senha"),
        ("card number", "card number", "the card number", "número do cartão", "o número do cartão"),
        // A card's and an identity's fields, which a merge leaves out or sets aside.
        (
            "cardholder name",
            "cardholder name",
            "the cardholder name",
            "nome do titular",
            "o nome do titular",
        ),
        (
            "expiry date",
            "expiry date",
            "the expiry date",
            "data de expiração",
            "a data de expiração",
        ),
        (
            "address line 2",
            "address line 2",
            "the address line 2",
            "endereço, linha 2",
            "o endereço, linha 2",
        ),
        ("postal code", "postal code", "the postal code", "código postal", "o código postal"),
        (
            "field \u{201c}Region\u{201d}",
            "field \u{201c}Region\u{201d}",
            "the field \u{201c}Region\u{201d}",
            "campo \u{201c}Region\u{201d}",
            "o campo \u{201c}Region\u{201d}",
        ),
        ("something new", "something new", "the something new", "something new", "o something new"),
    ];
    for (field, english_bare, english_article, portuguese_bare, portuguese_article) in cases {
        let english = speaking(English, || field_words(field));
        let portuguese = speaking(BrazilianPortuguese, || field_words(field));
        assert_eq!(
            (english.bare, english.with_article),
            (english_bare.to_owned(), english_article.to_owned()),
            "(en {field:?})"
        );
        assert_eq!(
            (portuguese.bare, portuguese.with_article),
            (portuguese_bare.to_owned(), portuguese_article.to_owned()),
            "(pt-BR {field:?})"
        );
    }
}

#[test]
fn a_setting_the_dialog_does_not_know_has_no_label_of_its_own() {
    assert_eq!(setting_label("gate"), Some("Approval"), "(known setting)");
    assert_eq!(setting_label("vault.clipboard_clear"), Some("Clipboard"), "(known setting)");
    assert_eq!(setting_label("mystery"), None, "(unknown setting)");
    let sentence = |language| {
        speaking(language, || {
            ["screen-lock", "suspend", "logout", "tilt-the-laptop"]
                .map(crate::policy_terms::relock_event_words)
                .join(", ")
        })
    };
    assert_eq!(
        sentence(chaveiro_i18n::Language::English),
        "screen lock, suspend, logout, tilt the laptop"
    );
    assert_eq!(
        sentence(chaveiro_i18n::Language::BrazilianPortuguese),
        "bloqueio de tela, suspensão, saída da sessão, tilt the laptop"
    );
}
