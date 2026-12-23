// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{VaultFieldKind, VaultFieldSummary};

use super::*;
use crate::form_shell::FormOffers;

fn github() -> VaultItem {
    VaultItem {
        id: "0b9c1a6e".into(),
        name: "GitHub".into(),
        item_type: VaultItemType::Login,
        subtitle: Some("ana".into()),
        uris: vec!["https://github.com".into()],
        favorite: true,
        folder: None,
        filled_fields: Some(["username", "password", "uri", "PIN"].map(str::to_owned).to_vec()),
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }
}

fn edited() -> LoginEditor {
    LoginEditor::edit(&github()).expect("(GitHub): expected a form for a login")
}

fn changes_of(editor: &mut LoginEditor) -> VaultLoginChanges {
    match editor.save(1) {
        Some(ItemWrite::Edit { changes, .. }) => *changes,
        other => panic!("(save): expected an edit | received: {other:?}"),
    }
}

#[test]
fn a_new_login_saves_what_was_typed_and_drops_empty_values() {
    let mut editor = LoginEditor::new_login();
    assert!(!editor.view().can_save, "(empty form): expected Save off");
    assert!(editor.view().problems.is_empty(), "(empty form): expected no problem shown yet");
    for edit in [
        LoginEdit::Name("  Forgejo ".into()),
        LoginEdit::Username("ana".into()),
        LoginEdit::Uri(0, "https://code.example".into()),
        LoginEdit::AddUri,
        LoginEdit::Secret(SecretSlot::Password, "pw".into()),
        LoginEdit::Custom(CustomEdit::Add),
        LoginEdit::Custom(CustomEdit::Name(0, "PIN".into())),
        LoginEdit::Custom(CustomEdit::Value(0, "4321".into())),
        LoginEdit::Custom(CustomEdit::Kind(0, 1)),
        LoginEdit::Favorite(true),
    ] {
        editor.apply(edit);
    }
    let view = editor.view();
    assert!(view.can_save, "(filled form): expected Save on | received: {view:?}");
    let Some(ItemWrite::Create(login)) = editor.save(4) else {
        panic!("(save): expected a new login");
    };
    assert_eq!(login.name, "Forgejo");
    assert_eq!(login.uris, ["https://code.example"], "(websites): expected the empty one dropped");
    assert_eq!(login.password.as_ref().map(SecretText::expose), Some("pw"));
    assert_eq!(login.totp, None);
    assert_eq!(login.fields.len(), 1);
    // An agent not known to take a kind is sent only `hidden`.
    assert_eq!((login.fields[0].hidden, login.fields[0].kind), (Some(true), None));
    assert!(login.favorite);
    assert_eq!(editor.shell.waiting_write(), Some(4));
    assert!(editor.view().waiting && !editor.view().can_save);
}

#[test]
fn an_edit_starts_from_the_list_and_never_from_a_secret() {
    let view = edited().view();
    assert_eq!(
        (view.name.as_str(), view.username.as_str(), view.uris.as_slice(), view.favorite),
        ("GitHub", "ana", ["https://github.com".to_owned()].as_slice(), true)
    );
    assert!(view.secrets.iter().all(|secret| secret.is_empty()), "(secrets): expected none filled");
    assert_eq!(view.secret_placeholders[0], "Unchanged");
    assert_eq!(view.secret_placeholders[1], "Not set", "(totp): the item holds none");
    assert_eq!(view.can_clear, [true, false, false]);
    assert_eq!(view.custom.len(), 1, "(custom fields): expected PIN from the filled fields");
    assert!(view.custom[0].existing);
    assert!(!view.can_save, "(untouched edit): expected Save off");
    assert_eq!(view.summary, "Nothing changed yet.");
}

#[test]
fn an_edit_sends_only_what_changed() {
    let mut editor = edited();
    editor.apply(LoginEdit::Name("GitHub personal".into()));
    editor.apply(LoginEdit::Secret(SecretSlot::Password, "new".into()));
    editor.apply(LoginEdit::Custom(CustomEdit::Value(0, "9999".into())));
    assert_eq!(editor.view().summary, "Save changes to: name, password and PIN.");
    let changes = changes_of(&mut editor);
    assert_eq!(changes.name.as_deref(), Some("GitHub personal"));
    assert_eq!(changes.password.as_ref().map(SecretText::expose), Some("new"));
    assert_eq!((changes.username, changes.uris, changes.favorite), (None, None, None));
    assert_eq!(changes.fields.len(), 1);
    assert_eq!(changes.fields[0].hidden, None, "(existing field): expected its kind kept");
}

/// GitHub as an agent that lists kinds lists it: a PIN, an empty note, a checkbox and a
/// linked field.
fn github_with_kinds() -> VaultItem {
    let summary = |name: &str, kind| VaultFieldSummary { name: name.into(), kind };
    VaultItem {
        filled_fields: Some(
            ["username", "password", "uri", "PIN", "2FA on"].map(str::to_owned).to_vec(),
        ),
        custom_fields: Some(vec![
            summary("PIN", VaultFieldKind::Hidden),
            summary("Note", VaultFieldKind::Text),
            summary("2FA on", VaultFieldKind::Boolean),
            summary("Alias", VaultFieldKind::Linked),
        ]),
        ..github()
    }
}

#[test]
fn an_edit_shows_every_listed_field_with_its_kind_and_keeps_a_linked_one_read_only() {
    let mut editor = LoginEditor::edit(&github_with_kinds()).expect("(GitHub): a login");
    let view = editor.view();
    let kinds: Vec<(&str, &str, &str)> = view
        .custom
        .iter()
        .map(|field| (field.name.as_str(), field.kind_label.as_str(), field.placeholder.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("PIN", "Hidden", "Unchanged"),
            ("Note", "Text", "Not set"),
            ("2FA on", "Checkbox", "Unchanged"),
            ("Alias", "Linked", "Linked field"),
        ]
    );
    assert!(view.custom[0].hidden && !view.custom[1].hidden, "(PIN): expected typed blind");
    assert!(view.custom[3].read_only && view.custom.iter().all(|field| field.kinds.is_empty()));
    let states: Vec<(&str, bool)> =
        view.custom[2].states.iter().map(|s| (s.label.as_str(), s.selected)).collect();
    assert_eq!(states, [("Unchanged", true), ("On", false), ("Off", false)]);

    // Nothing typed into a linked field counts, and the checkbox is sent only once set.
    editor.apply(LoginEdit::Custom(CustomEdit::Value(3, "x".into())));
    assert!(!editor.view().can_save, "(linked field typed into): expected nothing to save");
    editor.apply(LoginEdit::Custom(CustomEdit::Check(2, 2)));
    let changes = changes_of(&mut editor);
    let sent: Vec<(&str, &str, Option<bool>)> = changes
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field.value.expose(), field.hidden))
        .collect();
    assert_eq!(sent, [("2FA on", "false", None)], "(checkbox turned off): expected its kind kept");
}

#[test]
fn a_linked_field_cannot_be_removed_and_the_rest_of_the_draft_still_saves() {
    let mut editor = LoginEditor::edit(&github_with_kinds()).expect("(GitHub): a login");
    editor.apply(LoginEdit::Custom(CustomEdit::Remove(3)));
    let names: Vec<String> = editor.view().custom.iter().map(|field| field.name.clone()).collect();
    assert_eq!(names, ["PIN", "Note", "2FA on", "Alias"], "(Remove on Alias): expected it kept");
    editor.apply(LoginEdit::Custom(CustomEdit::Remove(1)));
    let changes = changes_of(&mut editor);
    assert_eq!(changes.remove_fields, ["Note"], "(Remove on Note): expected only Note removed");
}

#[test]
fn an_item_with_two_fields_of_one_name_can_be_edited_but_a_new_field_needs_its_own_name() {
    let mut item = github_with_kinds();
    if let Some(fields) = &mut item.custom_fields {
        fields.push(VaultFieldSummary { name: "Note".into(), kind: VaultFieldKind::Text });
    }
    let mut editor = LoginEditor::edit(&item).expect("(GitHub): a login");
    editor.apply(LoginEdit::Username("ana.work".into()));
    let view = editor.view();
    assert!(view.problems.is_empty() && view.can_save, "(two Note fields held): {view:?}");

    editor.apply(LoginEdit::Custom(CustomEdit::Add));
    editor.apply(LoginEdit::Custom(CustomEdit::Name(5, "PIN".into())));
    let problems = editor.view().problems;
    assert!(
        problems.contains("(custom field 6): expected a name of its own | received: \"PIN\""),
        "(new field named as a held one): {problems}"
    );
}

#[test]
fn a_new_checkbox_is_offered_only_by_an_agent_that_takes_kinds_and_sent_as_one() {
    let mut older = LoginEditor::new_login();
    older.apply(LoginEdit::Custom(CustomEdit::Add));
    let labels = |editor: &LoginEditor| -> Vec<String> {
        editor.view().custom[0].kinds.iter().map(|kind| kind.label.clone()).collect()
    };
    assert_eq!(labels(&older), ["Text", "Hidden"], "(older agent): expected no checkbox");
    older.apply(LoginEdit::Custom(CustomEdit::Kind(0, 2)));
    assert!(!older.view().custom[0].checkbox, "(older agent): a third kind is not there");

    let mut editor = LoginEditor::new_login();
    editor.shell.offer(FormOffers { kinds: true, ..FormOffers::default() });
    for edit in [
        LoginEdit::Name("Mail".into()),
        LoginEdit::Custom(CustomEdit::Add),
        LoginEdit::Custom(CustomEdit::Name(0, "Recovery set".into())),
        LoginEdit::Custom(CustomEdit::Kind(0, 2)),
    ] {
        editor.apply(edit);
    }
    assert_eq!(labels(&editor), ["Text", "Hidden", "Checkbox"]);
    let field = &editor.view().custom[0];
    let states: Vec<(&str, bool)> =
        field.states.iter().map(|s| (s.label.as_str(), s.selected)).collect();
    assert!(field.checkbox && field.kinds[2].selected);
    assert_eq!(states, [("Off", true), ("On", false)], "(new checkbox): expected it to start off");
    editor.apply(LoginEdit::Custom(CustomEdit::Check(0, 1)));
    let Some(ItemWrite::Create(login)) = editor.save(1) else {
        panic!("(save): expected a new login");
    };
    let field = &login.fields[0];
    assert_eq!(
        (field.value.expose(), field.kind, field.hidden),
        ("true", Some(VaultFieldKind::Boolean), Some(false))
    );
}

#[test]
fn typing_then_erasing_a_secret_keeps_it_and_remove_clears_it() {
    let mut editor = edited();
    editor.apply(LoginEdit::Secret(SecretSlot::Password, "x".into()));
    editor.apply(LoginEdit::Secret(SecretSlot::Password, String::new()));
    assert!(!editor.view().can_save, "(erased input): expected the password unchanged");
    editor.apply(LoginEdit::ClearSecret(SecretSlot::Password));
    assert_eq!(editor.view().secret_placeholders[0], "Removed on save");
    let changes = changes_of(&mut editor);
    assert_eq!(changes.password.as_ref().map(SecretText::expose), Some(""));
    // A secret the item does not hold has nothing to remove.
    let mut editor = edited();
    editor.apply(LoginEdit::ClearSecret(SecretSlot::Totp));
    assert!(!editor.view().can_save);
}

#[test]
fn removing_websites_and_custom_fields_is_a_change() {
    let mut editor = edited();
    editor.apply(LoginEdit::RemoveUri(0));
    editor.apply(LoginEdit::Custom(CustomEdit::Remove(0)));
    assert_eq!(editor.view().uris, [String::new()], "(websites): expected one empty input left");
    let changes = changes_of(&mut editor);
    assert_eq!(changes.uris, Some(Vec::new()));
    assert_eq!(changes.remove_fields, ["PIN"]);
}

#[test]
fn problems_name_the_field_and_block_save() {
    let mut editor = edited();
    editor.apply(LoginEdit::Name("  ".into()));
    assert!(editor.view().problems.contains("(name): expected a name"), "{:?}", editor.view());
    assert!(editor.save(1).is_none());

    let mut editor = LoginEditor::new_login();
    editor.apply(LoginEdit::Name("Mail".into()));
    editor.apply(LoginEdit::Custom(CustomEdit::Add));
    editor.apply(LoginEdit::Custom(CustomEdit::Value(0, "v".into())));
    editor.apply(LoginEdit::Custom(CustomEdit::Add));
    editor.apply(LoginEdit::Custom(CustomEdit::Name(1, "PIN".into())));
    editor.apply(LoginEdit::Custom(CustomEdit::Add));
    editor.apply(LoginEdit::Custom(CustomEdit::Name(2, "PIN".into())));
    let problems = editor.view().problems;
    assert!(problems.contains("(custom field 1): expected a name"), "{problems}");
    assert!(problems.contains("(custom field 3): expected a name of its own"), "{problems}");
    assert!(!editor.view().can_save);
}

#[test]
fn the_generator_asks_for_its_rules_and_only_the_latest_answer_counts() {
    let mut editor = LoginEditor::new_login();
    let rules = editor.apply(LoginEdit::Generator(true));
    assert_eq!(rules, Some(PasswordRules::default()), "(open): expected a password asked for");
    editor.generating(1);
    let rules = editor.apply(LoginEdit::GeneratorLength(32));
    assert_eq!(rules.map(|rules| rules.length), Some(32));
    editor.generating(2);
    assert!(editor.view().generating);
    editor.generated(1, &SecretText::new("stale".into()));
    assert!(editor.view().secrets[0].is_empty(), "(stale answer): expected it dropped");
    editor.generated(2, &SecretText::new("fresh".into()));
    assert_eq!(editor.view().secrets[0].as_str(), "fresh");
    assert!(!editor.view().generating);

    // Lengths are kept to what the generator takes; no class at all asks for nothing.
    assert_eq!(editor.apply(LoginEdit::GeneratorLength(1)).map(|r| r.length), Some(4));
    for class in 0..4 {
        editor.apply(LoginEdit::GeneratorClass(class, false));
    }
    assert!(editor.apply(LoginEdit::Regenerate).is_none());
    assert!(editor.view().generator_problem.contains("expected at least one of"));
    editor.generation_failed(9, "ignored".into());
    editor.apply(LoginEdit::GeneratorClass(2, true));
    editor.generating(3);
    editor.generation_failed(3, "(password length): expected 1 to 128".into());
    assert_eq!(editor.view().generator_problem, "(password length): expected 1 to 128");
}

#[test]
fn nothing_changes_while_the_dialog_is_up_and_an_outcome_clears_on_the_next_edit() {
    let mut editor = edited();
    editor.apply(LoginEdit::Favorite(false));
    assert!(editor.save(5).is_some());
    editor.apply(LoginEdit::Name("other".into()));
    assert_eq!(editor.view().name, "GitHub", "(waiting): expected edits ignored");
    assert!(editor.save(6).is_none(), "(waiting): expected no second save");
    editor.shell.failed(Tone::Neutral, "Not saved: denied in the dialog.".into());
    let view = editor.view();
    assert_eq!(view.outcome, Some((Tone::Neutral, "Not saved: denied in the dialog.".into())));
    assert!(view.can_save, "(denied): expected the draft kept for another try");
    editor.apply(LoginEdit::Name("GitHub 2".into()));
    assert_eq!(editor.view().outcome, None);
}

#[test]
fn only_logins_open_a_form_and_debug_never_prints_a_secret() {
    let note = VaultItem { item_type: VaultItemType::SecureNote, ..github() };
    assert!(LoginEditor::edit(&note).is_none());
    let mut editor = LoginEditor::new_login();
    editor.apply(LoginEdit::Secret(SecretSlot::Password, "hunter2-secret".into()));
    let printed = format!(
        "{editor:?} {:?} {:?}",
        editor.view(),
        LoginEdit::Secret(SecretSlot::Password, "hunter2-secret".into())
    );
    assert!(!printed.contains("hunter2"), "(debug): expected no secret | received: {printed}");
}

#[test]
fn changed_fields_read_as_a_list() {
    assert_eq!(changes_words(&["uri".to_owned()]), "websites");
    assert_eq!(
        changes_words(&["username".to_owned(), "totp".to_owned(), "notes".to_owned()]),
        "user name, one-time code and notes"
    );
}

/// The longest placeholder, in characters, that fits each input at the window's minimum
/// width of 800 px, measured on the screenshots: the password and a custom value share
/// their row with buttons, the one-time code and notes have the pane's width.
const NARROW_PASSWORD_ROW: usize = 16;
const NARROW_WIDE_ROW: usize = 31;

#[test]
fn every_placeholder_fits_its_input_at_the_narrowest_window() {
    // Portuguese runs longer than English: the same limits hold in each language.
    for language in chaveiro_i18n::Language::ALL {
        chaveiro_i18n::with_language(language, || placeholders_fit_the_narrowest_window(language));
    }
}

fn placeholders_fit_the_narrowest_window(language: chaveiro_i18n::Language) {
    let mut new = LoginEditor::new_login();
    new.apply(LoginEdit::Custom(CustomEdit::Add));
    let mut cleared = edited();
    cleared.apply(LoginEdit::ClearSecret(SecretSlot::Password));
    let kinds = LoginEditor::edit(&github_with_kinds()).expect("(GitHub): a login");
    for (case, view) in [
        ("new", new.view()),
        ("edit", edited().view()),
        ("cleared", cleared.view()),
        ("kinds", kinds.view()),
    ] {
        let [password, totp, notes] = &view.secret_placeholders;
        let narrow =
            std::iter::once(password).chain(view.custom.iter().map(|field| &field.placeholder));
        for text in narrow {
            assert!(
                text.chars().count() <= NARROW_PASSWORD_ROW,
                "({case} form in {language:?}, password or custom value): expected at most {NARROW_PASSWORD_ROW} characters | received: {text:?}"
            );
        }
        for text in [totp, notes] {
            assert!(
                text.chars().count() <= NARROW_WIDE_ROW,
                "({case} form in {language:?}, one-time code or notes): expected at most {NARROW_WIDE_ROW} characters | received: {text:?}"
            );
        }
    }
}

#[test]
fn the_windows_callback_names_read_as_edits() {
    assert_eq!(LoginEdit::typed("name", -1, "A".into()), Some(LoginEdit::Name("A".into())));
    assert_eq!(LoginEdit::typed("uri", 2, "x".into()), Some(LoginEdit::Uri(2, "x".into())));
    assert_eq!(
        LoginEdit::typed("totp", -1, "x".into()),
        Some(LoginEdit::Secret(SecretSlot::Totp, "x".into()))
    );
    assert_eq!(LoginEdit::typed("uri", -1, "x".into()), None, "(uri): expected an index");
    assert_eq!(LoginEdit::typed("colour", 0, "x".into()), None);
    assert_eq!(
        LoginEdit::toggled("generator-class", 4, true),
        Some(LoginEdit::GeneratorClass(4, true))
    );
    assert_eq!(LoginEdit::toggled("show-password", 0, true), Some(LoginEdit::ShowPassword(true)));
    assert_eq!(LoginEdit::toggled("colour", 0, true), None);
    assert_eq!(
        LoginEdit::typed("custom-value", 1, "x".into()),
        Some(LoginEdit::Custom(CustomEdit::Value(1, "x".into())))
    );
    assert_eq!(LoginEdit::row("uri", None), Some(LoginEdit::AddUri));
    assert_eq!(LoginEdit::row("uri", Some(1)), Some(LoginEdit::RemoveUri(1)));
    assert_eq!(LoginEdit::row("uri", Some(-1)), None, "(negative index): expected none");
    assert_eq!(LoginEdit::row("custom", None), None, "(custom): the model routes it");
    assert_eq!(SecretSlot::named("notes"), Some(SecretSlot::Notes));
}

/// Runs `work` with the window's text in Brazilian Portuguese.
fn in_portuguese<T>(work: impl FnOnce() -> T) -> T {
    chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
}

#[test]
fn the_login_form_speaks_portuguese() {
    in_portuguese(|| {
        let new = LoginEditor::new_login().view();
        assert_eq!(new.title, "Novo login");
        assert_eq!(new.summary, "Dê um nome ao login para salvá-lo.");
        assert_eq!(
            new.secret_placeholders,
            ["Digite ou gere", "Segredo Base32 ou otpauth://", "Opcional"]
        );
        let classes: Vec<&str> =
            new.generator_classes.iter().map(|class| class.label.as_str()).collect();
        assert_eq!(classes, ["a–z", "A–Z", "0–9", "!@#$%^&*", "Evitar caracteres parecidos"]);

        let mut editor = edited();
        assert_eq!(editor.view().title, "Editar GitHub");
        assert_eq!(editor.view().summary, "Nada foi alterado ainda.");
        assert_eq!(editor.view().secret_placeholders[0], "Inalterado");
        assert_eq!(editor.view().secret_placeholders[1], "Não definido");
        editor.apply(LoginEdit::ClearSecret(SecretSlot::Password));
        assert_eq!(editor.view().secret_placeholders[0], "Será removido");

        editor.apply(LoginEdit::Name("GitHub pessoal".into()));
        editor.apply(LoginEdit::Secret(SecretSlot::Totp, "JBSWY3DP".into()));
        editor.apply(LoginEdit::Custom(CustomEdit::Value(0, "9999".into())));
        assert_eq!(
            editor.view().summary,
            "Salvar alterações em: nome, senha, código de uso único e PIN."
        );

        let mut empty = LoginEditor::new_login();
        empty.apply(LoginEdit::Name(" ".into()));
        assert_eq!(
            empty.view().problems,
            "(nome): esperado um nome para o login | recebido: um nome vazio"
        );
        empty.apply(LoginEdit::Name("Mail".into()));
        assert_eq!(empty.view().summary, "Salvar adiciona este login ao cofre.");
    });
}

#[test]
fn the_generator_problem_and_the_changed_fields_are_in_portuguese() {
    in_portuguese(|| {
        let mut editor = LoginEditor::new_login();
        editor.apply(LoginEdit::Generator(true));
        for class in 0..4 {
            editor.apply(LoginEdit::GeneratorClass(class, false));
        }
        assert_eq!(
            editor.view().generator_problem,
            "(regras da senha): esperado pelo menos um entre a–z, A–Z, 0–9, símbolos | recebido: nenhum"
        );
        assert_eq!(changes_words(&["uri".to_owned()]), "sites");
        assert_eq!(
            changes_words(&["username".to_owned(), "totp".to_owned(), "notes".to_owned()]),
            "nome de usuário, código de uso único e notas"
        );
        // A custom field's own name is the user's, and stays as typed.
        assert_eq!(changes_words(&["my_pin".to_owned()]), "my pin");
    });
}

#[test]
fn every_word_of_a_change_has_a_portuguese_wording() {
    let every_touched_name = [
        "name",
        "username",
        "password",
        "uri",
        "totp",
        "notes",
        "favorite",
        "folder",
        "cardholder_name",
        "brand",
        "number",
        "exp_month",
        "exp_year",
        "code",
        "title",
        "first_name",
        "middle_name",
        "last_name",
        "company",
        "email",
        "phone",
        "ssn",
        "passport_number",
        "license_number",
        "address1",
        "address2",
        "address3",
        "city",
        "state",
        "postal_code",
        "country",
        "field_order",
    ];
    for name in every_touched_name {
        let english = changes_words(&[name.to_owned()]);
        let portuguese = in_portuguese(|| changes_words(&[name.to_owned()]));
        assert_ne!(english, portuguese, "({name}): expected a Portuguese wording");
    }
}

#[test]
fn only_a_typed_secret_or_custom_value_counts_as_a_secret_typed() {
    let typing = [
        (LoginEdit::Secret(SecretSlot::Password, "hunter2".into()), true),
        (LoginEdit::Secret(SecretSlot::Totp, "JBSWY3DP".into()), true),
        (LoginEdit::Secret(SecretSlot::Notes, "pin 1234".into()), true),
        (LoginEdit::Custom(CustomEdit::Value(0, "token".into())), true),
        (LoginEdit::Secret(SecretSlot::Password, String::new()), false),
        (LoginEdit::Custom(CustomEdit::Name(0, "token".into())), false),
        (LoginEdit::Name("GitHub".into()), false),
        (LoginEdit::Username("ana".into()), false),
        (LoginEdit::Uri(0, "https://github.com".into()), false),
        (LoginEdit::ClearSecret(SecretSlot::Password), false),
        (LoginEdit::Regenerate, false),
    ];
    for (edit, secret) in typing {
        assert_eq!(edit.types_a_secret(), secret, "({edit:?}): expected types_a_secret {secret}");
    }
}
