// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::form_shell::FormOffers;

/// A listed item of `item_type`, as `vault-items` gives it.
fn listed(
    item_type: VaultItemType,
    name: &str,
    subtitle: Option<&str>,
    filled: &[&str],
) -> VaultItem {
    VaultItem {
        id: format!("{name}-id"),
        name: name.into(),
        item_type,
        subtitle: subtitle.map(str::to_owned),
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: Some(filled.iter().map(|name| (*name).to_owned()).collect()),
        custom_fields: Some(Vec::new()),
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }
}

fn visa() -> VaultItem {
    listed(VaultItemType::Card, "Visa", Some("Visa, *1111"), &["card-number", "card-code"])
}

/// The index of `key` among the fields of `kind`, or a failed test.
fn at(kind: ItemKind, key: &str) -> usize {
    field_index(kind, key)
        .unwrap_or_else(|| panic!("({kind:?}): expected a field {key:?} | received: none"))
}

fn field<'view>(view: &'view ItemEditorView, key: &str) -> &'view ItemFieldView {
    view.fields
        .iter()
        .find(|field| field.key == key)
        .unwrap_or_else(|| panic!("(view): expected a field {key:?} | received: none"))
}

fn typed(editor: &mut ItemEditor, key: &str, text: &str) {
    let edit = ItemEdit::typed(editor.kind(), key, text.into())
        .unwrap_or_else(|| panic!("({:?}): expected {key:?} to be typed", editor.kind()));
    editor.apply(edit);
}

#[test]
fn each_kind_lists_its_fields_with_the_secrets_marked() {
    let keys =
        |kind: ItemKind| -> Vec<&str> { kind.fields().iter().map(|spec| spec.key).collect() };
    assert_eq!(keys(ItemKind::Note), ["notes"]);
    assert_eq!(
        keys(ItemKind::Card),
        ["cardholder_name", "brand", "number", "exp_month", "exp_year", "code", "notes"]
    );
    // The 18 fields of an identity, in the order of the agent's own list, then the notes.
    let identity_names: Vec<&str> =
        VaultIdentityFields::default().named().iter().map(|(name, _)| *name).collect();
    let mut identity = keys(ItemKind::Identity);
    assert_eq!(identity.pop(), Some("notes"));
    identity.sort_unstable();
    let mut expected = identity_names;
    expected.sort_unstable();
    assert_eq!(identity, expected, "(identity): expected all 18 fields");
    let secrets: Vec<&str> = ItemKind::ALL
        .iter()
        .flat_map(|kind| kind.fields())
        .filter(|spec| spec.secret)
        .map(|spec| spec.key)
        .collect();
    assert_eq!(
        secrets,
        ["notes", "number", "code", "notes", "ssn", "passport_number", "license_number", "notes"]
    );
    let groups: Vec<&str> = ItemKind::Identity
        .fields()
        .iter()
        .map(|spec| spec.group)
        .filter(|group| !group.is_empty())
        .collect();
    assert_eq!(groups, ["Name", "Contact", "Address", "IDs", "Notes"]);
}

#[test]
fn a_kind_is_found_by_type_and_by_word_and_names_its_requests() {
    assert_eq!(ItemKind::of(VaultItemType::Card), Some(ItemKind::Card));
    assert_eq!(ItemKind::of(VaultItemType::Login), None, "(login): its own form");
    assert_eq!(ItemKind::of(VaultItemType::SshKey), Some(ItemKind::SshKey));
    assert_eq!(ItemKind::of(VaultItemType::Passport), None);
    for kind in ItemKind::ALL {
        assert_eq!(ItemKind::named(kind.word()), Some(kind));
        assert!(kind.create_request().starts_with("vault-create-"), "({kind:?})");
        assert!(kind.edit_request().starts_with("vault-edit-"), "({kind:?})");
        assert!(kind.creates() && kind.has_custom_fields(), "({kind:?})");
    }
    assert_eq!(ItemKind::named("login"), None);
    // An SSH key is edited only, and never offered by the New menu.
    assert_eq!(ItemKind::named("ssh-key"), None);
    assert_eq!(ItemKind::SshKey.edit_request(), "vault-edit-ssh-key");
    assert!(!ItemKind::SshKey.creates() && !ItemKind::SshKey.has_custom_fields());
}

/// A listed SSH key item that carries a gate and a burst setting, the gate under a name
/// the agent's reader matches loosely, and notes.
fn deploy_key() -> VaultItem {
    let summary = |name: &str, kind| chaveiro_proto::VaultFieldSummary { name: name.into(), kind };
    VaultItem {
        custom_fields: Some(vec![
            summary(" Chaveiro.Gate ", VaultFieldKind::Text),
            summary("chaveiro.burst", VaultFieldKind::Boolean),
            summary("server", VaultFieldKind::Text),
        ]),
        ..listed(VaultItemType::SshKey, "deploy", Some("SHA256:abc"), &["notes"])
    }
}

#[test]
fn an_ssh_key_edit_sets_typed_and_chosen_settings_and_resets_removed_ones() {
    let mut editor = ItemEditor::edit(&deploy_key()).unwrap();
    let view = editor.view();
    assert_eq!((view.kind, view.title.as_str()), (ItemKind::SshKey, "Edit deploy"));
    assert!(!view.favorite_shown && !view.custom_shown, "(SSH key): no favorite, no fields");
    assert!(!view.can_save, "(untouched): expected nothing to save");
    // Each setting reads Unchanged; those the item carries offer Remove.
    let removable: Vec<&str> = view
        .fields
        .iter()
        .filter(|field| field.can_clear)
        .map(|field| field.key.as_str())
        .collect();
    assert_eq!(removable, ["gate", "burst", "notes"]);
    assert_eq!(field(&view, "gate").choices[0], "Unchanged");
    assert_eq!(field(&view, "retain").placeholder, "Not set");
    assert_eq!(field(&view, "gate").group, "Policy");

    editor.apply(ItemEdit::Choose(at(ItemKind::SshKey, "gate"), 2));
    typed(&mut editor, "origins", "local, wsl");
    editor.apply(ItemEdit::Clear(at(ItemKind::SshKey, "burst")));
    // Remove does nothing on a setting the item does not carry.
    editor.apply(ItemEdit::Clear(at(ItemKind::SshKey, "prompt")));
    editor.apply(ItemEdit::Name("deploy prod".into()));
    let Some(ItemWrite::EditTyped { item_id, changes }) = editor.save(3) else {
        panic!("(save): expected an edit");
    };
    assert_eq!(item_id, "deploy-id");
    assert_eq!(
        *changes,
        TypedChanges::SshKey(VaultSshKeyChanges {
            name: Some("deploy prod".into()),
            policy: VaultSshKeyPolicy {
                gate: Some("confirm".into()),
                origins: Some(vec!["local".into(), "wsl".into()]),
                ..VaultSshKeyPolicy::default()
            },
            reset_policy: vec!["burst".into()],
            ..VaultSshKeyChanges::default()
        })
    );
}

#[test]
fn an_ssh_key_form_never_creates_and_reads_carried_settings_by_any_case() {
    let mut editor = ItemEditor::new_item(ItemKind::SshKey);
    editor.apply(ItemEdit::Name("new".into()));
    assert_eq!(editor.save(1), None, "(new SSH key form): expected no write");
    assert_eq!(editor.view().title, "New SSH key");
    assert_eq!(
        carried_policy(&deploy_key()),
        ["chaveiro.gate", "chaveiro.burst"],
        "(carried): expected the policy fields by their lower-case names"
    );
    let unlisted = VaultItem { custom_fields: None, ..deploy_key() };
    assert!(carried_policy(&unlisted).is_empty());
}

#[test]
fn a_new_note_saves_its_name_and_text() {
    let mut editor = ItemEditor::new_item(ItemKind::Note);
    assert!(!editor.view().can_save, "(empty note): expected Save off");
    assert_eq!(editor.view().summary, "Give the secure note a name to save it.");
    editor.apply(ItemEdit::Name(" Wifi ".into()));
    typed(&mut editor, "notes", "ssid: home\npassword: hunter2");
    editor.apply(ItemEdit::Favorite(true));
    assert_eq!(editor.view().title, "New secure note");
    let Some(ItemWrite::CreateTyped(new)) = editor.save(3) else {
        panic!("(save): expected a new note");
    };
    let TypedItem::Note(note) = *new else { panic!("(save): expected a note") };
    assert_eq!(note.name, "Wifi");
    assert_eq!(note.notes.as_ref().map(SecretText::expose), Some("ssid: home\npassword: hunter2"));
    assert!(note.favorite);
    assert_eq!(editor.shell.waiting_write(), Some(3));
}

#[test]
fn a_new_card_sends_the_chosen_brand_and_leaves_empty_fields_out() {
    let mut editor = ItemEditor::new_item(ItemKind::Card);
    editor.apply(ItemEdit::Name("Visa".into()));
    let brand = at(ItemKind::Card, "brand");
    // "None", then the brands: 3 is American Express, stored as Amex.
    editor.apply(ItemEdit::Choose(brand, 3));
    assert_eq!(field(&editor.view(), "brand").choices[3], "American Express");
    assert_eq!(field(&editor.view(), "brand").choice, 3);
    typed(&mut editor, "number", "4111111111111111");
    typed(&mut editor, "exp_month", "3");
    typed(&mut editor, "exp_year", "2031");
    let Some(ItemWrite::CreateTyped(new)) = editor.save(1) else {
        panic!("(save): expected a new card");
    };
    let TypedItem::Card(card) = *new else { panic!("(save): expected a card") };
    assert_eq!(card.brand.as_deref(), Some("Amex"));
    assert_eq!(card.number.as_ref().map(SecretText::expose), Some("4111111111111111"));
    assert_eq!((card.exp_month.as_deref(), card.exp_year.as_deref()), (Some("3"), Some("2031")));
    assert_eq!((card.cardholder_name, card.code), (None, None), "(empty): expected left out");
}

#[test]
fn a_card_edit_shows_secrets_as_unchanged_and_sends_only_what_changed() {
    let mut editor = ItemEditor::edit(&visa()).expect("(Visa): expected a form for a card");
    let view = editor.view();
    assert_eq!(view.title, "Edit Visa");
    assert_eq!(field(&view, "number").placeholder, "Unchanged");
    assert!(field(&view, "number").value.is_empty(), "(number): expected never shown");
    assert!(field(&view, "number").can_clear, "(number): the list says it is filled");
    assert!(!field(&view, "notes").can_clear, "(notes): the list says it is empty");
    assert_eq!(field(&view, "notes").placeholder, "Not set");
    assert_eq!(field(&view, "cardholder_name").placeholder, "Unchanged");
    // The brand comes from the subtitle.
    assert_eq!(field(&view, "brand").choices[field(&view, "brand").choice], "Visa");
    assert_eq!(view.summary, "Nothing changed yet.");
    assert!(!view.can_save);

    typed(&mut editor, "exp_year", "2035");
    editor.apply(ItemEdit::Clear(at(ItemKind::Card, "code")));
    assert_eq!(field(&editor.view(), "code").placeholder, "Removed on save");
    assert_eq!(editor.view().summary, "Save changes to: expiry year and security code.");
    let Some(ItemWrite::EditTyped { item_id, changes }) = editor.save(2) else {
        panic!("(save): expected an edit");
    };
    assert_eq!(item_id, "Visa-id");
    let TypedChanges::Card(changes) = *changes else { panic!("(save): expected card changes") };
    assert_eq!(changes.exp_year.as_deref(), Some("2035"));
    assert_eq!(changes.code.as_ref().map(SecretText::expose), Some(""), "(code): emptied");
    assert_eq!((changes.number, changes.brand, changes.name), (None, None, None));
}

#[test]
fn an_unlisted_brand_starts_unchanged_and_none_clears_a_listed_one() {
    let unknown =
        listed(VaultItemType::Card, "Store card", Some("Acme Store, *9999"), &["card-number"]);
    let editor = ItemEditor::edit(&unknown).expect("(Store card): expected a form");
    let view = editor.view();
    assert_eq!(field(&view, "brand").choices[0], "Unchanged");
    assert_eq!(field(&view, "brand").choice, 0);

    let mut editor = ItemEditor::edit(&visa()).expect("(Visa): expected a form");
    editor.apply(ItemEdit::Choose(at(ItemKind::Card, "brand"), 0));
    let Some(ItemWrite::EditTyped { changes, .. }) = editor.save(1) else {
        panic!("(save): expected an edit");
    };
    assert_eq!(changes.touched(), ["brand"]);
}

#[test]
fn an_identity_groups_its_fields_and_writes_them_nested() {
    let mut editor = ItemEditor::new_item(ItemKind::Identity);
    editor.apply(ItemEdit::Name("Ana".into()));
    editor.apply(ItemEdit::Choose(at(ItemKind::Identity, "title"), 3));
    typed(&mut editor, "first_name", "Ana");
    typed(&mut editor, "city", "Recife");
    typed(&mut editor, "ssn", "123-45-6789");
    let view = editor.view();
    assert!(field(&view, "ssn").secret, "(ssn): expected typed blind");
    assert!(!field(&view, "city").secret);
    let Some(ItemWrite::CreateTyped(new)) = editor.save(1) else {
        panic!("(save): expected a new identity");
    };
    let TypedItem::Identity(identity) = *new else { panic!("(save): expected an identity") };
    assert_eq!(identity.identity.title.as_deref(), Some("Ms"));
    assert_eq!(identity.identity.first_name.as_deref(), Some("Ana"));
    assert_eq!(identity.identity.city.as_deref(), Some("Recife"));
    assert_eq!(identity.identity.ssn.as_ref().map(SecretText::expose), Some("123-45-6789"));
    assert_eq!(identity.identity.phone, None);
}

#[test]
fn an_identity_edit_sends_a_typed_field_and_names_it_in_the_summary() {
    let item = listed(VaultItemType::Identity, "Ana", Some("Ana Souza"), &["passport-number"]);
    let mut editor = ItemEditor::edit(&item).expect("(Ana): expected a form for an identity");
    assert!(field(&editor.view(), "passport_number").can_clear);
    assert!(!field(&editor.view(), "ssn").can_clear);
    typed(&mut editor, "postal_code", "50000-000");
    typed(&mut editor, "first_name", "Ana");
    // An input emptied again is unchanged.
    typed(&mut editor, "first_name", "");
    assert_eq!(editor.view().summary, "Save changes to: postal code.");
    let Some(ItemWrite::EditTyped { changes, .. }) = editor.save(1) else {
        panic!("(save): expected an edit");
    };
    assert_eq!(changes.touched(), ["postal_code"]);
}

#[test]
fn a_note_edit_never_fetches_the_text_and_the_name_must_stay() {
    let item = listed(VaultItemType::SecureNote, "Wifi", None, &["notes"]);
    let mut editor = ItemEditor::edit(&item).expect("(Wifi): expected a form for a note");
    assert_eq!(field(&editor.view(), "notes").placeholder, "Unchanged");
    assert!(field(&editor.view(), "notes").multiline);
    editor.apply(ItemEdit::Name("  ".into()));
    let view = editor.view();
    assert_eq!(
        view.problems,
        "(name): expected a name for the secure note | received: an empty one"
    );
    assert!(!view.can_save);
    assert_eq!(editor.save(1), None);
}

#[test]
fn a_form_waits_for_the_dialog_takes_no_edit_then_keeps_the_draft_on_a_failure() {
    let mut editor = ItemEditor::new_item(ItemKind::Note);
    editor.apply(ItemEdit::Name("Wifi".into()));
    assert!(editor.save(7).is_some());
    assert!(editor.view().waiting);
    assert_eq!(editor.save(8), None, "(second save): expected none while waiting");
    editor.apply(ItemEdit::Name("Other".into()));
    assert_eq!(editor.view().name, "Wifi", "(waiting): expected no edit taken");
    editor.shell.failed(Tone::Neutral, "Not saved: denied in the dialog.".into());
    let view = editor.view();
    assert_eq!(view.outcome, Some((Tone::Neutral, "Not saved: denied in the dialog.".into())));
    assert!(view.can_save, "(after a denial): expected Save on again");
    editor.apply(ItemEdit::Favorite(true));
    assert_eq!(editor.view().outcome, None, "(edit after the outcome): expected it cleared");
}

#[test]
fn card_checks_hint_without_blocking_and_never_repeat_the_number() {
    let mut editor = ItemEditor::new_item(ItemKind::Card);
    editor.apply(ItemEdit::Name("Card".into()));
    typed(&mut editor, "number", "4111 1111");
    let hint = field(&editor.view(), "number").hint.clone();
    assert_eq!(hint, "(card number): expected digits only | received: other characters");
    typed(&mut editor, "number", "4111111111111112");
    let hint = field(&editor.view(), "number").hint.clone();
    assert!(hint.contains("check digit"), "received: {hint:?}");
    assert!(!hint.contains("4111"), "(hint): expected no digits of the number");
    typed(&mut editor, "number", "4111111111111111");
    assert_eq!(field(&editor.view(), "number").hint, "");
    typed(&mut editor, "exp_month", "13");
    assert_eq!(
        field(&editor.view(), "exp_month").hint,
        "(expiry month): expected 1 to 12 | received: \"13\""
    );
    typed(&mut editor, "exp_year", "31");
    assert_eq!(
        field(&editor.view(), "exp_year").hint,
        "(expiry year): expected four digits, as 2031 | received: \"31\""
    );
    // Hints only: Save stays on.
    assert!(editor.view().can_save, "(hints): expected Save still on");
}

#[test]
fn luhn_accepts_known_test_numbers_and_refuses_a_changed_digit() {
    for number in ["4111111111111111", "5555555555554444", "378282246310005", "79927398713"] {
        assert!(luhn_valid(number), "({number}): expected a valid check digit");
    }
    for number in ["4111111111111112", "79927398710"] {
        assert!(!luhn_valid(number), "({number}): expected an invalid check digit");
    }
}

#[test]
fn edits_name_the_field_and_hide_what_was_typed() {
    assert_eq!(
        ItemEdit::typed(ItemKind::Card, "number", "4111".into()),
        Some(ItemEdit::Text(2, "4111".into()))
    );
    assert_eq!(
        ItemEdit::typed(ItemKind::Card, "name", "Visa".into()),
        Some(ItemEdit::Name("Visa".into()))
    );
    assert_eq!(ItemEdit::typed(ItemKind::Note, "number", "1".into()), None, "(note): no number");
    assert_eq!(ItemEdit::chosen(ItemKind::Card, "brand", 2), Some(ItemEdit::Choose(1, 2)));
    assert_eq!(ItemEdit::chosen(ItemKind::Card, "brand", -1), None);
    assert_eq!(ItemEdit::cleared(ItemKind::Identity, "ssn"), Some(ItemEdit::Clear(15)));
    let debug = format!("{:?}", ItemEdit::Text(2, "4111111111111111".into()));
    assert!(
        !debug.contains("4111"),
        "(debug): expected the typed text left out | received: {debug}"
    );
    let mut editor = ItemEditor::new_item(ItemKind::Card);
    typed(&mut editor, "code", "Q3Z");
    let debug = format!("{:?} {:?}", editor, editor.view());
    assert!(!debug.contains("Q3Z"), "(debug): expected no typed value | received: {debug}");
}

#[test]
fn a_choice_ignores_typed_text_and_a_clear_of_an_empty_secret_does_nothing() {
    let mut editor = ItemEditor::edit(&visa()).expect("(Visa): expected a form");
    editor.apply(ItemEdit::Text(at(ItemKind::Card, "brand"), "Bogus".into()));
    editor.apply(ItemEdit::Choose(at(ItemKind::Card, "brand"), 99));
    editor.apply(ItemEdit::Clear(at(ItemKind::Card, "notes")));
    assert_eq!(editor.view().summary, "Nothing changed yet.");
}

#[test]
fn a_listed_brand_is_read_from_the_subtitle_only_when_offered() {
    assert_eq!(listed_brand(Some("Visa, *1234")), Some("Visa"));
    assert_eq!(listed_brand(Some("Amex")), Some("Amex"));
    assert_eq!(listed_brand(Some("*1234")), None, "(no brand): the digits alone");
    assert_eq!(listed_brand(Some("Acme, *1234")), None);
    assert_eq!(listed_brand(None), None);
}

#[test]
fn a_type_this_form_does_not_write_opens_no_form() {
    let login = listed(VaultItemType::Login, "GitHub", Some("ana"), &["password"]);
    assert!(ItemEditor::edit(&login).is_none());
    assert_eq!(ItemEditor::new_item(ItemKind::Card).shell.item_id(), None);
    assert_eq!(
        ItemEditor::edit(&visa()).and_then(|e| e.shell.item_id().map(str::to_owned)),
        Some("Visa-id".into())
    );
}

/// A card listed with its plain fields, as an agent that lists them gives it.
fn listed_visa() -> VaultItem {
    VaultItem {
        card: Some(chaveiro_proto::VaultListedCard {
            cardholder_name: Some("ANA SOUZA".into()),
            brand: Some("Visa".into()),
            exp_month: Some("3".into()),
            exp_year: None,
        }),
        ..visa()
    }
}

#[test]
fn an_edit_shows_the_listed_plain_fields_and_keeps_unchanged_for_the_secrets() {
    let editor = ItemEditor::edit(&listed_visa()).unwrap();
    let view = editor.view();
    assert_eq!(field(&view, "cardholder_name").value.as_str(), "ANA SOUZA");
    assert_eq!(field(&view, "exp_month").value.as_str(), "3");
    // A plain field the item does not hold is known to be empty, not unknown.
    assert_eq!(field(&view, "exp_year").placeholder, "Not set");
    let brand = field(&view, "brand");
    assert_eq!(brand.choices.get(brand.choice).map(String::as_str), Some("Visa"));
    assert_eq!(brand.choices.first().map(String::as_str), Some("None"));
    for secret in ["number", "code"] {
        let shown = field(&view, secret);
        assert!(
            shown.value.is_empty() && shown.placeholder == "Unchanged",
            "({secret}): expected an empty secret reading Unchanged | received: {shown:?}"
        );
    }
    // An agent older than the plain fields lists none: they stay Unchanged.
    let older = ItemEditor::edit(&visa()).unwrap().view();
    assert_eq!(field(&older, "cardholder_name").placeholder, "Unchanged");
}

#[test]
fn emptying_a_listed_plain_field_clears_it_and_an_untouched_one_is_not_sent() {
    let mut editor = ItemEditor::edit(&listed_visa()).unwrap();
    typed(&mut editor, "cardholder_name", "");
    editor.apply(ItemEdit::Choose(at(ItemKind::Card, "brand"), 0));
    let Some(ItemWrite::EditTyped { changes, .. }) = editor.save(1) else {
        panic!("(save): expected an edit");
    };
    let TypedChanges::Card(changes) = *changes else { panic!("(save): expected card changes") };
    assert_eq!(changes.touched(), ["cardholder_name", "brand"]);
    assert_eq!(changes.cardholder_name.as_deref(), Some(""));
    assert_eq!(changes.brand.as_deref(), Some(""));
    assert_eq!(changes.exp_month, None, "(month untouched): expected it kept");
}

#[test]
fn a_listed_choice_the_form_does_not_offer_is_shown_last_and_kept() {
    let item = VaultItem {
        item_type: VaultItemType::Identity,
        identity: Some(chaveiro_proto::VaultListedIdentity {
            title: Some("Prof".into()),
            city: Some("Recife".into()),
            ..chaveiro_proto::VaultListedIdentity::default()
        }),
        ..listed(VaultItemType::Identity, "Ana", Some("Ana"), &[])
    };
    let mut editor = ItemEditor::edit(&item).unwrap();
    let view = editor.view();
    let title = field(&view, "title");
    assert_eq!(title.choices.last().map(String::as_str), Some("Prof"));
    assert_eq!(title.choice, title.choices.len() - 1, "(title Prof): expected it chosen");
    assert_eq!(field(&view, "city").value.as_str(), "Recife");
    // Choosing another title, then the item's own again, sends nothing.
    let title_at = at(ItemKind::Identity, "title");
    let last = title.choices.len() - 1;
    editor.apply(ItemEdit::Choose(title_at, 1));
    editor.apply(ItemEdit::Choose(title_at, last));
    editor.apply(ItemEdit::Name("Ana P".into()));
    let Some(ItemWrite::EditTyped { changes, .. }) = editor.save(1) else {
        panic!("(save): expected an edit");
    };
    assert_eq!(changes.touched(), ["name"]);
}

#[test]
fn a_new_note_card_or_identity_saves_its_custom_fields_with_their_kinds() {
    for kind in ItemKind::ALL {
        let mut editor = ItemEditor::new_item(kind);
        editor.shell.offer(FormOffers { kinds: true, ..FormOffers::default() });
        editor.apply(ItemEdit::Name("With fields".into()));
        for edit in [
            CustomEdit::Add,
            CustomEdit::Name(0, "member id".into()),
            CustomEdit::Kind(0, 1),
            CustomEdit::Value(0, "Q7X-41".into()),
            CustomEdit::Add,
            CustomEdit::Name(1, "badge".into()),
            CustomEdit::Kind(1, 2),
            CustomEdit::Check(1, 1),
        ] {
            editor.apply(ItemEdit::Custom(edit));
        }

        let Some(ItemWrite::CreateTyped(item)) = editor.save(1) else {
            panic!("({kind:?} save): expected a create");
        };

        let fields = match *item {
            TypedItem::Note(note) => note.fields,
            TypedItem::Card(card) => card.fields,
            TypedItem::Identity(identity) => identity.fields,
        };
        let summary: Vec<_> = fields
            .iter()
            .map(|field| (field.name.as_str(), field.value.expose(), field.kind))
            .collect();
        assert_eq!(
            summary,
            [
                ("member id", "Q7X-41", Some(VaultFieldKind::Hidden)),
                ("badge", "true", Some(VaultFieldKind::Boolean)),
            ],
            "({kind:?}): expected a hidden field then a checkbox, in the order added"
        );
    }
}

#[test]
fn a_card_edit_sends_its_custom_field_changes_and_names_them_in_the_summary() {
    let item = VaultItem {
        custom_fields: Some(vec![chaveiro_proto::VaultFieldSummary {
            name: "PIN".into(),
            kind: VaultFieldKind::Hidden,
        }]),
        filled_fields: Some(["card-number", "PIN"].map(str::to_owned).to_vec()),
        ..listed_visa()
    };
    let mut editor = ItemEditor::edit(&item).unwrap();
    let view = editor.view();
    assert_eq!(view.custom.len(), 1, "(card fields): expected PIN listed | received: {view:?}");
    assert_eq!(view.custom[0].placeholder, "Unchanged");

    editor.apply(ItemEdit::Custom(CustomEdit::Remove(0)));
    editor.apply(ItemEdit::Custom(CustomEdit::Add));
    editor.apply(ItemEdit::Custom(CustomEdit::Name(0, "bank".into())));
    editor.apply(ItemEdit::Custom(CustomEdit::Value(0, "Example".into())));
    let summary = editor.view().summary;
    let Some(ItemWrite::EditTyped { changes, .. }) = editor.save(1) else {
        panic!("(save): expected an edit");
    };
    let TypedChanges::Card(changes) = *changes else { panic!("(save): expected card changes") };

    assert_eq!(changes.remove_fields, ["PIN"]);
    assert_eq!(changes.fields.len(), 1);
    assert_eq!(changes.fields[0].name, "bank");
    assert!(
        summary.contains("PIN") && summary.contains("bank"),
        "(summary): expected both fields named | received: {summary}"
    );
}

#[test]
fn a_custom_field_without_a_name_blocks_the_save_of_an_identity() {
    let mut editor = ItemEditor::new_item(ItemKind::Identity);
    editor.apply(ItemEdit::Name("Ana".into()));
    editor.apply(ItemEdit::Custom(CustomEdit::Add));
    editor.apply(ItemEdit::Custom(CustomEdit::Value(0, "v".into())));

    let view = editor.view();

    assert!(!view.can_save, "(nameless field): expected Save off");
    assert_eq!(view.problems, "(custom field 1): expected a name | received: an empty one");
    assert!(editor.save(1).is_none());
}

/// Runs `work` with the window's text in Brazilian Portuguese.
fn in_portuguese<T>(work: impl FnOnce() -> T) -> T {
    chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
}

#[test]
fn every_label_group_and_placeholder_of_every_kind_differs_in_portuguese() {
    for kind in ItemKind::ALL {
        let english = ItemEditor::new_item(kind).view();
        let portuguese = in_portuguese(|| ItemEditor::new_item(kind).view());
        assert_eq!(english.fields.len(), portuguese.fields.len(), "({kind:?}): same fields");
        for (en, pt) in english.fields.iter().zip(&portuguese.fields) {
            assert_eq!(en.key, pt.key, "({kind:?}): expected the key to stay the protocol's");
            assert_ne!(en.label, pt.label, "({kind:?}, {}): expected a Portuguese label", en.key);
            assert_ne!(
                en.placeholder, pt.placeholder,
                "({kind:?}, {}): expected a Portuguese placeholder",
                en.key
            );
            assert_eq!(
                en.group.is_empty(),
                pt.group.is_empty(),
                "({kind:?}, {}): expected a heading in both or in none",
                en.key
            );
            if !en.group.is_empty() {
                assert_ne!(
                    en.group, pt.group,
                    "({kind:?}, {}): expected a Portuguese heading",
                    en.key
                );
            }
        }
    }
}

#[test]
fn a_card_form_in_portuguese_offers_translated_choices_and_stores_the_english_values() {
    let mut editor = ItemEditor::new_item(ItemKind::Card);
    let view = in_portuguese(|| editor.view());
    assert_eq!(field(&view, "cardholder_name").label, "Nome do titular");
    assert_eq!(field(&view, "cardholder_name").group, "Cartão");
    assert_eq!(field(&view, "exp_month").label, "Mês de validade");
    assert_eq!(field(&view, "number").placeholder, "Somente dígitos");
    assert_eq!(field(&view, "exp_month").placeholder, "1 a 12");
    let brands = &field(&view, "brand").choices;
    assert_eq!(brands.first().map(String::as_str), Some("Nenhum"));
    // Only "Other" is a word: the brands are names.
    assert_eq!(brands[1], "Visa");
    assert_eq!(brands[3], "American Express");
    assert_eq!(brands.last().map(String::as_str), Some("Outra"));

    editor.apply(ItemEdit::Name("Visa".into()));
    editor.apply(ItemEdit::Choose(at(ItemKind::Card, "brand"), brands.len() - 1));
    let Some(ItemWrite::CreateTyped(new)) = editor.save(1) else {
        panic!("(save): expected a new card");
    };
    let TypedItem::Card(card) = *new else { panic!("(save): expected a card") };
    assert_eq!(
        card.brand.as_deref(),
        Some("Other"),
        "(brand): expected the stored value in English"
    );
}

#[test]
fn identity_titles_are_translated_and_stored_in_english() {
    let mut editor = ItemEditor::new_item(ItemKind::Identity);
    let titles = in_portuguese(|| field(&editor.view(), "title").choices.clone());
    assert_eq!(titles, ["Nenhum", "Sr.", "Sra.", "Srta.", "Mx", "Dr(a)."]);
    editor.apply(ItemEdit::Name("Ana".into()));
    editor.apply(ItemEdit::Choose(at(ItemKind::Identity, "title"), 3));
    let Some(ItemWrite::CreateTyped(new)) = editor.save(1) else {
        panic!("(save): expected a new identity");
    };
    let TypedItem::Identity(identity) = *new else { panic!("(save): expected an identity") };
    assert_eq!(identity.identity.title.as_deref(), Some("Ms"), "(title): expected English stored");
}

#[test]
fn the_title_summary_and_problems_of_a_new_item_are_in_portuguese() {
    in_portuguese(|| {
        for (kind, title, summary, saves) in [
            (
                ItemKind::Note,
                "Nova nota segura",
                "Dê um nome à nota segura para salvá-la.",
                "Salvar adiciona esta nota segura ao cofre.",
            ),
            (
                ItemKind::Card,
                "Novo cartão",
                "Dê um nome ao cartão para salvá-lo.",
                "Salvar adiciona este cartão ao cofre.",
            ),
            (
                ItemKind::Identity,
                "Nova identidade",
                "Dê um nome à identidade para salvá-la.",
                "Salvar adiciona esta identidade ao cofre.",
            ),
        ] {
            let mut editor = ItemEditor::new_item(kind);
            assert_eq!(editor.view().title, title);
            assert_eq!(editor.view().summary, summary);
            editor.apply(ItemEdit::Name(" ".into()));
            assert!(
                editor.view().problems.starts_with("(nome): esperado um nome para "),
                "({kind:?}): expected the problem in Portuguese | received: {}",
                editor.view().problems
            );
            editor.apply(ItemEdit::Name("Ana".into()));
            assert_eq!(editor.view().summary, saves);
        }
    });
}

#[test]
fn an_edit_in_portuguese_lists_what_changed_in_words() {
    in_portuguese(|| {
        let mut editor = ItemEditor::edit(&visa()).expect("(Visa): expected a form for a card");
        assert_eq!(editor.view().title, "Editar Visa");
        assert_eq!(editor.view().summary, "Nada foi alterado ainda.");
        assert_eq!(field(&editor.view(), "number").placeholder, "Inalterado");
        assert_eq!(field(&editor.view(), "notes").placeholder, "Não definido");
        editor.apply(ItemEdit::Name("Cartão".into()));
        typed(&mut editor, "exp_month", "3");
        typed(&mut editor, "notes", "x");
        assert_eq!(editor.view().summary, "Salvar alterações em: nome, mês de validade e notas.");
        editor.apply(ItemEdit::Clear(at(ItemKind::Card, "code")));
        assert_eq!(field(&editor.view(), "code").placeholder, "Será removido");
    });
}

#[test]
fn the_card_hints_are_in_portuguese_and_still_never_repeat_the_number() {
    in_portuguese(|| {
        let mut editor = ItemEditor::new_item(ItemKind::Card);
        editor.apply(ItemEdit::Name("Card".into()));
        typed(&mut editor, "number", "4111 1111");
        assert_eq!(
            field(&editor.view(), "number").hint,
            "(número do cartão): esperado somente dígitos | recebido: outros caracteres"
        );
        typed(&mut editor, "number", "4111111111111112");
        let hint = field(&editor.view(), "number").hint.clone();
        assert!(hint.contains("dígito verificador"), "received: {hint:?}");
        assert!(!hint.contains("4111"), "(hint): expected no digits of the number");
        typed(&mut editor, "exp_month", "13");
        assert_eq!(
            field(&editor.view(), "exp_month").hint,
            "(mês de validade): esperado de 1 a 12 | recebido: \"13\""
        );
        typed(&mut editor, "exp_year", "31");
        assert_eq!(
            field(&editor.view(), "exp_year").hint,
            "(ano de validade): esperado quatro dígitos, como 2031 | recebido: \"31\""
        );
    });
}

#[test]
fn only_a_field_typed_blind_or_a_custom_value_counts_as_a_secret_typed() {
    let card = |key: &str, text: &str| ItemEdit::typed(ItemKind::Card, key, text.into()).unwrap();
    let typing = [
        (card("number", "4242424242424242"), true),
        (card("code", "123"), true),
        (card("notes", "pin 1234"), true),
        (ItemEdit::Custom(CustomEdit::Value(0, "token".into())), true),
        (card("number", ""), false),
        (card("cardholder_name", "Ana"), false),
        (card("name", "Visa"), false),
        (ItemEdit::Clear(2), false),
    ];
    for (edit, secret) in typing {
        assert_eq!(
            edit.types_a_secret(ItemKind::Card),
            secret,
            "(card, {edit:?}): expected types_a_secret {secret}"
        );
    }
    let passport = ItemEdit::typed(ItemKind::Identity, "passport_number", "X1".into()).unwrap();
    assert!(passport.types_a_secret(ItemKind::Identity), "(identity, passport number)");
    let city = ItemEdit::typed(ItemKind::Identity, "city", "Lisboa".into()).unwrap();
    assert!(!city.types_a_secret(ItemKind::Identity), "(identity, city)");
}

#[test]
fn an_ssh_key_gate_is_named_as_the_policy_summary_names_it() {
    let labels = SSH_KEY_GATES.map(choice_label);
    assert_eq!(labels, ["no approval", "one click per use", "master password every use"]);
}
