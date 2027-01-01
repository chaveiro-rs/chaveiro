// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{VaultFieldSummary, VaultItemType};

use super::*;

/// A card as an agent that lists kinds names it: a hidden field, a checkbox, and a field
/// linked to the card's number, which only another client could have made.
fn visa() -> VaultItem {
    VaultItem {
        id: "5d02e7a1".into(),
        name: "Visa".into(),
        item_type: VaultItemType::Card,
        subtitle: Some("Visa, *4242".into()),
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: Some(["card-number", "PIN", "contactless"].map(str::to_owned).to_vec()),
        custom_fields: Some(vec![
            VaultFieldSummary { name: "PIN".into(), kind: VaultFieldKind::Hidden },
            VaultFieldSummary { name: "contactless".into(), kind: VaultFieldKind::Boolean },
            VaultFieldSummary { name: "number again".into(), kind: VaultFieldKind::Linked },
        ]),
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }
}

fn names(fields: &CustomFields) -> Vec<String> {
    fields.views(false).into_iter().map(|field| field.name).collect()
}

#[test]
fn the_fields_of_a_card_are_listed_with_their_kinds_and_a_linked_one_stays_read_only() {
    let mut fields = CustomFields::listed(&visa());
    let views = fields.views(false);

    let kinds: Vec<_> = views.iter().map(|field| field.kind_label.as_str()).collect();
    assert_eq!(kinds, ["Hidden", "Checkbox", "Linked"], "(card fields): kinds in list order");
    assert!(views[0].hidden && views[1].checkbox && views[2].read_only, "{views:?}");
    assert_eq!(views[2].placeholder, "Linked field");

    fields.apply(CustomEdit::Value(2, "typed".into()));
    fields.apply(CustomEdit::Remove(2));
    assert!(fields.written().is_empty(), "(linked field): expected nothing written");
    assert!(fields.removed().is_empty(), "(linked field): expected it kept");
}

#[test]
fn an_older_agent_lists_the_filled_fields_of_any_kind_less_its_named_ones() {
    let identity = VaultItem {
        item_type: VaultItemType::Identity,
        filled_fields: Some(["ssn", "notes", "member id"].map(str::to_owned).to_vec()),
        custom_fields: None,
        ..visa()
    };

    let fields = CustomFields::listed(&identity);

    assert_eq!(names(&fields), ["member id"], "(identity): the ssn and notes are its own");
    assert_eq!(fields.views(false)[0].kind_label, "", "(older agent): expected no kind");
}

#[test]
fn edits_of_a_card_field_write_only_what_changed_without_a_kind() {
    let mut fields = CustomFields::listed(&visa()).taking_kinds(true);
    fields.apply(CustomEdit::Value(0, "9876".into()));
    fields.apply(CustomEdit::Check(1, 2));
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Name(3, "bank".into()));
    fields.apply(CustomEdit::Value(3, "Example".into()));

    let written = fields.written();

    let summary: Vec<_> = written
        .iter()
        .map(|field| (field.name.as_str(), field.value.expose(), field.kind))
        .collect();
    assert_eq!(
        summary,
        [
            ("PIN", "9876", None),
            ("contactless", "false", None),
            ("bank", "Example", Some(VaultFieldKind::Text)),
        ],
        "(card edit): expected the typed PIN, the checkbox turned off, and the new field"
    );
}

#[test]
fn a_removed_field_is_named_once_and_a_new_one_is_forgotten() {
    let mut fields = CustomFields::listed(&visa());
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Remove(3));
    fields.apply(CustomEdit::Remove(0));

    assert_eq!(fields.removed(), ["PIN"]);
    assert_eq!(names(&fields), ["contactless", "number again"]);
}

#[test]
fn a_new_field_needs_a_name_of_its_own() {
    let mut fields = CustomFields::listed(&visa());
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Name(3, "PIN".into()));
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Value(4, "v".into()));

    assert_eq!(
        fields.problems(),
        [
            "(custom field 4): expected a name of its own | received: \"PIN\", already used",
            "(custom field 5): expected a name | received: an empty one",
        ]
    );
}

/// A save writes no field without a name, so a checkbox turned on needs one. Off, as it
/// starts, it is a row nothing was put in.
#[test]
fn a_new_checkbox_turned_on_needs_a_name() {
    let mut fields = CustomFields::listed(&visa()).taking_kinds(true);
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Kind(3, 2));
    assert_eq!(fields.problems(), [""; 0], "(unnamed, off)");

    fields.apply(CustomEdit::Check(3, 1));

    let expected = ["(custom field 4): expected a name | received: an empty one"];
    assert_eq!(fields.problems(), expected, "(unnamed, on)");
}

#[test]
fn the_windows_callback_names_read_as_custom_edits() {
    assert_eq!(
        CustomEdit::typed("custom-name", 1, "a".into()),
        Some(CustomEdit::Name(1, "a".into()))
    );
    assert_eq!(
        CustomEdit::typed("custom-value", 0, "b".into()),
        Some(CustomEdit::Value(0, "b".into()))
    );
    assert_eq!(CustomEdit::typed("name", 0, "c".into()), None);
    assert_eq!(CustomEdit::typed("custom-name", -1, "d".into()), None);
    assert_eq!(CustomEdit::chosen("custom-kind", 1, 2), Some(CustomEdit::Kind(1, 2)));
    assert_eq!(CustomEdit::chosen("custom-check", 0, 1), Some(CustomEdit::Check(0, 1)));
    assert_eq!(CustomEdit::chosen("brand", 0, 1), None);
    assert_eq!(CustomEdit::row("custom", None), Some(CustomEdit::Add));
    assert_eq!(CustomEdit::row("custom", Some(2)), Some(CustomEdit::Remove(2)));
    assert_eq!(CustomEdit::row("uri", None), None);
    assert_eq!(CustomEdit::moved("custom", 2, true), Some(CustomEdit::Down(2)));
    assert_eq!(CustomEdit::moved("custom", 0, false), Some(CustomEdit::Up(0)));
    assert_eq!(CustomEdit::moved("custom", -1, false), None);
    assert_eq!(CustomEdit::moved("uri", 1, true), None);
}

/// Whether each field shows as movable, up then down.
fn move_buttons(fields: &CustomFields) -> Vec<(bool, bool)> {
    fields.views(false).iter().map(|field| (field.can_move_up, field.can_move_down)).collect()
}

#[test]
fn fields_move_one_place_at_a_time_within_the_list() {
    let mut fields = CustomFields::listed(&visa()).taking_order(true);
    assert_eq!(move_buttons(&fields), [(false, true), (true, true), (true, false)]);

    fields.apply(CustomEdit::Up(0));
    fields.apply(CustomEdit::Down(2));
    assert_eq!(names(&fields), ["PIN", "contactless", "number again"], "(past the ends)");

    fields.apply(CustomEdit::Down(0));
    fields.apply(CustomEdit::Up(2));

    assert_eq!(names(&fields), ["contactless", "number again", "PIN"]);
}

#[test]
fn an_edit_moves_fields_only_with_an_agent_that_takes_the_order() {
    let mut older = CustomFields::listed(&visa()).taking_order(false);
    older.apply(CustomEdit::Down(0));

    assert_eq!(names(&older), ["PIN", "contactless", "number again"], "(older agent)");
    assert!(older.views(false).iter().all(|field| !field.movable), "(older agent): no buttons");
    // A new item is written in the order shown, whatever the agent.
    let mut new = CustomFields::default();
    new.apply(CustomEdit::Add);
    new.apply(CustomEdit::Add);
    assert!(new.views(false)[0].can_move_down, "(new item): expected the fields movable");
}

#[test]
fn the_moved_field_is_marked_for_the_keyboard_until_the_next_change() {
    let mut fields = CustomFields::listed(&visa()).taking_order(true);
    fields.apply(CustomEdit::Down(0));
    let first: Vec<(u32, bool)> =
        fields.views(false).iter().map(|field| (field.moved, field.moved_down)).collect();
    assert_eq!(first, [(0, true), (1, true), (0, true)], "(PIN moved to 1)");

    fields.apply(CustomEdit::Up(1));
    let second: Vec<u32> = fields.views(false).iter().map(|field| field.moved).collect();
    assert_eq!(second, [2, 0, 0], "(PIN moved back): expected a new number on row 0");

    fields.apply(CustomEdit::Value(0, "1".into()));
    assert!(fields.views(false).iter().all(|field| field.moved == 0), "(typed): mark cleared");
}

#[test]
fn an_edit_sends_an_order_only_when_it_differs_from_the_agents_own() {
    let mut fields = CustomFields::listed(&visa()).taking_order(true);
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Name(3, "bank".into()));
    assert_eq!(fields.order(), None, "(new field last): the agent puts it there itself");

    fields.apply(CustomEdit::Up(3));
    fields.apply(CustomEdit::Up(2));
    fields.apply(CustomEdit::Remove(0));

    assert_eq!(fields.removed(), ["PIN"]);
    assert_eq!(
        fields.order(),
        Some(["bank", "contactless", "number again"].map(str::to_owned).to_vec()),
        "(bank moved up, PIN removed): expected the names after the edit"
    );
    // Moved back where the agent puts it, there is no order to send.
    fields.apply(CustomEdit::Down(0));
    fields.apply(CustomEdit::Down(1));
    assert_eq!(fields.order(), None);
}

#[test]
fn a_new_item_and_a_nameless_new_field_add_nothing_to_the_order() {
    let mut new = CustomFields::default();
    new.apply(CustomEdit::Add);
    new.apply(CustomEdit::Name(0, "b".into()));
    new.apply(CustomEdit::Add);
    new.apply(CustomEdit::Name(1, "a".into()));
    new.apply(CustomEdit::Up(1));
    assert_eq!(new.order(), None, "(new item): written in the order shown");
    let written: Vec<String> = new.written().into_iter().map(|field| field.name).collect();
    assert_eq!(written, ["a", "b"]);

    let mut edit = CustomFields::listed(&visa()).taking_order(true);
    edit.apply(CustomEdit::Add);
    edit.apply(CustomEdit::Up(3));
    assert_eq!(edit.order(), None, "(nameless field): expected it left out, so no order");
}

/// The agent addresses fields by name: it refuses to set or remove a name two fields
/// share, and places fields of one name in the order they have among themselves.
#[test]
fn two_fields_of_one_name_keep_their_order_and_are_not_edited_apart() {
    let item = VaultItem {
        custom_fields: Some(vec![
            VaultFieldSummary { name: "code".into(), kind: VaultFieldKind::Text },
            VaultFieldSummary { name: "PIN".into(), kind: VaultFieldKind::Hidden },
            VaultFieldSummary { name: "code".into(), kind: VaultFieldKind::Text },
        ]),
        ..visa()
    };
    let mut fields = CustomFields::listed(&item).taking_order(true);
    fields.apply(CustomEdit::Up(1));
    assert_eq!(fields.order(), Some(["PIN", "code", "code"].map(str::to_owned).to_vec()));
    // Side by side, the two cannot swap: the agent would keep them as they are.
    assert_eq!(move_buttons(&fields), [(false, true), (true, false), (false, false)]);
    fields.apply(CustomEdit::Down(1));
    assert_eq!(names(&fields), ["PIN", "code", "code"], "(code past code)");
    assert!(fields.problems().is_empty(), "(moved): {:?}", fields.problems());

    fields.apply(CustomEdit::Value(1, "x".into()));
    fields.apply(CustomEdit::Remove(2));
    assert_eq!(
        fields.problems(),
        [
            "(custom field 2): expected a name one custom field has | received: 2 fields \
             named \"code\"; change them in the web vault",
            "(removed custom field \"code\"): expected a name one custom field has | received: \
             2 fields named \"code\"; change them in the web vault",
        ]
    );
}

/// A move the form shows is either sent or named as a problem: a save never leaves the
/// fields where they were while the form showed them moved.
#[test]
fn a_move_is_never_dropped_from_a_save_without_a_word() {
    let item = VaultItem {
        custom_fields: Some(vec![
            VaultFieldSummary { name: " pin".into(), kind: VaultFieldKind::Hidden },
            VaultFieldSummary { name: "bank".into(), kind: VaultFieldKind::Text },
        ]),
        ..visa()
    };
    let mut fields = CustomFields::listed(&item).taking_order(true);
    fields.apply(CustomEdit::Value(0, "4321".into()));
    fields.apply(CustomEdit::Down(0));

    assert_eq!(names(&fields), ["bank", " pin"]);
    assert!(
        fields.order().is_some() || !fields.problems().is_empty(),
        "(\" pin\" moved below \"bank\"): expected the order sent or a problem | received: \
         order {:?}, problems {:?}",
        fields.order(),
        fields.problems()
    );
}

/// The agent finds a field by its exact name: a field of the item is sent as listed,
/// spaces and all, and only a name typed for a new field is trimmed.
#[test]
fn a_field_of_the_item_is_written_by_its_listed_name_and_a_new_one_trimmed() {
    let item = VaultItem {
        custom_fields: Some(vec![
            VaultFieldSummary { name: " pin".into(), kind: VaultFieldKind::Hidden },
            VaultFieldSummary { name: "bank".into(), kind: VaultFieldKind::Text },
        ]),
        ..visa()
    };
    let mut fields = CustomFields::listed(&item).taking_order(true).taking_kinds(true);
    fields.apply(CustomEdit::Value(0, "4321".into()));
    fields.apply(CustomEdit::Add);
    fields.apply(CustomEdit::Name(2, "  branch ".into()));
    fields.apply(CustomEdit::Value(2, "0042".into()));
    fields.apply(CustomEdit::Down(0));

    let written: Vec<String> = fields.written().into_iter().map(|field| field.name).collect();
    assert_eq!(written, [" pin", "branch"], "(written names)");
    assert_eq!(
        fields.order(),
        Some(["bank", " pin", "branch"].map(str::to_owned).to_vec()),
        "(\" pin\" moved below \"bank\")"
    );
    assert!(fields.problems().is_empty(), "received: {:?}", fields.problems());
}

#[test]
fn debug_names_an_edit_and_a_field_but_never_a_typed_value() {
    let mut fields = CustomFields::listed(&visa());
    fields.apply(CustomEdit::Value(0, "9876".into()));

    let printed = format!("{:?} {:?}", CustomEdit::Value(0, "9876".into()), fields.views(false));

    assert!(!printed.contains("9876"), "(debug): expected no value | received: {printed}");
    assert!(printed.contains("PIN"), "(debug): expected the field's name | received: {printed}");
}

/// Runs `work` with the window's text in Brazilian Portuguese.
fn in_portuguese<T>(work: impl FnOnce() -> T) -> T {
    chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
}

fn labels(choices: &[ChoiceView]) -> Vec<&str> {
    choices.iter().map(|choice| choice.label.as_str()).collect()
}

#[test]
fn the_kinds_states_and_placeholders_of_the_fields_are_in_portuguese() {
    in_portuguese(|| {
        let mut fields = CustomFields::listed(&visa()).taking_kinds(true);
        fields.apply(CustomEdit::Add);
        fields.apply(CustomEdit::Kind(3, 2));
        let views = fields.views(false);

        let kinds: Vec<_> = views.iter().map(|field| field.kind_label.as_str()).collect();
        assert_eq!(kinds, ["Oculto", "Caixa de seleção", "Vinculado", ""]);
        let placeholders: Vec<_> = views.iter().map(|field| field.placeholder.as_str()).collect();
        assert_eq!(placeholders, ["Inalterado", "Inalterado", "Campo vinculado", "Valor"]);
        assert_eq!(labels(&views[1].states), ["Inalterado", "Ativado", "Desativado"]);
        assert_eq!(labels(&views[3].states), ["Desativado", "Ativado"]);
        assert_eq!(labels(&views[3].kinds), ["Texto", "Oculto", "Caixa de seleção"]);
    });
}

#[test]
fn a_field_the_web_vault_owns_and_an_unset_one_read_in_portuguese() {
    in_portuguese(|| {
        let item = VaultItem {
            filled_fields: Some(Vec::new()),
            custom_fields: Some(vec![
                VaultFieldSummary { name: "PIN".into(), kind: VaultFieldKind::Hidden },
                VaultFieldSummary { name: "tag".into(), kind: VaultFieldKind::Other },
            ]),
            ..visa()
        };
        let views = CustomFields::listed(&item).views(false);
        assert_eq!(views[0].placeholder, "Não definido");
        assert_eq!(views[1].placeholder, "Só no cofre web");
        assert_eq!(views[1].kind_label, "Tipo desconhecido");
    });
}

#[test]
fn the_problems_of_the_fields_are_in_portuguese() {
    in_portuguese(|| {
        let mut fields = CustomFields::listed(&visa());
        fields.apply(CustomEdit::Add);
        fields.apply(CustomEdit::Name(3, "PIN".into()));
        fields.apply(CustomEdit::Add);
        fields.apply(CustomEdit::Value(4, "v".into()));
        assert_eq!(
            fields.problems(),
            [
                "(campo personalizado 4): esperado um nome próprio | recebido: \"PIN\", já usado",
                "(campo personalizado 5): esperado um nome | recebido: um nome vazio",
            ]
        );

        let item = VaultItem {
            custom_fields: Some(vec![
                VaultFieldSummary { name: "code".into(), kind: VaultFieldKind::Text },
                VaultFieldSummary { name: "code".into(), kind: VaultFieldKind::Text },
            ]),
            ..visa()
        };
        let mut fields = CustomFields::listed(&item);
        fields.apply(CustomEdit::Value(0, "x".into()));
        fields.apply(CustomEdit::Remove(1));
        assert_eq!(
            fields.problems(),
            [
                "(campo personalizado 1): esperado um nome que um só campo personalizado tenha | recebido: 2 campos chamados \"code\"; altere-os no cofre web",
                "(campo personalizado removido \"code\"): esperado um nome que um só campo personalizado tenha | recebido: 2 campos chamados \"code\"; altere-os no cofre web",
            ]
        );
    });
}

#[test]
fn only_a_typed_value_counts_as_a_secret_typed() {
    let typing = [
        (CustomEdit::Value(0, "token".into()), true),
        (CustomEdit::Value(0, String::new()), false),
        (CustomEdit::Name(0, "token".into()), false),
        (CustomEdit::Kind(0, 1), false),
        (CustomEdit::Check(0, 1), false),
        (CustomEdit::Add, false),
    ];
    for (edit, secret) in typing {
        assert_eq!(edit.types_a_secret(), secret, "({edit:?}): expected types_a_secret {secret}");
    }
}
