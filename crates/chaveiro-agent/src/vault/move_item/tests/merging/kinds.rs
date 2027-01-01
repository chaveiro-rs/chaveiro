// SPDX-License-Identifier: GPL-3.0-or-later

//! #391: a merge of cards, identities and SSH key items keeps every safety property the merge
//! of a login has: the approval is read again under the write's turn, a name that would
//! collide is refused, no secret of the item that moves is lost whichever pick is made, and no
//! value reaches the preview, the dialog, the audit log or an error.

use chaveiro_vault::model::CardItem;

use super::*;
use crate::vault::VaultDatabaseWriting;

const SOURCE_NUMBER: &str = "4111111111111111";
const TARGET_NUMBER: &str = "5500005555555559";
// Codes that no hash or timestamp of a log line can hold by chance, as a bare "731" could.
const SOURCE_CODE: &str = "731-cvv";
const TARGET_CODE: &str = "942-cvv";
const SOURCE_SSN: &str = "078-05-1120";
const TARGET_SSN: &str = "219-09-9999";
const SOURCE_PASSPORT: &str = "X1234567";
const TARGET_PASSPORT: &str = "Y7654321";
const SOURCE_NOTES: &str = "notes only the source has";

/// A kind under test: the item of each vault, the fields they hold differently and the
/// values that may reach no log, dialog or error.
struct Kind {
    label: &'static str,
    name: &'static str,
    source: EditableItem,
    target: EditableItem,
    /// The fields the two items hold differently, as a pick names them.
    conflicts: &'static [&'static str],
    /// Every secret of both items.
    secrets: &'static [&'static str],
    /// The source's secrets: they stay in the target under any pick.
    kept: &'static [&'static str],
    /// What a pick of `target` for every conflict leaves out, as the dialog words it.
    left_out_by_target: &'static [&'static str],
    /// A custom field the source could hold that the merge would set a value aside in.
    collides_with: &'static str,
}

fn card_kind() -> Kind {
    Kind {
        label: "card",
        name: "Visa",
        source: EditableItem::Card(CardItem {
            name: "Visa".into(),
            cardholder_name: Some("Ada Source".into()),
            brand: Some("Visa".into()),
            number: Some(Zeroizing::new(SOURCE_NUMBER.into())),
            exp_month: Some("3".into()),
            exp_year: Some("2031".into()),
            code: Some(Zeroizing::new(SOURCE_CODE.into())),
            notes: Some(Zeroizing::new(SOURCE_NOTES.into())),
            ..CardItem::default()
        }),
        target: EditableItem::Card(CardItem {
            name: "Visa".into(),
            cardholder_name: Some("Ada Target".into()),
            brand: Some("Visa".into()),
            number: Some(Zeroizing::new(TARGET_NUMBER.into())),
            exp_month: Some("03".into()),
            exp_year: Some("2031".into()),
            code: Some(Zeroizing::new(TARGET_CODE.into())),
            ..CardItem::default()
        }),
        conflicts: &["cardholder", "number", "code"],
        secrets: &[SOURCE_NUMBER, TARGET_NUMBER, SOURCE_CODE, TARGET_CODE, SOURCE_NOTES],
        kept: &[SOURCE_NUMBER, SOURCE_CODE],
        // The cardholder and the expiry go beside the number set aside, so nothing is left out.
        left_out_by_target: &[],
        collides_with: "card number (from home)",
    }
}

fn identity_kind() -> Kind {
    Kind {
        label: "identity",
        name: "Ada",
        source: EditableItem::Identity(Box::new(IdentityItem {
            name: "Ada".into(),
            first_name: Some("Ada".into()),
            city: Some("Lisbon".into()),
            ssn: Some(Zeroizing::new(SOURCE_SSN.into())),
            passport_number: Some(Zeroizing::new(SOURCE_PASSPORT.into())),
            notes: Some(Zeroizing::new(SOURCE_NOTES.into())),
            ..IdentityItem::default()
        })),
        target: EditableItem::Identity(Box::new(IdentityItem {
            name: "Ada".into(),
            first_name: Some("Ada".into()),
            city: Some("Porto".into()),
            ssn: Some(Zeroizing::new(TARGET_SSN.into())),
            passport_number: Some(Zeroizing::new(TARGET_PASSPORT.into())),
            ..IdentityItem::default()
        })),
        conflicts: &["city", "ssn", "passportNumber"],
        secrets: &[SOURCE_SSN, TARGET_SSN, SOURCE_PASSPORT, TARGET_PASSPORT, SOURCE_NOTES],
        kept: &[SOURCE_SSN, SOURCE_PASSPORT],
        left_out_by_target: &["city"],
        collides_with: "passport number (from home)",
    }
}

fn kinds() -> [Kind; 2] {
    [card_kind(), identity_kind()]
}

impl Kind {
    /// `home` holding the item that moves and `work` the one it merges into, the dialog
    /// answering `answers`.
    fn moving(&self, label: &str, answers: &[DialogAnswer]) -> Moving {
        self.moving_over(label, self.source.clone(), self.target.clone(), answers)
    }

    fn moving_over(
        &self,
        label: &str,
        source: EditableItem,
        target: EditableItem,
        answers: &[DialogAnswer],
    ) -> Moving {
        Moving::two(
            &format!("{label}-{}", self.label),
            FakeVaultAccount::locked().with_content("item-1", &source),
            FakeVaultAccount::locked().with_content(TARGET_ID, &target),
            answers,
        )
    }

    fn picks(&self, keep: VaultMergeKeep) -> Vec<VaultMergePick> {
        self.conflicts.iter().map(|field| pick(field, keep)).collect()
    }

    fn merge(&self, moving: &Moving, keep: VaultMergeKeep) -> Response {
        moving.merge_item("home", self.name, "work", self.name, self.picks(keep))
    }

    /// No secret of either item in `text`, which `place` names.
    fn assert_no_secret_in(&self, place: &str, text: &str) {
        for secret in self.secrets {
            assert!(
                !text.contains(secret),
                "({} {place}): expected no secret value | received: {text}",
                self.label
            );
        }
    }
}

/// Every text `item` holds: its fixed fields, notes and custom fields.
fn texts_of(item: &EditableItem) -> Vec<String> {
    let mut texts = Vec::new();
    let mut secret = |text: &Option<Zeroizing<String>>| {
        texts.extend(text.iter().map(|text| text.to_string()));
    };
    let fields = match item {
        EditableItem::Card(card) => {
            secret(&card.number);
            secret(&card.code);
            secret(&card.notes);
            &card.fields
        }
        EditableItem::Identity(identity) => {
            secret(&identity.ssn);
            secret(&identity.passport_number);
            secret(&identity.license_number);
            secret(&identity.notes);
            &identity.fields
        }
        other => {
            panic!("(texts): expected a card or an identity | received: {:?}", other.item_type())
        }
    };
    for field in fields {
        match &field.value {
            CustomValue::Text(Some(text)) => texts.push(text.clone()),
            CustomValue::Hidden(Some(text)) => texts.push(text.to_string()),
            _ => {}
        }
    }
    texts
}

/// `item` with its notes replaced: an edit made elsewhere.
fn with_notes(item: &EditableItem, notes: &str) -> EditableItem {
    let mut edited = item.clone();
    let slot = match &mut edited {
        EditableItem::Card(card) => &mut card.notes,
        EditableItem::Identity(identity) => &mut identity.notes,
        other => {
            panic!("(notes): expected a card or an identity | received: {:?}", other.item_type())
        }
    };
    *slot = Some(Zeroizing::new(notes.to_owned()));
    edited
}

#[test]
fn no_pick_loses_a_secret_of_the_item_that_moves_and_no_value_reaches_a_log() {
    for kind in kinds() {
        for keep in [VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both] {
            let place = format!("merge-{keep:?}");
            let moving = kind.moving(&place, &[DialogAnswer::Approve]);
            let answer = moved(kind.merge(&moving, keep));
            assert!(answer.merged, "({} {keep:?}): expected a merge", kind.label);
            assert_eq!(answer.to_id, TARGET_ID);

            let work = moving.server("work");
            assert_eq!(work.writes(), [format!("update {TARGET_ID}")], "({})", kind.label);
            let written = work.written_item(TARGET_ID).expect("(work): the merged item");
            let held = texts_of(&written);
            for secret in kind.kept {
                assert!(
                    held.iter().any(|text| text == secret),
                    "({} {keep:?}): expected the source's secret to stay in the target | \
                     received: {} texts, none of it",
                    kind.label,
                    held.len()
                );
            }
            assert_eq!(moving.server("home").writes(), ["trash item-1"], "({})", kind.label);

            let shown = moving.shown();
            assert_eq!(shown.len(), 1, "({} {keep:?}): expected one dialog", kind.label);
            let prompt::Action::MoveItem { into, left_behind, .. } = &shown[0].action else {
                panic!("(dialog): expected a move | received: {:?}", shown[0].action);
            };
            assert_eq!(into.as_deref(), Some(kind.name));
            let left_out: Vec<&str> = left_behind
                .iter()
                .filter_map(|part| match part {
                    prompt::LeftBehind::LeftOut { what, part } => {
                        assert!(
                            part.is_some(),
                            "(left out {what:?}): expected the part beside the English name"
                        );
                        Some(what.as_str())
                    }
                    _ => None,
                })
                .collect();
            // Only a pick of the target leaves a value out, and the dialog names each.
            let expected: &[&str] =
                if keep == VaultMergeKeep::Target { kind.left_out_by_target } else { &[] };
            assert_eq!(left_out, expected, "({} {keep:?}): the values left out", kind.label);

            kind.assert_no_secret_in("dialog", &format!("{:?}", shown[0].action));
            let audit = moving.audit();
            kind.assert_no_secret_in("audit", &audit);
            for what in expected {
                assert!(
                    audit.contains(&format!("{what} left out")),
                    "({} audit): expected {what:?} left out | received: {audit}",
                    kind.label
                );
            }
        }
    }
}

#[test]
fn a_pick_of_target_sets_the_secrets_aside_in_hidden_fields_named_after_the_vault() {
    let kind = card_kind();
    let moving = kind.moving("merge-hidden", &[DialogAnswer::Approve]);
    moved(kind.merge(&moving, VaultMergeKeep::Target));
    let Some(EditableItem::Card(card)) = moving.server("work").written_item(TARGET_ID) else {
        panic!("(work): expected the merged card");
    };
    assert_eq!(card.number.as_deref().map(String::as_str), Some(TARGET_NUMBER));
    for (name, secret) in [
        ("card number (from home)", SOURCE_NUMBER),
        ("card security code (from home)", SOURCE_CODE),
    ] {
        let held = card.fields.iter().find(|field| field.is_named(name));
        assert!(
            matches!(held.map(|field| &field.value), Some(CustomValue::Hidden(Some(value))) if value.as_str() == secret),
            "({name}): expected a hidden field holding the source's secret | received: {:?}",
            card.fields.iter().filter_map(|field| field.name.as_deref()).collect::<Vec<_>>()
        );
    }
    // The source's notes only it had come over.
    assert_eq!(card.notes.as_deref().map(String::as_str), Some(SOURCE_NOTES));
}

#[test]
fn a_pick_of_source_for_the_expiry_takes_the_month_and_the_year_together() {
    let kind = card_kind();
    let (mut source, mut target) = (kind.source.clone(), kind.target.clone());
    let (EditableItem::Card(source_card), EditableItem::Card(target_card)) =
        (&mut source, &mut target)
    else {
        panic!("(kind): expected cards");
    };
    source_card.exp_month = Some("7".into());
    source_card.exp_year = Some("2029".into());
    target_card.exp_month = Some("11".into());
    target_card.exp_year = Some("2033".into());
    let moving = kind.moving_over("merge-expiry", source, target, &[DialogAnswer::Approve]);
    let mut picks = kind.picks(VaultMergeKeep::Source);
    picks.push(pick("expiry", VaultMergeKeep::Source));
    moved(moving.merge_item("home", "Visa", "work", "Visa", picks));
    let Some(EditableItem::Card(card)) = moving.server("work").written_item(TARGET_ID) else {
        panic!("(work): expected the merged card");
    };
    assert_eq!(
        (card.exp_month.as_deref(), card.exp_year.as_deref()),
        (Some("7"), Some("2029")),
        "(expiry): expected both halves from the source"
    );
}

#[test]
fn a_target_that_changes_after_the_dialog_is_a_conflict_and_nothing_is_written() {
    for kind in kinds() {
        // The target gains the notes the merge was going to add: the dialog no longer
        // describes the merge.
        let moving = kind.moving("merge-target-late", &[DialogAnswer::Approve]);
        moving.server("work").change_content_from_read(2, with_notes(&kind.target, SOURCE_NOTES));
        let error = refused(kind.merge(&moving, VaultMergeKeep::Source));
        assert_eq!(error.reason.as_deref(), Some("changed-while-asked"), "{}", error.message);
        assert!(moving.server("work").writes().is_empty(), "({}): nothing written", kind.label);

        // An edit made under the target's own turn, after the check that follows the dialog.
        let moving = kind.moving("merge-target-turn", &[DialogAnswer::Approve]);
        moving
            .server("work")
            .change_content_from_read(3, with_notes(&kind.target, "changed elsewhere"));
        let error = refused(kind.merge(&moving, VaultMergeKeep::Source));
        assert_eq!(error.reason.as_deref(), Some("conflict"), "({}) {}", kind.label, error.message);
        assert!(
            error.message.contains("nothing was written"),
            "({}) {}",
            kind.label,
            error.message
        );
        assert!(
            moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
            "({}): expected nothing written to either vault",
            kind.label
        );
        assert!(moving.audit().contains(r#""reason":"conflict""#), "({}) audit", kind.label);
        kind.assert_no_secret_in("error", &error.message);
    }
}

#[test]
fn a_source_that_changes_after_the_dialog_is_a_conflict_and_one_that_changes_late_is_kept() {
    for kind in kinds() {
        let moving = kind.moving("merge-source-turn", &[DialogAnswer::Approve]);
        moving
            .server("home")
            .change_content_from_read(3, with_notes(&kind.source, "changed elsewhere"));
        let error = refused(kind.merge(&moving, VaultMergeKeep::Source));
        assert_eq!(error.reason.as_deref(), Some("conflict"), "({}) {}", kind.label, error.message);
        assert!(
            moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
            "({}): expected nothing written to either vault",
            kind.label
        );

        // Changed after the merge was written: the original stays, and both items are named.
        let moving = kind.moving("merge-source-late", &[DialogAnswer::Approve]);
        moving
            .server("home")
            .change_content_from_read(4, with_notes(&kind.source, "edited at the last moment"));
        let error = refused(kind.merge(&moving, VaultMergeKeep::Source));
        assert_eq!(
            error.reason.as_deref(),
            Some("source-changed"),
            "({}) {}",
            kind.label,
            error.message
        );
        assert!(error.message.contains("merged into item work-1"), "{}", error.message);
        assert!(moving.server("home").writes().is_empty(), "({}): nothing trashed", kind.label);
        kind.assert_no_secret_in("error", &error.message);
    }
}

#[test]
fn a_value_set_aside_under_a_name_the_source_has_is_refused_before_the_dialog() {
    for kind in kinds() {
        let mut source = kind.source.clone();
        let fields = match &mut source {
            EditableItem::Card(card) => &mut card.fields,
            EditableItem::Identity(identity) => &mut identity.fields,
            other => panic!("(kind): unexpected {:?}", other.item_type()),
        };
        fields
            .push(CustomField::hidden(kind.collides_with, Zeroizing::new("earlier merge".into())));
        let moving = kind.moving_over(
            "merge-collision",
            source,
            kind.target.clone(),
            &[DialogAnswer::Approve],
        );
        let error = refused(kind.merge(&moving, VaultMergeKeep::Target));
        assert_eq!(
            error.reason.as_deref(),
            Some("not-mergeable"),
            "({}) {}",
            kind.label,
            error.message
        );
        assert!(
            error.message.contains(&format!("{:?}", kind.collides_with)),
            "({}) {}",
            kind.label,
            error.message
        );
        assert!(!error.message.contains("earlier merge"), "{}", error.message);
        kind.assert_no_secret_in("error", &error.message);
        assert!(moving.shown().is_empty(), "({}): expected no dialog", kind.label);
        assert!(
            moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
            "({}): expected nothing written",
            kind.label
        );
    }
}

#[test]
fn the_preview_names_the_fields_and_where_they_differ_and_holds_no_value() {
    for kind in kinds() {
        let moving = kind.moving("merge-kind-preview", &[]);
        let Response::VaultMergePreview(preview) =
            moving.preview("home", kind.name, "work", kind.name)
        else {
            panic!("({}): expected a merge preview", kind.label);
        };
        let conflicts: Vec<&str> = preview
            .fields
            .iter()
            .filter(|field| field.conflicts())
            .map(|field| field.field.as_str())
            .collect();
        assert_eq!(conflicts, kind.conflicts, "({}): the fields that differ", kind.label);
        kind.assert_no_secret_in("preview", &format!("{preview:?}"));
        kind.assert_no_secret_in("preview on the wire", &serde_json::to_string(&preview).unwrap());
        assert!(moving.shown().is_empty(), "({}): expected no dialog", kind.label);
        assert!(
            moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
            "({}): expected nothing written",
            kind.label
        );
    }
}

#[test]
fn items_of_two_kinds_are_refused_before_the_dialog_with_both_kinds_named() {
    let [card, identity] = kinds();
    let moving = Moving::two(
        "merge-two-kinds",
        FakeVaultAccount::locked().with_content("item-1", &card.source),
        FakeVaultAccount::locked().with_content(TARGET_ID, &identity.target),
        &[],
    );
    // The two names differ, so the item is told apart by its name.
    let error = refused(moving.merge_item("home", "Visa", "work", "Ada", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    assert!(error.message.contains("a Card item and a Identity one"), "{}", error.message);
    assert!(moving.shown().is_empty(), "(dialog): expected none");
}

// ----- two real KeePass databases -----

/// A KeePass entry of a card: a `chaveiro.type` string and a string for each part.
fn card_entry(uuid: u8, number: &str, code: &str, holder: &str) -> TestEntry {
    let field = |key: &str, value: &str, protected: bool| TestField {
        key: key.into(),
        value: value.into(),
        protected,
    };
    let mut entry = TestEntry::login(uuid, "Visa", "", "");
    entry.fields.retain(|field| field.key == "Title");
    entry.fields.extend([
        field("chaveiro.type", "card", false),
        field("Cardholder", holder, false),
        field("Card number", number, true),
        field("Expiry month", "03", false),
        field("Expiry year", "2031", false),
        field("Security code", code, true),
    ]);
    entry
}

fn identity_entry(uuid: u8, ssn: &str, passport: &str, city: &str) -> TestEntry {
    let field = |key: &str, value: &str, protected: bool| TestField {
        key: key.into(),
        value: value.into(),
        protected,
    };
    let mut entry = TestEntry::login(uuid, "Ada", "", "");
    entry.fields.retain(|field| field.key == "Title");
    entry.fields.extend([
        field("chaveiro.type", "identity", false),
        field("First name", "Ada", false),
        field("City", city, false),
        field("Social security number", ssn, true),
        field("Passport number", passport, true),
    ]);
    entry
}

/// A database under [`MASTER_PASSWORD`] at `path` whose entries `build` makes, given the
/// writer so that an entry can add attachments to its pool.
fn database_with(path: &std::path::Path, build: impl FnOnce(&mut Kdbx4Writer) -> Vec<TestEntry>) {
    database_with_meta(path, "", build);
}

/// [`database_with`], with `meta` (XML elements) added to the database's settings.
fn database_with_meta(
    path: &std::path::Path,
    meta: &str,
    build: impl FnOnce(&mut Kdbx4Writer) -> Vec<TestEntry>,
) {
    let mut writer = Kdbx4Writer::new();
    let entries = build(&mut writer);
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries, groups: Vec::new() };
    let xml = database_xml("Moved", None, &root, &mut writer.protector()).replacen(
        "<Meta>",
        &format!("<Meta>{meta}"),
        1,
    );
    let key = CompositeKey::new(Some(MASTER_PASSWORD), None).unwrap();
    fs::write(path, writer.write(&key, &xml)).unwrap();
}

/// What a test over two databases holds.
struct Databases {
    _scratch: crate::test_support::ScratchDirectory,
    moving: Moving,
    work: std::path::PathBuf,
}

/// `personal` and `work`, each with the entries `build_*` make, and the daemon over both.
/// `extra_config` is added to the configuration.
fn two_databases(
    label: &str,
    build_source: impl FnOnce(&mut Kdbx4Writer) -> Vec<TestEntry>,
    build_target: impl FnOnce(&mut Kdbx4Writer) -> Vec<TestEntry>,
    extra_config: &str,
    answers: &[DialogAnswer],
) -> Databases {
    two_databases_with_meta(label, "", build_source, build_target, extra_config, answers)
}

/// [`two_databases`], with `work_meta` (XML elements) added to the settings of `work`.
fn two_databases_with_meta(
    label: &str,
    work_meta: &str,
    build_source: impl FnOnce(&mut Kdbx4Writer) -> Vec<TestEntry>,
    build_target: impl FnOnce(&mut Kdbx4Writer) -> Vec<TestEntry>,
    extra_config: &str,
    answers: &[DialogAnswer],
) -> Databases {
    let scratch = crate::test_support::ScratchDirectory::created(label);
    let (personal, work) = (scratch.path().join("personal.kdbx"), scratch.path().join("work.kdbx"));
    database_with(&personal, build_source);
    database_with_meta(&work, work_meta, build_target);
    let path_of = |path: &std::path::Path| path.to_string_lossy().replace('\\', "/");
    let config = format!(
        "[vaults.personal]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n\n[vaults.work]\nkind = \"keepass\"\npath = \"{}\"\n\
         lock_after = \"never\"\ncli_gate = \"confirm\"\n{extra_config}",
        path_of(&personal),
        path_of(&work)
    );
    let accounts: Vec<(&str, Box<dyn VaultAccount>)> = vec![
        ("personal", Box::new(keepass_account(&personal))),
        ("work", Box::new(keepass_account(&work))),
    ];
    let moving = Moving::start_over(label, &config, accounts, answers);
    Databases { _scratch: scratch, moving, work }
}

/// `work.kdbx` read cold: the item called `name`, with the account that read it.
fn cold_item(work: &std::path::Path, name: &str) -> (KeePassAccount, String, EditableItem) {
    let mut reopened = keepass_account(work);
    reopened.unlock(MASTER_PASSWORD).unwrap();
    let items = reopened.items().unwrap();
    let id = items
        .iter()
        .find(|item| item.name == name)
        .unwrap_or_else(|| panic!("(work.kdbx): expected an item named {name:?}"))
        .id
        .clone();
    let item = reopened.editable_item(&id).unwrap();
    (reopened, id, item)
}

#[test]
fn a_card_merges_between_two_databases_as_entries_with_custom_strings() {
    let databases = two_databases(
        "merge-keepass-card",
        |_| vec![card_entry(7, SOURCE_NUMBER, SOURCE_CODE, "Ada Source")],
        |_| vec![card_entry(9, TARGET_NUMBER, TARGET_CODE, "Ada Target")],
        "",
        &[DialogAnswer::Approve],
    );
    let answer = moved(databases.moving.merge_item(
        "personal",
        "Visa",
        "work",
        "Visa",
        vec![
            pick("cardholder", VaultMergeKeep::Target),
            pick("number", VaultMergeKeep::Target),
            pick("code", VaultMergeKeep::Both),
        ],
    ));
    assert!(answer.merged && answer.deleted_for_good);
    drop(databases.moving);
    let (_, _, item) = cold_item(&databases.work, "Visa");
    let EditableItem::Card(card) = item else { panic!("(work.kdbx): expected a card") };
    assert_eq!(card.number.as_deref().map(String::as_str), Some(TARGET_NUMBER));
    assert_eq!(card.cardholder_name.as_deref(), Some("Ada Target"));
    let hidden = |name: &str| {
        card.fields.iter().find(|field| field.is_named(name)).and_then(|field| match &field.value {
            CustomValue::Hidden(Some(value)) => Some(value.to_string()),
            _ => None,
        })
    };
    assert_eq!(hidden("card number (from personal)").as_deref(), Some(SOURCE_NUMBER));
    assert_eq!(hidden("card security code (from personal)").as_deref(), Some(SOURCE_CODE));
}

#[test]
fn a_card_and_an_identity_merge_leave_no_unwiped_copy_of_a_secret_of_either_item() {
    // Card: the target's pick keeps the source's number in a field; a pick of the source
    // replaces the target's.
    for (keep, pattern) in
        [(VaultMergeKeep::Target, SOURCE_NUMBER), (VaultMergeKeep::Source, TARGET_NUMBER)]
    {
        let databases = two_databases(
            // Each daemon of a test needs a pipe of its own.
            &format!("merge-keepass-card-freed-{}", keep.word()),
            |_| vec![card_entry(7, SOURCE_NUMBER, SOURCE_CODE, "Ada Source")],
            |_| vec![card_entry(9, TARGET_NUMBER, TARGET_CODE, "Ada Target")],
            "",
            &[DialogAnswer::Approve],
        );
        let mut answer = None;
        let freed = unwiped_copies_freed(pattern.as_bytes(), || {
            answer = Some(databases.moving.merge_item(
                "personal",
                "Visa",
                "work",
                "Visa",
                card_kind().picks(keep),
            ));
        });
        assert!(moved(answer.unwrap()).merged);
        assert_eq!(
            freed, 0,
            "(card merge, pick {keep:?}): expected no unwiped copy of a number freed | received: {freed}"
        );
    }
    for (keep, pattern) in
        [(VaultMergeKeep::Target, SOURCE_SSN), (VaultMergeKeep::Source, TARGET_PASSPORT)]
    {
        let databases = two_databases(
            &format!("merge-keepass-identity-freed-{}", keep.word()),
            |_| vec![identity_entry(7, SOURCE_SSN, SOURCE_PASSPORT, "Lisbon")],
            |_| vec![identity_entry(9, TARGET_SSN, TARGET_PASSPORT, "Porto")],
            "",
            &[DialogAnswer::Approve],
        );
        let mut answer = None;
        let freed = unwiped_copies_freed(pattern.as_bytes(), || {
            answer = Some(databases.moving.merge_item(
                "personal",
                "Ada",
                "work",
                "Ada",
                identity_kind().picks(keep),
            ));
        });
        assert!(moved(answer.unwrap()).merged);
        assert_eq!(
            freed, 0,
            "(identity merge, pick {keep:?}): expected no unwiped copy of a number freed | received: {freed}"
        );
    }
}

#[test]
fn an_identity_merges_between_two_databases_and_keeps_the_numbers_the_pick_did_not() {
    let databases = two_databases(
        "merge-keepass-identity",
        |_| vec![identity_entry(7, SOURCE_SSN, SOURCE_PASSPORT, "Lisbon")],
        |_| vec![identity_entry(9, TARGET_SSN, TARGET_PASSPORT, "Porto")],
        "",
        &[DialogAnswer::Approve],
    );
    moved(databases.moving.merge_item(
        "personal",
        "Ada",
        "work",
        "Ada",
        identity_kind().picks(VaultMergeKeep::Target),
    ));
    drop(databases.moving);
    let (_, _, item) = cold_item(&databases.work, "Ada");
    let EditableItem::Identity(identity) = item else {
        panic!("(work.kdbx): expected an identity")
    };
    assert_eq!(identity.ssn.as_deref().map(String::as_str), Some(TARGET_SSN));
    assert_eq!(identity.city.as_deref(), Some("Porto"));
    let held = texts_of(&EditableItem::Identity(identity));
    for secret in [SOURCE_SSN, SOURCE_PASSPORT] {
        assert!(held.iter().any(|text| text == secret), "(work.kdbx): expected {secret:?} kept");
    }
}

// ----- a secret of the target that a pick overwrites -----

/// What the one dialog of `moving` names as replaced, with no old value kept.
fn replaced_in_dialog(moving: &Moving) -> Vec<String> {
    let shown = moving.shown();
    assert_eq!(shown.len(), 1, "(dialogs): expected one for the whole merge");
    let prompt::Action::MoveItem { left_behind, .. } = &shown[0].action else {
        panic!("(dialog): expected a move | received: {:?}", shown[0].action);
    };
    left_behind
        .iter()
        .filter_map(|part| match part {
            prompt::LeftBehind::Replaced { what, part } => {
                assert!(
                    part.is_some(),
                    "(replaced {what:?}): expected the part beside the English name"
                );
                Some(what.clone())
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_vault_that_keeps_no_old_value_has_the_dialog_name_each_secret_a_pick_replaces() {
    for (kind, replaced) in [
        (card_kind(), ["card number", "card security code"].as_slice()),
        (identity_kind(), ["social security number", "passport number"].as_slice()),
    ] {
        for keep in [VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both] {
            let moving = kind.moving(&format!("merge-replaced-{keep:?}"), &[DialogAnswer::Approve]);
            assert!(moved(kind.merge(&moving, keep)).merged);
            // Only a pick of the source overwrites the target's secret.
            let expected: &[&str] = if keep == VaultMergeKeep::Source { replaced } else { &[] };
            assert_eq!(
                replaced_in_dialog(&moving),
                expected,
                "({} {keep:?}): the secrets named as replaced",
                kind.label
            );
            let audit = moving.audit();
            for what in expected {
                assert!(
                    audit.contains(&format!("{what} replaced, old value not kept")),
                    "({} audit): expected {what:?} replaced | received: {audit}",
                    kind.label
                );
            }
            kind.assert_no_secret_in("dialog", &format!("{:?}", moving.shown()[0].action));
            kind.assert_no_secret_in("audit", &audit);
        }
    }
}

#[test]
fn a_pick_of_source_for_the_totp_secret_or_a_hidden_field_is_named_as_replaced_in_the_dialog() {
    const TARGET_TOTP: &str = "WORKTOTPSECRET234";
    let work = LoginItem { totp: Some(Zeroizing::new(TARGET_TOTP.into())), ..work_github() };
    let moving = Moving::two(
        "merge-replaced-totp",
        home_with_github(),
        FakeVaultAccount::locked().with_content(TARGET_ID, &EditableItem::Login(work)),
        &[DialogAnswer::Approve],
    );
    let mut given = picks(VaultMergeKeep::Target, VaultMergeKeep::Target, VaultMergeKeep::Source);
    given.push(pick("totp", VaultMergeKeep::Source));
    moved(moving.merge_item("home", "GitHub", "work", "GitHub", given));
    // The password is not here: it goes to the target's history.
    assert_eq!(replaced_in_dialog(&moving), ["TOTP code", "field \u{201c}pin\u{201d}"]);
    let audit = moving.audit();
    assert!(audit.contains("TOTP code replaced, old value not kept"), "(audit): {audit}");
    assert!(!audit.contains(TARGET_TOTP) && !audit.contains(TARGET_PIN), "(audit): {audit}");
}

#[test]
fn a_keepass_database_that_keeps_history_keeps_the_secret_a_pick_replaces_and_the_dialog_is_silent()
{
    let databases = two_databases(
        "merge-keepass-replaced-history",
        |_| vec![card_entry(7, SOURCE_NUMBER, SOURCE_CODE, "Ada Source")],
        |_| vec![card_entry(9, TARGET_NUMBER, TARGET_CODE, "Ada Target")],
        "",
        &[DialogAnswer::Approve],
    );
    assert!(
        moved(databases.moving.merge_item(
            "personal",
            "Visa",
            "work",
            "Visa",
            card_kind().picks(VaultMergeKeep::Source),
        ))
        .merged
    );
    assert_eq!(replaced_in_dialog(&databases.moving), Vec::<String>::new());
    drop(databases.moving);
    let (account, id, item) = cold_item(&databases.work, "Visa");
    let EditableItem::Card(card) = item else { panic!("(work.kdbx): expected a card") };
    assert_eq!(card.number.as_deref().map(String::as_str), Some(SOURCE_NUMBER));
    let versions = VaultDatabaseWriting::history(&account, &id).unwrap();
    assert!(
        versions.iter().any(|version| version
            .differs
            .contains(&chaveiro_proto::VaultHistoryField::Custom { name: "Card number".into() })),
        "(work.kdbx history): expected an earlier version differing in the card number | \
         received: {versions:?}"
    );
}

/// Regression: only `HistoryMaxItems` was looked at, so an entry larger than
/// `HistoryMaxSize`, whose old version is dropped at once, lost the secret unsaid.
#[test]
fn a_keepass_database_with_no_room_for_history_has_the_dialog_name_the_secret_a_pick_replaces() {
    for (label, limit) in [
        ("merge-keepass-replaced-no-items", "<HistoryMaxItems>0</HistoryMaxItems>"),
        ("merge-keepass-replaced-no-size", "<HistoryMaxSize>8</HistoryMaxSize>"),
    ] {
        let databases = two_databases_with_meta(
            label,
            limit,
            |_| vec![card_entry(7, SOURCE_NUMBER, SOURCE_CODE, "Ada Source")],
            |_| vec![card_entry(9, TARGET_NUMBER, TARGET_CODE, "Ada Target")],
            "",
            &[DialogAnswer::Approve],
        );
        assert!(
            moved(databases.moving.merge_item(
                "personal",
                "Visa",
                "work",
                "Visa",
                card_kind().picks(VaultMergeKeep::Source),
            ))
            .merged
        );
        assert_eq!(
            replaced_in_dialog(&databases.moving),
            ["card number", "card security code"],
            "({limit}): the secrets named as replaced"
        );
        drop(databases.moving);
        let (account, id, _) = cold_item(&databases.work, "Visa");
        let versions = VaultDatabaseWriting::history(&account, &id).unwrap();
        assert!(versions.is_empty(), "({limit}): expected no history | received: {versions:?}");
    }
}

/// Regression: a login's password that lost the merge was counted on to be in the entry's
/// history, where a limit drops it at once, and the dialog said nothing.
#[test]
fn a_login_merge_loses_no_password_to_the_history_limits_without_the_dialog_naming_it() {
    const MOVED: &str = "the-moved-password";
    const HELD: &str = "the-held-password";
    // Room for the entry as it was (47 bytes), and not for a second version of it.
    let one_fits = "<HistoryMaxSize>60</HistoryMaxSize>";
    // For each limit: how many versions a pick of `target` and one of `source` leave.
    for (label, limit, (target_versions, source_versions)) in [
        ("no-items", "<HistoryMaxItems>0</HistoryMaxItems>", (0, 0)),
        ("one-item", "<HistoryMaxItems>1</HistoryMaxItems>", (1, 1)),
        ("two-items", "<HistoryMaxItems>2</HistoryMaxItems>", (2, 1)),
        ("no-size", "<HistoryMaxSize>8</HistoryMaxSize>", (0, 0)),
        ("one-size", one_fits, (1, 1)),
    ] {
        for keep in [VaultMergeKeep::Target, VaultMergeKeep::Source] {
            let databases = two_databases_with_meta(
                &format!("merge-keepass-login-{label}-{keep:?}"),
                limit,
                |_| {
                    let mut moved = TestEntry::login(7, "GitHub", "ana", MOVED);
                    // Comes over under either pick, so the merge changes the entry too.
                    moved.fields.push(TestField {
                        key: "team".into(),
                        value: "ops".into(),
                        protected: false,
                    });
                    vec![moved]
                },
                |_| vec![TestEntry::login(9, "GitHub", "ana", HELD)],
                "",
                &[DialogAnswer::Approve],
            );
            let picks = vec![pick("password", keep)];
            assert!(
                moved(databases.moving.merge_item("personal", "GitHub", "work", "GitHub", picks))
                    .merged
            );
            let replaced = replaced_in_dialog(&databases.moving);
            let audit = databases.moving.audit();
            drop(databases.moving);
            let (account, id, item) = cold_item(&databases.work, "GitHub");
            let EditableItem::Login(login) = item else { panic!("(work.kdbx): expected a login") };
            let versions = VaultDatabaseWriting::history(&account, &id).unwrap().len();
            let set_aside = login.fields.iter().any(|field| {
                field.is_named("password (from personal)")
                    && matches!(&field.value, CustomValue::Hidden(Some(text)) if **text == MOVED)
            });
            let password = login.password.as_deref().map(String::as_str);
            let place = format!("{limit} {keep:?}");
            if keep == VaultMergeKeep::Target {
                assert_eq!(password, Some(HELD), "({place})");
                assert_eq!(versions, target_versions, "({place}): versions in the history");
                assert_eq!(
                    set_aside,
                    versions < 2,
                    "({place}): expected the moved password in a hidden field when the history \
                     has no room for it"
                );
                assert_eq!(replaced, Vec::<String>::new(), "({place}): named as replaced");
            } else {
                assert_eq!(password, Some(MOVED), "({place})");
                assert_eq!(versions, source_versions, "({place}): versions in the history");
                let lost: &[&str] = if versions == 0 { &["password"] } else { &[] };
                assert_eq!(replaced, lost, "({place}): named as replaced");
                assert_eq!(
                    audit.contains("password history"),
                    versions > 0,
                    "({place} audit): expected the history named only when it is kept: {audit}"
                );
            }
            assert!(!audit.contains(MOVED) && !audit.contains(HELD), "({place}): {audit}");
        }
    }
}

// ----- SSH key items -----

/// The settings KeeAgent keeps with an entry whose key is its attachment `id_key`, as a key
/// the daemon writes has them: the key is not loaded or removed by KeePass itself.
fn keeagent_settings() -> Vec<u8> {
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><EntrySettings>\
     <AllowUseOfSshKey>true</AllowUseOfSshKey>\
     <AddAtDatabaseOpen>false</AddAtDatabaseOpen>\
     <RemoveAtDatabaseClose>false</RemoveAtDatabaseClose>\
     <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>\
     <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\
     <LifetimeConstraintDuration>600</LifetimeConstraintDuration>\
     <Location><SelectedType>attachment</SelectedType>\
     <AttachmentName>id_key</AttachmentName></Location></EntrySettings>"
        .as_bytes()
        .to_vec()
}

/// An SSH key entry called `deploy`: `key_text` attached as `id_key` with KeeAgent settings
/// that name it, and the strings in `extra`.
fn ssh_entry(
    writer: &mut Kdbx4Writer,
    uuid_byte: u8,
    key_text: &str,
    extra: Vec<(&str, &str)>,
) -> TestEntry {
    let first = writer.binaries.len();
    writer.binaries.push(key_text.as_bytes().to_vec());
    writer.binaries.push(keeagent_settings());
    let mut entry = TestEntry::login(uuid_byte, "deploy", "", "");
    entry.fields.extend(extra.into_iter().map(|(key, value)| TestField {
        key: key.into(),
        value: value.into(),
        protected: false,
    }));
    entry.attachments =
        vec![("id_key".to_owned(), first), ("KeeAgent.settings".to_owned(), first + 1)];
    entry
}

fn plain_key() -> String {
    fixture("id_ed25519_plain")
}

fn other_key() -> String {
    fixture("id_ed25519_plain_second")
}

#[test]
fn two_ssh_key_items_that_hold_one_key_merge_their_notes_and_fields() {
    let key = plain_key();
    let databases = two_databases(
        "merge-keepass-ssh",
        |writer| {
            vec![ssh_entry(
                writer,
                7,
                // The same key, saved with a blank line after it: the key is the same.
                &format!("{key}\n"),
                vec![("Notes", "deploys the site"), ("owner", "ci"), ("chaveiro.gate", "master")],
            )]
        },
        |writer| {
            vec![ssh_entry(writer, 9, &key, vec![("team", "ops"), ("chaveiro.gate", "master")])]
        },
        "",
        &[DialogAnswer::Approve],
    );
    let Response::VaultMergePreview(preview) =
        databases.moving.preview("personal", "deploy", "work", "deploy")
    else {
        panic!("(preview): expected a merge preview");
    };
    assert!(
        preview.fields.iter().all(|field| !field.conflicts()),
        "(preview): expected no conflict | received: {preview:?}"
    );
    let answer =
        moved(databases.moving.merge_item("personal", "deploy", "work", "deploy", Vec::new()));
    assert!(answer.merged);
    let shown = databases.moving.shown();
    let words = format!("{:?}", shown[0].action);
    assert!(
        words.contains("notes")
            && words.contains("field owner")
            && !words.contains("deploys the site"),
        "(dialog): expected the names and no value | received: {words}"
    );
    drop(databases.moving);

    let (account, id, item) = cold_item(&databases.work, "deploy");
    let EditableItem::SshKey(key_item) = item else {
        panic!("(work.kdbx): expected an SSH key item")
    };
    let names: Vec<&str> =
        key_item.fields.iter().filter_map(|field| field.name.as_deref()).collect();
    assert!(names.contains(&"owner") && names.contains(&"team"), "(fields): {names:?}");
    assert_eq!(key_item.notes.as_deref().map(String::as_str), Some("deploys the site"));
    // The target keeps the key it had.
    let held = account.ssh_private_key(&id).unwrap();
    assert_eq!(std::str::from_utf8(held.expose()).unwrap().trim(), key.trim());
}

#[test]
fn two_ssh_key_items_that_hold_different_keys_are_refused_and_nothing_is_written() {
    let (source_key, target_key) = (plain_key(), other_key());
    let databases = two_databases(
        "merge-keepass-ssh-different",
        |writer| vec![ssh_entry(writer, 7, &source_key, vec![("owner", "ci")])],
        |writer| vec![ssh_entry(writer, 9, &target_key, vec![("team", "ops")])],
        "",
        &[DialogAnswer::Approve],
    );
    let error =
        refused(databases.moving.merge_item("personal", "deploy", "work", "deploy", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    assert!(
        error.message.contains("expected two SSH key items that hold the same private key")
            && error.message.contains("two different keys"),
        "{}",
        error.message
    );
    // The preview refuses it too, so a window never offers it.
    let error = refused(databases.moving.preview("personal", "deploy", "work", "deploy"));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    for text in [&error.message, &databases.moving.audit()] {
        for line in source_key.lines().chain(target_key.lines()).filter(|line| line.len() > 20) {
            assert!(!text.contains(line), "(text): expected no key material | received: {text}");
        }
    }
    assert!(databases.moving.shown().is_empty(), "(dialog): expected none");
    drop(databases.moving);
    let (_, _, item) = cold_item(&databases.work, "deploy");
    let EditableItem::SshKey(key_item) = item else {
        panic!("(work.kdbx): expected an SSH key item")
    };
    assert!(
        key_item.fields.iter().all(|field| !field.is_named("owner")),
        "(work.kdbx): expected the target as it was"
    );
}

#[test]
fn two_ssh_key_items_with_other_policies_are_refused_naming_the_field() {
    let key = plain_key();
    let databases = two_databases(
        "merge-keepass-ssh-policy",
        |writer| vec![ssh_entry(writer, 7, &key, vec![("chaveiro.gate", "none")])],
        |writer| vec![ssh_entry(writer, 9, &key, vec![("chaveiro.gate", "master")])],
        "",
        &[DialogAnswer::Approve],
    );
    let error =
        refused(databases.moving.merge_item("personal", "deploy", "work", "deploy", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    assert!(error.message.contains("\"chaveiro.gate\""), "{}", error.message);
    assert!(!error.message.contains("master"), "{}", error.message);
    assert!(databases.moving.shown().is_empty(), "(dialog): expected none");
}

#[test]
fn an_ssh_key_item_a_key_entry_names_is_refused_but_one_naming_the_target_is_not() {
    let key = plain_key();
    let fingerprint =
        chaveiro_ssh::key::PublicKeyInfo::from_openssh_line(&fixture("id_ed25519_plain.pub"))
            .unwrap()
            .fingerprint;
    // An entry that names the key in the vault the item leaves would name an item that is
    // gone: the same refusal a move as a new item gives.
    let naming_source = format!(
        "\n[keys.deploy]\nsource = \"vault\"\nvault = \"personal\"\nfingerprint = \"{fingerprint}\"\n"
    );
    let databases = two_databases(
        "merge-keepass-ssh-named",
        |writer| vec![ssh_entry(writer, 7, &key, vec![("owner", "ci")])],
        |writer| vec![ssh_entry(writer, 9, &key, vec![("team", "ops")])],
        &naming_source,
        &[DialogAnswer::Approve],
    );
    let error =
        refused(databases.moving.merge_item("personal", "deploy", "work", "deploy", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("named-by-entry"), "{}", error.message);
    assert!(databases.moving.shown().is_empty(), "(dialog): expected none");

    // An entry that names the key in the target stays valid: the target item keeps its id,
    // its key and its policy.
    let naming_target = naming_source.replace("\"personal\"", "\"work\"");
    let databases = two_databases(
        "merge-keepass-ssh-named-target",
        |writer| vec![ssh_entry(writer, 7, &key, vec![("owner", "ci")])],
        |writer| vec![ssh_entry(writer, 9, &key, vec![("team", "ops")])],
        &naming_target,
        &[DialogAnswer::Approve],
    );
    let answer =
        moved(databases.moving.merge_item("personal", "deploy", "work", "deploy", Vec::new()));
    assert!(answer.merged);
}

#[test]
fn an_ssh_key_item_cannot_merge_into_an_item_of_an_account_that_does_not_edit_keys() {
    let policy = KeyPolicy::vault_default();
    let moving = Moving::two(
        "merge-ssh-into-account",
        FakeVaultAccount::locked().with_key("key-1", "deploy", policy.clone()),
        FakeVaultAccount::locked().with_key("key-2", "deploy", policy),
        &[DialogAnswer::Approve],
    );
    let error = refused(moving.merge_item("home", "deploy", "work", "deploy", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    assert!(error.message.contains("lets chaveiro edit"), "{}", error.message);
    assert!(moving.shown().is_empty(), "(dialog): expected none");
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
}

#[test]
fn the_same_key_check_of_a_merge_leaves_no_unwiped_copy_of_either_private_key() {
    // The check reads both keys. It runs for the preview, and for a merge it refuses; a merge
    // it lets through goes on to write and to reload the daemon's keys, which the test of a
    // plain move below covers (#399).
    let (source_key, target_key) = (plain_key(), other_key());
    let databases = two_databases(
        "merge-keepass-ssh-freed",
        |writer| vec![ssh_entry(writer, 7, &source_key, vec![("owner", "ci")])],
        |writer| vec![ssh_entry(writer, 9, &target_key, vec![("team", "ops")])],
        "",
        &[DialogAnswer::Approve],
    );
    // A run of each key's own text, as the stored text holds it.
    let body_of = |key: &str| {
        key.lines().nth(2).expect("(fixture): a line of the key's body").trim().to_owned()
    };
    for body in [body_of(&source_key), body_of(&target_key)] {
        let mut previewed = None;
        let mut merged = None;
        let freed = unwiped_copies_freed(body.as_bytes(), || {
            previewed = Some(databases.moving.preview("personal", "deploy", "work", "deploy"));
            merged = Some(databases.moving.merge_item(
                "personal",
                "deploy",
                "work",
                "deploy",
                Vec::new(),
            ));
        });
        assert_eq!(refused(previewed.unwrap()).reason.as_deref(), Some("not-mergeable"));
        assert_eq!(refused(merged.unwrap()).reason.as_deref(), Some("not-mergeable"));
        assert_eq!(
            freed, 0,
            "(ssh key check): expected no unwiped copy of a private key freed | received: {freed}"
        );
    }
}

/// A run of `key`'s own text, as the stored text holds it.
fn key_body_of(key: &str) -> String {
    key.lines().nth(2).expect("(fixture): a line of the key's body").trim().to_owned()
}

#[test]
fn a_plain_move_of_an_ssh_key_item_leaves_no_unwiped_copy_of_the_private_key() {
    // The move writes the target, trashes the source, and each write reloads the daemon's
    // keys: the freed-memory watch covers all three (#399).
    let key = plain_key();
    let databases = two_databases(
        "move-keepass-ssh-freed",
        |writer| vec![ssh_entry(writer, 7, &key, vec![("owner", "ci")])],
        |_| Vec::new(),
        "",
        &[DialogAnswer::Approve],
    );
    let body = key_body_of(&key);
    let mut answer = None;
    let freed = unwiped_copies_freed(body.as_bytes(), || {
        answer = Some(databases.moving.move_item("personal", "deploy", "work"));
    });
    assert!(!moved(answer.unwrap()).merged);
    assert_eq!(
        freed, 0,
        "(ssh key move): expected no unwiped copy of the private key freed | received: {freed}"
    );
}

#[test]
fn a_preview_of_two_ssh_key_items_that_hold_one_key_leaves_no_unwiped_copy_of_it() {
    let key = plain_key();
    let databases = two_databases(
        "merge-keepass-ssh-preview-freed",
        |writer| vec![ssh_entry(writer, 7, &key, vec![("owner", "ci")])],
        |writer| vec![ssh_entry(writer, 9, &key, vec![("team", "ops")])],
        "",
        &[DialogAnswer::Approve],
    );
    let body = key_body_of(&key);
    let mut previewed = None;
    let freed = unwiped_copies_freed(body.as_bytes(), || {
        previewed = Some(databases.moving.preview("personal", "deploy", "work", "deploy"));
    });
    assert!(matches!(previewed.unwrap(), Response::VaultMergePreview(_)));
    assert_eq!(
        freed, 0,
        "(ssh key preview): expected no unwiped copy of the private key freed | received: {freed}"
    );
}

#[test]
fn a_merge_of_two_ssh_key_items_that_hold_one_key_leaves_no_unwiped_copy_of_it() {
    // The merge checks both keys, writes the target, reloads the daemon's keys, trashes the
    // source and reloads them again.
    let key = plain_key();
    let databases = two_databases(
        "merge-keepass-ssh-merge-freed",
        |writer| vec![ssh_entry(writer, 7, &key, vec![("owner", "ci")])],
        |writer| vec![ssh_entry(writer, 9, &key, vec![("team", "ops")])],
        "",
        &[DialogAnswer::Approve],
    );
    let body = key_body_of(&key);
    let mut answer = None;
    let freed = unwiped_copies_freed(body.as_bytes(), || {
        answer =
            Some(databases.moving.merge_item("personal", "deploy", "work", "deploy", Vec::new()));
    });
    assert!(moved(answer.unwrap()).merged);
    assert_eq!(
        freed, 0,
        "(ssh key merge): expected no unwiped copy of the private key freed | received: {freed}"
    );
}
