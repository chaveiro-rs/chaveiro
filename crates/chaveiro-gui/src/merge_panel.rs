// SPDX-License-Identifier: GPL-3.0-or-later

//! The panel that merges an item into an item of another vault, in two steps: the picker of
//! the target vault's items, then the comparison, a row for each field either item holds,
//! with a pick of which value stays where the two differ. The window never holds a value of
//! either item: the agent's comparison says only where a field is and whether its values are
//! equal, and the picks name fields and sides.

use chaveiro_i18n::{tr, trn};
use chaveiro_proto::{
    VaultItem, VaultItemType, VaultMergeField, VaultMergeKeep, VaultMergePick, VaultMergePreview,
};

use crate::view::{MergeCandidateView, MergeRowView, MergeView, Tone};

/// The item that moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeSource {
    /// Its full id.
    pub id: String,
    /// The name shown.
    pub name: String,
    /// Its type: only an item of the same type is offered as a target.
    pub item_type: VaultItemType,
}

/// An item of the target vault the source may merge into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeCandidate {
    /// Its full id.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its second line: a login's user name.
    pub subtitle: String,
}

/// What the model lets the panel do now, which the panel cannot know itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct MergeGates {
    /// "Into an item…" may be chosen in the Move to menu.
    pub offered: bool,
    /// A merge may start now: the vault takes writes and nothing waits for a dialog.
    pub free: bool,
    /// The target vault's items are not read yet.
    pub reading_target: bool,
}

/// Which of the two steps the panel is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Picking,
    Comparing,
}

/// The panel's state. See the [module documentation](self).
#[derive(Debug)]
pub struct MergePanel {
    open: bool,
    source: Option<MergeSource>,
    /// The vault the source goes to.
    to: String,
    /// The id of the item selected in the picker.
    into: Option<String>,
    step: Step,
    /// The comparison is being read.
    loading: bool,
    /// Why the last comparison or merge did not go through, and how to read it.
    problem: Option<(Tone, String)>,
    preview: Option<VaultMergePreview>,
    /// The picks made, by the field's name.
    picks: Vec<(String, VaultMergeKeep)>,
}

impl Default for MergePanel {
    fn default() -> Self {
        Self {
            open: false,
            source: None,
            to: String::new(),
            into: None,
            step: Step::Picking,
            loading: false,
            problem: None,
            preview: None,
            picks: Vec::new(),
        }
    }
}

/// The items of `items` the `source` may merge into: those of its type, the ones that bear
/// its name first (exactly, then in other letters), the rest in the order given.
pub fn candidates_for<'a>(
    items: impl IntoIterator<Item = &'a VaultItem>,
    source: &MergeSource,
) -> Vec<MergeCandidate> {
    let rank = |name: &str| {
        if name == source.name {
            0
        } else if name.to_lowercase() == source.name.to_lowercase() {
            1
        } else {
            2
        }
    };
    let mut ranked: Vec<(u8, MergeCandidate)> = items
        .into_iter()
        .filter(|item| item.item_type == source.item_type)
        .map(|item| {
            (
                rank(&item.name),
                MergeCandidate {
                    id: item.id.clone(),
                    name: if item.name.is_empty() {
                        tr!("(name could not be read)").to_owned()
                    } else {
                        item.name.clone()
                    },
                    subtitle: item.subtitle.clone().unwrap_or_default(),
                },
            )
        })
        .collect();
    // Stable: items of one rank keep the order the vault lists them in.
    ranked.sort_by_key(|(rank, _)| *rank);
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

impl MergePanel {
    /// The panel is on screen.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// The vault the panel merges into an item of, while it is open.
    #[must_use]
    pub fn target_vault(&self) -> Option<&str> {
        self.open.then_some(self.to.as_str())
    }

    /// The item that moves, while the panel is open.
    #[must_use]
    pub fn source(&self) -> Option<&MergeSource> {
        self.source.as_ref().filter(|_| self.open)
    }

    /// The id of the item selected in the picker.
    #[must_use]
    pub fn target_id(&self) -> Option<&str> {
        self.into.as_deref().filter(|_| self.open)
    }

    /// The panel is on its second step.
    #[must_use]
    pub fn is_comparing(&self) -> bool {
        self.open && self.step == Step::Comparing
    }

    /// The name of the item the source merges into, as the comparison names it.
    #[must_use]
    pub fn target_name(&self) -> Option<&str> {
        self.preview.as_ref().map(|preview| preview.into.as_str())
    }

    /// Opens the picker for `source` going to vault `to`. Until an item is picked, the one
    /// of the same name is the selection (see `selection`).
    pub fn open(&mut self, source: MergeSource, to: &str) {
        self.into = None;
        self.open = true;
        self.source = Some(source);
        self.to = to.to_owned();
        self.step = Step::Picking;
        self.reset_comparison();
    }

    /// Closes the panel and forgets the comparison.
    pub fn close(&mut self) {
        self.open = false;
        self.source = None;
        self.into = None;
        self.step = Step::Picking;
        self.reset_comparison();
    }

    fn reset_comparison(&mut self) {
        self.loading = false;
        self.problem = None;
        self.preview = None;
        self.picks.clear();
    }

    /// Selects the item at `index` of `candidates`, in the picker.
    pub fn select(&mut self, index: usize, candidates: &[MergeCandidate]) {
        if self.step == Step::Picking
            && let Some(candidate) = candidates.get(index)
        {
            self.into = Some(candidate.id.clone());
        }
    }

    /// The id of the item selected in the picker: the one picked, or else the first of
    /// `candidates` when it bears the name of the item that moves. Worked out each time,
    /// because the target vault's items may arrive after the panel opened.
    fn selection(&self, candidates: &[MergeCandidate]) -> Option<String> {
        let candidate = match self.into.as_deref() {
            Some(into) => candidates.iter().find(|candidate| candidate.id == into),
            None => candidates.first().filter(|candidate| {
                self.source.as_ref().is_some_and(|source| {
                    candidate.name.to_lowercase() == source.name.to_lowercase()
                })
            }),
        };
        candidate.map(|candidate| candidate.id.clone())
    }

    /// Goes to the comparison of the selected item, which is read next. `None` when the
    /// picker has no selection among `candidates`.
    pub fn compare(&mut self, candidates: &[MergeCandidate]) -> Option<String> {
        let into = self.selection(candidates)?;
        self.into = Some(into.clone());
        self.step = Step::Comparing;
        self.reset_comparison();
        self.loading = true;
        Some(into)
    }

    /// Reads the comparison again: what it showed is old. The picks go with it.
    pub fn reading(&mut self) {
        if self.step == Step::Comparing {
            self.reset_comparison();
            self.loading = true;
        }
    }

    /// Back to the picker, from the comparison.
    pub fn back(&mut self) {
        self.step = Step::Picking;
        self.reset_comparison();
    }

    /// Takes in the answer to the comparison of the item `into`: the comparison, or why it
    /// could not be read. An answer about another item, or for a panel that went back, is
    /// not the panel's.
    pub fn arrived(&mut self, into: &str, outcome: Result<VaultMergePreview, (Tone, String)>) {
        if self.step != Step::Comparing || self.into.as_deref() != Some(into) {
            return;
        }
        self.loading = false;
        match outcome {
            Ok(preview) => {
                self.problem = None;
                self.preview = Some(preview);
            }
            Err(problem) => {
                self.preview = None;
                self.problem = Some(problem);
            }
        }
    }

    /// Notes that the merge was sent: what the last failure said is old.
    pub fn sending(&mut self) {
        self.problem = None;
    }

    /// Says why the merge that was sent did not go through.
    pub fn failed(&mut self, tone: Tone, problem: String) {
        self.problem = Some((tone, problem));
    }

    /// The fields of the comparison that need a pick, in the comparison's order.
    fn conflicts(&self) -> impl Iterator<Item = &VaultMergeField> {
        self.preview
            .iter()
            .flat_map(|preview| preview.fields.iter())
            .filter(|field| field.conflicts())
    }

    /// Picks which value of the field in row `row` of the comparison stays. Only a field
    /// the two items hold differently takes a pick.
    pub fn pick(&mut self, row: usize, keep: VaultMergeKeep) {
        let Some(field) = self
            .preview
            .as_ref()
            .and_then(|preview| preview.fields.get(row))
            .filter(|field| field.conflicts())
            .map(|field| field.field.clone())
        else {
            return;
        };
        match self.picks.iter_mut().find(|(name, _)| *name == field) {
            Some((_, kept)) => *kept = keep,
            None => self.picks.push((field, keep)),
        }
    }

    fn pick_of(&self, field: &str) -> Option<VaultMergeKeep> {
        self.picks.iter().find(|(name, _)| name == field).map(|(_, keep)| *keep)
    }

    /// How many fields the two items hold differently and no pick settles yet.
    #[must_use]
    pub fn unpicked(&self) -> usize {
        self.conflicts().filter(|field| self.pick_of(&field.field).is_none()).count()
    }

    /// The picks to send, one for each field in conflict, once every one has its pick.
    /// `None` while the comparison is on its way or fields still wait for one.
    #[must_use]
    pub fn settled(&self) -> Option<Vec<VaultMergePick>> {
        if self.loading || self.preview.is_none() || self.unpicked() > 0 {
            return None;
        }
        Some(
            self.conflicts()
                .filter_map(|field| {
                    self.pick_of(&field.field)
                        .map(|keep| VaultMergePick { field: field.field.clone(), keep })
                })
                .collect(),
        )
    }

    /// What the panel shows. `candidates` is the picker's list now; `gates` what the model
    /// allows.
    #[must_use]
    pub fn view(&self, candidates: &[MergeCandidate], gates: MergeGates) -> MergeView {
        let offered = gates.offered;
        let (true, Some(source)) = (self.open, self.source.as_ref()) else {
            return MergeView { offered, ..MergeView::default() };
        };
        let comparing = self.step == Step::Comparing;
        let selected = self
            .selection(candidates)
            .and_then(|into| candidates.iter().position(|candidate| candidate.id == into));
        let picking_loads = !comparing && gates.reading_target;
        let empty_text = if comparing || picking_loads || !candidates.is_empty() {
            String::new()
        } else {
            match source.item_type {
                VaultItemType::SecureNote => {
                    tr!("{to} holds no secure notes to merge into.", to = self.to)
                }
                VaultItemType::Card => tr!("{to} holds no cards to merge into.", to = self.to),
                VaultItemType::Identity => {
                    tr!("{to} holds no identities to merge into.", to = self.to)
                }
                VaultItemType::SshKey => {
                    tr!("{to} holds no SSH key items to merge into.", to = self.to)
                }
                _ => tr!("{to} holds no logins to merge into.", to = self.to),
            }
        };
        let rows: Vec<MergeRowView> = self
            .preview
            .iter()
            .flat_map(|preview| preview.fields.iter())
            .map(|field| self.row_of(field))
            .collect();
        let unpicked = self.unpicked();
        let settled = comparing && self.settled().is_some();
        let merge_note = if !comparing || self.preview.is_none() {
            String::new()
        } else if unpicked > 0 {
            trn!(
                "Pick which value stays for {count} more field.",
                "Pick which value stays for {count} more fields.",
                unpicked as u64,
                count = unpicked
            )
        } else {
            tr!("The original leaves its vault once the merged item reads back as written.")
                .to_owned()
        };
        MergeView {
            offered,
            open: true,
            comparing,
            item_name: source.name.clone(),
            to: self.to.clone(),
            loading: picking_loads || (comparing && self.loading),
            problem: self.problem.as_ref().map(|(_, text)| text.clone()).unwrap_or_default(),
            problem_tone: self.problem.as_ref().map(|(tone, _)| *tone).unwrap_or_default(),
            empty_text,
            candidates: candidates
                .iter()
                .map(|candidate| MergeCandidateView {
                    name: candidate.name.clone(),
                    subtitle: candidate.subtitle.clone(),
                })
                .collect(),
            selected,
            can_compare: !comparing && selected.is_some() && gates.free,
            target_name: self.target_name().unwrap_or_default().to_owned(),
            rows,
            merge_note,
            can_merge: settled && gates.free,
        }
    }

    fn row_of(&self, field: &VaultMergeField) -> MergeRowView {
        let conflict = field.conflicts();
        let (state, outcome) = match (field.in_source, field.in_target, field.same) {
            _ if conflict => (tr!("differs").to_owned(), String::new()),
            (true, true, _) => (tr!("same").to_owned(), tr!("Stays as it is.").to_owned()),
            (true, false, _) => (
                tr!("only in the item you move").to_owned(),
                tr!("Comes over into the target.").to_owned(),
            ),
            (false, true, _) => {
                (tr!("only in the target").to_owned(), tr!("Stays in the target.").to_owned())
            }
            (false, false, _) => (tr!("in neither").to_owned(), String::new()),
        };
        MergeRowView {
            field: field_words(&field.field),
            state,
            outcome,
            conflict,
            pick: if conflict {
                self.pick_of(&field.field).map_or(-1, |keep| match keep {
                    VaultMergeKeep::Source => 0,
                    VaultMergeKeep::Target => 1,
                    VaultMergeKeep::Both => 2,
                })
            } else {
                -1
            },
        }
    }
}

/// A field's name as the comparison gives it, in words: `username` is "User name", `uri:2`
/// "URL 2", `field:Pin` "Field Pin", `number` "Card number". A name this window does not know
/// shows as given.
fn field_words(field: &str) -> String {
    match field {
        "username" => tr!("User name").to_owned(),
        "password" => tr!("Password").to_owned(),
        "totp" => tr!("One-time password (TOTP)").to_owned(),
        "notes" => tr!("Notes").to_owned(),
        "cardholder" => tr!("Cardholder name").to_owned(),
        "brand" => tr!("Brand").to_owned(),
        "number" => tr!("Card number").to_owned(),
        "expiry" => tr!("Expiry date").to_owned(),
        "code" => tr!("Security code").to_owned(),
        "title" => tr!("Title").to_owned(),
        "firstName" => tr!("First name").to_owned(),
        "middleName" => tr!("Middle name").to_owned(),
        "lastName" => tr!("Last name").to_owned(),
        "address1" => tr!("Address line 1").to_owned(),
        "address2" => tr!("Address line 2").to_owned(),
        "address3" => tr!("Address line 3").to_owned(),
        "city" => tr!("City").to_owned(),
        "state" => tr!("State").to_owned(),
        "postalCode" => tr!("Postal code").to_owned(),
        "country" => tr!("Country").to_owned(),
        "company" => tr!("Company").to_owned(),
        "email" => tr!("Email").to_owned(),
        "phone" => tr!("Phone").to_owned(),
        "ssn" => tr!("Social security number").to_owned(),
        "passportNumber" => tr!("Passport number").to_owned(),
        "licenseNumber" => tr!("Licence number").to_owned(),
        other => {
            if let Some(number) = other.strip_prefix("uri:") {
                tr!("URL {number}", number = number)
            } else if let Some(name) = other.strip_prefix("field:") {
                tr!("Field {name}", name = name)
            } else {
                other.to_owned()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, name: &str, item_type: VaultItemType) -> VaultItem {
        VaultItem {
            id: id.to_owned(),
            name: name.to_owned(),
            item_type,
            subtitle: Some(format!("{id}@example.com")),
            uris: Vec::new(),
            favorite: false,
            folder: None,
            filled_fields: None,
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

    fn source() -> MergeSource {
        MergeSource { id: "s-1".into(), name: "GitHub".into(), item_type: VaultItemType::Login }
    }

    fn field(name: &str, in_source: bool, in_target: bool, same: bool) -> VaultMergeField {
        VaultMergeField { field: name.to_owned(), in_source, in_target, same }
    }

    /// A comparison of a login with a password and notes in conflict, a user name in common,
    /// a TOTP seed only the moved item holds, and a PIN only the target holds.
    fn comparison() -> VaultMergePreview {
        VaultMergePreview {
            item: "GitHub".into(),
            into: "github".into(),
            into_id: "t-2".into(),
            fields: vec![
                field("username", true, true, true),
                field("password", true, true, false),
                field("totp", true, false, false),
                field("notes", true, true, false),
                field("uri:1", false, true, false),
                field("field:Pin", false, true, false),
            ],
        }
    }

    const FREE: MergeGates = MergeGates { offered: true, free: true, reading_target: false };

    fn comparing_panel() -> (MergePanel, Vec<MergeCandidate>) {
        let candidates = vec![MergeCandidate {
            id: "t-2".into(),
            name: "github".into(),
            subtitle: String::new(),
        }];
        let mut panel = MergePanel::default();
        panel.open(source(), "work");
        assert_eq!(panel.compare(&candidates).as_deref(), Some("t-2"));
        panel.arrived("t-2", Ok(comparison()));
        (panel, candidates)
    }

    #[test]
    fn the_picker_lists_items_of_the_sources_type_with_the_same_name_first() {
        let items = [
            item("a", "Mail", VaultItemType::Login),
            item("b", "Wiki note", VaultItemType::SecureNote),
            item("c", "GITHUB", VaultItemType::Login),
            item("d", "GitHub", VaultItemType::Login),
            item("e", "GitHub", VaultItemType::Card),
        ];
        let names: Vec<_> =
            candidates_for(&items, &source()).into_iter().map(|candidate| candidate.id).collect();
        assert_eq!(
            names,
            ["d", "c", "a"],
            "(picker for a login GitHub): expected the logins, the exact name first, then \
             other letters, then the rest | received ids: {names:?}"
        );
    }

    #[test]
    fn the_item_of_the_same_name_is_selected_on_opening_and_otherwise_none_is() {
        let items =
            [item("a", "Mail", VaultItemType::Login), item("c", "github", VaultItemType::Login)];
        let candidates = candidates_for(&items, &source());
        let mut panel = MergePanel::default();
        panel.open(source(), "work");
        assert_eq!(panel.view(&candidates, FREE).selected, Some(0));
        assert_eq!(panel.compare(&candidates).as_deref(), Some("c"));

        let others = candidates_for(&items[..1], &source());
        panel.open(source(), "work");
        assert_eq!(panel.view(&others, FREE).selected, None, "(no item of that name)");
        assert!(!panel.view(&others, FREE).can_compare);
        panel.select(0, &others);
        assert!(panel.view(&others, FREE).can_compare);
    }

    #[test]
    fn items_that_arrive_after_the_panel_opened_still_select_the_namesake() {
        let items = [item("c", "github", VaultItemType::Login)];
        let mut panel = MergePanel::default();
        panel.open(source(), "work");
        assert_eq!(panel.view(&[], FREE).selected, None, "(nothing read yet)");
        let arrived = candidates_for(&items, &source());
        assert_eq!(
            panel.view(&arrived, FREE).selected,
            Some(0),
            "(the vault's items arrived): expected the namesake selected"
        );
    }

    #[test]
    fn an_empty_picker_says_which_kind_of_item_the_vault_lacks() {
        let mut panel = MergePanel::default();
        panel.open(source(), "work");
        assert_eq!(panel.view(&[], FREE).empty_text, "work holds no logins to merge into.");
        let note = MergeSource {
            id: "n".into(),
            name: "Wifi".into(),
            item_type: VaultItemType::SecureNote,
        };
        panel.open(note, "work");
        assert_eq!(panel.view(&[], FREE).empty_text, "work holds no secure notes to merge into.");
        let reading = MergeGates { reading_target: true, ..FREE };
        let view = panel.view(&[], reading);
        assert!(
            view.loading && view.empty_text.is_empty(),
            "(target still being read): expected loading and no empty line | {view:?}"
        );
    }

    #[test]
    fn the_empty_line_names_the_kind_the_target_holds_none_of() {
        for (item_type, says) in [
            (VaultItemType::Card, "work holds no cards to merge into."),
            (VaultItemType::Identity, "work holds no identities to merge into."),
            (VaultItemType::SshKey, "work holds no SSH key items to merge into."),
        ] {
            let mut panel = MergePanel::default();
            panel.open(MergeSource { id: "s-1".into(), name: "Visa".into(), item_type }, "work");
            assert_eq!(
                panel.view(&[], FREE).empty_text,
                says,
                "({item_type:?}, none in the target): expected the kind named"
            );
        }
    }

    #[test]
    fn the_fields_of_a_card_an_identity_and_an_ssh_key_item_show_in_words() {
        for (field, words) in [
            ("cardholder", "Cardholder name"),
            ("number", "Card number"),
            ("expiry", "Expiry date"),
            ("code", "Security code"),
            ("firstName", "First name"),
            ("address2", "Address line 2"),
            ("postalCode", "Postal code"),
            ("ssn", "Social security number"),
            ("passportNumber", "Passport number"),
            ("licenseNumber", "Licence number"),
        ] {
            assert_eq!(field_words(field), words, "({field}): expected the field in words");
        }
    }

    #[test]
    fn a_closed_panel_shows_only_whether_it_is_offered() {
        let panel = MergePanel::default();
        assert_eq!(
            panel.view(&[], FREE),
            MergeView { offered: true, ..MergeView::default() },
            "(closed panel): expected only the offer"
        );
        assert!(!panel.view(&[], MergeGates::default()).offered);
    }

    #[test]
    fn comparing_reads_the_selected_item_and_the_rows_say_where_each_field_is() {
        let candidates = vec![MergeCandidate {
            id: "t-2".into(),
            name: "github".into(),
            subtitle: String::new(),
        }];
        let mut panel = MergePanel::default();
        panel.open(source(), "work");
        assert_eq!(panel.compare(&candidates).as_deref(), Some("t-2"));
        let view = panel.view(&candidates, FREE);
        assert!(view.comparing && view.loading && view.rows.is_empty(), "{view:?}");
        panel.arrived("t-2", Ok(comparison()));
        let view = panel.view(&candidates, FREE);
        let rows: Vec<_> = view
            .rows
            .iter()
            .map(|row| (row.field.as_str(), row.state.as_str(), row.conflict))
            .collect();
        assert_eq!(
            rows,
            [
                ("User name", "same", false),
                ("Password", "differs", true),
                ("One-time password (TOTP)", "only in the item you move", false),
                ("Notes", "differs", true),
                ("URL 1", "only in the target", false),
                ("Field Pin", "only in the target", false),
            ],
            "(rows of the comparison): expected words for each field, never a value"
        );
        assert_eq!(view.target_name, "github");
    }

    #[test]
    fn merge_waits_until_every_conflict_has_a_pick_and_sends_them_exactly() {
        let (mut panel, candidates) = comparing_panel();
        let view = panel.view(&candidates, FREE);
        assert!(!view.can_merge, "(no picks): expected Merge off | {view:?}");
        assert_eq!(view.merge_note, "Pick which value stays for 2 more fields.");
        panel.pick(1, VaultMergeKeep::Source);
        let view = panel.view(&candidates, FREE);
        assert!(!view.can_merge, "(one of two picked): expected Merge off");
        assert_eq!(view.merge_note, "Pick which value stays for 1 more field.");
        assert_eq!(view.rows[1].pick, 0);
        // A field that needs no pick takes none.
        panel.pick(0, VaultMergeKeep::Both);
        panel.pick(2, VaultMergeKeep::Both);
        assert_eq!(panel.unpicked(), 1);
        panel.pick(3, VaultMergeKeep::Both);
        // Changing a pick replaces it.
        panel.pick(1, VaultMergeKeep::Target);
        let view = panel.view(&candidates, FREE);
        assert!(view.can_merge, "(every conflict picked): expected Merge on | {view:?}");
        assert_eq!(
            panel.settled(),
            Some(vec![
                VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Target },
                VaultMergePick { field: "notes".into(), keep: VaultMergeKeep::Both },
            ]),
            "(picks to send): expected one for each field in conflict, in the comparison's order"
        );
        let busy = MergeGates { free: false, ..FREE };
        assert!(!panel.view(&candidates, busy).can_merge, "(write waiting): expected Merge off");
    }

    #[test]
    fn a_comparison_with_no_conflict_merges_with_no_picks() {
        let (mut panel, candidates) = comparing_panel();
        panel.arrived(
            "t-2",
            Ok(VaultMergePreview {
                fields: vec![
                    field("username", true, true, true),
                    field("totp", true, false, false),
                ],
                ..comparison()
            }),
        );
        assert!(panel.view(&candidates, FREE).can_merge);
        assert_eq!(panel.settled(), Some(Vec::new()));
    }

    #[test]
    fn reading_the_comparison_again_drops_the_picks_and_going_back_returns_to_the_picker() {
        let (mut panel, candidates) = comparing_panel();
        panel.pick(1, VaultMergeKeep::Source);
        panel.reading();
        let view = panel.view(&candidates, FREE);
        assert!(view.loading && view.rows.is_empty() && !view.can_merge, "{view:?}");
        panel.arrived("t-2", Ok(comparison()));
        assert_eq!(panel.unpicked(), 2, "(read again): expected the old picks gone");
        // An answer about another item is not this panel's.
        panel.arrived("t-9", Err((Tone::Danger, "elsewhere".into())));
        assert!(panel.view(&candidates, FREE).problem.is_empty());
        panel.back();
        let view = panel.view(&candidates, FREE);
        assert!(!view.comparing && view.rows.is_empty() && view.can_compare, "{view:?}");
    }

    #[test]
    fn a_comparison_that_failed_shows_why_and_no_rows() {
        let (mut panel, candidates) = comparing_panel();
        panel.reading();
        panel.arrived("t-2", Err((Tone::Caution, "not merged: not-mergeable".into())));
        let view = panel.view(&candidates, FREE);
        assert_eq!(view.problem, "not merged: not-mergeable");
        assert_eq!(view.problem_tone, Tone::Caution);
        assert!(view.rows.is_empty() && !view.can_merge && !view.loading, "{view:?}");
    }

    #[test]
    fn the_view_holds_field_names_and_words_and_nothing_a_field_could_hold() {
        let (mut panel, candidates) = comparing_panel();
        panel.pick(1, VaultMergeKeep::Source);
        let shown = format!("{:?}", panel.view(&candidates, FREE));
        for secret in ["hunter2", "correct horse", "JBSWY3DPEHPK3PXP"] {
            assert!(!shown.contains(secret), "(view): expected no value | received: {shown}");
        }
    }

    #[test]
    fn field_names_read_as_words() {
        assert_eq!(field_words("field:Recovery code"), "Field Recovery code");
        assert_eq!(field_words("uri:12"), "URL 12");
        assert_eq!(field_words("something-new"), "something-new");
    }
}
