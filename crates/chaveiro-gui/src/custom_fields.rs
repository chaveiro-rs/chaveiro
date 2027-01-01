// SPDX-License-Identifier: GPL-3.0-or-later

//! The custom fields of a form, the same in the login form and in the form of notes, cards
//! and identities.
//!
//! An edit lists the item's fields by name and kind, as `vault-items` carries them, and
//! never their values: a value is typed over "Unchanged", and a checkbox offers Unchanged,
//! On and Off. A field of the item keeps its name and kind. A new field takes a name, a
//! kind (Text, Hidden, or Checkbox from an agent that takes kinds) and a value. A linked
//! field, or one of a kind the window does not know, is listed only.
//!
//! The fields can be moved up and down. A new item is written in the order shown. An edit
//! sends the order only when it differs from the one the agent would make, and only to an
//! agent that lists [`chaveiro_proto::capability::FIELD_ORDER`]: an older one would save
//! the rest and drop the order, so with it the fields do not move.
//!
//! What is typed is held in [`Zeroizing`] buffers and wiped when the form goes.

use std::fmt;

use chaveiro_i18n::tr;
use chaveiro_proto::{SecretText, VaultCustomField, VaultFieldKind, VaultItem};
use zeroize::Zeroizing;

use crate::fields::fields_of;
use crate::form_shell::Secret;
use crate::policy_editor::ChoiceView;

/// What the user changes among the custom fields.
#[derive(Clone, PartialEq, Eq)]
pub enum CustomEdit {
    /// The name of the field at this index.
    Name(usize, String),
    /// The value of the field at this index.
    Value(usize, String),
    /// The kind of the new field at this index, by its place in
    /// [`CustomFieldView::kinds`].
    Kind(usize, usize),
    /// The state of the checkbox at this index, by its place in
    /// [`CustomFieldView::states`].
    Check(usize, usize),
    /// One more field.
    Add,
    /// Removes the field at this index.
    Remove(usize),
    /// Moves the field at this index one place up.
    Up(usize),
    /// Moves the field at this index one place down.
    Down(usize),
}

impl fmt::Debug for CustomEdit {
    /// Names the edit, never a value typed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(index, name) => write!(f, "Name({index}, {name:?})"),
            Self::Value(index, _) => write!(f, "Value({index}, <secret>)"),
            Self::Kind(index, choice) => write!(f, "Kind({index}, {choice})"),
            Self::Check(index, choice) => write!(f, "Check({index}, {choice})"),
            Self::Add => f.write_str("Add"),
            Self::Remove(index) => write!(f, "Remove({index})"),
            Self::Up(index) => write!(f, "Up({index})"),
            Self::Down(index) => write!(f, "Down({index})"),
        }
    }
}

impl CustomEdit {
    /// The edit of the window's `form-text(what, index, text)` for "custom-name" and
    /// "custom-value"; `None` for anything else or a negative index.
    #[must_use]
    pub fn typed(what: &str, index: i32, text: String) -> Option<Self> {
        let index = usize::try_from(index).ok()?;
        match what {
            "custom-name" => Some(Self::Name(index, text)),
            "custom-value" => Some(Self::Value(index, text)),
            _ => None,
        }
    }

    /// The edit of the window's `form-choose(what, index, choice)`: the kind of the new
    /// field at `index`, or the state of the checkbox there.
    #[must_use]
    pub fn chosen(what: &str, index: i32, choice: i32) -> Option<Self> {
        let index = usize::try_from(index).ok()?;
        let choice = usize::try_from(choice).ok()?;
        match what {
            "custom-kind" => Some(Self::Kind(index, choice)),
            "custom-check" => Some(Self::Check(index, choice)),
            _ => None,
        }
    }

    /// The edit of the window's `form-add("custom")` (`index` `None`) or
    /// `form-remove("custom", index)`.
    #[must_use]
    pub fn row(what: &str, index: Option<i32>) -> Option<Self> {
        if what != "custom" {
            return None;
        }
        match index {
            None => Some(Self::Add),
            Some(index) => usize::try_from(index).ok().map(Self::Remove),
        }
    }

    /// The edit of the window's `form-move("custom", index, down)`.
    #[must_use]
    pub fn moved(what: &str, index: i32, down: bool) -> Option<Self> {
        let index = usize::try_from(index).ok().filter(|_| what == "custom")?;
        Some(if down { Self::Down(index) } else { Self::Up(index) })
    }

    /// Whether the edit types a value, which may be a hidden field's: the window counts
    /// every typed value as a secret, since the field's kind can change after it is typed.
    #[must_use]
    pub fn types_a_secret(&self) -> bool {
        matches!(self, Self::Value(_, value) if !value.is_empty())
    }
}

/// The kind of a custom field, as the form knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DraftKind {
    Text,
    Hidden,
    Checkbox,
    /// A field of the item the agent did not say the kind of: an agent older than the
    /// kinds. Its value is typed as text, and the agent keeps its kind.
    Unlisted,
    /// Linked to another field, or of a kind this window does not know: listed only.
    ReadOnly(VaultFieldKind),
}

impl DraftKind {
    const fn listed(kind: VaultFieldKind) -> Self {
        match kind {
            VaultFieldKind::Text => Self::Text,
            VaultFieldKind::Hidden => Self::Hidden,
            VaultFieldKind::Boolean => Self::Checkbox,
            other => Self::ReadOnly(other),
        }
    }

    /// The word the form shows beside a field of the item, in the language in use.
    fn label(self) -> &'static str {
        match self {
            Self::Text => tr!("Text"),
            Self::Hidden => tr!("Hidden"),
            Self::Checkbox => tr!("Checkbox"),
            Self::Unlisted => "",
            Self::ReadOnly(VaultFieldKind::Linked) => tr!("Linked"),
            Self::ReadOnly(_) => tr!("Unknown kind"),
        }
    }
}

/// The kinds a new custom field may take, in the order the form offers them; the last
/// only from an agent that takes a kind ([`chaveiro_proto::capability::FIELD_KIND`]).
const NEW_FIELD_KINDS: [DraftKind; 3] = [DraftKind::Text, DraftKind::Hidden, DraftKind::Checkbox];

/// The field a problem of [`CustomFields::shared`] is about.
enum Subject<'a> {
    /// The field at this place in the form, counting from 1.
    Field(usize),
    /// A field of the item the user removed, by name.
    Removed(&'a str),
}

/// One custom field of the form.
#[derive(Clone, PartialEq, Eq)]
struct CustomDraft {
    name: String,
    /// The item has it: its name and kind stay, and only a typed value changes it.
    existing: bool,
    /// The item's field holds a value, as the list says.
    filled: bool,
    kind: DraftKind,
    /// What was typed, for a field of text.
    value: Secret,
    /// The checkbox's state: `None` keeps the item's, which the list does not carry.
    checked: Option<bool>,
}

impl CustomDraft {
    /// A field of the item, as the list names it.
    fn of_item(name: String, filled: bool, kind: DraftKind) -> Self {
        Self { name, existing: true, filled, kind, value: Secret::Unchanged, checked: None }
    }

    /// The states a checkbox offers, each with its words in the language in use: a field
    /// of the item may stay as it is.
    fn states(&self) -> Vec<(Option<bool>, &'static str)> {
        if self.existing {
            vec![(None, tr!("Unchanged")), (Some(true), tr!("On")), (Some(false), tr!("Off"))]
        } else {
            vec![(Some(false), tr!("Off")), (Some(true), tr!("On"))]
        }
    }

    /// Whether a save writes the field: a new one always, an existing one once changed.
    fn changed(&self) -> bool {
        !self.existing
            || match self.kind {
                DraftKind::Checkbox => self.checked.is_some(),
                DraftKind::ReadOnly(_) => false,
                _ => !matches!(self.value, Secret::Unchanged),
            }
    }

    /// The value a save writes.
    fn written_value(&self) -> SecretText {
        match self.kind {
            DraftKind::Checkbox => SecretText::new(self.checked.unwrap_or(false).to_string()),
            _ => self.value.changed().unwrap_or_else(|| SecretText::new(String::new())),
        }
    }
}

/// One custom field as the window shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomFieldView {
    /// Its name.
    pub name: String,
    /// What was typed for it here; never the item's value.
    pub value: Zeroizing<String>,
    /// What the empty input says.
    pub placeholder: String,
    /// The item has it: the name cannot change here.
    pub existing: bool,
    /// Its value is typed blind, as a password.
    pub hidden: bool,
    /// The kind of a field of the item, in a word; empty for a new field and from an agent
    /// that does not say.
    pub kind_label: String,
    /// The kinds a new field may take; none for a field of the item.
    pub kinds: Vec<ChoiceView>,
    /// A checkbox: [`Self::states`] stand for the value input.
    pub checkbox: bool,
    /// The states of a checkbox.
    pub states: Vec<ChoiceView>,
    /// Listed only: the value cannot be typed here.
    pub read_only: bool,
    /// The fields can be moved: the form offers the buttons.
    pub movable: bool,
    /// It can go up: it is not the first.
    pub can_move_up: bool,
    /// It can go down: it is not the last.
    pub can_move_down: bool,
    /// The number of the move that put it here, when the last change moved it; 0 otherwise.
    /// A new number tells the window to give the keyboard back to the button that moved it.
    pub moved: u32,
    /// That move took it down.
    pub moved_down: bool,
}

impl fmt::Debug for CustomFieldView {
    /// Leaves out what was typed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomFieldView")
            .field("name", &self.name)
            .field("kind_label", &self.kind_label)
            .field("read_only", &self.read_only)
            .field("moved", &self.moved)
            .finish_non_exhaustive()
    }
}

/// How the fields of an edit, as shown, stand to the order the agent gives them itself.
enum Arranged {
    /// In that order, or a new item: no order to send.
    AsTheAgentWould,
    /// Moved: the names to send, in the order shown.
    Moved(Vec<String>),
    /// Not the fields the agent would leave, so it would refuse any order of them.
    Misfit { natural: Vec<String>, shown: Vec<String> },
}

/// The custom fields of one form. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) struct CustomFields {
    drafts: Vec<CustomDraft>,
    /// Fields of the item the user removed, by name.
    removed: Vec<String>,
    /// For an edit, the item's fields as listed, by name, each marked when it is linked;
    /// `None` for a new item.
    listed: Option<Vec<(String, bool)>>,
    /// The agent takes a kind for a written field: a new one may be a checkbox.
    kinds_taken: bool,
    /// The agent takes a new order of an item's fields.
    order_taken: bool,
    /// How many moves the form has made, to number the next one.
    moves: u32,
    /// The index the last change moved a field to, and whether down; `None` once another
    /// change follows.
    last_move: Option<(usize, bool)>,
}

impl CustomFields {
    /// The fields of `item`, as the list names them. An agent that lists no kinds names
    /// only the filled fields, among the fields of the item's type.
    pub(crate) fn listed(item: &VaultItem) -> Self {
        let filled = |name: &str| {
            item.filled_fields.as_ref().is_none_or(|filled| filled.iter().any(|held| held == name))
        };
        let drafts: Vec<CustomDraft> = match &item.custom_fields {
            // Every field with its kind, filled or not.
            Some(listed) => listed
                .iter()
                .map(|field| {
                    CustomDraft::of_item(
                        field.name.clone(),
                        filled(&field.name),
                        DraftKind::listed(field.kind),
                    )
                })
                .collect(),
            // An older agent names only the filled ones, and not their kinds.
            None => {
                let named = fields_of(item.item_type);
                item.filled_fields
                    .iter()
                    .flatten()
                    .filter(|name| named.iter().all(|spec| spec.name != name.as_str()))
                    .map(|name| CustomDraft::of_item(name.clone(), true, DraftKind::Unlisted))
                    .collect()
            }
        };
        let listed = drafts
            .iter()
            .map(|field| {
                (field.name.clone(), field.kind == DraftKind::ReadOnly(VaultFieldKind::Linked))
            })
            .collect();
        Self { drafts, listed: Some(listed), ..Self::default() }
    }

    /// The same fields, offering a checkbox for a new field when the agent takes kinds.
    /// An older agent would write a checkbox as text.
    pub(crate) fn taking_kinds(self, taken: bool) -> Self {
        Self { kinds_taken: taken, ..self }
    }

    /// The same fields, movable in an edit when the agent takes a new order.
    pub(crate) fn taking_order(self, taken: bool) -> Self {
        Self { order_taken: taken, ..self }
    }

    /// The fields can be moved: always for a new item, whose fields are written in the
    /// order shown, and in an edit when the agent takes the order.
    fn movable(&self) -> bool {
        self.listed.is_none() || self.order_taken
    }

    /// Whether the fields at `one` and `other` can trade places: both are there, and they
    /// are not two fields of the item with one name. The agent places fields of one name
    /// in the order they have among themselves, so it would not swap those.
    fn swappable(&self, one: usize, other: usize) -> bool {
        match (self.drafts.get(one), self.drafts.get(other)) {
            (Some(one), Some(other)) => !(one.existing && other.existing && one.name == other.name),
            _ => false,
        }
    }

    /// Swaps the fields at `from` and `to`, when both are there and they can move.
    fn swap(&mut self, from: usize, to: usize) {
        if self.movable() && self.swappable(from, to) {
            self.drafts.swap(from, to);
            self.moves += 1;
            self.last_move = Some((to, to > from));
        }
    }

    /// The kinds a new field may take with this agent.
    fn offered_kinds(&self) -> &'static [DraftKind] {
        if self.kinds_taken { &NEW_FIELD_KINDS } else { &NEW_FIELD_KINDS[..2] }
    }

    /// Takes in what the user changed.
    pub(crate) fn apply(&mut self, edit: CustomEdit) {
        // Only the move just made hands the keyboard back: after any other change, the rows
        // that shift under a removal must not take it.
        self.last_move = None;
        match edit {
            CustomEdit::Up(index) => {
                if let Some(above) = index.checked_sub(1) {
                    self.swap(index, above);
                }
            }
            CustomEdit::Down(index) => self.swap(index, index + 1),
            CustomEdit::Name(index, name) => {
                if let Some(field) = self.drafts.get_mut(index).filter(|field| !field.existing) {
                    field.name = name;
                }
            }
            CustomEdit::Value(index, text) => {
                let typed = self.drafts.get_mut(index).filter(|field| {
                    !matches!(field.kind, DraftKind::Checkbox | DraftKind::ReadOnly(_))
                });
                if let Some(field) = typed {
                    field.value = if text.is_empty() && field.existing {
                        Secret::Unchanged
                    } else {
                        Secret::Typed(Zeroizing::new(text))
                    };
                }
            }
            CustomEdit::Kind(index, choice) => {
                let offered = self.offered_kinds();
                let field = self.drafts.get_mut(index).filter(|field| !field.existing);
                if let (Some(field), Some(kind)) = (field, offered.get(choice)) {
                    field.kind = *kind;
                    // A checkbox starts off; text typed before stays for a switch back.
                    field.checked = (*kind == DraftKind::Checkbox).then_some(false);
                }
            }
            CustomEdit::Check(index, choice) => {
                let field = self.drafts.get_mut(index).filter(|f| f.kind == DraftKind::Checkbox);
                if let Some(field) = field
                    && let Some((state, _)) = field.states().get(choice)
                {
                    field.checked = *state;
                }
            }
            CustomEdit::Add => self.drafts.push(CustomDraft {
                name: String::new(),
                existing: false,
                filled: false,
                kind: DraftKind::Text,
                value: Secret::Unchanged,
                checked: None,
            }),
            CustomEdit::Remove(index) => {
                // A linked field cannot be removed through the agent: it is listed only.
                let removable = self
                    .drafts
                    .get(index)
                    .is_some_and(|field| !matches!(field.kind, DraftKind::ReadOnly(_)));
                if removable {
                    let field = self.drafts.remove(index);
                    if field.existing {
                        self.removed.push(field.name);
                    }
                }
            }
        }
    }

    /// What is wrong with the fields, one line each.
    pub(crate) fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (index, field) in self.drafts.iter().enumerate() {
            let name = field.name.trim();
            // A save leaves a field without a name out, so what was put in it would be lost. A
            // new checkbox starts off: only one turned on says something.
            let filled = !matches!(field.value, Secret::Unchanged)
                || field.checked == Some(true)
                || (field.existing && field.changed());
            if name.is_empty() && filled {
                problems.push(tr!(
                    "(custom field {number}): expected a name | received: an empty one",
                    number = index + 1
                ));
            // Only a new field must have a name of its own: an item may already hold two
            // fields of one name, which the form keeps and the edit leaves alone.
            } else if !field.existing
                && !name.is_empty()
                && self.drafts.iter().enumerate().any(|(other, field)| {
                    field.name.trim() == name && (field.existing || other < index)
                })
            {
                problems.push(tr!(
                    "(custom field {number}): expected a name of its own | received: {name}, already used",
                    number = index + 1,
                    name = format!("{name:?}")
                ));
            } else if field.existing && field.changed() {
                problems.extend(self.shared(Subject::Field(index + 1), &field.name));
            }
        }
        for name in &self.removed {
            problems.extend(self.shared(Subject::Removed(name), name));
        }
        // An order the agent would refuse is not sent, so the fields would stay where they
        // were while the form shows them moved. Another problem above is usually the cause
        // and keeps Save off already; this names what is left.
        if problems.is_empty()
            && let Arranged::Misfit { natural, shown } = self.arranged()
        {
            let quoted = |names: &[String]| {
                names.iter().map(|name| format!("{name:?}")).collect::<Vec<_>>().join(", ")
            };
            problems.push(tr!(
                "(custom field order): expected the fields after the save, each once: {expected} | received: {received}",
                expected = quoted(&natural),
                received = quoted(&shown)
            ));
        }
        problems
    }

    /// The problem with changing the field of the item named `name`, called `subject`,
    /// when other fields of the item that hold a value share that name. The agent names a
    /// field to change by its name, so it refuses one that does not say which field.
    fn shared(&self, subject: Subject<'_>, name: &str) -> Option<String> {
        let count = self
            .listed
            .iter()
            .flatten()
            .filter(|(listed, linked)| !linked && listed == name)
            .count();
        let name = format!("{name:?}");
        (count > 1).then(|| match subject {
            Subject::Field(number) => tr!(
                "(custom field {number}): expected a name one custom field has | received: {count} fields named {name}; change them in the web vault",
                number = number,
                count = count,
                name = name
            ),
            Subject::Removed(removed) => tr!(
                "(removed custom field {removed}): expected a name one custom field has | received: {count} fields named {name}; change them in the web vault",
                removed = format!("{removed:?}"),
                count = count,
                name = name
            ),
        })
    }

    /// The fields a save writes: new ones with a name, and existing ones given a new value.
    /// An existing field keeps its kind, so it is sent without one.
    pub(crate) fn written(&self) -> Vec<VaultCustomField> {
        self.drafts
            .iter()
            .filter(|field| !field.name.trim().is_empty() && field.changed())
            .map(|field| {
                let value = field.written_value();
                if field.existing {
                    // The agent finds the field by its exact name: a trimmed one would be a
                    // new field.
                    let name = field.name.clone();
                    return VaultCustomField { name, value, hidden: None, kind: None };
                }
                let name = field.name.trim().to_owned();
                let kind = match field.kind {
                    DraftKind::Hidden => VaultFieldKind::Hidden,
                    DraftKind::Checkbox => VaultFieldKind::Boolean,
                    _ => VaultFieldKind::Text,
                };
                if self.kinds_taken {
                    VaultCustomField::of_kind(name, value, kind)
                } else {
                    // An older agent reads only `hidden`.
                    let hidden = Some(kind == VaultFieldKind::Hidden);
                    VaultCustomField { name, value, hidden, kind: None }
                }
            })
            .collect()
    }

    /// The fields of the item the user removed, by name.
    pub(crate) fn removed(&self) -> Vec<String> {
        self.removed.clone()
    }

    /// The order an edit sends: the names of the item's fields once the edit is made, as
    /// the form shows them. `None` for a new item, when the agent would make that order
    /// itself, and when the agent would refuse it, which [`Self::problems`] names.
    pub(crate) fn order(&self) -> Option<Vec<String>> {
        match self.arranged() {
            Arranged::Moved(order) => Some(order),
            Arranged::AsTheAgentWould | Arranged::Misfit { .. } => None,
        }
    }

    /// How the fields shown stand to the order the agent makes on its own.
    fn arranged(&self) -> Arranged {
        let Some(listed) = self.listed.as_ref() else {
            return Arranged::AsTheAgentWould;
        };
        let written = self.written();
        // The fields after the edit as the agent makes them: a removed name takes every
        // field of that name but a linked one, and a written name no field of the item
        // has goes at the end.
        let mut natural: Vec<(&str, bool)> = listed
            .iter()
            .filter(|(name, linked)| *linked || !self.removed.contains(name))
            .map(|(name, linked)| (name.as_str(), *linked))
            .collect();
        for field in &written {
            if !natural.iter().any(|(name, linked)| !linked && *name == field.name) {
                natural.push((&field.name, false));
            }
        }
        let natural: Vec<&str> = natural.into_iter().map(|(name, _)| name).collect();
        let shown: Vec<&str> = self
            .drafts
            .iter()
            .filter(|field| {
                if field.existing {
                    // A field that shares a removed name goes with it.
                    let linked = field.kind == DraftKind::ReadOnly(VaultFieldKind::Linked);
                    linked || !self.removed.contains(&field.name)
                } else {
                    !field.name.trim().is_empty()
                }
            })
            .map(|field| if field.existing { field.name.as_str() } else { field.name.trim() })
            .collect();
        if shown == natural {
            return Arranged::AsTheAgentWould;
        }
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let mut sorted_shown = shown.clone();
        let mut sorted_natural = natural.clone();
        sorted_shown.sort_unstable();
        sorted_natural.sort_unstable();
        if sorted_shown == sorted_natural {
            Arranged::Moved(owned(&shown))
        } else {
            // Not the same fields: the agent would refuse the order.
            Arranged::Misfit { natural: owned(&natural), shown: owned(&shown) }
        }
    }

    /// One field as the window shows it, at `index`.
    fn view(&self, index: usize, field: &CustomDraft, waiting: bool) -> CustomFieldView {
        let choice = |label: &str, selected: bool| ChoiceView {
            label: label.to_owned(),
            explanation: String::new(),
            selected,
            enabled: !waiting,
        };
        let checkbox = field.kind == DraftKind::Checkbox;
        CustomFieldView {
            name: field.name.clone(),
            value: field.value.shown(),
            placeholder: match field.kind {
                // Short enough for the row at the window's narrowest, as the secrets'.
                DraftKind::ReadOnly(VaultFieldKind::Linked) => tr!("Linked field").to_owned(),
                DraftKind::ReadOnly(_) => tr!("Web vault only").to_owned(),
                _ if !field.existing => tr!("Value").to_owned(),
                _ if field.filled => tr!("Unchanged").to_owned(),
                _ => tr!("Not set").to_owned(),
            },
            existing: field.existing,
            hidden: field.kind == DraftKind::Hidden,
            kind_label: if field.existing { field.kind.label().to_owned() } else { String::new() },
            kinds: if field.existing {
                Vec::new()
            } else {
                self.offered_kinds()
                    .iter()
                    .map(|kind| choice(kind.label(), *kind == field.kind))
                    .collect()
            },
            checkbox,
            states: if checkbox {
                field
                    .states()
                    .iter()
                    .map(|(state, label)| choice(label, *state == field.checked))
                    .collect()
            } else {
                Vec::new()
            },
            read_only: matches!(field.kind, DraftKind::ReadOnly(_)),
            movable: self.movable(),
            can_move_up: self.movable()
                && index.checked_sub(1).is_some_and(|above| self.swappable(index, above)),
            can_move_down: self.movable() && self.swappable(index, index + 1),
            moved: match self.last_move {
                Some((to, _)) if to == index => self.moves,
                _ => 0,
            },
            moved_down: self.last_move.is_some_and(|(_, down)| down),
        }
    }

    /// The fields as the window shows them; nothing can be chosen while `waiting`.
    pub(crate) fn views(&self, waiting: bool) -> Vec<CustomFieldView> {
        self.drafts
            .iter()
            .enumerate()
            .map(|(index, field)| self.view(index, field, waiting))
            .collect()
    }
}

#[cfg(test)]
mod tests;
