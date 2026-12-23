// SPDX-License-Identifier: GPL-3.0-or-later

//! What the login form and the item form share: the name, the favorite mark, the folder and
//! the custom fields, what an edit started from, and where its save stands.
//!
//! Secrets typed into either form are held in [`Zeroizing`] buffers and wiped when the
//! form goes.

use chaveiro_i18n::tr;
use chaveiro_proto::{SecretText, VaultItem};
use zeroize::Zeroizing;

use crate::custom_fields::CustomFields;
use crate::folder_draft::FolderDraft;
use crate::place_draft::PlaceDraft;
use crate::view::Tone;
use crate::worker::ItemWrite;

/// A secret as a form holds it; the item form holds every value the list does not carry
/// this way too.
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) enum Secret {
    /// Nothing typed: an edit keeps the item's value, a new item has none.
    #[default]
    Unchanged,
    /// Typed or generated.
    Typed(Zeroizing<String>),
    /// The item's value is to go.
    Cleared,
}

impl Secret {
    /// What the input shows: only what was typed here.
    pub(crate) fn shown(&self) -> Zeroizing<String> {
        match self {
            Self::Typed(text) => text.clone(),
            Self::Unchanged | Self::Cleared => Zeroizing::new(String::new()),
        }
    }

    /// The value a new item gets.
    pub(crate) fn created(&self) -> Option<SecretText> {
        match self {
            Self::Typed(text) if !text.is_empty() => {
                Some(SecretText::new(text.as_str().to_owned()))
            }
            _ => None,
        }
    }

    /// The value an edit sends: none to keep, an empty one to clear.
    pub(crate) fn changed(&self) -> Option<SecretText> {
        match self {
            Self::Unchanged => None,
            Self::Typed(text) => Some(SecretText::new(text.as_str().to_owned())),
            Self::Cleared => Some(SecretText::new(String::new())),
        }
    }
}

/// Where a form stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// The user is editing.
    Editing,
    /// Saved; the agent's dialog is up, and the form waits as long as it does.
    Waiting { write: u64 },
    /// The last Save did not save, for this reason, or was withdrawn; the draft is kept.
    Outcome { tone: Tone, text: String },
}

/// What an edit started from, as far as both forms read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub(crate) item_id: String,
    pub(crate) name: String,
    pub(crate) favorite: bool,
    /// The fields that hold a value, as `vault-items` names them; `None` from an agent
    /// that does not say.
    pub(crate) filled: Option<Vec<String>>,
}

/// What the agent lets a form offer.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FormOffers {
    /// A checkbox for a new custom field: the agent takes a kind for a written field. An
    /// older agent would write a checkbox as text.
    pub(crate) kinds: bool,
    /// Moving the custom fields of an edit: the agent takes a new order of them.
    pub(crate) order: bool,
    /// The folder input: the agent takes a folder.
    pub(crate) folders: bool,
}

/// The part of a form that does not depend on the item's type.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct FormShell {
    /// `None` for a new item.
    pub(crate) original: Option<Listed>,
    pub(crate) name: String,
    /// The name was typed in: an empty one is then a problem worth showing.
    name_touched: bool,
    pub(crate) favorite: bool,
    pub(crate) folder: FolderDraft,
    /// The collections a new item may go in; none offered for an edit.
    pub(crate) place: PlaceDraft,
    pub(crate) custom: CustomFields,
    phase: Phase,
}

/// The item, the name and where the save stands; no typed value.
impl std::fmt::Debug for FormShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FormShell")
            .field("item", &self.item_id())
            .field("name", &self.name)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl FormShell {
    /// The shell of an empty form.
    pub(crate) fn new() -> Self {
        Self {
            original: None,
            name: String::new(),
            name_touched: false,
            favorite: false,
            folder: FolderDraft::default(),
            place: PlaceDraft::default(),
            custom: CustomFields::default(),
            phase: Phase::Editing,
        }
    }

    /// The shell of an edit of `item`, filled with what the list says of it.
    pub(crate) fn listed(item: &VaultItem) -> Self {
        Self {
            original: Some(Listed {
                item_id: item.id.clone(),
                name: item.name.clone(),
                favorite: item.favorite,
                filled: item.filled_fields.clone(),
            }),
            name: item.name.clone(),
            name_touched: true,
            favorite: item.favorite,
            folder: FolderDraft::listed(item),
            custom: CustomFields::listed(item),
            ..Self::new()
        }
    }

    /// Offers what `offers` says.
    pub(crate) fn offer(&mut self, offers: FormOffers) {
        self.custom =
            std::mem::take(&mut self.custom).taking_kinds(offers.kinds).taking_order(offers.order);
        self.folder = std::mem::take(&mut self.folder).offering(offers.folders);
    }

    /// The id of the edited item; `None` for a new one.
    pub(crate) fn item_id(&self) -> Option<&str> {
        self.original.as_ref().map(|original| original.item_id.as_str())
    }

    /// The write whose dialog the form waits for.
    pub(crate) const fn waiting_write(&self) -> Option<u64> {
        match self.phase {
            Phase::Waiting { write } => Some(write),
            _ => None,
        }
    }

    /// Takes a change by the user: `false` while the dialog is up, when nothing changes. A
    /// change ends what the last Save said.
    pub(crate) fn accepts_change(&mut self) -> bool {
        if self.waiting_write().is_some() {
            return false;
        }
        if matches!(self.phase, Phase::Outcome { .. }) {
            self.phase = Phase::Editing;
        }
        true
    }

    /// The name the user typed.
    pub(crate) fn rename(&mut self, name: String) {
        self.name = name;
        self.name_touched = true;
    }

    /// Whether the item holds `field`, as the list says. A list that names no fields says
    /// nothing, and every field may hold a value.
    pub(crate) fn holds(&self, field: &str) -> bool {
        self.original.as_ref().is_some_and(|original| {
            original.filled.as_ref().is_none_or(|filled| filled.iter().any(|held| held == field))
        })
    }

    /// What is wrong with the draft, one line each; `unnamed` says it of a name typed and
    /// left empty.
    pub(crate) fn problems(&self, unnamed: &str) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name_touched && self.name.trim().is_empty() {
            problems.push(unnamed.to_owned());
        }
        problems.extend(self.custom.problems());
        problems
    }

    /// Whether the draft may be written: it has a name and no problem.
    pub(crate) fn savable(&self) -> bool {
        !self.name.trim().is_empty() && self.custom.problems().is_empty()
    }

    /// Starts a save of `what` as write number `write`: what to send, or `None` when there
    /// is nothing to save or a save already waits.
    pub(crate) fn save(&mut self, write: u64, what: Option<ItemWrite>) -> Option<ItemWrite> {
        if self.waiting_write().is_some() {
            return None;
        }
        let what = match self.place.asked() {
            Some((organization, collections)) => what?.placed_in(organization, collections),
            None => what?,
        };
        self.phase = Phase::Waiting { write };
        Some(what)
    }

    /// The agent did not save the draft: `text` says why, in `tone`.
    pub(crate) fn failed(&mut self, tone: Tone, text: String) {
        self.phase = Phase::Outcome { tone, text };
    }

    /// How the last Save ended, when it did not save.
    pub(crate) fn outcome(&self) -> Option<(Tone, String)> {
        match &self.phase {
            Phase::Outcome { tone, text } => Some((*tone, text.clone())),
            _ => None,
        }
    }
}

/// The touched fields of an edit in words: `name, password and PIN`. The names are those
/// of the changes' `touched`, for a login or any other type.
pub(crate) fn changes_words(touched: &[String]) -> String {
    let words: Vec<String> = touched
        .iter()
        .map(|name| match changed_field_words(name) {
            Some(words) => words.to_owned(),
            // A custom field's own name, or one of a type's with no words of its own.
            None => name.replace('_', " "),
        })
        .collect();
    match words.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => tr!("{rest} and {last}", rest = rest.join(", "), last = last),
    }
}

/// A field of the changes' `touched`, in the words of "Save changes to: ...", in the
/// language in use; `None` for a name the window has no words for.
fn changed_field_words(name: &str) -> Option<&'static str> {
    Some(match name {
        "name" => tr!("changed field" => "name"),
        "username" => tr!("changed field" => "user name"),
        "password" => tr!("changed field" => "password"),
        "uri" => tr!("changed field" => "websites"),
        "totp" => tr!("changed field" => "one-time code"),
        "notes" => tr!("changed field" => "notes"),
        "favorite" => tr!("changed field" => "favorite"),
        "folder" => tr!("changed field" => "folder"),
        "cardholder_name" => tr!("changed field" => "cardholder"),
        "brand" => tr!("changed field" => "brand"),
        "number" => tr!("changed field" => "card number"),
        "exp_month" => tr!("changed field" => "expiry month"),
        "exp_year" => tr!("changed field" => "expiry year"),
        "code" => tr!("changed field" => "security code"),
        "title" => tr!("changed field" => "title"),
        "first_name" => tr!("changed field" => "first name"),
        "middle_name" => tr!("changed field" => "middle name"),
        "last_name" => tr!("changed field" => "last name"),
        "company" => tr!("changed field" => "company"),
        "email" => tr!("changed field" => "email"),
        "phone" => tr!("changed field" => "phone"),
        "ssn" => tr!("changed field" => "social security number"),
        "passport_number" => tr!("changed field" => "passport number"),
        "license_number" => tr!("changed field" => "license number"),
        "address1" => tr!("changed field" => "address line 1"),
        "address2" => tr!("changed field" => "address line 2"),
        "address3" => tr!("changed field" => "address line 3"),
        "city" => tr!("changed field" => "city"),
        "state" => tr!("changed field" => "state"),
        "postal_code" => tr!("changed field" => "postal code"),
        "country" => tr!("changed field" => "country"),
        "field_order" => tr!("changed field" => "custom field order"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delete_item() -> ItemWrite {
        ItemWrite::Trash { item_id: "item-1".to_owned() }
    }

    #[test]
    fn a_change_is_refused_while_a_save_waits_and_ends_what_the_last_one_said() {
        let mut shell = FormShell::new();
        assert_eq!(shell.save(3, None), None, "(nothing to save): expected nothing sent");
        assert!(shell.accepts_change(), "(editing): expected the change taken");
        assert_eq!(shell.save(3, Some(delete_item())), Some(delete_item()));
        assert_eq!(shell.waiting_write(), Some(3));
        assert_eq!(shell.save(4, Some(delete_item())), None, "(save waiting): expected no more");
        assert!(!shell.accepts_change(), "(dialog up): expected the change refused");
        shell.failed(Tone::Neutral, "denied".to_owned());
        assert_eq!(shell.outcome(), Some((Tone::Neutral, "denied".to_owned())));
        assert!(shell.accepts_change(), "(save failed): expected the change taken");
        assert_eq!(shell.outcome(), None, "(changed after a failed save): expected it gone");
    }

    #[test]
    fn an_empty_name_is_a_problem_once_typed_and_never_savable() {
        let mut shell = FormShell::new();
        assert_eq!(shell.problems("unnamed"), Vec::<String>::new(), "(untouched name)");
        assert!(!shell.savable(), "(no name): expected nothing to save");
        shell.rename("  ".to_owned());
        assert_eq!(shell.problems("unnamed"), ["unnamed"]);
        assert!(!shell.savable(), "(blank name): expected nothing to save");
        shell.rename("Bank".to_owned());
        assert_eq!(shell.problems("unnamed"), Vec::<String>::new(), "(named)");
        assert!(shell.savable(), "(named): expected it savable");
    }
}
