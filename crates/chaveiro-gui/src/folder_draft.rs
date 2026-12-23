// SPDX-License-Identifier: GPL-3.0-or-later

//! The folder input of the login form and the item form.
//!
//! The folder is typed by name: an account folder as the web vault names it, a KeePass
//! group path such as `Work/Servers`. The input shows only when the agent takes a folder
//! with a write; an older one would save the item where it was. An edit starts from the
//! folder the list names and sends the folder only when it changed, an emptied input
//! taking the item out of its folder.

use chaveiro_i18n::tr;
use chaveiro_proto::VaultItem;

/// The folder as the form holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderDraft {
    /// The agent takes a folder: the input shows.
    offered: bool,
    /// The folder the edited item is in, as the list names it; `None` for a new item.
    original: Option<String>,
    /// What is typed.
    text: String,
}

/// `folder` as compared and sent: without the spaces around it, and without one slash at
/// either end, which a group path does not need.
fn cleaned(folder: &str) -> &str {
    let folder = folder.trim();
    let folder = folder.strip_prefix('/').unwrap_or(folder);
    folder.strip_suffix('/').unwrap_or(folder)
}

impl FolderDraft {
    /// The folder of an edit of `item`: the one the list names, or none.
    #[must_use]
    pub fn listed(item: &VaultItem) -> Self {
        let folder = item.folder.clone().unwrap_or_default();
        Self { offered: false, original: Some(folder.clone()), text: folder }
    }

    /// The same draft, with the input shown when `offered`.
    #[must_use]
    pub fn offering(self, offered: bool) -> Self {
        Self { offered, ..self }
    }

    /// Takes in what is typed.
    pub fn type_text(&mut self, text: String) {
        self.text = text;
    }

    /// The folder a new item goes in; `None` for none, or when the input is not shown.
    #[must_use]
    pub fn created(&self) -> Option<String> {
        let folder = cleaned(&self.text);
        (self.offered && !folder.is_empty()).then(|| folder.to_owned())
    }

    /// The folder an edit moves the item to: `Some("")` to take it out of its folder,
    /// `None` when it stays where it is.
    #[must_use]
    pub fn changed(&self) -> Option<String> {
        let original = self.original.as_deref()?;
        let folder = cleaned(&self.text);
        (self.offered && folder != cleaned(original)).then(|| folder.to_owned())
    }

    /// The input shows.
    #[must_use]
    pub const fn shown(&self) -> bool {
        self.offered
    }

    /// What the input holds.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// What the empty input says.
    #[must_use]
    pub fn placeholder(&self) -> &'static str {
        match self.original {
            Some(_) => tr!("No folder"),
            None => tr!("Optional, such as Work/Servers"),
        }
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::VaultItemType;

    use super::*;

    fn item_in(folder: Option<&str>) -> VaultItem {
        VaultItem {
            id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: None,
            uris: Vec::new(),
            favorite: false,
            folder: folder.map(str::to_owned),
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

    #[test]
    fn a_new_item_takes_the_typed_folder_without_the_slashes_around_it() {
        let mut draft = FolderDraft::default().offering(true);
        assert_eq!(draft.created(), None, "(nothing typed): expected no folder");
        draft.type_text(" /Work/Servers/ ".into());
        assert_eq!(draft.created().as_deref(), Some("Work/Servers"));
        assert_eq!(draft.changed(), None, "(new item): expected no change of folder");
    }

    #[test]
    fn an_edit_sends_the_folder_only_when_it_changed_and_an_empty_one_takes_it_out() {
        let mut draft = FolderDraft::listed(&item_in(Some("Work"))).offering(true);
        assert_eq!(draft.text(), "Work");
        assert_eq!(draft.changed(), None, "(untouched): expected no change");
        draft.type_text("Work/".into());
        assert_eq!(draft.changed(), None, "(same folder, a slash more): expected no change");
        draft.type_text("Home".into());
        assert_eq!(draft.changed().as_deref(), Some("Home"));
        draft.type_text(String::new());
        assert_eq!(draft.changed().as_deref(), Some(""), "(emptied): expected no folder");

        let mut rootless = FolderDraft::listed(&item_in(None)).offering(true);
        assert_eq!(rootless.changed(), None);
        rootless.type_text("Bank".into());
        assert_eq!(rootless.changed().as_deref(), Some("Bank"));
    }

    #[test]
    fn an_agent_that_takes_no_folder_hides_the_input_and_gets_none() {
        let mut draft = FolderDraft::listed(&item_in(Some("Work")));
        draft.type_text("Home".into());
        assert!(!draft.shown());
        assert_eq!((draft.created(), draft.changed()), (None, None));
    }
}
