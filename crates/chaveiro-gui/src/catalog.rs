// SPDX-License-Identifier: GPL-3.0-or-later

//! The vault's items as the window lists them, and the search over them.
//!
//! The items arrive once from `vault-items` and are searched here, keystroke by keystroke:
//! asking the daemon each time would make typing wait on a round trip. Every item gets a
//! lowercase haystack when it arrives, so a search over thousands of items is a pass of
//! substring tests and nothing else.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use chaveiro_proto::VaultItem;

/// One listed item and what search reads of it.
#[derive(Debug, Clone)]
struct CatalogEntry {
    item: VaultItem,
    /// The name, lowercase: the sort key and the first thing a search looks at.
    name_key: String,
    /// Name, subtitle and URIs, lowercase, one per line.
    haystack: String,
}

impl CatalogEntry {
    fn new(item: VaultItem) -> Self {
        let name_key = item.name.to_lowercase();
        let mut haystack = name_key.clone();
        for text in item.subtitle.iter().chain(&item.uris) {
            haystack.push('\n');
            haystack.push_str(&text.to_lowercase());
        }
        Self { item, name_key, haystack }
    }
}

/// The items of the vault in the order the window lists them: favorites first, then by
/// name in any case, then by id so that equal names keep one order. Items whose name did
/// not decrypt come last in their group.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: Vec<CatalogEntry>,
    /// The listing index of each item, by id. The window asks for the selected item on
    /// every refresh, and a scan of thousands of ids each time showed in the profile.
    positions: HashMap<String, usize>,
    /// The folder names, sorted in any case. Read on every refresh, so computed once here.
    folders: Vec<String>,
    /// Whether some item is in no folder.
    unfiled: bool,
}

fn listing_order(one: &CatalogEntry, other: &CatalogEntry) -> Ordering {
    (!one.item.favorite, one.name_key.is_empty(), &one.name_key, &one.item.id).cmp(&(
        !other.item.favorite,
        other.name_key.is_empty(),
        &other.name_key,
        &other.item.id,
    ))
}

/// The distinct folder names of `entries`, sorted in any case, then by exact spelling.
///
/// The names are deduplicated before they are folded to lowercase: a vault has thousands of
/// items and a handful of folders, so the fold runs once per folder, not per comparison.
fn folder_names(entries: &[CatalogEntry]) -> Vec<String> {
    let mut names: Vec<&str> =
        entries.iter().filter_map(|entry| entry.item.folder.as_deref()).collect();
    names.sort_unstable();
    names.dedup();
    let mut names: Vec<String> = names.into_iter().map(str::to_owned).collect();
    names.sort_by_cached_key(|name| (name.to_lowercase(), name.clone()));
    names
}

/// Which items a search looks at, by folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FolderFilter {
    /// Every item.
    #[default]
    All,
    /// The items in the folder of this name.
    Named(String),
    /// The items in no folder.
    Unfiled,
}

impl FolderFilter {
    fn admits(&self, item: &VaultItem) -> bool {
        match self {
            Self::All => true,
            Self::Named(name) => item.folder.as_deref() == Some(name.as_str()),
            Self::Unfiled => item.folder.is_none(),
        }
    }
}

impl Catalog {
    /// Lists `items`.
    #[must_use]
    pub fn new(items: Vec<VaultItem>) -> Self {
        let mut entries: Vec<CatalogEntry> = items.into_iter().map(CatalogEntry::new).collect();
        entries.sort_by(listing_order);
        let mut positions = HashMap::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            // Ids are unique; were one repeated, the first would stay the one found.
            positions.entry(entry.item.id.clone()).or_insert(index);
        }
        let folders = folder_names(&entries);
        let unfiled = entries.iter().any(|entry| entry.item.folder.is_none());
        Self { entries, positions, folders, unfiled }
    }

    /// Lists `items` in place of the ones held and says whether the list changed. The
    /// same items, in whatever order they arrive, leave it as it is.
    pub fn relist(&mut self, items: Vec<VaultItem>) -> bool {
        let next = Self::new(items);
        if next.items().eq(self.items()) {
            return false;
        }
        *self = next;
        true
    }

    /// How many items there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The item at `index` of the listing order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&VaultItem> {
        self.entries.get(index).map(|entry| &entry.item)
    }

    /// Every item, in listing order.
    pub fn items(&self) -> impl ExactSizeIterator<Item = &VaultItem> {
        self.entries.iter().map(|entry| &entry.item)
    }

    /// The listing index of the item with `id`.
    #[must_use]
    pub fn position_of(&self, id: &str) -> Option<usize> {
        self.positions.get(id).copied()
    }

    /// The names of the folders that hold an item, sorted in any case, and whether some
    /// item is in no folder.
    #[must_use]
    pub fn folders(&self) -> (&[String], bool) {
        (&self.folders, self.unfiled)
    }

    /// The listing indices of the items in `folder` that match `query`, in the order to
    /// show them.
    ///
    /// Each word of the query has to appear in the item's name, subtitle or one of its
    /// URIs, in any case. Items whose name begins with the whole query come first, since
    /// that is usually the one being typed; within each group the listing order holds.
    /// An empty query matches everything.
    #[must_use]
    pub fn search(&self, query: &str, folder: &FolderFilter) -> Vec<usize> {
        self.search_with(query, folder, &HashSet::new())
    }

    /// As [`Catalog::search`], with the items of `found` among the matches too: the ones
    /// the agent found by their notes and fields.
    #[must_use]
    pub fn search_with(
        &self,
        query: &str,
        folder: &FolderFilter,
        found: &HashSet<String>,
    ) -> Vec<usize> {
        let query = query.trim().to_lowercase();
        let in_folder =
            self.entries.iter().enumerate().filter(|(_, entry)| folder.admits(&entry.item));
        if query.is_empty() {
            return in_folder.map(|(index, _)| index).collect();
        }
        let words: Vec<&str> = query.split_whitespace().collect();
        let mut leading = Vec::new();
        let mut others = Vec::new();
        for (index, entry) in in_folder {
            if !words.iter().all(|word| entry.haystack.contains(word))
                && !found.contains(&entry.item.id)
            {
                continue;
            }
            if entry.name_key.starts_with(&query) {
                leading.push(index);
            } else {
                others.push(index);
            }
        }
        leading.extend(others);
        leading
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::VaultItemType;

    use super::*;

    fn item(id: &str, name: &str, subtitle: Option<&str>, uris: &[&str]) -> VaultItem {
        VaultItem {
            id: id.into(),
            name: name.into(),
            item_type: VaultItemType::Login,
            subtitle: subtitle.map(str::to_owned),
            uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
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

    fn sample() -> Catalog {
        Catalog::new(vec![
            item("4", "gitlab", Some("ana@work.example"), &["https://gitlab.example"]),
            item("1", "GitHub", Some("ana"), &["https://github.com"]),
            item("3", "", None, &[]),
            item("2", "Bank", Some("Ana Souza"), &[]),
            item("5", "Digital Ocean", Some("ops"), &["https://cloud.digitalocean.com"]),
        ])
    }

    fn names(catalog: &Catalog, indices: &[usize]) -> Vec<String> {
        indices
            .iter()
            .filter_map(|index| catalog.get(*index))
            .map(|item| item.name.clone())
            .collect()
    }

    /// The names of the items anywhere that match `query`, in the order shown.
    fn find(catalog: &Catalog, query: &str) -> Vec<String> {
        names(catalog, &catalog.search(query, &FolderFilter::All))
    }

    #[test]
    fn relisting_the_same_items_changes_nothing_and_a_changed_item_does() {
        let mut catalog = sample();
        let mut items: Vec<VaultItem> = catalog.items().cloned().collect();
        items.reverse();
        assert!(!catalog.relist(items.clone()), "(same items, other order): expected no change");
        items[0].name = "Renamed".to_owned();
        assert!(catalog.relist(items), "(one item renamed): expected a change");
        assert_eq!(find(&catalog, "renamed"), ["Renamed"]);
        assert!(catalog.relist(Vec::new()), "(no items left): expected a change");
        assert!(catalog.is_empty(), "(no items left): expected none | received: {}", catalog.len());
    }

    fn filed(mut item: VaultItem, folder: Option<&str>, favorite: bool) -> VaultItem {
        item.folder = folder.map(str::to_owned);
        item.favorite = favorite;
        item
    }

    #[test]
    fn items_are_listed_by_name_in_any_case_with_unreadable_ones_last() {
        let catalog = sample();
        assert_eq!(find(&catalog, ""), ["Bank", "Digital Ocean", "GitHub", "gitlab", ""]);
        assert_eq!(catalog.len(), 5);
        assert!(!catalog.is_empty());
        assert_eq!(catalog.items().count(), 5);
    }

    #[test]
    fn favorites_come_first_and_a_search_keeps_them_first_in_each_group() {
        let catalog = Catalog::new(vec![
            item("1", "Bank", None, &[]),
            filed(item("2", "Mail", None, &[]), None, true),
            item("3", "Git", None, &[]),
            filed(item("4", "Gitea", None, &[]), None, true),
        ]);
        assert_eq!(find(&catalog, ""), ["Gitea", "Mail", "Bank", "Git"]);
        assert_eq!(find(&catalog, "git"), ["Gitea", "Git"]);
    }

    #[test]
    fn a_folder_filter_narrows_the_list_and_the_search() {
        let catalog = Catalog::new(vec![
            filed(item("1", "Bank", None, &[]), Some("money"), false),
            filed(item("2", "Broker", None, &[]), Some("money"), false),
            filed(item("3", "GitHub", None, &[]), Some("Work"), false),
            item("4", "Mail", None, &[]),
        ]);
        assert_eq!(catalog.folders(), (["money".to_owned(), "Work".to_owned()].as_slice(), true));
        let money = FolderFilter::Named("money".into());
        assert_eq!(names(&catalog, &catalog.search("", &money)), ["Bank", "Broker"]);
        assert_eq!(names(&catalog, &catalog.search("bro", &money)), ["Broker"]);
        assert_eq!(names(&catalog, &catalog.search("", &FolderFilter::Unfiled)), ["Mail"]);
        assert!(catalog.search("mail", &money).is_empty());
        assert_eq!(sample().folders(), (Vec::new().as_slice(), true));
    }

    #[test]
    fn folders_are_sorted_in_any_case_and_listed_once_whatever_their_items() {
        let in_folder =
            |id: &str, folder: &str| filed(item(id, id, None, &[]), Some(folder), false);
        let catalog = Catalog::new(vec![
            in_folder("1", "work"),
            in_folder("2", "Bank"),
            in_folder("3", "work"),
            in_folder("4", "Work"),
            in_folder("5", "bank"),
            in_folder("6", "Bank"),
        ]);
        // Equal in any case, they keep their own spelling and stay apart: capitals first.
        assert_eq!(
            catalog.folders(),
            (
                ["Bank".to_owned(), "bank".to_owned(), "Work".to_owned(), "work".to_owned()]
                    .as_slice(),
                false
            ),
            "(folders): expected each spelling once, sorted in any case then by spelling"
        );
    }

    #[test]
    fn the_folders_are_computed_once_and_not_on_every_read() {
        let catalog = Catalog::new(vec![filed(item("1", "Bank", None, &[]), Some("money"), false)]);
        let (first, _) = catalog.folders();
        let (second, _) = catalog.folders();
        assert!(
            std::ptr::eq(first.as_ptr(), second.as_ptr()),
            "(folders read twice): expected the same stored list | received: two different lists"
        );
    }

    #[test]
    fn an_item_is_found_by_id_at_its_listing_index() {
        let catalog = sample();
        for (index, listed) in catalog.items().enumerate() {
            assert_eq!(
                catalog.position_of(&listed.id),
                Some(index),
                "(position of {:?}): expected its listing index",
                listed.id
            );
        }
    }

    #[test]
    fn search_reads_name_subtitle_and_uris_in_any_case() {
        let catalog = sample();
        // Names that start with the query first; "diGITalocean.com" matches inside its URI.
        assert_eq!(find(&catalog, "GIT"), ["GitHub", "gitlab", "Digital Ocean"]);
        assert_eq!(find(&catalog, "work.example"), ["gitlab"]);
        assert_eq!(find(&catalog, "digitalocean.com"), ["Digital Ocean"]);
        assert_eq!(find(&catalog, "souza"), ["Bank"]);
        assert!(find(&catalog, "nothing like it").is_empty());
    }

    #[test]
    fn every_word_has_to_match_somewhere() {
        let catalog = sample();
        assert_eq!(find(&catalog, "ana gitlab"), ["gitlab"]);
        assert_eq!(find(&catalog, "  ana   hub "), ["GitHub"]);
    }

    #[test]
    fn names_that_begin_with_the_query_come_first() {
        let catalog = sample();
        // "Digital Ocean" contains "git" but does not begin with it.
        assert_eq!(find(&catalog, "gi"), ["GitHub", "gitlab", "Digital Ocean"]);
    }

    #[test]
    fn equal_names_keep_their_order_by_id() {
        let catalog = Catalog::new(vec![
            item("b", "Mail", Some("second"), &[]),
            item("a", "mail", Some("first"), &[]),
        ]);
        let order: Vec<&str> = catalog.items().map(|item| item.id.as_str()).collect();
        assert_eq!(order, ["a", "b"]);
        assert_eq!(catalog.position_of("b"), Some(1));
        assert_eq!(catalog.position_of("zzz"), None);
    }

    #[test]
    fn an_empty_catalog_finds_nothing() {
        let catalog = Catalog::default();
        assert!(catalog.is_empty());
        assert!(find(&catalog, "").is_empty());
        assert!(catalog.get(0).is_none());
    }
}
