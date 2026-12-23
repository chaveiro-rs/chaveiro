// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the new item form saves: in the user's own vault, or in collections of one of the
//! account's organizations.

use chaveiro_proto::VaultCollection;

/// One collection the form offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceChoice {
    /// The organization and the collection, by name.
    pub label: String,
    /// The new item goes in it.
    pub chosen: bool,
}

/// The collections a new item may go in and those checked, which are of one organization:
/// an item belongs to one. None checked is the user's own vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PlaceDraft {
    /// By organization name, then by collection name.
    offered: Vec<VaultCollection>,
    /// The ids of the collections checked.
    chosen: Vec<String>,
}

impl PlaceDraft {
    /// Offers `collections`; a checked one that is still offered stays checked.
    pub(crate) fn offer(&mut self, mut collections: Vec<VaultCollection>) {
        collections.sort_by(|a, b| {
            (&a.organization, &a.organization_id, &a.name, &a.id).cmp(&(
                &b.organization,
                &b.organization_id,
                &b.name,
                &b.id,
            ))
        });
        self.chosen.retain(|id| collections.iter().any(|collection| collection.id == *id));
        self.offered = collections;
    }

    /// Checks or unchecks the collection on row `index`. Checking one of another
    /// organization unchecks the rest.
    pub(crate) fn choose(&mut self, index: usize, on: bool) {
        let Some(picked) = self.offered.get(index) else { return };
        self.chosen.retain(|id| {
            *id != picked.id
                && self
                    .offered
                    .iter()
                    .any(|other| other.id == *id && other.organization_id == picked.organization_id)
        });
        if on {
            self.chosen.push(picked.id.clone());
        }
    }

    pub(crate) fn rows(&self) -> Vec<PlaceChoice> {
        self.offered
            .iter()
            .map(|collection| PlaceChoice {
                label: format!("{} / {}", collection.organization, collection.name),
                chosen: self.chosen.contains(&collection.id),
            })
            .collect()
    }

    /// The organization's id and the checked collections' ids, in the order listed; `None`
    /// for the user's own vault.
    pub(crate) fn asked(&self) -> Option<(String, Vec<String>)> {
        let mut checked = self
            .offered
            .iter()
            .filter(|collection| self.chosen.contains(&collection.id))
            .peekable();
        let organization = checked.peek()?.organization_id.clone();
        Some((organization, checked.map(|collection| collection.id.clone()).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collection(id: &str, name: &str, organization: &str) -> VaultCollection {
        VaultCollection {
            id: id.into(),
            name: name.into(),
            organization_id: format!("id of {organization}"),
            organization: organization.into(),
        }
    }

    fn offered() -> PlaceDraft {
        let mut place = PlaceDraft::default();
        place.offer(vec![
            collection("z", "Shared", "Zeta"),
            collection("b", "Shared", "Acme"),
            collection("a", "Ops", "Acme"),
        ]);
        place
    }

    fn labels(place: &PlaceDraft) -> Vec<(String, bool)> {
        place.rows().into_iter().map(|row| (row.label, row.chosen)).collect()
    }

    #[test]
    fn the_collections_of_one_organization_are_checked_at_a_time() {
        let mut place = offered();
        assert_eq!(place.asked(), None, "(nothing checked): expected the user's own vault");

        place.choose(1, true);
        place.choose(0, true);
        assert_eq!(place.asked(), Some(("id of Acme".into(), vec!["a".into(), "b".into()])));

        place.choose(2, true);
        assert_eq!(place.asked(), Some(("id of Zeta".into(), vec!["z".into()])));
        assert_eq!(
            labels(&place),
            [
                ("Acme / Ops".to_owned(), false),
                ("Acme / Shared".to_owned(), false),
                ("Zeta / Shared".to_owned(), true),
            ]
        );

        place.choose(2, false);
        place.choose(9, true);
        assert_eq!(place.asked(), None);
    }

    #[test]
    fn a_new_offer_keeps_what_is_still_offered() {
        let mut place = offered();
        place.choose(0, true);
        place.choose(1, true);

        place.offer(vec![collection("b", "Shared", "Acme")]);

        assert_eq!(place.asked(), Some(("id of Acme".into(), vec!["b".into()])));
    }
}
