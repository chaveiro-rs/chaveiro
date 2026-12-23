// SPDX-License-Identifier: GPL-3.0-or-later

//! The collections of an account's organizations: `vault-collections` lists the ones this
//! member may add items to, and a new item of an organization names some of them.

use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultCollection};

use super::commands::{logged_out, open_vault, unlock};
use super::items::Refusal;
use super::{CollectionListing, VaultState};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};

/// Where a new item of an organization goes, as a client named it and the vault knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Place {
    pub(super) organization_id: String,
    pub(super) organization: String,
    pub(super) collection_ids: Vec<String>,
    /// The collections' names, in the order of `collection_ids`.
    pub(super) collections: Vec<String>,
}

impl Place {
    /// What the dialog names for the new item `item`.
    pub(super) fn subject(&self, item: String) -> prompt::Subject {
        prompt::Subject::NewOrganizationItem {
            item,
            organization: self.organization.clone(),
            collections: self.collections.clone(),
        }
    }
}

/// Answers `vault-collections`: the collections this member may add items to. A locked vault
/// is unlocked first when `prompt` allows a dialog, as for a list of items.
pub(crate) fn list(
    state: &DaemonState,
    caller: &Caller<'_>,
    prompt: bool,
) -> Result<Vec<VaultCollection>, ControlError> {
    let vault = open_vault(state, caller)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "list its collections")),
        VaultState::Locked { .. } if !prompt => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to list its collections without \
                     asking | received: locked",
                    vault.source
                ),
            ));
        }
        VaultState::Locked { .. } => {
            unlock(state, caller)?;
        }
        VaultState::Unlocked { .. } => {}
    }
    let listed = vault
        .service
        .collections()
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    Ok(listed
        .into_iter()
        .filter(|collection| collection.writable)
        .map(|collection| VaultCollection {
            id: collection.id,
            name: collection.name,
            organization_id: collection.organization_id,
            organization: collection.organization,
        })
        .collect())
}

/// The collections `asked` of the organization `organization` in `vault`, each given by id
/// or by name.
///
/// # Errors
/// The refusal, before any dialog: a KeePass database, a name or id nothing has, a name
/// that several have, or a collection this member may not add to.
pub(super) fn resolve(
    vault: &OpenVault,
    organization: &str,
    asked: &[String],
) -> Result<Place, Refusal> {
    if vault.kind == chaveiro_proto::VaultKind::Keepass {
        return Err(Refusal::new(
            "not-a-server-account",
            format!(
                "(vault add --organization): expected a Bitwarden account | received: vault \
                 {:?}, a KeePass database, which has no organizations",
                vault.source
            ),
        ));
    }
    let listed = vault
        .service
        .collections()
        .map_err(|error| Refusal::new("unavailable", error.to_string()))?;
    choose(&listed, organization, asked)
}

/// [`resolve`] among the collections `listed`.
fn choose(
    listed: &[CollectionListing],
    organization: &str,
    asked: &[String],
) -> Result<Place, Refusal> {
    let mut organizations: Vec<(&str, &str)> = listed
        .iter()
        .map(|collection| (collection.organization_id.as_str(), collection.organization.as_str()))
        .collect();
    organizations.sort_unstable();
    organizations.dedup();
    let (organization_id, organization_name) =
        one_of("organization", organization, &organizations)?;
    if asked.is_empty() {
        return Err(Refusal::new(
            "invalid-collection",
            "(vault add --collection): expected a collection for the organization's item | \
             received: none"
                .to_owned(),
        ));
    }
    let theirs: Vec<&CollectionListing> =
        listed.iter().filter(|collection| collection.organization_id == organization_id).collect();
    let named: Vec<(&str, &str)> = theirs
        .iter()
        .map(|collection| (collection.id.as_str(), collection.name.as_str()))
        .collect();
    let mut place = Place {
        organization_id: organization_id.to_owned(),
        organization: organization_name.to_owned(),
        collection_ids: Vec::new(),
        collections: Vec::new(),
    };
    for given in asked {
        let (id, name) = one_of("collection", given, &named)?;
        if !theirs.iter().any(|collection| collection.id == id && collection.writable) {
            return Err(Refusal::new(
                "read-only-collection",
                format!(
                    "(collection {given:?}): expected a collection you may add items to | \
                     received: one you may only read, or the server did not say"
                ),
            ));
        }
        if !place.collection_ids.iter().any(|chosen| chosen == id) {
            place.collection_ids.push(id.to_owned());
            place.collections.push(name.to_owned());
        }
    }
    Ok(place)
}

/// The `(id, name)` of `known` that `given` names: by id, else by the one name it has.
fn one_of<'a>(
    what: &'static str,
    given: &str,
    known: &[(&'a str, &'a str)],
) -> Result<(&'a str, &'a str), Refusal> {
    if let Some(&found) = known.iter().find(|(id, _)| *id == given) {
        return Ok(found);
    }
    let named: Vec<(&str, &str)> =
        known.iter().copied().filter(|(_, name)| *name == given).collect();
    match named[..] {
        [found] => Ok(found),
        [] => {
            let names: Vec<String> = known
                .iter()
                .filter(|(_, name)| !name.is_empty())
                .map(|(_, name)| format!("{name:?}"))
                .collect();
            Err(Refusal::new(
                if what == "organization" { "invalid-organization" } else { "invalid-collection" },
                format!(
                    "({what} {given:?}): expected one of the account's {what}s, {} | received: \
                     a name or id none has",
                    if names.is_empty() { "none so far".to_owned() } else { names.join(" | ") }
                ),
            ))
        }
        _ => {
            let candidates: Vec<String> =
                named.iter().map(|(id, name)| format!("{name:?} ({id})")).collect();
            Err(Refusal::new(
                if what == "organization" {
                    "ambiguous-organization"
                } else {
                    "ambiguous-collection"
                },
                format!(
                    "({what} {given:?}): expected a name that one {what} has | received: {} \
                     with it; give the id of one: {}",
                    named.len(),
                    candidates.join(", ")
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(
        id: &str,
        name: &str,
        organization: (&str, &str),
        writable: bool,
    ) -> CollectionListing {
        CollectionListing {
            id: id.into(),
            name: name.into(),
            organization_id: organization.0.into(),
            organization: organization.1.into(),
            writable,
        }
    }

    const ACME: (&str, &str) = ("org-1", "Acme");
    const OTHER_ACME: (&str, &str) = ("org-2", "Twin");
    const TWIN: (&str, &str) = ("org-3", "Twin");

    fn listed() -> Vec<CollectionListing> {
        vec![
            listing("col-1", "Shared", ACME, true),
            listing("col-2", "Ops", ACME, true),
            listing("col-3", "Seen", ACME, false),
            listing("col-4", "Ops", ACME, false),
            listing("col-5", "Shared", OTHER_ACME, true),
            listing("col-6", "Shared", TWIN, true),
        ]
    }

    #[test]
    fn collections_are_chosen_by_name_or_id_once_each() {
        let asked = ["Shared".to_owned(), "col-2".to_owned(), "col-1".to_owned()];
        for organization in ["Acme", "org-1"] {
            let place = choose(&listed(), organization, &asked)
                .unwrap_or_else(|refusal| panic!("({organization}): {}", refusal.error.message));
            assert_eq!(place.organization_id, "org-1");
            assert_eq!(place.organization, "Acme");
            assert_eq!(place.collection_ids, ["col-1", "col-2"], "(chosen): expected each once");
            assert_eq!(place.collections, ["Shared", "Ops"]);
        }
    }

    #[test]
    fn what_cannot_be_chosen_is_refused_saying_what_there_is() {
        let cases: [(&str, &[&str], &str, &str); 7] = [
            ("Nobody", &["Shared"], "invalid-organization", "\"Acme\""),
            ("Twin", &["Shared"], "ambiguous-organization", "\"Twin\" (org-2), \"Twin\" (org-3)"),
            ("Acme", &[], "invalid-collection", "received: none"),
            ("Acme", &["Nothing"], "invalid-collection", "\"Shared\""),
            ("Acme", &["col-5"], "invalid-collection", "a name or id none has"),
            ("Acme", &["Ops"], "ambiguous-collection", "\"Ops\" (col-2), \"Ops\" (col-4)"),
            ("Acme", &["Shared", "Seen"], "read-only-collection", "you may only read"),
        ];
        for (organization, asked, reason, words) in cases {
            let asked: Vec<String> = asked.iter().map(|&name| name.to_owned()).collect();
            let Err(refusal) = choose(&listed(), organization, &asked) else {
                panic!("({organization}, {asked:?}): expected a refusal | received: a place")
            };
            assert_eq!(refusal.reason, reason, "({organization}, {asked:?})");
            assert!(
                refusal.error.message.contains(words),
                "({organization}, {asked:?}): expected {words:?} | received: {}",
                refusal.error.message
            );
        }
    }
}
