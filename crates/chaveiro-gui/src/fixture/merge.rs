// SPDX-License-Identifier: GPL-3.0-or-later

//! The comparison of two items for `vault-merge-preview`, and the checks of a `vault-move`
//! that merges, as the agent makes them: the fixtures of two vaults answer them together
//! (see [`super::several_vaults`]).
//!
//! An item's values come from its listing and its made-up secrets. They stay inside this
//! module: the comparison says where each field is and whether the two values are equal,
//! as the agent's preview does, and nothing else.

use chaveiro_proto::{
    ErrorCode, VaultItemType, VaultMergeField, VaultMergePick, VaultMergePreview,
};

use super::{FixtureDaemon, LOGIN_FIELDS, refusal_for};
use crate::daemon::DaemonError;

/// One item as the comparison reads it: its fields in the order a merge view shows them.
pub(super) struct MergeSide {
    pub(super) id: String,
    pub(super) name: String,
    item_type: VaultItemType,
    /// Each field that holds a value, by the name a pick uses, in the preview's order. Never
    /// sent: only equality is read from it.
    values: Vec<(String, String)>,
}

impl MergeSide {
    fn value(&self, field: &str) -> Option<&str> {
        self.values.iter().find(|(name, _)| name == field).map(|(_, value)| value.as_str())
    }
}

fn failed(reason: &str, message: String) -> DaemonError {
    refusal_for(ErrorCode::Failed, reason, message)
}

impl FixtureDaemon {
    /// Reads the item `asked`, by id or by name, for a comparison.
    pub(super) fn merge_side(&self, asked: &str) -> Result<MergeSide, DaemonError> {
        let state = self.state();
        let lowered = asked.to_lowercase();
        let Some(item) =
            state.items.iter().find(|item| item.id == asked || item.name.to_lowercase() == lowered)
        else {
            return Err(failed(
                "unknown-item",
                format!(
                    "(vault merge {asked:?}): expected an item of the vault | received: none of \
                     that id or name"
                ),
            ));
        };
        let secrets = state.secrets.get(&item.id);
        let secret = |name: &str| secrets.and_then(|held| held.get(name)).cloned();
        let mut values = Vec::new();
        if item.item_type == VaultItemType::Login {
            let standard = [
                ("username", item.subtitle.clone()),
                ("password", secret("password")),
                ("totp", secret("totp")),
            ];
            values.extend(
                standard.into_iter().filter_map(|(name, value)| Some((name.to_owned(), value?))),
            );
        }
        values.extend(secret("notes").map(|notes| ("notes".to_owned(), notes)));
        for (number, uri) in item.uris.iter().enumerate() {
            values.push((format!("uri:{}", number + 1), uri.clone()));
        }
        let mut custom: Vec<_> = secrets
            .into_iter()
            .flatten()
            .filter(|(name, _)| !LOGIN_FIELDS.contains(&name.as_str()))
            .collect();
        custom.sort();
        values.extend(
            custom.into_iter().map(|(name, value)| (format!("field:{name}"), value.clone())),
        );
        Ok(MergeSide {
            id: item.id.clone(),
            name: item.name.clone(),
            item_type: item.item_type,
            values,
        })
    }
}

/// The comparison of `source` with `target`: an item with one of its own kind, for the kinds
/// the agent merges. The fixture compares the fields it holds for every kind: the notes, the
/// addresses and the custom fields, and a login's own.
pub(super) fn compare(
    source: &MergeSide,
    target: &MergeSide,
) -> Result<VaultMergePreview, DaemonError> {
    let mergeable = matches!(
        source.item_type,
        VaultItemType::Login
            | VaultItemType::SecureNote
            | VaultItemType::Card
            | VaultItemType::Identity
            | VaultItemType::SshKey
    );
    if !mergeable || source.item_type != target.item_type {
        return Err(failed(
            "not-mergeable",
            format!(
                "(vault merge {:?}): expected two items of one kind that merge | received: \
                 {:?} into {:?}",
                source.name, source.item_type, target.item_type
            ),
        ));
    }
    let mut fields = Vec::new();
    for name in ["username", "password", "totp", "notes"] {
        if let Some(field) = field_of(name, source, target) {
            fields.push(field);
        }
    }
    // The target's addresses in its order, then the moved item's that it lacks.
    let uris_of = |side: &MergeSide| -> Vec<String> {
        side.values
            .iter()
            .filter(|(name, _)| name.starts_with("uri:"))
            .map(|(_, uri)| uri.clone())
            .collect()
    };
    let (target_uris, source_uris) = (uris_of(target), uris_of(source));
    let lacking = source_uris.iter().filter(|uri| !target_uris.contains(uri));
    // `in_source` and `in_target` of each address, in the order the rows go.
    let held_by = target_uris
        .iter()
        .map(|uri| (source_uris.contains(uri), true))
        .chain(lacking.map(|_| (true, false)));
    for (index, (in_source, in_target)) in held_by.enumerate() {
        fields.push(VaultMergeField {
            field: format!("uri:{}", index + 1),
            in_source,
            in_target,
            same: in_source && in_target,
        });
    }
    let mut custom: Vec<&str> = source
        .values
        .iter()
        .chain(&target.values)
        .filter(|(name, _)| name.starts_with("field:"))
        .map(|(name, _)| name.as_str())
        .collect();
    custom.sort_unstable();
    custom.dedup();
    fields.extend(custom.into_iter().filter_map(|name| field_of(name, source, target)));
    Ok(VaultMergePreview {
        item: source.name.clone(),
        into: target.name.clone(),
        into_id: target.id.clone(),
        fields,
    })
}

/// The field `name` of the two items, when either holds it.
fn field_of(name: &str, source: &MergeSide, target: &MergeSide) -> Option<VaultMergeField> {
    let (ours, theirs) = (source.value(name), target.value(name));
    (ours.is_some() || theirs.is_some()).then(|| VaultMergeField {
        field: name.to_owned(),
        in_source: ours.is_some(),
        in_target: theirs.is_some(),
        same: ours.is_some() && ours == theirs,
    })
}

/// Checks `picks` against the comparison as the agent does before it asks: one pick for
/// each field in conflict, none for another field, none twice. The refusal names the fields
/// still to settle, never a value.
pub(super) fn check_picks(
    preview: &VaultMergePreview,
    picks: &[VaultMergePick],
) -> Result<(), DaemonError> {
    let conflicts: Vec<&str> = preview
        .fields
        .iter()
        .filter(|field| field.conflicts())
        .map(|field| field.field.as_str())
        .collect();
    let unsettled: Vec<&str> = conflicts
        .iter()
        .copied()
        .filter(|name| !picks.iter().any(|pick| pick.field == *name))
        .collect();
    let unwanted: Vec<&str> = picks
        .iter()
        .map(|pick| pick.field.as_str())
        .filter(|name| !conflicts.contains(name))
        .collect();
    let twice = picks
        .iter()
        .enumerate()
        .any(|(index, pick)| picks.iter().take(index).any(|before| before.field == pick.field));
    if unsettled.is_empty() && unwanted.is_empty() && !twice {
        return Ok(());
    }
    Err(failed(
        "invalid-pick",
        format!(
            "(vault move {:?}): expected one pick for each field in conflict | received: still \
             to settle {unsettled:?}, not in conflict {unwanted:?}, picked twice: {twice}",
            preview.item
        ),
    ))
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::VaultMergeKeep;

    use super::*;

    fn side(name: &str, item_type: VaultItemType, values: &[(&str, &str)]) -> MergeSide {
        MergeSide {
            id: format!("{name}-id"),
            name: name.to_owned(),
            item_type,
            values: values
                .iter()
                .map(|(field, value)| ((*field).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    fn pick(field: &str) -> VaultMergePick {
        VaultMergePick { field: field.to_owned(), keep: VaultMergeKeep::Source }
    }

    fn comparison() -> VaultMergePreview {
        let source = side(
            "GitHub",
            VaultItemType::Login,
            &[
                ("username", "ana"),
                ("password", "one"),
                ("totp", "seed"),
                ("uri:1", "https://github.com"),
                ("uri:2", "https://gist.github.com"),
                ("field:Pin", "1234"),
            ],
        );
        let target = side(
            "github",
            VaultItemType::Login,
            &[
                ("username", "ana"),
                ("password", "two"),
                ("notes", "kept"),
                ("uri:1", "https://github.com"),
                ("field:Pin", "4321"),
                ("field:Org", "work"),
            ],
        );
        compare(&source, &target).unwrap()
    }

    #[test]
    fn the_comparison_says_where_each_field_is_and_whether_the_values_are_equal() {
        let preview = comparison();
        let rows: Vec<_> = preview
            .fields
            .iter()
            .map(|field| (field.field.as_str(), field.in_source, field.in_target, field.same))
            .collect();
        assert_eq!(
            rows,
            [
                ("username", true, true, true),
                ("password", true, true, false),
                ("totp", true, false, false),
                ("notes", false, true, false),
                ("uri:1", true, true, true),
                ("uri:2", true, false, false),
                ("field:Org", false, true, false),
                ("field:Pin", true, true, false),
            ],
            "(comparison of two logins): expected the order of a merge view"
        );
        assert_eq!((preview.item.as_str(), preview.into.as_str()), ("GitHub", "github"));
        assert_eq!(preview.into_id, "github-id");
    }

    #[test]
    fn only_an_item_with_one_of_its_own_kind_that_merges_compares() {
        let login = side("a", VaultItemType::Login, &[]);
        let note = side("b", VaultItemType::SecureNote, &[]);
        let card = side("c", VaultItemType::Card, &[]);
        let passport = side("p", VaultItemType::Passport, &[]);
        for (source, target) in [(&login, &note), (&card, &note), (&passport, &passport)] {
            let Err(DaemonError::Refused(refusal)) = compare(source, target) else {
                panic!("(compare): expected a refusal");
            };
            assert_eq!(refusal.reason.as_deref(), Some("not-mergeable"));
        }
        for kind in [
            VaultItemType::SecureNote,
            VaultItemType::Card,
            VaultItemType::Identity,
            VaultItemType::SshKey,
        ] {
            assert!(
                compare(&side("d", kind, &[]), &side("e", kind, &[])).is_ok(),
                "({kind:?} into {kind:?}): expected a comparison"
            );
        }
    }

    #[test]
    fn picks_must_settle_each_conflict_once_and_no_other_field() {
        let preview = comparison();
        assert!(check_picks(&preview, &[pick("password"), pick("field:Pin")]).is_ok());
        for (case, picks) in [
            ("a conflict unsettled", vec![pick("password")]),
            (
                "a field that is not in conflict",
                vec![pick("password"), pick("field:Pin"), pick("username")],
            ),
            ("a field picked twice", vec![pick("password"), pick("password"), pick("field:Pin")]),
        ] {
            let Err(DaemonError::Refused(refusal)) = check_picks(&preview, &picks) else {
                panic!("({case}): expected a refusal");
            };
            assert_eq!(refusal.reason.as_deref(), Some("invalid-pick"), "({case})");
            for value in ["1234", "4321", "seed", "kept"] {
                assert!(
                    !refusal.message.contains(value),
                    "({case}): expected no value in the refusal | received: {}",
                    refusal.message
                );
            }
        }
    }
}
