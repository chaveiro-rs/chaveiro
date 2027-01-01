// SPDX-License-Identifier: GPL-3.0-or-later

//! [`SeveralVaultsDaemon`]: an agent that serves several vaults, made of one
//! [`FixtureDaemon`] per vault.
//!
//! Each vault answers from its own scenario directory. The status lists every vault in
//! [`DaemonStatus::vaults`], in the order given, and names the first one `vault`, as the
//! agent names its default one when the file has no `default`. A request that names a
//! vault goes to it; one that names none goes to the first, as the agent sends it to its
//! default vault, except a lock, which locks every vault. Requests about the keys, the
//! activity log and the agent itself go to the first vault's fixture, which holds them.
//! Each vault's events come out of one subscription, named with their vault.
//!
//! A move to another vault trashes the item in its own vault, with that vault's dialog,
//! and answers as the agent does; the other vault's list gains nothing, since a fixture
//! holds no content to copy.
//!
//! A move into an item of the other vault, and the comparison that comes before it
//! (`vault-merge-preview`), read both items from their fixtures: the comparison says where
//! each field is and whether the values are equal, and a move refuses the picks that do not
//! settle each field in conflict, as the agent does before it asks. A merge that passes
//! trashes the original and answers with the target item's id; the target's fields stay as
//! they were, since a fixture writes nothing to it.

use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::thread;

use chaveiro_proto::{
    ControlError, DaemonStatus, ErrorCode, Event, Request, Response, VaultMergePick, VaultMoved,
    VaultRow, VaultState,
};

use super::FixtureDaemon;
use super::merge::{check_picks, compare};
use crate::daemon::{Daemon, DaemonError, EventFeed, Withdrawal};

/// An agent of several vaults, one [`FixtureDaemon`] each. See the
/// [module documentation](self).
#[derive(Debug)]
pub struct SeveralVaultsDaemon {
    /// The default vault, by name.
    first: (String, FixtureDaemon),
    /// The others, by name, in order.
    others: Vec<(String, FixtureDaemon)>,
    /// Each request as it came, with the vault it named, oldest first.
    requests: Mutex<Vec<(Option<String>, Request)>>,
}

impl SeveralVaultsDaemon {
    /// Serves `vaults`, by name, in this order; the first is the default one.
    ///
    /// # Errors
    ///
    /// With fewer than two vaults, which is no longer several.
    pub fn new(vaults: Vec<(String, FixtureDaemon)>) -> Result<Self, String> {
        let count = vaults.len();
        let mut vaults = vaults.into_iter();
        match (vaults.next(), count) {
            (Some(first), 2..) => {
                Ok(Self { first, others: vaults.collect(), requests: Mutex::new(Vec::new()) })
            }
            _ => Err(format!("(several vaults): expected two vaults or more | received: {count}")),
        }
    }

    /// The fixture of the vault called `name`, refused as the agent refuses a vault it
    /// does not have.
    fn vault(&self, name: &str) -> Result<&FixtureDaemon, DaemonError> {
        self.find(name).ok_or_else(|| {
            DaemonError::Failed(format!(
                "(vault {name:?}): expected one of {:?} | received: no such vault",
                self.names()
            ))
        })
    }

    fn all(&self) -> impl Iterator<Item = &(String, FixtureDaemon)> {
        std::iter::once(&self.first).chain(&self.others)
    }

    /// Each request received so far, with the vault it named.
    #[must_use]
    pub fn requests(&self) -> Vec<(Option<String>, Request)> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn names(&self) -> Vec<&str> {
        self.all().map(|(name, _)| name.as_str()).collect()
    }

    fn find(&self, name: &str) -> Option<&FixtureDaemon> {
        self.all().find(|(held, _)| held == name).map(|(_, daemon)| daemon)
    }

    fn first(&self) -> &FixtureDaemon {
        &self.first.1
    }

    fn record(&self, vault: Option<&str>, request: &Request) {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((vault.map(str::to_owned), request.clone()));
    }

    /// The first vault's status, with a row for every vault.
    fn status(&self) -> Result<Response, DaemonError> {
        let mut status = status_of(self.first())?;
        let mut rows = Vec::new();
        for (name, daemon) in self.all() {
            let own = status_of(daemon)?;
            if let Some(vault) = own.vault {
                rows.push(VaultRow {
                    name: name.clone(),
                    status: vault,
                    lock_after: "15m".into(),
                    relock_on: vec!["screen-lock".into()],
                    quick_unlock: None,
                });
            }
        }
        status.vault = rows.first().map(|row| row.status.clone());
        status.vaults = rows;
        Ok(Response::Status(status))
    }
}

/// What a `vault-move` asks beyond the vaults: the item of the target to merge into, with
/// the picks for the fields in conflict.
struct MergeInto<'a> {
    into: &'a str,
    picks: &'a [VaultMergePick],
}

impl SeveralVaultsDaemon {
    /// Refuses a target vault that is not unlocked, as the agent does.
    fn require_unlocked(&self, name: &str) -> Result<&FixtureDaemon, DaemonError> {
        let target = self.vault(name)?;
        if let Ok(Response::Vault(status)) = target.call(&Request::VaultStatus)
            && status.state != VaultState::Unlocked
        {
            return Err(DaemonError::Refused(ControlError::new(
                ErrorCode::VaultLocked,
                format!("(vault {name:?}): expected it unlocked | received: locked"),
            )));
        }
        Ok(target)
    }

    /// The answer to `vault-merge-preview`: the fields of `item` of vault `from` and of
    /// `into` of vault `to`, never a value. Like the agent's, it opens no dialog.
    fn merge_preview(
        &self,
        from: &str,
        item: &str,
        to: &str,
        into: &str,
    ) -> Result<chaveiro_proto::VaultMergePreview, DaemonError> {
        let source = self.require_unlocked(from)?;
        let target = self.require_unlocked(to)?;
        compare(&source.merge_side(item)?, &target.merge_side(into)?)
    }

    /// A move of `item` of vault `from` to vault `to`, as a new item or merged into an item
    /// there: see the [module documentation](self).
    fn move_item(
        &self,
        from: &str,
        item: &str,
        to: &str,
        merge: Option<MergeInto<'_>>,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        self.require_unlocked(to)?;
        // The agent checks the picks against the comparison, before it asks anything.
        let merged_into = match &merge {
            Some(merge) => {
                let preview = self.merge_preview(from, item, to, merge.into)?;
                check_picks(&preview, merge.picks)?;
                Some(preview.into_id)
            }
            None => None,
        };
        let trash = Request::VaultTrash { item: item.to_owned() };
        let source = self.vault(from)?;
        let answer = match withdrawal {
            Some(withdrawal) => source.call_withdrawable(None, &trash, withdrawal)?,
            None => source.call(&trash)?,
        };
        let Response::VaultWritten(written) = answer else { return Ok(answer) };
        Ok(Response::VaultMoved(VaultMoved {
            item: written.item,
            from: from.to_owned(),
            to_id: merged_into.clone().unwrap_or_else(|| format!("moved-{}", written.item_id)),
            from_id: written.item_id,
            to: to.to_owned(),
            deleted_for_good: written.deleted_for_good,
            sync_problem: None,
            sync_problem_vaults: Vec::new(),
            merged: merged_into.is_some(),
        }))
    }

    /// Answers a `vault-move` of vault `from`.
    fn move_request(
        &self,
        from: &str,
        request: &Request,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let Request::VaultMove { item, to, into, picks } = request else {
            return Err(DaemonError::Failed(format!(
                "(fixture): expected a vault-move | received: {:?}",
                request.name()
            )));
        };
        // Picks with nothing to merge into are the agent's `invalid-pick` too.
        if into.is_none() && !picks.is_empty() {
            return Err(DaemonError::Refused(
                ControlError::new(
                    ErrorCode::Failed,
                    "(vault move): expected picks only with an item to merge into | received: \
                     picks without one",
                )
                .with_reason("invalid-pick"),
            ));
        }
        let merge = into.as_deref().map(|into| MergeInto { into, picks });
        self.move_item(from, item, to, merge, withdrawal)
    }
}

fn status_of(daemon: &FixtureDaemon) -> Result<Box<DaemonStatus>, DaemonError> {
    match daemon.call(&Request::Status)? {
        Response::Status(status) => Ok(status),
        other => Err(DaemonError::Failed(format!(
            "(fixture status): expected a status | received: {other:?}"
        ))),
    }
}

impl Daemon for SeveralVaultsDaemon {
    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        self.record(None, request);
        match request {
            Request::Status => self.status(),
            // A lock that names no vault locks them all.
            Request::VaultLock => {
                for (_, daemon) in &self.others {
                    daemon.call(request)?;
                }
                self.first().call(request)
            }
            _ => self.first().call(request),
        }
    }

    fn call_in_vault(&self, vault: &str, request: &Request) -> Result<Response, DaemonError> {
        self.record(Some(vault), request);
        match request {
            Request::VaultMove { .. } => self.move_request(vault, request, None),
            Request::VaultMergePreview { item, to, into } => {
                self.merge_preview(vault, item, to, into).map(Response::VaultMergePreview)
            }
            _ => self.vault(vault)?.call(request),
        }
    }

    fn call_withdrawable(
        &self,
        vault: Option<&str>,
        request: &Request,
        withdrawal: &Withdrawal,
    ) -> Result<Response, DaemonError> {
        self.record(vault, request);
        if let Request::VaultMove { .. } = request {
            let from = vault.unwrap_or(&self.first.0).to_owned();
            return self.move_request(&from, request, Some(withdrawal));
        }
        let daemon = vault.map_or_else(|| Ok(self.first()), |vault| self.vault(vault))?;
        daemon.call_withdrawable(None, request, withdrawal)
    }

    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        let (sender, events) = mpsc::channel();
        let mut window = false;
        for (name, daemon) in self.all() {
            let mut feed = daemon.watch()?;
            window |= feed.is_window();
            let sender = sender.clone();
            let name = name.clone();
            thread::spawn(move || {
                while let Ok(Some(event)) = feed.next_event() {
                    // Each fixture names its one vault `default`: here it has its own name.
                    let event = match event {
                        Event::Vault { change, .. } => {
                            Event::Vault { change, vault: Some(name.clone()) }
                        }
                        other => other,
                    };
                    if sender.send(event).is_err() {
                        return;
                    }
                }
            });
        }
        Ok(Box::new(MergedEventFeed { events, window }))
    }
}

/// The events of every vault's fixture, in the order they came.
struct MergedEventFeed {
    events: mpsc::Receiver<Event>,
    window: bool,
}

impl EventFeed for MergedEventFeed {
    fn is_window(&self) -> bool {
        self.window
    }

    fn next_event(&mut self) -> Result<Option<Event>, DaemonError> {
        Ok(self.events.recv().ok())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chaveiro_proto::{SecretText, VaultChange, VaultLogin, VaultMergeKeep};

    use super::*;

    fn scenario(name: &str) -> FixtureDaemon {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
        FixtureDaemon::open(&directory).unwrap_or_else(|message| panic!("{message}"))
    }

    fn work_and_home() -> SeveralVaultsDaemon {
        SeveralVaultsDaemon::new(vec![
            ("work".into(), scenario("vault")),
            ("home".into(), scenario("locked")),
        ])
        .unwrap_or_else(|message| panic!("{message}"))
    }

    fn states(daemon: &SeveralVaultsDaemon) -> Vec<(String, VaultState)> {
        let Ok(Response::Status(status)) = daemon.call(&Request::Status) else {
            panic!("(status): expected a status");
        };
        status.vaults.iter().map(|row| (row.name.clone(), row.status.state)).collect()
    }

    #[test]
    fn the_status_lists_every_vault_and_names_the_first_the_default() {
        let daemon = work_and_home();
        assert_eq!(
            states(&daemon),
            [("work".into(), VaultState::Unlocked), ("home".into(), VaultState::Locked)]
        );
        let Ok(Response::Status(status)) = daemon.call(&Request::Status) else {
            panic!("(status): expected a status");
        };
        assert_eq!(status.vault.map(|vault| vault.state), Some(VaultState::Unlocked));
    }

    #[test]
    fn a_request_in_a_vault_reaches_that_vault_only() {
        let daemon = work_and_home();
        daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
        assert_eq!(
            states(&daemon),
            [("work".into(), VaultState::Unlocked), ("home".into(), VaultState::Unlocked)]
        );
        daemon.call_in_vault("work", &Request::VaultLock).unwrap();
        assert_eq!(
            states(&daemon),
            [("work".into(), VaultState::Locked), ("home".into(), VaultState::Unlocked)]
        );
        assert!(
            daemon.requests().contains(&(Some("home".into()), Request::VaultUnlock)),
            "(requests): expected the unlock recorded with its vault | received: {:?}",
            daemon.requests()
        );
    }

    #[test]
    fn a_lock_that_names_no_vault_locks_every_one() {
        let daemon = work_and_home();
        daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
        daemon.call(&Request::VaultLock).unwrap();
        assert_eq!(
            states(&daemon),
            [("work".into(), VaultState::Locked), ("home".into(), VaultState::Locked)]
        );
    }

    /// `work`, the `keepass` database with its Intranet login, and `home`, the `vault`
    /// fixture unlocked and holding an Intranet login of its own: the same user name and
    /// notes, another password and address, and no TOTP seed.
    fn intranet_in_both() -> SeveralVaultsDaemon {
        let home = scenario("vault")
            .holding_login(VaultLogin {
                name: "Intranet".into(),
                username: Some("ana.souza".into()),
                password: Some(SecretText::new("home-intranet-password".to_owned())),
                notes: Some(SecretText::new("Same account as the VPN.".to_owned())),
                uris: vec!["https://intranet.home.example".into()],
                ..VaultLogin::default()
            })
            .unwrap_or_else(|message| panic!("{message}"));
        SeveralVaultsDaemon::new(vec![("work".into(), scenario("keepass")), ("home".into(), home)])
            .unwrap_or_else(|message| panic!("{message}"))
    }

    fn preview_request(into: &str) -> Request {
        Request::VaultMergePreview { item: "Intranet".into(), to: "home".into(), into: into.into() }
    }

    #[test]
    fn a_preview_compares_two_items_and_says_nothing_of_their_values() {
        let daemon = intranet_in_both();
        let Ok(Response::VaultMergePreview(preview)) =
            daemon.call_in_vault("work", &preview_request("Intranet"))
        else {
            panic!("(preview of Intranet into Intranet): expected a comparison");
        };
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
                ("notes", true, true, true),
                ("uri:1", false, true, false),
                ("uri:2", true, false, false),
            ],
            "(Intranet of work into Intranet of home): expected each field placed and compared"
        );
        let shown = format!("{preview:?}");
        for value in ["kp-intranet", "home-intranet-password", "intranet-seed"] {
            assert!(!shown.contains(value), "(preview): expected no value | received: {shown}");
        }
    }

    #[test]
    fn a_preview_names_why_the_two_items_cannot_merge_or_are_missing() {
        let daemon = intranet_in_both();
        for (case, request, reason) in [
            ("a login into no item of that name", preview_request("No such item"), "unknown-item"),
            (
                "a login into a secure note",
                Request::VaultMergePreview {
                    item: "Intranet".into(),
                    to: "home".into(),
                    into: "Wi-Fi at home".into(),
                },
                "not-mergeable",
            ),
        ] {
            let Err(DaemonError::Refused(refusal)) = daemon.call_in_vault("work", &request) else {
                panic!("({case}): expected a refusal");
            };
            assert_eq!(refusal.reason.as_deref(), Some(reason), "({case}): {}", refusal.message);
        }
    }

    #[test]
    fn a_merging_move_needs_a_pick_for_each_conflict_and_answers_with_the_target_item() {
        let daemon = intranet_in_both();
        let merge = |picks: Vec<VaultMergePick>| Request::VaultMove {
            item: "Intranet".into(),
            to: "home".into(),
            into: Some("Intranet".into()),
            picks,
        };
        let Err(DaemonError::Refused(refusal)) = daemon.call_in_vault("work", &merge(Vec::new()))
        else {
            panic!("(no picks): expected a refusal");
        };
        assert_eq!(refusal.reason.as_deref(), Some("invalid-pick"), "{}", refusal.message);
        let Ok(Response::VaultMergePreview(preview)) =
            daemon.call_in_vault("work", &preview_request("Intranet"))
        else {
            panic!("(preview): expected a comparison");
        };
        let picks = vec![VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Both }];
        let Ok(Response::VaultMoved(moved)) = daemon.call_in_vault("work", &merge(picks)) else {
            panic!("(merge with a pick for the password): expected the move");
        };
        assert!(
            moved.merged && moved.to_id == preview.into_id && moved.from == "work",
            "(merge): expected the answer to name the target item, not a new one | {moved:?}"
        );
        let Ok(Response::VaultItems { items }) =
            daemon.call_in_vault("work", &Request::VaultItems { search: None, prompt: false })
        else {
            panic!("(work items): expected the list");
        };
        assert!(
            items.iter().all(|item| item.name != "Intranet"),
            "(work after the merge): expected the original trashed | received: {items:?}"
        );
    }

    #[test]
    fn a_merging_move_refuses_picks_that_have_nothing_to_merge_into() {
        let daemon = intranet_in_both();
        let request = Request::VaultMove {
            item: "Intranet".into(),
            to: "home".into(),
            into: None,
            picks: vec![VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Source }],
        };
        let Err(DaemonError::Refused(refusal)) = daemon.call_in_vault("work", &request) else {
            panic!("(picks without an item to merge into): expected a refusal");
        };
        assert_eq!(refusal.reason.as_deref(), Some("invalid-pick"), "{}", refusal.message);
    }

    #[test]
    fn each_vault_event_comes_named_with_its_vault() {
        let daemon = work_and_home();
        let mut feed = daemon.watch().unwrap();
        daemon.call_in_vault("home", &Request::VaultUnlock).unwrap();
        let event = feed.next_event().unwrap();
        assert_eq!(
            event,
            Some(Event::Vault { change: VaultChange::Unlocked, vault: Some("home".into()) })
        );
    }
}
