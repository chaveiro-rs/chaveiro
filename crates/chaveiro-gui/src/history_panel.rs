// SPDX-License-Identifier: GPL-3.0-or-later

//! The history panel of an item: the earlier versions the agent lists, with when each was
//! saved and which fields it differs in. For a KeePass entry the window makes one change
//! to them (bringing a version back); for an item of a server vault, whose versions are
//! its earlier passwords, it copies one. The list holds field names only, so a password
//! that was changed away stays out of the window.

use std::sync::Arc;
use std::time::UNIX_EPOCH;

use chaveiro_i18n::tr;
use chaveiro_platform::local_time::{SystemUtcOffsets, UtcOffsets};
use chaveiro_proto::{VaultHistoryField, VaultHistoryVersion, parse_rfc3339_utc};

use crate::history_field::history_field_words;
use crate::view::{HistoryRowView, HistoryView};
use crate::words;

/// The restore whose dialog is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryWriting {
    /// The window's number for the write, to withdraw it and to match its answer.
    pub write: u64,
    /// The version it brings back, as the list numbers it.
    pub number: u32,
    /// The item's name, for the line that waits.
    pub item: String,
}

/// What the model lets the panel's action do now, which the panel cannot know itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct HistoryGates {
    /// The panel may open: an unlocked database whose agent lists history, shown on its own
    /// items, with an item selected.
    pub can_open: bool,
    /// The source takes writes and the agent restores versions: the panel shows Restore.
    pub restore_offered: bool,
    /// A restore may start now: the source takes writes, the agent knows the request, and
    /// no form is open and nothing waits for a dialog.
    pub can_restore: bool,
    /// The vault is an account on a server, whose entries are earlier passwords.
    pub server: bool,
}

/// The panel's state. See the [module documentation](self).
pub struct HistoryPanel {
    open: bool,
    /// The item the panel is about: its id and the name shown.
    item: Option<(String, String)>,
    /// The list is being read.
    loading: bool,
    /// Why the last read failed.
    problem: Option<String>,
    /// The versions as the agent listed them, oldest first.
    versions: Vec<VaultHistoryVersion>,
    /// The version selected, as an index of `versions`.
    selected: Option<usize>,
    writing: Option<HistoryWriting>,
    /// A copy waits for the agent, and maybe for its dialog.
    copying: bool,
    utc_offsets: Arc<dyn UtcOffsets>,
}

impl std::fmt::Debug for HistoryPanel {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HistoryPanel")
            .field("open", &self.open)
            .field("item", &self.item)
            .field("versions", &self.versions.len())
            .field("selected", &self.selected)
            .field("writing", &self.writing)
            .finish_non_exhaustive()
    }
}

impl Default for HistoryPanel {
    fn default() -> Self {
        Self::with_utc_offsets(Arc::new(SystemUtcOffsets))
    }
}

impl HistoryPanel {
    /// A panel that shows local times with the offsets of `utc_offsets` instead of the
    /// system's.
    #[must_use]
    pub fn with_utc_offsets(utc_offsets: Arc<dyn UtcOffsets>) -> Self {
        Self {
            open: false,
            item: None,
            loading: false,
            problem: None,
            versions: Vec::new(),
            selected: None,
            writing: None,
            copying: false,
            utc_offsets,
        }
    }

    /// The panel is on screen.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// The name of the item the panel is about, while it is open.
    #[must_use]
    pub fn item_name(&self) -> Option<&str> {
        self.item.as_ref().filter(|_| self.open).map(|(_, name)| name.as_str())
    }

    /// The id of the item the panel is about, while it is open.
    #[must_use]
    pub fn item_id(&self) -> Option<&str> {
        self.item.as_ref().filter(|_| self.open).map(|(id, _)| id.as_str())
    }

    /// The restore whose dialog is up.
    #[must_use]
    pub const fn writing(&self) -> Option<&HistoryWriting> {
        self.writing.as_ref()
    }

    /// Opens the panel on an item, with its list still to be read.
    pub fn open(&mut self, id: &str, name: &str) {
        self.open = true;
        self.item = Some((id.to_owned(), name.to_owned()));
        self.versions.clear();
        self.selected = None;
        self.problem = None;
        self.loading = true;
        self.copying = false;
    }

    /// Closes the panel. A restore that waits for its dialog keeps the panel's record of it
    /// until its answer comes.
    pub fn close(&mut self) {
        self.open = false;
        self.item = None;
        self.versions.clear();
        self.selected = None;
        self.problem = None;
        self.loading = false;
    }

    /// Everything the panel knew goes: the vault is out of reach. A restore that waits for
    /// its dialog stays, as [`Self::close`] keeps it.
    pub fn forget(&mut self) {
        self.close();
        self.copying = false;
    }

    /// The entry to copy and its item's id, unless a copy waits already.
    pub fn start_copy(&mut self) -> Option<(String, u32)> {
        if self.copying {
            return None;
        }
        let wanted = (self.item_id()?.to_owned(), self.selected_number()?);
        self.copying = true;
        Some(wanted)
    }

    /// The copy was answered.
    pub fn copy_ended(&mut self) {
        self.copying = false;
    }

    /// Notes that the list is being read again.
    pub fn reading(&mut self) {
        self.loading = true;
    }

    /// Takes in the answer to the read: the versions, or why they could not be read. The
    /// selection stays on the same version number when it is still listed.
    pub fn arrived(&mut self, outcome: Result<Vec<VaultHistoryVersion>, String>) {
        self.loading = false;
        match outcome {
            Ok(versions) => {
                self.problem = None;
                let kept = self.selected_number();
                self.versions = versions;
                self.selected = kept.and_then(|number| {
                    self.versions.iter().position(|version| version.number == number)
                });
            }
            Err(problem) => {
                self.versions.clear();
                self.selected = None;
                self.problem = Some(problem);
            }
        }
    }

    /// Selects the version at `index` of the list.
    pub fn select(&mut self, index: usize) {
        if index < self.versions.len() {
            self.selected = Some(index);
        }
    }

    /// The number of the version selected.
    #[must_use]
    pub fn selected_number(&self) -> Option<u32> {
        self.selected.and_then(|index| self.versions.get(index)).map(|version| version.number)
    }

    /// The number of the selected version when bringing it back changes the item (a version
    /// equal to it would write nothing, and the agent refuses it) and no restore waits.
    #[must_use]
    pub fn restorable(&self) -> Option<u32> {
        let version = self.selected.and_then(|index| self.versions.get(index))?;
        (!version.differs.is_empty() && self.writing.is_none()).then_some(version.number)
    }

    /// Notes that a restore was sent and its dialog is up.
    pub fn write_started(&mut self, writing: HistoryWriting) {
        self.writing = Some(writing);
    }

    /// Notes that the restore ended; what it was, if one waited.
    pub fn write_ended(&mut self) -> Option<HistoryWriting> {
        self.writing.take()
    }

    /// What the panel shows. `gates` is what the model allows now.
    #[must_use]
    pub fn view(&self, gates: HistoryGates) -> HistoryView {
        let offered = gates.can_open;
        if !self.open {
            // Where the button goes depends on the kind of vault.
            return HistoryView { offered, server: gates.server, ..HistoryView::default() };
        }
        let item_name = self.item.as_ref().map(|(_, name)| name.clone()).unwrap_or_default();
        let can_restore = gates.can_restore && self.restorable().is_some();
        let empty_text = if self.loading || self.problem.is_some() || !self.versions.is_empty() {
            String::new()
        } else {
            tr!("{item} has no earlier versions.", item = item_name)
        };
        let restore_note = match self.selected.and_then(|index| self.versions.get(index)) {
            None => String::new(),
            Some(version) if version.differs.is_empty() => {
                tr!("This version is the same as the item now: nothing to restore.").to_owned()
            }
            Some(version) => tr!(
                "The item as it is now goes into the history, so the restore can be undone. \
                 Brings back: {fields}.",
                fields = fields_words(&version.differs)
            ),
        };
        HistoryView {
            offered,
            open: true,
            item_name,
            loading: self.loading,
            problem: self.problem.clone().unwrap_or_default(),
            empty_text,
            rows: self.versions.iter().map(|version| self.row_of(version)).collect(),
            selected: self.selected,
            restore_offered: gates.restore_offered,
            can_restore,
            restore_note,
            server: gates.server,
            can_copy: gates.server && self.selected.is_some() && !self.copying,
        }
    }

    fn row_of(&self, version: &VaultHistoryVersion) -> HistoryRowView {
        let saved = version
            .saved
            .as_deref()
            .and_then(parse_rfc3339_utc)
            .and_then(|instant| instant.duration_since(UNIX_EPOCH).ok())
            .map_or_else(
                || tr!("time not recorded").to_owned(),
                |since_epoch| {
                    let seconds = since_epoch.as_secs();
                    words::absolute_words(seconds, self.utc_offsets.utc_offset_at(seconds))
                },
            );
        HistoryRowView {
            label: tr!("Version {number}", number = version.number),
            saved,
            differs: if version.differs.is_empty() {
                tr!("same as now").to_owned()
            } else {
                fields_words(&version.differs)
            },
        }
    }
}

/// The fields of a version, in words: `password, URL`. Names, never values.
fn fields_words(fields: &[VaultHistoryField]) -> String {
    fields.iter().map(history_field_words).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-07 17:09:14 UTC, as the agent writes it.
    const SAVED: &str = "2026-12-07T17:09:14.000Z";

    struct ThreeHoursBehind;

    impl UtcOffsets for ThreeHoursBehind {
        fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
            Some(-3 * 3600)
        }
    }

    fn version(
        number: u32,
        saved: Option<&str>,
        differs: Vec<VaultHistoryField>,
    ) -> VaultHistoryVersion {
        VaultHistoryVersion { number, saved: saved.map(str::to_owned), differs }
    }

    fn open_with(versions: Vec<VaultHistoryVersion>) -> HistoryPanel {
        let mut panel = HistoryPanel::with_utc_offsets(Arc::new(ThreeHoursBehind));
        panel.open("id-1", "Intranet");
        panel.arrived(Ok(versions));
        panel
    }

    const ALLOWED: HistoryGates =
        HistoryGates { can_open: true, restore_offered: true, can_restore: true, server: false };

    #[test]
    fn a_closed_panel_shows_only_whether_it_is_offered() {
        let panel = HistoryPanel::default();
        assert_eq!(
            panel.view(ALLOWED),
            HistoryView { offered: true, ..HistoryView::default() },
            "(closed panel): expected only the offer"
        );
        assert!(!HistoryPanel::default().view(HistoryGates::default()).offered);
    }

    #[test]
    fn opening_reads_and_the_answer_lists_each_version_in_local_time() {
        let mut panel = HistoryPanel::with_utc_offsets(Arc::new(ThreeHoursBehind));
        panel.open("id-1", "Intranet");
        let view = panel.view(ALLOWED);
        assert!(view.open && view.loading, "(opened): expected the read on its way | {view:?}");
        assert_eq!(view.empty_text, "", "(loading): expected no empty line yet");
        panel.arrived(Ok(vec![
            version(1, Some(SAVED), vec![VaultHistoryField::Password, VaultHistoryField::Url]),
            version(2, None, Vec::new()),
        ]));
        let view = panel.view(ALLOWED);
        assert!(!view.loading);
        assert_eq!(view.rows.len(), 2);
        assert_eq!(view.rows[0].label, "Version 1");
        assert_eq!(view.rows[0].saved, "2026-12-07 14:09:14 UTC-03:00");
        assert_eq!(view.rows[0].differs, "password, URL");
        assert_eq!(view.rows[1].saved, "time not recorded");
        assert_eq!(view.rows[1].differs, "same as now");
    }

    #[test]
    fn a_closed_panel_of_a_server_item_says_so_for_the_button() {
        let gates = HistoryGates { can_open: true, server: true, ..HistoryGates::default() };
        let view = HistoryPanel::default().view(gates);
        assert!(view.offered && view.server, "(closed, server): received: {view:?}");
    }

    #[test]
    fn a_server_item_copies_the_selected_entry_one_at_a_time() {
        let gates = HistoryGates { can_open: true, server: true, ..HistoryGates::default() };
        let mut panel = open_with(vec![version(1, None, vec![VaultHistoryField::Password])]);
        assert!(!panel.view(gates).can_copy, "(nothing selected): expected no copy");
        assert_eq!(panel.start_copy(), None);
        panel.select(0);
        assert!(panel.view(gates).can_copy && panel.view(gates).server);
        assert_eq!(panel.start_copy(), Some(("id-1".to_owned(), 1)));
        assert!(!panel.view(gates).can_copy, "(copy waiting): expected no second copy");
        assert_eq!(panel.start_copy(), None);
        panel.copy_ended();
        assert!(panel.view(gates).can_copy);
    }

    #[test]
    fn an_empty_list_says_the_item_has_no_versions() {
        let panel = open_with(Vec::new());
        assert_eq!(panel.view(ALLOWED).empty_text, "Intranet has no earlier versions.");
    }

    #[test]
    fn a_failed_read_shows_its_problem_and_no_list() {
        let mut panel = open_with(vec![version(1, None, vec![VaultHistoryField::Title])]);
        panel.arrived(Err("could not read".to_owned()));
        let view = panel.view(ALLOWED);
        assert_eq!(view.problem, "could not read");
        assert!(view.rows.is_empty() && view.empty_text.is_empty(), "{view:?}");
    }

    #[test]
    fn restore_needs_a_selected_version_that_differs_and_the_gate() {
        let mut panel = open_with(vec![
            version(1, None, vec![VaultHistoryField::Password]),
            version(2, None, Vec::new()),
        ]);
        assert!(!panel.view(ALLOWED).can_restore, "(nothing selected): expected no restore");
        panel.select(1);
        let view = panel.view(ALLOWED);
        assert!(!view.can_restore, "(equal version): expected no restore | {view:?}");
        assert!(view.restore_note.contains("nothing to restore"), "{view:?}");
        panel.select(0);
        assert!(panel.view(ALLOWED).can_restore);
        assert!(!panel.view(HistoryGates { can_restore: false, ..ALLOWED }).can_restore);
        panel.write_started(HistoryWriting { write: 3, number: 1, item: "Intranet".into() });
        assert!(!panel.view(ALLOWED).can_restore, "(dialog up): expected no second restore");
    }

    #[test]
    fn the_selection_stays_on_the_same_version_when_the_list_is_read_again() {
        let mut panel = open_with(vec![
            version(1, None, vec![VaultHistoryField::Password]),
            version(2, None, vec![VaultHistoryField::Notes]),
        ]);
        panel.select(1);
        panel.arrived(Ok(vec![
            version(1, None, vec![VaultHistoryField::Password]),
            version(2, None, vec![VaultHistoryField::Notes]),
            version(3, None, Vec::new()),
        ]));
        assert_eq!(panel.selected_number(), Some(2));
        panel.arrived(Ok(vec![version(1, None, Vec::new())]));
        assert_eq!(panel.selected_number(), None, "(version gone): expected no selection");
    }

    #[test]
    fn closing_and_forgetting_drop_the_list_and_keep_a_waiting_write() {
        let mut panel = open_with(vec![version(1, None, vec![VaultHistoryField::Password])]);
        panel.select(0);
        panel.write_started(HistoryWriting { write: 5, number: 1, item: "Intranet".into() });
        for (what, leave) in [
            ("close", HistoryPanel::close as fn(&mut HistoryPanel)),
            ("forget", HistoryPanel::forget),
        ] {
            leave(&mut panel);
            assert!(!panel.is_open() && panel.item_id().is_none(), "({what}): expected no list");
            let waiting = panel.writing().map(|writing| writing.write);
            assert_eq!(waiting, Some(5), "({what}): expected the restore still waiting");
        }
    }

    #[test]
    fn a_field_is_named_and_never_valued() {
        let words = fields_words(&[
            VaultHistoryField::Custom { name: "Pin".into() },
            VaultHistoryField::Attachment { name: "a.txt".into() },
            VaultHistoryField::Tags,
            VaultHistoryField::Other,
        ]);
        assert_eq!(words, "field Pin, attachment a.txt, tags, other settings");
    }
}
