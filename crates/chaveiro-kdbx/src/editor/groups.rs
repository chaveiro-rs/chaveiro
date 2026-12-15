// SPDX-License-Identifier: GPL-3.0-or-later

//! Groups, moves between groups, the recycle bin as a whole and the history of an entry:
//! the changes beyond editing one entry, and how each is replayed over another client's
//! save ([`Editor::apply_over`]).

use std::collections::HashMap;

use super::{
    Applied, Context, Difference, EditError, Editor, EntryContent, GroupEdit, GroupSummary,
    HistoryDifferences, NewGroup, element_uuid, insert_before_subgroups, not_found_entry,
    parse_uuid_text, times_element, touch_location, touch_modified, uuid_text,
};
use crate::limits::ParseLimits;
use crate::model::Uuid;
use crate::tree::{Element, Node};

/// KeePass's standard folder icon.
const FOLDER_ICON: u32 = 48;

/// What restoring a history item keeps of the entry as it is: everything else comes from
/// the item, so everything else decides whether a restore changes anything.
const RESTORE_KEEPS: &[&str] = &["UUID", "Times", "PreviousParentGroup", "History"];

/// The XML depth of the root group: `KeePassFile`, `Root`, `Group`.
const ROOT_GROUP_DEPTH: usize = 3;

pub(super) fn not_found_group(uuid: Uuid) -> EditError {
    EditError::NotFound(format!(
        "(group {uuid}): expected a group of the database | received: none"
    ))
}

fn gone_group(uuid: Uuid) -> EditError {
    EditError::Conflict(format!(
        "(group {uuid}): expected it in the file as it is now | received: no such group; \
         another program deleted it after the file was read"
    ))
}

/// What a group's subtree holds, to tell whether another client changed it: every group by
/// name and parent, every entry by its content.
#[derive(PartialEq)]
struct SubtreeState {
    groups: HashMap<Uuid, (String, Option<Uuid>)>,
    entries: HashMap<Uuid, EntryContent>,
}

impl Editor {
    // ----- reading the group tree -----

    /// Every group outside any history, the root group first, in document order.
    #[must_use]
    pub fn groups(&self) -> Vec<GroupSummary> {
        fn walk(
            group: &Element,
            parent: Option<Uuid>,
            path: &mut Vec<String>,
            in_bin: bool,
            bin: Option<Uuid>,
            out: &mut Vec<GroupSummary>,
        ) {
            let Some(uuid) = element_uuid(group) else { return };
            let in_bin = in_bin || bin == Some(uuid);
            let name = group.child_text("Name").unwrap_or_default();
            out.push(GroupSummary {
                uuid,
                name: name.clone(),
                parent,
                path: path.clone(),
                in_recycle_bin: in_bin,
                entries: group.elements().filter(|child| child.name == "Entry").count(),
            });
            for child in group.elements().filter(|child| child.name == "Group") {
                let child_name = child.child_text("Name").unwrap_or_default();
                path.push(child_name);
                walk(child, Some(uuid), path, in_bin, bin, out);
                path.pop();
            }
        }
        let mut out = Vec::new();
        if let Some(root) = self.root_group() {
            walk(root, None, &mut Vec::new(), false, self.recycle_bin(), &mut out);
        }
        out
    }

    /// The recycle bin group, when the database has one.
    #[must_use]
    pub fn recycle_bin_group(&self) -> Option<Uuid> {
        self.recycle_bin()
    }

    /// The group entry `uuid` is in.
    #[must_use]
    pub fn group_of(&self, entry: Uuid) -> Option<Uuid> {
        let path = self.entry_path(entry)?;
        let parent = path.split_last()?.1;
        self.element_at(parent).and_then(element_uuid)
    }

    /// The parent of the group or entry at `path`.
    fn parent_uuid(&self, path: &[usize]) -> Option<Uuid> {
        let parent = path.split_last()?.1;
        self.element_at(parent).and_then(element_uuid)
    }

    fn is_in_bin(&self, path: &[usize]) -> bool {
        self.recycle_bin().is_some_and(|bin| self.path_is_in_bin(path, bin))
    }

    /// The path of `group`, which must exist outside the recycle bin to receive something.
    fn destination(&self, group: Uuid, what: &str) -> Result<Vec<usize>, EditError> {
        let path = self.group_path(group).ok_or_else(|| not_found_group(group))?;
        if self.is_in_bin(&path) {
            return Err(EditError::Invalid(format!(
                "({what}): expected a group outside the recycle bin | received: the bin or a \
                 group in it; remove it instead"
            )));
        }
        Ok(path)
    }

    /// Refuses to put `element` into the group at `target` when the document would then nest
    /// deeper than any reader of this crate opens ([`ParseLimits::HARD`]): the file would
    /// save and then not open again. Checked before anything changes.
    fn check_fits_under(target: &[usize], element: &Element, what: &str) -> Result<(), EditError> {
        let depth = ROOT_GROUP_DEPTH + target.len() + element.height();
        let cap = ParseLimits::HARD.max_xml_depth;
        if depth > cap {
            return Err(EditError::Invalid(format!(
                "({what}): expected XML nesting of at most {cap} levels, which the file can be \
                 opened with | received: {depth} levels after the change; put it in a group \
                 nearer the root"
            )));
        }
        Ok(())
    }

    /// [`Self::check_fits_under`] for the group or entry at `path`.
    fn check_move_fits(
        &self,
        path: &[usize],
        target: &[usize],
        what: &str,
    ) -> Result<(), EditError> {
        match self.element_at(path) {
            Some(element) => Self::check_fits_under(target, element, what),
            None => Ok(()),
        }
    }

    /// Takes the node at `path` out of its parent.
    fn detach(&mut self, path: &[usize]) -> Option<Element> {
        let (&index, parent) = path.split_last()?;
        let parent = self.element_at_mut(parent)?;
        match parent.children.remove(index) {
            Node::Element(element) => Some(element),
            Node::Text(_) => None,
        }
    }

    /// Puts `element` (an entry or a group) into group `target`: an entry before the
    /// subgroups, as KeePass orders them, a group last.
    fn attach(&mut self, target: Uuid, element: Element) -> Result<(), EditError> {
        let path = self.group_path(target).ok_or_else(|| not_found_group(target))?;
        let group = self.element_at_mut(&path).ok_or_else(|| not_found_group(target))?;
        if element.name == "Entry" {
            insert_before_subgroups(group, element);
        } else {
            group.push(element);
        }
        Ok(())
    }

    fn subtree_state(&self, group: &Element) -> SubtreeState {
        fn walk(editor: &Editor, group: &Element, state: &mut SubtreeState) {
            let parent = element_uuid(group);
            for child in group.elements() {
                let Some(uuid) = element_uuid(child) else { continue };
                match child.name.as_str() {
                    "Entry" => {
                        state.entries.insert(uuid, editor.content_of(child));
                    }
                    "Group" => {
                        let name = child.child_text("Name").unwrap_or_default();
                        state.groups.insert(uuid, (name, parent));
                        walk(editor, child, state);
                    }
                    _ => {}
                }
            }
        }
        let mut state = SubtreeState { groups: HashMap::new(), entries: HashMap::new() };
        walk(self, group, &mut state);
        state
    }

    /// Records a deleted object for every group and entry of `element`, itself included.
    fn record_subtree_deletion(&mut self, element: &Element, now: i64) {
        if let Some(uuid) = element_uuid(element) {
            self.record_deletion(uuid, now);
        }
        if element.name == "Group" {
            for child in element.elements() {
                if matches!(child.name.as_str(), "Group" | "Entry") {
                    self.record_subtree_deletion(child, now);
                }
            }
        }
    }

    // ----- entries between groups, and their history -----

    pub(super) fn move_entry(
        &mut self,
        uuid: Uuid,
        group: Uuid,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.entry_path(uuid).ok_or_else(|| not_found_entry(uuid))?;
        if self.is_in_bin(&path) {
            return Err(EditError::Invalid(format!(
                "(entry {uuid}): expected an entry outside the recycle bin | received: one in it; \
                 restore it first"
            )));
        }
        let target = self.destination(group, "group to move the entry to")?;
        if self.parent_uuid(&path) == Some(group) {
            return Ok(Applied::Unchanged);
        }
        self.check_move_fits(&path, &target, &format!("entry {uuid}"))?;
        let mut entry = self.detach(&path).ok_or_else(|| not_found_entry(uuid))?;
        touch_location(&mut entry, &self.stamp(context.now));
        self.attach(group, entry)?;
        Ok(Applied::Changed)
    }

    /// The history items of an entry, oldest first.
    fn history_items(entry: &Element) -> Vec<&Element> {
        entry.child("History").map(|history| history.elements().collect()).unwrap_or_default()
    }

    fn history_item_missing(uuid: Uuid, index: usize, count: usize) -> EditError {
        EditError::NotFound(format!(
            "(history of entry {uuid}): expected an item index below {count} | received: {index}"
        ))
    }

    pub(super) fn restore_history(
        &mut self,
        uuid: Uuid,
        index: usize,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.entry_path(uuid).ok_or_else(|| not_found_entry(uuid))?;
        let current = self.element_at(&path).cloned().ok_or_else(|| not_found_entry(uuid))?;
        let items = Self::history_items(&current);
        let item = (*items
            .get(index)
            .ok_or_else(|| Self::history_item_missing(uuid, index, items.len()))?)
        .clone();
        if self.comparable(&item, RESTORE_KEEPS) == self.comparable(&current, RESTORE_KEEPS) {
            return Ok(Applied::Unchanged);
        }
        // The current state, without its own history, joins the history first.
        let mut old = current.clone();
        old.remove_children("History");
        let mut history =
            current.child("History").cloned().unwrap_or_else(|| Element::new("History"));
        history.push(old);
        self.trim_history(&mut history);

        // The item's content under the entry's own identity, times and place.
        let mut restored = Element::new("Entry");
        restored.attributes = item.attributes.clone();
        for child in item.elements() {
            match child.name.as_str() {
                "UUID" | "Times" | "PreviousParentGroup" => {
                    if let Some(own) = current.child(&child.name) {
                        restored.push(own.clone());
                    }
                }
                "History" => {}
                _ => restored.push(child.clone()),
            }
        }
        for own in ["UUID", "Times", "PreviousParentGroup"] {
            if restored.child(own).is_none()
                && let Some(element) = current.child(own)
            {
                restored.push(element.clone());
            }
        }
        restored.push(history);
        touch_modified(&mut restored, &self.stamp(context.now));
        let slot = self.element_at_mut(&path).ok_or_else(|| not_found_entry(uuid))?;
        *slot = restored;
        Ok(Applied::Changed)
    }

    pub(super) fn remove_history(
        &mut self,
        uuid: Uuid,
        index: Option<usize>,
    ) -> Result<Applied, EditError> {
        let path = self.entry_path(uuid).ok_or_else(|| not_found_entry(uuid))?;
        let entry = self.element_at_mut(&path).ok_or_else(|| not_found_entry(uuid))?;
        let Some(history) = entry.child_mut("History") else {
            return match index {
                None => Ok(Applied::Unchanged),
                Some(index) => Err(Self::history_item_missing(uuid, index, 0)),
            };
        };
        let positions: Vec<usize> = history
            .children
            .iter()
            .enumerate()
            .filter(|(_, node)| matches!(node, Node::Element(_)))
            .map(|(position, _)| position)
            .collect();
        match index {
            None if positions.is_empty() => return Ok(Applied::Unchanged),
            None => history.children.clear(),
            Some(index) => {
                let position = *positions
                    .get(index)
                    .ok_or_else(|| Self::history_item_missing(uuid, index, positions.len()))?;
                history.children.remove(position);
            }
        }
        Ok(Applied::Changed)
    }

    /// What each history item of entry `uuid` has that the entry does not, oldest item first
    /// as [`Editor::history_of`] lists them: the names of what differs, never what it holds.
    /// Empty for an entry that is not there or has no history.
    ///
    /// The comparison runs over the opened strings in place and keeps no copy of a value
    /// beyond the wiped ones the editor already makes for comparing two copies of an entry.
    #[must_use]
    pub fn history_differences(&self, uuid: Uuid) -> Vec<HistoryDifferences> {
        let Some(current) = self.entry(uuid) else { return Vec::new() };
        let now = self.content_of(current);
        let now_comparable = self.comparable(current, RESTORE_KEEPS);
        Self::history_items(current)
            .into_iter()
            .map(|item| {
                let then = self.content_of(item);
                let mut differs = Vec::new();
                // Keys in the order the entry has them, then those only the item has.
                let keys = now.strings.iter().chain(&then.strings).map(|(key, _, _)| key.as_str());
                let mut seen: Vec<&str> = Vec::new();
                for key in keys {
                    if seen.contains(&key) {
                        continue;
                    }
                    seen.push(key);
                    if now.string(key) != then.string(key) {
                        differs.push(Difference::String(key.to_owned()));
                    }
                }
                let mut named: Vec<&str> = Vec::new();
                for (name, _) in now.attachments.iter().chain(&then.attachments) {
                    if named.contains(&name.as_str()) {
                        continue;
                    }
                    named.push(name);
                    if now.attachment(name) != then.attachment(name) {
                        differs.push(Difference::Attachment(name.clone()));
                    }
                }
                if now.tags != then.tags {
                    differs.push(Difference::Tags);
                }
                // What a restore would also change: the icon, the colours, the auto-type.
                if differs.is_empty() && self.comparable(item, RESTORE_KEEPS) != now_comparable {
                    differs.push(Difference::Other);
                }
                let modified = item
                    .child("Times")
                    .and_then(|times| times.child_text("LastModificationTime"))
                    .and_then(|text| crate::time::parse_time(&text));
                HistoryDifferences { modified, differs }
            })
            .collect()
    }

    // ----- groups -----

    pub(super) fn add_group(
        &mut self,
        new: &NewGroup,
        context: &Context,
    ) -> Result<Applied, EditError> {
        if self.group_path(new.uuid).is_some() || self.entry_path(new.uuid).is_some() {
            return Err(EditError::Invalid(format!(
                "(group {}): expected a new identifier | received: one the database has",
                new.uuid
            )));
        }
        let parent = match new.parent {
            Some(parent) => parent,
            None => self.root_group().and_then(element_uuid).ok_or_else(|| {
                EditError::NotFound(
                    "(root group): expected one with a UUID | received: none".into(),
                )
            })?,
        };
        let target = self.destination(parent, "new group")?;
        let mut group = Element::new("Group");
        group.push(Element::leaf("UUID", &uuid_text(new.uuid)));
        group.push(Element::leaf("Name", &new.name));
        group.push(Element::leaf("Notes", &new.notes));
        group.push(Element::leaf("IconID", &new.icon.unwrap_or(FOLDER_ICON).to_string()));
        group.push(times_element(&self.stamp(context.now)));
        group.push(Element::leaf("IsExpanded", "True"));
        group.push(Element::leaf("DefaultAutoTypeSequence", ""));
        group.push(Element::leaf("EnableAutoType", "null"));
        group.push(Element::leaf("EnableSearching", "null"));
        group.push(Element::leaf("LastTopVisibleEntry", &uuid_text(Uuid::default())));
        Self::check_fits_under(&target, &group, &format!("group {}", new.uuid))?;
        self.attach(parent, group)?;
        Ok(Applied::Changed)
    }

    pub(super) fn edit_group(
        &mut self,
        uuid: Uuid,
        edit: &GroupEdit,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.group_path(uuid).ok_or_else(|| not_found_group(uuid))?;
        let now = self.stamp(context.now);
        let group = self.element_at_mut(&path).ok_or_else(|| not_found_group(uuid))?;
        let icon = edit.icon.map(|icon| icon.to_string());
        let mut changed = false;
        for (name, value) in [
            ("Name", edit.name.as_deref()),
            ("Notes", edit.notes.as_deref()),
            ("IconID", icon.as_deref()),
        ] {
            if let Some(value) = value
                && group.child_text(name).as_deref() != Some(value)
            {
                group.set_child_text(name, value);
                changed = true;
            }
        }
        if !changed {
            return Ok(Applied::Unchanged);
        }
        touch_modified(group, &now);
        Ok(Applied::Changed)
    }

    /// Refuses to move or remove the root group or the recycle bin itself.
    fn movable_group(&self, uuid: Uuid, what: &str) -> Result<Vec<usize>, EditError> {
        let path = self.group_path(uuid).ok_or_else(|| not_found_group(uuid))?;
        if path.is_empty() {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a group below the root to {what} | received: the root \
                 group"
            )));
        }
        if self.recycle_bin() == Some(uuid) {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a group other than the recycle bin to {what} | \
                 received: the recycle bin; empty it instead"
            )));
        }
        Ok(path)
    }

    pub(super) fn move_group(
        &mut self,
        uuid: Uuid,
        parent: Uuid,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.movable_group(uuid, "move")?;
        if self.is_in_bin(&path) {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a group outside the recycle bin | received: one in it; \
                 restore it first"
            )));
        }
        let target = self.destination(parent, "group to move into")?;
        if target.starts_with(&path) {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a new parent outside the group | received: the group \
                 itself or a group under it"
            )));
        }
        if self.parent_uuid(&path) == Some(parent) {
            return Ok(Applied::Unchanged);
        }
        self.check_move_fits(&path, &target, &format!("group {uuid}"))?;
        let mut group = self.detach(&path).ok_or_else(|| not_found_group(uuid))?;
        touch_location(&mut group, &self.stamp(context.now));
        self.attach(parent, group)?;
        Ok(Applied::Changed)
    }

    pub(super) fn remove_group(
        &mut self,
        uuid: Uuid,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.movable_group(uuid, "remove")?;
        if self.is_in_bin(&path) {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a group outside the recycle bin | received: one in it; \
                 empty the bin to delete it"
            )));
        }
        // Moving a group into the bin it holds cannot be done. KeePass deletes such a group
        // for good, bin and all; refusing loses nothing, and the user can move the bin out
        // first or turn it off. Checked before anything changes, as every refusal is.
        if !self.remove_deletes_for_good()
            && let Some(bin) = self.recycle_bin()
            && self.group_path(bin).is_some_and(|bin_path| bin_path.starts_with(&path))
        {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a group that does not hold the recycle bin | \
                 received: one that holds the recycle bin; move the bin out or turn it off first"
            )));
        }
        let parent = self.parent_uuid(&path);
        if self.remove_deletes_for_good() {
            let group = self.detach(&path).ok_or_else(|| not_found_group(uuid))?;
            self.record_subtree_deletion(&group, context.now);
            return Ok(Applied::Changed);
        }
        // A bin yet to be made goes under the root: one level below it.
        let bin_path = self.recycle_bin().and_then(|bin| self.group_path(bin)).unwrap_or(vec![0]);
        self.check_move_fits(&path, &bin_path, &format!("group {uuid}"))?;
        let bin = self.ensure_recycle_bin(context)?;
        // The bin was just made under the root, after this group: the path still holds.
        let mut group = self.detach(&path).ok_or_else(|| not_found_group(uuid))?;
        touch_location(&mut group, &self.stamp(context.now));
        if self.records_previous_parent()
            && let Some(parent) = parent
        {
            group.set_child_text("PreviousParentGroup", &uuid_text(parent));
        }
        self.attach(bin, group)?;
        Ok(Applied::Changed)
    }

    pub(super) fn restore_group(
        &mut self,
        uuid: Uuid,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.movable_group(uuid, "restore")?;
        let Some(bin) = self.recycle_bin().filter(|bin| self.path_is_in_bin(&path, *bin)) else {
            return Err(EditError::Invalid(format!(
                "(group {uuid}): expected a group in the recycle bin | received: one outside it"
            )));
        };
        let origin = self
            .element_at(&path)
            .and_then(|group| group.child_text("PreviousParentGroup"))
            .and_then(|text| parse_uuid_text(&text))
            .filter(|parent| {
                self.group_path(*parent).is_some_and(|parent_path| {
                    !self.path_is_in_bin(&parent_path, bin) && !parent_path.starts_with(&path)
                })
            });
        let root = self.root_group().and_then(element_uuid).ok_or_else(|| not_found_group(uuid))?;
        let target = origin.and_then(|origin| self.group_path(origin)).unwrap_or_default();
        self.check_move_fits(&path, &target, &format!("group {uuid}"))?;
        let mut group = self.detach(&path).ok_or_else(|| not_found_group(uuid))?;
        group.remove_children("PreviousParentGroup");
        touch_location(&mut group, &self.stamp(context.now));
        // The root group when the file does not say where the group was.
        self.attach(origin.unwrap_or(root), group)?;
        Ok(Applied::Changed)
    }

    pub(super) fn empty_recycle_bin(&mut self, context: &Context) -> Result<Applied, EditError> {
        let Some(bin) = self.recycle_bin() else { return Ok(Applied::Unchanged) };
        let path = self.group_path(bin).ok_or_else(|| not_found_group(bin))?;
        let group = self.element_at_mut(&path).ok_or_else(|| not_found_group(bin))?;
        let mut removed = Vec::new();
        group.children.retain(|node| match node {
            Node::Element(child) if matches!(child.name.as_str(), "Entry" | "Group") => {
                removed.push(child.clone());
                false
            }
            _ => true,
        });
        if removed.is_empty() {
            return Ok(Applied::Unchanged);
        }
        for element in &removed {
            self.record_subtree_deletion(element, context.now);
        }
        Ok(Applied::Changed)
    }

    // ----- the same changes over another client's save -----

    pub(super) fn check_move_entry_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        group: Uuid,
    ) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (base.entry_path(uuid), self.entry_path(uuid)) else {
            return Err(EditError::Conflict(format!(
                "(entry {uuid}): expected it in the file as it is now | received: no such \
                 entry; another program deleted it after the file was read"
            )));
        };
        if let Some(trashed) = self.trashed_since(base, uuid) {
            return Err(trashed);
        }
        let (was, is) = (base.parent_uuid(&read), self.parent_uuid(&now));
        if was != is && is != Some(group) {
            return Err(EditError::Conflict(format!(
                "(entry {uuid}): expected it in the group it was in when the file was read | \
                 received: an entry another program moved since; check where it is, then move it"
            )));
        }
        self.check_target_group_against(base, group)
    }

    /// The group a change puts something into must still be there, and not newly binned.
    pub(super) fn check_target_group_against(
        &self,
        base: &Editor,
        group: Uuid,
    ) -> Result<(), EditError> {
        let Some(path) = self.group_path(group) else { return Err(gone_group(group)) };
        let was_in_bin = base.group_path(group).is_some_and(|path| base.is_in_bin(&path));
        if self.is_in_bin(&path) && !was_in_bin {
            return Err(EditError::Conflict(format!(
                "(group {group}): expected it outside the recycle bin as when the file was read | \
                 received: a group another program moved to the recycle bin since"
            )));
        }
        Ok(())
    }

    fn history_item_changed(uuid: Uuid) -> EditError {
        EditError::Conflict(format!(
            "(history of entry {uuid}): expected it as it was when the file was read | \
             received: a history another program changed since; read it again and repeat the \
             change"
        ))
    }

    pub(super) fn check_restore_history_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        index: usize,
    ) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (base.entry(uuid), self.entry(uuid)) else {
            return Err(EditError::Conflict(format!(
                "(entry {uuid}): expected it in the file as it is now | received: no such \
                 entry; another program deleted it after the file was read"
            )));
        };
        if let Some(trashed) = self.trashed_since(base, uuid) {
            return Err(trashed);
        }
        // Restoring replaces every field: the entry must be as it was read.
        if base.comparable(read, RESTORE_KEEPS) != self.comparable(now, RESTORE_KEEPS) {
            return Err(EditError::Conflict(format!(
                "(entry {}): expected it as it was when the file was read | received: an entry \
                 another program edited since; read it again and repeat the restore",
                Self::describe(now, uuid)
            )));
        }
        self.check_history_item_against(base, uuid, Some(index))
    }

    pub(super) fn check_remove_history_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        index: Option<usize>,
    ) -> Result<(), EditError> {
        if self.entry(uuid).is_none() {
            return Err(EditError::Conflict(format!(
                "(entry {uuid}): expected it in the file as it is now | received: no such \
                 entry; another program deleted it after the file was read"
            )));
        }
        self.check_history_item_against(base, uuid, index)
    }

    /// The item at `index` must be the item the change was made for; with no index, the
    /// whole history must be as it was read, so a removal of all of it takes no item the
    /// user did not see.
    fn check_history_item_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        index: Option<usize>,
    ) -> Result<(), EditError> {
        let items = |editor: &Editor| -> Vec<Element> {
            editor
                .entry(uuid)
                .map(|entry| {
                    Self::history_items(entry)
                        .into_iter()
                        .map(|item| editor.comparable(item, &[]))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (was, is) = (items(base), items(self));
        let same = match index {
            Some(index) => was.get(index) == is.get(index),
            None => was == is,
        };
        if !same {
            return Err(Self::history_item_changed(uuid));
        }
        Ok(())
    }

    /// `element` as a comparison of two copies sees it: without its children named in
    /// `skip`, and with each attachment reference replaced by the SHA-256 of what it names,
    /// since two files number their attachments each their own way.
    pub(super) fn comparable(&self, element: &Element, skip: &[&str]) -> Element {
        fn walk(editor: &Editor, element: &mut Element) {
            if element.name == "Binary"
                && let Some(value) = element.child_mut("Value")
                && let Some(reference) = value.attribute("Ref").map(str::to_owned)
            {
                let digest: String = editor
                    .pool_digest(&reference)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                value.set_attribute("Ref", &digest);
            }
            for child in element.elements_mut() {
                walk(editor, child);
            }
        }
        let mut copy = element.clone();
        for name in skip {
            copy.remove_children(name);
        }
        walk(self, &mut copy);
        copy
    }

    pub(super) fn check_add_group_against(
        &self,
        base: &Editor,
        new: &NewGroup,
    ) -> Result<(), EditError> {
        match new.parent {
            Some(parent) => self.check_target_group_against(base, parent),
            None => Ok(()),
        }
    }

    pub(super) fn check_edit_group_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        edit: &GroupEdit,
    ) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (
            base.group_path(uuid).and_then(|path| base.element_at(&path)),
            self.group_path(uuid).and_then(|path| self.element_at(&path)),
        ) else {
            return Err(gone_group(uuid));
        };
        let icon = edit.icon.map(|icon| icon.to_string());
        let mut changed_elsewhere = Vec::new();
        for (name, label, wanted) in [
            ("Name", "name", edit.name.as_deref()),
            ("Notes", "notes", edit.notes.as_deref()),
            ("IconID", "icon", icon.as_deref()),
        ] {
            let (was, is) = (read.child_text(name), now.child_text(name));
            if let Some(wanted) = wanted
                && was != is
                && is.as_deref() != Some(wanted)
            {
                changed_elsewhere.push(label);
            }
        }
        if changed_elsewhere.is_empty() {
            return Ok(());
        }
        Err(EditError::Conflict(format!(
            "(group {uuid}): expected what this change sets to be as it was when the file was \
             read | received: the {} another program changed since; read it again and repeat \
             the change",
            changed_elsewhere.join(", ")
        )))
    }

    pub(super) fn check_move_group_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        parent: Uuid,
    ) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (base.group_path(uuid), self.group_path(uuid)) else {
            return Err(gone_group(uuid));
        };
        if self.is_in_bin(&now) && !base.is_in_bin(&read) {
            return Err(EditError::Conflict(format!(
                "(group {uuid}): expected it outside the recycle bin as when the file was read | \
                 received: a group another program moved to the recycle bin since"
            )));
        }
        let (was, is) = (base.parent_uuid(&read), self.parent_uuid(&now));
        if was != is && is != Some(parent) {
            return Err(EditError::Conflict(format!(
                "(group {uuid}): expected it under the group it was in when the file was read | \
                 received: a group another program moved since; check where it is, then move it"
            )));
        }
        self.check_target_group_against(base, parent)?;
        // Another program may have moved the new parent under this group.
        if self.group_path(parent).is_some_and(|target| target.starts_with(&now)) {
            return Err(EditError::Conflict(format!(
                "(group {uuid}): expected the new parent outside the group | received: a parent \
                 another program moved under it since"
            )));
        }
        Ok(())
    }

    pub(super) fn check_remove_group_against(
        &self,
        base: &Editor,
        uuid: Uuid,
    ) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (base.group_path(uuid), self.group_path(uuid)) else {
            return Err(gone_group(uuid));
        };
        if self.is_in_bin(&now) && !base.is_in_bin(&read) {
            return Err(EditError::Conflict(format!(
                "(group {uuid}): expected it outside the recycle bin as when the file was read | \
                 received: a group another program moved to the recycle bin since"
            )));
        }
        // A delete for good takes what is in the group with it: only what the user saw.
        if self.remove_deletes_for_good() {
            let (Some(was), Some(is)) = (base.element_at(&read), self.element_at(&now)) else {
                return Err(gone_group(uuid));
            };
            if base.subtree_state(was) != self.subtree_state(is) {
                return Err(EditError::Conflict(format!(
                    "(group {uuid}): expected what is in it to be as it was when the file was \
                     read | received: entries or groups another program changed since; check \
                     it, then remove it"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn check_restore_group_against(&self, uuid: Uuid) -> Result<(), EditError> {
        let Some(path) = self.group_path(uuid) else { return Err(gone_group(uuid)) };
        if !self.is_in_bin(&path) {
            return Err(EditError::Conflict(format!(
                "(group {uuid}): expected it in the recycle bin of the file as it is now | \
                 received: a group outside it; another program restored it after the file was \
                 read"
            )));
        }
        Ok(())
    }

    /// Emptying deletes for good: only what the user saw in the bin, as it was.
    pub(super) fn check_empty_bin_against(&self, base: &Editor) -> Result<(), EditError> {
        let state = |editor: &Editor| {
            editor
                .recycle_bin()
                .and_then(|bin| editor.group_path(bin))
                .and_then(|path| editor.element_at(&path))
                .map(|bin| editor.subtree_state(bin))
        };
        let (was, is) = (state(base), state(self));
        let Some(is) = is else { return Ok(()) };
        let unseen = is
            .groups
            .keys()
            .any(|uuid| !was.as_ref().is_some_and(|was| was.groups.contains_key(uuid)))
            || is.entries.iter().any(|(uuid, content)| {
                was.as_ref().and_then(|was| was.entries.get(uuid)) != Some(content)
            });
        if unseen {
            return Err(EditError::Conflict(
                "(recycle bin): expected it to hold what it held when the file was read | \
                 received: entries or groups another program moved there or changed since; look \
                 at the bin, then empty it"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}
