// SPDX-License-Identifier: GPL-3.0-or-later

//! Keyed digests of what a removal takes. A caller that asks the user first takes
//! one before and one after, to tell whether another program changed it in between, and
//! keeps no secret while it waits.
//!
//! The key is the caller's, drawn for one comparison: a digest under it says nothing about
//! the secrets to anyone without it.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::{SubtreeState, not_found_group};
use crate::editor::{EditError, Editor, EntryContent};
use crate::model::Uuid;

type DeletionMac = Hmac<Sha256>;

impl Editor {
    /// HMAC-SHA-256 under `key` of the content of entry `uuid`, as [`Editor::apply_over`]
    /// compares it. `None` when there is no such entry.
    #[must_use]
    pub fn entry_digest(&self, uuid: Uuid, key: &[u8; 32]) -> Option<[u8; 32]> {
        let content = self.content_of(self.entry(uuid)?);
        let mut mac = DeletionMac::new_from_slice(key).ok()?;
        add_content(&mut mac, &content);
        Some(mac.finalize().into_bytes().into())
    }

    /// HMAC-SHA-256 under `key` of everything under group `uuid`: every group by name and
    /// parent, every entry by its content.
    ///
    /// # Errors
    /// The refusal of a removal: no such group, or one without an identifier of its own.
    pub fn group_digest(&self, uuid: Uuid, key: &[u8; 32]) -> Result<[u8; 32], EditError> {
        let path = self.changeable_group(uuid)?;
        let group = self.element_at(&path).ok_or_else(|| not_found_group(uuid))?;
        let SubtreeState { groups, entries } = self.subtree_state(group);
        let mut mac = DeletionMac::new_from_slice(key)
            .map_err(|error| EditError::Invalid(format!("(digest key): {error}")))?;
        // By identifier: what is where, not the order another program wrote it in.
        let groups: BTreeMap<_, _> =
            groups.into_iter().map(|(uuid, held)| (*uuid.as_bytes(), held)).collect();
        add_count(&mut mac, groups.len());
        for (uuid, held) in &groups {
            mac.update(uuid);
            add_count(&mut mac, held.len());
            for (name, parent) in held {
                add_text(&mut mac, name);
                mac.update(parent.as_bytes());
            }
        }
        let entries: BTreeMap<_, _> =
            entries.into_iter().map(|(uuid, held)| (*uuid.as_bytes(), held)).collect();
        add_count(&mut mac, entries.len());
        for (uuid, held) in &entries {
            mac.update(uuid);
            add_count(&mut mac, held.len());
            for content in held {
                add_content(&mut mac, content);
            }
        }
        Ok(mac.finalize().into_bytes().into())
    }

    /// [`Editor::group_digest`] of the recycle bin.
    ///
    /// # Errors
    /// As [`Editor::group_digest`], and for a database without a bin.
    pub fn recycle_bin_digest(&self, key: &[u8; 32]) -> Result<[u8; 32], EditError> {
        let bin = self.recycle_bin().ok_or_else(|| {
            EditError::NotFound(
                "(recycle bin): expected one in the database | received: none".to_owned(),
            )
        })?;
        self.group_digest(bin, key)
    }
}

/// Counts and lengths go in before what they measure, so no two contents feed the same bytes.
fn add_count(mac: &mut DeletionMac, count: usize) {
    mac.update(&(count as u64).to_le_bytes());
}

fn add_text(mac: &mut DeletionMac, text: &str) {
    add_count(mac, text.len());
    mac.update(text.as_bytes());
}

fn add_content(mac: &mut DeletionMac, content: &EntryContent) {
    add_count(mac, content.strings.len());
    for (key, value, protected) in &content.strings {
        add_text(mac, key);
        add_text(mac, value);
        mac.update(&[u8::from(*protected)]);
    }
    add_count(mac, content.attachments.len());
    for (name, digest) in &content.attachments {
        add_text(mac, name);
        mac.update(digest);
    }
    add_text(mac, &content.tags);
}
