// SPDX-License-Identifier: GPL-3.0-or-later

//! The password manager window of chaveiro.
//!
//! `chaveiro-gui` is a client of the daemon's control channel, like the `chaveiro`
//! command: it lists the vault's items and the SSH keys, copies and reveals fields one at
//! a time, locks, unlocks and syncs, turns quick unlock on and off, creates and edits
//! logins, secure notes, cards and identities, and moves items to the trash and back, each
//! write approved in the daemon's dialog. It also lists the agent's audit log, newest first.
//! It never sees the master password: the daemon asks for it in its own dialog. Everything
//! that can be decided without a window lives in this library and is tested without a
//! display; the executable only draws it.
//!
//! - [`arguments`]: the command line.
//! - [`daemon`]: the daemon as a trait, and the real one over the control endpoint.
//! - `fixture`: a daemon made of JSON files, for `--fixture`, screenshots and tests. Only
//!   with the `fixtures` feature, which the tests turn on.
//! - [`worker`]: polling and running requests off the window's thread.
//! - [`model`]: the window's state and what each event, click and key does to it.
//! - [`offers`]: what the vault's source can do, from its status, so that the window offers
//!   nothing the source lacks.
//! - [`minimized`]: whether the window is minimized, from what the windowing system sent.
//! - [`view`]: what the window shows, as plain data.
//! - [`catalog`]: the item list and the search over it.
//! - [`auto_type`]: typing a login into the program that was in front.
//! - [`activity`]: the audit records, the filter and the search over them.
//! - [`rows`]: the item list as a Slint model that filters without copying.
//! - [`fields`]: the fields of each kind of item.
//! - [`words`]: how times, keys, policies and refusals read.
//! - [`policy_editor`]: the editor of a key's policy.
//! - [`settings_page`]: the Settings page, which the agent writes into the configuration.
//! - [`login_editor`]: the form that creates and edits a login.
//! - [`item_editor`]: the form that creates and edits a secure note, a card or an identity.
//! - [`custom_fields`]: the custom fields both forms edit.
//! - [`folder_panel`]: the folders of the vault, and making, renaming, moving, removing and
//!   restoring one.

/// The translations of the window's text, Rust and Slint alike. `tr!` of this crate and of
/// the executable reads it; the executable names it as `crate::CATALOG` too.
pub static CATALOG: chaveiro_i18n::Catalog = chaveiro_i18n::catalog!("chaveiro-gui");

/// Makes the `@tr(...)` text of the `.slint` files follow the language of the process
/// (`chaveiro_i18n::language`). Slint can only switch once a component exists, so call it
/// after creating the window and before showing it.
pub fn select_slint_language() {
    // Slint refuses only a language it did not bundle, and then keeps the English text.
    let _ = slint::select_bundled_translation(chaveiro_i18n::language().tag());
}

#[path = "../../../shared/window-and-cli/explanation.rs"]
pub mod explanation;

pub mod activity;
pub mod arguments;
pub mod auto_type;
pub mod catalog;
pub mod custom_fields;
pub mod daemon;
#[path = "../../../shared/window-and-cli/duration.rs"]
mod duration;
pub mod fields;
#[cfg(feature = "fixtures")]
pub mod fixture;
pub mod folder_draft;
pub mod folder_panel;
mod form_shell;
pub mod global_shortcut;
#[path = "../../../shared/window-and-cli/history_field.rs"]
mod history_field;
pub mod history_panel;
pub mod item_editor;
pub mod key_creator;
pub mod login_editor;
pub mod merge_panel;
pub mod minimized;
pub mod model;
pub mod offers;
pub mod place_draft;
pub mod policy_editor;
#[path = "../../../shared/dialog-and-window/policy_terms.rs"]
mod policy_terms;
pub mod rows;
pub mod settings_page;
pub mod tray;
pub mod vault_setup;
pub mod view;
pub mod words;
pub mod worker;

#[cfg(test)]
mod test_support;
// Checks that only read the `.slint` sources. As integration tests they made every test
// build link the window's executable, with fat LTO in the release tests.
#[cfg(test)]
mod theme_contrast_tests;
#[cfg(test)]
mod ui_copy_tests;
