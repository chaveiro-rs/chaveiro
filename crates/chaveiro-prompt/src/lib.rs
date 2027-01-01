// SPDX-License-Identifier: GPL-3.0-or-later

//! The approval dialog of the chaveiro daemon.
//!
//! The daemon starts `chaveiro-prompt` when a request needs the user, and the two talk
//! over the contract in `chaveiro-prompt-proto`. Everything that can be decided without a
//! window lives in this library; the executable only draws it.
//!
//! - [`arguments`]: the command line.
//! - [`view`]: the words the dialog shows for a request.
//! - [`session`]: what each click, key and verdict leads to.
//! - [`attention`]: whether the dialog may take the keyboard.
//! - [`banner`]: the line the dialog shows while Windows Hello is up.
//! - [`deadline`]: when it gives up on the user, and how Windows Hello holds that moment.
//! - [`grace`]: the moment after it appears in which approving input is ignored.
//! - [`quick_unlock`]: the Windows Hello check that unlocks the vault without the password.
//! - [`timings`]: opt-in timing of the startup phases.

#![forbid(unsafe_code)]

/// The translations of the dialog's text, Rust and Slint alike. `tr!` of this crate and of
/// the executable reads it; the executable names it as `crate::CATALOG` too.
pub static CATALOG: chaveiro_i18n::Catalog = chaveiro_i18n::catalog!("chaveiro-prompt");

/// Makes the `@tr(...)` text of the `.slint` files follow the language of the process
/// (`chaveiro_i18n::language`). Slint can only switch once a component exists, so call it
/// after creating the window and before showing it.
pub fn select_slint_language() {
    // Slint refuses only a language it did not bundle, and then keeps the English text.
    let _ = slint::select_bundled_translation(chaveiro_i18n::language().tag());
}

pub mod arguments;
pub mod attention;
pub mod banner;
pub mod deadline;
pub mod grace;
#[path = "../../../shared/dialog-and-window/policy_terms.rs"]
mod policy_terms;
pub mod quick_unlock;
#[path = "../../../shared/dialog-and-cli/rejection.rs"]
mod rejection;
pub mod session;
#[cfg(test)]
mod test_support;
pub mod timings;
#[path = "../../../shared/dialog-and-cli/transfer_loss.rs"]
mod transfer_loss;
pub mod view;
