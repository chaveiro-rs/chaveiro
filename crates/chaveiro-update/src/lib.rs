// SPDX-License-Identifier: GPL-3.0-or-later

//! Looking for a newer release of chaveiro, and fetching it.
//!
//! The trust in an update rests on one thing: a signature, made on the maintainer's machine
//! with `ssh-keygen -Y sign` over `update-manifest.json`, by a key in
//! `packaging/update-signers`, which is built into this program. Everything downloaded is
//! hostile until it passes that and the hash and size the signed manifest states.
//!
//! * [`signers`] and [`manifest`]: the keys, the signature check, and the manifest read only
//!   after it.
//! * [`check`]: the daily look at the feed, which refuses a version that is not newer and a
//!   manifest older than the last one seen, and records what it saw ([`store`]).
//! * [`stage`]: the download of this machine's asset into the state directory, verified
//!   against the manifest's SHA-256 and size.
//! * [`receipt`]: what an install says about itself, so that nothing else is ever modified.
//! * [`managed`]: an install with a receipt that a package manager (Homebrew) owns anyway.
//! * [`replace`]: unpacking a verified archive and renaming its programs over the installed
//!   ones, with the old install put back if anything fails.
//! * [`apply`]: the order of an install: checks, the agent stopped, the programs replaced, the
//!   agent started again and found locked.
//! * [`source`]: where bytes come from. The agent holds unlocked keys and never downloads, so
//!   the HTTPS source ([`http`]) is built only with the `network` feature, which the
//!   `chaveiro` command turns on.

pub mod apply;
pub mod check;
pub mod managed;
pub mod manifest;
pub mod receipt;
pub mod replace;
pub mod signers;
pub mod source;
pub mod stage;
pub mod store;
pub mod version;

#[cfg(feature = "network")]
pub mod http;

#[cfg(any(test, feature = "test-support"))]
pub mod fake;

pub use chaveiro_core::config::UpdateChannel as Channel;

/// The target triple this program was built for, which names its assets in the manifest.
pub const TARGET: &str = env!("CHAVEIRO_UPDATE_TARGET");

/// The version of this program, as the manifest's versions are written.
pub const INSTALLED_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_target_and_version_are_recorded() {
        assert!(
            TARGET.split('-').count() >= 3,
            "(TARGET): expected a target triple such as x86_64-unknown-linux-gnu | received: {TARGET:?}"
        );
        assert!(
            INSTALLED_VERSION.parse::<version::Version>().is_ok(),
            "(INSTALLED_VERSION): expected a semantic version | received: {INSTALLED_VERSION:?}"
        );
    }
}
