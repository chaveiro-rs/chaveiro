// SPDX-License-Identifier: GPL-3.0-or-later

//! What the vault's source offers, read in one place from its status.
//!
//! The daemon says what a source can do ([`VaultStatus::supports`]) and what kind it is.
//! The command line decides from [`VaultOffers`] alone, so that no command tests the flags
//! or the kind itself, and a command that would make the user type a secret first can ask
//! whether the daemon will take the request at all.

use chaveiro_i18n::tr;
use chaveiro_proto::{SourceOperation, VaultKind, VaultState, VaultStatus};

/// What the vault's source offers. A daemon older than the flags says everything, which is
/// what its only source does.
#[derive(Debug, Clone, Copy)]
pub struct VaultOffers<'v> {
    vault: &'v VaultStatus,
}

impl<'v> VaultOffers<'v> {
    /// What `vault` offers.
    #[must_use]
    pub const fn of(vault: &'v VaultStatus) -> Self {
        Self { vault }
    }

    /// There is an account to log in to and out of.
    #[must_use]
    pub const fn login(self) -> bool {
        self.vault.supports.login
    }

    /// A sync brings a newer copy.
    #[must_use]
    pub const fn sync(self) -> bool {
        self.vault.supports.sync
    }

    /// Items and SSH keys can be created, edited, trashed and restored.
    #[must_use]
    pub const fn write(self) -> bool {
        self.vault.supports.write
    }

    /// Quick unlock can be turned on.
    #[must_use]
    pub const fn quick_unlock(self) -> bool {
        self.vault.supports.quick_unlock
    }

    /// The source cannot be opened and nobody can log in to fix that: a database file that
    /// is missing or unreadable. A source with a login is "logged out" instead.
    #[must_use]
    pub const fn unavailable(self) -> bool {
        matches!(self.vault.state, VaultState::LoggedOut) && !self.login()
    }

    /// What kind of source it is, in a word or two that go before its address; `None` for
    /// the server the command line always spoke of, whose address says it.
    #[must_use]
    pub fn kind_name(self) -> Option<&'static str> {
        match self.vault.kind {
            VaultKind::Bitwarden => None,
            VaultKind::Keepass => Some(tr!("KeePass database")),
            VaultKind::Other => Some(tr!("source of a kind this chaveiro does not know")),
        }
    }

    /// The source in the line of `vault status` that names it: its kind, and that it is
    /// only read when it is. `None` for the server the command line always spoke of.
    #[must_use]
    pub fn source_words(self) -> Option<String> {
        let kind = self.kind_name()?;
        Some(if self.write() { kind.to_owned() } else { tr!("{kind}, read only", kind = kind) })
    }

    /// The noun the source goes by in a sentence: the thing the user keeps.
    #[must_use]
    pub const fn source_noun(self) -> &'static str {
        match self.vault.kind {
            VaultKind::Bitwarden => "account",
            VaultKind::Keepass => "database",
            VaultKind::Other => "vault",
        }
    }

    /// The refusal of an operation the source cannot do, in the daemon's own words, so
    /// that the user reads the same sentence whichever side said no.
    fn refusal(self, operation: SourceOperation) -> String {
        operation.refusal_message(&self.vault.server, self.vault.kind)
    }

    /// The refusal of `vault login` and `vault login --api-key`; `None` when the source
    /// has an account.
    #[must_use]
    pub fn login_refusal(self) -> Option<String> {
        (!self.login()).then(|| self.refusal(SourceOperation::LogIn))
    }

    /// The refusal of any write, `vault add` to `ssh import`; `None` when the source takes
    /// writes.
    #[must_use]
    pub fn write_refusal(self) -> Option<String> {
        (!self.write()).then(|| self.refusal(SourceOperation::Write))
    }

    /// The refusal of turning quick unlock on; `None` when the source seals its key.
    #[must_use]
    pub fn quick_unlock_refusal(self) -> Option<String> {
        (!self.quick_unlock()).then(|| self.refusal(SourceOperation::TurnQuickUnlockOn))
    }

    /// Why a source that [`Self::unavailable`] cannot be opened, in the house shape.
    #[must_use]
    pub fn unavailable_words(self) -> String {
        format!(
            "(vault {}): expected the {} to be readable | received: {}",
            self.vault.server,
            self.source_noun(),
            self.vault.reason.as_deref().unwrap_or("unavailable")
        )
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_i18n::{Language, with_language};
    use chaveiro_proto::VaultSupport;

    use super::*;
    use crate::test_support::sample_vault;

    fn vault(kind: VaultKind, supports: VaultSupport, state: VaultState) -> VaultStatus {
        VaultStatus {
            server: if kind == VaultKind::Keepass {
                "~/work.kdbx".into()
            } else {
                "https://vault.example.com".into()
            },
            kind,
            supports,
            ..sample_vault(state)
        }
    }

    /// What an agent that only reads a KeePass database says of it, as an older one did:
    /// nobody to log in to, nothing to write.
    const READ_ONLY: VaultSupport =
        VaultSupport { login: false, sync: false, write: false, quick_unlock: false };

    /// What an agent says of a KeePass database it writes to: nobody to log in to, a file to
    /// read again, the entries changed in place.
    const WRITTEN_FILE: VaultSupport =
        VaultSupport { login: false, sync: true, write: true, quick_unlock: true };

    #[test]
    fn a_database_the_agent_writes_to_is_not_called_read_only_and_refuses_only_a_login() {
        let status = vault(VaultKind::Keepass, WRITTEN_FILE, VaultState::Unlocked);
        let offers = VaultOffers::of(&status);
        assert!(offers.write() && offers.sync() && !offers.login());
        assert_eq!(
            offers.write_refusal(),
            None,
            "(database the agent writes): expected no refusal"
        );
        assert_eq!(offers.source_words().as_deref(), Some("KeePass database"));
        with_language(Language::BrazilianPortuguese, || {
            assert_eq!(offers.source_words().as_deref(), Some("banco de dados KeePass"));
        });
    }

    #[test]
    fn a_server_account_offers_everything_and_refuses_nothing() {
        let status = vault(VaultKind::Bitwarden, VaultSupport::default(), VaultState::LoggedOut);
        let offers = VaultOffers::of(&status);
        assert!(offers.login() && offers.sync() && offers.write() && offers.quick_unlock());
        assert!(
            !offers.unavailable(),
            "(logged-out account): expected a login to be possible, not unavailable"
        );
        assert_eq!(
            (offers.login_refusal(), offers.write_refusal(), offers.quick_unlock_refusal()),
            (None, None, None),
            "(server account): expected no refusal"
        );
        assert_eq!(offers.source_words(), None, "(server account): expected no source line");
    }

    #[test]
    fn a_database_refuses_with_the_words_the_daemon_uses() {
        let status = vault(VaultKind::Keepass, READ_ONLY, VaultState::Locked);
        let offers = VaultOffers::of(&status);
        assert!(!offers.login() && !offers.sync() && !offers.write() && !offers.quick_unlock());
        assert_eq!(
            offers.login_refusal().as_deref(),
            Some(
                "(vault ~/work.kdbx): expected a vault with an account on a server to log in | \
                 received: a KeePass database file"
            )
        );
        assert_eq!(
            offers.write_refusal().as_deref(),
            Some(
                "(vault ~/work.kdbx): expected a vault chaveiro changes to write to it | \
                 received: a KeePass database file"
            )
        );
        assert_eq!(
            offers.quick_unlock_refusal().as_deref(),
            Some(
                "(vault ~/work.kdbx): expected a vault that seals its key under a system \
                 credential to turn quick unlock on | received: a KeePass database file"
            )
        );
        assert_eq!(offers.source_words().as_deref(), Some("KeePass database, read only"));
    }

    #[test]
    fn the_source_is_named_in_the_language_and_the_daemon_refusal_is_left_alone() {
        let status = vault(VaultKind::Keepass, READ_ONLY, VaultState::Locked);
        let offers = VaultOffers::of(&status);
        with_language(Language::BrazilianPortuguese, || {
            assert_eq!(offers.kind_name(), Some("banco de dados KeePass"));
            assert_eq!(
                offers.source_words().as_deref(),
                Some("banco de dados KeePass, somente leitura")
            );
            // The refusal is the daemon's sentence, printed as it comes.
            assert_eq!(
                offers.login_refusal().as_deref(),
                with_language(Language::English, || offers.login_refusal()).as_deref()
            );
        });
    }

    #[test]
    fn a_database_that_cannot_be_read_is_unavailable_with_its_reason() {
        let mut status = vault(VaultKind::Keepass, READ_ONLY, VaultState::LoggedOut);
        status.reason = Some("the file does not exist".into());
        let offers = VaultOffers::of(&status);
        assert!(offers.unavailable(), "(missing database): expected unavailable");
        assert_eq!(
            offers.unavailable_words(),
            "(vault ~/work.kdbx): expected the database to be readable | received: the file does \
             not exist"
        );
        let locked = VaultStatus { state: VaultState::Locked, ..status };
        assert!(!VaultOffers::of(&locked).unavailable(), "(locked database): expected it readable");
    }

    #[test]
    fn a_kind_from_a_newer_daemon_is_named_without_guessing_its_flags() {
        let status = vault(
            VaultKind::Other,
            VaultSupport { login: true, sync: false, write: true, quick_unlock: true },
            VaultState::Unlocked,
        );
        let offers = VaultOffers::of(&status);
        assert_eq!(
            offers.source_words().as_deref(),
            Some("source of a kind this chaveiro does not know")
        );
        assert!(offers.login() && !offers.sync(), "(flags): expected them taken as sent");
    }
}
