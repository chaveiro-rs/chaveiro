// SPDX-License-Identifier: GPL-3.0-or-later

//! What a request keeps of a secret while one of its dialogs is open.
//!
//! A dialog stays open for as long as the user takes, and the vault can lock meanwhile. A
//! request that can read its secret again drops it before it asks. One that cannot, since
//! the secret came from a file's password or was typed, seals it with
//! [`VaultService::seal_while_waiting`]: the key is the vault's to drop, so whatever closes
//! the vault ends what was sealed, at that moment and not when the dialog is answered. A
//! login has no unlocked vault to end it with: it seals the master password as a
//! [`WaitingPassword`], for as long as the login itself goes on.

use std::fmt;

use chaveiro_core::seal::{SEAL_BATCH_BYTES, SealError, SealedValue, SealingSession};
use zeroize::Zeroizing;

use super::{VaultError, VaultService};

/// A secret sealed for the time a request waits, by [`VaultService::seal_while_waiting`].
/// It opens until the vault is closed: locked, logged out or logged in anew.
pub(crate) struct WaitingSecret<'a> {
    service: &'a VaultService,
    session: u64,
    /// The secret in parts, so that opening a whole file pins no more than one part.
    parts: Vec<SealedValue>,
}

impl fmt::Debug for WaitingSecret<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaitingSecret").field("session", &self.session).finish_non_exhaustive()
    }
}

impl WaitingSecret<'_> {
    /// The secret, in a buffer wiped when dropped.
    ///
    /// # Errors
    /// [`SealError::SessionEnded`] once the vault was closed.
    pub(crate) fn open(&self) -> Result<Zeroizing<Vec<u8>>, SealError> {
        // Sized up front: a buffer that grew would free what it held unwiped.
        let length = self.parts.iter().map(SealedValue::len).sum();
        let mut secret = Zeroizing::new(Vec::with_capacity(length));
        for part in &self.parts {
            secret.extend_from_slice(part.unseal()?.expose());
        }
        Ok(secret)
    }
}

impl Drop for WaitingSecret<'_> {
    fn drop(&mut self) {
        self.service.closings().waiting.remove(&self.session);
    }
}

/// The master password of a login, sealed while its second step waits for the user: the
/// server asks for it again with the code. It opens until it is dropped. A lock does not end
/// it, as the vault is not open yet.
#[derive(Debug)]
pub(super) struct WaitingPassword {
    // Held for its lifetime: dropping it is what makes the password stop opening.
    _session: SealingSession,
    password: SealedValue,
}

impl WaitingPassword {
    /// Seals `password`. The caller drops its own copy.
    ///
    /// # Errors
    /// The [`SealError`] when nothing seals.
    pub(super) fn seal(password: &str) -> Result<Self, SealError> {
        let session = SealingSession::start()?;
        Ok(Self { password: session.seal(password.as_bytes())?, _session: session })
    }

    /// The password, for one request to the server, wiped when dropped.
    ///
    /// # Errors
    /// The [`SealError`] of a backend that fails.
    pub(super) fn open(&self) -> Result<Zeroizing<String>, SealError> {
        let opened = self.password.unseal()?;
        // What was sealed is a `str`, so this copies it as it is.
        Ok(Zeroizing::new(String::from_utf8_lossy(opened.expose()).into_owned()))
    }
}

impl VaultService {
    /// Seals `secret` for a request that is about to wait for the user. The caller drops
    /// its own copy.
    ///
    /// # Errors
    /// [`VaultError::Unavailable`] when the vault is not unlocked, or nothing seals.
    pub(crate) fn seal_while_waiting(
        &self,
        secret: &[u8],
    ) -> Result<WaitingSecret<'_>, VaultError> {
        let unavailable = |error: SealError| VaultError::Unavailable(error.to_string());
        let session = SealingSession::start().map_err(unavailable)?;
        let parts: Vec<&[u8]> = if secret.is_empty() {
            // One empty part, so that an empty secret ends with the vault too.
            vec![secret]
        } else {
            secret.chunks(SEAL_BATCH_BYTES).collect()
        };
        let parts = session.seal_all(&parts).map_err(unavailable)?;
        // Under the account, so that no lock comes between the look and the insert.
        let account = self.account();
        if !account.state().is_unlocked() {
            return Err(VaultError::Unavailable(
                "(secret of a request that waits): expected an unlocked vault | received: one \
                 that is not"
                    .to_owned(),
            ));
        }
        let id = session.id();
        self.closings().waiting.insert(id, session);
        Ok(WaitingSecret { service: self, session: id, parts })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::{FakeVaultAccount, service};

    #[test]
    fn a_waiting_secret_opens_whole_until_the_vault_is_closed() {
        // Over two parts, and none at all, as an empty master password is.
        for secret in [vec![7_u8; 2 * SEAL_BATCH_BYTES + 1], Vec::new()] {
            for (how, close) in [
                ("lock", (|service| assert!(service.lock("test"))) as fn(&VaultService)),
                ("logout", |service| service.logout().unwrap()),
            ] {
                let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
                let waiting = service.seal_while_waiting(&secret).unwrap();
                assert!(
                    *waiting.open().unwrap() == secret,
                    "({how}, {} bytes): expected them back",
                    secret.len()
                );

                close(&service);

                let after = waiting.open().map(|opened| opened.len());
                assert!(
                    matches!(after, Err(SealError::SessionEnded { .. })),
                    "({how}, {} bytes): expected the session ended | received: {after:?}",
                    secret.len()
                );
            }
        }
    }

    #[test]
    fn a_waiting_password_opens_as_it_was_typed_and_debug_does_not_show_it() {
        for typed in ["pass phrase \u{e7}\u{1f511}", ""] {
            let waiting = WaitingPassword::seal(typed).unwrap();
            assert_eq!(waiting.open().unwrap().as_str(), typed);
            let debug = format!("{waiting:?}");
            assert!(
                typed.is_empty() || !debug.contains(typed),
                "(debug output): expected no password | received: {debug}"
            );
        }
    }

    #[test]
    fn a_dropped_waiting_secret_ends_its_session() {
        let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());

        drop(service.seal_while_waiting(b"typed").unwrap());

        let held = service.closings().waiting.len();
        assert_eq!(held, 0, "(sessions kept): expected 0 | received: {held}");
    }

    #[test]
    fn a_locked_vault_seals_nothing_for_a_request_that_waits() {
        let (service, _changes) = service(FakeVaultAccount::locked());

        let refused = service.seal_while_waiting(b"typed").map(drop);

        assert!(
            matches!(&refused, Err(VaultError::Unavailable(why)) if why.contains("expected an unlocked vault")),
            "(locked vault): expected a refusal | received: {refused:?}"
        );
    }
}
