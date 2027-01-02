// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock of a KeePass database: the composite key sealed under a system
//! credential, in the envelope an account's user key is sealed in
//! ([`QuickUnlockEntries`]), with its limits and its refusals.
//!
//! What is sealed is the digest of the password and the key file, not the key the
//! derivation gives: clients draw new seeds on every save, and that key would open one
//! save only. The envelope is bound to the path of the database and of its key file, so
//! it opens for no other database. A database whose password changed no longer opens
//! with what the envelope holds, and the envelope is then deleted.
//!
//! A quick unlock derives the database's key as a password unlock does, after the system
//! prompt and without the account.

use chaveiro_kdbx::CompositeKey;
use chaveiro_vault::account::{
    Clock, OpenedQuickUnlockKey, ProviderError, QuickUnlockEntries, QuickUnlockError,
    QuickUnlockForget, QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockOpenFailure,
    QuickUnlockRefusal, QuickUnlockStatus, QuickUnlockWording, SystemClock, TokenStore,
    source_binding, source_credential_id, source_sealed_key, source_secret, system_rng,
};

use super::{
    KeePassAccount, KeePassLocation, OpenFailure, OpenedFile, candidate_keys, open_database,
    password_is_in_key, read_database_file,
};
use crate::vault::{
    QuickUnlockEnrolment, QuickUnlockFailure, QuickUnlockHandoff, QuickUnlockPrompt, VaultError,
    VaultQuickUnlocking, VaultState, VaultWarning,
};

/// What kind of source the binding and the credential are for.
const SOURCE_KIND: &str = "keepass-database";

/// How an envelope that no longer opens is explained for a database.
const WORDING: QuickUnlockWording<'static> =
    QuickUnlockWording { changed: "the database or its key file", source: "database" };

/// Where the envelope is kept, and how the system credential that opens it is deleted.
pub(super) struct QuickUnlockStore {
    pub(super) tokens: Box<dyn TokenStore>,
    /// Deletes the system credential named by the id it is given.
    pub(super) forget: QuickUnlockForget,
}

/// What ties the envelope to this database: the paths that name it.
fn binding_of(location: &KeePassLocation) -> [u8; 32] {
    let key_file = location.key_file.as_ref().map(|file| file.as_os_str().as_encoded_bytes());
    source_binding(
        SOURCE_KIND,
        &[location.database.as_os_str().as_encoded_bytes(), key_file.unwrap_or_default()],
    )
}

fn credential_id_of(location: &KeePassLocation) -> String {
    source_credential_id(SOURCE_KIND, &[location.database.as_os_str().as_encoded_bytes()])
}

/// What the prompt of a quick unlock brought back.
struct QuickAnswer {
    generation: u64,
    limits: QuickUnlockLimits,
    outcome: Result<Unsealed, QuickUnlockOpenFailure>,
}

/// An envelope that opened, and what its key did to the database file.
struct Unsealed {
    opened: OpenedQuickUnlockKey,
    key: CompositeKey,
    file: Result<OpenedFile, OpenFailure>,
}

/// A new credential and the key it will seal, proved against the database.
struct Enrolled {
    generation: u64,
    enrolment: chaveiro_vault::account::QuickUnlockEnrolment,
}

fn unavailable(error: impl std::fmt::Display) -> QuickUnlockFailure {
    QuickUnlockFailure::Unavailable(error.to_string())
}

fn superseded() -> QuickUnlockFailure {
    QuickUnlockFailure::Superseded(
        QuickUnlockError::Superseded {
            received: "the vault locked, unlocked or changed since".to_owned(),
        }
        .to_string(),
    )
}

/// A provider failure that keeps the envelope.
fn provider_failure(error: &ProviderError) -> QuickUnlockFailure {
    match error {
        ProviderError::Cancelled => QuickUnlockFailure::Cancelled,
        other => unavailable(other),
    }
}

impl KeePassAccount {
    /// Deletes the envelope and its system credential, as every path that gives up on
    /// them does, and says why as the failure the caller returns.
    pub(super) fn drop_quick_unlock(&self, reason: &str) -> QuickUnlockFailure {
        if let Some(store) = &self.quick_unlock {
            let _ = QuickUnlockEntries::new(store.tokens.as_ref()).delete_entries();
            (store.forget)(&credential_id_of(&self.location));
        }
        QuickUnlockFailure::Invalidated(
            QuickUnlockError::Invalidated { reason: reason.to_owned() }.to_string(),
        )
    }

    /// The failure for a refusal of the entries, after doing what the refusal asks.
    fn refused(&self, refusal: QuickUnlockRefusal) -> QuickUnlockFailure {
        match refusal {
            QuickUnlockRefusal::NotEnrolled => QuickUnlockFailure::NotEnrolled,
            QuickUnlockRefusal::Invalid { reason } => self.drop_quick_unlock(&reason),
            QuickUnlockRefusal::Expired { max_age_seconds } => {
                let _ = self.drop_quick_unlock("the age limit ran out");
                QuickUnlockFailure::Expired { max_age_seconds }
            }
            other @ QuickUnlockRefusal::Store(_) => unavailable(other),
        }
    }

    /// Notes that `key` just opened the database from a typed password, which is what
    /// the age limit of quick unlock counts from. `opened_the_file` is false for a
    /// password that was only checked, which is noted at most once an hour.
    pub(super) fn password_proved(&self, key: &CompositeKey, opened_the_file: bool) {
        let Some(store) = &self.quick_unlock else { return };
        let Ok(sealed) = source_sealed_key(key.expose_digest()) else { return };
        let entries = QuickUnlockEntries::new(store.tokens.as_ref());
        let (binding, now) = (binding_of(&self.location), SystemClock.now_unix());
        if opened_the_file {
            entries.record_password_proof(&sealed, &binding, now);
        } else {
            entries.refresh_password_proof(&sealed, &binding, now);
        }
    }
}

impl VaultQuickUnlocking for KeePassAccount {
    fn start_quick_unlock(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockPrompt, QuickUnlockFailure> {
        let Some(store) = &self.quick_unlock else { return Err(QuickUnlockFailure::NotEnrolled) };
        if !matches!(crate::vault::VaultAccount::state(self), VaultState::Locked { .. }) {
            return Err(unavailable(
                "(quick unlock): expected a locked vault | received: one that is unlocked, or \
                 whose database is not there",
            ));
        }
        let sealed = QuickUnlockEntries::new(store.tokens.as_ref())
            .read(limits, SystemClock.now_unix())
            .map_err(|refusal| self.refused(refusal))?;
        let (generation, limits) = (self.generation, *limits);
        let location = self.location.clone();
        let binding = binding_of(&location);
        Ok(QuickUnlockPrompt {
            challenge: *sealed.challenge(),
            derive: Box::new(move |provider, context| {
                let outcome =
                    sealed.derive(provider, context, &binding, &WORDING).and_then(|opened| {
                        // A sealing failure is the agent's, not the envelope's: it is kept.
                        let user_key = opened.user_key().map_err(|error| {
                            QuickUnlockOpenFailure::Provider(ProviderError::Failed {
                                reason: error.to_string(),
                            })
                        })?;
                        let Some(digest) = source_secret(&user_key) else {
                            return Err(QuickUnlockOpenFailure::Unusable {
                                reason: "the envelope holds another kind of key than a \
                                         database's"
                                    .to_owned(),
                            });
                        };
                        let key = CompositeKey::copied_from_digest(&digest);
                        // The slow part, here so the account is free meanwhile.
                        let file = read_database_file(&location.database)
                            .map_err(OpenFailure::Unavailable)
                            .and_then(|(bytes, stamp)| {
                                open_database(&location, &bytes, stamp, &key)
                            });
                        Ok(Unsealed { opened, key, file })
                    });
                QuickUnlockHandoff::new(QuickAnswer { generation, limits, outcome })
            }),
        })
    }

    fn finish_quick_unlock(
        &mut self,
        answer: QuickUnlockHandoff,
    ) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
        let Some(QuickAnswer { generation, limits, outcome }) = answer.into_inner() else {
            return Err(unavailable(
                "(quick unlock result): expected the result of this database's own prompt | \
                 received: one from another kind of vault",
            ));
        };
        if generation != self.generation || self.unlocked.is_some() {
            return Err(superseded());
        }
        let Unsealed { opened, key, file } = match outcome {
            Ok(unsealed) => unsealed,
            Err(QuickUnlockOpenFailure::Provider(ProviderError::CredentialGone { reason })) => {
                return Err(
                    self.drop_quick_unlock(&format!("the system credential is gone ({reason})"))
                );
            }
            Err(QuickUnlockOpenFailure::Provider(error)) => return Err(provider_failure(&error)),
            Err(QuickUnlockOpenFailure::Unusable { reason }) => {
                return Err(self.drop_quick_unlock(&reason));
            }
        };
        // Against the record that verified, so the stored text cannot extend the limit.
        opened
            .check_age(&limits, SystemClock.now_unix())
            .map_err(|refusal| self.refused(refusal))?;
        let file = match file {
            Ok(file) => file,
            Err(OpenFailure::WrongKey) => {
                return Err(self.drop_quick_unlock(
                    "the database no longer opens with the password quick unlock was turned on \
                     with",
                ));
            }
            // The file cannot be read now: the envelope is as good as it was.
            Err(OpenFailure::Unavailable(reason)) => return Err(unavailable(reason)),
        };
        // Sealed before the unlock is counted: one that fails here uses up none of them.
        let sealed = self.seal_read(file, &key).map_err(unavailable)?;
        if let Some(store) = &self.quick_unlock {
            QuickUnlockEntries::new(store.tokens.as_ref())
                .count_unlock(&opened, &limits, &binding_of(&self.location), &mut system_rng())
                .map_err(unavailable)?;
        }
        self.generation += 1;
        // The envelope does not say what the key was made of, so it is worked out from the
        // key: one that is what an empty password gives, with or without the key file,
        // holds no secret.
        self.password_in_key = password_is_in_key(&self.location, &key);
        Ok(self.take_sealed(sealed))
    }

    fn start_enable_quick_unlock(&mut self) -> Result<QuickUnlockEnrolment, QuickUnlockFailure> {
        if matches!(crate::vault::VaultAccount::state(self), VaultState::LoggedOut { .. }) {
            return Err(unavailable(
                "(quick unlock): expected the database file | received: none to prove the \
                 password against",
            ));
        }
        let challenge =
            chaveiro_vault::account::QuickUnlockEnrolment::new_challenge(&mut system_rng());
        let generation = self.generation;
        let location = self.location.clone();
        Ok(QuickUnlockEnrolment {
            challenge,
            enrol: Box::new(move |password, provider, context| {
                // The password is proved against the file itself: whatever is sealed opens
                // the database later with nobody typing anything.
                let candidates =
                    candidate_keys(&location, &password).map_err(|error| match error {
                        VaultError::WrongPassword => QuickUnlockFailure::WrongPassword,
                        VaultError::Unavailable(reason) => unavailable(reason),
                    })?;
                drop(password);
                let key = proved_key(&location, candidates)?;
                let sealed = source_sealed_key(key.expose_digest()).map_err(unavailable)?;
                // Not held while the provider asks the user.
                drop(key);
                let enrolment = chaveiro_vault::account::QuickUnlockEnrolment::enrol(
                    provider, challenge, context, sealed,
                )
                .map_err(|error| match error {
                    // A credential that is gone at enrolment is a failure to make one.
                    ProviderError::CredentialGone { reason } => {
                        unavailable(ProviderError::Failed { reason })
                    }
                    other => provider_failure(&other),
                })?;
                Ok(QuickUnlockHandoff::new(Enrolled { generation, enrolment }))
            }),
        })
    }

    fn finish_enable_quick_unlock(
        &mut self,
        enrolled: QuickUnlockHandoff,
    ) -> Result<(), QuickUnlockFailure> {
        let Some(Enrolled { generation, enrolment }) = enrolled.into_inner() else {
            return Err(unavailable(
                "(quick unlock enrolment): expected the result of this database's own prompt | \
                 received: one from another kind of vault",
            ));
        };
        if generation != self.generation {
            return Err(superseded());
        }
        let Some(store) = &self.quick_unlock else { return Err(QuickUnlockFailure::NotEnrolled) };
        QuickUnlockEntries::new(store.tokens.as_ref())
            .store_enrolment(
                &enrolment,
                &binding_of(&self.location),
                SystemClock.now_unix(),
                &mut system_rng(),
            )
            .map_err(unavailable)
    }

    fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError> {
        // A quick unlock or an enrolment on its way would write the envelope back.
        self.generation += 1;
        let deleted = match &self.quick_unlock {
            Some(store) => QuickUnlockEntries::new(store.tokens.as_ref()).delete_entries(),
            None => Ok(()),
        };
        provider.forget();
        deleted.map_err(|error| VaultError::Unavailable(error.to_string()))
    }

    fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError> {
        let Some(store) = &self.quick_unlock else { return Ok(QuickUnlockStatus::NotEnrolled) };
        QuickUnlockEntries::new(store.tokens.as_ref())
            .status(limits, SystemClock.now_unix())
            .map_err(|error| VaultError::Unavailable(error.to_string()))
    }

    fn quick_unlock_credential_id(&self) -> Option<String> {
        (!matches!(crate::vault::VaultAccount::state(self), VaultState::LoggedOut { .. }))
            .then(|| credential_id_of(&self.location))
    }
}

/// The first of `candidates` that opens the database at `location`, read now.
fn proved_key(
    location: &KeePassLocation,
    candidates: Vec<CompositeKey>,
) -> Result<CompositeKey, QuickUnlockFailure> {
    let (bytes, stamp) = read_database_file(&location.database).map_err(unavailable)?;
    for key in candidates {
        match open_database(location, &bytes, stamp, &key) {
            Ok(_) => return Ok(key),
            Err(OpenFailure::WrongKey) => {}
            Err(OpenFailure::Unavailable(reason)) => return Err(unavailable(reason)),
        }
    }
    Err(QuickUnlockFailure::WrongPassword)
}
