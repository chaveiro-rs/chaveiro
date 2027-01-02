// SPDX-License-Identifier: GPL-3.0-or-later

//! Unlocking a key file ahead of its first use: `chaveiro ssh unlock`.
//!
//! The passphrase is asked for and the key kept exactly as the first signature would do
//! it, through the same dialog, retention and audit, so the key that results behaves the
//! same: it shows as unlocked, its retention runs out, the sweep wipes it, and a session
//! event locks it. What differs is who may be asked: the client's terminal, when no
//! dialog can open and the key's policy allows it.

use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome};
use chaveiro_core::engine::{Ask, AskPlan, Prompter, Protection, RetentionOffer};
use chaveiro_core::policy::{Origin, PromptMode, Retention};
use chaveiro_prompt_proto as proto;

use chaveiro_core::refusal_pause::PausedRetry;

use super::{
    Agent, Approver, Described, DialogAbout, KeyEntry, LOCKED_MEANWHILE, LockedMeanwhile,
    RECENTLY_DENIED, Requester, USER_DENIED, audit_process, policy_in_effect, subject_of,
};

/// How `chaveiro ssh unlock` ended when it did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUnlocked {
    /// The passphrase was typed now, and the key is kept this long.
    Now(Retention),
    /// The key was unlocked already. `remaining` as in [`super::KeyState::Unlocked`].
    Already {
        /// Time until the key locks itself, `None` for the session.
        remaining: Option<Duration>,
    },
}

/// Why `chaveiro ssh unlock` did not unlock a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUnlockRefusal {
    /// No key has that name.
    UnknownKey,
    /// The key is a vault item: the vault is what unlocks.
    VaultKey,
    /// The key file has no passphrase, so there is nothing to unlock.
    Unprotected,
    /// The key's device keeps the private key and signs itself: nothing is unlocked.
    OnDevice,
    /// The policy keeps nothing unlocked: `gate = "passphrase"` or `max_retain = "never"`.
    RetainsNothing,
    /// Only a terminal could be asked, and the key is `prompt = "gui-only"`.
    GuiOnly,
    /// Nobody can be asked: no dialog, and no terminal offered.
    NoPrompter,
    /// The user refused this unlock to the same process a moment ago, so it was refused
    /// without asking again.
    RecentlyDenied,
    /// The user did not give the passphrase: the reason as the audit log names it.
    NotApproved(&'static str),
    /// A lock came while the passphrase was checked, so the key stays locked.
    LockedMeanwhile,
    /// The passphrase was right and the key was not kept: a reload while the dialog was open
    /// removed it or changed its policy, or it could not be sealed in memory.
    NotKept,
    /// The key could not be read or decrypted: the reason as the audit log names it.
    Failed(&'static str),
}

impl KeyUnlockRefusal {
    /// Stable identifier for the audit log.
    #[must_use]
    pub const fn audit_reason(self) -> &'static str {
        match self {
            Self::UnknownKey => "unknown-key",
            Self::VaultKey => "vault-key",
            Self::Unprotected => "unprotected",
            Self::OnDevice => "on-device",
            Self::RetainsNothing => "retains-nothing",
            Self::GuiOnly => "gui-only",
            Self::NoPrompter => "no-prompter",
            Self::RecentlyDenied => RECENTLY_DENIED,
            Self::LockedMeanwhile => LOCKED_MEANWHILE,
            Self::NotKept => "key-unavailable",
            Self::NotApproved(reason) | Self::Failed(reason) => reason,
        }
    }

    const fn audit_outcome(self) -> AuditOutcome {
        match self {
            Self::NotApproved(_) => AuditOutcome::Denied,
            Self::NotKept | Self::Failed(_) => AuditOutcome::Failed,
            _ => AuditOutcome::Refused,
        }
    }
}

/// What a dialog shows for an unlock asked from this machine.
fn local_unlock() -> Described {
    Described {
        origin: Origin::Local,
        required_origins: vec![Origin::Local],
        audit_origin: Origin::Local.label(),
        prompt_origin: proto::Origin::Local,
        action: proto::Action::Unlock,
        purpose_label: "unlock".to_owned(),
        host_label: None,
    }
}

/// The retention choices for an unlock under `max_retain` and `retain`, cut to `wanted`
/// when the user asked for a shorter time.
fn unlock_offer(
    max_retain: Retention,
    retain: Retention,
    wanted: Option<Retention>,
) -> RetentionOffer {
    let ceiling = wanted.map_or(max_retain, |wanted| wanted.min(max_retain));
    let default = wanted.unwrap_or(retain).min(ceiling);
    RetentionOffer { choices: Retention::choices(ceiling, default), default }
}

impl Agent {
    /// Unlocks the file key named `name` and keeps it as its policy allows, or for
    /// `wanted` when that is shorter. The dialog asks when it can open; else `terminal`,
    /// the terminal of the client that asked, unless the key is `gui-only`.
    ///
    /// Origins are not checked: an unlock signs nothing, and each later signature is
    /// judged by where it comes from.
    ///
    /// # Errors
    ///
    /// See [`KeyUnlockRefusal`]. Every refusal is in the audit log, as is the unlock.
    pub fn unlock_key(
        &self,
        name: &str,
        wanted: Option<Retention>,
        requester: &Requester,
        terminal: Option<&dyn Approver>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<KeyUnlocked, KeyUnlockRefusal> {
        let mut event = AuditEvent {
            subject: Some(name.to_owned()),
            purpose: Some("unlock".to_owned()),
            origin: Some(Origin::Local.label()),
            process: requester.process.as_ref().map(audit_process),
            ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Refused)
        };
        let process = requester.lineage.as_ref().map(|lineage| &lineage.process);
        let described = local_unlock();
        let mut turn: Option<MutexGuard<'_, ()>> = None;
        loop {
            // Looked up again on every round, as for a signature: a reload while this waited
            // in line may have given the name another key, or the key another policy.
            let Some(entry) = self.entry_where(|entry| entry.name == name) else {
                return Err(self.refuse_unlock(event, KeyUnlockRefusal::UnknownKey));
            };
            event.subject_id = Some(entry.public.fingerprint.clone());
            if entry.kind == proto::KeySource::Vault {
                return Err(self.refuse_unlock(event, KeyUnlockRefusal::VaultKey));
            }
            match entry.source.protection() {
                Protection::Passphrase => {}
                Protection::Device => {
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::OnDevice));
                }
                Protection::Unprotected | Protection::MasterPassword => {
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::Unprotected));
                }
            }
            let about = DialogAbout::question(&subject_of(&entry), &described.action);
            let policy = policy_in_effect(&entry);
            if policy.gate.retypes_secret() || policy.max_retain == Retention::Never {
                return Err(self.refuse_unlock(event, KeyUnlockRefusal::RetainsNothing));
            }
            if let Some(remaining) = self.retained_remaining(&entry) {
                return Ok(KeyUnlocked::Already { remaining });
            }
            // Checked before the wait in line and after it, as for a signature.
            if let Some(retry) = self.paused_retry(&about, process) {
                return Err(self.refuse_unlock_paused(event, retry));
            }
            if turn.is_none() {
                // Wait for the dialog in front of this one, then look again: it may have
                // been a signature that unlocked this very key.
                turn = Some(self.prompt_turn.lock().unwrap_or_else(PoisonError::into_inner));
                if cancelled() {
                    return Err(
                        self.refuse_unlock(event, KeyUnlockRefusal::NotApproved("cancelled"))
                    );
                }
                continue;
            }

            let approver = match self.approver_for(true, terminal) {
                Some((_, Prompter::Terminal)) if policy.prompt == PromptMode::GuiOnly => {
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::GuiOnly));
                }
                Some((approver, _)) => approver,
                None => return Err(self.refuse_unlock(event, KeyUnlockRefusal::NoPrompter)),
            };
            let plan = AskPlan {
                ask: Ask::Passphrase,
                retention: Some(unlock_offer(policy.max_retain, policy.retain, wanted)),
                offer_burst: false,
                offer_sign_session: None,
            };
            let locks_seen = self.state().locks_of(&entry);
            let approved = self.prompt(
                approver, &entry, &described, requester, &plan, false, locks_seen, cancelled,
            );
            let approved = match approved {
                Ok(approved) => approved,
                Err((_, LOCKED_MEANWHILE)) => {
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::LockedMeanwhile));
                }
                Err((AuditOutcome::Failed, reason)) => {
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::Failed(reason)));
                }
                Err((_, reason)) => {
                    if reason == USER_DENIED {
                        self.pause_after_denial(about, process);
                    }
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::NotApproved(reason)));
                }
            };
            // The plan offers a retention, so an approval carries one: what the dialog
            // picked, or the default for a terminal, which picks nothing.
            let retained = approved.retain.unwrap_or(Retention::Never);
            // Counted from the answer, as for a signature.
            let now = self.clock.now();
            let kept = approved.key.as_ref().map_or(Ok(false), |key| {
                self.apply(&entry, key, &Origin::Local, None, None, &approved, &policy, now)
            });
            drop(turn);
            match kept {
                Ok(true) => {}
                Ok(false) => return Err(self.refuse_unlock(event, KeyUnlockRefusal::NotKept)),
                Err(LockedMeanwhile) => {
                    return Err(self.refuse_unlock(event, KeyUnlockRefusal::LockedMeanwhile));
                }
            }
            event.outcome = AuditOutcome::Allowed;
            event.approval = Some("passphrase".to_owned());
            self.audit.record(event);
            return Ok(KeyUnlocked::Now(retained));
        }
    }

    fn refuse_unlock(&self, mut event: AuditEvent, refusal: KeyUnlockRefusal) -> KeyUnlockRefusal {
        event.outcome = refusal.audit_outcome();
        event.reason = Some(refusal.audit_reason().to_owned());
        self.audit.record(event);
        refusal
    }

    /// As [`Agent::refuse_paused`], for an unlock.
    fn refuse_unlock_paused(&self, event: AuditEvent, retry: PausedRetry) -> KeyUnlockRefusal {
        match retry {
            PausedRetry::First => self.refuse_unlock(event, KeyUnlockRefusal::RecentlyDenied),
            PausedRetry::Later => KeyUnlockRefusal::RecentlyDenied,
        }
    }

    /// How long `entry` stays unlocked when it is retained and not expired: `Some(None)`
    /// for the session. A retention that ran out is dropped, as the sweep would.
    pub(super) fn retained_remaining(&self, entry: &Arc<KeyEntry>) -> Option<Option<Duration>> {
        let now = self.clock.now();
        let mut state = self.state();
        let slot = state.slot_mut(entry)?;
        match &slot.retained {
            Some(retained) if retained.is_live(now) => Some(retained.remaining(now)),
            Some(_) => {
                slot.retained = None;
                drop(state);
                self.keys_changed();
                None
            }
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Retention = Retention::For(Duration::from_secs(3600));
    const DAY: Retention = Retention::For(Duration::from_secs(24 * 3600));

    #[test]
    fn an_unlock_offers_the_policy_unless_asked_for_less() {
        let offer = unlock_offer(DAY, HOUR, None);
        assert_eq!((offer.default, offer.choices.last()), (HOUR, Some(&DAY)));

        // --for is both the default and the ceiling.
        let offer = unlock_offer(Retention::Session, HOUR, Some(DAY));
        assert_eq!((offer.default, offer.choices.last()), (DAY, Some(&DAY)));

        // Asking for more than max_retain gets max_retain.
        let offer = unlock_offer(HOUR, HOUR, Some(Retention::Session));
        assert_eq!((offer.default, offer.choices.last()), (HOUR, Some(&HOUR)));
    }
}
