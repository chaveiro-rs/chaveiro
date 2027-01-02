// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock as the daemon runs it.
//!
//! The daemon never shows the Windows Hello prompt itself: the bundled dialog does, over
//! its own window, and sends back what Windows signed. Here are the system the credential
//! lives in ([`QuickUnlockSystem`]), the provider that hands the vault the dialog's answer
//! (`CheckAnswer`), and the words the dialog shows when a check does not unlock.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chaveiro_core::audit::AuditSink;
use chaveiro_core::config::Config;
use chaveiro_core::quick_unlock::{Mechanism, NOT_SUPPORTED};
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::hello;
use chaveiro_prompt_proto as prompt;
use prompt::Rejection;

use super::{
    Availability, CHALLENGE_LEN, PendingQuickUnlock, ProviderContext, ProviderError,
    QuickUnlockFailure, QuickUnlockKeyProvider, QuickUnlockLimits, VaultService,
};
use crate::diagnostics;

/// Where the system credential of quick unlock lives: Windows Hello, or a fake in tests.
/// Nothing here shows a prompt; signing is the dialog's.
pub trait QuickUnlockSystem: Send + Sync {
    /// Whether a quick unlock may be offered now, by what a single cheap check can tell:
    /// the system has Windows Hello and this is not a remote desktop session. The dialog
    /// finds out the rest, and falls back to the password.
    ///
    /// # Errors
    ///
    /// Why not, for the user.
    fn ready(&self) -> Result<(), String>;

    /// Whether quick unlock can be turned on: [`QuickUnlockSystem::ready`], and Windows
    /// Hello set up for this account. Takes up to a tenth of a second.
    fn availability(&self) -> Availability;

    /// Deletes the credential `name`. One that is gone already is no error; a failure is
    /// logged and changes nothing else, as the envelope it opened is gone.
    fn forget(&self, name: &str);

    /// What opens the vault in place of the password, for the words the user reads.
    fn mechanism(&self) -> Mechanism {
        Mechanism::WindowsHello
    }

    /// Whether the daemon asks the user itself, through [`QuickUnlockSystem::local_provider`]:
    /// Touch ID needs no window of the dialog to show its sheet. False where the bundled
    /// dialog runs the check, as Windows Hello does, over its own window.
    fn runs_in_daemon(&self) -> bool {
        false
    }

    /// The provider that asks the user in the daemon itself, for the credential `name`;
    /// `Some` when [`QuickUnlockSystem::runs_in_daemon`] and not
    /// [`QuickUnlockSystem::asks_pin`].
    fn local_provider(&self, name: &str) -> Option<Box<dyn QuickUnlockKeyProvider + '_>> {
        let _ = name;
        None
    }

    /// Whether the daemon asks for a PIN in its dialog before it asks the system, which
    /// then takes it through [`QuickUnlockSystem::provider_with_pin`].
    fn asks_pin(&self) -> bool {
        false
    }

    /// The provider of one call for the credential `name`, holding the PIN just typed;
    /// `Some` exactly when [`QuickUnlockSystem::asks_pin`].
    fn provider_with_pin(
        &self,
        name: &str,
        pin: zeroize::Zeroizing<String>,
    ) -> Option<Box<dyn QuickUnlockKeyProvider + '_>> {
        let _ = (name, pin);
        None
    }

    /// Whether a key held for the credential `name` also opens with the Mac's login
    /// password, as it was made. Where several keys are kept (an enrolment whose envelope
    /// may not have been written), `true` if any of them does: the answer is what someone
    /// with the login password might open, not what the newest key allows. `None` when
    /// there is no key, it cannot be read, or the system has no such choice, which is every
    /// system but Touch ID.
    fn key_accepts_login_password(&self, name: &str) -> Option<bool> {
        let _ = name;
        None
    }

    /// Drops the keys of `name` other than the one made for `challenge`, now that the
    /// envelope carrying `challenge` is written and the others open nothing. A failure is
    /// logged: the keys stay, and [`QuickUnlockSystem::key_accepts_login_password`] still
    /// counts them.
    fn drop_other_enrolments(&self, name: &str, challenge: &[u8; CHALLENGE_LEN]) {
        let _ = (name, challenge);
    }
}

/// Windows Hello, through `chaveiro-platform`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsHelloSystem;

impl QuickUnlockSystem for WindowsHelloSystem {
    fn ready(&self) -> Result<(), String> {
        if !cfg!(windows) {
            return Err(NOT_SUPPORTED.to_owned());
        }
        if hello::in_remote_session() {
            return Err(hello::REMOTE_SESSION.to_owned());
        }
        Ok(())
    }

    fn availability(&self) -> Availability {
        match hello::availability() {
            hello::HelloAvailability::Available => Availability::Available,
            hello::HelloAvailability::NotSupported => {
                Availability::Unavailable { reason: NOT_SUPPORTED.to_owned() }
            }
            hello::HelloAvailability::Unavailable { reason } => {
                Availability::Unavailable { reason }
            }
        }
    }

    fn forget(&self, name: &str) {
        // Elsewhere there is no credential, and a logout asks for one every time.
        if !cfg!(windows) {
            return;
        }
        if let Err(error) = hello::forget(name) {
            diagnostics::warning(format_args!(
                "quick unlock: the Windows Hello credential {name} could not be deleted: {error}"
            ));
        }
    }
}

/// Quick unlock as the configuration in effect sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuickUnlockSettings {
    /// What the envelope is judged by.
    pub(crate) limits: QuickUnlockLimits,
    /// `quick_unlock_max_age`, for the words of the warning.
    pub(crate) max_age: Duration,
    /// `quick_unlock_after_restart`.
    pub(crate) after_restart: bool,
    /// `quick_unlock_login_password`: the Touch ID key made by the next enrolment also
    /// opens with the Mac's login password.
    pub(crate) login_password: bool,
}

impl QuickUnlockSettings {
    /// The settings `config` gives the vault called `vault`; the defaults when it has no
    /// table for it, as after a reload that dropped the table.
    pub(crate) fn of(config: &Config, vault: &str) -> Self {
        let (max_age, after_restart, login_password) = config.vault(vault).map_or(
            (
                chaveiro_core::config::VaultConfig::DEFAULT_QUICK_UNLOCK_MAX_AGE,
                chaveiro_core::config::VaultConfig::DEFAULT_QUICK_UNLOCK_AFTER_RESTART,
                chaveiro_core::config::VaultConfig::DEFAULT_QUICK_UNLOCK_LOGIN_PASSWORD,
            ),
            |vault| {
                (
                    vault.quick_unlock_max_age,
                    vault.quick_unlock_after_restart,
                    vault.quick_unlock_login_password,
                )
            },
        );
        Self {
            limits: QuickUnlockLimits { max_age_seconds: max_age.as_secs(), max_unlocks: None },
            max_age,
            after_restart,
            login_password,
        }
    }
}

/// What the SSH keys of a vault need to offer quick unlock in their own dialogs, shared
/// by every key of one key list: the key list is built again on each reload, so the
/// settings are those in effect.
pub struct VaultKeyQuickUnlock {
    pub(crate) system: Arc<dyn QuickUnlockSystem>,
    pub(crate) settings: QuickUnlockSettings,
    /// Where the unlock is recorded.
    pub(crate) audit: Arc<dyn AuditSink>,
    /// The vault's server, for the daemon's log.
    pub(crate) server: String,
    /// The vault's name in the unlock record, as [`crate::daemon::OpenVault::audit_name`].
    pub(crate) vault: Option<String>,
}

impl fmt::Debug for VaultKeyQuickUnlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyQuickUnlock")
            .field("settings", &self.settings)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

/// What a dialog that asks for the master password is offered of quick unlock.
#[derive(Default)]
pub(crate) struct VaultQuickUnlockOffer<'vault> {
    /// The Windows Hello check the dialog runs first, and the quick unlock it finishes.
    /// `None` when quick unlock is off or cannot run here: the dialog then asks for the
    /// master password alone.
    pub(crate) check: Option<(prompt::QuickUnlock, PendingQuickUnlock<'vault>)>,
    /// The line the dialog shows about quick unlock, such as that it just turned off.
    pub(crate) notice: Option<String>,
}

/// What a master password dialog of `service` is offered of quick unlock under
/// `settings`, with the credential in `system`. The caller has made sure the dialog runs
/// Windows Hello. `give_up` ends the wait for another quick unlock's dialog; `server`
/// names the vault in the daemon's log.
///
/// Nothing is offered when quick unlock is off, after a restart that wants the password
/// first, or where Windows Hello cannot run (a remote session). An envelope past its age
/// limit is gone after this call, and the offer carries the notice that says so.
pub(crate) fn offer_quick_unlock<'vault>(
    service: &'vault VaultService,
    system: &dyn QuickUnlockSystem,
    settings: &QuickUnlockSettings,
    server: &str,
    give_up: &dyn Fn() -> bool,
) -> VaultQuickUnlockOffer<'vault> {
    let nothing = VaultQuickUnlockOffer::default;
    if password_comes_first(service, settings) {
        return nothing();
    }
    if let Err(reason) = system.ready() {
        diagnostics::info(format_args!("vault {server}: quick unlock not offered: {reason}"));
        return nothing();
    }
    let Some(credential) = service.quick_unlock_credential() else {
        return nothing();
    };
    match startable_quick_unlock(service, &settings.limits, server, give_up) {
        Ok(Some(pending)) => {
            let check = check(prompt::QuickUnlockMode::Unlock, credential, pending.challenge());
            VaultQuickUnlockOffer { check: Some((check, pending)), notice: None }
        }
        Ok(None) => nothing(),
        Err(notice) => VaultQuickUnlockOffer { check: None, notice: Some(notice) },
    }
}

/// Whether quick unlock of `service` waits for the master password first: the
/// configuration asks for one after a restart, and none was proved since.
pub(crate) fn password_comes_first(service: &VaultService, settings: &QuickUnlockSettings) -> bool {
    !settings.after_restart && !service.password_proved_since_start()
}

/// Starts the quick unlock of `service` that a dialog or the daemon can run now; `None`
/// when there is none. The error is the line for the password dialog when the age limit
/// just turned quick unlock off: the user expects the system's check, so say why it is not
/// there. `server` names the vault in the daemon's log, and `give_up` ends the wait for
/// another quick unlock's dialog.
pub(crate) fn startable_quick_unlock<'vault>(
    service: &'vault VaultService,
    limits: &QuickUnlockLimits,
    server: &str,
    give_up: &dyn Fn() -> bool,
) -> Result<Option<PendingQuickUnlock<'vault>>, String> {
    match service.start_quick_unlock_unless(limits, give_up) {
        Ok(pending) => Ok(pending),
        Err(QuickUnlockFailure::NotEnrolled) => Ok(None),
        Err(QuickUnlockFailure::Expired { max_age_seconds }) => {
            Err(chaveiro_core::quick_unlock::expired_notice(Duration::from_secs(max_age_seconds)))
        }
        Err(failure) => {
            diagnostics::info(format_args!("vault {server}: quick unlock not offered: {failure}"));
            Ok(None)
        }
    }
}

/// The check a dialog runs, for `credential` and `challenge`.
pub(crate) fn check(
    mode: prompt::QuickUnlockMode,
    credential: String,
    challenge: &[u8; CHALLENGE_LEN],
) -> prompt::QuickUnlock {
    prompt::QuickUnlock { mode, credential, challenge: STANDARD.encode(challenge) }
}

/// What the dialog's check brought back, as a provider the vault asks once: the vault
/// asks for the key after the user passed Windows Hello, not before.
pub(crate) struct CheckAnswer(Mutex<Option<Result<SecretBytes, ProviderError>>>);

impl CheckAnswer {
    /// The provider that answers with `answer`.
    pub(crate) fn new(answer: &prompt::QuickUnlockAnswer) -> Self {
        Self(Mutex::new(Some(provider_result(answer))))
    }

    fn take(&self) -> Result<SecretBytes, ProviderError> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take().unwrap_or_else(|| {
            Err(ProviderError::Failed {
                reason: "(dialog answer): expected to be asked once | received: a second \
                         time"
                    .to_owned(),
            })
        })
    }
}

impl QuickUnlockKeyProvider for CheckAnswer {
    fn availability(&self) -> Availability {
        Availability::Available
    }

    fn enrol(
        &self,
        _challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        self.take()
    }

    fn derive(
        &self,
        _challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        self.take()
    }
}

/// The provider of turning quick unlock off: it only forgets `credential`.
pub(crate) struct Forgetting<'system> {
    pub(crate) system: &'system dyn QuickUnlockSystem,
    pub(crate) credential: String,
}

impl QuickUnlockKeyProvider for Forgetting<'_> {
    fn availability(&self) -> Availability {
        self.system.availability()
    }

    fn enrol(
        &self,
        _challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        Err(ProviderError::Failed { reason: FORGETTING_ONLY.to_owned() })
    }

    fn derive(
        &self,
        _challenge: &[u8; CHALLENGE_LEN],
        _context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        Err(ProviderError::Failed { reason: FORGETTING_ONLY.to_owned() })
    }

    fn forget(&self) {
        self.system.forget(&self.credential);
    }
}

const FORGETTING_ONLY: &str =
    "(quick unlock provider): expected only a deletion | received: a request for the key";

/// The vault's view of what the dialog sent: the signature is the key material.
fn provider_result(answer: &prompt::QuickUnlockAnswer) -> Result<SecretBytes, ProviderError> {
    match answer {
        prompt::QuickUnlockAnswer::Signed { signature } => STANDARD
            .decode(signature.expose())
            .map(SecretBytes::new)
            .map_err(|_| ProviderError::Failed {
                reason: "(Windows Hello signature): expected base64 | received: something \
                             else"
                    .to_owned(),
            }),
        prompt::QuickUnlockAnswer::Cancelled => Err(ProviderError::Cancelled),
        prompt::QuickUnlockAnswer::Unavailable { reason } => {
            Err(ProviderError::Unavailable { reason: reason.clone() })
        }
        prompt::QuickUnlockAnswer::CredentialGone { reason } => {
            Err(ProviderError::CredentialGone { reason: reason.clone() })
        }
        prompt::QuickUnlockAnswer::Failed { reason } => {
            Err(ProviderError::Failed { reason: reason.clone() })
        }
        // The press of a button for a check the daemon runs carries no key material: the
        // daemon asks the system itself, so reaching here means the check was not one.
        prompt::QuickUnlockAnswer::Pressed => Err(ProviderError::Failed {
            reason: "(dialog answer): expected a signature | received: a press of a button \
                     for a check the daemon runs"
                .to_owned(),
        }),
    }
}

/// Why the dialog's check gave no usable signature, as the failure of a quick unlock;
/// `None` for one.
pub(crate) fn unsigned(answer: &prompt::QuickUnlockAnswer) -> Option<QuickUnlockFailure> {
    match provider_result(answer) {
        Ok(_) => None,
        Err(ProviderError::Cancelled) => Some(QuickUnlockFailure::Cancelled),
        Err(other) => Some(QuickUnlockFailure::Unavailable(other.to_string())),
    }
}

/// The line the dialog shows above the password field when a check did not unlock.
pub(crate) fn fallback_line(failure: &QuickUnlockFailure) -> String {
    match failure {
        QuickUnlockFailure::Cancelled => Rejection::HelloCancelled.english().to_owned(),
        QuickUnlockFailure::Invalidated(_) => Rejection::QuickUnlockTurnedOff.english().to_owned(),
        QuickUnlockFailure::Expired { max_age_seconds } => {
            chaveiro_core::quick_unlock::expired_notice(Duration::from_secs(*max_age_seconds))
        }
        QuickUnlockFailure::NotEnrolled => Rejection::QuickUnlockOff.english().to_owned(),
        QuickUnlockFailure::Superseded(_) => {
            Rejection::VaultChangedDuringHello.english().to_owned()
        }
        QuickUnlockFailure::Unavailable(reason) => {
            format!("Windows Hello did not unlock: {}", short_reason(reason))
        }
        QuickUnlockFailure::WrongPassword => Rejection::WrongMasterPassword.english().to_owned(),
    }
}

/// The line the dialog that turns quick unlock on shows when Windows Hello gave no
/// signature: nothing was being unlocked, so it does not say so.
pub(crate) fn enrolment_line(failure: &QuickUnlockFailure) -> String {
    match failure {
        QuickUnlockFailure::Cancelled => Rejection::HelloCancelledTryAgain.english().to_owned(),
        other => format!("Windows Hello did not finish: {}", short_reason(&other.to_string())),
    }
}

/// [`fallback_line`] in the words of `mechanism`. The sentences that name no mechanism are
/// the same for both.
pub(crate) fn fallback_line_for(mechanism: Mechanism, failure: &QuickUnlockFailure) -> String {
    if mechanism == Mechanism::WindowsHello {
        return fallback_line(failure);
    }
    if mechanism == Mechanism::TpmPin {
        return tpm_fallback_line(failure);
    }
    match failure {
        QuickUnlockFailure::Cancelled => Rejection::TouchIdCancelled.english().to_owned(),
        QuickUnlockFailure::Invalidated(_) => Rejection::TouchIdTurnedOff.english().to_owned(),
        QuickUnlockFailure::Superseded(_) => {
            Rejection::VaultChangedDuringTouchId.english().to_owned()
        }
        QuickUnlockFailure::Unavailable(reason) => {
            format!("Touch ID did not unlock: {}", short_reason(reason))
        }
        QuickUnlockFailure::Expired { .. }
        | QuickUnlockFailure::NotEnrolled
        | QuickUnlockFailure::WrongPassword => fallback_line(failure),
    }
}

/// [`fallback_line`] for a TPM PIN.
fn tpm_fallback_line(failure: &QuickUnlockFailure) -> String {
    match failure {
        QuickUnlockFailure::Cancelled => Rejection::TpmPinCancelled.english().to_owned(),
        QuickUnlockFailure::Invalidated(_) => Rejection::TpmPinTurnedOff.english().to_owned(),
        QuickUnlockFailure::Superseded(_) => {
            Rejection::VaultChangedDuringTpmPin.english().to_owned()
        }
        QuickUnlockFailure::Unavailable(reason) => {
            format!("The TPM did not unlock: {}", short_reason(reason))
        }
        QuickUnlockFailure::Expired { .. }
        | QuickUnlockFailure::NotEnrolled
        | QuickUnlockFailure::WrongPassword => fallback_line(failure),
    }
}

/// [`enrolment_line`] in the words of `mechanism`.
pub(crate) fn enrolment_line_for(mechanism: Mechanism, failure: &QuickUnlockFailure) -> String {
    if mechanism == Mechanism::WindowsHello {
        return enrolment_line(failure);
    }
    if mechanism == Mechanism::TpmPin {
        return tpm_fallback_line(failure);
    }
    match failure {
        QuickUnlockFailure::Cancelled => "Touch ID was cancelled. Try again.".to_owned(),
        other => format!("Touch ID did not finish: {}", short_reason(&other.to_string())),
    }
}

/// The part of an error the user reads: the `received` part of `(subject): expected … |
/// received: …`, or all of it.
fn short_reason(reason: &str) -> &str {
    reason.rsplit_once("| received: ").map_or(reason, |(_, received)| received)
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::{Arc, Mutex, PoisonError};

    use chaveiro_core::quick_unlock::Mechanism;
    use chaveiro_core::secret::SecretBytes;
    use chaveiro_vault::account::FakeQuickUnlockProvider;

    use super::{
        Availability, CHALLENGE_LEN, ProviderContext, ProviderError, QuickUnlockKeyProvider,
        QuickUnlockSystem,
    };
    use crate::test_support::freed_memory::live_copies;

    /// A system that is always ready unless told otherwise, and keeps what it was asked
    /// to forget. Made [`FakeQuickUnlockSystem::in_the_daemon`], it stands for Touch ID:
    /// the daemon asks its provider itself.
    #[derive(Debug, Default)]
    pub(crate) struct FakeQuickUnlockSystem {
        not_ready: Mutex<Option<String>>,
        forgotten: Mutex<Vec<String>>,
        in_the_daemon: Option<Arc<FakeQuickUnlockProvider>>,
        /// The first of the provider's keys still kept: the ones before it were forgotten
        /// or dropped.
        kept_from: Mutex<usize>,
        /// What the provider looks for in memory when it is asked for a new credential.
        watched: Option<&'static str>,
        copies_held: Mutex<Vec<usize>>,
    }

    /// The provider of a system that runs in the daemon: the test's fake, shared, so the
    /// test can say what the user did at the prompt.
    struct SharedProvider<'a> {
        provider: Arc<FakeQuickUnlockProvider>,
        system: &'a FakeQuickUnlockSystem,
    }

    impl QuickUnlockKeyProvider for SharedProvider<'_> {
        fn availability(&self) -> Availability {
            self.provider.availability()
        }

        fn enrol(
            &self,
            challenge: &[u8; CHALLENGE_LEN],
            context: &ProviderContext,
        ) -> Result<SecretBytes, ProviderError> {
            if let Some(watched) = self.system.watched {
                let copies = live_copies(watched.as_bytes());
                self.system.copies_held.lock().unwrap_or_else(PoisonError::into_inner).push(copies);
            }
            self.provider.enrol(challenge, context)
        }

        fn derive(
            &self,
            challenge: &[u8; CHALLENGE_LEN],
            context: &ProviderContext,
        ) -> Result<SecretBytes, ProviderError> {
            self.provider.derive(challenge, context)
        }

        fn forget(&self) {
            self.provider.forget();
        }
    }

    impl FakeQuickUnlockSystem {
        /// A system whose daemon asks `provider` itself, as it asks Touch ID.
        pub(crate) fn in_the_daemon(provider: Arc<FakeQuickUnlockProvider>) -> Self {
            Self { in_the_daemon: Some(provider), ..Self::default() }
        }

        /// Counts the live copies of `secret` as each enrolment's prompt opens, for a request
        /// made inside
        /// [`following_live_blocks`](crate::test_support::freed_memory::following_live_blocks).
        pub(crate) fn looking_for(mut self, secret: &'static str) -> Self {
            self.watched = Some(secret);
            self
        }

        /// The copies counted, each time.
        pub(crate) fn copies_held(&self) -> Vec<usize> {
            self.copies_held.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }

        /// From now on, not ready, for `reason`.
        pub(crate) fn refuse(&self, reason: &str) {
            *self.not_ready.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(reason.to_owned());
        }

        /// The credentials deleted, in order.
        pub(crate) fn forgotten(&self) -> Vec<String> {
            self.forgotten.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }
    }

    impl QuickUnlockSystem for FakeQuickUnlockSystem {
        fn ready(&self) -> Result<(), String> {
            match &*self.not_ready.lock().unwrap_or_else(PoisonError::into_inner) {
                Some(reason) => Err(reason.clone()),
                None => Ok(()),
            }
        }

        fn availability(&self) -> Availability {
            match self.ready() {
                Ok(()) => Availability::Available,
                Err(reason) => Availability::Unavailable { reason },
            }
        }

        fn forget(&self, name: &str) {
            self.forgotten.lock().unwrap_or_else(PoisonError::into_inner).push(name.to_owned());
            if let Some(provider) = &self.in_the_daemon {
                *self.kept_from.lock().unwrap_or_else(PoisonError::into_inner) =
                    provider.enrolled_with_device_password().len();
            }
        }

        fn mechanism(&self) -> Mechanism {
            if self.in_the_daemon.is_some() { Mechanism::TouchId } else { Mechanism::WindowsHello }
        }

        fn runs_in_daemon(&self) -> bool {
            self.in_the_daemon.is_some()
        }

        fn local_provider(&self, _name: &str) -> Option<Box<dyn QuickUnlockKeyProvider + '_>> {
            let provider = self.in_the_daemon.as_ref()?;
            Some(Box::new(SharedProvider { provider: Arc::clone(provider), system: self }))
        }

        /// Whether any key the shared provider made since the keys were last dropped was
        /// told to take the login password, as Touch ID counts the keys it keeps.
        fn key_accepts_login_password(&self, _name: &str) -> Option<bool> {
            let made = self.in_the_daemon.as_ref()?.enrolled_with_device_password();
            let kept =
                made.get(*self.kept_from.lock().unwrap_or_else(PoisonError::into_inner)..)?;
            (!kept.is_empty()).then(|| kept.contains(&true))
        }

        fn drop_other_enrolments(&self, _name: &str, _challenge: &[u8; CHALLENGE_LEN]) {
            let Some(provider) = &self.in_the_daemon else { return };
            let made = provider.enrolled_with_device_password().len();
            *self.kept_from.lock().unwrap_or_else(PoisonError::into_inner) = made.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeQuickUnlockSystem;
    use super::*;

    fn context() -> ProviderContext {
        ProviderContext::default()
    }

    #[test]
    fn a_signed_answer_is_the_key_once_and_a_second_request_fails() {
        let answer = CheckAnswer::new(&prompt::QuickUnlockAnswer::Signed {
            signature: prompt::Secret::new(STANDARD.encode([9_u8; 256])),
        });
        let key = answer.derive(&[0; CHALLENGE_LEN], &context()).unwrap();
        assert_eq!(key.expose(), [9_u8; 256], "(key): expected the decoded signature");
        let again = answer.enrol(&[0; CHALLENGE_LEN], &context()).unwrap_err();
        assert!(
            matches!(&again, ProviderError::Failed { reason } if reason.contains("a second time")),
            "(second request): expected Failed naming a second time | received: {again:?}"
        );
    }

    #[test]
    fn each_dialog_outcome_is_its_provider_error() {
        let reason = || "why".to_owned();
        let cases = [
            (prompt::QuickUnlockAnswer::Cancelled, ProviderError::Cancelled),
            (
                prompt::QuickUnlockAnswer::Unavailable { reason: reason() },
                ProviderError::Unavailable { reason: reason() },
            ),
            (
                prompt::QuickUnlockAnswer::CredentialGone { reason: reason() },
                ProviderError::CredentialGone { reason: reason() },
            ),
            (
                prompt::QuickUnlockAnswer::Failed { reason: reason() },
                ProviderError::Failed { reason: reason() },
            ),
        ];
        for (answer, expected) in cases {
            let received = CheckAnswer::new(&answer).derive(&[0; CHALLENGE_LEN], &context());
            assert_eq!(
                received.as_ref().err(),
                Some(&expected),
                "(provider result of {answer:?}): expected {expected:?}"
            );
        }
        let garbled = CheckAnswer::new(&prompt::QuickUnlockAnswer::Signed {
            signature: prompt::Secret::new("not base64!".to_owned()),
        });
        let error = garbled.derive(&[0; CHALLENGE_LEN], &context()).unwrap_err();
        assert!(
            matches!(&error, ProviderError::Failed { reason } if reason.contains("base64")),
            "(garbled signature): expected Failed naming base64 | received: {error:?}"
        );
    }

    #[test]
    fn only_a_decodable_signature_counts_as_signed() {
        let signed = prompt::QuickUnlockAnswer::Signed {
            signature: prompt::Secret::new(STANDARD.encode([3_u8; 256])),
        };
        assert_eq!(unsigned(&signed), None);
        assert_eq!(
            unsigned(&prompt::QuickUnlockAnswer::Cancelled),
            Some(QuickUnlockFailure::Cancelled)
        );
        let garbled =
            prompt::QuickUnlockAnswer::Signed { signature: prompt::Secret::new("%%".to_owned()) };
        assert!(
            matches!(unsigned(&garbled), Some(QuickUnlockFailure::Unavailable(reason)) if reason.contains("base64")),
            "(garbled signature): expected Unavailable naming base64"
        );
    }

    #[test]
    fn turning_it_off_forgets_the_credential_and_asks_for_no_key() {
        let system = FakeQuickUnlockSystem::default();
        let provider =
            Forgetting { system: &system, credential: "chaveiro-quick-unlock-0a".to_owned() };
        assert!(provider.derive(&[0; CHALLENGE_LEN], &context()).is_err());
        assert!(provider.enrol(&[0; CHALLENGE_LEN], &context()).is_err());
        provider.forget();
        assert_eq!(system.forgotten(), ["chaveiro-quick-unlock-0a"]);
    }

    #[test]
    fn the_settings_follow_the_configuration_and_default_without_a_vault() {
        let none = QuickUnlockSettings::of(&Config::default(), "default");
        assert_eq!(none.limits.max_age_seconds, 14 * 24 * 3600);
        assert!(none.after_restart);
        let set: Config = "[vault]\nserver = \"https://v\"\nquick_unlock_max_age = \"2d\"\n\
                           quick_unlock_after_restart = false\n"
            .parse()
            .unwrap();
        let set = QuickUnlockSettings::of(&set, "default");
        assert_eq!(
            set.limits,
            QuickUnlockLimits { max_age_seconds: 2 * 24 * 3600, max_unlocks: None }
        );
        assert_eq!(set.max_age, Duration::from_secs(2 * 24 * 3600));
        assert!(!set.after_restart);
    }

    #[test]
    fn the_check_carries_the_challenge_in_padded_base64() {
        let check =
            check(prompt::QuickUnlockMode::Unlock, "chaveiro-quick-unlock-0a".into(), &[1; 32]);
        assert_eq!(check.challenge, STANDARD.encode([1_u8; 32]));
        assert!(
            check.challenge.ends_with('='),
            "(challenge): expected padding | received: {}",
            check.challenge
        );
        assert_eq!(check.mode, prompt::QuickUnlockMode::Unlock);
    }

    #[test]
    fn each_failure_has_a_short_line_for_the_dialog() {
        let lines = [
            fallback_line(&QuickUnlockFailure::Cancelled),
            fallback_line(&QuickUnlockFailure::Invalidated("x".into())),
            fallback_line(&QuickUnlockFailure::NotEnrolled),
            fallback_line(&QuickUnlockFailure::Superseded("x".into())),
            fallback_line(&QuickUnlockFailure::Unavailable(
                "(Windows Hello): expected a signature | received: the device is busy".into(),
            )),
        ];
        assert_eq!(lines[4], "Windows Hello did not unlock: the device is busy");
        assert_eq!(
            fallback_line(&QuickUnlockFailure::Expired { max_age_seconds: 14 * 86_400 }),
            "Quick unlock turned off after 14 days. Turn it on again once unlocked."
        );
        for line in lines {
            assert!(
                line.len() < 80 && !line.contains("expected"),
                "(fallback line): expected one short sentence | received: {line}"
            );
        }
    }

    /// #397: every line the system check can show is either one of the daemon's fixed
    /// sentences, which is a `Rejection` the client and the dialog word in their language,
    /// or a line built from a count or a device's words, which stays English. Rewording a
    /// fixed sentence in `fallback_line` or `enrolment_line` fails here instead of silently
    /// dropping the translation.
    #[test]
    fn a_failure_line_is_a_rejection_or_says_a_counted_or_device_sentence() {
        use chaveiro_ssh::agent::{QUICK_UNLOCK_SPENT, Said};

        let device = "(Windows Hello): expected a signature | received: the device is busy";
        // Matching without a wildcard makes a new failure fail to compile here until it
        // is listed with its line.
        let fixed = |failure: &QuickUnlockFailure| -> (Option<Rejection>, Option<Rejection>) {
            match failure {
                QuickUnlockFailure::Cancelled => {
                    (Some(Rejection::HelloCancelled), Some(Rejection::HelloCancelledTryAgain))
                }
                QuickUnlockFailure::Invalidated(_) => (Some(Rejection::QuickUnlockTurnedOff), None),
                QuickUnlockFailure::NotEnrolled => (Some(Rejection::QuickUnlockOff), None),
                QuickUnlockFailure::Superseded(_) => {
                    (Some(Rejection::VaultChangedDuringHello), None)
                }
                QuickUnlockFailure::WrongPassword => (Some(Rejection::WrongMasterPassword), None),
                QuickUnlockFailure::Unavailable(_) | QuickUnlockFailure::Expired { .. } => {
                    (None, None)
                }
            }
        };
        for failure in [
            QuickUnlockFailure::Cancelled,
            QuickUnlockFailure::Invalidated("x".into()),
            QuickUnlockFailure::NotEnrolled,
            QuickUnlockFailure::Superseded("x".into()),
            QuickUnlockFailure::WrongPassword,
            QuickUnlockFailure::Unavailable(device.into()),
            QuickUnlockFailure::Expired { max_age_seconds: 14 * 86_400 },
        ] {
            let (unlock, enrol) = fixed(&failure);
            let said = Said::words(fallback_line(&failure));
            assert_eq!(
                said.reason, unlock,
                "(unlock line of {failure:?}): expected the reason of its sentence | received: {said:?}"
            );
            let said = Said::words(enrolment_line(&failure));
            assert_eq!(
                said.reason, enrol,
                "(enrolment line of {failure:?}): expected the reason of its sentence | received: {said:?}"
            );
        }
        assert_eq!(
            Said::words(QUICK_UNLOCK_SPENT).reason,
            Some(Rejection::QuickUnlockSpent),
            "(spent line): expected a reason"
        );
    }

    #[test]
    fn an_enrolment_line_never_speaks_of_unlocking() {
        let lines = [
            enrolment_line(&QuickUnlockFailure::Cancelled),
            enrolment_line(&QuickUnlockFailure::Unavailable(
                "(Windows Hello): expected a signature | received: the device is busy".into(),
            )),
        ];
        assert_eq!(lines[1], "Windows Hello did not finish: the device is busy");
        for line in lines {
            assert!(
                !line.contains("unlock") && !line.contains("expected"),
                "(enrolment line): expected no word of unlocking | received: {line}"
            );
        }
    }

    /// The offer for `service` under `settings`, never waiting for the turn.
    fn offer_of<'vault>(
        service: &'vault VaultService,
        system: &FakeQuickUnlockSystem,
        settings: &QuickUnlockSettings,
    ) -> VaultQuickUnlockOffer<'vault> {
        offer_quick_unlock(service, system, settings, "https://vault.example.com", &|| true)
    }

    #[test]
    fn an_offer_follows_the_envelope_the_system_and_the_restart_rule() {
        use crate::vault::tests::{FAKE_CHALLENGE, FAKE_CREDENTIAL_ID, FakeVaultAccount, service};
        let settings = QuickUnlockSettings::of(&Config::default(), "default");
        let system = FakeQuickUnlockSystem::default();

        let (off, _changes) = service(FakeVaultAccount::locked());
        let offer = offer_of(&off, &system, &settings);
        assert!(
            offer.check.is_none() && offer.notice.is_none(),
            "(quick unlock off): expected nothing offered"
        );

        let (on, _changes) = service(FakeVaultAccount::locked().with_quick_unlock());
        let (check, pending) = offer_of(&on, &system, &settings)
            .check
            .expect("(quick unlock on): expected a check | received: none");
        assert_eq!(check.mode, prompt::QuickUnlockMode::Unlock);
        assert_eq!(
            check.credential,
            chaveiro_core::quick_unlock::credential_name(
                chaveiro_core::quick_unlock::LEGACY_NAMESPACE,
                FAKE_CREDENTIAL_ID
            )
        );
        assert_eq!(check.challenge, STANDARD.encode(FAKE_CHALLENGE));
        // The pending unlock holds the turn: a second offer does not wait for it.
        assert!(
            offer_of(&on, &system, &settings).check.is_none(),
            "(turn held): expected no second check"
        );
        drop(pending);

        let password_first = QuickUnlockSettings { after_restart: false, ..settings };
        assert!(
            offer_of(&on, &system, &password_first).check.is_none(),
            "(after a restart, password first): expected no check"
        );

        system.refuse("Windows Hello does not work in a remote desktop session");
        assert!(
            offer_of(&on, &system, &settings).check.is_none(),
            "(remote session): expected no check"
        );
    }

    #[test]
    fn the_password_comes_first_only_where_the_configuration_asks_and_none_was_proved() {
        use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, service};
        let settings = QuickUnlockSettings::of(&Config::default(), "default");
        let strict = QuickUnlockSettings { after_restart: false, ..settings };
        let (locked, _changes) = service(FakeVaultAccount::locked());

        assert!(!password_comes_first(&locked, &settings), "(by default): expected not first");
        assert!(password_comes_first(&locked, &strict), "(none proved): expected it first");
        locked.prove_password(MASTER_PASSWORD).unwrap();
        assert!(!password_comes_first(&locked, &strict), "(proved): expected not first");
    }

    #[test]
    fn a_quick_unlock_starts_only_where_one_is_enrolled_and_within_its_age() {
        use crate::vault::tests::{FakeVaultAccount, service};
        let limits = QuickUnlockSettings::of(&Config::default(), "default").limits;
        let starts = |service: &VaultService| {
            startable_quick_unlock(service, &limits, "https://vault.example.com", &|| true)
                .map(|pending| pending.is_some())
        };

        let (off, _changes) = service(FakeVaultAccount::locked());
        assert_eq!(starts(&off), Ok(false), "(quick unlock off): expected none to start");
        let (on, _changes) = service(FakeVaultAccount::locked().with_quick_unlock());
        assert_eq!(starts(&on), Ok(true), "(quick unlock on): expected one to start");
        let (expired, _changes) =
            service(FakeVaultAccount::locked().with_expired_quick_unlock(14 * 24 * 3600));
        assert_eq!(
            starts(&expired),
            Err("Quick unlock turned off after 14 days. Turn it on again once unlocked.".to_owned()),
            "(past the age limit): expected the line that says so"
        );
        assert_eq!(starts(&expired), Ok(false), "(turned off): expected nothing left");
    }

    #[test]
    fn an_offer_past_the_age_limit_carries_the_notice_once() {
        use crate::vault::tests::{FakeVaultAccount, service};
        let settings = QuickUnlockSettings::of(&Config::default(), "default");
        let system = FakeQuickUnlockSystem::default();
        let (expired, _changes) =
            service(FakeVaultAccount::locked().with_expired_quick_unlock(14 * 24 * 3600));

        let offer = offer_of(&expired, &system, &settings);
        assert!(offer.check.is_none(), "(expired): expected no check");
        assert_eq!(
            offer.notice.as_deref(),
            Some("Quick unlock turned off after 14 days. Turn it on again once unlocked.")
        );
        let again = offer_of(&expired, &system, &settings);
        assert_eq!(again.notice, None, "(second offer): expected the notice said once");
    }

    #[test]
    fn the_real_system_is_not_ready_off_windows() {
        // Ready on Windows depends on the session; only the refusal elsewhere is fixed.
        if !cfg!(windows) {
            assert_eq!(WindowsHelloSystem.ready(), Err(NOT_SUPPORTED.to_owned()));
        }
    }
}
