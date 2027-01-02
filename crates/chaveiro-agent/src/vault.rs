// SPDX-License-Identifier: GPL-3.0-or-later

//! The vault, as the daemon uses it: one account behind a lock, and its SSH keys served
//! beside the key files.
//!
//! [`VaultAccount`] is the boundary to the vault client, so everything here can be tested
//! without a server. [`VaultService`] owns the account, and [`VaultKeySource`] is how the
//! agent reaches the private key of one item: the key is at hand while the vault is
//! unlocked, and the master password unlocks the whole vault otherwise.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Instant;
use std::{fmt, fs};

use chaveiro_core::seal::SealingSession;
use chaveiro_core::secret::{SecretBytes, scrub_call_stack};
use chaveiro_prompt_proto as proto;
pub use chaveiro_proto::VaultWarning;
pub(crate) use chaveiro_vault::account::MAX_ATTACHMENT_SIZE;
pub use chaveiro_vault::account::{
    Availability, CHALLENGE_LEN, LoginMethod, ProviderContext, ProviderError,
    QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockStatus, VaultWrite,
};
pub use chaveiro_vault::api::{ApiKey, SecurityKeyChallenge};
use chaveiro_vault::model::SecretField;
pub use chaveiro_vault::model::{CardItem, IdentityItem, LoginItem, NoteItem, SshKeyItem};
pub use quick_unlock::{QuickUnlockSystem, VaultKeyQuickUnlock, WindowsHelloSystem};
pub use touch_id::TouchIdSystem;
pub use tpm_pin::TpmPinSystem;
use zeroize::Zeroizing;

mod account;
pub(crate) mod approve_source;
pub mod client;
pub(crate) mod collections;
pub(crate) mod commands;
pub(crate) mod empty_trash;
pub(crate) mod folders;
pub(crate) mod history;
pub(crate) mod items;
pub mod keepass;
pub(crate) mod keepass_commands;
pub(crate) mod keepass_settings;
mod key_change;
pub(crate) mod login;
pub(crate) mod move_item;
mod password_proof;
pub mod quick_unlock;
mod quick_unlocking;
mod sign_in;
mod source_approval;
mod ssh_keys;
pub mod sso_callback;
mod sync;
pub mod touch_id;
pub mod tpm_pin;
pub(crate) mod transfer;
mod waiting;
pub(crate) mod write;
mod writing;

pub use account::{
    EditableItem, RevealedSecret, VaultAccount, VaultCapabilities, VaultError, VaultItem,
    VaultSshKey, VaultState,
};
pub use key_change::{
    KeyChangeError, KeyChanged, KeyFileChange, MasterKeyChange, VaultKeyChanging,
};
pub use password_proof::{DerivedPassword, KeyDerive, PasswordDerive, PasswordFinishError};
use password_proof::{foreign_derivation, password_superseded};
pub use quick_unlocking::{
    PendingQuickUnlock, PendingQuickUnlockEnrolment, QUICK_TURN_POLL, QuickUnlockDerive,
    QuickUnlockEnrol, QuickUnlockEnrolment, QuickUnlockFailure, QuickUnlockHandoff,
    QuickUnlockOutcome, QuickUnlockPrompt, VaultQuickUnlocking,
};
pub use sign_in::{
    BrowserSignIn, CodeRequest, DownloadUnlock, FetchedLogin, LoginCode, LoginError, LoginStep,
    PendingLogin, SsoStart, VaultLogin,
};
use source_approval::SourceApproval;
pub(crate) use source_approval::{NetworkUse, RefusalAuditor};
pub use ssh_keys::{VaultKeySource, VaultScope, claimed_fingerprints, load_scoped_vault_keys};
pub(crate) use ssh_keys::{selects, served_policy};
pub use sync::{
    FetchedVault, NewerCopyWatch, SyncError, VaultFetch, VaultSync, WATCHED_SOURCE_LOOK_INTERVAL,
};
pub use writing::{
    BinFolder, ChosenFolder, ClosedVault, CollectionListing, DatabaseSettings, Deletion,
    FolderListing, FolderWrite, HistoryVersion, HistoryWrite, ItemExtras, OldValuesKept,
    PlannedWrite, SentWrite, SettingsWrite, VaultDatabaseWriting, VaultWriting, WriteDone,
    WriteError, WriteSend, Written,
};
pub(crate) use writing::{CheckedTrashError, CheckedWriteError};
use writing::{DATABASE_SETTINGS, DatabaseOnly, FOLDER_CHANGES, ITEM_HISTORY};

/// Why the private key of an SSH key item is never read out of the vault.
pub(crate) const PRIVATE_KEY_REFUSAL: &str = "(vault field): expected a field other than the \
    SSH private key | received: the private key; it stays in the agent and is used through \
    ssh, under the key's own gate";

/// What changed about the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultChange {
    /// The master password unlocked it.
    Unlocked,
    /// It was locked.
    Locked,
    /// What the device holds was replaced or removed: a login, a logout, a sync.
    Replaced,
    /// A sync brought nothing; [`VaultService::sync_problem`] says why. What the device
    /// holds did not change.
    SyncFailed,
}

impl VaultChange {
    /// The change as an event of the control channel names it.
    #[must_use]
    pub const fn on_the_wire(self) -> chaveiro_proto::VaultChange {
        match self {
            Self::Unlocked => chaveiro_proto::VaultChange::Unlocked,
            Self::Locked => chaveiro_proto::VaultChange::Locked,
            Self::Replaced => chaveiro_proto::VaultChange::Replaced,
            Self::SyncFailed => chaveiro_proto::VaultChange::SyncFailed,
        }
    }
}

/// The warnings that hold for the account, out of what its logins, unlocks and syncs
/// reported. Weak key derivation settings are reported by each of them, so the latest
/// report is the truth about them. A change of key derivation is reported once, by the
/// sync, login or unlock that met it, so it is kept until the vault is next locked: by
/// then the user has had the unlocked session to see it.
#[derive(Debug, Default)]
struct KeptWarnings {
    /// What the latest report said holds.
    standing: Vec<VaultWarning>,
    /// What some report since the last lock said happened.
    until_locked: Vec<VaultWarning>,
}

impl KeptWarnings {
    /// Takes in what one login, unlock or sync reported.
    fn take(&mut self, reported: Vec<VaultWarning>) {
        self.standing.clear();
        for warning in reported {
            let happened =
                matches!(warning, VaultWarning::KdfChanged | VaultWarning::KdfWeakened { .. });
            if !happened {
                self.standing.push(warning);
            } else if !self.until_locked.contains(&warning) {
                self.until_locked.push(warning);
            }
        }
    }

    /// Drops what has been seen: the change notices. Weak settings still hold.
    fn locked(&mut self) {
        self.until_locked.clear();
    }

    /// The warnings, the ones that last first.
    fn list(&self) -> Vec<VaultWarning> {
        self.standing.iter().chain(&self.until_locked).cloned().collect()
    }
}

/// The requests to lock the vault, counted so a login that comes back after one locks
/// what it applies, and named so that lock can be recorded with its cause.
#[derive(Debug, Default)]
struct LockRequests {
    count: u64,
    /// Why the latest request was made.
    latest_reason: Option<String>,
    /// The reason of the request a login gave way to when it came back, until taken by
    /// [`VaultService::take_lock_applied_by_login`].
    applied_by_login: Option<String>,
}

/// The times the vault was closed or its account replaced: a lock asked for, a logout, a
/// login, or a lock the account did by itself. A password proof that sees one more than
/// when it was asked for is over, and so is what a request sealed while it waits
/// ([`VaultService::seal_while_waiting`]).
#[derive(Debug, Default)]
struct Closings {
    count: u64,
    /// What the latest one was, for the error of the proof it ends.
    latest: &'static str,
    /// The sealing sessions of the requests that wait for the user, by id. They end here,
    /// so that nothing opens what they sealed once the vault is closed.
    waiting: BTreeMap<u64, SealingSession>,
}

impl Closings {
    fn note(&mut self, latest: &'static str) {
        self.count += 1;
        self.latest = latest;
        self.waiting.clear();
    }
}

/// The account, held. Every hold is watched, so no operation of an account has to report a
/// lock of its own: one that finds the vault unlocked and leaves it otherwise, with nothing
/// noted by the service meanwhile, notes that the vault locked itself.
struct HeldAccount<'a> {
    service: &'a VaultService,
    account: MutexGuard<'a, Box<dyn VaultAccount>>,
    found_unlocked: bool,
    /// [`Closings::count`] as the hold began.
    closings: u64,
}

impl Deref for HeldAccount<'_> {
    type Target = Box<dyn VaultAccount>;

    fn deref(&self) -> &Self::Target {
        &self.account
    }
}

impl DerefMut for HeldAccount<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.account
    }
}

impl Drop for HeldAccount<'_> {
    fn drop(&mut self) {
        if self.found_unlocked && !self.account.state().is_unlocked() {
            let mut closings = self.service.closings();
            // A lock or a logout asked of the service noted itself already.
            if closings.count == self.closings {
                closings.note("the vault locked itself");
            }
        }
    }
}

/// The account, shared by the control channel and the keys the agent serves.
///
/// Lock order: `login_turn`, `sync_turn`, `quick_turn` or `password_turn` first, then
/// `account`, then the small locks (`lock_requests`, `closings`, `warnings`,
/// `sync_problem`, `last_used`, `source_approval`). A turn is never taken while the account
/// is held. One pair of turns is held together: a dialog that offers Windows Hello beside
/// the password keeps `quick_turn` while the typed password takes `password_turn`. So
/// whoever holds `password_turn` takes no other turn.
///
/// An unlock and a password check derive their key with the account free, as a quick
/// unlock does: each starts under it, derives without it and finishes under it, where a
/// result is thrown away when the account changed or the vault was closed meanwhile
/// (`Closings`). A password proof whose account merely changed then starts again, see
/// [`VaultService::prove_password`].
/// [`VaultService::derived_key_for_password`] does the same, with nothing to apply.
///
/// A write takes `sync_turn`, as a sync does, because a write ends with a sync. Two of
/// them on the network at once would each start from the same account; the first to
/// finish changes it, and the other's sync is then refused as stale, so the device would
/// not show a write the server took. Both would also renew the session from the same
/// refresh token, which the server may rotate. No dialog is open while the turn is held:
/// the handlers ask first, then write.
pub struct VaultService {
    /// What the quick unlock credential's name starts with: `Paths::credential_namespace`.
    credential_namespace: String,
    account: Mutex<Box<dyn VaultAccount>>,
    /// Told after every change of state. Whoever listens rebuilds the key list, which
    /// carries the policy: it differs between a locked and an unlocked vault.
    changed: mpsc::Sender<VaultChange>,
    /// Held for a whole sync: a second one would fetch what the first is about to store.
    sync_turn: Mutex<()>,
    /// Held for each login step that reaches the network, start to finish: a login checks
    /// the server's KDF against what the device holds before it sends a hash, and another
    /// login finishing meanwhile could cache stronger settings than the ones it saw.
    login_turn: Mutex<()>,
    /// Held for a whole quick unlock or enrolment, system prompt included: a second prompt
    /// would open over the first, and an enrolment finishing meanwhile would replace the
    /// envelope an unlock is about to count a use on. The account is free throughout.
    quick_turn: Mutex<()>,
    /// Held for each key derivation from a typed master password, with its start and
    /// finish: repeated requests wait in line instead of piling up memory-hard work.
    password_turn: Mutex<()>,
    /// The callers that came for `password_turn`, so a test can tell one is waiting.
    #[cfg(test)]
    password_turn_arrivals: std::sync::atomic::AtomicU32,
    /// The requests to lock, whatever state they found. Changed and read under the
    /// account: a login that comes back after one locks the vault it applies, and a quick
    /// unlock that does is thrown away.
    lock_requests: Mutex<LockRequests>,
    /// What ends a password proof, see [`Closings`].
    closings: Mutex<Closings>,
    /// Why the latest sync brought nothing. A sync that works, a login and a logout
    /// clear it.
    sync_problem: Mutex<Option<String>>,
    /// Why a login is wanted that the server did not ask for: the tokens may be in a
    /// keyring this run could not use. See [`VaultService::note_keyring_problem`]. A login
    /// and a logout clear it.
    keyring_problem: Mutex<Option<String>>,
    /// What the account's key derivation warrants a warning for. A logout clears it.
    warnings: Mutex<KeptWarnings>,
    /// When the vault's secrets were last asked for with success: an unlock, a login, a
    /// password check, a private key to sign with. An unlocked vault nobody used for
    /// long enough is locked.
    last_used: Mutex<Instant>,
    /// Items the server moved to the trash whose sync did not come back, by id. The copy on
    /// the device still holds them; their keys are not served until a sync applies and
    /// says what the server holds.
    trashed: Mutex<BTreeSet<String>>,
    /// The certificate line of each SSH key item, by id, as the vault showed it when it was
    /// last unlocked. A locked vault lists its keys from a cleartext index that has no
    /// custom fields, and a key that was offered with its certificate keeps being offered
    /// after the vault locks. A logout clears it.
    certificates: Mutex<BTreeMap<String, String>>,
    /// Whether the master password opened or proved the account since the agent started:
    /// `quick_unlock_after_restart = false` offers quick unlock only once it did.
    password_since_start: std::sync::atomic::AtomicBool,
    /// What the account's source can do besides being unlocked and read.
    capabilities: VaultCapabilities,
    /// The source's look at whether it holds a newer copy, asked for once as the
    /// capabilities are.
    newer_copy_watch: Option<Arc<dyn NewerCopyWatch>>,
    /// Whether the configuration the user last approved names the vault's source, as the
    /// daemon last found. A small lock, taken after the account.
    source_approval: Mutex<SourceApproval>,
    /// Told of the first sync or write refused in a run for an unapproved source, as it
    /// is refused: the daemon writes it to the audit log.
    refusal_auditor: Mutex<Option<RefusalAuditor>>,
}

impl fmt::Debug for VaultService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultService").finish_non_exhaustive()
    }
}

impl VaultService {
    /// Wraps `account`. What changed is sent on `changed` after each change of state.
    #[must_use]
    pub fn new(account: Box<dyn VaultAccount>, changed: mpsc::Sender<VaultChange>) -> Arc<Self> {
        Self::in_credential_namespace(
            account,
            changed,
            chaveiro_core::quick_unlock::LEGACY_NAMESPACE,
        )
    }

    /// As [`VaultService::new`], with the quick unlock credential named in `namespace`
    /// (`Paths::credential_namespace`) so an instance with directories of its own never
    /// meets the Windows Hello key of the real one.
    #[must_use]
    pub fn in_credential_namespace(
        mut account: Box<dyn VaultAccount>,
        changed: mpsc::Sender<VaultChange>,
        namespace: &str,
    ) -> Arc<Self> {
        let capabilities = VaultCapabilities::of(account.as_mut());
        let newer_copy_watch = account.sync_capability().and_then(|sync| sync.newer_copy_watch());
        // A store that failed at open is the first thing a sync would run into.
        let sync_problem = account.login_capability().and_then(|login| login.token_store_problem());
        Arc::new(Self {
            credential_namespace: namespace.to_owned(),
            account: Mutex::new(account),
            changed,
            sync_turn: Mutex::new(()),
            login_turn: Mutex::new(()),
            quick_turn: Mutex::new(()),
            password_turn: Mutex::new(()),
            #[cfg(test)]
            password_turn_arrivals: std::sync::atomic::AtomicU32::new(0),
            lock_requests: Mutex::new(LockRequests::default()),
            closings: Mutex::new(Closings::default()),
            sync_problem: Mutex::new(sync_problem),
            keyring_problem: Mutex::new(None),
            warnings: Mutex::new(KeptWarnings::default()),
            last_used: Mutex::new(Instant::now()),
            trashed: Mutex::new(BTreeSet::new()),
            certificates: Mutex::new(BTreeMap::new()),
            password_since_start: std::sync::atomic::AtomicBool::new(false),
            capabilities,
            newer_copy_watch,
            source_approval: Mutex::new(SourceApproval::default()),
            refusal_auditor: Mutex::new(None),
        })
    }

    /// The source's own look at whether it holds a newer copy, when it has one; see
    /// [`VaultSync::newer_copy_watch`].
    #[must_use]
    pub fn newer_copy_watch(&self) -> Option<&dyn NewerCopyWatch> {
        self.newer_copy_watch.as_deref()
    }

    /// What the vault's source can do besides being unlocked and read: what the clients
    /// offer, and what a request for the rest is refused with.
    #[must_use]
    pub const fn capabilities(&self) -> VaultCapabilities {
        self.capabilities
    }

    fn trashed(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.trashed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn kept_warnings(&self) -> MutexGuard<'_, KeptWarnings> {
        self.warnings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the user should know about the account's key derivation.
    #[must_use]
    pub fn warnings(&self) -> Vec<VaultWarning> {
        self.kept_warnings().list()
    }

    fn mark_used(&self) {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// When the vault's secrets were last asked for with success.
    #[must_use]
    pub fn last_used(&self) -> Instant {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn account(&self) -> HeldAccount<'_> {
        let account = self.account.lock().unwrap_or_else(PoisonError::into_inner);
        HeldAccount {
            found_unlocked: account.state().is_unlocked(),
            closings: self.closings().count,
            service: self,
            account,
        }
    }

    fn closings(&self) -> MutexGuard<'_, Closings> {
        self.closings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many times the vault was closed or its account replaced so far. An approval
    /// remembered at one count is over at the next.
    pub(crate) fn times_closed(&self) -> u64 {
        self.closings().count
    }

    /// Refuses to go on with a password proof once the vault was closed since it had seen
    /// `seen` closings. Asked under the account.
    fn check_open_since(&self, seen: u64) -> Result<(), VaultError> {
        let closings = self.closings();
        if closings.count == seen {
            return Ok(());
        }
        Err(password_superseded(&format!("{} since the password was submitted", closings.latest)))
    }

    fn announce(&self, change: VaultChange) {
        // Nobody listening means the daemon is going down.
        let _ = self.changed.send(change);
    }

    /// The state the account is in.
    #[must_use]
    pub fn state(&self) -> VaultState {
        self.account().state()
    }

    /// Locks the vault for `reason` (the audit log's word for the cause). Returns whether
    /// it was unlocked.
    ///
    /// The request counts even when the vault is not unlocked: a login on the network
    /// then locks the vault it comes back with, as it would have had it held the account,
    /// and keeps `reason` for [`VaultService::take_lock_applied_by_login`]. A quick unlock
    /// or a password derivation under way then unlocks and proves nothing.
    pub fn lock(&self, reason: &str) -> bool {
        let was_unlocked = {
            let mut account = self.account();
            let mut requests = self.lock_requests();
            requests.count += 1;
            requests.latest_reason = Some(reason.to_owned());
            drop(requests);
            // Also of a vault already locked: a proof under way must not unlock it.
            self.closings().note("a lock request");
            let was_unlocked = account.state().is_unlocked();
            if was_unlocked {
                // The last chance to read the custom fields.
                *self.certificates.lock().unwrap_or_else(PoisonError::into_inner) =
                    account.ssh_key_certificates();
            }
            account.lock();
            self.kept_warnings().locked();
            was_unlocked
        };
        if was_unlocked {
            self.announce(VaultChange::Locked);
        }
        was_unlocked
    }

    /// Locks the vault when its memory sealer fails ([`VaultAccount::sealer_failure`]), and
    /// logs why: it would look unlocked while every request fails, and a derived key would
    /// be missing with nothing said. Asked after a request that failed or came back empty,
    /// so a working vault pays nothing for it. Must not be called with the account held.
    fn lock_if_sealer_failed(&self) {
        let failure = self.account().sealer_failure();
        if let Some(reason) = failure {
            crate::diagnostics::error(format_args!(
                "vault: (memory sealing): expected the unlocked vault's values to open | \
                 received: {reason}; locking it, unlock it again"
            ));
            self.lock(&format!("its memory sealer failed: {reason}"));
        }
    }

    /// `result`, after locking the vault if it failed because the memory sealer did.
    fn sealer_checked<T, E>(&self, result: Result<T, E>) -> Result<T, E> {
        if result.is_err() {
            self.lock_if_sealer_failed();
        }
        result
    }

    /// The lock requests so far. Taken under the account, as [`VaultService::lock`]
    /// counts them under it.
    fn lock_requests(&self) -> MutexGuard<'_, LockRequests> {
        self.lock_requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The items of the unlocked vault, as [`VaultAccount::items`].
    pub fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
        let started = Instant::now();
        let items = self.account().items()?;
        crate::diagnostics::debug(format_args!(
            "timing: listed {} items in {} µs",
            items.len(),
            started.elapsed().as_micros()
        ));
        Ok(items)
    }

    /// The items of the unlocked vault `wanted` takes, those in its trash with `trashed`,
    /// as [`VaultAccount::items_matching`].
    pub(crate) fn items_matching(
        &self,
        trashed: bool,
        wanted: &dyn Fn(&str, &str) -> bool,
    ) -> Result<Vec<VaultItem>, VaultError> {
        self.account().items_matching(trashed, wanted)
    }

    /// The items of the unlocked vault in the trash, as [`VaultAccount::trashed_items`].
    pub fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.account().trashed_items()
    }

    /// SSH key item `item_id` in the trash of the unlocked vault, with its policy, as
    /// [`VaultAccount::trashed_ssh_key`]: what a restore would serve again.
    ///
    /// # Errors
    /// A vault that is not unlocked.
    pub fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
        self.account().trashed_ssh_key(item_id)
    }

    /// The private key of SSH key item `item_id` as unencrypted OpenSSH text, for a move
    /// that writes it into another vault, and only for that: the agent's own signing reads
    /// it through [`VaultService::private_key`]. Wiped when dropped.
    ///
    /// # Errors
    /// A vault that is not unlocked, an item that holds no key, and a sealer that fails.
    pub(crate) fn private_key_for_move(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        let text = self.account().ssh_private_key(item_id);
        self.sealer_checked(text)
    }

    /// One secret of item `item_id`, as [`VaultAccount::reveal`]; an empty value counts
    /// as none. Never the private key of an SSH key item: that one is used through the
    /// agent, under the key's own gate, and reading it would go around that gate.
    pub fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        if field == SecretField::SshPrivateKey {
            return Err(VaultError::Unavailable(PRIVATE_KEY_REFUSAL.to_owned()));
        }
        let started = Instant::now();
        // Bound first: the account is released before a failure is looked into.
        let revealed = self.account().reveal(item_id, field, unix_seconds);
        let revealed = self.sealer_checked(revealed)?.filter(|revealed| !revealed.value.is_empty());
        // What opening the sealed owner key and decrypting one field costs.
        crate::diagnostics::debug(format_args!(
            "timing: item {item_id}: revealed one field in {} µs",
            started.elapsed().as_micros()
        ));
        if revealed.is_some() {
            self.mark_used();
        }
        Ok(revealed)
    }

    /// The content of attachment `attachment_id` of item `item_id`, as
    /// [`VaultAccount::start_attachment`].
    pub(crate) fn attachment(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        // A download may renew the session, which a sync does too: one at a time.
        let _turn = self.sync_turn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(refusal) = self.network_refusal(NetworkUse::Sync) {
            return Err(VaultError::Unavailable(refusal));
        }
        let fetch = self.account().start_attachment(item_id, attachment_id);
        let fetch = self.sealer_checked(fetch)?;
        // The key of the file was opened with the user key.
        scrub_call_stack();
        let fetched = fetch();
        let content = self.account().finish_attachment(fetched);
        let content = self.sealer_checked(content)?;
        self.mark_used();
        Ok(content)
    }

    /// The dates of the password history of item `item_id`, as
    /// [`VaultAccount::password_history`].
    pub(crate) fn password_history(
        &self,
        item_id: &str,
    ) -> Result<Vec<Option<String>>, VaultError> {
        let dates = self.account().password_history(item_id);
        // No use of the vault, as a list of its items is none: a release asks for the
        // dates before its gate, and a refused one must not put off the idle lock.
        self.sealer_checked(dates)
    }

    /// One entry of that history, as [`VaultAccount::previous_password`].
    pub(crate) fn previous_password(
        &self,
        item_id: &str,
        number: u32,
    ) -> Result<RevealedSecret, VaultError> {
        // Bound first: the account is released before a failure is looked into.
        let revealed = self.account().previous_password(item_id, number);
        let revealed = self.sealer_checked(revealed)?;
        self.mark_used();
        Ok(revealed)
    }
}

/// The subject of a dialog about the KeePass database at `path`, in the words the source
/// warnings use: cleaned, and cut in the folders above the one holding the file.
pub(crate) fn database_subject(path: &str) -> proto::Subject {
    proto::Subject::Database {
        path: chaveiro_core::source_words::database_words(
            path,
            chaveiro_core::source_words::Fit::Cut,
        ),
    }
}

/// Reads `file`, whose size was `length` when it was checked against a limit, into one
/// buffer wiped when dropped: one that grew would free what it held unwiped.
///
/// # Errors
/// The read's own, and `InvalidData` for a file that grew since.
fn read_wiped(file: fs::File, length: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let invalid = |received| io::Error::new(io::ErrorKind::InvalidData, received);
    // One byte more shows a file that grew.
    let capacity = usize::try_from(length)
        .ok()
        .and_then(|length| length.checked_add(1))
        .ok_or_else(|| invalid("a file larger than memory"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(capacity as u64).read_to_end(&mut bytes)?;
    if bytes.len() == capacity {
        return Err(invalid("a file that is still being written"));
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) mod tests;
