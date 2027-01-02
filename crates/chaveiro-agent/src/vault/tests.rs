// SPDX-License-Identifier: GPL-3.0-or-later

//! The fakes the tests of the daemon and of every vault module share.

use std::path::Path;
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use chaveiro_core::config::Config;
use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, Retention};
use chaveiro_ssh::agent::KeyEntry;
use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};
use chaveiro_ssh::key::PublicKeyInfo;
use chaveiro_vault::model::{
    CustomField, CustomValue, FieldKind, FieldSummary, ItemType, LoginUri,
};

use super::*;
use crate::keys::LoadedKeys;
use crate::test_support::stack_residue::{leave_a_key_schedule, residue_below};

mod fake_account;
mod service;

/// The keys of the only vault of a configuration, which every vault entry is for.
pub(super) fn load_vault_keys(
    service: &Arc<VaultService>,
    config: &Config,
    served: &[KeyEntry],
    quick_unlock: Option<&Arc<VaultKeyQuickUnlock>>,
) -> LoadedKeys {
    let none_left = BTreeSet::new();
    load_scoped_vault_keys(
        service,
        config,
        VaultScope::EVERY_ENTRY,
        &none_left,
        served,
        quick_unlock,
        None,
    )
}

/// The master password of [`FakeVaultAccount`].
pub(crate) const MASTER_PASSWORD: &str = "open sesame";

/// The code [`FakeVaultAccount`]'s server accepts as the second step of a login.
pub(crate) const LOGIN_CODE: &str = "246813";

/// The TOTP code [`FakeVaultAccount`] gives for any item with a TOTP seed, at any time.
pub(crate) const FAKE_TOTP_CODE: &str = "135790";

/// What [`FakeVaultAccount`] refuses a login with after a logout since it started, in
/// the real account's words.
pub(super) const LOGGED_OUT_DURING_LOGIN: &str = "(login): expected the device as the login found \
                                       it | received: logged out since the login started; \
                                       log in again";

/// The personal API key [`FakeVaultAccount`]'s server accepts.
pub(crate) const FAKE_API_CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";
pub(crate) const FAKE_API_CLIENT_SECRET: &str = "fakeApiKeySecret0123456789abcd";

/// What [`FakeVaultAccount`]'s server knows of the account, which its login steps take
/// along to answer without the account.
#[derive(Clone)]
struct FakeCredentials {
    email: String,
    /// The code the server wants after the password, if any.
    second_step: Option<CodeRequest>,
    /// The server offers other key derivation settings than the device knows.
    kdf_changed: bool,
    /// The server takes no password login for this account.
    requires_sso: bool,
    /// How many logouts the account had when the login started.
    logouts: u32,
}

impl FakeCredentials {
    /// What the server makes of the email, the password and its key derivation.
    fn check(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        if self.kdf_changed && !accept_kdf_change {
            return Err(LoginError::KdfChanged(
                "(server KDF): expected the cached settings or stronger | received: weaker ones"
                    .into(),
            ));
        }
        if email != self.email || password != MASTER_PASSWORD {
            return Err(LoginError::WrongCredentials);
        }
        if self.requires_sso {
            return Err(LoginError::SsoRequired {
                reason: "(server): expected success | received: HTTP 400: Sso authentication \
                         is required."
                    .to_owned(),
                argument: Some("acme".to_owned()),
            });
        }
        Ok(())
    }

    /// What the server makes of the code of the second step, or of its absence.
    fn check_code(&self, code: Option<&LoginCode>) -> Result<(), LoginError> {
        match (&self.second_step, code) {
            (Some(request), None) => Err(LoginError::CodeRequired(request.clone())),
            // A security key's answer is a signature, not a code to compare.
            (Some(request @ CodeRequest::SecurityKey(_)), Some(code))
                if code.request != *request || !code.code.contains("\"signature\"") =>
            {
                Err(LoginError::WrongCode)
            }
            (Some(CodeRequest::SecurityKey(_)), Some(_)) => Ok(()),
            (Some(request), Some(code)) if code.request != *request || code.code != LOGIN_CODE => {
                Err(LoginError::WrongCode)
            }
            _ => Ok(()),
        }
    }
}

/// What [`FakeVaultLogin::start_api_key_login`] hands over: the account the key
/// belongs to and what the server knows of it.
struct FakePendingLogin {
    /// How the account logged in to the server.
    method: LoginMethod,
    email: String,
    credentials: FakeCredentials,
}

/// Where the fake's single sign-on sends the browser.
pub(crate) const FAKE_SSO_ADDRESS: &str = "https://sso.test.invalid/authorize";
pub(crate) const FAKE_SSO_STATE: &str = "state-of-this-sign-in";
/// The code the fake server takes back from the browser.
pub(crate) const FAKE_SSO_CODE: &str = "code-from-the-browser";
pub(crate) const FAKE_ORGANIZATION_WITHOUT_SSO: &str = "no-sso";

struct FakeSignIn {
    authorize_url: String,
    email: String,
    credentials: FakeCredentials,
}

impl BrowserSignIn for FakeSignIn {
    fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    fn state(&self) -> &str {
        FAKE_SSO_STATE
    }

    fn redeem(
        &self,
        code: &str,
        second_step: Option<&LoginCode>,
    ) -> Result<PendingLogin, LoginError> {
        if code != FAKE_SSO_CODE {
            return Err(LoginError::Unavailable("(server): unknown code".to_owned()));
        }
        self.credentials.check_code(second_step)?;
        let pending = FakePendingLogin {
            method: LoginMethod::Password,
            email: self.email.clone(),
            credentials: self.credentials.clone(),
        };
        Ok(PendingLogin::new(self.email.clone(), pending))
    }
}

impl DownloadUnlock for FakePendingLogin {
    fn unlock_vault(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin {
        let outcome = self.credentials.check(&self.email, password, accept_kdf_change);
        FetchedLogin::new(FakeFetchedLogin {
            method: self.method,
            logouts: self.credentials.logouts,
            outcome,
        })
    }
}

/// The fake account's key derivation, which runs until the test lets it go: for what
/// must happen while a password is derived.
#[derive(Debug, Default)]
pub(crate) struct BlockingKdf {
    counts: Mutex<KdfCounts>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct KdfCounts {
    started: u32,
    /// How many of the derivations, in the order they started, may finish.
    allowed: u32,
    running: u32,
    most_at_once: u32,
    /// The derived keys not yet dropped.
    keys_held: u32,
}

/// A key a [`BlockingKdf`] derived, counted until it is dropped.
pub(crate) struct FakeDerivedKey(Arc<BlockingKdf>);

impl Drop for FakeDerivedKey {
    fn drop(&mut self) {
        self.0.counts().keys_held -= 1;
    }
}

impl BlockingKdf {
    /// Ends a test that never lets a derivation go, instead of hanging the run.
    pub(super) const HANG_GUARD: Duration = Duration::from_secs(30);

    fn counts(&self) -> MutexGuard<'_, KdfCounts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until `done` of the counts, or the hang guard ran out.
    fn wait_until(&self, expected: &str, done: impl Fn(&KdfCounts) -> bool) {
        let (counts, waited) = self
            .changed
            .wait_timeout_while(self.counts(), Self::HANG_GUARD, |counts| !done(counts))
            .unwrap_or_else(PoisonError::into_inner);
        let received = format!("{counts:?}");
        drop(counts);
        assert!(!waited.timed_out(), "(kdf): expected {expected} | received: {received}");
    }

    /// One derivation: returns once the test let it go.
    pub(crate) fn derive(self: &Arc<Self>) -> FakeDerivedKey {
        let turn = {
            let mut counts = self.counts();
            counts.started += 1;
            counts.running += 1;
            counts.most_at_once = counts.most_at_once.max(counts.running);
            counts.started
        };
        self.changed.notify_all();
        self.wait_until("the test to let it go", |counts| counts.allowed >= turn);
        let mut counts = self.counts();
        counts.running -= 1;
        counts.keys_held += 1;
        FakeDerivedKey(Arc::clone(self))
    }

    /// Waits until `count` derivations started.
    pub(crate) fn wait_for_start(&self, count: u32) {
        self.wait_until(&format!("{count} derivations started"), |counts| counts.started >= count);
    }

    /// Lets the next derivation finish.
    pub(super) fn let_one_finish(&self) {
        self.counts().allowed += 1;
        self.changed.notify_all();
    }

    /// Lets every derivation finish, also one nobody expects, which then shows in
    /// [`BlockingKdf::started`] instead of waiting out the hang guard.
    pub(crate) fn let_all_finish(&self) {
        self.counts().allowed = u32::MAX;
        self.changed.notify_all();
    }

    pub(super) fn started(&self) -> u32 {
        self.counts().started
    }

    pub(super) fn keys_held(&self) -> u32 {
        self.counts().keys_held
    }

    pub(super) fn most_at_once(&self) -> u32 {
        self.counts().most_at_once
    }
}

/// What the fake's password derivation brings back.
struct FakeDerived {
    /// The account's generation when the derivation started.
    generation: u32,
    right: bool,
    _key: Option<FakeDerivedKey>,
}

/// What the network half of the fake's login brings back.
struct FakeFetchedLogin {
    method: LoginMethod,
    /// The account's logouts when the login started; another count refuses it.
    logouts: u32,
    outcome: Result<(), LoginError>,
}

/// A vault account in memory: a fixed set of items behind one password, on a server
/// that knows one email.
pub(crate) struct FakeVaultAccount {
    email: String,
    unlocked: bool,
    logged_in: bool,
    items: Vec<FakeItem>,
    /// Items of other kinds than SSH keys, with their secrets.
    other_items: Vec<FakeSecretItem>,
    /// The earlier passwords of items, by id, oldest first.
    password_histories: std::collections::HashMap<String, Vec<String>>,
    /// The files of items: item id, file name, content. The name is the id.
    attachments: Vec<(String, String, Vec<u8>)>,
    /// The code the server wants after the password, if any.
    second_step: Option<CodeRequest>,
    /// The server offers other key derivation settings than the device knows.
    kdf_changed: bool,
    requires_sso: bool,
    /// The account's PBKDF2 iterations, when below the recommended count: every
    /// unlock, login and sync then warns of it.
    weak_kdf: Option<u32>,
    /// How many login emails the server was asked for.
    emails_sent: Arc<AtomicU32>,
    /// The session with the server ended.
    login_required: bool,
    /// How the account logged in, as the token store would say.
    login_method: Option<LoginMethod>,
    /// The account the server's API key belongs to; `None` is this account.
    api_key_account: Option<String>,
    /// What the token store said at open when it failed to answer.
    token_store_problem: Option<String>,
    /// Counts what happened to the vault on the device: a sync started before the
    /// latest of them comes too late.
    generation: u32,
    /// The syncs among those: an enrolment outlives a sync, as on the real account.
    syncs_applied: u32,
    /// Counts logouts: a login started before the latest one is refused.
    logouts: u32,
    /// What a typed password is derived with; without one the derivation ends at once.
    kdf: Option<Arc<BlockingKdf>>,
    /// Quick unlock is turned on. The fake keeps no envelope: it asks the provider for
    /// a secret and unlocks on any answer, as the real account does on a good one.
    quick_unlock_enrolled: bool,
    /// The age limit the enrolled quick unlock ran past: the next start finds it
    /// expired and turns it off.
    quick_unlock_expired: Option<u64>,
    /// Writing the envelope of an enrolment fails after the provider made its key.
    envelope_writes_fail: bool,
    /// The `chaveiro.certificate` field of items, by id.
    certificates: BTreeMap<String, String>,
    /// The folders a write may name. The fake gives each the id of its name, so the
    /// list names an item's folder by the id it was written with.
    folders: Vec<String>,
    /// Folders with ids of their own, `(id, name)`, as an account keeps them; a write
    /// that names one of two of one name is refused as ambiguous, as the real account does.
    identified_folders: Vec<(String, String)>,
    /// The collections of the account's organizations.
    collections: Vec<CollectionListing>,
    /// What items hold beyond their content, by id: none when not set.
    extras: BTreeMap<String, ItemExtras>,
    server: Arc<FakeVaultServer>,
    /// No login: see [`FakeVaultAccount::on_the_device`].
    on_the_device: bool,
    /// See [`FakeVaultAccount::accepting_any_password`].
    accepts_any_password: bool,
    /// See [`FakeVaultAccount::rewrapped_under`].
    rewrapped_under: Option<String>,
    /// See [`FakeVaultAccount::with_rotated_user_key`].
    user_key_rotations: u8,
}

#[derive(Clone)]
struct FakeItem {
    key: VaultSshKey,
    private_key: String,
    /// In the trash: not served, listed by `trashed_items` only.
    trashed: bool,
    /// The name, notes, custom fields and favorite an SSH key item written through the
    /// fake holds; `None` for one added by a test, which has its name and nothing else.
    parts: Option<NoteItem>,
}

impl FakeItem {
    /// The key item as a list shows it, its refusals set as the real account sets them.
    fn listed(&self) -> VaultItem {
        let in_trash = "(vault write): expected an item outside the trash | received: an \
                        item in the trash; restore it first";
        VaultItem {
            uri_matches: Vec::new(),
            id: self.key.id.clone(),
            name: self.key.name.clone(),
            item_type: ItemType::SshKey,
            subtitle: None,
            username: None,
            uris: Vec::new(),
            public_key: self.key.public_key.clone(),
            fingerprint: self
                .key
                .public_key
                .as_deref()
                .and_then(|line| PublicKeyInfo::from_openssh_line(line).ok())
                .map(|public| public.fingerprint),
            custom_fields: Vec::new(),
            favorite: false,
            folder: None,
            stored_secrets: vec![SecretField::SshPrivateKey],
            organization_id: None,
            organization: None,
            // An account rewrites no SSH key item: it refuses the edit, in or out of the
            // trash.
            edit_refusal: Some(
                if self.trashed {
                    in_trash
                } else {
                    "(vault write): expected a login, secure note, card or identity item \
                     (type 1, 2, 3 or 4) | received: a type 5 item"
                }
                .to_owned(),
            ),
            trash_refusal: self.trashed.then(|| in_trash.to_owned()),
            restore_refusal: (!self.trashed).then(|| {
                "(vault write): expected an item in the trash | received: an item outside it"
                    .to_owned()
            }),
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            unreadable: None,
            attachments: Vec::new(),
        }
    }
}

/// A secret a [`FakeVaultAccount`] holds and fails to decrypt.
pub(crate) const UNREADABLE_SECRET: &str = "(unreadable)";

/// An item of [`FakeVaultAccount`] that is not an SSH key, and the secrets it holds.
struct FakeSecretItem {
    item: VaultItem,
    secrets: Vec<(SecretField, String)>,
    /// The content of a secure note, card or identity, as an edit starts from it. A
    /// login's is made from `item` and `secrets`.
    content: Option<EditableItem>,
    /// In the trash: listed by `trashed_items` only.
    trashed: bool,
}

impl FakeSecretItem {
    /// The item as a list shows it, its refusals set as the real account sets them.
    fn listed(&self) -> VaultItem {
        let in_trash = "(vault write): expected an item outside the trash | received: an \
                        item in the trash; restore it first";
        // A refusal the test gave the item stands; the trash adds its own.
        let item = self.item.clone();
        VaultItem {
            stored_secrets: self.secrets.iter().map(|(field, _)| *field).collect(),
            edit_refusal: item.edit_refusal.or_else(|| self.trashed.then(|| in_trash.to_owned())),
            trash_refusal: item.trash_refusal.or_else(|| self.trashed.then(|| in_trash.to_owned())),
            restore_refusal: item.restore_refusal.or_else(|| {
                (!self.trashed).then(|| {
                    "(vault write): expected an item in the trash | received: an item outside \
                     it"
                    .to_owned()
                })
            }),
            ..item
        }
    }
}

/// A login item as [`FakeVaultAccount::with_item_of`] takes it: user name `ana`, one
/// URI, no custom field.
pub(crate) fn login_item(id: &str, name: &str) -> VaultItem {
    VaultItem {
        uri_matches: Vec::new(),
        id: id.into(),
        name: name.into(),
        item_type: ItemType::Login,
        subtitle: Some("ana".into()),
        username: Some("ana".into()),
        uris: vec![format!("https://{}.example.com", name.to_lowercase())],
        public_key: None,
        fingerprint: None,
        custom_fields: Vec::new(),
        favorite: false,
        folder: None,
        // The fake fills it in from the secrets the item is given.
        stored_secrets: Vec::new(),
        organization_id: None,
        organization: None,
        edit_refusal: None,
        trash_refusal: None,
        restore_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        unreadable: None,
        attachments: Vec::new(),
    }
}

/// What a sync finds on [`FakeVaultAccount`]'s server. A test keeps it to change the
/// server after the account went into a service.
#[derive(Default)]
pub(crate) struct FakeVaultServer {
    /// The items a sync brings. `None` brings the ones the device has.
    items: Mutex<Option<Vec<FakeItem>>>,
    /// What the next syncs fail with.
    failure: Mutex<Option<SyncError>>,
    /// Each call of the account that opens a key leaves a marker on the stack, as the
    /// cipher does, and each network half looks for one before it waits.
    marks_the_stack: AtomicBool,
    /// How many bytes of a marker each network half found below it, in order.
    residue_at_waits: Mutex<Vec<usize>>,
    /// What the sync that follows each write fails with; the other syncs go through.
    failure_after_writes: Mutex<Option<SyncError>>,
    started: AtomicU32,
    fetches: AtomicU32,
    /// How many logins, login emails and API key grants reached the network.
    logins_started: AtomicU32,
    /// Held by a test to keep a sync or a login on the network.
    network: Mutex<()>,
    /// Held by a test to keep a login on the network, while syncs and writes go on.
    logins: Mutex<()>,
    /// The next sync finds new key derivation settings and takes them.
    kdf_change_at_sync: AtomicBool,
    /// The next sync brings account keys the user key does not open.
    account_keys_change_at_sync: AtomicBool,
    session_ends_at_sync: AtomicBool,
    /// What the next writes fail with; `None` takes them.
    write_failure: Mutex<Option<WriteError>>,
    /// What the server changes in each new item before it stores it, as a broken server
    /// or a bug in the write would: what a move's read-back has to catch.
    alters_new_items: Mutex<Option<fn(&mut EditableItem)>>,
    /// How many times an item was read for an edit.
    edit_reads: AtomicU32,
    /// From the read of this number on, an item read for an edit reads as this content:
    /// the item changed elsewhere meanwhile.
    content_from_read: Mutex<Option<(u32, EditableItem)>>,
    /// From this fetch on (counting from 1), every item's revision is `r2`; before it,
    /// `r1`. `None` dates no item: the item changed on the server without a change the
    /// device reads.
    revision_changes_at_fetch: Mutex<Option<u32>>,
    /// From this fetch on, every item has these extras: what stays with an item
    /// changed on the server.
    extras_from_fetch: Mutex<Option<(u32, ItemExtras)>>,
    /// Reading the extras of any item fails.
    extras_unreadable: AtomicBool,
    /// From this fetch on, the device no longer lists the item of this id: another
    /// device trashed it.
    gone_from_fetch: Mutex<Option<(u32, String)>>,
    /// What a sync brought of items another device changed, in place of what the
    /// account was made with. The secrets stay.
    changed_items: Mutex<Vec<VaultItem>>,
    /// From this fetch on, a trash deletes for good: a KeePass database whose recycle
    /// bin was turned off.
    deletes_for_good_from_fetch: Mutex<Option<u32>>,
    /// The writes the server took, as `create <name>`, `update <id>`, `trash <id>`.
    writes: Mutex<Vec<String>>,
    /// The contents of the items the server took, by id, secrets included, so a test
    /// can see what was sent.
    written_items: Mutex<BTreeMap<String, EditableItem>>,
    /// The passwords the writes asked to remember in the history of an item, by id, in
    /// the order they were sent.
    earlier_passwords: Mutex<BTreeMap<String, Vec<String>>>,
    /// The SSH key items the server took, by id, private keys included.
    written_ssh_keys: Mutex<BTreeMap<String, SshKeyItem>>,
    /// The organization and collections each new item of an organization went in, in
    /// the order they were sent.
    placed: Mutex<Vec<(String, Vec<String>)>>,
    /// How many times the account listed every item of the vault, or of its trash.
    full_listings: AtomicU32,
    /// How many times the account built its list of SSH keys.
    key_lists: AtomicU32,
}

impl FakeVaultServer {
    /// From now on, the device lists the item of `changed`'s id as `changed`.
    pub(crate) fn sync_brings(&self, changed: VaultItem) {
        self.changed_items.lock().unwrap().push(changed);
    }

    pub(crate) fn full_listings(&self) -> u32 {
        self.full_listings.load(Ordering::Relaxed)
    }

    pub(crate) fn key_lists(&self) -> u32 {
        self.key_lists.load(Ordering::Relaxed)
    }

    /// Makes the server hold one SSH key item, the RSA fixture key, instead of what
    /// the device has.
    pub(crate) fn hold_only_the_rsa_key(&self, id: &str, name: &str, policy: KeyPolicy) {
        let item = FakeItem {
            key: VaultSshKey {
                id: id.into(),
                name: name.into(),
                public_key: Some(fixture("id_rsa.pub")),
                policy: Some(policy),
            },
            private_key: fixture("id_rsa"),
            trashed: false,
            parts: None,
        };
        *self.items.lock().unwrap() = Some(vec![item]);
    }

    /// Makes every sync from now on fail with `failure`; `None` lets them through.
    pub(crate) fn fail_syncs_with(&self, failure: Option<SyncError>) {
        *self.failure.lock().unwrap() = failure;
    }

    /// Makes the sync that follows each write fail with `failure`, and no other.
    pub(crate) fn fail_syncs_after_writes_with(&self, failure: SyncError) {
        *self.failure_after_writes.lock().unwrap() = Some(failure);
    }

    /// How many syncs the account started, whether or not they reached the server yet.
    pub(crate) fn syncs_started(&self) -> u32 {
        self.started.load(Ordering::Relaxed)
    }

    /// How many syncs the server answered.
    pub(crate) fn fetches(&self) -> u32 {
        self.fetches.load(Ordering::Relaxed)
    }

    /// Makes the next sync take new key derivation settings, as a change made in the
    /// web vault would.
    pub(crate) fn change_kdf_at_next_sync(&self) {
        self.kdf_change_at_sync.store(true, Ordering::Relaxed);
    }

    /// Makes the next sync bring account keys the user key does not open, which locks
    /// the account without asking for a login.
    pub(crate) fn change_account_keys_at_next_sync(&self) {
        self.account_keys_change_at_sync.store(true, Ordering::Relaxed);
    }

    /// Makes the next sync end the session and lock the account, as one that finds another
    /// security stamp does: the master password was changed on another device.
    pub(crate) fn end_the_session_at_next_sync(&self) {
        self.session_ends_at_sync.store(true, Ordering::Relaxed);
    }

    /// Keeps every sync and login on the network until the guard is dropped.
    pub(crate) fn hold_the_network(&self) -> MutexGuard<'_, ()> {
        self.network.lock().unwrap()
    }

    /// How many logins, login emails and API key grants reached the network.
    pub(crate) fn logins_started(&self) -> u32 {
        self.logins_started.load(Ordering::Relaxed)
    }

    /// Makes the next writes fail as the server answers an update of an item that
    /// changed since the device last synced.
    pub(crate) fn answer_writes_with_a_conflict(&self) {
        *self.write_failure.lock().unwrap() = Some(WriteError::Conflict(
            "(item login-1): expected the revision this device last synced | received: a \
             newer one on the server; nothing overwritten, sync and edit again"
                .into(),
        ));
    }

    /// Makes the next writes fail as for an item deleted on the server.
    pub(crate) fn answer_writes_as_item_missing(&self) {
        *self.write_failure.lock().unwrap() = Some(WriteError::ItemMissing(
            "(vault write): expected item login-1 on the server | received: none; it was \
             deleted elsewhere, sync and try again"
                .into(),
        ));
    }

    /// Makes the next writes fail as the client refuses an account whose items are
    /// sealed blobs.
    pub(crate) fn refuse_writes(&self) {
        *self.write_failure.lock().unwrap() = Some(WriteError::Refused(
            "(vault write): expected an account whose items are written field by field \
             (security version below 2) | received: security version 2"
                .into(),
        ));
    }

    /// Makes every read for an edit from the `read`-th on (counting from 1) give
    /// `content`, as if the item changed elsewhere after the reads before it.
    pub(crate) fn change_content_from_read(&self, read: u32, content: EditableItem) {
        *self.content_from_read.lock().unwrap() = Some((read, content));
    }

    /// Dates every item `r1` until fetch number `fetch`, and `r2` from it on, as if an
    /// item changed on the server in a way the device does not read.
    pub(crate) fn change_revision_at_fetch(&self, fetch: u32) {
        *self.revision_changes_at_fetch.lock().unwrap() = Some(fetch);
    }

    /// Gives every item `extras` from fetch number `fetch` on.
    pub(crate) fn change_extras_at_fetch(&self, fetch: u32, extras: ItemExtras) {
        *self.extras_from_fetch.lock().unwrap() = Some((fetch, extras));
    }

    /// From now on, fails every read of an item's extras.
    pub(crate) fn make_extras_unreadable(&self) {
        self.extras_unreadable.store(true, Ordering::SeqCst);
    }

    /// Takes item `id` off the list, the trash's too, from fetch number `fetch` on, as
    /// a trash or a restore on another device would.
    pub(crate) fn remove_at_fetch(&self, fetch: u32, id: &str) {
        *self.gone_from_fetch.lock().unwrap() = Some((fetch, id.to_owned()));
    }

    /// Makes a trash delete for good from fetch number `fetch` on, as a KeePass database
    /// whose recycle bin was turned off elsewhere would.
    pub(crate) fn delete_for_good_from_fetch(&self, fetch: u32) {
        *self.deletes_for_good_from_fetch.lock().unwrap() = Some(fetch);
    }

    /// Makes the server store each new item under another name than it was sent with.
    pub(crate) fn rename_new_items(&self) {
        self.alter_new_items(|item| match item {
            EditableItem::Login(item) => item.name.push_str(" (renamed)"),
            EditableItem::Note(item) | EditableItem::SshKey(item) => {
                item.name.push_str(" (renamed)");
            }
            EditableItem::Card(item) => item.name.push_str(" (renamed)"),
            EditableItem::Identity(item) => item.name.push_str(" (renamed)"),
        });
    }

    /// Makes the server store each new item as `alter` leaves it.
    pub(crate) fn alter_new_items(&self, alter: fn(&mut EditableItem)) {
        *self.alters_new_items.lock().unwrap() = Some(alter);
    }

    /// Makes the next writes fail as for a server that does not answer; `None` takes
    /// them again.
    pub(crate) fn fail_writes_with(&self, failure: Option<WriteError>) {
        *self.write_failure.lock().unwrap() = failure;
    }

    /// Where each new item of an organization went.
    pub(crate) fn placed(&self) -> Vec<(String, Vec<String>)> {
        self.placed.lock().unwrap().clone()
    }

    /// The writes the server took, as `create <name>`, `update <id>`, `trash <id>`.
    pub(crate) fn writes(&self) -> Vec<String> {
        self.writes.lock().unwrap().clone()
    }

    /// The content of login `id` as the latest write sent it.
    pub(crate) fn written_login(&self, id: &str) -> Option<LoginItem> {
        match self.written_item(id) {
            Some(EditableItem::Login(login)) => Some(login),
            _ => None,
        }
    }

    /// From now on, leaves a marker on the stack where the account opens a key, and looks
    /// for one where it waits on the network.
    pub(crate) fn mark_the_stack(&self) {
        self.marks_the_stack.store(true, Ordering::Relaxed);
    }

    /// How many bytes of a marker each wait on the network began with.
    pub(crate) fn residue_at_waits(&self) -> Vec<usize> {
        self.residue_at_waits.lock().unwrap().clone()
    }

    fn open_a_key(&self) {
        if self.marks_the_stack.load(Ordering::Relaxed) {
            leave_a_key_schedule();
        }
    }

    fn wait_on_the_network(&self) {
        if self.marks_the_stack.load(Ordering::Relaxed) {
            self.residue_at_waits.lock().unwrap().push(residue_below());
        }
    }

    /// The passwords the writes asked to remember in the history of item `id`.
    pub(crate) fn earlier_passwords_of(&self, id: &str) -> Vec<String> {
        self.earlier_passwords.lock().unwrap().get(id).cloned().unwrap_or_default()
    }

    /// The content of item `id` as the latest write sent it.
    pub(crate) fn written_item(&self, id: &str) -> Option<EditableItem> {
        self.written_items.lock().unwrap().get(id).cloned()
    }

    /// The SSH key item `id` as the latest write sent it.
    pub(crate) fn written_ssh_key(&self, id: &str) -> Option<SshKeyItem> {
        self.written_ssh_keys.lock().unwrap().get(id).cloned()
    }

    /// What a login's network calls take: counted, then held while a test holds the
    /// network.
    fn answer_login(&self) {
        self.logins_started.fetch_add(1, Ordering::Relaxed);
        drop(self.network.lock().unwrap());
        drop(self.logins.lock().unwrap());
    }
}

/// What the fake's quick unlock asks the provider to sign.
pub(crate) const FAKE_CHALLENGE: [u8; CHALLENGE_LEN] = [7; 32];

/// What names the fake account's system credential.
pub(crate) const FAKE_CREDENTIAL_ID: &str = "0123456789abcdef";

/// What the prompt half of the fake's quick unlock brings back.
struct FakePrompted {
    generation: u32,
    derived: Result<(), ProviderError>,
}

/// What the enrolment half of the fake's quick unlock brings back.
struct FakeEnrolment {
    generation: u32,
}

/// What the network half of the fake's sync brings back.
struct FakeFetched {
    generation: u32,
    outcome: Result<Option<Vec<FakeItem>>, SyncError>,
    kdf_changed: bool,
}

/// A write the fake's server is asked for.
enum FakeWriteRequest {
    Save { id: Option<String>, item: EditableItem },
    SaveSshKey { item: SshKeyItem },
    Import { items: Vec<transfer::ImportedItem> },
    Trash { id: String },
    Restore { id: String },
    Delete { ids: Vec<String> },
}

/// What the network half of the fake's write brings back.
struct FakeSentWrite {
    request: FakeWriteRequest,
    written: Result<String, WriteError>,
    /// The sync after a write the server took.
    fetched: Option<FakeFetched>,
}

/// A login as the fake keeps it: what a list shows, and its secrets.
fn fake_login(id: &str, login: &LoginItem) -> FakeSecretItem {
    let mut secrets = Vec::new();
    let mut keep = |field, value: Option<&str>| {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            secrets.push((field, value.to_owned()));
        }
    };
    keep(SecretField::Password, login.password.as_deref().map(String::as_str));
    keep(SecretField::Totp, login.totp.as_deref().map(String::as_str));
    keep(SecretField::Notes, login.notes.as_deref().map(String::as_str));
    let mut custom_fields = Vec::new();
    for (index, field) in login.fields.iter().enumerate() {
        let (kind, value) = match &field.value {
            CustomValue::Text(text) => (FieldKind::Text, text.clone().unwrap_or_default()),
            CustomValue::Hidden(text) => (
                FieldKind::Hidden,
                text.as_ref().map(|text| String::from(text.as_str())).unwrap_or_default(),
            ),
            CustomValue::Boolean(flag) => {
                (FieldKind::Boolean, flag.map(|flag| flag.to_string()).unwrap_or_default())
            }
            CustomValue::Linked(_) => (FieldKind::Linked, String::new()),
        };
        custom_fields.push(FieldSummary { name: field.name.clone().unwrap_or_default(), kind });
        secrets.push((SecretField::CustomField(index), value));
    }
    FakeSecretItem {
        item: VaultItem {
            uri_matches: Vec::new(),
            id: id.to_owned(),
            name: login.name.clone(),
            item_type: ItemType::Login,
            subtitle: login.username.clone(),
            username: login.username.clone(),
            uris: login.uris.iter().filter_map(|uri| uri.uri.clone()).collect(),
            public_key: None,
            fingerprint: None,
            custom_fields,
            favorite: login.favorite,
            folder: login.folder_id.clone(),
            stored_secrets: Vec::new(),
            organization_id: None,
            organization: None,
            edit_refusal: None,
            trash_refusal: None,
            restore_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            unreadable: None,
            attachments: Vec::new(),
        },
        secrets,
        content: None,
        trashed: false,
    }
}

/// An item the fake keeps: a login as [`fake_login`] keeps it, any other type with its
/// content as written and its name, notes and favorite for the list.
fn fake_item(id: &str, item: &EditableItem) -> FakeSecretItem {
    let (name, notes, favorite, subtitle, fields) = match item {
        EditableItem::Login(login) => return fake_login(id, login),
        EditableItem::Note(note) | EditableItem::SshKey(note) => {
            (&note.name, &note.notes, note.favorite, None, &note.fields)
        }
        EditableItem::Card(card) => {
            (&card.name, &card.notes, card.favorite, card.brand.clone(), &card.fields)
        }
        EditableItem::Identity(identity) => (
            &identity.name,
            &identity.notes,
            identity.favorite,
            identity.email.clone(),
            &identity.fields,
        ),
    };
    // Listed as the vault lists them, by name and kind; an edit reads the values from
    // the content.
    let custom_fields = fields
        .iter()
        .map(|field| FieldSummary {
            name: field.name.clone().unwrap_or_default(),
            kind: match field.value {
                CustomValue::Text(_) => FieldKind::Text,
                CustomValue::Hidden(_) => FieldKind::Hidden,
                CustomValue::Boolean(_) => FieldKind::Boolean,
                CustomValue::Linked(_) => FieldKind::Linked,
            },
        })
        .collect();
    let secrets = notes
        .as_ref()
        .map(|notes| (SecretField::Notes, String::from(notes.as_str())))
        .into_iter()
        .collect();
    FakeSecretItem {
        item: VaultItem {
            name: name.clone(),
            item_type: item.item_type(),
            subtitle,
            username: None,
            uris: Vec::new(),
            custom_fields,
            favorite,
            folder: item.folder_id().map(str::to_owned),
            ..login_item(id, name)
        },
        secrets,
        content: Some(item.clone()),
        trashed: false,
    }
}

/// The content of a login the fake keeps, as an edit starts from it.
fn login_content(kept: &FakeSecretItem) -> LoginItem {
    let secret = |field| {
        kept.secrets
            .iter()
            .find(|(stored, _)| *stored == field)
            .map(|(_, value)| Zeroizing::new(value.clone()))
    };
    let fields = kept
        .item
        .custom_fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let value = secret(SecretField::CustomField(index));
            let value = match field.kind {
                FieldKind::Hidden => CustomValue::Hidden(value),
                FieldKind::Boolean => {
                    CustomValue::Boolean(value.map(|value| value.as_str() == "true"))
                }
                FieldKind::Linked => CustomValue::Linked(None),
                _ => CustomValue::Text(value.map(|value| String::from(value.as_str()))),
            };
            CustomField { name: Some(field.name.clone()), value }
        })
        .collect();
    LoginItem {
        name: kept.item.name.clone(),
        notes: secret(SecretField::Notes),
        username: kept.item.username.clone(),
        password: secret(SecretField::Password),
        totp: secret(SecretField::Totp),
        uris: kept.item.uris.iter().map(LoginUri::new).collect(),
        fields,
        favorite: kept.item.favorite,
        // The fake gives each folder the id of its name.
        folder_id: kept.item.folder.clone(),
    }
}

pub(crate) fn fixture(name: &str) -> String {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures").join(name);
    fs::read_to_string(path).unwrap()
}

pub(crate) fn service(
    account: FakeVaultAccount,
) -> (Arc<VaultService>, mpsc::Receiver<VaultChange>) {
    let (changed, changes) = mpsc::channel();
    (VaultService::new(Box::new(account), changed), changes)
}

pub(super) fn strict_policy() -> KeyPolicy {
    KeyPolicy {
        gate: Gate::Master,
        retain: Retention::Never,
        max_retain: Retention::Never,
        origins: vec![OriginRule::Local, OriginRule::Wsl],
        burst: false,
        ..KeyPolicy::vault_default()
    }
}

pub(super) fn config(text: &str) -> Config {
    text.parse().unwrap()
}

pub(super) const SERVER: &str = "[vault]\nserver = \"https://vault.example.com\"\n";

pub(super) fn quick_context() -> ProviderContext {
    ProviderContext::default()
}

/// A vault that is only unlocked and read, as a database file is: every answer comes
/// from the fake account inside, and no capability is handed out.
pub(crate) struct ReadOnlyFakeAccount {
    account: FakeVaultAccount,
    /// With one, the account syncs by itself as a watched file does.
    watch: Option<Arc<FakeNewerCopyWatch>>,
}

impl ReadOnlyFakeAccount {
    pub(crate) fn new(account: FakeVaultAccount) -> Self {
        Self { account, watch: None }
    }

    /// The same vault, which `watch` says when to read again.
    pub(crate) fn watched_by(mut self, watch: &Arc<FakeNewerCopyWatch>) -> Self {
        self.watch = Some(Arc::clone(watch));
        self
    }
}

/// A [`NewerCopyWatch`] a test sets: it reports a newer copy once each time one is
/// announced, and counts how often it was asked.
#[derive(Debug, Default)]
pub(crate) struct FakeNewerCopyWatch {
    newer: AtomicBool,
    looks: AtomicU32,
}

impl FakeNewerCopyWatch {
    pub(crate) fn announce_a_newer_copy(&self) {
        self.newer.store(true, Ordering::Relaxed);
    }

    pub(crate) fn looks(&self) -> u32 {
        self.looks.load(Ordering::Relaxed)
    }
}

impl NewerCopyWatch for FakeNewerCopyWatch {
    fn has_newer_copy(&self) -> bool {
        self.looks.fetch_add(1, Ordering::Relaxed);
        self.newer.swap(false, Ordering::Relaxed)
    }
}

impl VaultSync for ReadOnlyFakeAccount {
    fn last_sync(&self) -> Option<u64> {
        self.account.last_sync()
    }

    fn start_sync(&mut self) -> Result<VaultFetch, SyncError> {
        self.account.start_sync()
    }

    fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError> {
        self.account.finish_sync(fetched)
    }

    fn newer_copy_watch(&self) -> Option<Arc<dyn NewerCopyWatch>> {
        self.watch.clone().map(|watch| watch as Arc<dyn NewerCopyWatch>)
    }
}

impl VaultAccount for ReadOnlyFakeAccount {
    fn state(&self) -> VaultState {
        self.account.state()
    }

    fn ssh_keys(&self) -> Vec<VaultSshKey> {
        self.account.ssh_keys()
    }

    fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
        self.account.start_unlock()
    }

    fn finish_unlock(
        &mut self,
        derived: DerivedPassword,
    ) -> Result<Vec<VaultWarning>, PasswordFinishError> {
        self.account.finish_unlock(derived)
    }

    fn verify_password(&self, password: &str) -> Result<(), VaultError> {
        self.account.verify_password(password)
    }

    fn lock(&mut self) {
        self.account.lock();
    }

    fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        self.account.ssh_private_key(item_id)
    }

    fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.account.items()
    }

    fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.account.trashed_items()
    }

    fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
        self.account.trashed_ssh_key(item_id)
    }

    fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        self.account.reveal(item_id, field, unix_seconds)
    }

    fn sync_capability(&mut self) -> Option<&mut dyn VaultSync> {
        self.watch.is_some().then_some(self as &mut dyn VaultSync)
    }
}

pub(super) fn read_only_service() -> Arc<VaultService> {
    let (changed, _changes) = mpsc::channel();
    VaultService::new(Box::new(ReadOnlyFakeAccount::new(FakeVaultAccount::locked())), changed)
}

/// How long a test waits for something another thread should do at once.
pub(super) const PROMPTLY: Duration = Duration::from_secs(2);

/// Waits up to [`PROMPTLY`] for `server` to count more than `before` logins on the
/// network. Returns whether it did.
pub(super) fn wait_for_a_login_on_the_network(server: &FakeVaultServer, before: u32) -> bool {
    let deadline = Instant::now() + PROMPTLY;
    while server.logins_started() == before && Instant::now() < deadline {
        std::thread::yield_now();
    }
    server.logins_started() > before
}

/// Runs a password login on its own thread, held on the network until `meanwhile` has
/// run on this one, and returns how it ended.
pub(crate) fn login_with_meanwhile(
    service: &Arc<VaultService>,
    server: &FakeVaultServer,
    meanwhile: impl FnOnce(),
) -> Result<(), LoginError> {
    let held = server.logins.lock().unwrap();
    let before = server.logins_started();
    let logging_in = {
        let service = Arc::clone(service);
        std::thread::spawn(move || service.login("ana@example.com", MASTER_PASSWORD, None, true))
    };
    let reached = wait_for_a_login_on_the_network(server, before);
    if reached {
        meanwhile();
    }
    drop(held);
    let login = logging_in.join().unwrap();
    assert!(reached, "(login): expected it to reach the network | received: it never did");
    login
}

/// A certificate line for the fixture key of `FakeVaultAccount::with_key`.
pub(super) fn fixture_key_certificate(spec: &CertificateSpec) -> String {
    let public = PublicKeyInfo::from_openssh_line(&fixture("id_ed25519_plain.pub")).unwrap();
    certificate_line_for_blob(&public.blob, spec)
}
