// SPDX-License-Identifier: GPL-3.0-or-later

//! What [`FakeVaultAccount`] does for each trait of an account.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::secret::SecretBytes;
use chaveiro_vault::account::ItemContent;
use chaveiro_vault::model::{CustomValue, ItemType, SecretField};
use zeroize::Zeroizing;

use crate::vault::password_proof::foreign_derivation;
use crate::vault::tests::{
    BlockingKdf, FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET, FAKE_CHALLENGE, FAKE_CREDENTIAL_ID,
    FAKE_ORGANIZATION_WITHOUT_SSO, FAKE_SSO_ADDRESS, FAKE_SSO_STATE, FAKE_TOTP_CODE,
    FakeCredentials, FakeDerived, FakeEnrolment, FakeFetched, FakeFetchedLogin, FakeItem,
    FakePendingLogin, FakePrompted, FakeSecretItem, FakeSentWrite, FakeSignIn, FakeVaultAccount,
    FakeVaultServer, FakeWriteRequest, LOGGED_OUT_DURING_LOGIN, MASTER_PASSWORD, UNREADABLE_SECRET,
    fake_item, fixture, login_content,
};
use crate::vault::{
    ApiKey, BrowserSignIn, ChosenFolder, ClosedVault, CodeRequest, CollectionListing,
    DerivedPassword, EditableItem, FetchedLogin, FetchedVault, FolderListing, FolderWrite,
    ItemExtras, KeyDerive, LoginCode, LoginError, LoginMethod, LoginStep, NoteItem, PasswordDerive,
    PasswordFinishError, PendingLogin, ProviderError, QuickUnlockEnrolment, QuickUnlockFailure,
    QuickUnlockHandoff, QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockPrompt,
    QuickUnlockStatus, RevealedSecret, SentWrite, SsoStart, SyncError, VaultAccount, VaultError,
    VaultFetch, VaultItem, VaultLogin, VaultQuickUnlocking, VaultSshKey, VaultState, VaultSync,
    VaultWarning, VaultWrite, VaultWriting, WriteDone, WriteError, WriteSend, transfer,
};

impl FakeVaultAccount {
    /// A locked account with no items.
    pub(crate) fn locked() -> Self {
        Self {
            email: "ana@example.com".into(),
            unlocked: false,
            logged_in: true,
            items: Vec::new(),
            other_items: Vec::new(),
            second_step: None,
            password_histories: std::collections::HashMap::new(),
            attachments: Vec::new(),
            kdf_changed: false,
            requires_sso: false,
            weak_kdf: None,
            emails_sent: Arc::new(AtomicU32::new(0)),
            login_required: false,
            login_method: Some(LoginMethod::Password),
            api_key_account: None,
            token_store_problem: None,
            generation: 0,
            syncs_applied: 0,
            logouts: 0,
            kdf: None,
            quick_unlock_enrolled: false,
            quick_unlock_expired: None,
            envelope_writes_fail: false,
            certificates: BTreeMap::new(),
            folders: Vec::new(),
            identified_folders: Vec::new(),
            collections: Vec::new(),
            extras: BTreeMap::new(),
            server: Arc::new(FakeVaultServer::default()),
            on_the_device: false,
            accepts_any_password: false,
            rewrapped_under: None,
            user_key_rotations: 0,
        }
    }

    /// The same account, whose password derivations run through `kdf`.
    pub(crate) fn with_blocking_kdf(mut self, kdf: &Arc<BlockingKdf>) -> Self {
        self.kdf = Some(Arc::clone(kdf));
        self
    }

    /// The derivation of a typed password, against the account as it is now.
    fn password_derivation(&self) -> PasswordDerive {
        let (generation, accepts_any) = (self.generation, self.accepts_any_password);
        let kdf = self.kdf.clone();
        Box::new(move |password| {
            let right = password == MASTER_PASSWORD || accepts_any;
            let key = kdf.as_ref().map(BlockingKdf::derive);
            DerivedPassword::new(FakeDerived { generation, right, _key: key })
        })
    }

    /// What a finish makes of a derivation, refused when the account changed since.
    fn judge_derived(&self, derived: DerivedPassword) -> Result<(), PasswordFinishError> {
        let derived: FakeDerived = derived.into_inner().ok_or_else(foreign_derivation)?;
        if derived.generation != self.generation {
            let changed = "the account changed since".to_owned();
            return Err(PasswordFinishError::Superseded(changed));
        }
        if derived.right { Ok(()) } else { Err(VaultError::WrongPassword.into()) }
    }

    /// The same account on the server under another email, as one that the file does not
    /// name.
    pub(crate) fn with_email(mut self, email: &str) -> Self {
        self.email = email.to_owned();
        self
    }

    /// The cached account after the master password changed elsewhere and a sync
    /// brought it: the same user key, now wrapped under `password`.
    pub(crate) fn rewrapped_under(mut self, password: &str) -> Self {
        self.rewrapped_under = Some(password.to_owned());
        self
    }

    /// The cached account after the user key was rotated and a sync brought it: a
    /// new user key, so every key derived from it differs.
    pub(crate) fn with_rotated_user_key(mut self) -> Self {
        self.user_key_rotations += 1;
        self
    }

    /// The same account as one whose source accepts any password, as a server or a
    /// database an attacker made does: a password it was not made with still unlocks it,
    /// and works out a key of its own from that password.
    pub(crate) fn accepting_any_password(mut self) -> Self {
        self.accepts_any_password = true;
        self
    }

    /// The same account as a database on the device, as a KeePass one is: it has no
    /// login, so no server to keep a session from.
    pub(crate) fn on_the_device(mut self) -> Self {
        self.on_the_device = true;
        self
    }

    /// The same account with item `id` holding `extras` beyond its content.
    pub(crate) fn with_extras(mut self, id: &str, extras: ItemExtras) -> Self {
        self.extras.insert(id.to_owned(), extras);
        self
    }

    /// The same account with folders `names`, which a write may name.
    /// Gives the account these collections.
    pub(crate) fn with_collections(mut self, collections: &[CollectionListing]) -> Self {
        self.collections.extend_from_slice(collections);
        self
    }

    pub(crate) fn with_folders(mut self, names: &[&str]) -> Self {
        self.folders.extend(names.iter().map(|name| (*name).to_owned()));
        self
    }

    /// The same account with folders `(id, name)`, which may share a name.
    pub(crate) fn with_folder_ids(mut self, folders: &[(&str, &str)]) -> Self {
        self.identified_folders
            .extend(folders.iter().map(|(id, name)| ((*id).to_owned(), (*name).to_owned())));
        self
    }

    /// The same account with `chaveiro.certificate` field `line` on item `id`, which
    /// is only readable while the vault is unlocked.
    pub(crate) fn with_certificate(mut self, id: &str, line: &str) -> Self {
        self.certificates.insert(id.into(), line.into());
        self
    }

    /// The server, to change what a sync finds after the account went into a service.
    pub(crate) fn server(&self) -> Arc<FakeVaultServer> {
        Arc::clone(&self.server)
    }

    /// An account that was never logged in.
    pub(crate) fn logged_out() -> Self {
        Self { logged_in: false, login_method: None, ..Self::locked() }
    }

    /// The same account, whose session the server ended.
    pub(crate) fn with_login_required(mut self) -> Self {
        self.login_required = true;
        self
    }

    /// The same account, opened while its token store failed to answer: the method
    /// is unknown and `problem` is what the store said.
    pub(crate) fn with_token_store_problem(mut self, problem: &str) -> Self {
        self.login_method = None;
        self.token_store_problem = Some(problem.to_owned());
        self
    }

    /// Makes the server's API key log in as `email`, another account than this one.
    pub(crate) fn with_api_key_of(mut self, email: &str) -> Self {
        self.api_key_account = Some(email.to_owned());
        self
    }

    /// The same account, unlocked from the start.
    pub(crate) fn already_unlocked(mut self) -> Self {
        self.unlocked = true;
        self
    }

    /// The same account, with quick unlock turned on.
    pub(crate) fn with_quick_unlock(mut self) -> Self {
        self.quick_unlock_enrolled = true;
        self
    }

    /// The same account, whose disk refuses the envelope of a new enrolment once the
    /// provider has made its key.
    pub(crate) fn with_envelope_writes_failing(mut self) -> Self {
        self.envelope_writes_fail = true;
        self
    }

    /// Quick unlock on, with the master password typed longer ago than
    /// `max_age_seconds`.
    pub(crate) fn with_expired_quick_unlock(mut self, max_age_seconds: u64) -> Self {
        self.quick_unlock_enrolled = true;
        self.quick_unlock_expired = Some(max_age_seconds);
        self
    }

    /// Makes the server ask for `request` after the password.
    pub(crate) fn asking_for(mut self, request: CodeRequest) -> Self {
        self.second_step = Some(request);
        self
    }

    /// Makes the server refuse the password because the account uses single sign-on.
    pub(crate) fn requiring_sso(mut self) -> Self {
        self.requires_sso = true;
        self
    }

    /// Makes the server offer key derivation settings the device refuses by default.
    pub(crate) fn with_changed_kdf(mut self) -> Self {
        self.kdf_changed = true;
        self
    }

    /// Makes the account derive its key with PBKDF2 and `iterations`, fewer than
    /// recommended.
    pub(crate) fn with_weak_kdf(mut self, iterations: u32) -> Self {
        self.weak_kdf = Some(iterations);
        self
    }

    /// What an unlock, login or sync warns of, `kdf_changed` when it took new settings.
    fn warnings(&self, kdf_changed: bool) -> Vec<VaultWarning> {
        let weak = self.weak_kdf.map(|iterations| VaultWarning::KdfBelowRecommended { iterations });
        weak.into_iter().chain(kdf_changed.then_some(VaultWarning::KdfChanged)).collect()
    }

    /// A counter of the login emails the server was asked for, to read after the
    /// account went into a service.
    pub(crate) fn emails_sent(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.emails_sent)
    }

    /// What the server knows of the account, for a login step to take along.
    fn credentials(&self) -> FakeCredentials {
        FakeCredentials {
            email: self.email.clone(),
            second_step: self.second_step.clone(),
            kdf_changed: self.kdf_changed,
            requires_sso: self.requires_sso,
            logouts: self.logouts,
        }
    }

    /// Adds an SSH key item holding the unencrypted fixture key, with `policy`.
    pub(crate) fn with_key(mut self, id: &str, name: &str, policy: KeyPolicy) -> Self {
        self.items.push(FakeItem {
            key: VaultSshKey {
                id: id.into(),
                name: name.into(),
                public_key: Some(fixture("id_ed25519_plain.pub")),
                policy: Some(policy),
            },
            private_key: fixture("id_ed25519_plain"),
            trashed: false,
            parts: None,
        });
        self
    }

    /// Adds an item as it is, with `private_key` as its stored text.
    pub(crate) fn with_item(mut self, key: VaultSshKey, private_key: &str) -> Self {
        self.items.push(FakeItem {
            key,
            private_key: private_key.into(),
            trashed: false,
            parts: None,
        });
        self
    }

    /// Adds an item that is not an SSH key, holding `secrets`.
    pub(crate) fn with_item_of(mut self, item: VaultItem, secrets: &[(SecretField, &str)]) -> Self {
        let secrets = secrets.iter().map(|(field, value)| (*field, (*value).to_owned())).collect();
        self.other_items.push(FakeSecretItem { item, secrets, content: None, trashed: false });
        self
    }

    /// Attaches the file `name` holding `content` to item `id`.
    pub(crate) fn with_attachment(mut self, id: &str, name: &str, content: &[u8]) -> Self {
        self.attachments.push((id.to_owned(), name.to_owned(), content.to_vec()));
        self
    }

    /// What a listing says of the files of item `id`.
    fn files_of(&self, id: &str) -> Vec<chaveiro_proto::VaultAttachment> {
        self.attachments
            .iter()
            .filter(|(item, ..)| item == id)
            .map(|(_, name, content)| chaveiro_proto::VaultAttachment {
                id: name.clone(),
                name: name.clone(),
                size: u64::try_from(content.len()).ok(),
            })
            .collect()
    }

    /// Gives item `id` these earlier passwords, oldest first.
    pub(crate) fn with_password_history(mut self, id: &str, entries: &[&str]) -> Self {
        let entries = entries.iter().map(|entry| (*entry).to_owned()).collect();
        self.password_histories.insert(id.to_owned(), entries);
        self
    }

    /// Adds item `id` holding `content`, a secure note, card or identity.
    pub(crate) fn with_content(mut self, id: &str, content: &EditableItem) -> Self {
        self.other_items.push(fake_item(id, content));
        self
    }

    /// Gives item `id`, added before and not an SSH key, to an organization.
    pub(crate) fn with_organization(mut self, id: &str) -> Self {
        for kept in self.other_items.iter_mut().filter(|kept| kept.item.id == id) {
            kept.item.organization_id = Some("acme".to_owned());
            kept.item.organization = Some("Acme".to_owned());
        }
        self
    }

    /// Moves item `id`, added before, to the trash: an SSH key item too.
    pub(crate) fn with_trashed(mut self, id: &str) -> Self {
        for kept in self.other_items.iter_mut().filter(|kept| kept.item.id == id) {
            kept.trashed = true;
        }
        for kept in self.items.iter_mut().filter(|kept| kept.key.id == id) {
            kept.trashed = true;
        }
        self
    }

    fn locked_error() -> VaultError {
        VaultError::Unavailable(
            "(vault items): expected an unlocked vault | received: locked".into(),
        )
    }

    /// The items of the unlocked vault, or of its trash.
    fn listed_items(&self, trashed: bool) -> Result<Vec<VaultItem>, VaultError> {
        if !self.unlocked {
            return Err(Self::locked_error());
        }
        let ssh_keys =
            self.items.iter().filter(|item| item.trashed == trashed).map(FakeItem::listed);
        // As the real vault does, an item says which of its secrets hold a value.
        let others = self
            .other_items
            .iter()
            .filter(|other| other.trashed == trashed)
            .map(FakeSecretItem::listed);
        let gone = self.server.gone_from_fetch.lock().unwrap().clone();
        let gone = gone.filter(|(fetch, _)| self.server.fetches() >= *fetch).map(|(_, id)| id);
        Ok(ssh_keys
            .chain(others)
            .filter(|item| gone.as_deref() != Some(item.id.as_str()))
            .map(|mut item| {
                let changed = self.server.changed_items.lock().unwrap();
                if let Some(changed) = changed.iter().rfind(|other| other.id == item.id) {
                    let stored_secrets = std::mem::take(&mut item.stored_secrets);
                    item = VaultItem { stored_secrets, ..changed.clone() };
                }
                item.attachments = self.files_of(&item.id);
                item
            })
            .collect())
    }
}

impl VaultAccount for FakeVaultAccount {
    /// A key that depends on the label only, while the fake is unlocked: a real account
    /// derives it from its user key.
    fn derived_key(&self, label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        if !self.unlocked {
            return None;
        }
        let mut key = Zeroizing::new([0x5a_u8; 32]);
        for (slot, byte) in key.iter_mut().zip(label) {
            *slot ^= byte;
        }
        Some(key)
    }

    /// The key of `derived_key` for the master password, and another one for any other
    /// password an account that accepts any password takes: it opens a user key of its
    /// own then, which a real account does not share with the genuine one.
    fn start_derived_key(&self, label: &[u8]) -> Result<KeyDerive, VaultError> {
        if !self.logged_in {
            return Err(VaultError::Unavailable(
                "(derive a key): expected the account locked or unlocked | received: logged \
                 out"
                .into(),
            ));
        }
        let (kdf, accepts_any) = (self.kdf.clone(), self.accepts_any_password);
        // Wiped as the real account's secrets are: the tests count what is freed.
        let wrapping_password = Zeroizing::new(
            self.rewrapped_under.clone().unwrap_or_else(|| MASTER_PASSWORD.to_owned()),
        );
        let (label, rotations) = (label.to_vec(), self.user_key_rotations);
        Ok(Box::new(move |password| {
            drop(kdf.as_ref().map(BlockingKdf::derive));
            if password != wrapping_password.as_str() && !accepts_any {
                return Err(VaultError::WrongPassword);
            }
            let mut key = Zeroizing::new([0x5a_u8; 32]);
            for (slot, byte) in key.iter_mut().zip(label) {
                *slot ^= byte;
            }
            // A rotated user key makes every derived key another one.
            for slot in key.iter_mut() {
                *slot = slot.wrapping_add(rotations);
            }
            if password != wrapping_password.as_str() {
                for (slot, byte) in key.iter_mut().zip(password.bytes()) {
                    *slot = slot.wrapping_add(byte | 1);
                }
            }
            Ok(key)
        }))
    }

    fn state(&self) -> VaultState {
        match (self.logged_in, self.unlocked) {
            (false, _) => VaultState::LoggedOut { reason: None },
            (true, false) => VaultState::Locked {
                email: self.email.clone(),
                login_required: self.login_required,
            },
            (true, true) => VaultState::Unlocked {
                email: self.email.clone(),
                login_required: self.login_required,
            },
        }
    }

    fn ssh_keys(&self) -> Vec<VaultSshKey> {
        self.server.key_lists.fetch_add(1, Ordering::Relaxed);
        if !self.logged_in {
            return Vec::new();
        }
        self.items
            .iter()
            .filter(|item| !item.trashed)
            .map(|item| VaultSshKey {
                // As the real account does: no policy from a locked vault.
                policy: item.key.policy.clone().filter(|_| self.unlocked),
                ..item.key.clone()
            })
            .collect()
    }

    fn ssh_key_policy(&self, item_id: &str) -> Option<KeyPolicy> {
        if !self.logged_in || !self.unlocked {
            return None;
        }
        let item = self.items.iter().find(|item| !item.trashed && item.key.id == item_id)?;
        item.key.policy.clone()
    }

    fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        if self.logged_in && self.unlocked { self.certificates.clone() } else { BTreeMap::new() }
    }

    fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
        if !self.logged_in {
            return Err(VaultError::Unavailable(
                "(unlock): expected a locked vault | received: logged out".into(),
            ));
        }
        Ok(self.password_derivation())
    }

    fn finish_unlock(
        &mut self,
        derived: DerivedPassword,
    ) -> Result<Vec<VaultWarning>, PasswordFinishError> {
        self.judge_derived(derived)?;
        self.unlocked = true;
        self.generation += 1;
        Ok(self.warnings(false))
    }

    fn start_password_check(&self) -> Option<Result<PasswordDerive, VaultError>> {
        Some(Ok(self.password_derivation()))
    }

    fn finish_password_check(&self, derived: DerivedPassword) -> Result<(), PasswordFinishError> {
        self.judge_derived(derived)
    }

    fn verify_password(&self, password: &str) -> Result<(), VaultError> {
        if password == MASTER_PASSWORD || self.accepts_any_password {
            Ok(())
        } else {
            Err(VaultError::WrongPassword)
        }
    }

    fn lock(&mut self) {
        // As a real account: a lock of a locked vault changes nothing of it.
        if std::mem::take(&mut self.unlocked) {
            self.generation += 1;
        }
    }

    fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        if !self.unlocked {
            return Err(VaultError::Unavailable(
                "(private key): expected an unlocked vault | received: locked".into(),
            ));
        }
        self.items
            .iter()
            .find(|item| item.key.id == item_id)
            .map(|item| SecretBytes::new(item.private_key.clone().into_bytes()))
            .ok_or_else(|| {
                VaultError::Unavailable(format!(
                    "(vault item): expected {item_id} | received: no such item"
                ))
            })
    }

    fn items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.server.full_listings.fetch_add(1, Ordering::Relaxed);
        self.listed_items(false)
    }

    fn trashed_items(&self) -> Result<Vec<VaultItem>, VaultError> {
        self.server.full_listings.fetch_add(1, Ordering::Relaxed);
        self.listed_items(true)
    }

    fn items_matching(
        &self,
        trashed: bool,
        wanted: &dyn Fn(&str, &str) -> bool,
    ) -> Result<Vec<VaultItem>, VaultError> {
        let mut items = self.listed_items(trashed)?;
        items.retain(|item| wanted(&item.id, &item.name));
        Ok(items)
    }

    fn trashed_ssh_key(&self, item_id: &str) -> Result<Option<VaultSshKey>, VaultError> {
        if !self.unlocked {
            return Err(Self::locked_error());
        }
        Ok(self
            .items
            .iter()
            .find(|item| item.trashed && item.key.id == item_id)
            .map(|item| item.key.clone()))
    }

    fn start_attachment(
        &mut self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<VaultFetch, VaultError> {
        let content = self
            .attachments
            .iter()
            .find(|(item, name, _)| item == item_id && name == attachment_id)
            .map(|(.., content)| Zeroizing::new(content.clone()))
            .ok_or_else(|| VaultError::Unavailable("(fake attachment): none".to_owned()))?;
        let server = Arc::clone(&self.server);
        server.open_a_key();
        Ok(Box::new(move || {
            server.wait_on_the_network();
            FetchedVault::new(content)
        }))
    }

    fn finish_attachment(
        &mut self,
        fetched: FetchedVault,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        fetched
            .into_inner()
            .ok_or_else(|| VaultError::Unavailable("(fake attachment): foreign".to_owned()))
    }

    fn password_history(&self, item_id: &str) -> Result<Vec<Option<String>>, VaultError> {
        let entries = self.password_histories.get(item_id).map_or(0, Vec::len);
        Ok(vec![Some("2026-12-01T10:00:00.000Z".to_owned()); entries])
    }

    fn previous_password(&self, item_id: &str, number: u32) -> Result<RevealedSecret, VaultError> {
        self.password_histories
            .get(item_id)
            .and_then(|entries| entries.get(number.checked_sub(1)? as usize))
            .map(|entry| RevealedSecret {
                value: Zeroizing::new(entry.clone()),
                seconds_remaining: None,
            })
            .ok_or_else(|| VaultError::Unavailable("(fake history): no entry".into()))
    }

    fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        if !self.unlocked {
            return Err(Self::locked_error());
        }
        if field == SecretField::SshPrivateKey {
            return self.ssh_private_key(item_id).map(|key| {
                let text = String::from_utf8_lossy(key.expose()).into_owned();
                Some(RevealedSecret { value: Zeroizing::new(text), seconds_remaining: None })
            });
        }
        let item =
            self.other_items.iter().find(|other| other.item.id == item_id).ok_or_else(|| {
                VaultError::Unavailable(format!(
                    "(item): expected an item with id {item_id} | received: none"
                ))
            })?;
        let stored = item.secrets.iter().find(|(stored, _)| *stored == field);
        if stored.is_some_and(|(_, value)| value == UNREADABLE_SECRET) {
            return Err(VaultError::Unavailable(format!(
                "(item {item_id}): expected a value that decrypts | received: a damaged one"
            )));
        }
        Ok(stored.map(|(_, value)| match field {
            // The fake's TOTP code is the same at any time; how long it lasts is not.
            SecretField::Totp => RevealedSecret {
                value: Zeroizing::new(FAKE_TOTP_CODE.to_owned()),
                seconds_remaining: Some(30 - u32::try_from(unix_seconds % 30).unwrap()),
            },
            _ => RevealedSecret { value: Zeroizing::new(value.clone()), seconds_remaining: None },
        }))
    }

    fn login_capability(&mut self) -> Option<&mut dyn VaultLogin> {
        if self.on_the_device { None } else { Some(self) }
    }

    fn sync_capability(&mut self) -> Option<&mut dyn VaultSync> {
        Some(self)
    }

    fn write_capability(&mut self) -> Option<&mut dyn VaultWriting> {
        Some(self)
    }

    fn quick_unlock_capability(&mut self) -> Option<&mut dyn VaultQuickUnlocking> {
        Some(self)
    }
}

impl VaultLogin for FakeVaultAccount {
    fn start_login(
        &self,
        email: &str,
        password: &str,
        code: Option<&LoginCode>,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<FetchedLogin>, LoginError> {
        let (server, credentials) = (Arc::clone(&self.server), self.credentials());
        let (email, password, code) = (email.to_owned(), password.to_owned(), code.cloned());
        Ok(Box::new(move || {
            server.answer_login();
            let outcome = credentials
                .check(&email, &password, accept_kdf_change)
                .and_then(|()| credentials.check_code(code.as_ref()));
            FetchedLogin::new(FakeFetchedLogin {
                method: LoginMethod::Password,
                logouts: credentials.logouts,
                outcome,
            })
        }))
    }

    fn finish_login(&mut self, fetched: FetchedLogin) -> Result<Vec<VaultWarning>, LoginError> {
        let fetched: FakeFetchedLogin = fetched.into_inner().expect("the fake's own login");
        // As the real account does: a logout since the login started wins.
        if fetched.logouts != self.logouts {
            return Err(LoginError::Unavailable(LOGGED_OUT_DURING_LOGIN.to_owned()));
        }
        fetched.outcome?;
        self.logged_in = true;
        self.unlocked = true;
        self.login_required = false;
        self.login_method = Some(fetched.method);
        self.generation += 1;
        // Past the check, a change the server offered was accepted and taken.
        Ok(self.warnings(self.kdf_changed))
    }

    fn start_api_key_login(
        &self,
        key: ApiKey,
    ) -> Result<LoginStep<Result<PendingLogin, LoginError>>, LoginError> {
        let (server, credentials) = (Arc::clone(&self.server), self.credentials());
        let email = self.api_key_account.clone().unwrap_or_else(|| self.email.clone());
        Ok(Box::new(move || {
            server.answer_login();
            if key.client_id() != FAKE_API_CLIENT_ID
                || key.client_secret() != FAKE_API_CLIENT_SECRET
            {
                return Err(LoginError::WrongCredentials);
            }
            let method = LoginMethod::ApiKey;
            let pending = FakePendingLogin { method, email: email.clone(), credentials };
            Ok(PendingLogin::new(email, pending))
        }))
    }

    fn start_sso_login(
        &self,
        organization: Option<String>,
        redirect_uri: String,
    ) -> Result<SsoStart, LoginError> {
        let (server, credentials) = (Arc::clone(&self.server), self.credentials());
        let email = self.email.clone();
        Ok(Box::new(move || {
            server.answer_login();
            if organization.as_deref() == Some(FAKE_ORGANIZATION_WITHOUT_SSO) {
                return Err(LoginError::Unavailable(
                    "(server): no single sign-on for this identifier".to_owned(),
                ));
            }
            let authorize_url =
                format!("{FAKE_SSO_ADDRESS}?state={FAKE_SSO_STATE}&redirect_uri={redirect_uri}");
            let sign_in = FakeSignIn { authorize_url, email, credentials };
            Ok(Box::new(sign_in) as Box<dyn BrowserSignIn>)
        }))
    }

    fn login_method(&self) -> Option<LoginMethod> {
        self.login_method.filter(|_| self.logged_in)
    }

    fn token_store_problem(&self) -> Option<String> {
        self.token_store_problem.clone()
    }

    fn start_login_email(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<Result<(), LoginError>>, LoginError> {
        let (server, credentials) = (Arc::clone(&self.server), self.credentials());
        let emails_sent = Arc::clone(&self.emails_sent);
        let (email, password) = (email.to_owned(), password.to_owned());
        Ok(Box::new(move || {
            server.answer_login();
            credentials.check(&email, &password, accept_kdf_change)?;
            emails_sent.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }))
    }

    fn logout(&mut self) -> Result<(), VaultError> {
        self.logged_in = false;
        self.unlocked = false;
        // As the real account does: a logout takes the envelope with it.
        self.quick_unlock_enrolled = false;
        self.generation += 1;
        self.logouts += 1;
        Ok(())
    }
}

impl VaultSync for FakeVaultAccount {
    fn last_sync(&self) -> Option<u64> {
        // The year 2100, later than any test run: the daemon then reports a copy zero
        // seconds old, whenever the test runs. Each sync the server answered moves
        // the time by a minute.
        self.logged_in.then(|| 4_102_444_800 + 60 * u64::from(self.server.fetches()))
    }

    fn start_sync(&mut self) -> Result<VaultFetch, SyncError> {
        if !self.unlocked {
            return Err(SyncError::Unavailable(
                "(sync): expected the account unlocked | received: locked".into(),
            ));
        }
        let generation = self.generation;
        let server = Arc::clone(&self.server);
        server.started.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(move || {
            server.wait_on_the_network();
            let _on_the_network = server.network.lock().unwrap();
            let outcome = match server.failure.lock().unwrap().clone() {
                Some(failure) => Err(failure),
                None => {
                    server.fetches.fetch_add(1, Ordering::Relaxed);
                    Ok(server.items.lock().unwrap().clone())
                }
            };
            let kdf_changed = server.kdf_change_at_sync.swap(false, Ordering::Relaxed);
            FetchedVault::new(FakeFetched { generation, outcome, kdf_changed })
        }))
    }

    fn finish_sync(&mut self, fetched: FetchedVault) -> Result<Vec<VaultWarning>, SyncError> {
        let fetched: FakeFetched = fetched.into_inner().expect("the fake's own fetch");
        if fetched.generation != self.generation {
            return Err(SyncError::Superseded(
                "(sync result): expected the account unchanged since the sync started | \
                 received: changed; nothing applied, sync again"
                    .into(),
            ));
        }
        if self.server.account_keys_change_at_sync.swap(false, Ordering::Relaxed) {
            self.lock();
            return Err(SyncError::Unavailable(
                "(sync): expected account keys the user key opens | received: others; locked"
                    .into(),
            ));
        }
        if self.server.session_ends_at_sync.swap(false, Ordering::Relaxed) {
            self.lock();
            self.login_required = true;
            return Err(SyncError::LoginRequired("the security stamp changed".into()));
        }
        match fetched.outcome {
            Ok(items) => {
                self.server.open_a_key();
                if let Some(items) = items {
                    self.items = items;
                }
                self.generation += 1;
                self.syncs_applied += 1;
                Ok(self.warnings(fetched.kdf_changed))
            }
            Err(failure) => {
                self.login_required = matches!(failure, SyncError::LoginRequired(_));
                Err(failure)
            }
        }
    }
}

impl FakeVaultAccount {
    /// The network half of a write of `request`.
    fn send_write(
        &self,
        request: FakeWriteRequest,
        earlier_password: Option<(String, String)>,
    ) -> WriteSend {
        let generation = self.generation;
        let server = Arc::clone(&self.server);
        server.started.fetch_add(1, Ordering::Relaxed);
        server.open_a_key();
        Box::new(move || {
            server.wait_on_the_network();
            let _on_the_network = server.network.lock().unwrap();
            if let Some(failure) = server.write_failure.lock().unwrap().clone() {
                return SentWrite::new(FakeSentWrite {
                    request,
                    written: Err(failure),
                    fetched: None,
                });
            }
            if let Some((id, earlier)) = earlier_password {
                server.earlier_passwords.lock().unwrap().entry(id).or_default().push(earlier);
            }
            let mut writes = server.writes.lock().unwrap();
            let item_id = match &request {
                FakeWriteRequest::Save { id: Some(id), .. } => {
                    writes.push(format!("update {id}"));
                    id.clone()
                }
                FakeWriteRequest::Save { id: None, item } => {
                    let (name, kind) = match item {
                        EditableItem::Login(item) => (&item.name, "login"),
                        EditableItem::Note(item) | EditableItem::SshKey(item) => {
                            (&item.name, "note")
                        }
                        EditableItem::Card(item) => (&item.name, "card"),
                        EditableItem::Identity(item) => (&item.name, "identity"),
                    };
                    writes.push(format!("create {name}"));
                    format!("new-{kind}-{}", writes.len())
                }
                FakeWriteRequest::SaveSshKey { item } => {
                    writes.push(format!("create ssh key {}", item.name));
                    format!("new-ssh-key-{}", writes.len())
                }
                FakeWriteRequest::Trash { id } => {
                    writes.push(format!("trash {id}"));
                    id.clone()
                }
                FakeWriteRequest::Restore { id } => {
                    writes.push(format!("restore {id}"));
                    id.clone()
                }
                FakeWriteRequest::Delete { ids } => {
                    writes.push(format!("delete {}", ids.join(" ")));
                    ids[0].clone()
                }
                FakeWriteRequest::Import { items } => {
                    let names: Vec<&str> = items.iter().map(|item| item.content.name()).collect();
                    writes.push(format!("import {}", names.join(", ")));
                    String::new()
                }
            };
            drop(writes);
            let mut request = request;
            if let Some(alter) = *server.alters_new_items.lock().unwrap()
                && let FakeWriteRequest::Save { id: None, item } = &mut request
            {
                alter(item);
            }
            match &request {
                FakeWriteRequest::Save { item, .. } => {
                    server.written_items.lock().unwrap().insert(item_id.clone(), item.clone());
                }
                FakeWriteRequest::SaveSshKey { item } => {
                    server.written_ssh_keys.lock().unwrap().insert(item_id.clone(), item.clone());
                }
                FakeWriteRequest::Trash { .. }
                | FakeWriteRequest::Restore { .. }
                | FakeWriteRequest::Delete { .. }
                | FakeWriteRequest::Import { .. } => {}
            }
            server.fetches.fetch_add(1, Ordering::Relaxed);
            let failure = server.failure.lock().unwrap().clone();
            let after_writes = server.failure_after_writes.lock().unwrap().clone();
            let outcome = match failure.or(after_writes) {
                Some(failure) => Err(failure),
                None => Ok(server.items.lock().unwrap().clone()),
            };
            SentWrite::new(FakeSentWrite {
                request,
                written: Ok(item_id),
                fetched: Some(FakeFetched { generation, outcome, kdf_changed: false }),
            })
        })
    }
}

impl VaultWriting for FakeVaultAccount {
    fn check_import(&self, item: &transfer::ImportedItem) -> Result<(), WriteError> {
        if item.content.name() == "Unwanted" {
            return Err(WriteError::Refused("(fake): an item it does not take".to_owned()));
        }
        Ok(())
    }

    fn has_folder(&self, name: &str) -> bool {
        self.folder(name).is_ok()
    }

    fn start_import(&mut self, items: &[transfer::ImportedItem]) -> Result<WriteSend, WriteError> {
        if !self.unlocked {
            return Err(WriteError::NotUnlocked(
                ClosedVault::Locked,
                "(vault import): expected the account unlocked | received: locked".into(),
            ));
        }
        Ok(self.send_write(FakeWriteRequest::Import { items: items.to_vec() }, None))
    }

    fn collections(&self) -> Result<Vec<CollectionListing>, WriteError> {
        if !self.unlocked {
            return Err(WriteError::NotUnlocked(
                ClosedVault::Locked,
                "(collections): expected the account unlocked | received: locked".into(),
            ));
        }
        Ok(self.collections.clone())
    }

    fn folders(&self) -> Result<Vec<FolderListing>, WriteError> {
        let items = self
            .listed_items(false)
            .map_err(|error| WriteError::NotUnlocked(ClosedVault::Locked, error.to_string()))?;
        let named = self.folders.iter().map(|name| (name, name));
        let identified = self.identified_folders.iter().map(|(id, name)| (id, name));
        Ok(named
            .chain(identified)
            .map(|(id, name)| FolderListing {
                id: id.clone(),
                parent: None,
                name: name.clone(),
                path: vec![name.clone()],
                items: items.iter().filter(|item| item.folder.as_ref() == Some(name)).count(),
                trashed: false,
                change_refusal: None,
            })
            .collect())
    }

    fn start_folder_write(&mut self, write: FolderWrite<'_>) -> Result<WriteSend, WriteError> {
        let id = match write {
            FolderWrite::Create { name, parent: None } => {
                self.identified_folders.push((format!("id-{name}"), name.to_owned()));
                format!("id-{name}")
            }
            FolderWrite::Rename { id, name } => {
                // A folder given by name alone is its own id.
                self.folders.retain(|folder| folder != id);
                self.identified_folders.retain(|folder| folder.0 != id);
                self.identified_folders.push((id.to_owned(), name.to_owned()));
                id.to_owned()
            }
            FolderWrite::Remove { id } => {
                self.folders.retain(|folder| folder != id);
                self.identified_folders.retain(|folder| folder.0 != id);
                id.to_owned()
            }
            other => panic!("(fake folder write): expected an account's | received: {other:?}"),
        };
        let generation = self.generation;
        let server = Arc::clone(&self.server);
        Ok(Box::new(move || {
            let fetched = server.items.lock().unwrap().clone();
            SentWrite::new(FakeSentWrite {
                request: FakeWriteRequest::Trash { id: id.clone() },
                written: Ok(id),
                fetched: Some(FakeFetched { generation, outcome: Ok(fetched), kdf_changed: false }),
            })
        }))
    }

    fn folder(&self, name: &str) -> Result<ChosenFolder, WriteError> {
        // Bitwarden lets folders share a name; the real account refuses such a name, and
        // so does this fake, whichever way the folders were given.
        let mut identified = self.identified_folders.iter().filter(|(_, held)| held == name);
        let sharing = identified.clone().count()
            + self.folders.iter().filter(|folder| *folder == name).count();
        if sharing > 1 {
            return Err(WriteError::AmbiguousFolder(format!(
                "(folder {name:?}): expected a name that one folder has | received: \
                 {sharing} folders with it"
            )));
        }
        // At most one is left here: two or more were refused above.
        if let Some((id, _)) = identified.next() {
            return Ok(ChosenFolder { id: id.clone(), name: name.to_owned() });
        }
        if sharing == 1 {
            return Ok(ChosenFolder { id: name.to_owned(), name: name.to_owned() });
        }
        Err(WriteError::Refused(format!(
            "(folder {name:?}): expected one of the vault's folders | received: a name none has"
        )))
    }

    fn editable_item(&self, item_id: &str) -> Result<EditableItem, VaultError> {
        if !self.unlocked {
            return Err(Self::locked_error());
        }
        let read = self.server.edit_reads.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some((from, content)) = &*self.server.content_from_read.lock().unwrap()
            && read >= *from
        {
            return Ok(content.clone());
        }
        let kept = self.other_items.iter().find(|kept| kept.item.id == item_id && !kept.trashed);
        match kept {
            Some(kept) if kept.content.is_some() => Ok(kept.content.clone().unwrap()),
            Some(kept) if kept.item.item_type == ItemType::Login => {
                Ok(EditableItem::Login(login_content(kept)))
            }
            // An SSH key item's parts, as a move reads them.
            _ if let Some(key) =
                self.items.iter().find(|key| key.key.id == item_id && !key.trashed) =>
            {
                Ok(EditableItem::SshKey(key.parts.clone().unwrap_or_else(|| NoteItem {
                    name: key.key.name.clone(),
                    ..NoteItem::default()
                })))
            }
            _ => Err(VaultError::Unavailable(format!(
                "(vault item): expected a login, secure note, card or identity with id \
                 {item_id} | received: none"
            ))),
        }
    }

    fn item_extras(&self, item_id: &str) -> Result<ItemExtras, VaultError> {
        if !self.unlocked {
            return Err(Self::locked_error());
        }
        if self.server.extras_unreadable.load(Ordering::SeqCst) {
            return Err(VaultError::Unavailable("(fake extras): unreadable".to_owned()));
        }
        let mut extras = self.extras.get(item_id).cloned().unwrap_or_default();
        if let Some((fetch, changed)) = &*self.server.extras_from_fetch.lock().unwrap()
            && self.server.fetches() >= *fetch
        {
            extras = changed.clone();
        }
        if let Some(fetch) = *self.server.revision_changes_at_fetch.lock().unwrap() {
            let revision = if self.server.fetches() >= fetch { "r2" } else { "r1" };
            extras.revision = Some(revision.to_owned());
        }
        Ok(extras)
    }

    fn trash_deletes_for_good(&self) -> bool {
        self.server
            .deletes_for_good_from_fetch
            .lock()
            .unwrap()
            .is_some_and(|fetch| self.server.fetches() >= fetch)
    }

    fn start_write(&mut self, write: VaultWrite<'_>) -> Result<WriteSend, WriteError> {
        if !self.unlocked {
            return Err(WriteError::NotUnlocked(
                ClosedVault::Locked,
                "(vault write): expected the account unlocked | received: locked".into(),
            ));
        }
        // As the real account does: an update keeps the item's type.
        let known = |id: &str, item_type: ItemType| {
            self.other_items
                .iter()
                .any(|kept| kept.item.id == id && kept.item.item_type == item_type && !kept.trashed)
        };
        let editable = |id: &str| {
            [ItemType::Login, ItemType::SecureNote, ItemType::Card, ItemType::Identity]
                .into_iter()
                .any(|item_type| known(id, item_type))
        };
        // As the real account does, an SSH key item goes to the trash but is not edited.
        let trashable = |id: &str| {
            editable(id) || self.items.iter().any(|kept| kept.key.id == id && !kept.trashed)
        };
        let in_trash = |id: &str| {
            self.other_items.iter().any(|kept| kept.item.id == id && kept.trashed)
                || self.items.iter().any(|kept| kept.key.id == id && kept.trashed)
        };
        let save = |id: Option<&str>, item: EditableItem| FakeWriteRequest::Save {
            id: id.map(str::to_owned),
            item,
        };
        let request = match write {
            VaultWrite::CreateLogin(item) => save(None, EditableItem::Login(item.clone())),
            VaultWrite::CreateNote(item) => save(None, EditableItem::Note(item.clone())),
            VaultWrite::CreateCard(item) => save(None, EditableItem::Card(item.clone())),
            VaultWrite::CreateIdentity(item) => {
                save(None, EditableItem::Identity(Box::new(item.clone())))
            }
            VaultWrite::CreateSshKey(item) => FakeWriteRequest::SaveSshKey { item: item.clone() },
            // Kept as any new item, with where it went beside it.
            VaultWrite::CreateShared { content, organization_id, collection_ids } => {
                let placed = (organization_id.to_owned(), collection_ids.to_vec());
                self.server.placed.lock().unwrap().push(placed);
                save(
                    None,
                    match content {
                        ItemContent::Login(item) => EditableItem::Login(item.clone()),
                        ItemContent::Note(item) => EditableItem::Note(item.clone()),
                        ItemContent::Card(item) => EditableItem::Card(item.clone()),
                        ItemContent::Identity(item) => {
                            EditableItem::Identity(Box::new(item.clone()))
                        }
                    },
                )
            }
            VaultWrite::UpdateLogin { id, item } if known(id, ItemType::Login) => {
                save(Some(id), EditableItem::Login(item.clone()))
            }
            VaultWrite::UpdateLoginWithEarlierPassword { id, item, .. }
                if known(id, ItemType::Login) =>
            {
                save(Some(id), EditableItem::Login(item.clone()))
            }
            VaultWrite::UpdateNote { id, item } if known(id, ItemType::SecureNote) => {
                save(Some(id), EditableItem::Note(item.clone()))
            }
            VaultWrite::UpdateCard { id, item } if known(id, ItemType::Card) => {
                save(Some(id), EditableItem::Card(item.clone()))
            }
            VaultWrite::UpdateIdentity { id, item } if known(id, ItemType::Identity) => {
                save(Some(id), EditableItem::Identity(Box::new(item.clone())))
            }
            VaultWrite::Trash { id } if trashable(id) => {
                FakeWriteRequest::Trash { id: id.to_owned() }
            }
            VaultWrite::Restore { id } if in_trash(id) => {
                FakeWriteRequest::Restore { id: id.to_owned() }
            }
            VaultWrite::Delete { ids } if ids.iter().all(|id| in_trash(id)) => {
                FakeWriteRequest::Delete { ids: ids.to_vec() }
            }
            VaultWrite::Delete { ids } => {
                return Err(WriteError::Refused(format!(
                    "(vault write): expected items in the trash | received: {ids:?}"
                )));
            }
            // As the real account does, an SSH key item edit is refused.
            VaultWrite::UpdateLogin { id, .. }
            | VaultWrite::UpdateLoginWithEarlierPassword { id, .. }
            | VaultWrite::UpdateNote { id, .. }
            | VaultWrite::UpdateCard { id, .. }
            | VaultWrite::UpdateIdentity { id, .. }
            | VaultWrite::UpdateSshKey { id, .. }
            | VaultWrite::Trash { id }
            | VaultWrite::Restore { id } => {
                return Err(WriteError::Refused(format!(
                    "(vault write): expected an item of the type the write is for | \
                     received: {id}"
                )));
            }
            VaultWrite::Import { .. } => {
                return Err(WriteError::Refused("(fake): an import as one write".to_owned()));
            }
        };
        let earlier_password = match write {
            VaultWrite::UpdateLoginWithEarlierPassword { id, earlier_password, .. } => {
                Some((id.to_owned(), earlier_password.to_owned()))
            }
            _ => None,
        };
        Ok(self.send_write(request, earlier_password))
    }

    fn finish_write(&mut self, sent: SentWrite) -> Result<WriteDone, WriteError> {
        let sent: FakeSentWrite = sent.into_inner().expect("the fake's own write");
        let item_id = sent.written.inspect_err(|failure| {
            if matches!(failure, WriteError::LoginRequired(_)) {
                self.login_required = true;
            }
        })?;
        let fetched = sent.fetched.expect("a sync after a write the server took");
        let applies = fetched.generation == self.generation && fetched.outcome.is_ok();
        // As the real account does: the device sees the write through the sync after
        // it, so a sync that does not apply leaves the device as it was.
        if applies {
            match sent.request {
                FakeWriteRequest::Save { item, .. } => {
                    let kept = fake_item(&item_id, &item);
                    match self.other_items.iter_mut().find(|other| other.item.id == item_id) {
                        Some(other) => *other = kept,
                        None => self.other_items.push(kept),
                    }
                }
                // The policy comes from the item's fields, read as a sync reads them.
                FakeWriteRequest::SaveSshKey { item } => {
                    let fields: Vec<(String, String)> = item
                        .fields
                        .iter()
                        .filter_map(|field| match &field.value {
                            CustomValue::Text(Some(value)) => {
                                Some((field.name.clone().unwrap_or_default(), value.clone()))
                            }
                            _ => None,
                        })
                        .collect();
                    let (policy, _) = chaveiro_vault::model::ssh_key_policy(&fields);
                    self.items.push(FakeItem {
                        key: VaultSshKey {
                            id: item_id.clone(),
                            name: item.name.clone(),
                            public_key: Some(item.public_key.clone()),
                            policy: Some(policy),
                        },
                        private_key: item.private_key.to_string(),
                        trashed: false,
                        parts: Some(NoteItem {
                            name: item.name.clone(),
                            notes: item.notes.clone(),
                            fields: item.fields.clone(),
                            favorite: item.favorite,
                            folder_id: None,
                        }),
                    });
                }
                FakeWriteRequest::Import { items } => {
                    for (index, imported) in items.iter().enumerate() {
                        if let transfer::ItemContent::Item(item) = &imported.content {
                            let id = format!("imported-{}-{index}", self.other_items.len());
                            self.other_items.push(fake_item(&id, item));
                        }
                    }
                }
                FakeWriteRequest::Trash { id } => {
                    for other in self.other_items.iter_mut().filter(|other| other.item.id == id) {
                        other.trashed = true;
                    }
                    for kept in self.items.iter_mut().filter(|kept| kept.key.id == id) {
                        kept.trashed = true;
                    }
                }
                FakeWriteRequest::Delete { ids } => {
                    self.other_items.retain(|other| !ids.contains(&other.item.id));
                    self.items.retain(|kept| !ids.contains(&kept.key.id));
                }
                FakeWriteRequest::Restore { id } => {
                    for other in self.other_items.iter_mut().filter(|other| other.item.id == id) {
                        other.trashed = false;
                    }
                    for kept in self.items.iter_mut().filter(|kept| kept.key.id == id) {
                        kept.trashed = false;
                    }
                }
            }
        }
        let synced = self.finish_sync(FetchedVault::new(fetched));
        Ok(WriteDone { item_id, synced })
    }
}

impl VaultQuickUnlocking for FakeVaultAccount {
    fn start_quick_unlock(
        &mut self,
        _limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockPrompt, QuickUnlockFailure> {
        if !self.logged_in || self.unlocked {
            return Err(QuickUnlockFailure::Unavailable(
                "(quick unlock): expected a locked vault | received: not locked".into(),
            ));
        }
        if !self.quick_unlock_enrolled {
            return Err(QuickUnlockFailure::NotEnrolled);
        }
        if let Some(max_age_seconds) = self.quick_unlock_expired.take() {
            self.quick_unlock_enrolled = false;
            return Err(QuickUnlockFailure::Expired { max_age_seconds });
        }
        let generation = self.generation;
        Ok(QuickUnlockPrompt {
            challenge: FAKE_CHALLENGE,
            derive: Box::new(move |provider, context| {
                let derived = provider.derive(&FAKE_CHALLENGE, context);
                QuickUnlockHandoff::new(FakePrompted { generation, derived: derived.map(drop) })
            }),
        })
    }

    fn finish_quick_unlock(
        &mut self,
        answer: QuickUnlockHandoff,
    ) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
        let FakePrompted { generation, derived } =
            answer.into_inner().expect("the fake's own prompt");
        if generation != self.generation {
            return Err(QuickUnlockFailure::Superseded(
                "(quick unlock result): expected the account unchanged since the prompt \
                 | received: changed; nothing applied"
                    .into(),
            ));
        }
        match derived {
            Ok(()) => {}
            Err(ProviderError::Cancelled) => {
                return Err(QuickUnlockFailure::Cancelled);
            }
            Err(ProviderError::CredentialGone { reason }) => {
                self.quick_unlock_enrolled = false;
                return Err(QuickUnlockFailure::Invalidated(reason));
            }
            Err(other) => return Err(QuickUnlockFailure::Unavailable(other.to_string())),
        }
        self.unlocked = true;
        self.generation += 1;
        Ok(self.warnings(false))
    }

    fn start_enable_quick_unlock(&mut self) -> Result<QuickUnlockEnrolment, QuickUnlockFailure> {
        if !self.logged_in {
            return Err(QuickUnlockFailure::Unavailable(
                "(enable quick unlock): expected a locked or unlocked vault | received: \
                 logged out"
                    .into(),
            ));
        }
        let generation = self.generation - self.syncs_applied;
        Ok(QuickUnlockEnrolment {
            challenge: FAKE_CHALLENGE,
            enrol: Box::new(move |password, provider, context| {
                if password.as_str() != MASTER_PASSWORD {
                    return Err(QuickUnlockFailure::WrongPassword);
                }
                drop(password);
                provider
                    .enrol(&FAKE_CHALLENGE, context)
                    .map_err(|error| QuickUnlockFailure::Unavailable(error.to_string()))?;
                Ok(QuickUnlockHandoff::new(FakeEnrolment { generation }))
            }),
        })
    }

    fn finish_enable_quick_unlock(
        &mut self,
        enrolled: QuickUnlockHandoff,
    ) -> Result<(), QuickUnlockFailure> {
        let FakeEnrolment { generation } = enrolled.into_inner().expect("the fake's own enrolment");
        if generation != self.generation - self.syncs_applied {
            return Err(QuickUnlockFailure::Superseded(
                "(enable quick unlock result): expected the account unchanged since the \
                 prompt | received: changed; nothing stored"
                    .into(),
            ));
        }
        if self.envelope_writes_fail {
            return Err(QuickUnlockFailure::Unavailable(
                "(quick unlock envelope): expected it written | received: no space left on \
                 the disk"
                    .into(),
            ));
        }
        self.quick_unlock_enrolled = true;
        Ok(())
    }

    fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), VaultError> {
        self.quick_unlock_enrolled = false;
        // As the real account does: what a prompt brings back after this is stale.
        self.generation += 1;
        provider.forget();
        Ok(())
    }

    fn quick_unlock_status(
        &self,
        _limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, VaultError> {
        Ok(if self.quick_unlock_enrolled {
            QuickUnlockStatus::Enrolled { created_at: 0, unlocks: 0, password_proved_at: 0 }
        } else {
            QuickUnlockStatus::NotEnrolled
        })
    }

    fn quick_unlock_credential_id(&self) -> Option<String> {
        self.logged_in.then(|| FAKE_CREDENTIAL_ID.to_owned())
    }
}
