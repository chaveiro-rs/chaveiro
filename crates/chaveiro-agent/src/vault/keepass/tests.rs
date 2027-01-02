// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of the KeePass source against database files: the ones KeePassXC wrote for the
//! reader's own tests, and ones written here with the settings a case needs.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_core::seal::{BatchValue, InProcessSealer, SEAL_NONCE_LEN, SessionKey};
use chaveiro_core::vault_item::ItemType;
use chaveiro_kdbx::test_support::{
    Kdbx4Writer, TestEntry, TestField, TestGroup, WriterKdf, database_xml,
};
use chaveiro_ssh::key::{PublicKeyInfo, private_key_from_openssh_text};

use super::*;
use crate::test_support::freed_memory::unwiped_copies_freed;
use crate::vault::VaultService;
use crate::vault::tests::BlockingKdf;

/// The password of every fixture database that has one.
const FIXTURE_PASSWORD: &str = "fixture-password";
/// The password of the databases written here.
const WRITTEN_PASSWORD: &str = "written-password";
/// The passphrase of the encrypted key fixture of `chaveiro-ssh`.
const KEY_PASSPHRASE: &str = "correct horse battery staple";

fn kdbx_fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-kdbx/tests/fixtures").join(name)
}

fn ssh_fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
    fs::read_to_string(path.join(name)).unwrap()
}

/// A directory of one test with a database in it and a cache beside it.
struct Scratch {
    directory: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-test-keepass-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        Self { directory }
    }

    fn database(&self) -> PathBuf {
        self.directory.join("work.kdbx")
    }

    fn cache(&self) -> PathBuf {
        self.directory.join("cache")
    }

    /// Puts the fixture database `name` in place, as a client saving the file does.
    fn hold_fixture(&self, name: &str) {
        fs::copy(kdbx_fixture(name), self.database()).unwrap();
    }

    fn hold_bytes(&self, bytes: &[u8]) {
        fs::write(self.database(), bytes).unwrap();
    }

    fn location(&self) -> KeePassLocation {
        KeePassLocation { database: self.database(), key_file: None, accept_weak_kdf: false }
    }

    fn account(&self) -> KeePassAccount {
        KeePassAccount::open(self.location(), &self.cache())
    }

    /// An account that opens the databases written here, whose two rounds of AES-KDF are
    /// below any minimum.
    fn account_accepting_weak_kdf(&self) -> KeePassAccount {
        KeePassAccount::open(
            KeePassLocation { accept_weak_kdf: true, ..self.location() },
            &self.cache(),
        )
    }
}

/// A memory sealer a test can make fail, standing in for a system backend that does:
/// `CryptProtectMemory` once its key was wiped, an `AF_ALG` request the kernel refuses. Its
/// keys run the in-process cipher while it works.
struct FailingSealer {
    /// New sessions are refused.
    refuse_sessions: AtomicBool,
    /// Every seal and open of the keys it gave is refused.
    refuse_operations: Arc<AtomicBool>,
}

/// The name the failing sealer's errors give.
const FAILING_SEALER: &str = "failing-for-a-test";

impl FailingSealer {
    /// A working one, kept for the rest of the test process, as a registered sealer is.
    fn leaked() -> &'static Self {
        Box::leak(Box::new(Self {
            refuse_sessions: AtomicBool::new(false),
            refuse_operations: Arc::new(AtomicBool::new(false)),
        }))
    }

    fn refuse_sessions(&self, refuse: bool) {
        self.refuse_sessions.store(refuse, Ordering::Relaxed);
    }

    fn refuse_operations(&self, refuse: bool) {
        self.refuse_operations.store(refuse, Ordering::Relaxed);
    }
}

fn refused_by_the_test(step: &'static str) -> SealError {
    SealError::Backend { backend: FAILING_SEALER, step, detail: "refused by the test".to_owned() }
}

impl MemorySealer for FailingSealer {
    fn backend(&self) -> &'static str {
        FAILING_SEALER
    }

    fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
        if self.refuse_sessions.load(Ordering::Relaxed) {
            return Err(refused_by_the_test("start a session"));
        }
        Ok(Box::new(FailingSessionKey {
            inner: InProcessSealer.session_key()?,
            refuse: Arc::clone(&self.refuse_operations),
        }))
    }
}

/// A session key of [`FailingSealer`].
struct FailingSessionKey {
    inner: Box<dyn SessionKey>,
    refuse: Arc<AtomicBool>,
}

impl SessionKey for FailingSessionKey {
    fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        if self.refuse.load(Ordering::Relaxed) {
            return Err(refused_by_the_test("seal"));
        }
        self.inner.seal(nonce, aad, plaintext)
    }

    fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, SealError> {
        if self.refuse.load(Ordering::Relaxed) {
            return Err(refused_by_the_test("open"));
        }
        self.inner.open(nonce, aad, sealed)
    }

    fn seal_batch(&self, aad: &[u8], values: &[BatchValue<'_>]) -> Result<Vec<Vec<u8>>, SealError> {
        if self.refuse.load(Ordering::Relaxed) {
            return Err(refused_by_the_test("seal"));
        }
        self.inner.seal_batch(aad, values)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn field(key: &str, value: &str, protected: bool) -> TestField {
    TestField { key: key.into(), value: value.into(), protected }
}

/// The settings KeeAgent keeps with an entry whose key is its attachment `attachment`.
fn keeagent_settings(allow_use: bool, location: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><EntrySettings>\
         <AllowUseOfSshKey>{allow_use}</AllowUseOfSshKey>\
         <AddAtDatabaseOpen>true</AddAtDatabaseOpen>\
         <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>\
         <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>\
         <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\
         <LifetimeConstraintDuration>600</LifetimeConstraintDuration>\
         <Location>{location}</Location></EntrySettings>"
    )
    .into_bytes()
}

fn in_attachment(name: &str) -> String {
    format!("<SelectedType>attachment</SelectedType><AttachmentName>{name}</AttachmentName>")
}

/// A database under [`WRITTEN_PASSWORD`] with `entries` in its root group and `binaries`
/// as its attachment pool.
fn written_database(writer: &Kdbx4Writer, entries: Vec<TestEntry>) -> Vec<u8> {
    written_database_under(writer, WRITTEN_PASSWORD, entries)
}

/// As [`written_database`], under `password`.
fn written_database_under(
    writer: &Kdbx4Writer,
    password: &str,
    entries: Vec<TestEntry>,
) -> Vec<u8> {
    let root = TestGroup { uuid: [1; 16], name: "Root".into(), entries, groups: Vec::new() };
    let mut protector = writer.protector();
    let xml = database_xml("Written", None, &root, &mut protector);
    writer.write(&CompositeKey::new(Some(password), None).unwrap(), &xml)
}

/// An SSH key entry: `key_text` attached as `id_key`, with KeeAgent settings naming it.
/// The writer's pool gets the two attachments.
fn ssh_entry(
    writer: &mut Kdbx4Writer,
    uuid_byte: u8,
    title: &str,
    password: &str,
    key_text: &str,
    extra: Vec<TestField>,
) -> TestEntry {
    let first = writer.binaries.len();
    writer.binaries.push(key_text.as_bytes().to_vec());
    writer.binaries.push(keeagent_settings(true, &in_attachment("id_key")));
    let mut entry = TestEntry::login(uuid_byte, title, "", password);
    entry.fields.extend(extra);
    entry.attachments =
        vec![("id_key".to_owned(), first), ("KeeAgent.settings".to_owned(), first + 1)];
    entry
}

fn item_named<'a>(items: &'a [VaultItem], name: &str) -> &'a VaultItem {
    items.iter().find(|item| item.name == name).unwrap_or_else(|| {
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        panic!("(items): expected one named {name:?} | received: {names:?}")
    })
}

fn revealed(account: &KeePassAccount, item: &VaultItem, field: SecretField) -> Option<String> {
    account.reveal(&item.id, field, 1_700_000_000).unwrap().map(|secret| secret.value.to_string())
}

fn blob_of(public_line: &str) -> Vec<u8> {
    PublicKeyInfo::from_openssh_line(public_line).unwrap().blob
}

#[test]
fn a_database_keepassxc_wrote_unlocks_and_lists_its_entries() {
    let scratch = Scratch::new("unlock");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();

    assert_eq!(
        account.state(),
        VaultState::Locked { email: "work.kdbx".into(), login_required: false }
    );
    assert_eq!(account.ssh_keys(), [], "(keys of a database never unlocked): expected none");
    assert_eq!(account.unlock("not the password"), Err(VaultError::WrongPassword));
    assert!(account.items().is_err(), "(items of a locked vault): expected a refusal");

    // Argon2d over 2 MiB: it opens, and says the memory is under the recommendation.
    let warnings = account.unlock(FIXTURE_PASSWORD).unwrap();
    assert_eq!(
        warnings,
        [VaultWarning::KdfWeak {
            settings: "Argon2d with 2 iterations, 2 MiB and parallelism 2".into()
        }]
    );
    assert_eq!(
        account.state(),
        VaultState::Unlocked { email: "work.kdbx".into(), login_required: false }
    );

    let items = account.items().unwrap();
    let mut names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["Build server", "Deploy key", "Encrypted deploy key", "Example login", "TOTP example"]
    );
    let login = item_named(&items, "Example login");
    assert_eq!(login.item_type, ItemType::Login);
    assert_eq!(login.username.as_deref(), Some("alice"));
    assert_eq!(login.uris, ["https://example.com/login"]);
    assert_eq!(login.folder, None);
    let fields: Vec<(&str, FieldKind)> =
        login.custom_fields.iter().map(|field| (field.name.as_str(), field.kind)).collect();
    assert!(
        fields.contains(&("Security answer", FieldKind::Hidden))
            && fields.contains(&("Account ID", FieldKind::Text)),
        "(custom fields): expected the protected one hidden and the other shown | received: \
         {fields:?}"
    );
    assert_eq!(
        (&login.edit_refusal, &login.trash_refusal),
        (&None, &None),
        "(refusals of a login outside the recycle bin): expected none"
    );
    assert!(
        login.restore_refusal.as_deref().is_some_and(|why| why.contains("in the recycle bin")),
        "(restore of a login outside the bin): received {:?}",
        login.restore_refusal
    );
    assert_eq!(item_named(&items, "Build server").folder.as_deref(), Some("Work/Servers"));
    assert_eq!(item_named(&items, "Deploy key").item_type, ItemType::SshKey);

    let trashed = account.trashed_items().unwrap();
    let trashed: Vec<&str> = trashed.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(trashed, ["Deleted entry"]);
}

use chaveiro_core::vault_item::FieldKind;

/// A database account whose derivation waits for the test before it opens the file, as a
/// slow key derivation would. Everything else is the account's own.
struct WaitingDatabase {
    account: KeePassAccount,
    derivations: Arc<BlockingKdf>,
}

impl VaultAccount for WaitingDatabase {
    fn state(&self) -> VaultState {
        self.account.state()
    }

    fn ssh_keys(&self) -> Vec<VaultSshKey> {
        self.account.ssh_keys()
    }

    fn start_unlock(&mut self) -> Result<PasswordDerive, VaultError> {
        let derive = self.account.start_unlock()?;
        let derivations = Arc::clone(&self.derivations);
        Ok(Box::new(move |password| {
            drop(derivations.derive());
            derive(password)
        }))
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
}

#[test]
fn a_lock_during_the_derivation_of_a_database_unlock_wins() {
    let scratch = Scratch::new("lock-while-deriving");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let derivations = Arc::new(BlockingKdf::default());
    let account =
        WaitingDatabase { account: scratch.account(), derivations: Arc::clone(&derivations) };
    let (changed, _changes) = std::sync::mpsc::channel();
    let service = VaultService::new(Box::new(account), changed);

    let proved = std::thread::scope(|scope| {
        let proving = scope.spawn(|| service.prove_password(FIXTURE_PASSWORD));
        derivations.wait_for_start(1);
        assert!(!service.lock("test"), "(lock): expected the database still locked");
        derivations.let_all_finish();
        proving.join().unwrap()
    });

    assert!(
        matches!(&proved, Err(VaultError::Unavailable(reason))
            if reason.contains("a lock request")),
        "(unlock across a lock): expected it refused | received: {proved:?}"
    );
    assert!(!service.state().is_unlocked());
    assert!(!service.password_proved_since_start());
    // Asked again with nobody locking, the same database opens.
    service.prove_password(FIXTURE_PASSWORD).unwrap();
    assert!(service.state().is_unlocked());
}

#[test]
fn a_database_derived_before_another_unlock_is_not_taken() {
    let scratch = Scratch::new("derived-stale");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();
    let stale = |result: Result<Vec<VaultWarning>, PasswordFinishError>| {
        assert!(
            matches!(&result, Err(PasswordFinishError::Superseded(_))),
            "(stale derivation): expected it superseded | received: {result:?}"
        );
    };

    let derive = account.start_unlock().unwrap();
    let derived = derive(FIXTURE_PASSWORD);
    account.unlock(FIXTURE_PASSWORD).unwrap();
    stale(account.finish_unlock(derived));

    // Unlocked and locked again since the start: the database is as locked, and refused.
    account.lock();
    let derived = account.start_unlock().unwrap()(FIXTURE_PASSWORD);
    account.unlock(FIXTURE_PASSWORD).unwrap();
    account.lock();
    stale(account.finish_unlock(derived));
    assert!(account.items().is_err(), "(refused): expected the vault locked");

    let derived = account.start_unlock().unwrap()(FIXTURE_PASSWORD);
    account.finish_unlock(derived).unwrap();
    assert!(account.items().is_ok());
}

#[test]
fn one_secret_at_a_time_is_revealed_and_the_private_key_and_the_totp_seed_never() {
    let scratch = Scratch::new("reveal");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    let items = account.items().unwrap();

    let login = item_named(&items, "Example login");
    assert_eq!(
        revealed(&account, login, SecretField::Password).as_deref(),
        Some("current-password-3")
    );
    assert!(revealed(&account, login, SecretField::Notes).is_some());
    let answer =
        login.custom_fields.iter().position(|field| field.name == "Security answer").unwrap();
    assert_eq!(
        revealed(&account, login, SecretField::CustomField(answer)).as_deref(),
        Some("first pet: Rex")
    );
    assert_eq!(revealed(&account, login, SecretField::CustomField(99)), None);
    assert_eq!(revealed(&account, login, SecretField::Totp), None);
    assert_eq!(revealed(&account, login, SecretField::CardNumber), None);
    assert!(login.stored_secrets.contains(&SecretField::Password));
    assert!(!login.stored_secrets.contains(&SecretField::Totp));

    let totp = item_named(&items, "TOTP example");
    assert!(totp.stored_secrets.contains(&SecretField::Totp));
    assert!(
        totp.custom_fields.iter().all(|field| field.name != "otp"),
        "(custom fields): expected the seed left out | received: {:?}",
        totp.custom_fields
    );
    let code = account.reveal(&totp.id, SecretField::Totp, 1_700_000_000).unwrap().unwrap();
    assert!(
        code.value.len() >= 6 && code.value.bytes().all(|byte| byte.is_ascii_digit()),
        "(one-time code): expected digits | received: {:?}",
        code.value.as_str()
    );
    assert!(code.seconds_remaining.is_some_and(|seconds| (1..=30).contains(&seconds)));

    let key = item_named(&items, "Deploy key");
    assert_eq!(
        account.reveal(&key.id, SecretField::SshPrivateKey, 0).unwrap_err(),
        VaultError::Unavailable(crate::vault::PRIVATE_KEY_REFUSAL.to_owned())
    );
    assert!(account.reveal("no-such-item", SecretField::Password, 0).is_err());
}

#[test]
fn the_keys_keeagent_marks_are_served_and_one_with_a_passphrase_opens_with_the_entry_password() {
    let scratch = Scratch::new("ssh-keys");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();

    let keys = account.ssh_keys();
    assert_eq!(keys.len(), 2, "(keys): expected the two KeeAgent entries | received: {keys:?}");
    for (name, public_file) in
        [("Deploy key", "deploy-key.pub"), ("Encrypted deploy key", "deploy-key-encrypted.pub")]
    {
        let key = keys.iter().find(|key| key.name == name).unwrap();
        let expected = blob_of(&fs::read_to_string(kdbx_fixture(public_file)).unwrap());
        let listed = blob_of(key.public_key.as_deref().unwrap());
        assert_eq!(listed, expected, "{name}");
        // Nothing in the entry says otherwise: one click per use, local requests only.
        assert_eq!(key.policy, Some(KeyPolicy::vault_default()), "{name}");

        // What the agent signs with: the same key, whether or not the attachment had a
        // passphrase of its own.
        let text = account.ssh_private_key(&key.id).unwrap();
        let text = std::str::from_utf8(text.expose()).unwrap();
        private_key_from_openssh_text(text, &listed).unwrap_or_else(|error| {
            panic!("({name}): expected a key that signs | received: {error}")
        });
    }
    assert_eq!(account.ssh_key_problems(), BTreeMap::new());
    assert_eq!(account.ssh_key_certificates(), BTreeMap::new());

    let login = item_named(&account.items().unwrap(), "Example login").id.clone();
    assert!(account.ssh_private_key(&login).is_err(), "(a login): expected no private key");
}

/// Regression: entries with one id, which an empty or copied UUID gives them, were all listed
/// under it, and asking for any gave the first one's secret, key and files.
#[test]
fn entries_that_share_an_id_are_listed_as_unreadable_and_the_id_names_none() {
    for uuid in [7, 0] {
        let scratch = Scratch::new(&format!("same-id-{uuid}"));
        let mut writer = Kdbx4Writer::new();
        let key = ssh_fixture("id_ed25519_plain");
        let entries = vec![
            ssh_entry(&mut writer, uuid, "first", "first's password", &key, Vec::new()),
            TestEntry::login(uuid, "second", "ana", "second's password"),
            TestEntry::login(9, "other", "ana", "other's password"),
        ];
        scratch.hold_bytes(&written_database(&writer, entries));
        let mut account = scratch.account_accepting_weak_kdf();
        account.unlock(WRITTEN_PASSWORD).unwrap();

        let shared_id = format!("{uuid:02x}").repeat(16);
        let items = account.items().unwrap();
        let ids: Vec<&str> = ["first", "second"].map(|name| &*item_named(&items, name).id).into();
        assert_eq!(ids, [format!("{shared_id}-0"), format!("{shared_id}-1")], "(listed ids)");
        for id in [&*shared_id, ids[0], ids[1]] {
            let entries = &account.unlocked.as_ref().unwrap().entries;
            for (what, result) in [
                ("secret", account.reveal(id, SecretField::Password, 0).map(drop)),
                ("key", account.ssh_private_key(id).map(drop)),
                ("file", entries.attachment(id, "id_key").map(drop)),
            ] {
                let error = result.expect_err("expected a refusal").to_string();
                assert!(error.contains(SHARED), "({id}, {what}): expected why | received: {error}");
            }
        }
        for name in ["first", "second"] {
            let item = item_named(&items, name);
            for reason in
                [&item.unreadable, &item.edit_refusal, &item.trash_refusal, &item.restore_refusal]
            {
                let why = reason.as_deref().unwrap_or_default();
                assert!(why.contains(SHARED), "({name}): expected the reason | received: {why:?}");
            }
            assert!(
                item.stored_secrets.is_empty()
                    && item.uris.is_empty()
                    && item.username.is_none()
                    && item.subtitle.is_none(),
                "({name}): expected only the name shown | received: {item:?}"
            );
        }
        let keys = account.ssh_keys();
        assert_eq!(keys.len(), 1, "(keys): expected the first's listed with its problem");
        assert_eq!((&*keys[0].id, &keys[0].public_key), (ids[0], &None), "(the first's key)");
        assert!(account.ssh_key_problems()[ids[0]].contains(SHARED));
        let other = item_named(&items, "other");
        assert_eq!(other.edit_refusal, None, "(other)");
        assert_eq!(
            revealed(&account, other, SecretField::Password).as_deref(),
            Some("other's password")
        );
    }
}

/// What the refusal of an entry whose id others have starts with.
const SHARED: &str = "expected an id (UUID) no other entry has";

#[test]
fn a_single_entry_without_an_id_is_read_and_not_changed() {
    let scratch = Scratch::new("one-without-id");
    let entries = vec![TestEntry::login(0, "only", "ana", "only's password")];
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), entries));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    let items = account.items().unwrap();
    let only = item_named(&items, "only");
    assert_eq!(revealed(&account, only, SecretField::Password).as_deref(), Some("only's password"));
    for refusal in [&only.edit_refusal, &only.trash_refusal, &only.restore_refusal] {
        assert!(
            refusal.as_deref().is_some_and(|reason| reason.contains("received: one without")),
            "(only): expected every change refused | received: {refusal:?}"
        );
    }
}

#[test]
fn the_policy_of_one_key_is_the_one_the_list_gives_it() {
    let scratch = Scratch::new("policy-by-id");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    let listed = account.ssh_keys();
    assert!(!listed.is_empty(), "(keys): expected some");
    for key in &listed {
        assert_eq!(account.ssh_key_policy(&key.id), key.policy, "({})", key.name);
    }
    assert_eq!(account.ssh_key_policy("no-such-item"), None);
    account.lock();
    assert_eq!(account.ssh_key_policy(&listed[0].id), None, "(locked): expected no policy");
}

#[test]
fn a_locked_database_lists_the_keys_it_held_and_none_of_what_they_may_do() {
    let scratch = Scratch::new("remembered");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    let unlocked = account.ssh_keys();

    account.verify_password(FIXTURE_PASSWORD).unwrap();
    assert_eq!(account.verify_password("not it"), Err(VaultError::WrongPassword));

    account.lock();
    assert!(matches!(account.state(), VaultState::Locked { .. }));
    assert!(account.verify_password(FIXTURE_PASSWORD).is_err());
    let listed = account.ssh_keys();
    assert_eq!(listed.len(), 2);
    for key in &listed {
        assert_eq!(key.policy, None, "(policy of a locked key): expected none | {}", key.name);
        assert!(unlocked.iter().any(|held| held.id == key.id && held.public_key == key.public_key));
    }

    // The daemon after a restart: the same list, before anyone typed the password.
    assert_eq!(scratch.account().ssh_keys(), listed);

    // The file gone, as with a drive unplugged: no vault to unlock, and no keys.
    fs::remove_file(scratch.database()).unwrap();
    match account.state() {
        VaultState::LoggedOut { reason: Some(reason) } => assert!(
            reason.contains("expected a file that can be read"),
            "(state): expected the missing file named | received: {reason}"
        ),
        other => panic!("(state): expected no vault | received: {other:?}"),
    }
    assert_eq!(account.ssh_keys(), []);
    assert!(matches!(account.unlock(FIXTURE_PASSWORD), Err(VaultError::Unavailable(_))));
}

#[test]
fn a_file_saved_again_is_noticed_once_and_read_with_the_key_in_memory() {
    let scratch = Scratch::new("reload");
    scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
    let mut account = scratch.account();
    let watch = account.newer_copy_watch().unwrap();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    assert!(!watch.has_newer_copy(), "(file as it was read): expected no newer copy");
    let read_at = account.last_sync();
    assert!(read_at.is_some());

    // KeePassXC saved the database again: new seeds, the same password.
    scratch.hold_fixture("kdbx4-aes-kdf-aes-resaved.kdbx");
    assert!(watch.has_newer_copy());
    assert!(!watch.has_newer_copy(), "(one change): expected it reported once");
    let reread = account.start_sync().unwrap()();
    account.finish_sync(reread).unwrap();
    assert!(account.state().is_unlocked());
    assert_eq!(account.items().unwrap().len(), 5);

    // Saved under another password: what was read stays, and the reason is said.
    let other = Kdbx4Writer { kdf: WriterKdf::Aes { rounds: 60_000 }, ..Kdbx4Writer::new() };
    scratch.hold_bytes(&written_database(&other, vec![TestEntry::login(7, "new", "u", "p")]));
    assert!(watch.has_newer_copy());
    let reread = account.start_sync().unwrap()();
    match account.finish_sync(reread) {
        Err(SyncError::Unavailable(reason)) => assert!(
            reason.contains("saved under another password or key file"),
            "(reload): expected the changed password named | received: {reason}"
        ),
        other => panic!("(reload): expected it unavailable | received: {other:?}"),
    }
    assert_eq!(account.items().unwrap().len(), 5);

    // A reload that comes back after a lock belongs to no vault.
    scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
    let reread = account.start_sync().unwrap()();
    account.lock();
    assert!(matches!(account.finish_sync(reread), Err(SyncError::Superseded(_))));
    assert!(matches!(account.start_sync(), Err(SyncError::Superseded(_))));
    assert_eq!(account.last_sync(), None);
}

#[test]
fn key_derivation_below_the_minimum_needs_the_setting_and_above_the_maximum_never_opens() {
    let scratch = Scratch::new("kdf-limits");
    // Two rounds of AES-KDF: below what any client writes.
    let weak = Kdbx4Writer::new();
    scratch.hold_bytes(&written_database(&weak, vec![TestEntry::login(7, "one", "u", "p")]));

    let refused = scratch.account().unlock(WRITTEN_PASSWORD).unwrap_err();
    match &refused {
        VaultError::Unavailable(reason) => assert!(
            reason.starts_with("(AES-KDF rounds): expected at least 60000 | received: 2;")
                && reason.contains("accept_weak_kdf = true")
                // The setting is read at start: a reload alone changes nothing.
                && reason.contains("restart the agent")
                // Any vault may be the weak one, not only the one under [vault].
                && !reason.contains("[vault]"),
            "(unlock): expected the shortfall, the setting and no fixed table | received: {reason}"
        ),
        other => panic!("(unlock): expected a refusal | received: {other:?}"),
    }
    let mut accepting = scratch.account_accepting_weak_kdf();
    assert_eq!(
        accepting.unlock(WRITTEN_PASSWORD).unwrap(),
        [VaultWarning::KdfWeak { settings: "AES-KDF with 2 rounds".into() }]
    );

    // A header asking for 2 GiB of Argon2: refused before anything is derived, which the
    // body shows, being nothing a derivation could open, and the setting does not waive.
    let greedy = Kdbx4Writer {
        kdf: WriterKdf::Argon2 {
            variant: chaveiro_kdbx::Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 2 << 30,
            iterations: 2,
            parallelism: 2,
        },
        ..Kdbx4Writer::new()
    };
    let mut file = greedy.header_bytes();
    file.extend([0u8; 96]);
    scratch.hold_bytes(&file);
    let mut accepting = scratch.account_accepting_weak_kdf();
    match accepting.unlock(WRITTEN_PASSWORD).unwrap_err() {
        VaultError::Unavailable(reason) => assert!(
            reason.starts_with("(Argon2id memory): expected 1 to 1024 MiB | received: 2048;"),
            "(unlock): expected the memory refused | received: {reason}"
        ),
        other => panic!("(unlock): expected a refusal | received: {other:?}"),
    }
    assert_eq!(
        KeePassAccount::describe_file(&scratch.database(), true).unwrap_err().split(';').next(),
        Some("(Argon2id memory): expected 1 to 1024 MiB | received: 2048")
    );
}

#[test]
fn a_database_that_comes_back_with_weaker_key_derivation_says_so_once() {
    let scratch = Scratch::new("kdf-weakened");
    scratch.hold_fixture("kdbx4-argon2d-aes.kdbx");
    let mut account = scratch.account();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    account.lock();

    // The same content, now under AES-KDF.
    scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
    let warnings = account.unlock(FIXTURE_PASSWORD).unwrap();
    match warnings.as_slice() {
        [VaultWarning::KdfWeak { settings }, VaultWarning::KdfWeakened { before, now }] => {
            assert_eq!(before, "Argon2d with 2 iterations, 2 MiB and parallelism 2");
            assert!(now.starts_with("AES-KDF with ") && now == settings, "received: {now}");
        }
        other => panic!("(warnings): expected weak and weakened | received: {other:?}"),
    }
    account.lock();
    // What it opened with is what is remembered now: the notice was given.
    let again = account.unlock(FIXTURE_PASSWORD).unwrap();
    assert!(
        matches!(again.as_slice(), [VaultWarning::KdfWeak { .. }]),
        "(warnings at the next unlock): expected only the standing one | received: {again:?}"
    );
}

#[test]
fn stronger_or_equal_settings_are_no_step_down_and_argon2_to_aes_kdf_is() {
    let argon2 = |memory_mib: u64| KdfCost::Argon2 {
        variant: Argon2Variant::D,
        iterations: 2,
        memory_kib: memory_mib * 1024,
        parallelism: 2,
    };
    let aes = KdfCost::AesKdf { rounds: 60_000 };
    let weakened = |now, before| {
        kdf_warnings(now, before)
            .iter()
            .any(|warning| matches!(warning, VaultWarning::KdfWeakened { .. }))
    };
    assert!(!weakened(argon2(64), None));
    assert!(!weakened(argon2(64), Some(argon2(64))));
    assert!(!weakened(argon2(128), Some(argon2(64))));
    assert!(weakened(argon2(32), Some(argon2(64))));
    assert!(weakened(aes, Some(argon2(64))));
    assert!(!weakened(argon2(64), Some(aes)));
    assert!(weakened(KdfCost::AesKdf { rounds: 59_999 }, Some(aes)));
    // 64 MiB is over the recommendation; AES-KDF never is.
    assert_eq!(kdf_warnings(argon2(64), None), []);
    assert_eq!(
        kdf_warnings(aes, None),
        [VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() }]
    );
}

#[test]
fn a_key_file_opens_a_database_alone_or_with_the_password() {
    let scratch = Scratch::new("key-file");
    let with_key_file = |key_file: &str| {
        KeePassAccount::open(
            KeePassLocation { key_file: Some(kdbx_fixture(key_file)), ..scratch.location() },
            &scratch.cache(),
        )
    };

    // The key file alone: an empty answer to the password dialog opens it.
    scratch.hold_fixture("kdbx3-keyfile-v2.kdbx");
    let mut account = with_key_file("fixture-v2.keyx");
    account.unlock("").unwrap();
    account.verify_password("").unwrap();
    assert_eq!(account.verify_password("x"), Err(VaultError::WrongPassword));
    assert_eq!(scratch.account().unlock(""), Err(VaultError::WrongPassword));

    // Both: each alone is the wrong key.
    scratch.hold_fixture("kdbx3-password-and-keyfile.kdbx");
    let mut account = with_key_file("fixture-v2.keyx");
    assert_eq!(account.unlock(""), Err(VaultError::WrongPassword));
    account.unlock(FIXTURE_PASSWORD).unwrap();
    assert_eq!(scratch.account().unlock(FIXTURE_PASSWORD), Err(VaultError::WrongPassword));

    // A key file that is not there is said, not taken for a wrong password.
    let mut missing = with_key_file("no-such.keyx");
    match missing.unlock(FIXTURE_PASSWORD).unwrap_err() {
        VaultError::Unavailable(reason) => {
            assert!(reason.starts_with("(key file "), "received: {reason}");
        }
        other => panic!("(unlock): expected the key file named | received: {other:?}"),
    }
}

/// Regression: the key file was read into a buffer that grew and freed its start unwiped.
#[test]
fn reading_a_key_file_leaves_no_unwiped_copy() {
    let scratch = Scratch::new("key-file-wiped");
    let path = scratch.directory.join("random.key");
    let secret = b"the first bytes of a key file";
    let mut content = secret.to_vec();
    content.resize(20_000, b'.');
    fs::write(&path, &content).unwrap();

    let freed = unwiped_copies_freed(secret, || {
        assert_eq!(read_key_file(&path).unwrap().len(), content.len(), "(key file length)");
    });

    assert_eq!(freed, 0, "(key file): expected no unwiped copy freed | received: {freed}");
}

#[test]
fn a_derived_key_needs_a_password_in_the_key_and_differs_by_label_and_by_database_key() {
    let scratch = Scratch::new("derived-key");
    let label = b"label one";
    let with_key_file = |key_file: &str| {
        KeePassAccount::open(
            KeePassLocation { key_file: Some(kdbx_fixture(key_file)), ..scratch.location() },
            &scratch.cache(),
        )
    };

    // Locked: nothing.
    scratch.hold_fixture("kdbx3-password-and-keyfile.kdbx");
    let mut account = with_key_file("fixture-v2.keyx");
    assert!(account.derived_key(label).is_none(), "(locked database): expected no key");

    // A password and a key file: the password is what no program of the user's has.
    account.unlock(FIXTURE_PASSWORD).unwrap();
    let key = account.derived_key(label).expect("(password and key file): expected a key");
    assert_eq!(
        account.derived_key(label).as_deref(),
        Some(&*key),
        "(same unlock, same label): expected the same key"
    );
    assert_ne!(
        account.derived_key(b"label two").as_deref(),
        Some(&*key),
        "(another label): expected another key"
    );
    account.lock();
    assert!(account.derived_key(label).is_none(), "(locked again): expected no key");

    // The key file alone is a file the user's programs can read.
    scratch.hold_fixture("kdbx3-keyfile-v2.kdbx");
    let mut alone = with_key_file("fixture-v2.keyx");
    alone.unlock("").unwrap();
    assert!(alone.derived_key(label).is_none(), "(key file alone): expected no key");

    // A password alone is a secret, and another database key gives another derived key.
    scratch.hold_fixture("kdbx3-password.kdbx");
    let mut password_only = scratch.account();
    password_only.unlock(FIXTURE_PASSWORD).unwrap();
    let other = password_only.derived_key(label).expect("(password alone): expected a key");
    assert_ne!(*other, *key, "(another composite key): expected another derived key");
}

#[test]
fn a_key_made_from_a_typed_password_is_the_one_the_unlocked_database_derives() {
    let scratch = Scratch::new("derived-key-from-password");
    let label = b"label one";
    scratch.hold_fixture("kdbx3-password.kdbx");
    let mut account = scratch.account();

    // Locked or unlocked, the typed password makes the same key, and only the right one.
    let locked = account.derived_key_for_password(FIXTURE_PASSWORD, label).unwrap();
    account.unlock(FIXTURE_PASSWORD).unwrap();
    let held = account.derived_key(label).expect("(password alone): expected a key");
    assert_eq!(*locked, *held, "(locked): expected the key the unlocked database holds");
    let unlocked = account.derived_key_for_password(FIXTURE_PASSWORD, label).unwrap();
    assert_eq!(*unlocked, *held, "(unlocked): expected the key the database holds");
    let wrong = account.derived_key_for_password("not the password", label).unwrap();
    assert_ne!(*wrong, *held, "(wrong password): expected another key");
    assert_ne!(
        *account.derived_key_for_password(FIXTURE_PASSWORD, b"label two").unwrap(),
        *held,
        "(another label): expected another key"
    );
    assert!(
        matches!(account.derived_key_for_password("", label), Err(VaultError::WrongPassword)),
        "(empty password): expected it to be no password"
    );
}

#[test]
fn a_type_marker_on_a_key_entry_is_an_unknown_setting_that_makes_the_policy_strict() {
    let scratch = Scratch::new("policy-type-marker");
    let mut writer = Kdbx4Writer::new();
    let plain = ssh_fixture("id_ed25519_plain");
    let entries = ["card", "boat"]
        .into_iter()
        .zip(1u8..)
        .map(|(marker, uuid_byte)| {
            ssh_entry(
                &mut writer,
                uuid_byte,
                marker,
                "",
                &plain,
                vec![field("chaveiro.gate", "none", false), field("chaveiro.type", marker, false)],
            )
        })
        .collect();
    scratch.hold_bytes(&written_database(&writer, entries));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let keys = account.ssh_keys();
    for marker in ["card", "boat"] {
        let gate = keys
            .iter()
            .find(|key| key.name == marker)
            .and_then(|key| key.policy.as_ref())
            .map(|policy| policy.gate);
        assert_eq!(
            gate,
            Some(Gate::Master),
            "(key entry marked chaveiro.type={marker}): expected the strict gate master | \
             received: {gate:?}"
        );
    }
}

#[test]
fn an_entry_carries_the_policy_and_the_certificate_of_its_key_in_chaveiro_strings() {
    let scratch = Scratch::new("policy");
    let mut writer = Kdbx4Writer::new();
    let plain = ssh_fixture("id_ed25519_plain");
    let encrypted = ssh_fixture("id_ed25519");
    let entries = vec![
        ssh_entry(
            &mut writer,
            1,
            "strict",
            "",
            &plain,
            vec![
                field("chaveiro.gate", "master", false),
                field("chaveiro.certificate", " ssh-ed25519-cert-v01@openssh.com AAAA ", false),
                field("chaveiro.gaet", "none", false),
            ],
        ),
        ssh_entry(&mut writer, 2, "with passphrase", KEY_PASSPHRASE, &encrypted, Vec::new()),
        ssh_entry(&mut writer, 3, "wrong passphrase", "not it", &encrypted, Vec::new()),
    ];
    scratch.hold_bytes(&written_database(&writer, entries));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let keys = account.ssh_keys();
    let key = |name: &str| keys.iter().find(|key| key.name == name).unwrap();
    assert_eq!(key("strict").policy.as_ref().map(|policy| policy.gate), Some(Gate::Master));
    assert_eq!(
        account.ssh_key_certificates(),
        BTreeMap::from([(
            key("strict").id.clone(),
            "ssh-ed25519-cert-v01@openssh.com AAAA".into()
        )])
    );
    // The misspelled setting is said where the daemon logs, and changes nothing.
    let notes = account.unlocked.as_ref().unwrap().entries.notes();
    assert!(
        notes.iter().any(|note| note.starts_with("(entry \"strict\"): ") && note.contains("gaet")),
        "(notes): expected the unknown setting named | received: {notes:?}"
    );

    let opened = account.ssh_private_key(&key("with passphrase").id).unwrap();
    let listed = blob_of(key("with passphrase").public_key.as_deref().unwrap());
    private_key_from_openssh_text(std::str::from_utf8(opened.expose()).unwrap(), &listed).unwrap();
    // The key is listed either way: its public half needs no passphrase.
    match account.ssh_private_key(&key("wrong passphrase").id).unwrap_err() {
        VaultError::Unavailable(reason) => assert_eq!(
            reason,
            "(entry \"wrong passphrase\"): expected the entry's password to be the passphrase \
             of its key | received: a password that does not open the key"
        ),
        other => panic!("(private key): expected it unavailable | received: {other:?}"),
    }
}

#[test]
fn a_key_that_cannot_be_served_is_listed_with_the_reason() {
    let scratch = Scratch::new("key-problems");
    let mut writer = Kdbx4Writer::new();
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n";
    let old_format = ssh_entry(&mut writer, 1, "old format", "", pem, Vec::new());
    let mut in_a_file = TestEntry::login(2, "in a file", "", "");
    writer.binaries.push(keeagent_settings(
        true,
        "<SelectedType>file</SelectedType><FileName>C:\\keys\\id_rsa</FileName>",
    ));
    in_a_file.attachments = vec![("KeeAgent.settings".to_owned(), writer.binaries.len() - 1)];
    let mut not_attached = TestEntry::login(3, "not attached", "", "");
    writer.binaries.push(keeagent_settings(true, &in_attachment("gone")));
    not_attached.attachments = vec![("KeeAgent.settings".to_owned(), writer.binaries.len() - 1)];
    // The client's box is unticked: the entry stores a key and is not an agent key.
    let mut not_allowed = TestEntry::login(4, "not allowed", "user", "pw");
    writer.binaries.push(ssh_fixture("id_ed25519_plain").into_bytes());
    writer.binaries.push(keeagent_settings(false, &in_attachment("id_key")));
    not_allowed.attachments = vec![
        ("id_key".to_owned(), writer.binaries.len() - 2),
        ("KeeAgent.settings".to_owned(), writer.binaries.len() - 1),
    ];
    scratch.hold_bytes(&written_database(
        &writer,
        vec![old_format, in_a_file, not_attached, not_allowed],
    ));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let keys = account.ssh_keys();
    let mut names: Vec<&str> = keys.iter().map(|key| key.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["in a file", "not attached", "old format"]);
    assert!(keys.iter().all(|key| key.public_key.is_none()));
    let problems = account.ssh_key_problems();
    let problem = |name: &str| {
        let id = &keys.iter().find(|key| key.name == name).unwrap().id;
        problems.get(id).map(String::as_str).unwrap_or_default()
    };
    assert_eq!(
        problem("old format"),
        "(attachment \"id_key\"): expected an OpenSSH private key (BEGIN OPENSSH PRIVATE KEY) | \
         received: a PEM key in an older format; rewrite the file with `ssh-keygen -p -f <file>`"
    );
    assert!(
        problem("in a file").contains("outside the database; attach the key to the entry"),
        "received: {}",
        problem("in a file")
    );
    assert_eq!(
        problem("not attached"),
        "(KeeAgent settings): expected an attachment named \"gone\" | received: none"
    );
    // A locked vault lists none of them: there is no public half to remember.
    let items = account.items().unwrap();
    assert_eq!(item_named(&items, "not allowed").item_type, ItemType::Login);
    assert_eq!(item_named(&items, "old format").item_type, ItemType::SshKey);
    account.lock();
    assert_eq!(account.ssh_keys(), []);
}

#[test]
fn every_totp_layout_gives_a_code_and_an_entry_with_nothing_to_log_in_with_is_a_note() {
    let scratch = Scratch::new("totp-layouts");
    let seed = "JBSWY3DPEHPK3PXP";
    let entry = |uuid_byte: u8, title: &str, fields: Vec<TestField>| {
        let mut entry = TestEntry::login(uuid_byte, title, "", "");
        entry.fields.extend(fields);
        entry
    };
    let entries = vec![
        entry(
            1,
            "uri",
            vec![field("otp", &format!("otpauth://totp/x?secret={seed}&digits=8"), true)],
        ),
        entry(
            2,
            "keepass2",
            vec![
                field("TimeOtp-Secret-Base32", seed, true),
                field("TimeOtp-Length", "8", false),
                field("TimeOtp-Algorithm", "HMAC-SHA-256", false),
            ],
        ),
        entry(
            3,
            "plugin",
            vec![field("TOTP Seed", seed, true), field("TOTP Settings", "60;7", false)],
        ),
        entry(4, "hex seed", vec![field("TimeOtp-Secret-Hex", "48656c6c6f", true)]),
        entry(10, "odd hex seed", vec![field("TimeOtp-Secret-Hex", "48656c6c6", true)]),
        entry(
            5,
            "steam",
            vec![field("TOTP Seed", seed, true), field("TOTP Settings", "30;S", false)],
        ),
        entry(
            8,
            "settings",
            vec![field("TOTP Seed", seed, true), field("TOTP Settings", "30;steam", false)],
        ),
        entry(
            9,
            "uri steam",
            vec![field(
                "otp",
                &format!("otpauth://totp/x?secret={seed}&digits=5&encoder=steam"),
                true,
            )],
        ),
        entry(
            6,
            "note",
            vec![field("Notes", "remember the milk", false), field("KP2A_URL_1", "", false)],
        ),
        entry(7, "more addresses", vec![field("KP2A_URL_1", "https://second.example", false)]),
    ];
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), entries));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();
    let items = account.items().unwrap();

    for (name, digits) in [
        ("uri", 8),
        ("keepass2", 8),
        ("plugin", 7),
        ("steam", 5),
        ("uri steam", 5),
        ("hex seed", 6),
    ] {
        let item = item_named(&items, name);
        assert_eq!(item.item_type, ItemType::Login, "{name}");
        assert_eq!(item.custom_fields, [], "(custom fields of {name}): expected no seed");
        let code = revealed(&account, item, SecretField::Totp).unwrap();
        assert_eq!(code.len(), digits, "(code of {name}): received {code}");
    }
    for (name, expected) in [
        ("odd hex seed", "expected an even number of hex digits | received: 9 characters"),
        ("settings", "expected period;digits, such as 30;6 | received: 30;steam"),
    ] {
        let item = item_named(&items, name);
        match account.reveal(&item.id, SecretField::Totp, 0).unwrap_err() {
            VaultError::Unavailable(reason) => {
                assert!(reason.contains(expected), "({name}): received {reason}");
            }
            other => panic!("({name}): expected it unavailable | received: {other:?}"),
        }
    }
    let note = item_named(&items, "note");
    assert_eq!(note.item_type, ItemType::SecureNote);
    assert_eq!(note.stored_secrets, [SecretField::Notes]);
    assert_eq!(item_named(&items, "more addresses").uris, ["https://second.example"]);
}

#[test]
fn a_database_is_described_by_its_header_alone() {
    assert_eq!(
        KeePassAccount::describe_file(&kdbx_fixture("kdbx4-argon2d-aes.kdbx"), false).unwrap(),
        "KDBX 4.0 with Argon2d with 2 iterations, 2 MiB and parallelism 2, weaker than recommended"
    );
    let version_3 =
        KeePassAccount::describe_file(&kdbx_fixture("kdbx3-password.kdbx"), false).unwrap();
    assert!(version_3.starts_with("KDBX 3.1 with AES-KDF with "), "received: {version_3}");
    let not_a_database =
        KeePassAccount::describe_file(&kdbx_fixture("fixture-other.key"), false).unwrap_err();
    assert!(
        not_a_database.contains("; in the database "),
        "(description): expected the file named | received: {not_a_database}"
    );
    let missing = KeePassAccount::describe_file(Path::new("/no/such/file.kdbx"), false);
    assert!(missing.unwrap_err().starts_with("(database /no/such/file.kdbx): expected a file"));
}

mod totp;
mod write;

mod folders;

mod history;

mod trash;

mod settings;

pub(crate) mod rekey;

mod sealed;

mod measure;

mod touch_id;

mod quick_unlock {
    use std::sync::{Arc, Mutex};

    use chaveiro_vault::account::{
        FakeQuickUnlockProvider, MemoryTokenStore, ProviderContext, ProviderError,
        QuickUnlockLimits, QuickUnlockStatus,
    };

    use super::*;
    use crate::test_support::freed_memory::following_live_blocks;
    use crate::vault::quick_unlocking::tests::{WatchingProvider, typed};
    use crate::vault::{QuickUnlockFailure, VaultQuickUnlocking};

    const LIMITS: QuickUnlockLimits =
        QuickUnlockLimits { max_age_seconds: 3600, max_unlocks: None };

    /// A database with quick unlock, the store its envelope is in, the system credential
    /// and the ids of the credentials the account asked to have deleted.
    struct QuickScratch {
        scratch: Scratch,
        tokens: &'static MemoryTokenStore,
        provider: FakeQuickUnlockProvider,
        forgotten: Arc<Mutex<Vec<String>>>,
    }

    impl QuickScratch {
        fn new(label: &str) -> Self {
            let scratch = Scratch::new(label);
            scratch.hold_fixture("kdbx4-aes-kdf-aes.kdbx");
            Self {
                scratch,
                // Outlives the accounts of the test, which each box a reference to it.
                tokens: Box::leak(Box::new(MemoryTokenStore::new())),
                provider: FakeQuickUnlockProvider::new(),
                forgotten: Arc::default(),
            }
        }

        /// The account as the daemon opens it, over the same store each time.
        fn account(&self) -> KeePassAccount {
            self.account_over(self.scratch.account())
        }

        /// `account` with quick unlock, over the same store each time.
        fn account_over(&self, account: KeePassAccount) -> KeePassAccount {
            let forgotten = Arc::clone(&self.forgotten);
            account.with_quick_unlock(
                Box::new(self.tokens),
                Arc::new(move |id: &str| forgotten.lock().unwrap().push(id.to_owned())),
            )
        }

        fn enable(
            &self,
            account: &mut KeePassAccount,
            password: &str,
        ) -> Result<(), QuickUnlockFailure> {
            let enrolment = account.start_enable_quick_unlock()?;
            let enrolled =
                (enrolment.enrol)(typed(password), &self.provider, &ProviderContext::default())?;
            account.finish_enable_quick_unlock(enrolled)
        }

        fn quick_unlock(
            &self,
            account: &mut KeePassAccount,
            limits: &QuickUnlockLimits,
        ) -> Result<Vec<VaultWarning>, QuickUnlockFailure> {
            let prompt = account.start_quick_unlock(limits)?;
            let answer = (prompt.derive)(&self.provider, &ProviderContext::default());
            account.finish_quick_unlock(answer)
        }

        fn enrolled(&self, account: &KeePassAccount) -> bool {
            matches!(account.quick_unlock_status(&LIMITS), Ok(QuickUnlockStatus::Enrolled { .. }))
        }
    }

    /// Regression: the password and the key proved with it were held in the clear while the
    /// system prompt was open.
    #[test]
    fn an_enrolment_holds_no_password_or_database_key_while_the_system_prompt_is_open() {
        let quick = QuickScratch::new("quick-held");
        let mut account = quick.account();
        let key = CompositeKey::new(Some(FIXTURE_PASSWORD), None).unwrap();
        for (what, secret) in
            [("key", key.expose_digest().to_vec()), ("password", FIXTURE_PASSWORD.into())]
        {
            let provider = WatchingProvider::looking_for(secret);
            let enrolment = account.start_enable_quick_unlock().unwrap();

            let enrolled = following_live_blocks(|| {
                let password = typed(FIXTURE_PASSWORD);
                (enrolment.enrol)(password, &provider, &ProviderContext::default())
            });

            assert!(enrolled.is_ok(), "(enrolment): received: {:?}", enrolled.err());
            let copies: Vec<usize> =
                provider.seen().into_iter().map(|(copies, _)| copies).collect();
            assert_eq!(
                copies,
                [0],
                "(copies of the {what} held as the prompt opens): expected none"
            );
        }
    }

    #[test]
    fn a_database_offers_quick_unlock_only_when_it_has_somewhere_to_keep_the_envelope() {
        let quick = QuickScratch::new("quick-capability");
        assert!(quick.scratch.account().quick_unlock_capability().is_none());
        let mut account = quick.account();
        assert!(account.quick_unlock_capability().is_some());
        assert_eq!(account.quick_unlock_status(&LIMITS), Ok(QuickUnlockStatus::NotEnrolled));
        assert_eq!(quick.quick_unlock(&mut account, &LIMITS), Err(QuickUnlockFailure::NotEnrolled));
        // Named after the path alone: the same id across runs, and none without a file.
        let id = account.quick_unlock_credential_id().unwrap();
        assert_eq!(quick.account().quick_unlock_credential_id(), Some(id));
        fs::remove_file(quick.scratch.database()).unwrap();
        assert_eq!(account.quick_unlock_credential_id(), None);
        assert!(matches!(
            account.start_enable_quick_unlock(),
            Err(QuickUnlockFailure::Unavailable(_))
        ));
    }

    #[test]
    fn the_system_credential_unlocks_a_database_whose_password_was_proved() {
        let quick = QuickScratch::new("quick-unlock");
        let mut account = quick.account();

        // The password is proved against the file before anything is sealed.
        assert_eq!(quick.enable(&mut account, "not it"), Err(QuickUnlockFailure::WrongPassword));
        assert_eq!(quick.provider.enrols(), 0, "(wrong password): expected no credential made");
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();
        assert!(quick.enrolled(&account));
        assert!(matches!(account.state(), VaultState::Locked { .. }));

        let warnings = quick.quick_unlock(&mut account, &LIMITS).unwrap();
        assert!(matches!(warnings.as_slice(), [VaultWarning::KdfWeak { .. }]));
        assert_eq!(account.items().unwrap().len(), 5);
        account.verify_password(FIXTURE_PASSWORD).unwrap();
        // Unlocked: there is nothing for a prompt to open.
        assert!(matches!(
            account.start_quick_unlock(&LIMITS),
            Err(QuickUnlockFailure::Unavailable(_))
        ));

        // After a restart of the daemon, and after the client saved the file again with
        // new seeds: what is sealed is the key of the password, not of one save.
        account.lock();
        quick.scratch.hold_fixture("kdbx4-aes-kdf-aes-resaved.kdbx");
        let mut restarted = quick.account();
        quick.quick_unlock(&mut restarted, &LIMITS).unwrap();
        assert_eq!(restarted.ssh_keys().len(), 2);
        assert_eq!(*quick.forgotten.lock().unwrap(), [] as [String; 0]);
    }

    #[test]
    fn a_quick_unlock_whose_keys_do_not_seal_uses_up_none_of_its_unlocks() {
        let quick = QuickScratch::new("quick-unsealed");
        let sealer = FailingSealer::leaked();
        let mut account = quick.account_over(quick.scratch.account().with_memory_sealer(sealer));
        let once = QuickUnlockLimits { max_unlocks: Some(1), ..LIMITS };
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();

        sealer.refuse_sessions(true);
        let refused = quick.quick_unlock(&mut account, &once);
        assert!(
            matches!(&refused, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains(FAILING_SEALER)),
            "(quick unlock with a sealer that fails): expected the sealer's error | received: \
             {refused:?}"
        );
        assert!(matches!(account.state(), VaultState::Locked { .. }));

        // The one unlock allowed is still there.
        sealer.refuse_sessions(false);
        quick.quick_unlock(&mut account, &once).unwrap_or_else(|failure| {
            panic!("(quick unlock after one that did not seal): expected it to open | {failure:?}")
        });
        assert!(account.state().is_unlocked());
    }

    #[test]
    fn the_system_credential_still_unlocks_the_database_after_chaveiro_saved_it() {
        let quick = QuickScratch::new("quick-after-save");
        let mut account = quick.account();
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();
        quick.quick_unlock(&mut account, &LIMITS).unwrap();

        // A save draws new seeds; what quick unlock sealed is the composite key, which they
        // do not touch.
        let before = fs::read(quick.scratch.database()).unwrap();
        write::run_ok(
            &mut account,
            crate::vault::VaultWrite::CreateLogin(&write::a_login("added after enrolling")),
        );
        assert_ne!(fs::read(quick.scratch.database()).unwrap(), before);
        account.lock();

        let mut restarted = quick.account();
        quick.quick_unlock(&mut restarted, &LIMITS).unwrap();
        let items = restarted.items().unwrap();
        assert_eq!(items.len(), 6, "(entries after a save and a quick unlock)");
        assert!(items.iter().any(|item| item.name == "added after enrolling"));
        assert!(quick.enrolled(&restarted));
        assert_eq!(*quick.forgotten.lock().unwrap(), [] as [String; 0]);
        // And the password still opens it, which the envelope's own proof of it relies on.
        restarted.lock();
        restarted.unlock(FIXTURE_PASSWORD).unwrap();
    }

    #[test]
    fn a_quick_unlock_derives_a_key_only_when_the_database_key_holds_a_password() {
        // A key made of nothing secret is a digest anyone who reads the file works out: a
        // secret derived from it would be one a program of the user's can compute.
        let empty_password = |scratch: &Scratch| {
            scratch.hold_bytes(&written_database_under(&Kdbx4Writer::new(), "", Vec::new()));
            (scratch.account_accepting_weak_kdf(), "")
        };
        let key_file_alone = |scratch: &Scratch| {
            scratch.hold_fixture("kdbx3-keyfile-v2.kdbx");
            (account_with_key_file(scratch), "")
        };
        let password_and_key_file = |scratch: &Scratch| {
            scratch.hold_fixture("kdbx3-password-and-keyfile.kdbx");
            (account_with_key_file(scratch), FIXTURE_PASSWORD)
        };
        let password_alone = |scratch: &Scratch| {
            scratch.hold_fixture("kdbx3-password.kdbx");
            (scratch.account(), FIXTURE_PASSWORD)
        };

        assert!(
            !derived_after_quick_unlock("quick-derive-empty", empty_password),
            "(an empty password and no key file, after a quick unlock): expected no derived key"
        );
        assert!(
            !derived_after_quick_unlock("quick-derive-key-file", key_file_alone),
            "(a key file alone, after a quick unlock): expected no derived key"
        );
        assert!(
            derived_after_quick_unlock("quick-derive-both", password_and_key_file),
            "(a password and a key file, after a quick unlock): expected a derived key"
        );
        assert!(
            derived_after_quick_unlock("quick-derive-password", password_alone),
            "(a password alone, after a quick unlock): expected a derived key"
        );
    }

    fn account_with_key_file(scratch: &Scratch) -> KeePassAccount {
        KeePassAccount::open(
            KeePassLocation {
                key_file: Some(kdbx_fixture("fixture-v2.keyx")),
                ..scratch.location()
            },
            &scratch.cache(),
        )
    }

    /// Turns quick unlock on for the account `prepare` makes, with the password it names,
    /// unlocks with it, and says whether the account then offers a derived key.
    fn derived_after_quick_unlock(
        label: &str,
        prepare: impl FnOnce(&Scratch) -> (KeePassAccount, &'static str),
    ) -> bool {
        let quick = QuickScratch::new(label);
        let (account, password) = prepare(&quick.scratch);
        let mut account = quick.account_over(account);
        quick.enable(&mut account, password).unwrap();
        quick.quick_unlock(&mut account, &LIMITS).unwrap();
        account.derived_key(b"label").is_some()
    }

    #[test]
    fn a_prompt_that_is_cancelled_or_outlived_keeps_the_envelope_and_unlocks_nothing() {
        let quick = QuickScratch::new("quick-kept");
        let mut account = quick.account();
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();

        quick.provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(quick.quick_unlock(&mut account, &LIMITS), Err(QuickUnlockFailure::Cancelled));
        quick.provider.set_unavailable("no PIN set up");
        assert!(matches!(
            quick.quick_unlock(&mut account, &LIMITS),
            Err(QuickUnlockFailure::Unavailable(_))
        ));
        quick.provider.set_available();

        // The password was typed while the system prompt was open.
        let prompt = account.start_quick_unlock(&LIMITS).unwrap();
        let answer = (prompt.derive)(&quick.provider, &ProviderContext::default());
        account.unlock(FIXTURE_PASSWORD).unwrap();
        assert!(matches!(
            account.finish_quick_unlock(answer),
            Err(QuickUnlockFailure::Superseded(_))
        ));
        account.lock();

        // The file cannot be read for now: the envelope is as good as it was.
        let held = fs::read(quick.scratch.database()).unwrap();
        let prompt = account.start_quick_unlock(&LIMITS).unwrap();
        fs::remove_file(quick.scratch.database()).unwrap();
        let answer = (prompt.derive)(&quick.provider, &ProviderContext::default());
        fs::write(quick.scratch.database(), held).unwrap();
        assert!(matches!(
            account.finish_quick_unlock(answer),
            Err(QuickUnlockFailure::Unavailable(_))
        ));

        assert!(quick.enrolled(&account));
        assert_eq!(*quick.forgotten.lock().unwrap(), [] as [String; 0]);
        quick.quick_unlock(&mut account, &LIMITS).unwrap();
    }

    #[test]
    fn an_envelope_that_cannot_open_the_database_again_is_deleted_with_its_credential() {
        let quick = QuickScratch::new("quick-dropped");
        let mut account = quick.account();
        let id = account.quick_unlock_credential_id().unwrap();
        let dropped = |account: &KeePassAccount, what: &str| {
            assert_eq!(
                account.quick_unlock_status(&LIMITS),
                Ok(QuickUnlockStatus::NotEnrolled),
                "({what}): expected the envelope deleted"
            );
            let forgotten = std::mem::take(&mut *quick.forgotten.lock().unwrap());
            assert_eq!(
                forgotten,
                std::slice::from_ref(&id),
                "({what}): expected its credential deleted"
            );
        };

        // The database was saved under another password.
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();
        let other = Kdbx4Writer { kdf: WriterKdf::Aes { rounds: 60_000 }, ..Kdbx4Writer::new() };
        quick
            .scratch
            .hold_bytes(&written_database(&other, vec![TestEntry::login(7, "n", "u", "p")]));
        match quick.quick_unlock(&mut account, &LIMITS) {
            Err(QuickUnlockFailure::Invalidated(reason)) => assert!(
                reason
                    .contains("no longer opens with the password quick unlock was turned on with"),
                "received: {reason}"
            ),
            other => panic!("(quick unlock): expected it invalidated | received: {other:?}"),
        }
        dropped(&account, "another password");
        assert!(matches!(account.state(), VaultState::Locked { .. }));

        // Windows Hello was reset.
        quick.enable(&mut account, WRITTEN_PASSWORD).unwrap();
        quick.provider.lose_credential();
        assert!(matches!(
            quick.quick_unlock(&mut account, &LIMITS),
            Err(QuickUnlockFailure::Invalidated(_))
        ));
        dropped(&account, "credential gone");

        // One unlock allowed, and it was used.
        let once = QuickUnlockLimits { max_unlocks: Some(1), ..LIMITS };
        quick.enable(&mut account, WRITTEN_PASSWORD).unwrap();
        quick.quick_unlock(&mut account, &once).unwrap();
        account.lock();
        assert!(matches!(
            quick.quick_unlock(&mut account, &once),
            Err(QuickUnlockFailure::Invalidated(_))
        ));
        dropped(&account, "count used up");
        // Turned on again, it counts from nothing.
        quick.enable(&mut account, WRITTEN_PASSWORD).unwrap();
        quick.quick_unlock(&mut account, &once).unwrap();
        account.lock();

        // An envelope of the same store made for another database opens nothing here.
        let elsewhere = QuickScratch { scratch: Scratch::new("quick-elsewhere"), ..quick };
        elsewhere.scratch.hold_bytes(&fs::read(&account.location.database).unwrap());
        let mut moved = elsewhere.account();
        assert!(matches!(
            elsewhere.quick_unlock(&mut moved, &LIMITS),
            Err(QuickUnlockFailure::Invalidated(_))
        ));
        assert!(matches!(moved.state(), VaultState::Locked { .. }));
    }

    #[test]
    fn turning_quick_unlock_off_deletes_the_envelope_and_discards_what_is_on_its_way() {
        let quick = QuickScratch::new("quick-off");
        let mut account = quick.account();
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();

        let prompt = account.start_quick_unlock(&LIMITS).unwrap();
        let answer = (prompt.derive)(&quick.provider, &ProviderContext::default());
        let enrolment = account.start_enable_quick_unlock().unwrap();
        let enrolled = (enrolment.enrol)(
            typed(FIXTURE_PASSWORD),
            &quick.provider,
            &ProviderContext::default(),
        )
        .unwrap();
        account.disable_quick_unlock(&quick.provider).unwrap();

        assert_eq!(account.quick_unlock_status(&LIMITS), Ok(QuickUnlockStatus::NotEnrolled));
        assert_eq!(quick.tokens.names(), [] as [String; 0]);
        assert!(matches!(
            account.finish_quick_unlock(answer),
            Err(QuickUnlockFailure::Superseded(_))
        ));
        assert!(matches!(
            account.finish_enable_quick_unlock(enrolled),
            Err(QuickUnlockFailure::Superseded(_))
        ));
        assert!(matches!(account.state(), VaultState::Locked { .. }));
        assert_eq!(account.quick_unlock_status(&LIMITS), Ok(QuickUnlockStatus::NotEnrolled));
    }

    #[test]
    fn a_new_master_key_turns_quick_unlock_off_and_deletes_its_credential() {
        use crate::vault::{KeyFileChange, MasterKeyChange, VaultKeyChanging};

        let quick = QuickScratch::new("quick-rekey");
        let mut account = quick.account();
        quick.enable(&mut account, FIXTURE_PASSWORD).unwrap();
        account.unlock(FIXTURE_PASSWORD).unwrap();
        let credential = account.quick_unlock_credential_id().unwrap();

        let send = account
            .start_key_change(&MasterKeyChange {
                current_password: FIXTURE_PASSWORD,
                new_password: Some("brand new"),
                key_file: KeyFileChange::Keep,
            })
            .unwrap();
        let changed = account.finish_key_change(send()).unwrap();

        assert!(!changed.locked, "(change): expected the vault still unlocked");
        assert_eq!(
            account.quick_unlock_status(&LIMITS),
            Ok(QuickUnlockStatus::NotEnrolled),
            "(after the change): the envelope of the old key is gone"
        );
        assert_eq!(quick.tokens.names(), [] as [String; 0], "(store): expected no envelope");
        assert_eq!(
            *quick.forgotten.lock().unwrap(),
            [credential],
            "(system credential): expected the one of the old key deleted"
        );
        // Turned on again, it seals the new key.
        account.lock();
        quick.enable(&mut account, "brand new").unwrap();
        quick.quick_unlock(&mut account, &LIMITS).unwrap();
    }
}

#[test]
fn keys_are_the_same_only_when_every_byte_is() {
    let key = [7u8; 32];
    assert!(same_key_bytes(&key, &[7u8; 32]));
    for byte in 0..key.len() {
        let mut other = key;
        other[byte] ^= 1;
        assert!(!same_key_bytes(&key, &other), "(byte {byte}): expected the keys to differ");
    }
}

#[test]
fn an_entrys_files_are_listed_and_read_but_never_its_key() {
    let scratch = Scratch::new("attachment-files");
    let mut writer = Kdbx4Writer::new();
    let key_text = "not a key, so the entry's files are all plain ones";
    let plain = ssh_fixture("id_ed25519_plain");
    let mut with_key = ssh_entry(&mut writer, 1, "with key", "", &plain, Vec::new());
    with_key.attachments.push(("codes.txt".to_owned(), writer.binaries.len()));
    writer.binaries.push(key_text.as_bytes().to_vec());
    scratch.hold_bytes(&written_database(&writer, vec![with_key]));
    let mut account = scratch.account_accepting_weak_kdf();
    account.unlock(WRITTEN_PASSWORD).unwrap();

    let items = account.items().unwrap();
    let item = item_named(&items, "with key");
    let names: Vec<&str> = item.attachments.iter().map(|file| file.name.as_str()).collect();
    assert_eq!(names, ["codes.txt"]);
    assert_eq!(item.attachments[0].size, Some(key_text.len() as u64));

    let fetch = account.start_attachment(&item.id, "codes.txt").unwrap();
    let content = account.finish_attachment(fetch()).unwrap();
    assert_eq!(content.as_slice(), key_text.as_bytes());

    for key_file in ["id_key", "KeeAgent.settings"] {
        let fetch = account.start_attachment(&item.id, key_file).unwrap();
        let error = account.finish_attachment(fetch()).unwrap_err().to_string();
        assert!(error.contains("received: none"), "({key_file}): received: {error}");
    }
}
