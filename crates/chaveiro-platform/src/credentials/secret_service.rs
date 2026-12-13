// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux: secrets as items of the user's default Secret Service collection
//! (`org.freedesktop.secrets` on the session bus), the store GNOME Keyring, KWallet and
//! KeePassXC offer and Seahorse shows.
//!
//! The logic here talks to the service through [`SecretServiceCalls`], one method per
//! D-Bus call it needs, so tests run it against a fake provider. The real calls, over
//! `zbus`, are in the `bus` module.
//!
//! Each credential is one item. Its attributes name chaveiro and the entry (see
//! [`attributes_of`]), which is all a lookup uses; its label (`chaveiro: api-key`) is for
//! the person who finds it in a keyring manager.
//!
//! This store never asks the provider to prompt. A collection that is locked is unlocked
//! with `Unlock` when the provider does that on its own; one that needs a prompt (the
//! keyring's password) is not usable, and [`SecretServiceStore::open`] says so, so the
//! caller keeps the files. The daemon has no window to show a provider's prompt in, and a
//! prompt nobody answers would hold a vault request until the call timed out.

use std::collections::BTreeMap;
use std::io;

use chaveiro_core::secret::SecretBytes;

use super::migrating::MigrationTarget;
use super::{
    CredentialStore, LEGACY_NAMESPACE, MAX_SECRET_LENGTH, validate_name, validate_secret_length,
};

#[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
pub(super) mod bus;
// Tests against a real provider, on a bus of their own.
#[cfg(all(test, unix, not(target_vendor = "apple"), not(target_os = "android")))]
mod private_keyring;

/// The `xdg:schema` attribute of every item: what libsecret clients call the item's
/// schema, and what a keyring manager can group them by.
pub(super) const SCHEMA: &str = "io.github.chaveiro_rs.chaveiro.Credential";

/// The `application` attribute of every item.
pub(super) const APPLICATION: &str = "chaveiro";

/// The attributes an item is found by.
pub(super) type Attributes = BTreeMap<String, String>;

/// What asking the provider to unlock an object came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unlocking {
    /// It is unlocked now.
    Unlocked,
    /// The provider would unlock it only after a prompt, which was not shown.
    NeedsPrompt,
}

/// What asking the provider to create an item came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Creation {
    /// The item exists, at this object path.
    Created(String),
    /// The provider would create it only after a prompt, which was not shown.
    NeedsPrompt,
}

/// What asking the provider to delete an item came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Deletion {
    /// The item is gone.
    Deleted,
    /// The provider would delete it only after a prompt, which was not shown.
    NeedsPrompt,
}

/// An item to create.
#[derive(Debug)]
pub(super) struct NewItem<'a> {
    pub(super) label: &'a str,
    pub(super) attributes: &'a Attributes,
    pub(super) secret: &'a [u8],
    /// The MIME type the secret is stored with.
    pub(super) content_type: &'a str,
    /// Replace an item with the same attributes, as the `replace` argument of
    /// `CreateItem` says.
    pub(super) replace: bool,
}

/// The calls the store makes to a Secret Service provider, as D-Bus objects are named: a
/// `String` is an object path. Every method is one round trip, or a few.
///
/// The `bus` module implements them over the session bus; the tests implement them in
/// memory. None of them may show a prompt.
pub(super) trait SecretServiceCalls: Send + Sync {
    /// The collection the `default` alias points to, or `None` when it points to none.
    fn default_collection(&self) -> io::Result<Option<String>>;

    /// The collection's `Label`, which a keyring manager shows.
    fn collection_label(&self, collection: &str) -> io::Result<String>;

    /// The collection's `Locked` property.
    fn is_locked(&self, collection: &str) -> io::Result<bool>;

    /// `Service.Unlock` of `collection`, without running the prompt it may return.
    fn unlock(&self, collection: &str) -> io::Result<Unlocking>;

    /// `Collection.SearchItems`: the items whose attributes include all of `attributes`.
    fn find_items(&self, collection: &str, attributes: &Attributes) -> io::Result<Vec<String>>;

    /// `Item.GetSecret`: the item's secret.
    fn read_secret(&self, item: &str) -> io::Result<Vec<u8>>;

    /// `Collection.CreateItem`.
    fn create_item(&self, collection: &str, item: &NewItem<'_>) -> io::Result<Creation>;

    /// `Item.Delete`.
    fn delete_item(&self, item: &str) -> io::Result<Deletion>;
}

/// The attributes of the item that holds credential `name` of `namespace` (see
/// [`namespace`](super::namespace)): the schema and the application, which mark it as
/// chaveiro's, and the two that tell it from the other items.
pub(super) fn attributes_of(namespace: &str, name: &str) -> Attributes {
    [("xdg:schema", SCHEMA), ("application", APPLICATION), ("namespace", namespace), ("name", name)]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// What a keyring manager shows for credential `name` of `namespace`: `chaveiro: api-key`,
/// and for an instance that moved its directories `chaveiro (chaveiro-0123456789abcdef):
/// api-key`.
pub(super) fn label_of(namespace: &str, name: &str) -> String {
    if namespace == LEGACY_NAMESPACE {
        format!("{APPLICATION}: {name}")
    } else {
        format!("{APPLICATION} ({namespace}): {name}")
    }
}

/// The MIME type a secret is stored with: text when it is UTF-8, which a keyring manager
/// then shows as a password, and bytes otherwise.
pub(super) fn content_type_of(secret: &[u8]) -> &'static str {
    if std::str::from_utf8(secret).is_ok() {
        "text/plain; charset=utf8"
    } else {
        "application/octet-stream"
    }
}

/// Secrets as items of one Secret Service collection.
#[derive(Debug)]
pub(super) struct SecretServiceStore<Calls> {
    calls: Calls,
    /// Object path of the collection, found once when the store was opened.
    collection: String,
    /// The `Label` of that collection, for messages.
    collection_label: String,
    /// The credential namespace: an attribute of every item.
    namespace: String,
}

impl<Calls: SecretServiceCalls> SecretServiceStore<Calls> {
    /// The store of the default collection, for the items of `namespace`.
    ///
    /// # Errors
    ///
    /// Why this provider cannot be used, as a message, when it has no default collection
    /// or the collection is locked and only a prompt would unlock it, or when a call
    /// fails. The caller keeps another store and reports the message.
    pub(super) fn open(calls: Calls, namespace: &str) -> Result<Self, String> {
        let unusable = |what: &str, received: String| {
            format!(
                "(secret service {what}): expected a collection to store credentials in | received: {received}"
            )
        };
        let collection = calls
            .default_collection()
            .map_err(|error| unusable("default collection", error.to_string()))?
            .ok_or_else(|| {
                unusable(
                    "default collection",
                    "the provider has no collection under the `default` alias".to_owned(),
                )
            })?;
        let collection_label = calls
            .collection_label(&collection)
            .map_err(|error| unusable("collection label", error.to_string()))?;
        let store = Self { calls, collection, collection_label, namespace: namespace.to_owned() };
        store.unlocked_collection().map_err(|error| unusable("collection", error.to_string()))?;
        Ok(store)
    }

    /// The label of the collection the items go to, such as `Login`.
    pub(super) fn collection_label(&self) -> &str {
        &self.collection_label
    }

    /// The collection's path, after making sure it is unlocked: a locked one is unlocked
    /// when the provider does that without a prompt.
    fn unlocked_collection(&self) -> io::Result<&str> {
        if !self.calls.is_locked(&self.collection)? {
            return Ok(&self.collection);
        }
        match self.calls.unlock(&self.collection)? {
            Unlocking::Unlocked => Ok(&self.collection),
            Unlocking::NeedsPrompt => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "(secret service collection {:?}): expected it unlocked | received: locked, \
                     and the provider would unlock it only with a prompt, which chaveiro-agent \
                     does not show; unlock it in your keyring manager",
                    self.collection_label
                ),
            )),
        }
    }

    /// Items of this namespace named `name`. More than one means another client copied an
    /// item; the first is the one read, and a delete removes them all.
    fn items_named(&self, collection: &str, name: &str) -> io::Result<Vec<String>> {
        self.calls.find_items(collection, &attributes_of(&self.namespace, name))
    }

    /// The error for a provider that asked for a prompt to `action` on `name`.
    fn prompt_refused(&self, action: &str, name: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "(secret service {action} {name}): expected the provider to do it without a \
                 prompt | received: a prompt, which chaveiro-agent does not show; unlock the \
                 collection {:?} in your keyring manager",
                self.collection_label
            ),
        )
    }

    /// Creates the item for `name`. Returns false when `replace` is not set and one exists.
    fn store(&self, name: &str, secret: &[u8], replace: bool) -> io::Result<bool> {
        validate_name(name)?;
        validate_secret_length(secret)?;
        let collection = self.unlocked_collection()?;
        if !replace && !self.items_named(collection, name)?.is_empty() {
            return Ok(false);
        }
        let attributes = attributes_of(&self.namespace, name);
        let item = NewItem {
            label: &label_of(&self.namespace, name),
            attributes: &attributes,
            secret,
            content_type: content_type_of(secret),
            replace,
        };
        match self.calls.create_item(collection, &item)? {
            Creation::Created(_) => Ok(true),
            Creation::NeedsPrompt => Err(self.prompt_refused("create", name)),
        }
    }
}

impl<Calls: SecretServiceCalls> CredentialStore for SecretServiceStore<Calls> {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        validate_name(name)?;
        let collection = self.unlocked_collection()?;
        let Some(item) = self.items_named(collection, name)?.into_iter().next() else {
            return Ok(None);
        };
        let secret = SecretBytes::new(self.calls.read_secret(&item)?);
        if secret.len() > MAX_SECRET_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(size of secret service item {}/{name}): expected at most \
                     {MAX_SECRET_LENGTH} bytes | received: {} bytes",
                    self.namespace,
                    secret.len()
                ),
            ));
        }
        Ok(Some(secret))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        self.store(name, secret, true).map(|_| ())
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        validate_name(name)?;
        let collection = self.unlocked_collection()?;
        let items = self.items_named(collection, name)?;
        for item in &items {
            match self.calls.delete_item(item)? {
                Deletion::Deleted => {}
                Deletion::NeedsPrompt => return Err(self.prompt_refused("delete", name)),
            }
        }
        Ok(!items.is_empty())
    }
}

impl<Calls: SecretServiceCalls> MigrationTarget for SecretServiceStore<Calls> {
    /// Not atomic: the provider has no create-if-absent. The window between the lookup and
    /// the create is the one the module docs of `credentials` accept, since the agent is
    /// the only writer.
    fn add_if_absent(&self, name: &str, secret: &[u8]) -> io::Result<bool> {
        self.store(name, secret, false)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::credentials::file::FileCredentialStore;
    use crate::credentials::file::tests::ScratchDirectory;
    use crate::credentials::migrating::MigratingStore;
    use crate::credentials::tests::{check_invalid_names_are_refused, check_store_contract};

    pub(in crate::credentials) const FAKE_COLLECTION: &str =
        "/org/freedesktop/secrets/collection/login";

    /// An item of the fake provider.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(in crate::credentials) struct FakeItem {
        pub(in crate::credentials) path: String,
        pub(in crate::credentials) label: String,
        pub(in crate::credentials) attributes: Attributes,
        pub(in crate::credentials) secret: Vec<u8>,
        pub(in crate::credentials) content_type: String,
    }

    /// How the fake provider behaves, and what it holds.
    #[derive(Debug)]
    pub(in crate::credentials) struct FakeProviderState {
        pub(in crate::credentials) has_default_collection: bool,
        pub(in crate::credentials) locked: bool,
        /// `Unlock` leaves the collection locked and returns a prompt.
        pub(in crate::credentials) unlock_needs_prompt: bool,
        /// `CreateItem` and `Item.Delete` return a prompt and change nothing.
        pub(in crate::credentials) writes_need_prompt: bool,
        /// `CreateItem` reports success and stores nothing.
        pub(in crate::credentials) forget_writes: bool,
        /// Every call fails with this message.
        pub(in crate::credentials) fail_with: Option<String>,
        pub(in crate::credentials) items: Vec<FakeItem>,
        pub(in crate::credentials) next_item: usize,
    }

    /// The Secret Service calls, answered from memory by a provider with one collection,
    /// `Login`. The test keeps a clone to read and steer the provider.
    #[derive(Debug, Clone)]
    pub(in crate::credentials) struct FakeProvider {
        pub(in crate::credentials) state: Arc<Mutex<FakeProviderState>>,
        /// How many calls reached the provider.
        pub(in crate::credentials) calls_made: Arc<AtomicUsize>,
    }

    impl FakeProvider {
        pub(in crate::credentials) fn new() -> Self {
            Self {
                state: Arc::new(Mutex::new(FakeProviderState {
                    has_default_collection: true,
                    locked: false,
                    unlock_needs_prompt: false,
                    writes_need_prompt: false,
                    forget_writes: false,
                    fail_with: None,
                    items: Vec::new(),
                    next_item: 0,
                })),
                calls_made: Arc::new(AtomicUsize::new(0)),
            }
        }

        pub(in crate::credentials) fn items(&self) -> Vec<FakeItem> {
            self.state.lock().unwrap().items.clone()
        }

        fn enter(&self) -> io::Result<std::sync::MutexGuard<'_, FakeProviderState>> {
            self.calls_made.fetch_add(1, Ordering::Relaxed);
            let state = self.state.lock().unwrap();
            match &state.fail_with {
                Some(message) => Err(io::Error::other(message.clone())),
                None => Ok(state),
            }
        }
    }

    impl SecretServiceCalls for FakeProvider {
        fn default_collection(&self) -> io::Result<Option<String>> {
            let state = self.enter()?;
            Ok(state.has_default_collection.then(|| FAKE_COLLECTION.to_owned()))
        }

        fn collection_label(&self, _collection: &str) -> io::Result<String> {
            let _state = self.enter()?;
            Ok("Login".to_owned())
        }

        fn is_locked(&self, _collection: &str) -> io::Result<bool> {
            Ok(self.enter()?.locked)
        }

        fn unlock(&self, _collection: &str) -> io::Result<Unlocking> {
            let mut state = self.enter()?;
            if state.unlock_needs_prompt {
                return Ok(Unlocking::NeedsPrompt);
            }
            state.locked = false;
            Ok(Unlocking::Unlocked)
        }

        fn find_items(
            &self,
            _collection: &str,
            attributes: &Attributes,
        ) -> io::Result<Vec<String>> {
            let state = self.enter()?;
            Ok(state
                .items
                .iter()
                .filter(|item| {
                    attributes.iter().all(|(key, value)| item.attributes.get(key) == Some(value))
                })
                .map(|item| item.path.clone())
                .collect())
        }

        fn read_secret(&self, item: &str) -> io::Result<Vec<u8>> {
            let state = self.enter()?;
            state
                .items
                .iter()
                .find(|stored| stored.path == item)
                .map(|stored| stored.secret.clone())
                .ok_or_else(|| io::Error::other(format!("(fake provider): no item {item}")))
        }

        fn create_item(&self, _collection: &str, item: &NewItem<'_>) -> io::Result<Creation> {
            let mut state = self.enter()?;
            if state.writes_need_prompt {
                return Ok(Creation::NeedsPrompt);
            }
            if state.forget_writes {
                return Ok(Creation::Created("/forgotten".to_owned()));
            }
            if item.replace {
                state.items.retain(|stored| &stored.attributes != item.attributes);
            }
            state.next_item += 1;
            let path = format!("{FAKE_COLLECTION}/{}", state.next_item);
            state.items.push(FakeItem {
                path: path.clone(),
                label: item.label.to_owned(),
                attributes: item.attributes.clone(),
                secret: item.secret.to_vec(),
                content_type: item.content_type.to_owned(),
            });
            Ok(Creation::Created(path))
        }

        fn delete_item(&self, item: &str) -> io::Result<Deletion> {
            let mut state = self.enter()?;
            if state.writes_need_prompt {
                return Ok(Deletion::NeedsPrompt);
            }
            state.items.retain(|stored| stored.path != item);
            Ok(Deletion::Deleted)
        }
    }

    fn open(provider: &FakeProvider) -> SecretServiceStore<FakeProvider> {
        SecretServiceStore::open(provider.clone(), "chaveiro").unwrap()
    }

    #[test]
    fn a_secret_service_store_meets_the_store_contract() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        check_store_contract(&store, "");
        check_invalid_names_are_refused(&store);
        assert!(provider.items().is_empty(), "(items after the contract): expected none left");
    }

    #[test]
    fn an_item_carries_the_attributes_label_and_type_that_identify_it() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        store.set("api-key", b"client-secret").unwrap();
        let [item] = &provider.items()[..] else { panic!("expected one item") };
        assert_eq!(item.label, "chaveiro: api-key");
        assert_eq!(item.content_type, "text/plain; charset=utf8");
        assert_eq!(
            item.attributes,
            attributes_of("chaveiro", "api-key"),
            "(item attributes): expected the schema, application, namespace and name"
        );
        let expected = [
            ("application", "chaveiro"),
            ("name", "api-key"),
            ("namespace", "chaveiro"),
            ("xdg:schema", "io.github.chaveiro_rs.chaveiro.Credential"),
        ];
        for (key, value) in expected {
            assert_eq!(
                item.attributes.get(key).map(String::as_str),
                Some(value),
                "(attribute {key}): expected {value}"
            );
        }
        assert_eq!(item.attributes.len(), expected.len());
    }

    #[test]
    fn binary_secrets_are_stored_as_bytes_and_text_as_text() {
        assert_eq!(content_type_of(b"plain text"), "text/plain; charset=utf8");
        assert_eq!(content_type_of(b""), "text/plain; charset=utf8");
        assert_eq!(content_type_of(&[0xC3, 0x28]), "application/octet-stream");
        let provider = FakeProvider::new();
        let store = open(&provider);
        store.set("binary", &[0xFF, 0x00, 0xC3]).unwrap();
        assert_eq!(store.get("binary").unwrap().unwrap().expose(), &[0xFF, 0x00, 0xC3]);
    }

    #[test]
    fn an_instance_with_a_namespace_of_its_own_labels_its_items_with_it() {
        assert_eq!(label_of("chaveiro", "api-key"), "chaveiro: api-key");
        assert_eq!(
            label_of("chaveiro-0123456789abcdef", "api-key"),
            "chaveiro (chaveiro-0123456789abcdef): api-key"
        );
    }

    #[test]
    fn namespaces_keep_their_items_apart() {
        let provider = FakeProvider::new();
        let first = SecretServiceStore::open(provider.clone(), "chaveiro-test-first").unwrap();
        let second = SecretServiceStore::open(provider.clone(), "chaveiro-test-second").unwrap();
        first.set("api-key", b"one").unwrap();
        assert!(second.get("api-key").unwrap().is_none(), "(other namespace): expected None");
        assert!(
            !second.delete("api-key").unwrap(),
            "(delete in the other namespace): expected false"
        );
        second.set("api-key", b"two").unwrap();
        assert_eq!(first.get("api-key").unwrap().unwrap().expose(), b"one");
        assert!(first.delete("api-key").unwrap());
        assert_eq!(second.get("api-key").unwrap().unwrap().expose(), b"two");
    }

    #[test]
    fn set_replaces_the_item_and_does_not_add_a_second() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        store.set("api-key", b"first").unwrap();
        store.set("api-key", b"second").unwrap();
        assert_eq!(provider.items().len(), 1, "(items after two sets): expected 1");
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"second");
    }

    #[test]
    fn delete_removes_every_item_of_the_entry() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        // Another client copied the item: two share the attributes.
        for path in ["/copy/1", "/copy/2"] {
            provider.state.lock().unwrap().items.push(FakeItem {
                path: path.to_owned(),
                label: "copy".to_owned(),
                attributes: attributes_of("chaveiro", "api-key"),
                secret: b"x".to_vec(),
                content_type: "text/plain".to_owned(),
            });
        }
        assert!(store.delete("api-key").unwrap());
        assert!(provider.items().is_empty(), "(items after delete): expected none");
    }

    #[test]
    fn add_if_absent_never_overwrites_an_item() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        assert!(store.add_if_absent("api-key", b"first").unwrap(), "(first add): expected true");
        assert!(
            !store.add_if_absent("api-key", b"second").unwrap(),
            "(add over an item): expected false"
        );
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"first");
        assert_eq!(provider.items().len(), 1);
        let error = store.add_if_absent("Upper", b"x").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
    }

    #[test]
    fn invalid_input_is_refused_before_the_provider_is_called() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        let before = provider.calls_made.load(Ordering::Relaxed);
        assert!(store.set("Upper", b"x").is_err());
        assert!(store.get("a/b").is_err());
        assert!(store.delete(".hidden").is_err());
        assert!(store.set("api-key", &[0; MAX_SECRET_LENGTH + 1]).is_err());
        assert_eq!(
            provider.calls_made.load(Ordering::Relaxed),
            before,
            "(calls to the provider for invalid input): expected none"
        );
    }

    #[test]
    fn a_secret_over_the_limit_in_the_provider_is_an_error_naming_the_item() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        store.set("api-key", b"x").unwrap();
        provider.state.lock().unwrap().items[0].secret = vec![0; MAX_SECRET_LENGTH + 1];
        let error = store.get("api-key").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
        assert!(
            error.to_string().contains("chaveiro/api-key")
                && error.to_string().contains("received: 2561 bytes"),
            "(error): expected the item and the size | received: {error}"
        );
    }

    #[test]
    fn opening_without_a_default_collection_says_so() {
        let provider = FakeProvider::new();
        provider.state.lock().unwrap().has_default_collection = false;
        let error = SecretServiceStore::open(provider, "chaveiro").unwrap_err();
        assert!(
            error.contains("no collection under the `default` alias"),
            "(open without a default collection): expected the reason | received: {error}"
        );
    }

    #[test]
    fn opening_reports_a_provider_that_fails() {
        let provider = FakeProvider::new();
        provider.state.lock().unwrap().fail_with = Some("injected failure".to_owned());
        let error = SecretServiceStore::open(provider, "chaveiro").unwrap_err();
        assert!(
            error.contains("injected failure"),
            "(open): expected the cause | received: {error}"
        );
    }

    #[test]
    fn a_locked_collection_that_unlocks_by_itself_is_used() {
        let provider = FakeProvider::new();
        provider.state.lock().unwrap().locked = true;
        let store = open(&provider);
        store.set("api-key", b"kept").unwrap();
        assert!(!provider.state.lock().unwrap().locked, "(collection): expected it unlocked");
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
    }

    #[test]
    fn a_locked_collection_that_needs_a_prompt_is_not_opened() {
        let provider = FakeProvider::new();
        {
            let mut state = provider.state.lock().unwrap();
            state.locked = true;
            state.unlock_needs_prompt = true;
        }
        let error = SecretServiceStore::open(provider.clone(), "chaveiro").unwrap_err();
        assert!(
            error.contains("locked, and the provider would unlock it only with a prompt")
                && error.contains("\"Login\""),
            "(open on a locked collection): expected the prompt and the collection | received: {error}"
        );
        assert!(provider.state.lock().unwrap().locked, "(collection): expected it left locked");
    }

    #[test]
    fn a_collection_that_locks_later_is_a_permission_error_on_every_operation() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        store.set("api-key", b"kept").unwrap();
        {
            let mut state = provider.state.lock().unwrap();
            state.locked = true;
            state.unlock_needs_prompt = true;
        }
        for (operation, result) in [
            ("get", store.get("api-key").map(|_| ())),
            ("set", store.set("api-key", b"new")),
            ("delete", store.delete("api-key").map(|_| ())),
            ("add_if_absent", store.add_if_absent("other", b"x").map(|_| ())),
        ] {
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::PermissionDenied,
                "({operation} on a locked collection): expected PermissionDenied | received: {error}"
            );
            // security.md promises the collection by name for this case.
            assert!(
                error.to_string().contains("\"Login\""),
                "({operation} on a locked collection): expected the collection \"Login\" named | received: {error}"
            );
        }
        // The secret is still there once the user unlocks the keyring.
        provider.state.lock().unwrap().locked = false;
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
    }

    #[test]
    fn a_prompt_to_write_is_a_permission_error_naming_the_entry() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        store.set("api-key", b"kept").unwrap();
        provider.state.lock().unwrap().writes_need_prompt = true;
        for (operation, result) in [
            ("create", store.set("api-key", b"new")),
            ("delete", store.delete("api-key").map(|_| ())),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
            assert!(
                error.to_string().starts_with(&format!("(secret service {operation} api-key):")),
                "({operation}): expected the action and the entry | received: {error}"
            );
        }
        assert_eq!(provider.items()[0].secret, b"kept", "(item): expected it unchanged");
    }

    #[test]
    fn a_failing_provider_fails_the_operation_with_its_error() {
        let provider = FakeProvider::new();
        let store = open(&provider);
        provider.state.lock().unwrap().fail_with = Some("injected failure".to_owned());
        assert!(store.get("api-key").unwrap_err().to_string().contains("injected failure"));
        assert!(store.set("api-key", b"x").unwrap_err().to_string().contains("injected failure"));
        assert!(store.delete("api-key").unwrap_err().to_string().contains("injected failure"));
    }

    #[test]
    fn the_store_names_the_collection_it_found() {
        assert_eq!(open(&FakeProvider::new()).collection_label(), "Login");
    }

    /// The migration the issue asks for: a file written by an earlier version moves into
    /// the collection, is read back from it, and only then is the file removed.
    #[test]
    fn a_file_entry_moves_into_the_collection_and_the_file_goes() {
        let state = ScratchDirectory::new("secret-service-migration");
        let files = FileCredentialStore::new(state.path());
        files.set("api-key", b"from a file").unwrap();
        let provider = FakeProvider::new();
        let store = MigratingStore::new(open(&provider), files);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"from a file");
        assert_eq!(provider.items()[0].secret, b"from a file");
        assert!(
            !state.path().join("credentials").join("api-key").exists(),
            "(old file): expected it removed after the move"
        );
    }

    #[test]
    fn a_collection_that_forgets_the_write_keeps_the_file() {
        let state = ScratchDirectory::new("secret-service-forgetful");
        let files = FileCredentialStore::new(state.path());
        files.set("api-key", b"from a file").unwrap();
        let provider = FakeProvider::new();
        provider.state.lock().unwrap().forget_writes = true;
        let store = MigratingStore::new(open(&provider), files);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().contains("received: no entry; the old entry is kept"),
            "(migration into a collection that forgets): expected the read-back failure | \
             received: {error}"
        );
        assert!(
            state.path().join("credentials").join("api-key").exists(),
            "(old file): expected it kept"
        );
    }

    #[test]
    fn a_collection_that_needs_a_prompt_mid_migration_keeps_the_file() {
        let state = ScratchDirectory::new("secret-service-prompt");
        let files = FileCredentialStore::new(state.path());
        files.set("api-key", b"from a file").unwrap();
        let provider = FakeProvider::new();
        let store = MigratingStore::new(open(&provider), files);
        provider.state.lock().unwrap().writes_need_prompt = true;
        let error = store.get("api-key").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "received: {error}");
        assert!(state.path().join("credentials").join("api-key").exists());
    }
}
