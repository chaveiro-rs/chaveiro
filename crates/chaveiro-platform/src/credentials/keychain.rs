// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS: generic passwords in the user's login Keychain, or in the data protection
//! keychain for a binary that carries the keychain access group entitlement, through the
//! Security framework.
//!
//! The calls are `SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate` and `SecItemDelete`
//! on `kSecClassGenericPassword` items, with the dictionaries they take built from
//! CoreFoundation objects. No crate wraps them: the surface is four functions and a handful
//! of constants.

#![allow(unsafe_code)]
// The framework's own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals, non_camel_case_types)]

use std::ffi::{c_char, c_void};
use std::io;
use std::ptr;

use chaveiro_core::secret::SecretBytes;
use zeroize::Zeroize;

use super::keychain_selection::{KeychainEntitlements, KeychainKind};
use super::migrating::MigrationTarget;
use super::{
    CredentialStore, LEGACY_NAMESPACE, MAX_SECRET_LENGTH, validate_name, validate_secret_length,
};
use crate::corefoundation::{CF_STRING_ENCODING_UTF8, Owned, string_from_str};

type OSStatus = i32;
type CFIndex = isize;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDataRef = *const c_void;
type CFMutableDataRef = *mut c_void;
type CFDictionaryRef = *const c_void;
type CFBooleanRef = *const c_void;
type Boolean = u8;

const errSecSuccess: OSStatus = 0;
const errSecUserCanceled: OSStatus = -128;
const errSecAuthFailed: OSStatus = -25293;
const errSecDuplicateItem: OSStatus = -25299;
const errSecItemNotFound: OSStatus = -25300;
const errSecInteractionNotAllowed: OSStatus = -25308;

/// The callback tables of `CFDictionaryCreate`, never read here, only passed by address.
#[repr(C)]
struct CFDictionaryCallBacks {
    _opaque: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CFDictionaryCallBacks;
    static kCFTypeDictionaryValueCallBacks: CFDictionaryCallBacks;
    static kCFBooleanTrue: CFBooleanRef;
    static kCFBooleanFalse: CFBooleanRef;

    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_callbacks: *const CFDictionaryCallBacks,
        value_callbacks: *const CFDictionaryCallBacks,
    ) -> CFDictionaryRef;
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> Boolean;
    fn CFDataCreateMutable(allocator: CFAllocatorRef, capacity: CFIndex) -> CFMutableDataRef;
    fn CFDataAppendBytes(data: CFMutableDataRef, bytes: *const u8, length: CFIndex);
    fn CFDataGetLength(data: CFDataRef) -> CFIndex;
    fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
    fn CFDataGetMutableBytePtr(data: CFMutableDataRef) -> *mut u8;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassGenericPassword: CFStringRef;
    static kSecAttrService: CFStringRef;
    static kSecAttrAccount: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
    static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
    static kSecAttrSynchronizable: CFStringRef;
    static kSecUseDataProtectionKeychain: CFStringRef;
    static kSecValueData: CFStringRef;
    static kSecReturnData: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;

    fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemUpdate(query: CFDictionaryRef, attributes_to_update: CFDictionaryRef) -> OSStatus;
    fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
    fn SecCopyErrorMessageString(status: OSStatus, reserved: *mut c_void) -> CFStringRef;
    fn SecTaskCreateFromSelf(allocator: CFAllocatorRef) -> CFTypeRef;
    fn SecTaskCopyValueForEntitlement(
        task: CFTypeRef,
        entitlement: CFStringRef,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
}

/// A `CFDictionary` of `entries` (key, value). The dictionary retains what it is given, so
/// the caller may release its own references once this returns.
fn cf_dictionary(entries: &[(CFTypeRef, CFTypeRef)]) -> io::Result<Owned> {
    let keys: Vec<CFTypeRef> = entries.iter().map(|(key, _)| *key).collect();
    let values: Vec<CFTypeRef> = entries.iter().map(|(_, value)| *value).collect();
    let count = CFIndex::try_from(entries.len())
        .map_err(|_| io::Error::other("(CFDictionary): expected fewer entries"))?;
    // SAFETY: `keys` and `values` each hold `count` valid CoreFoundation objects that
    // outlive the call. The two statics are the framework's standard callback tables,
    // which retain and release keys and values as CFTypes; only their addresses are taken.
    // The result follows the Create rule.
    let dictionary = unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            count,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    Owned::from_call(dictionary, "CFDictionaryCreate")
}

/// A secret in a `CFMutableData`, wiped before it is released. `CFDataCreate` would make an
/// immutable copy that could not be wiped.
struct SecretData(Owned);

impl SecretData {
    fn new(secret: &[u8]) -> io::Result<Self> {
        let length = CFIndex::try_from(secret.len())
            .map_err(|_| io::Error::other("(CFData): expected a secret under isize::MAX bytes"))?;
        // SAFETY: a null allocator is the default one; capacity zero means unbounded. The
        // result follows the Create rule.
        let data = unsafe { CFDataCreateMutable(ptr::null(), 0) };
        // From here `Owned` holds the reference and releases it on drop, after `drop` below
        // has wiped the bytes.
        let held = Self(Owned::from_call(data.cast_const(), "CFDataCreateMutable")?);
        // SAFETY: `data` is a valid mutable CFData and `secret` is valid for `length` bytes.
        // Appended in one call so the buffer is sized once and not moved.
        unsafe { CFDataAppendBytes(data, secret.as_ptr(), length) };
        Ok(held)
    }

    fn as_object(&self) -> CFTypeRef {
        self.0.0
    }
}

impl Drop for SecretData {
    fn drop(&mut self) {
        let data = self.0.0.cast_mut();
        let length = data_length(&self.0);
        if length == 0 {
            return;
        }
        // SAFETY: `data` is the mutable CFData this value created and owns, so writing to it
        // is allowed; nothing else holds a view of its bytes.
        let pointer = unsafe { CFDataGetMutableBytePtr(data) };
        // SAFETY: the pointer covers the `length` bytes the object holds, read just above.
        unsafe { std::slice::from_raw_parts_mut(pointer, length) }.zeroize();
    }
}

/// The number of bytes in `data`, a `CFData`.
fn data_length(data: &Owned) -> usize {
    // SAFETY: `data` owns a valid CFData reference. The length is never negative.
    usize::try_from(unsafe { CFDataGetLength(data.0) }).unwrap_or(0)
}

/// The bytes of `data`, a `CFData`, which stay valid while it is borrowed.
fn data_bytes(data: &Owned) -> &[u8] {
    let length = data_length(data);
    if length == 0 {
        return &[];
    }
    // SAFETY: `data` owns a valid CFData reference.
    let pointer = unsafe { CFDataGetBytePtr(data.0) };
    // SAFETY: the pointer covers `length` bytes for as long as the CFData lives, which the
    // borrow of `data` guarantees; nothing mutates a CFData this code received.
    unsafe { std::slice::from_raw_parts(pointer, length) }
}

/// The text the system has for `status`, or a note that it has none.
fn status_message(status: OSStatus) -> String {
    // SAFETY: the reserved argument must be null. A non-null result follows the Copy rule.
    let message = unsafe { SecCopyErrorMessageString(status, ptr::null_mut()) };
    let Ok(message) = Owned::from_call(message, "SecCopyErrorMessageString") else {
        return "no message for this status".to_owned();
    };
    let mut buffer = [0 as c_char; 512];
    // SAFETY: `message` is a valid CFString and `buffer` is writable for its full size; on
    // success the function wrote a NUL-terminated UTF-8 string within it.
    let written = unsafe {
        CFStringGetCString(
            message.0,
            buffer.as_mut_ptr(),
            buffer.len() as CFIndex,
            CF_STRING_ENCODING_UTF8,
        )
    };
    if written == 0 {
        return "message does not fit 512 bytes".to_owned();
    }
    // SAFETY: the call above NUL-terminated the buffer.
    unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) }.to_string_lossy().into_owned()
}

/// How a status maps to an error kind: the ones that mean the user, or a locked or
/// non-interactive session, stands in the way are permission errors.
fn error_kind(status: OSStatus) -> io::ErrorKind {
    match status {
        errSecUserCanceled | errSecAuthFailed | errSecInteractionNotAllowed => {
            io::ErrorKind::PermissionDenied
        }
        _ => io::ErrorKind::Other,
    }
}

/// The error for a `call` on `entry` that returned `status`.
fn status_error(call: &str, entry: &str, status: OSStatus) -> io::Error {
    io::Error::new(
        error_kind(status),
        format!(
            "({call} {entry}): expected OSStatus {errSecSuccess} (errSecSuccess) | received: \
             OSStatus {status} ({})",
            status_message(status)
        ),
    )
}

/// The entitlements of this process, read from its own code signature by the system.
///
/// The `keychain-access-groups` entitlement is restricted: the system kills a process that
/// claims it without a provisioning profile that grants it, so a process that has it was
/// let in and the data protection keychain is open to it. Only a binary from the Developer ID
/// build can carry it; this cannot be exercised on CI (see the `docs/security.md` note on
/// the Keychain).
pub(super) struct RunningBinaryEntitlements;

impl KeychainEntitlements for RunningBinaryEntitlements {
    fn grants_keychain_access_groups(&self) -> bool {
        let Ok(entitlement) = string_from_str("keychain-access-groups") else {
            return false;
        };
        // SAFETY: a null allocator is the default one; the result follows the Create rule
        // and is null when the system cannot make a task for this process.
        let task = unsafe { SecTaskCreateFromSelf(ptr::null()) };
        let Ok(task) = Owned::from_call(task, "SecTaskCreateFromSelf") else {
            return false;
        };
        // SAFETY: `task` and `entitlement` are valid for the call; a null error slot says
        // the reason for a missing value is not wanted. The result follows the Copy rule and
        // is null when the entitlement is absent.
        let value =
            unsafe { SecTaskCopyValueForEntitlement(task.0, entitlement.0, ptr::null_mut()) };
        // Any value counts: the entitlement is an array of group names, and the system
        // refused to start a process whose claim no profile backs.
        Owned::from_call(value, "SecTaskCopyValueForEntitlement").is_ok()
    }
}

/// Secrets as generic passwords in a Keychain: service `chaveiro` (or the
/// namespace of an instance that moved its directories, see [`namespace`](super::namespace))
/// and the entry name as the account.
///
/// Items ask for `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and are marked not
/// synchronizable. In the login keychain the accessibility class states intent only: that
/// keychain ignores it. Only the data protection keychain (`kSecUseDataProtectionKeychain`)
/// honours it, and it needs a binary signed with a keychain access group entitlement, as the
/// Developer ID build is (#48). A store uses one of the two, and
/// [`select_store`](super::select_store) picks it from the entitlement the running binary
/// carries. Login keychain items are included in Time Machine backups and move with
/// Migration Assistant, encrypted with the login password; this store does not prevent
/// that. Each Keychain call is atomic on its item, so unlike Credential Manager a write
/// needs no cross-process lock, and `set` does not read back what it wrote: the call's
/// status is the answer.
#[derive(Debug)]
pub struct KeychainStore {
    service: String,
    kind: KeychainKind,
}

impl KeychainStore {
    /// The store of the current user's `chaveiro` items, those of an install that moved
    /// nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::in_namespace(LEGACY_NAMESPACE)
    }

    /// The store of the data protection keychain for the items whose service is
    /// `namespace`. Every call fails with `errSecMissingEntitlement` unless the running
    /// binary carries the `keychain-access-groups` entitlement.
    ///
    /// # Panics
    ///
    /// As [`in_namespace`](Self::in_namespace).
    #[must_use]
    pub fn data_protection_in_namespace(namespace: &str) -> Self {
        Self { kind: KeychainKind::DataProtection, ..Self::in_namespace(namespace) }
    }

    /// The store of the current user's items whose service is `namespace`. A second instance
    /// that moved its directories passes the namespace of its own
    /// ([`namespace`](super::namespace)), so it never meets the items of the real one.
    ///
    /// # Panics
    ///
    /// In a test run (see [`TEST_RUN_VARIABLE`](super::TEST_RUN_VARIABLE)) when `namespace`
    /// is not a [`test_namespace`](super::test_namespace): tests never touch the items of
    /// a real install.
    #[must_use]
    pub fn in_namespace(namespace: &str) -> Self {
        super::refuse_real_namespace_in_a_test_run(namespace);
        Self { service: namespace.to_owned(), kind: KeychainKind::Login }
    }

    /// `<service>/<name>`, how errors refer to an item.
    fn entry(&self, name: &str) -> String {
        format!("{}/{name}", self.service)
    }

    /// A dictionary naming the item (class, service, account) plus `extra` pairs.
    fn dictionary_for(&self, name: &str, extra: &[(CFTypeRef, CFTypeRef)]) -> io::Result<Owned> {
        let service = string_from_str(&self.service)?;
        let account = string_from_str(name)?;
        // SAFETY: the statics are constants the framework defines, valid for the whole
        // process; reading them copies the pointer.
        let mut entries = unsafe {
            vec![
                (kSecClass, kSecClassGenericPassword),
                (kSecAttrService, service.0),
                (kSecAttrAccount, account.0),
            ]
        };
        if self.kind == KeychainKind::DataProtection {
            // Without this key a macOS query and an add use the file-based login keychain.
            // SAFETY: constants, as above.
            entries.push(unsafe { (kSecUseDataProtectionKeychain, kCFBooleanTrue) });
        }
        entries.extend_from_slice(extra);
        // The dictionary retains the strings; `service` and `account` release their own
        // references when they drop at the end of this function.
        cf_dictionary(&entries)
    }

    /// `SecItemAdd` of a new item holding `data`: the status, `errSecDuplicateItem` when
    /// there already is one. Never overwrites.
    fn add_item(&self, name: &str, data: &SecretData) -> io::Result<OSStatus> {
        // SAFETY: constants, see `dictionary_for`.
        let attributes = self.dictionary_for(name, &unsafe {
            [
                (kSecValueData, data.as_object()),
                (kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly),
                (kSecAttrSynchronizable, kCFBooleanFalse),
            ]
        })?;
        // SAFETY: `attributes` is valid; a null result slot asks for nothing back.
        Ok(unsafe { SecItemAdd(attributes.0, ptr::null_mut()) })
    }
}

impl MigrationTarget for KeychainStore {
    fn add_if_absent(&self, name: &str, secret: &[u8]) -> io::Result<bool> {
        validate_name(name)?;
        validate_secret_length(secret)?;
        let data = SecretData::new(secret)?;
        match self.add_item(name, &data)? {
            errSecSuccess => Ok(true),
            errSecDuplicateItem => Ok(false),
            status => Err(status_error("SecItemAdd", &self.entry(name), status)),
        }
    }
}

impl Default for KeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore for KeychainStore {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        validate_name(name)?;
        // SAFETY: constants, see `dictionary_for`.
        let query = self.dictionary_for(name, &unsafe {
            [(kSecReturnData, kCFBooleanTrue), (kSecMatchLimit, kSecMatchLimitOne)]
        })?;
        let mut found: CFTypeRef = ptr::null();
        // SAFETY: `query` is a valid dictionary and `found` a writable slot. On success the
        // slot holds a CFData that follows the Copy rule, taken over below.
        let status = unsafe { SecItemCopyMatching(query.0, &raw mut found) };
        if status == errSecItemNotFound {
            return Ok(None);
        }
        if status != errSecSuccess {
            return Err(status_error("SecItemCopyMatching", &self.entry(name), status));
        }
        let data = Owned::from_call(found, "SecItemCopyMatching")?;
        // A CFData: the query asked for the value data of one item.
        let secret = data_bytes(&data);
        let length = secret.len();
        if length > MAX_SECRET_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(size of Keychain item {}): expected at most {MAX_SECRET_LENGTH} bytes | \
                     received: {length} bytes",
                    self.entry(name)
                ),
            ));
        }
        // The copy is sized exactly, so the secret is not moved again. The framework's own
        // buffer is immutable and is not wiped.
        Ok(Some(SecretBytes::new(secret.to_vec())))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        validate_name(name)?;
        validate_secret_length(secret)?;
        // Declared first, so it is wiped after every dictionary holding it is released.
        let data = SecretData::new(secret)?;
        let entry = self.entry(name);

        let find = self.dictionary_for(name, &[])?;
        let new_value = cf_dictionary(&[
            // SAFETY: a constant, see `dictionary_for`.
            (unsafe { kSecValueData }, data.as_object()),
        ])?;
        // SAFETY: both dictionaries are valid for the call.
        let mut status = unsafe { SecItemUpdate(find.0, new_value.0) };
        for _ in 0..2 {
            match status {
                errSecItemNotFound => status = self.add_item(name, &data)?,
                // Another process added the item between the update and the add.
                errSecDuplicateItem => {
                    // SAFETY: both dictionaries are valid for the call.
                    status = unsafe { SecItemUpdate(find.0, new_value.0) };
                }
                _ => break,
            }
        }
        if status != errSecSuccess {
            return Err(status_error("SecItemAdd/SecItemUpdate", &entry, status));
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        validate_name(name)?;
        let find = self.dictionary_for(name, &[])?;
        // SAFETY: `find` is a valid dictionary for the call.
        match unsafe { SecItemDelete(find.0) } {
            errSecSuccess => Ok(true),
            errSecItemNotFound => Ok(false),
            status => Err(status_error("SecItemDelete", &self.entry(name), status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::tests::{
        DeleteOnDrop, check_invalid_names_are_refused, check_store_contract, unique_test_label,
    };

    /// A store whose service no other test, run or the application uses.
    fn unique_store(label: &str) -> KeychainStore {
        KeychainStore::in_namespace(&format!("chaveiro-test-{}-{label}", unique_test_label()))
    }

    #[test]
    fn keychain_meets_the_store_contract() {
        let store = unique_store("contract");
        // The contract uses these two names; remove them even if it fails halfway.
        let _round_trip = DeleteOnDrop { store: &store, name: "round-trip" };
        let _empty = DeleteOnDrop { store: &store, name: "empty" };
        check_store_contract(&store, "");
    }

    #[test]
    fn keychain_refuses_invalid_names() {
        check_invalid_names_are_refused(&unique_store("names"));
    }

    #[test]
    fn add_if_absent_never_overwrites_an_item() {
        let store = unique_store("add-only");
        let _cleanup = DeleteOnDrop { store: &store, name: "api-key" };
        assert!(store.add_if_absent("api-key", b"first").unwrap(), "(first add): expected true");
        assert!(
            !store.add_if_absent("api-key", b"second").unwrap(),
            "(add over an item): expected false"
        );
        assert_eq!(
            store.get("api-key").unwrap().unwrap().expose(),
            b"first",
            "(item after a refused add): expected the first value"
        );
        // An invalid name or an oversized secret is refused before the Keychain is called.
        let error = store.add_if_absent("Upper", b"x").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
        let error = store.add_if_absent("api-key", &[0; MAX_SECRET_LENGTH + 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
    }

    #[test]
    fn items_are_kept_apart_by_service() {
        let first = unique_store("first");
        let second = unique_store("second");
        let _first = DeleteOnDrop { store: &first, name: "api-key" };
        let _second = DeleteOnDrop { store: &second, name: "api-key" };
        first.set("api-key", b"one").unwrap();
        assert!(second.get("api-key").unwrap().is_none(), "(other service): expected None");
        second.set("api-key", b"two").unwrap();
        assert_eq!(first.get("api-key").unwrap().unwrap().expose(), b"one");
        assert!(first.delete("api-key").unwrap());
        assert_eq!(second.get("api-key").unwrap().unwrap().expose(), b"two");
    }

    #[test]
    fn a_file_entry_moves_into_the_keychain_and_the_file_goes() {
        use crate::credentials::file::FileCredentialStore;
        use crate::credentials::migrating::MigratingStore;
        use crate::scratch_directory::ScratchDirectory;

        let state = ScratchDirectory::new("keychain-migration");
        let legacy = FileCredentialStore::new(state.path());
        legacy.set("api-key", b"from a file").unwrap();
        let keychain = unique_store("migration");
        let _cleanup = DeleteOnDrop { store: &keychain, name: "api-key" };
        let store = MigratingStore::new(KeychainStore::in_namespace(&keychain.service), legacy);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"from a file");
        assert_eq!(keychain.get("api-key").unwrap().unwrap().expose(), b"from a file");
        assert!(
            !state.path().join("credentials").join("api-key").exists(),
            "(old file): expected it removed after the move"
        );
    }

    #[test]
    fn entries_are_named_by_service_and_name() {
        // `in_namespace` refuses a real namespace in a test run, so these stores are built
        // as it builds them, minus the check.
        let store = |service: &str| KeychainStore {
            service: service.to_owned(),
            kind: KeychainKind::Login,
        };
        assert_eq!(store(LEGACY_NAMESPACE).entry("api-key"), "chaveiro/api-key");
        assert_eq!(
            store("chaveiro-0123456789abcdef").entry("api-key"),
            "chaveiro-0123456789abcdef/api-key"
        );
    }

    /// Regression for issue #109: a test run refuses a store of any namespace that is not a
    /// test one, before it touches an item.
    #[test]
    #[should_panic(expected = "expected one starting with chaveiro-test-")]
    fn a_test_run_cannot_make_the_store_of_the_legacy_namespace() {
        let _ = KeychainStore::in_namespace(LEGACY_NAMESPACE);
    }

    #[test]
    fn a_status_error_names_the_entry_the_status_and_its_meaning() {
        let error = status_error("SecItemAdd", "chaveiro/api-key", errSecInteractionNotAllowed);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let text = error.to_string();
        assert!(
            text.starts_with("(SecItemAdd chaveiro/api-key): expected OSStatus 0 (errSecSuccess)")
                && text.contains("received: OSStatus -25308 ("),
            "(status error): expected the entry and the status | received: {text}"
        );
        assert!(
            !text.contains("no message"),
            "(status error): expected the system's message for -25308 | received: {text}"
        );
    }

    #[test]
    fn statuses_map_to_error_kinds() {
        for status in [errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed] {
            assert_eq!(error_kind(status), io::ErrorKind::PermissionDenied, "(status {status})");
        }
        assert_eq!(error_kind(errSecItemNotFound), io::ErrorKind::Other);
    }

    #[test]
    fn the_system_describes_a_missing_item() {
        let message = status_message(errSecItemNotFound);
        assert!(
            !message.is_empty() && !message.contains("no message"),
            "(message for -25300): expected the system's text | received: {message:?}"
        );
    }

    /// CI builds the tests unsigned, so no entitlement is there to find: the probe must say
    /// so rather than fail. The positive answer needs a Developer ID signed binary with a
    /// provisioning profile and is checked by hand on a Mac (docs/security.md).
    #[test]
    fn an_unsigned_test_binary_has_no_keychain_access_groups() {
        assert!(
            !RunningBinaryEntitlements.grants_keychain_access_groups(),
            "(keychain-access-groups of the test binary): expected absent | received: granted"
        );
    }

    /// The data protection flag really reaches the Keychain: without the entitlement the
    /// system refuses the write with `errSecMissingEntitlement`, where the login keychain
    /// would have taken it.
    #[test]
    fn a_data_protection_store_is_refused_without_the_entitlement() {
        const errSecMissingEntitlement: OSStatus = -34018;
        let store =
            KeychainStore::data_protection_in_namespace(&unique_store("data-protection").service);
        let _cleanup = DeleteOnDrop { store: &store, name: "api-key" };
        let error = store.set("api-key", b"secret").unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(&format!("received: OSStatus {errSecMissingEntitlement} (")),
            "(set in the data protection keychain of an unsigned binary): expected OSStatus \
             {errSecMissingEntitlement} | received: {text}"
        );
    }

    #[test]
    fn a_secret_data_object_holds_the_bytes_it_was_given() {
        let data = SecretData::new(b"abc").unwrap();
        assert_eq!(data_bytes(&data.0), b"abc");
        assert_eq!(data_bytes(&SecretData::new(b"").unwrap().0), b"");
    }
}
