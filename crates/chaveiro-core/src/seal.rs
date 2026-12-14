// SPDX-License-Identifier: GPL-3.0-or-later

//! Secrets kept encrypted in memory while they are not in use.
//!
//! A [`SealingSession`] holds a random AES-256-GCM key and seals bytes into a
//! [`SealedValue`]; the value opens back into a pinned [`SecretBytes`] for one use, which the
//! caller drops right after. The owner of a secret that lives for a while (an unlocked vault,
//! a retained SSH key) starts a session, keeps only sealed values, and drops the session when
//! the secret's time is over: every value it sealed then fails to open, and a copy of the
//! sealed bytes left somewhere in memory is noise.
//!
//! Where the session key lives is up to a [`MemorySealer`], which the daemon registers from
//! the platform layer at startup with [`set_memory_sealer`], as it does the
//! [`MemoryGuard`](crate::secret::MemoryGuard). The sealer hands out a [`SessionKey`] that
//! seals and opens, and never the key: a backend may keep it under `CryptProtectMemory`, in
//! a kernel crypto transform or wrapped by a hardware key, and run each operation there.
//!
//! Without a registered sealer, or when the registered one fails to start a session, the
//! session key is a pinned [`SecretBytes`] in the process ([`IN_PROCESS_BACKEND`]): the
//! secrets are then sealed under a key that sits beside them, which keeps them out of a
//! casual look at memory and nothing more. [`sealing_fallbacks`] counts such sessions so
//! the daemon can say so.
//!
//! Each value carries the id of the session that sealed it, as associated data of the
//! cipher, and a random nonce of its own. A value handed to another session, or whose
//! session has ended, is an error, never garbage.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::array::Array;
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::Zeroizing;

use crate::secret::SecretBytes;

/// Size of a session key: AES-256.
pub const SESSION_KEY_LEN: usize = 32;
/// Size of the nonce of each sealed value: the 96 bits of AES-GCM.
pub const SEAL_NONCE_LEN: usize = 12;
/// Size of the authentication tag a sealed value carries.
pub const SEAL_TAG_LEN: usize = 16;
/// The name of the fallback backend: the session key in the process's own pinned memory.
pub const IN_PROCESS_BACKEND: &str = "in-process";

/// Why a secret could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// The backend failed at `step`: a system call, the random source, the cipher.
    Backend {
        /// The backend's name, as [`MemorySealer::backend`] gives it.
        backend: &'static str,
        /// What it was doing, in a few words: "unprotect the session key".
        step: &'static str,
        /// What the system said.
        detail: String,
    },
    /// The session that sealed the value has ended: the vault locked or expired, the
    /// retention ran out.
    SessionEnded {
        /// The id of the session that sealed the value.
        session: u64,
    },
    /// The value was sealed by another session than the one asked to open it.
    OtherSession {
        /// The session asked to open it.
        session: u64,
        /// The session that sealed it.
        sealed_by: u64,
    },
    /// The value does not authenticate under its session's key: it was altered.
    Unauthentic {
        /// The backend that tried.
        backend: &'static str,
        /// The session that tried.
        session: u64,
    },
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend { backend, step, detail } => {
                write!(f, "(memory sealing, {backend}): expected to {step} | received: {detail}")
            }
            Self::SessionEnded { session } => write!(
                f,
                "(sealed secret): expected its sealing session {session} open | received: a \
                 session that ended, as a lock or the end of a retention ends it"
            ),
            Self::OtherSession { session, sealed_by } => write!(
                f,
                "(sealed secret): expected a value sealed by session {session} | received: one \
                 sealed by session {sealed_by}"
            ),
            Self::Unauthentic { backend, session } => write!(
                f,
                "(sealed secret, {backend}): expected a value that authenticates under session \
                 {session} | received: one that does not"
            ),
        }
    }
}

impl std::error::Error for SealError {}

/// One session's key, behind whatever keeps it out of the process's plain memory.
///
/// It runs AES-256-GCM with the key it holds and never returns the key. Each call may fail
/// (a system call refused, a kernel transform gone) and says which backend and step did.
/// Dropping it destroys the key.
pub trait SessionKey: Send + Sync {
    /// Encrypts `plaintext` with `nonce` and `aad`; returns the ciphertext followed by the
    /// [`SEAL_TAG_LEN`]-byte tag. A backend whose system bounds one request may seal a long
    /// value in parts, each with a tag and a nonce of its own drawn from `nonce`; what it
    /// returns is then longer, and only its own [`SessionKey::open`] reads it.
    ///
    /// # Errors
    /// [`SealError::Backend`] when the backend fails.
    fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError>;

    /// Decrypts what [`SessionKey::seal`] returned.
    ///
    /// # Errors
    /// [`SealError::Unauthentic`] when the tag does not verify, [`SealError::Backend`] when
    /// the backend fails.
    fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, SealError>;
}

/// Where session keys live: the platform's way of keeping a key out of the process's plain
/// memory. See the [module documentation](self).
pub trait MemorySealer: Send + Sync {
    /// A short name for status lines and errors: `CryptProtectMemory`.
    fn backend(&self) -> &'static str;

    /// Draws a new random session key and puts it out of reach.
    ///
    /// # Errors
    /// [`SealError::Backend`] when the system refuses.
    fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError>;
}

static MEMORY_SEALER: OnceLock<&'static dyn MemorySealer> = OnceLock::new();

/// Registers the process-wide sealer. Only the first call has an effect; it returns false
/// when a sealer was already registered.
pub fn set_memory_sealer(sealer: &'static dyn MemorySealer) -> bool {
    MEMORY_SEALER.set(sealer).is_ok()
}

/// The name of the registered sealer's backend, `None` when none is registered and
/// sessions hold their keys in the process.
#[must_use]
pub fn registered_backend() -> Option<&'static str> {
    MEMORY_SEALER.get().map(|sealer| sealer.backend())
}

/// Sessions that fell back to [`IN_PROCESS_BACKEND`] although a sealer was registered,
/// and why the latest did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealingFallbacks {
    /// How many.
    pub count: u64,
    /// The registered sealer's error for the latest.
    pub latest: SealError,
}

static FALLBACKS: Mutex<Option<SealingFallbacks>> = Mutex::new(None);

/// The sessions that fell back to the process's memory because the registered sealer
/// failed, since the process started; `None` when none did.
#[must_use]
pub fn sealing_fallbacks() -> Option<SealingFallbacks> {
    FALLBACKS.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

fn record_fallback(error: SealError) {
    let mut fallbacks = FALLBACKS.lock().unwrap_or_else(PoisonError::into_inner);
    let count = fallbacks.as_ref().map_or(0, |fallbacks| fallbacks.count).saturating_add(1);
    *fallbacks = Some(SealingFallbacks { count, latest: error });
}

/// Fills `buffer` from the operating system's random source, for a backend that draws its
/// own session key.
///
/// # Errors
/// [`SealError::Backend`] naming `backend` when the source fails.
pub fn random_bytes(backend: &'static str, buffer: &mut [u8]) -> Result<(), SealError> {
    getrandom::fill(buffer).map_err(|error| SealError::Backend {
        backend,
        step: "draw random bytes",
        detail: error.to_string(),
    })
}

/// AES-256-GCM encryption of `plaintext` under `key`, for a backend that holds the key
/// and has it in the clear for this one call. Returns the ciphertext and the tag.
///
/// # Errors
/// [`SealError::Backend`] naming `backend` for a key that is not [`SESSION_KEY_LEN`] bytes.
pub fn aes256_gcm_seal(
    backend: &'static str,
    key: &[u8],
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let cipher = cipher(backend, key)?;
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + SEAL_TAG_LEN));
    buffer.extend_from_slice(plaintext);
    cipher.encrypt_in_place(&Array::from(*nonce), aad, &mut *buffer).map_err(|_| {
        SealError::Backend {
            backend,
            step: "encrypt",
            detail: format!("{} bytes, more than AES-GCM takes", plaintext.len()),
        }
    })?;
    // Encrypted in place: what is left in the buffer is no longer the secret.
    Ok(std::mem::take(&mut *buffer))
}

/// AES-256-GCM decryption of what [`aes256_gcm_seal`] returned, into a pinned buffer.
///
/// # Errors
/// [`SealError::Unauthentic`] (with `session`) when the tag does not verify,
/// [`SealError::Backend`] for a key of another size.
pub fn aes256_gcm_open(
    backend: &'static str,
    session: u64,
    key: &[u8],
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, SealError> {
    let cipher = cipher(backend, key)?;
    // Decrypted in place, then copied into an exact pinned buffer and wiped.
    let mut buffer = Zeroizing::new(sealed.to_vec());
    cipher
        .decrypt_in_place(&Array::from(*nonce), aad, &mut *buffer)
        .map_err(|_| SealError::Unauthentic { backend, session })?;
    Ok(SecretBytes::new(buffer.to_vec()))
}

fn cipher(backend: &'static str, key: &[u8]) -> Result<Aes256Gcm, SealError> {
    Aes256Gcm::new_from_slice(key).map_err(|_| SealError::Backend {
        backend,
        step: "load the session key",
        detail: format!("a key of {} bytes, expected {SESSION_KEY_LEN}", key.len()),
    })
}

/// The fallback sealer: session keys in pinned memory of this process.
#[derive(Debug, Clone, Copy, Default)]
pub struct InProcessSealer;

impl MemorySealer for InProcessSealer {
    fn backend(&self) -> &'static str {
        IN_PROCESS_BACKEND
    }

    fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
        let mut key = SecretBytes::new(vec![0; SESSION_KEY_LEN]);
        random_bytes(IN_PROCESS_BACKEND, key.expose_mut())?;
        Ok(Box::new(InProcessKey { key }))
    }
}

/// A session key of [`InProcessSealer`].
struct InProcessKey {
    key: SecretBytes,
}

impl SessionKey for InProcessKey {
    fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        aes256_gcm_seal(IN_PROCESS_BACKEND, self.key.expose(), nonce, aad, plaintext)
    }

    fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, SealError> {
        // The session id is the associated data, so the error can name it.
        let session = aad.try_into().map_or(0, u64::from_le_bytes);
        aes256_gcm_open(IN_PROCESS_BACKEND, session, self.key.expose(), nonce, aad, sealed)
    }
}

/// What a session and the values it sealed share. Dropping it destroys the key.
struct SessionInner {
    id: u64,
    backend: &'static str,
    key: Box<dyn SessionKey>,
}

/// A session id no other session of this process had.
fn next_session_id() -> u64 {
    static LAST_SESSION_ID: AtomicU64 = AtomicU64::new(0);
    LAST_SESSION_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// A sealing session: one key, for the secrets of one unlock or one retention. Dropping it
/// destroys the key, and every [`SealedValue`] it sealed fails to open from then on.
///
/// Not `Clone`: the owner decides when the session ends. A sealed value refers to its
/// session without keeping it alive.
pub struct SealingSession {
    inner: Arc<SessionInner>,
}

impl fmt::Debug for SealingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingSession")
            .field("id", &self.inner.id)
            .field("backend", &self.inner.backend)
            .finish()
    }
}

impl SealingSession {
    /// Starts a session with the registered sealer, or in the process's memory when none
    /// is registered. A registered sealer that fails is recorded (see
    /// [`sealing_fallbacks`]) and the session starts in the process's memory: a vault that
    /// would not unlock for want of a sealed key protects nothing.
    ///
    /// # Errors
    /// [`SealError::Backend`] when even the fallback fails: no random bytes.
    pub fn start() -> Result<Self, SealError> {
        if let Some(sealer) = MEMORY_SEALER.get() {
            match Self::with_sealer(*sealer) {
                Ok(session) => return Ok(session),
                Err(error) => record_fallback(error),
            }
        }
        Self::with_sealer(&InProcessSealer)
    }

    /// Starts a session whose key `sealer` holds.
    ///
    /// # Errors
    /// The sealer's error.
    pub fn with_sealer(sealer: &dyn MemorySealer) -> Result<Self, SealError> {
        let key = sealer.session_key()?;
        let inner = SessionInner { id: next_session_id(), backend: sealer.backend(), key };
        Ok(Self { inner: Arc::new(inner) })
    }

    /// The session's id, unique in the process.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// The backend that holds the session's key.
    #[must_use]
    pub fn backend(&self) -> &'static str {
        self.inner.backend
    }

    /// Seals `plaintext` under this session, with a fresh random nonce.
    ///
    /// # Errors
    /// [`SealError::Backend`] when the random source or the backend fails.
    pub fn seal(&self, plaintext: &[u8]) -> Result<SealedValue, SealError> {
        let mut nonce = [0u8; SEAL_NONCE_LEN];
        random_bytes(self.inner.backend, &mut nonce)?;
        let ciphertext = self.inner.key.seal(&nonce, &self.inner.id.to_le_bytes(), plaintext)?;
        Ok(SealedValue {
            session: Arc::downgrade(&self.inner),
            session_id: self.inner.id,
            secret_len: plaintext.len(),
            nonce,
            ciphertext: ciphertext.into_boxed_slice(),
        })
    }

    /// Opens `value` with this session's key.
    ///
    /// # Errors
    /// [`SealError::OtherSession`] for a value another session sealed,
    /// [`SealError::Unauthentic`] for one that was altered, [`SealError::Backend`] when the
    /// backend fails.
    pub fn unseal(&self, value: &SealedValue) -> Result<SecretBytes, SealError> {
        self.inner.unseal(value)
    }
}

impl SessionInner {
    fn unseal(&self, value: &SealedValue) -> Result<SecretBytes, SealError> {
        if value.session_id != self.id {
            return Err(SealError::OtherSession { session: self.id, sealed_by: value.session_id });
        }
        // The id is checked above for a clear error; as associated data it also makes a
        // value of another session fail to authenticate if the check were ever wrong.
        self.key.open(&value.nonce, &self.id.to_le_bytes(), &value.ciphertext)
    }
}

/// A secret sealed by a [`SealingSession`]: the ciphertext, its nonce and its session's id.
///
/// It refers to its session without keeping it alive, so [`SealedValue::unseal`] works
/// for exactly as long as the session's owner keeps the session.
pub struct SealedValue {
    session: Weak<SessionInner>,
    session_id: u64,
    /// The secret's length, kept apart: a backend that seals in parts adds a tag per part,
    /// so the ciphertext's length does not tell it.
    secret_len: usize,
    nonce: [u8; SEAL_NONCE_LEN],
    ciphertext: Box<[u8]>,
}

impl fmt::Debug for SealedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedValue(session {}, {} bytes)", self.session_id, self.len())
    }
}

impl SealedValue {
    /// Opens the value with the session that sealed it, into a pinned buffer for one use.
    ///
    /// # Errors
    /// [`SealError::SessionEnded`] once the session was dropped; otherwise as
    /// [`SealingSession::unseal`].
    pub fn unseal(&self) -> Result<SecretBytes, SealError> {
        let session =
            self.session.upgrade().ok_or(SealError::SessionEnded { session: self.session_id })?;
        session.unseal(self)
    }

    /// The id of the session that sealed it.
    #[must_use]
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// The length of the secret it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.secret_len
    }

    /// True when the secret it holds is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether its session still exists, without opening anything.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.session.strong_count() > 0
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    /// A sealer whose session keys can be told to fail, standing in for a platform backend
    /// whose system call is refused. Its keys run the in-process cipher.
    struct ScriptedSealer {
        refuse_sessions: AtomicBool,
        refuse_operations: Arc<AtomicBool>,
    }

    impl ScriptedSealer {
        fn new() -> Self {
            Self {
                refuse_sessions: AtomicBool::new(false),
                refuse_operations: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    struct ScriptedKey {
        inner: Box<dyn SessionKey>,
        refuse: Arc<AtomicBool>,
    }

    const SCRIPTED: &str = "scripted";

    fn refused(step: &'static str) -> SealError {
        SealError::Backend { backend: SCRIPTED, step, detail: "refused by the test".to_owned() }
    }

    impl SessionKey for ScriptedKey {
        fn seal(
            &self,
            nonce: &[u8; SEAL_NONCE_LEN],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, SealError> {
            if self.refuse.load(Ordering::Relaxed) {
                return Err(refused("seal"));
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
                return Err(refused("open"));
            }
            self.inner.open(nonce, aad, sealed)
        }
    }

    impl MemorySealer for ScriptedSealer {
        fn backend(&self) -> &'static str {
            SCRIPTED
        }

        fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
            if self.refuse_sessions.load(Ordering::Relaxed) {
                return Err(refused("start a session"));
            }
            Ok(Box::new(ScriptedKey {
                inner: InProcessSealer.session_key()?,
                refuse: Arc::clone(&self.refuse_operations),
            }))
        }
    }

    #[test]
    fn a_sealed_value_opens_to_what_was_sealed_and_hides_it() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let secret = b"correct horse battery staple";
        let sealed = session.seal(secret).unwrap();

        assert_eq!(sealed.unseal().unwrap().expose(), secret);
        assert_eq!(session.unseal(&sealed).unwrap().expose(), secret);
        assert_eq!(sealed.len(), secret.len());
        assert!(!sealed.is_empty() && sealed.is_open());
        assert_eq!(sealed.session_id(), session.id());
        assert_eq!(session.backend(), IN_PROCESS_BACKEND);
        assert!(
            !sealed.ciphertext.windows(secret.len()).any(|window| window == secret),
            "(sealed bytes): expected no plaintext in them"
        );
        assert_eq!(
            format!("{sealed:?}"),
            format!("SealedValue(session {}, 28 bytes)", session.id())
        );
    }

    #[test]
    fn each_value_gets_its_own_nonce() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let first = session.seal(b"same").unwrap();
        let second = session.seal(b"same").unwrap();
        assert_ne!(first.nonce, second.nonce, "(nonces): expected one per value");
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    #[test]
    fn a_value_fails_to_open_once_its_session_is_dropped() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let id = session.id();
        let sealed = session.seal(b"gone with the session").unwrap();
        drop(session);

        assert!(!sealed.is_open());
        let error = sealed.unseal().unwrap_err();
        assert_eq!(error, SealError::SessionEnded { session: id });
        assert_eq!(
            error.to_string(),
            format!(
                "(sealed secret): expected its sealing session {id} open | received: a session \
                 that ended, as a lock or the end of a retention ends it"
            )
        );
    }

    #[test]
    fn a_value_sealed_by_one_session_fails_in_another() {
        let first = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let second = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let sealed = first.seal(b"first's").unwrap();

        let error = second.unseal(&sealed).unwrap_err();
        assert_eq!(error, SealError::OtherSession { session: second.id(), sealed_by: first.id() });

        // Past the id check, the other key and associated data do not authenticate either.
        let forged = SealedValue {
            session: Arc::downgrade(&second.inner),
            session_id: second.id(),
            secret_len: sealed.secret_len,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext.clone(),
        };
        assert_eq!(
            forged.unseal().unwrap_err(),
            SealError::Unauthentic { backend: IN_PROCESS_BACKEND, session: second.id() }
        );
    }

    #[test]
    fn an_altered_value_is_an_error_not_garbage() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let mut sealed = session.seal(b"do not touch").unwrap();
        if let Some(byte) = sealed.ciphertext.first_mut() {
            *byte ^= 1;
        }
        assert_eq!(
            sealed.unseal().unwrap_err(),
            SealError::Unauthentic { backend: IN_PROCESS_BACKEND, session: session.id() }
        );
    }

    #[test]
    fn sessions_get_distinct_ids_and_an_empty_secret_round_trips() {
        let one = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let two = SealingSession::with_sealer(&InProcessSealer).unwrap();
        assert_ne!(one.id(), two.id());
        let empty = one.seal(b"").unwrap();
        assert!(empty.is_empty());
        assert!(empty.unseal().unwrap().is_empty());
        assert!(format!("{one:?}").contains("in-process"));
    }

    #[test]
    fn a_backend_failure_names_the_backend_and_the_step() {
        let sealer = ScriptedSealer::new();
        let session = SealingSession::with_sealer(&sealer).unwrap();
        assert_eq!(session.backend(), SCRIPTED);
        let sealed = session.seal(b"x").unwrap();

        sealer.refuse_operations.store(true, Ordering::Relaxed);
        let error = sealed.unseal().unwrap_err();
        assert_eq!(
            error.to_string(),
            "(memory sealing, scripted): expected to open | received: refused by the test"
        );
        assert_eq!(session.seal(b"y").unwrap_err(), refused("seal"));

        sealer.refuse_sessions.store(true, Ordering::Relaxed);
        assert_eq!(SealingSession::with_sealer(&sealer).unwrap_err(), refused("start a session"));
    }

    /// A sealer whose keys add a second tag's worth of bytes to what they seal, as a backend
    /// that seals a long value in two parts does.
    struct TwoPartSealer;

    struct TwoPartKey {
        inner: Box<dyn SessionKey>,
    }

    impl SessionKey for TwoPartKey {
        fn seal(
            &self,
            nonce: &[u8; SEAL_NONCE_LEN],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, SealError> {
            let mut sealed = self.inner.seal(nonce, aad, plaintext)?;
            sealed.extend_from_slice(&[0; SEAL_TAG_LEN]);
            Ok(sealed)
        }

        fn open(
            &self,
            nonce: &[u8; SEAL_NONCE_LEN],
            aad: &[u8],
            sealed: &[u8],
        ) -> Result<SecretBytes, SealError> {
            let first_part = sealed.get(..sealed.len().saturating_sub(SEAL_TAG_LEN));
            self.inner.open(nonce, aad, first_part.unwrap_or_default())
        }
    }

    impl MemorySealer for TwoPartSealer {
        fn backend(&self) -> &'static str {
            "two-part"
        }

        fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
            Ok(Box::new(TwoPartKey { inner: InProcessSealer.session_key()? }))
        }
    }

    #[test]
    fn a_value_sealed_in_parts_still_tells_the_secret_s_length() {
        let session = SealingSession::with_sealer(&TwoPartSealer).unwrap();
        let sealed = session.seal(b"twelve bytes").unwrap();
        assert_eq!(
            sealed.len(),
            12,
            "(length of a value sealed with two tags): expected the secret's 12 bytes"
        );
        assert_eq!(sealed.unseal().unwrap().expose(), b"twelve bytes");
    }

    #[test]
    fn a_key_of_the_wrong_size_is_refused() {
        let error = aes256_gcm_seal("test", &[0; 16], &[0; SEAL_NONCE_LEN], b"", b"x").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(memory sealing, test): expected to load the session key | received: a key of 16 \
             bytes, expected 32"
        );
    }

    #[test]
    fn start_falls_back_to_the_process_and_records_why() {
        // The registered sealer is process-wide; this test binary registers this one only.
        static REFUSING: OnceLock<ScriptedSealer> = OnceLock::new();
        let sealer = REFUSING.get_or_init(ScriptedSealer::new);
        assert!(set_memory_sealer(sealer) || registered_backend() == Some(SCRIPTED));
        assert_eq!(registered_backend(), Some(SCRIPTED));

        let session = SealingSession::start().unwrap();
        assert_eq!(session.backend(), SCRIPTED, "(working sealer): expected its sessions");

        sealer.refuse_sessions.store(true, Ordering::Relaxed);
        let fallback = SealingSession::start().unwrap();
        sealer.refuse_sessions.store(false, Ordering::Relaxed);
        assert_eq!(fallback.backend(), IN_PROCESS_BACKEND);
        assert_eq!(
            fallback.seal(b"still sealed").unwrap().unseal().unwrap().expose(),
            b"still sealed"
        );
        let fallbacks = sealing_fallbacks().unwrap();
        assert!(fallbacks.count >= 1);
        assert_eq!(fallbacks.latest, refused("start a session"));
    }
}
