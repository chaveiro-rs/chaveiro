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
//! A read that seals many values at once calls [`SealingSession::seal_all`], with which
//! such a backend takes the key out once per bounded batch rather than once per value.
//!
//! Without a registered sealer, or when the registered one fails to start a session, the
//! session key is a pinned [`SecretBytes`] in the process ([`IN_PROCESS_BACKEND`]): the
//! secrets are then sealed under a key that sits beside them, which keeps them out of a
//! casual look at memory and nothing more. [`sealing_fallbacks`] counts such sessions so
//! the daemon can say so.
//!
//! Each value carries the id of the session that sealed it, as associated data of the
//! cipher, and a nonce of its own: the session counts its values, and since every session
//! draws a key of its own, a count never repeats under one key. A value handed to another
//! session, or whose session has ended, is an error, never garbage.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::array::Array;
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::Zeroizing;

use crate::secret::{SecretBytes, scrub_call_stack};

/// Size of a session key: AES-256.
pub const SESSION_KEY_LEN: usize = 32;
/// Size of the nonce of each sealed value: the 96 bits of AES-GCM.
pub const SEAL_NONCE_LEN: usize = 12;
/// Size of the authentication tag a sealed value carries.
pub const SEAL_TAG_LEN: usize = 16;
/// The name of the fallback backend: the session key in the process's own pinned memory.
pub const IN_PROCESS_BACKEND: &str = "in-process";
/// The most values one use of a session key seals in [`SealingSession::seal_all`].
pub const SEAL_BATCH_VALUES: usize = 256;
/// The most plaintext bytes one use of a session key seals in [`SealingSession::seal_all`]:
/// AES-GCM goes through them in tens of microseconds, so a backend that takes its key out
/// for a batch does not leave it out for long. A longer value is a batch of its own.
pub const SEAL_BATCH_BYTES: usize = 64 * 1024;

/// One value of a batch that [`SessionKey::seal_batch`] seals: the nonce it is sealed with,
/// and the secret. No `Debug`: it holds the secret.
#[derive(Clone, Copy)]
pub struct BatchValue<'a> {
    /// The value's own nonce.
    pub nonce: [u8; SEAL_NONCE_LEN],
    /// What is sealed.
    pub plaintext: &'a [u8],
}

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

    /// Seals each of `values` with `aad`, as [`SessionKey::seal`] seals one, and returns
    /// what each sealed to, in order. A backend that keeps the key protected between
    /// operations takes it out once for the batch, and wipes what the cipher left on the
    /// stack after. [`SealingSession::seal_all`] keeps a batch within [`SEAL_BATCH_VALUES`]
    /// and [`SEAL_BATCH_BYTES`].
    ///
    /// # Errors
    /// [`SealError::Backend`] when the backend fails; nothing of the batch is returned then.
    fn seal_batch(&self, aad: &[u8], values: &[BatchValue<'_>]) -> Result<Vec<Vec<u8>>, SealError>;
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
/// The cipher leaves its key schedule and the last bytes of the secret on the stack, so the
/// backend calls [`scrub_call_stack`] after this, as after the two functions below. None of
/// them is inlined: what they leave would then lie in the caller's own frame, which that
/// wipe does not reach.
///
/// # Errors
/// [`SealError::Backend`] naming `backend` for a key that is not [`SESSION_KEY_LEN`] bytes.
#[inline(never)]
pub fn aes256_gcm_seal(
    backend: &'static str,
    key: &[u8],
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    seal_with(backend, &cipher(backend, key)?, nonce, aad, plaintext)
}

/// [`aes256_gcm_seal`] of each of `values`, with one cipher for all of them: the key
/// schedule is worked out once for the batch. For a backend's
/// [`SessionKey::seal_batch`].
///
/// # Errors
/// As [`aes256_gcm_seal`].
#[inline(never)]
pub fn aes256_gcm_seal_batch(
    backend: &'static str,
    key: &[u8],
    aad: &[u8],
    values: &[BatchValue<'_>],
) -> Result<Vec<Vec<u8>>, SealError> {
    let cipher = cipher(backend, key)?;
    values
        .iter()
        .map(|value| seal_with(backend, &cipher, &value.nonce, aad, value.plaintext))
        .collect()
}

fn seal_with(
    backend: &'static str,
    cipher: &Aes256Gcm,
    nonce: &[u8; SEAL_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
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
#[inline(never)]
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

impl InProcessKey {
    /// Runs `operation` with the key, and wipes the stack it used. The key is in the process
    /// all along, but a second copy in the cipher's key schedule need not stay there, nor
    /// the end of the secret.
    #[inline(never)]
    fn with_key<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        let result = operation(self.key.expose());
        scrub_call_stack();
        result
    }
}

impl SessionKey for InProcessKey {
    fn seal(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        self.with_key(|key| aes256_gcm_seal(IN_PROCESS_BACKEND, key, nonce, aad, plaintext))
    }

    fn open(
        &self,
        nonce: &[u8; SEAL_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<SecretBytes, SealError> {
        // The session id is the associated data, so the error can name it.
        let session = aad.try_into().map_or(0, u64::from_le_bytes);
        self.with_key(|key| aes256_gcm_open(IN_PROCESS_BACKEND, session, key, nonce, aad, sealed))
    }

    fn seal_batch(&self, aad: &[u8], values: &[BatchValue<'_>]) -> Result<Vec<Vec<u8>>, SealError> {
        self.with_key(|key| aes256_gcm_seal_batch(IN_PROCESS_BACKEND, key, aad, values))
    }
}

/// What a session and the values it sealed share. Dropping it destroys the key.
struct SessionInner {
    id: u64,
    backend: &'static str,
    key: Box<dyn SessionKey>,
    /// How many nonces the session handed out: the counter in the next one.
    nonces_used: AtomicU64,
}

impl SessionInner {
    /// The nonce of the next value this session seals: a count of the values before it, in
    /// the first eight bytes, big-endian, and four zero bytes.
    ///
    /// A counter is enough because each session draws a key of its own and no other
    /// session's values are sealed under it: a nonce is never used twice with one key. The
    /// four zero bytes leave room for a backend that seals a long value in parts and mixes
    /// the part's index into the last four bytes (AF_ALG): part nonces of one value never
    /// meet another value's.
    fn next_nonce(&self) -> Result<[u8; SEAL_NONCE_LEN], SealError> {
        let counter = self
            .nonces_used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| used.checked_add(1))
            .map_err(|_| SealError::Backend {
                backend: self.backend,
                step: "count a nonce",
                detail: format!("the session sealed {} values, all its nonces", u64::MAX),
            })?;
        let mut nonce = [0u8; SEAL_NONCE_LEN];
        nonce[..8].copy_from_slice(&counter.to_be_bytes());
        Ok(nonce)
    }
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
        let inner = SessionInner {
            id: next_session_id(),
            backend: sealer.backend(),
            key,
            nonces_used: AtomicU64::new(0),
        };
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

    /// Seals `plaintext` under this session, with the session's next nonce.
    ///
    /// # Errors
    /// [`SealError::Backend`] when the backend fails, or the session ran out of nonces.
    pub fn seal(&self, plaintext: &[u8]) -> Result<SealedValue, SealError> {
        let nonce = self.inner.next_nonce()?;
        let ciphertext = self.inner.key.seal(&nonce, &self.inner.id.to_le_bytes(), plaintext)?;
        Ok(SealedValue {
            session: Arc::downgrade(&self.inner),
            session_id: self.inner.id,
            secret_len: plaintext.len(),
            nonce,
            ciphertext: ciphertext.into_boxed_slice(),
        })
    }

    /// Seals each of `plaintexts` under this session, as [`SealingSession::seal`] seals
    /// one, and returns the sealed values in order. The backend takes the session key out
    /// once per batch of at most [`SEAL_BATCH_VALUES`] values and [`SEAL_BATCH_BYTES`]
    /// bytes, rather than once per value: for a read that seals thousands of values.
    ///
    /// # Errors
    /// As [`SealingSession::seal`].
    pub fn seal_all(&self, plaintexts: &[&[u8]]) -> Result<Vec<SealedValue>, SealError> {
        let aad = self.inner.id.to_le_bytes();
        let mut sealed = Vec::with_capacity(plaintexts.len());
        for batch in seal_batches(plaintexts) {
            let values = batch
                .iter()
                .map(|plaintext| Ok(BatchValue { nonce: self.inner.next_nonce()?, plaintext }))
                .collect::<Result<Vec<_>, SealError>>()?;
            let ciphertexts = self.inner.key.seal_batch(&aad, &values)?;
            if ciphertexts.len() != values.len() {
                return Err(SealError::Backend {
                    backend: self.inner.backend,
                    step: "seal a batch",
                    detail: format!(
                        "{} sealed values, expected one for each of {}",
                        ciphertexts.len(),
                        values.len()
                    ),
                });
            }
            sealed.extend(values.iter().zip(ciphertexts).map(|(value, ciphertext)| SealedValue {
                session: Arc::downgrade(&self.inner),
                session_id: self.inner.id,
                secret_len: value.plaintext.len(),
                nonce: value.nonce,
                ciphertext: ciphertext.into_boxed_slice(),
            }));
        }
        Ok(sealed)
    }

    /// [`SealingSession::seal_all`] of a fixed number of values, for a caller that names
    /// each: `let [key, canary] = session.seal_each([key, canary])?`.
    ///
    /// # Errors
    /// As [`SealingSession::seal_all`].
    pub fn seal_each<const N: usize>(
        &self,
        plaintexts: [&[u8]; N],
    ) -> Result<[SealedValue; N], SealError> {
        // `seal_all` returns one value for each it is given, so the conversion holds.
        self.seal_all(&plaintexts)?.try_into().map_err(|sealed: Vec<SealedValue>| {
            SealError::Backend {
                backend: self.inner.backend,
                step: "seal a batch",
                detail: format!("{} sealed values, expected {N}", sealed.len()),
            }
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

/// Splits `plaintexts` into the batches [`SealingSession::seal_all`] hands the backend:
/// consecutive values, at most [`SEAL_BATCH_VALUES`] of them and [`SEAL_BATCH_BYTES`] bytes
/// in all, except a single value longer than that, which is a batch of its own.
fn seal_batches<'p, 'a>(plaintexts: &'p [&'a [u8]]) -> impl Iterator<Item = &'p [&'a [u8]]> {
    let mut rest = plaintexts;
    std::iter::from_fn(move || {
        let first = rest.first()?;
        let mut bytes = first.len();
        let mut end = 1;
        while let Some(next) = rest.get(end) {
            if end == SEAL_BATCH_VALUES || bytes + next.len() > SEAL_BATCH_BYTES {
                break;
            }
            bytes += next.len();
            end += 1;
        }
        let (batch, after) = rest.split_at(end);
        rest = after;
        Some(batch)
    })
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
    /// It records the size of each batch its keys seal.
    struct ScriptedSealer {
        refuse_sessions: AtomicBool,
        refuse_operations: Arc<AtomicBool>,
        batch_sizes: Arc<Mutex<Vec<usize>>>,
    }

    impl ScriptedSealer {
        fn new() -> Self {
            Self {
                refuse_sessions: AtomicBool::new(false),
                refuse_operations: Arc::new(AtomicBool::new(false)),
                batch_sizes: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn batch_sizes(&self) -> Vec<usize> {
            self.batch_sizes.lock().unwrap().clone()
        }
    }

    struct ScriptedKey {
        inner: Box<dyn SessionKey>,
        refuse: Arc<AtomicBool>,
        batch_sizes: Arc<Mutex<Vec<usize>>>,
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

        fn seal_batch(
            &self,
            aad: &[u8],
            values: &[BatchValue<'_>],
        ) -> Result<Vec<Vec<u8>>, SealError> {
            if self.refuse.load(Ordering::Relaxed) {
                return Err(refused("seal a batch"));
            }
            self.batch_sizes.lock().unwrap().push(values.len());
            self.inner.seal_batch(aad, values)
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
                batch_sizes: Arc::clone(&self.batch_sizes),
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
    fn nonces_count_the_session_s_values_and_leave_the_last_four_bytes_zero() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let single = session.seal(b"one").unwrap();
        let batch = session.seal_all(&[b"two", b"three"]).unwrap();
        let nonces: Vec<[u8; SEAL_NONCE_LEN]> =
            std::iter::once(&single).chain(&batch).map(|value| value.nonce).collect();
        let expected: Vec<[u8; SEAL_NONCE_LEN]> = (0u64..3)
            .map(|count| {
                let mut nonce = [0; SEAL_NONCE_LEN];
                nonce[..8].copy_from_slice(&count.to_be_bytes());
                nonce
            })
            .collect();
        assert_eq!(nonces, expected, "(nonces of three values): expected the counts 0, 1, 2");

        // Another session counts from 0 again, under a key of its own.
        let other = SealingSession::with_sealer(&InProcessSealer).unwrap();
        assert_eq!(other.seal(b"one").unwrap().nonce, expected[0]);
    }

    #[test]
    fn a_session_that_used_every_nonce_refuses_to_seal_again() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        session.inner.nonces_used.store(u64::MAX - 1, Ordering::Relaxed);
        let last = session.seal(b"last").unwrap();
        assert_eq!(last.nonce[..8], u64::MAX.wrapping_sub(1).to_be_bytes());
        let error = session.seal(b"one too many").unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "(memory sealing, in-process): expected to count a nonce | received: the \
                 session sealed {} values, all its nonces",
                u64::MAX
            )
        );
        assert!(
            session.seal_all(&[b"x"]).is_err(),
            "(batch past the last nonce): expected an error"
        );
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

        fn seal_batch(
            &self,
            aad: &[u8],
            values: &[BatchValue<'_>],
        ) -> Result<Vec<Vec<u8>>, SealError> {
            values.iter().map(|value| self.seal(&value.nonce, aad, value.plaintext)).collect()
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
    fn seal_all_seals_each_value_as_seal_does_in_order() {
        let session = SealingSession::with_sealer(&InProcessSealer).unwrap();
        let plaintexts: [&[u8]; 4] = [b"first", b"", b"third secret", b"first"];
        let sealed = session.seal_all(&plaintexts).unwrap();

        assert_eq!(sealed.len(), plaintexts.len());
        for (value, plaintext) in sealed.iter().zip(plaintexts) {
            assert_eq!(value.unseal().unwrap().expose(), plaintext);
            assert_eq!(value.len(), plaintext.len());
            assert_eq!(value.session_id(), session.id());
        }
        assert_ne!(sealed[0].nonce, sealed[3].nonce, "(equal values): expected a nonce each");
        assert_ne!(sealed[0].ciphertext, sealed[3].ciphertext);
        assert!(session.seal_all(&[]).unwrap().is_empty());
        drop(session);
        assert!(!sealed[2].is_open(), "(after the session): expected the batch's values closed");
    }

    #[test]
    fn seal_each_names_each_sealed_value_in_one_batch() {
        let sealer = ScriptedSealer::new();
        let session = SealingSession::with_sealer(&sealer).unwrap();
        let [key, canary] = session.seal_each([b"digest", b"canary"]).unwrap();
        assert_eq!(key.unseal().unwrap().expose(), b"digest");
        assert_eq!(canary.unseal().unwrap().expose(), b"canary");
        assert_eq!(sealer.batch_sizes(), [2], "(batches for two named values): expected one");
    }

    #[test]
    fn seal_all_takes_the_key_out_once_per_bounded_batch() {
        let sealer = ScriptedSealer::new();
        let session = SealingSession::with_sealer(&sealer).unwrap();
        let small = [7u8; 16];
        let plaintexts = vec![&small[..]; SEAL_BATCH_VALUES + 10];
        session.seal_all(&plaintexts).unwrap();
        assert_eq!(
            sealer.batch_sizes(),
            [SEAL_BATCH_VALUES, 10],
            "(batches of {} small values): expected {SEAL_BATCH_VALUES} values at most each",
            plaintexts.len()
        );
    }

    #[test]
    fn a_batch_ends_before_its_bytes_pass_the_bound_and_a_long_value_goes_alone() {
        let half = vec![1u8; SEAL_BATCH_BYTES / 2];
        let long = vec![2u8; SEAL_BATCH_BYTES + 1];
        let plaintexts: [&[u8]; 5] = [&half, &half, &half, &long, b"x"];
        let sizes: Vec<usize> = seal_batches(&plaintexts).map(<[_]>::len).collect();
        assert_eq!(
            sizes,
            [2, 1, 1, 1],
            "(batches of two halves, a half, a long value and a byte): expected [2, 1, 1, 1]"
        );
        assert_eq!(seal_batches(&[]).count(), 0);
    }

    #[test]
    fn a_batch_the_backend_refuses_is_an_error_and_seals_nothing() {
        let sealer = ScriptedSealer::new();
        let session = SealingSession::with_sealer(&sealer).unwrap();
        sealer.refuse_operations.store(true, Ordering::Relaxed);
        let error = session.seal_all(&[b"a", b"b"]).unwrap_err();
        assert_eq!(error, refused("seal a batch"));
    }

    /// A key whose batches come back one value short, as a broken backend's would.
    struct ShortBatchKey;

    impl SessionKey for ShortBatchKey {
        fn seal(
            &self,
            _nonce: &[u8; SEAL_NONCE_LEN],
            _aad: &[u8],
            _plaintext: &[u8],
        ) -> Result<Vec<u8>, SealError> {
            Err(refused("seal"))
        }

        fn open(
            &self,
            _nonce: &[u8; SEAL_NONCE_LEN],
            _aad: &[u8],
            _sealed: &[u8],
        ) -> Result<SecretBytes, SealError> {
            Err(refused("open"))
        }

        fn seal_batch(
            &self,
            _aad: &[u8],
            values: &[BatchValue<'_>],
        ) -> Result<Vec<Vec<u8>>, SealError> {
            Ok(vec![vec![0; SEAL_TAG_LEN]; values.len().saturating_sub(1)])
        }
    }

    struct ShortBatchSealer;

    impl MemorySealer for ShortBatchSealer {
        fn backend(&self) -> &'static str {
            "short-batch"
        }

        fn session_key(&self) -> Result<Box<dyn SessionKey>, SealError> {
            Ok(Box::new(ShortBatchKey))
        }
    }

    #[test]
    fn a_batch_that_comes_back_short_is_an_error() {
        let session = SealingSession::with_sealer(&ShortBatchSealer).unwrap();
        let error = session.seal_all(&[b"a", b"b"]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(memory sealing, short-batch): expected to seal a batch | received: 1 sealed \
             values, expected one for each of 2"
        );
    }

    #[test]
    fn the_batch_cipher_seals_as_the_single_one_does() {
        let key = [3u8; SESSION_KEY_LEN];
        let values = [
            BatchValue { nonce: [1; SEAL_NONCE_LEN], plaintext: b"one" },
            BatchValue { nonce: [2; SEAL_NONCE_LEN], plaintext: b"two" },
        ];
        let batch = aes256_gcm_seal_batch("test", &key, b"aad", &values).unwrap();
        for (sealed, value) in batch.iter().zip(&values) {
            assert_eq!(
                sealed,
                &aes256_gcm_seal("test", &key, &value.nonce, b"aad", value.plaintext).unwrap()
            );
        }
        assert!(aes256_gcm_seal_batch("test", &[0; 16], b"", &values).is_err());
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
