// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys as the agent sees them: a public half that is always available, and a private half
//! that a [`KeySource`] produces when the right secret is typed.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chaveiro_core::audit::AuditEvent;
use chaveiro_core::engine::Protection;
use chaveiro_core::policy::{KeyPolicy, OriginRule};
use chaveiro_core::secret::SecretBytes;
use chaveiro_prompt_proto as proto;
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{EcdsaCurve, HashAlg, PrivateKey, PublicKey};

use crate::device::SigningSource;

/// Largest private key file read. An RSA 16384 key in OpenSSH format is under 13 KiB.
pub const MAX_KEY_FILE_SIZE: u64 = 64 * 1024;

/// The public half of a key, in the forms the agent needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// The key in SSH wire encoding, as listed to clients and named in sign requests.
    pub blob: Vec<u8>,
    /// `SHA256:...` fingerprint.
    pub fingerprint: String,
    /// Human-readable algorithm: `ED25519`, `ECDSA P-256`, `RSA 3072`.
    pub algorithm: String,
    /// The comment stored with the key. Empty for an encrypted key file, which keeps its
    /// comment in the encrypted part; the agent lists such a key under its configured name.
    pub comment: String,
}

impl PublicKeyInfo {
    /// Describes `public_key`.
    ///
    /// Fails for algorithms the agent does not sign with: DSA, FIDO security keys (`sk-`)
    /// and anything newer than this build knows. A security key is described by its own
    /// [`crate::security_key::SecurityKeyFile`] instead, since only its source signs: a vault
    /// item or a private key file naming one could never be served.
    pub fn new(public_key: &PublicKey) -> Result<Self, KeyError> {
        let algorithm = match public_key.key_data() {
            KeyData::Ed25519(_) => "ED25519".to_owned(),
            KeyData::Ecdsa(ecdsa) => match ecdsa.curve() {
                EcdsaCurve::NistP256 => "ECDSA P-256".to_owned(),
                EcdsaCurve::NistP384 => "ECDSA P-384".to_owned(),
                EcdsaCurve::NistP521 => "ECDSA P-521".to_owned(),
            },
            KeyData::Rsa(rsa) => format!("RSA {}", rsa.key_size()),
            other => return Err(KeyError::UnsupportedAlgorithm(other.algorithm().to_string())),
        };
        Self::described(public_key, algorithm)
    }

    /// Describes the FIDO security key `public_key`, under the name `ssh-keygen -l` gives
    /// its algorithm.
    ///
    /// Fails for any other kind of key.
    pub(crate) fn of_security_key(public_key: &PublicKey) -> Result<Self, KeyError> {
        let algorithm = match public_key.key_data() {
            KeyData::SkEd25519(_) => "ED25519-SK",
            KeyData::SkEcdsaSha2NistP256(_) => "ECDSA-SK P-256",
            other => return Err(KeyError::NotSecurityKeyFile(other.algorithm().to_string())),
        };
        Self::described(public_key, algorithm.to_owned())
    }

    fn described(public_key: &PublicKey, algorithm: String) -> Result<Self, KeyError> {
        let blob = public_key
            .to_bytes()
            .map_err(|error| KeyError::Malformed(format!("public key does not encode: {error}")))?;
        Ok(Self {
            blob,
            fingerprint: public_key.fingerprint(HashAlg::Sha256).to_string(),
            algorithm,
            comment: public_key.comment().as_str_lossy().to_owned(),
        })
    }

    /// Describes the key in `line`, a public key as `ssh-keygen` writes it and as a vault
    /// item stores it: algorithm, base64 key and an optional comment.
    pub fn from_openssh_line(line: &str) -> Result<Self, KeyError> {
        let public_key = PublicKey::from_openssh(line.trim())
            .map_err(|error| KeyError::Malformed(format!("public key line: {error}")))?;
        Self::new(&public_key)
    }

    /// The key as a line for `authorized_keys`: algorithm, base64 key and `comment`.
    ///
    /// A line break or another control character in `comment` becomes a space, since the
    /// comment may be a name the user did not choose with this file format in mind.
    pub fn authorized_keys_line(&self, comment: &str) -> Result<String, KeyError> {
        let malformed = |error: ssh_key::Error| {
            KeyError::Malformed(format!("public key does not encode: {error}"))
        };
        let mut public_key = PublicKey::from_bytes(&self.blob).map_err(malformed)?;
        let comment: String = comment
            .chars()
            .map(|character| if character.is_control() { ' ' } else { character })
            .collect();
        public_key.set_comment(comment.trim());
        public_key.to_openssh().map_err(malformed)
    }
}

/// Why a key could not be loaded.
#[derive(Debug)]
pub enum KeyError {
    /// The file could not be read.
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        error: io::Error,
    },
    /// The contents are not a private key this agent can read.
    Malformed(String),
    /// The key is of a kind the agent does not sign with.
    UnsupportedAlgorithm(String),
    /// The file is not passphrase-encrypted and the key entry does not set
    /// `allow_unencrypted = true`.
    Unencrypted,
    /// The file is readable by other users.
    InsecurePermissions {
        /// The file's permission bits.
        mode: u32,
    },
    /// A FIDO security key where a private key was expected: a key file, a vault item or a
    /// KeePass entry that holds only the handle of a key its device keeps. The message names
    /// no source to serve it from, since it says the same wherever the key was found.
    SecurityKey,
    /// A private key where a FIDO security key file was expected. Holds the key's algorithm.
    NotSecurityKeyFile(String),
    /// A security key file with a passphrase. The file holds no secret, only the handle the
    /// device derives the key from, and the agent has nowhere to ask for that passphrase.
    EncryptedSecurityKeyFile,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => {
                write!(f, "(key file): expected a readable file at {} | received: {error}", path.display())
            }
            Self::Malformed(reason) => {
                write!(f, "(key file): expected an OpenSSH private key | received: {reason}")
            }
            Self::UnsupportedAlgorithm(algorithm) => write!(
                f,
                "(key algorithm): expected ssh-ed25519 | ecdsa-sha2-nistp256/384/521 | ssh-rsa | received: {algorithm}"
            ),
            Self::Unencrypted => f.write_str(
                "(key file): expected a passphrase-encrypted key | received: an unencrypted key (set allow_unencrypted = true to accept it)",
            ),
            Self::InsecurePermissions { mode } => write!(
                f,
                "(key file): expected permissions that deny group and others (0600) | received: {mode:04o}"
            ),
            Self::SecurityKey => f.write_str(
                "(private key): expected a key the agent signs with | received: a FIDO security key, whose private key stays on its device",
            ),
            Self::NotSecurityKeyFile(algorithm) => write!(
                f,
                "(key file): expected a FIDO security key file (sk-ssh-ed25519@openssh.com | sk-ecdsa-sha2-nistp256@openssh.com) | received: {algorithm}"
            ),
            Self::EncryptedSecurityKeyFile => f.write_str(
                "(security key file): expected a file without a passphrase | received: one with a passphrase (remove it with ssh-keygen -p -N \"\"; the file holds only the handle of the key on the device)",
            ),
        }
    }
}

impl std::error::Error for KeyError {}

/// Why a key could not be unlocked.
#[derive(Debug)]
pub enum UnlockError {
    /// The passphrase or master password is wrong. The user may try again.
    WrongSecret,
    /// The source needs a secret and none was given.
    SecretRequired,
    /// The key behind the source is no longer the one that was listed, for example because
    /// the file was replaced. Nothing is signed with a key the user did not see.
    KeyChanged,
    /// Anything else: the file vanished, the vault is unreachable.
    Unavailable(String),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSecret => f.write_str("wrong passphrase"),
            Self::SecretRequired => f.write_str("a passphrase is required"),
            Self::KeyChanged => f.write_str("the key changed since it was listed"),
            Self::Unavailable(reason) => write!(f, "the key is unavailable: {reason}"),
        }
    }
}

impl std::error::Error for UnlockError {}

/// Where a private key comes from.
///
/// The agent never holds a source's secret; it asks the source for the private key each
/// time one is needed and keeps the result only as long as the key's retention allows.
pub trait KeySource: Send + Sync {
    /// What protects the key at rest, which decides what the user is asked for.
    fn protection(&self) -> Protection;

    /// The vault the key lives in, for the dialog to name, when the agent serves several
    /// vaults. `None` for a key file and beside one vault.
    fn vault_name(&self) -> Option<String> {
        None
    }

    /// The private key, if the source can give it right now without a secret. A vault key
    /// returns it while the vault is unlocked; a file key never does. The agent asks only for
    /// a signature that was allowed, so a source may count each call as a use of the key.
    fn ready(&self) -> Option<SecretBytes> {
        None
    }

    /// Whether [`KeySource::ready`] is expected to return a key, without materializing it or
    /// counting a use. Status displays show it, and requests are decided with it.
    fn is_ready(&self) -> bool {
        false
    }

    /// Produces the private key in OpenSSH binary encoding, given the secret that
    /// [`KeySource::protection`] names.
    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError>;

    /// The policy the key carries, when the source knows it better than whoever listed
    /// the key.
    ///
    /// A vault key is listed with a cautious default while the vault is locked, because
    /// the item's own policy cannot be trusted before the vault is decrypted. Once it is,
    /// the source answers with the real one, and the agent decides with that from then
    /// on, even for a request whose dialog did the unlocking. `None` means the listed
    /// policy stands.
    fn policy_now(&self) -> Option<KeyPolicy> {
        None
    }

    /// The origins the local configuration names for this key, which the policy the key
    /// really carries may allow once [`KeySource::policy_now`] can tell.
    ///
    /// While a vault is locked its keys are listed as local only, so a forwarded request
    /// would be refused before the user could open the vault. A request from origins
    /// named here is offered the unlock instead, and then judged by the real policy. The
    /// local entry bounds who can make that dialog appear: a host the user never named
    /// on this machine is still refused without one. Empty by default.
    fn origins_named_locally(&self) -> Vec<OriginRule> {
        Vec::new()
    }

    /// A way to unlock the source without its secret, for the dialog that is about to ask
    /// for that secret: a system check the dialog runs beside the field, such as Windows
    /// Hello for the vault. Called only for a dialog that unlocks the source, from a
    /// prompter that runs such checks. Nothing by default.
    ///
    /// `give_up` is asked while the source waits for another such check to end; the offer
    /// is empty once it says so.
    fn quick_unlock(&self, give_up: &dyn Fn() -> bool) -> QuickUnlockOffer<'_> {
        let _ = give_up;
        QuickUnlockOffer::default()
    }

    /// The source the key comes from, when the configuration the user last approved does
    /// not name it: a dialog that asks for the source's secret says so before anything is
    /// typed. `None` by default, and for a source the user approved.
    fn unapproved_source(&self) -> Option<proto::UnapprovedVaultSource> {
        None
    }
}

/// Where a served key's private half is: given to the agent by a [`KeySource`], or kept
/// by a device that signs on request.
pub enum KeyBacking {
    /// The source gives the agent the private key, which the agent signs with.
    PrivateKey(Box<dyn KeySource>),
    /// The device keeps the private key and signs; the agent never holds it.
    Device(Box<dyn SigningSource>),
}

impl KeyBacking {
    /// What protects the key: what its [`KeySource`] says, or [`Protection::Device`].
    #[must_use]
    pub fn protection(&self) -> Protection {
        match self {
            Self::PrivateKey(source) => source.protection(),
            Self::Device(_) => Protection::Device,
        }
    }

    /// The source of a key the agent decrypts, `None` for a device key.
    #[must_use]
    pub fn private_key_source(&self) -> Option<&dyn KeySource> {
        match self {
            Self::PrivateKey(source) => Some(&**source),
            Self::Device(_) => None,
        }
    }

    /// See [`KeySource::vault_name`]. A device key lives in no vault.
    #[must_use]
    pub fn vault_name(&self) -> Option<String> {
        self.private_key_source().and_then(KeySource::vault_name)
    }

    /// See [`KeySource::is_ready`]. A device key is never decrypted, so never ready in
    /// that sense; the agent treats it as at hand without asking.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.private_key_source().is_some_and(KeySource::is_ready)
    }

    /// See [`KeySource::policy_now`]. A device key carries the policy it was listed with.
    #[must_use]
    pub fn policy_now(&self) -> Option<KeyPolicy> {
        self.private_key_source().and_then(KeySource::policy_now)
    }

    /// See [`KeySource::origins_named_locally`].
    #[must_use]
    pub fn origins_named_locally(&self) -> Vec<OriginRule> {
        self.private_key_source().map(KeySource::origins_named_locally).unwrap_or_default()
    }

    /// See [`KeySource::quick_unlock`]. A device key has nothing to unlock.
    #[must_use]
    pub fn quick_unlock(&self, give_up: &dyn Fn() -> bool) -> QuickUnlockOffer<'_> {
        self.private_key_source().map(|source| source.quick_unlock(give_up)).unwrap_or_default()
    }

    /// See [`KeySource::unapproved_source`].
    #[must_use]
    pub fn unapproved_source(&self) -> Option<proto::UnapprovedVaultSource> {
        self.private_key_source().and_then(KeySource::unapproved_source)
    }
}

impl fmt::Debug for KeyBacking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrivateKey(_) => "KeyBacking::PrivateKey",
            Self::Device(_) => "KeyBacking::Device",
        })
    }
}

/// What the dialog that asks for a source's secret is offered besides the field: see
/// [`KeySource::quick_unlock`].
#[derive(Default)]
pub struct QuickUnlockOffer<'source> {
    /// The check the dialog runs, and the unlock its answer finishes. `None` when there
    /// is nothing to offer: the dialog asks for the secret alone.
    pub check: Option<(proto::QuickUnlock, Box<dyn StartedQuickUnlock + 'source>)>,
    /// One line the dialog shows above the field, such as why quick unlock turned off.
    pub notice: Option<String>,
}

impl fmt::Debug for QuickUnlockOffer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickUnlockOffer")
            .field("check", &self.check.as_ref().map(|(check, _)| check))
            .field("notice", &self.notice)
            .finish()
    }
}

/// A quick unlock whose check went to a dialog, waiting for its answer.
pub trait StartedQuickUnlock {
    /// Finishes the unlock with the check's `answer` and returns the private key.
    /// `record` is the audit record of the unlock, with the request's origin and process
    /// filled in; the source completes it, records it and decides its outcome.
    ///
    /// # Errors
    ///
    /// [`QuickUnlockRefusal::Fallback`] when the check did not unlock, and
    /// [`QuickUnlockRefusal::Key`] when the source unlocked but its key cannot be had.
    fn finish(
        self: Box<Self>,
        answer: &proto::QuickUnlockAnswer,
        record: AuditEvent,
    ) -> Result<SecretBytes, QuickUnlockRefusal>;
}

/// Why a [`StartedQuickUnlock`] gave no key.
#[derive(Debug)]
pub enum QuickUnlockRefusal {
    /// The check did not unlock: it was cancelled or failed, or the source changed while
    /// it was open. The dialog shows the line, and the secret still unlocks.
    Fallback(String),
    /// The source is unlocked, but its key cannot be had.
    Key(UnlockError),
}

/// A private key in an OpenSSH file, read in place every time it is unlocked.
#[derive(Debug)]
pub struct FileKeySource {
    path: PathBuf,
    public_blob: Vec<u8>,
    encrypted: bool,
}

impl FileKeySource {
    /// Reads the public half of the key at `path` without decrypting anything.
    ///
    /// The public part of an OpenSSH private key file is not encrypted, so the key can be
    /// listed while it is locked. An unencrypted file is refused unless `allow_unencrypted`
    /// is set.
    pub fn open(path: &Path, allow_unencrypted: bool) -> Result<(Self, PublicKeyInfo), KeyError> {
        let private_key = read_private_key(path)?;
        let encrypted = private_key.is_encrypted();
        if !encrypted && !allow_unencrypted {
            return Err(KeyError::Unencrypted);
        }
        let public = PublicKeyInfo::new(private_key.public_key())?;
        Ok((Self { path: path.to_path_buf(), public_blob: public.blob.clone(), encrypted }, public))
    }
}

impl KeySource for FileKeySource {
    fn protection(&self) -> Protection {
        if self.encrypted { Protection::Passphrase } else { Protection::Unprotected }
    }

    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError> {
        let stored = read_private_key(&self.path)
            .map_err(|error| UnlockError::Unavailable(error.to_string()))?;
        // The file is read again on every unlock, so check it still holds the key that was
        // listed before decrypting anything with the user's passphrase.
        let same_key = stored.public_key().to_bytes().is_ok_and(|blob| blob == self.public_blob);
        if !same_key || stored.is_encrypted() != self.encrypted {
            return Err(UnlockError::KeyChanged);
        }
        let private_key = if stored.is_encrypted() {
            let passphrase = secret.ok_or(UnlockError::SecretRequired)?;
            // Any failure here is reported as a wrong passphrase: the cipher and KDF were
            // already parsed, so what is left to go wrong is the key check.
            stored.decrypt(passphrase).map_err(|_| UnlockError::WrongSecret)?
        } else {
            stored
        };
        encode_private_key(&private_key)
    }
}

/// Turns a private key held as OpenSSH text, the way a vault item stores it, into the
/// buffer the agent signs with.
///
/// `listed_public_blob` is the public key the agent listed for this item. A private key
/// that belongs to another public key is [`UnlockError::KeyChanged`]: the item was edited
/// since it was listed, and nothing is signed with a key the user did not see. The text
/// has to hold the key unencrypted; the vault is what protects it.
pub fn private_key_from_openssh_text(
    text: &str,
    listed_public_blob: &[u8],
) -> Result<SecretBytes, UnlockError> {
    let unavailable = |reason: String| UnlockError::Unavailable(reason);
    let private_key = PrivateKey::from_openssh(text.trim().as_bytes())
        .map_err(|error| unavailable(format!("the stored private key does not parse: {error}")))?;
    if private_key.is_encrypted() {
        return Err(unavailable(
            "(stored private key): expected an unencrypted key | received: one with a passphrase of its own".to_owned(),
        ));
    }
    ensure_supported(&private_key).map_err(|error| unavailable(error.to_string()))?;
    let same_key = private_key.public_key().to_bytes().is_ok_and(|blob| blob == listed_public_blob);
    if !same_key {
        return Err(UnlockError::KeyChanged);
    }
    encode_private_key(&private_key)
}

/// What an OpenSSH private key held as text says about itself without a passphrase: its
/// public half, which the format never encrypts, and whether the private half is
/// encrypted. For a source that keeps keys as other programs wrote them, such as an
/// attachment of a KeePass entry.
///
/// # Errors
/// [`KeyError`] for text that is not an OpenSSH private key, or one of an algorithm the
/// agent does not sign with.
pub fn inspect_private_key_text(text: &str) -> Result<(PublicKeyInfo, bool), KeyError> {
    let private_key = PrivateKey::from_openssh(text.trim().as_bytes())
        .map_err(|error| KeyError::Malformed(format!("the text does not parse: {error}")))?;
    ensure_supported(&private_key)?;
    Ok((PublicKeyInfo::new(private_key.public_key())?, private_key.is_encrypted()))
}

/// The key in `text` as OpenSSH text with no passphrase of its own, which is what
/// [`private_key_from_openssh_text`] takes. A key that is not encrypted comes back as it
/// was read; `passphrase` opens one that is.
///
/// # Errors
/// [`UnlockError::SecretRequired`] for an encrypted key and no passphrase,
/// [`UnlockError::WrongSecret`] for a passphrase that does not open it, and
/// [`UnlockError::Unavailable`] for text that is not a key.
pub fn private_key_text_without_passphrase(
    text: &str,
    passphrase: Option<&str>,
) -> Result<SecretBytes, UnlockError> {
    let unavailable = |reason: String| UnlockError::Unavailable(reason);
    let stored = PrivateKey::from_openssh(text.trim().as_bytes())
        .map_err(|error| unavailable(format!("the stored private key does not parse: {error}")))?;
    if !stored.is_encrypted() {
        return Ok(SecretBytes::new(text.trim().as_bytes().to_vec()));
    }
    let passphrase = passphrase.ok_or(UnlockError::SecretRequired)?;
    // As for a key file: the cipher and KDF parsed, so what fails here is the key check.
    let opened = stored.decrypt(passphrase).map_err(|_| UnlockError::WrongSecret)?;
    let plain = opened
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|error| unavailable(format!("the key does not encode: {error}")))?;
    Ok(SecretBytes::new(plain.as_bytes().to_vec()))
}

/// Serializes a decrypted key into the buffer the agent retains.
pub(crate) fn encode_private_key(private_key: &PrivateKey) -> Result<SecretBytes, UnlockError> {
    let bytes = private_key
        .to_bytes()
        .map_err(|error| UnlockError::Unavailable(format!("the key does not encode: {error}")))?;
    Ok(SecretBytes::new(bytes.to_vec()))
}

/// Checks that `private_key` is of a kind the agent signs with.
///
/// A security key file is refused here, encrypted or not: its device signs, through
/// [`crate::security_key::SecurityKeySource`]. An encrypted one is told by its public half,
/// which the format leaves in the clear.
pub(crate) fn ensure_supported(private_key: &PrivateKey) -> Result<(), KeyError> {
    if matches!(
        private_key.public_key().key_data(),
        KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_)
    ) {
        return Err(KeyError::SecurityKey);
    }
    match private_key.key_data() {
        KeypairData::Ed25519(_)
        | KeypairData::Ecdsa(_)
        | KeypairData::Rsa(_)
        | KeypairData::Encrypted(_) => Ok(()),
        other => Err(KeyError::UnsupportedAlgorithm(
            other
                .algorithm()
                .map_or_else(|_| "unknown".to_owned(), |algorithm| algorithm.to_string()),
        )),
    }
}

/// Reads the OpenSSH private key at `path`: at most [`MAX_KEY_FILE_SIZE`] bytes, private to
/// the user, of a supported algorithm. Nothing is decrypted.
pub(crate) fn read_private_key(path: &Path) -> Result<PrivateKey, KeyError> {
    parse_private_key(&read_key_file_bytes(path)?)
}

/// The bytes of the key file at `path`, in a buffer that is wiped: at most
/// [`MAX_KEY_FILE_SIZE`], private to the user. The read itself stops past the limit, so a
/// file that grew since its size was checked is refused, not read whole.
pub(crate) fn read_key_file_bytes(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyError> {
    use std::io::Read as _;
    let io_error = |error| KeyError::Io { path: path.to_path_buf(), error };
    let too_large = |size: u64| {
        KeyError::Malformed(format!(
            "a file of {size} bytes, more than the {MAX_KEY_FILE_SIZE} byte limit"
        ))
    };
    let not_a_file = || {
        io_error(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a FIFO, socket, device or directory, not a regular file",
        ))
    };
    let metadata = fs::metadata(path).map_err(io_error)?;
    // Opening a FIFO waits for a writer, and reading a device may never end: only a
    // regular file is opened. The open handle is checked again below.
    if !metadata.is_file() {
        return Err(not_a_file());
    }
    if metadata.len() > MAX_KEY_FILE_SIZE {
        return Err(too_large(metadata.len()));
    }
    check_permissions(&metadata)?;
    // Sized up front so that the buffer never reallocates and leaves a copy unwiped.
    let capacity = usize::try_from(MAX_KEY_FILE_SIZE + 1).unwrap_or(usize::MAX);
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    let file = fs::File::open(path).map_err(io_error)?;
    // The path may have been swapped since it was looked at.
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err(not_a_file());
    }
    file.take(MAX_KEY_FILE_SIZE + 1).read_to_end(&mut bytes).map_err(io_error)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > MAX_KEY_FILE_SIZE {
        return Err(too_large(read));
    }
    Ok(bytes)
}

/// The OpenSSH private key in `pem`, of a supported algorithm. Nothing is decrypted.
pub(crate) fn parse_private_key(pem: &[u8]) -> Result<PrivateKey, KeyError> {
    let private_key =
        PrivateKey::from_openssh(pem).map_err(|error| KeyError::Malformed(error.to_string()))?;
    ensure_supported(&private_key)?;
    Ok(private_key)
}

/// Refuses a key file that other users can read, as `ssh` does.
#[cfg(unix)]
fn check_permissions(metadata: &fs::Metadata) -> Result<(), KeyError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 == 0 { Ok(()) } else { Err(KeyError::InsecurePermissions { mode }) }
}

/// On Windows the file's ACL decides who can read it, and a profile directory is private
/// to its user by default; there are no mode bits to check.
#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "the Unix variant of this function can fail")]
const fn check_permissions(_metadata: &fs::Metadata) -> Result<(), KeyError> {
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const PASSPHRASE: &str = "correct horse battery staple";

    /// Copies a fixture key into a private temporary file, because a checkout does not
    /// preserve the 0600 mode the loader requires.
    pub(crate) struct FixtureKey {
        pub(crate) path: PathBuf,
    }

    impl FixtureKey {
        pub(crate) fn new(name: &str) -> Self {
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
            let unique = format!(
                "chaveiro-ssh-test-{}-{name}-{:?}",
                std::process::id(),
                std::thread::current().id()
            );
            let path = std::env::temp_dir().join(unique);
            fs::copy(&source, &path).unwrap();
            Self::restrict(&path);
            Self { path }
        }

        #[cfg(unix)]
        fn restrict(path: &Path) {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(not(unix))]
        fn restrict(_path: &Path) {}
    }

    impl Drop for FixtureKey {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    pub(crate) fn fixture_public_blob(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(format!("{name}.pub"));
        PublicKey::from_openssh(&fs::read_to_string(path).unwrap()).unwrap().to_bytes().unwrap()
    }

    #[test]
    fn authorized_keys_line_matches_what_ssh_keygen_wrote_for_every_algorithm() {
        for name in ["id_ed25519", "id_ecdsa_p256", "id_ecdsa_p384", "id_ecdsa_p521", "id_rsa"] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(format!("{name}.pub"));
            let written = fs::read_to_string(path).unwrap();
            let mut fields = written.split_whitespace();
            let expected = format!("{} {} work", fields.next().unwrap(), fields.next().unwrap());

            let public_key = PublicKey::from_bytes(&fixture_public_blob(name)).unwrap();
            let public = PublicKeyInfo::new(&public_key).unwrap();
            assert_eq!(public.authorized_keys_line("work").unwrap(), expected, "key {name}");
        }
    }

    #[test]
    fn authorized_keys_line_stays_one_line_whatever_the_comment() {
        let public_key = PublicKey::from_bytes(&fixture_public_blob("id_ed25519")).unwrap();
        let public = PublicKeyInfo::new(&public_key).unwrap();
        let line = public.authorized_keys_line("deploy\nssh-rsa AAAA injected\r\n").unwrap();
        assert_eq!(line.lines().count(), 1, "received: {line:?}");
        assert!(line.ends_with(" deploy ssh-rsa AAAA injected"), "received: {line:?}");

        let bare = public.authorized_keys_line("").unwrap();
        assert_eq!(bare.split(' ').count(), 2, "received: {bare:?}");
    }

    #[test]
    fn opens_every_supported_algorithm_while_encrypted() {
        for (name, algorithm) in [
            ("id_ed25519", "ED25519"),
            ("id_ed25519_gcm", "ED25519"),
            ("id_ecdsa_p256", "ECDSA P-256"),
            ("id_ecdsa_p384", "ECDSA P-384"),
            ("id_ecdsa_p521", "ECDSA P-521"),
            ("id_rsa", "RSA 2048"),
        ] {
            let fixture = FixtureKey::new(name);
            let (source, public) = FileKeySource::open(&fixture.path, false).unwrap();
            assert_eq!(public.algorithm, algorithm, "key {name}");
            // The comment sits in the encrypted part of the file.
            assert_eq!(public.comment, "", "key {name}");
            assert_eq!(public.blob, fixture_public_blob(name), "key {name}");
            assert!(public.fingerprint.starts_with("SHA256:"), "received: {}", public.fingerprint);
            assert_eq!(source.protection(), Protection::Passphrase);
            assert!(source.ready().is_none());
        }
    }

    #[test]
    fn unlocks_with_the_passphrase_and_rejects_a_wrong_one() {
        for name in ["id_ed25519", "id_ed25519_gcm", "id_ecdsa_p256", "id_rsa"] {
            let fixture = FixtureKey::new(name);
            let (source, public) = FileKeySource::open(&fixture.path, false).unwrap();

            let material = source.unlock(Some(PASSPHRASE)).unwrap();
            let private_key = PrivateKey::from_bytes(material.expose()).unwrap();
            assert!(!private_key.is_encrypted());
            assert_eq!(private_key.public_key().to_bytes().unwrap(), public.blob);

            assert!(matches!(source.unlock(Some("wrong")), Err(UnlockError::WrongSecret)));
            assert!(matches!(source.unlock(None), Err(UnlockError::SecretRequired)));
        }
    }

    #[test]
    fn unencrypted_file_is_refused_without_the_opt_in() {
        let fixture = FixtureKey::new("id_ed25519_plain");
        let error = FileKeySource::open(&fixture.path, false).unwrap_err();
        assert!(matches!(error, KeyError::Unencrypted), "received: {error:?}");
        assert_eq!(
            error.to_string(),
            "(key file): expected a passphrase-encrypted key | received: an unencrypted key (set allow_unencrypted = true to accept it)"
        );

        let (source, public) = FileKeySource::open(&fixture.path, true).unwrap();
        assert_eq!(source.protection(), Protection::Unprotected);
        let material = source.unlock(None).unwrap();
        let private_key = PrivateKey::from_bytes(material.expose()).unwrap();
        assert_eq!(private_key.public_key().to_bytes().unwrap(), public.blob);
    }

    #[test]
    fn a_key_file_offers_no_quick_unlock() {
        let fixture = FixtureKey::new("id_ed25519");
        let (source, _) = FileKeySource::open(&fixture.path, false).unwrap();
        let offer = source.quick_unlock(&|| false);
        assert!(
            offer.check.is_none() && offer.notice.is_none(),
            "(key file): expected no check and no notice | received: {offer:?}"
        );
    }

    #[test]
    fn a_replaced_file_is_not_unlocked() {
        let fixture = FixtureKey::new("id_ed25519");
        let (source, _) = FileKeySource::open(&fixture.path, false).unwrap();
        let other = FixtureKey::new("id_ed25519_gcm");
        fs::copy(&other.path, &fixture.path).unwrap();
        assert!(matches!(source.unlock(Some(PASSPHRASE)), Err(UnlockError::KeyChanged)));
    }

    #[test]
    fn a_deleted_file_is_unavailable() {
        let fixture = FixtureKey::new("id_ed25519");
        let (source, _) = FileKeySource::open(&fixture.path, false).unwrap();
        fs::remove_file(&fixture.path).unwrap();
        let error = source.unlock(Some(PASSPHRASE)).unwrap_err();
        assert!(matches!(error, UnlockError::Unavailable(_)), "received: {error:?}");
    }

    #[test]
    fn a_path_that_is_not_a_regular_file_is_refused_without_reading_it() {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-ssh-test-not-a-file-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let error = read_key_file_bytes(&directory).unwrap_err();
        assert!(
            error.to_string().contains("received: a FIFO, socket, device or directory"),
            "(directory): received {error}"
        );
        // A FIFO with no writer would block the open for good.
        #[cfg(unix)]
        {
            let fifo = directory.join("fifo");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            if made.is_ok_and(|status| status.success()) {
                let error = read_key_file_bytes(&fifo).unwrap_err();
                assert!(error.to_string().contains("not a regular file"), "(FIFO): {error}");
            }
        }
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn missing_and_malformed_files_name_what_was_expected() {
        let missing = std::env::temp_dir().join("chaveiro-ssh-test-no-such-key");
        let error = FileKeySource::open(&missing, false).unwrap_err();
        assert!(matches!(error, KeyError::Io { .. }), "received: {error:?}");
        assert!(error.to_string().starts_with("(key file): expected a readable file at "));

        let fixture = FixtureKey::new("id_ed25519.pub");
        let error = FileKeySource::open(&fixture.path, false).unwrap_err();
        assert!(matches!(error, KeyError::Malformed(_)), "received: {error:?}");
        assert!(
            error
                .to_string()
                .starts_with("(key file): expected an OpenSSH private key | received: ")
        );
    }

    #[test]
    fn oversized_file_is_refused_before_it_is_read() {
        let fixture = FixtureKey::new("id_ed25519");
        fs::write(&fixture.path, vec![b'A'; 70_000]).unwrap();
        FixtureKey::restrict(&fixture.path);
        let error = FileKeySource::open(&fixture.path, false).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(key file): expected an OpenSSH private key | received: a file of 70000 bytes, more than the 65536 byte limit"
        );
    }

    fn fixture_text(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn public_key_line_is_described_like_the_key_it_came_from() {
        let line = fixture_text("id_ed25519.pub");
        let public = PublicKeyInfo::from_openssh_line(&format!("  {line}\n")).unwrap();
        assert_eq!(public.blob, fixture_public_blob("id_ed25519"));
        assert_eq!(public.algorithm, "ED25519");
        assert!(public.fingerprint.starts_with("SHA256:"), "received: {}", public.fingerprint);

        let error = PublicKeyInfo::from_openssh_line("ssh-ed25519 not-base64").unwrap_err();
        assert!(
            error.to_string().contains("public key line"),
            "expected the line named | received: {error}"
        );
    }

    #[test]
    fn stored_private_key_text_becomes_material_that_signs() {
        let text = fixture_text("id_ed25519_plain");
        let listed = fixture_public_blob("id_ed25519_plain");

        let material = private_key_from_openssh_text(&format!("{text}\n\n"), &listed).unwrap();

        let from_file = {
            let fixture = FixtureKey::new("id_ed25519_plain");
            let (source, _) = FileKeySource::open(&fixture.path, true).unwrap();
            source.unlock(None).unwrap()
        };
        assert_eq!(material.expose(), from_file.expose());
    }

    #[test]
    fn stored_private_key_of_another_public_key_is_refused_as_changed() {
        let text = fixture_text("id_ed25519_plain");
        let another = fixture_public_blob("id_rsa");
        let error = private_key_from_openssh_text(&text, &another).unwrap_err();
        assert!(matches!(error, UnlockError::KeyChanged), "received: {error}");
    }

    #[test]
    fn stored_private_key_with_its_own_passphrase_or_garbage_is_unavailable() {
        let listed = fixture_public_blob("id_ed25519");
        let encrypted = private_key_from_openssh_text(&fixture_text("id_ed25519"), &listed);
        match encrypted {
            Err(UnlockError::Unavailable(reason)) => {
                assert!(reason.contains("expected an unencrypted key"), "received: {reason}")
            }
            other => panic!("expected the key unavailable | received: {:?}", other.map(|_| ())),
        }

        let garbage = private_key_from_openssh_text("not a key", &listed);
        match garbage {
            Err(UnlockError::Unavailable(reason)) => {
                assert!(reason.contains("does not parse"), "received: {reason}");
            }
            other => panic!("expected the key unavailable | received: {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn a_private_key_held_as_text_shows_its_public_half_and_whether_it_is_encrypted() {
        for (name, expected_encrypted) in [("id_ed25519", true), ("id_ed25519_plain", false)] {
            let (public, encrypted) = inspect_private_key_text(&fixture_text(name)).unwrap();
            assert_eq!(public.blob, fixture_public_blob(name), "{name}");
            assert_eq!(encrypted, expected_encrypted, "{name}");
        }
        let error = inspect_private_key_text("-----BEGIN RSA PRIVATE KEY-----").unwrap_err();
        assert!(
            error.to_string().contains("the text does not parse"),
            "(key text): expected a parse error | received: {error}"
        );
    }

    #[test]
    fn a_passphrase_opens_a_key_held_as_text_into_text_that_signs() {
        let listed = fixture_public_blob("id_ed25519");
        let plain =
            private_key_text_without_passphrase(&fixture_text("id_ed25519"), Some(PASSPHRASE))
                .unwrap();
        let material =
            private_key_from_openssh_text(std::str::from_utf8(plain.expose()).unwrap(), &listed)
                .unwrap();
        let from_file = {
            let fixture = FixtureKey::new("id_ed25519");
            let (source, _) = FileKeySource::open(&fixture.path, false).unwrap();
            source.unlock(Some(PASSPHRASE)).unwrap()
        };
        assert_eq!(material.expose(), from_file.expose());

        // A key with no passphrase comes back as it was, whatever passphrase is offered.
        let text = fixture_text("id_ed25519_plain");
        let same = private_key_text_without_passphrase(&text, Some("unused")).unwrap();
        assert_eq!(same.expose(), text.trim().as_bytes());
    }

    #[test]
    fn a_key_held_as_text_refuses_a_missing_or_wrong_passphrase_and_garbage() {
        let text = fixture_text("id_ed25519");
        let outcome = |passphrase| {
            private_key_text_without_passphrase(&text, passphrase).map(|_| ()).unwrap_err()
        };
        assert!(matches!(outcome(None), UnlockError::SecretRequired));
        assert!(matches!(outcome(Some("not it")), UnlockError::WrongSecret));
        let garbage = private_key_text_without_passphrase("not a key", None).unwrap_err();
        assert!(
            matches!(&garbage, UnlockError::Unavailable(reason) if reason.contains("does not parse")),
            "(key text): expected the key unavailable | received: {garbage}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = FixtureKey::new("id_ed25519");
        fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o640)).unwrap();
        let error = FileKeySource::open(&fixture.path, false).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(key file): expected permissions that deny group and others (0600) | received: 0640"
        );
    }
}
