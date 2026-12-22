// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH user certificates for the keys the agent serves.
//!
//! A certificate is a public key the user's certificate authority signed: `sshd` with a
//! `TrustedUserCAKeys` line accepts the key through it, with no `authorized_keys` entry.
//! The agent lists the certificate beside its key and signs for it with the key, the way
//! `ssh-agent` does for `ssh-add`ed certificates.
//!
//! What the agent checks is only whether offering the certificate makes sense: it is a
//! user certificate, it is for this key, and its validity window holds now. It does not
//! check the authority's signature and knows nothing of which authorities a server trusts.
//! The file is the user's, and a certificate a server will not accept is the server's to
//! refuse. Everything here parses bytes a file or a vault item holds, so every length is
//! checked and nothing indexes by a number read from the input.

use std::fmt;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use chaveiro_platform::file_identity::FileStamp;
use ssh_key::{Certificate, HashAlg, PublicKey};

/// Largest certificate file read. Certificates are well under 4 KiB; this is the size
/// limit of key files, which leaves room for a long list of principals and extensions.
pub const MAX_CERTIFICATE_FILE_SIZE: u64 = 64 * 1024;

/// The suffix OpenSSH gives the certificate of a key file: `id_ed25519-cert.pub` for
/// `id_ed25519`.
pub const CERTIFICATE_FILE_SUFFIX: &str = "-cert.pub";

/// How many seconds before `valid_after` a certificate already counts as valid, for an
/// authority whose clock is ahead of this machine's. The end of the window has no margin.
pub const OPENING_SKEW_SECONDS: u64 = 300;

/// Why a certificate is not offered.
#[derive(Debug)]
pub enum CertificateError {
    /// The file could not be read.
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        error: io::Error,
    },
    /// The file is larger than [`MAX_CERTIFICATE_FILE_SIZE`], or not a regular file.
    Unreadable(String),
    /// The bytes are not a certificate.
    Malformed(String),
    /// A certificate for a server, not for a user.
    NotUserCertificate,
    /// A certificate of another key.
    OtherKey {
        /// `SHA256:` fingerprint of the key the certificate is for.
        fingerprint: String,
    },
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => write!(
                f,
                "(certificate file {}): expected a readable file | received: {error}",
                path.display()
            ),
            Self::Unreadable(reason) => {
                write!(
                    f,
                    "(certificate file): expected a regular file of at most {MAX_CERTIFICATE_FILE_SIZE} bytes | received: {reason}"
                )
            }
            Self::Malformed(reason) => {
                write!(
                    f,
                    "(certificate): expected an OpenSSH user certificate | received: {reason}"
                )
            }
            Self::NotUserCertificate => write!(
                f,
                "(certificate): expected a user certificate | received: a host certificate"
            ),
            Self::OtherKey { fingerprint } => write!(
                f,
                "(certificate): expected one for this key | received: one for the key {fingerprint}"
            ),
        }
    }
}

impl std::error::Error for CertificateError {}

/// Where `now` stands against the validity window of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    /// Usable now. `until` is when it ends, or `None` for a certificate that does not.
    Valid {
        /// Unix time at which the certificate stops being valid.
        until: Option<u64>,
    },
    /// Its window has not opened.
    NotYetValid {
        /// Unix time at which it opens.
        from: u64,
    },
    /// Its window has closed.
    Expired {
        /// Unix time at which it closed.
        at: u64,
    },
}

impl Validity {
    /// Whether the certificate can be offered.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        matches!(self, Self::Valid { .. })
    }
}

/// A user certificate, as far as the agent reads one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCertificate {
    /// The certificate in SSH wire encoding, as listed to clients and named in sign
    /// requests.
    pub blob: Vec<u8>,
    /// The wire encoding of the key the certificate is for.
    pub key_blob: Vec<u8>,
    /// The certificate's own algorithm name, such as `ssh-ed25519-cert-v01@openssh.com`.
    pub algorithm: String,
    /// The free text the authority gave it. Not checked and not safe to show as it is:
    /// it may hold anything a text can.
    pub key_id: String,
    /// The serial number the authority gave it.
    pub serial: u64,
    /// The user names it is good for. Empty means any, as `sshd` reads it. Free text, like
    /// [`UserCertificate::key_id`].
    pub principals: Vec<String>,
    /// Unix time at which it becomes valid.
    pub valid_after: u64,
    /// Unix time at which it stops being valid; `u64::MAX` for forever.
    pub valid_before: u64,
    /// `SHA256:` fingerprint of the authority's public key.
    pub authority: String,
}

impl UserCertificate {
    /// Reads the certificate in `line`, as `ssh-keygen -s` writes it to `<key>-cert.pub`:
    /// algorithm, base64 certificate and an optional comment.
    ///
    /// # Errors
    ///
    /// [`CertificateError::Malformed`] when the text is not a certificate, and
    /// [`CertificateError::NotUserCertificate`] for a host certificate.
    pub fn from_openssh_line(line: &str) -> Result<Self, CertificateError> {
        if u64::try_from(line.len()).is_ok_and(|length| length > MAX_CERTIFICATE_FILE_SIZE) {
            return Err(CertificateError::Malformed(format!(
                "a text of {} bytes, more than the {MAX_CERTIFICATE_FILE_SIZE} byte limit",
                line.len()
            )));
        }
        let certificate = Certificate::from_openssh(line.trim())
            .map_err(|error| CertificateError::Malformed(error.to_string()))?;
        Self::describe(&certificate)
    }

    /// Reads the certificate in `blob`, the wire encoding a client names in a sign request.
    ///
    /// # Errors
    ///
    /// [`CertificateError::Malformed`] when the bytes are not a certificate, truncated or
    /// followed by more, and [`CertificateError::NotUserCertificate`] for a host
    /// certificate.
    pub fn from_blob(blob: &[u8]) -> Result<Self, CertificateError> {
        let certificate = Certificate::from_bytes(blob)
            .map_err(|error| CertificateError::Malformed(error.to_string()))?;
        Self::describe(&certificate)
    }

    fn describe(certificate: &Certificate) -> Result<Self, CertificateError> {
        if !certificate.cert_type().is_user() {
            return Err(CertificateError::NotUserCertificate);
        }
        let encoding_failed = |error: ssh_key::Error| {
            CertificateError::Malformed(format!("it does not encode: {error}"))
        };
        let blob = certificate.to_bytes().map_err(encoding_failed)?;
        let key_blob = PublicKey::from(certificate.public_key().clone())
            .to_bytes()
            .map_err(encoding_failed)?;
        let authority = PublicKey::from(certificate.signature_key().clone())
            .fingerprint(HashAlg::Sha256)
            .to_string();
        Ok(Self {
            blob,
            key_blob,
            algorithm: certificate.algorithm().to_certificate_type(),
            key_id: certificate.key_id().to_owned(),
            serial: certificate.serial(),
            principals: certificate.valid_principals().to_vec(),
            valid_after: certificate.valid_after(),
            valid_before: certificate.valid_before(),
            authority,
        })
    }

    /// Checks that the certificate is for the key whose wire encoding is `key_blob`.
    ///
    /// # Errors
    ///
    /// [`CertificateError::OtherKey`] with the fingerprint of the key it is for.
    pub fn for_key(self, key_blob: &[u8]) -> Result<Self, CertificateError> {
        if self.key_blob == key_blob {
            return Ok(self);
        }
        let fingerprint = PublicKey::from_bytes(&self.key_blob).map_or_else(
            |_| "unreadable".to_owned(),
            |key| key.fingerprint(HashAlg::Sha256).to_string(),
        );
        Err(CertificateError::OtherKey { fingerprint })
    }

    /// Where `now` (Unix time) stands against the validity window.
    ///
    /// The end is exact: the window closes before `valid_before`, as in `sshd`, and
    /// offering a certificate the server will refuse costs an authentication try. The
    /// start has a margin of [`OPENING_SKEW_SECONDS`]: a certificate from an authority
    /// whose clock runs a little ahead of this machine's is already valid for the server,
    /// and refusing it here would only make a fresh certificate fail until the clocks agree.
    #[must_use]
    pub const fn validity_at(&self, now: u64) -> Validity {
        if now.saturating_add(OPENING_SKEW_SECONDS) < self.valid_after {
            Validity::NotYetValid { from: self.valid_after }
        } else if now >= self.valid_before {
            Validity::Expired { at: self.valid_before }
        } else if self.valid_before == u64::MAX {
            Validity::Valid { until: None }
        } else {
            Validity::Valid { until: Some(self.valid_before) }
        }
    }
}

/// What a key's certificate source holds right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateReading {
    /// The key has no certificate.
    Absent,
    /// A certificate for the key. Its validity is not looked at here.
    Found(Arc<UserCertificate>),
    /// There is a certificate that cannot be used, and why: worth telling the user.
    Unusable(String),
}

impl CertificateReading {
    /// What `line` holds as the certificate of the key with wire encoding `key_blob`.
    #[must_use]
    pub fn from_openssh_line(line: &str, key_blob: &[u8]) -> Self {
        match UserCertificate::from_openssh_line(line).and_then(|found| found.for_key(key_blob)) {
            Ok(found) => Self::Found(Arc::new(found)),
            Err(error) => Self::Unusable(error.to_string()),
        }
    }
}

/// Where a key's certificate comes from. It is asked each time identities are requested,
/// so an implementation has to be cheap when nothing changed.
pub trait CertificateSource: Send + Sync {
    /// The certificate as it stands now.
    fn current(&self) -> CertificateReading;
}

/// A certificate that was read once: the text of a vault item, or none.
impl CertificateSource for CertificateReading {
    fn current(&self) -> CertificateReading {
        self.clone()
    }
}

/// How often a file is looked at again. Asking for identities is the hot path of every
/// `ssh` handshake, so the answer of the last look is reused for this long, per key. A
/// renewed certificate is therefore offered within this time of the file changing.
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(2);

/// How long a reading is trusted when the file looks unchanged. The stamp of a file is
/// not proof: a copy that keeps times can have the same size and modification time, and a
/// file system with coarse times cannot tell two writes in one tick apart. A reading this
/// old is read again whatever the stamp says.
pub const MAX_READING_AGE: Duration = Duration::from_secs(5 * 60);

/// The outcome of the last look at a file.
#[derive(Debug, Clone)]
struct Look {
    /// The stamp the reading was made under; none when the file could not be looked at.
    stamp: Option<FileStamp>,
    reading: CertificateReading,
    /// When the file was last read.
    read_at: Instant,
    /// When the file was last looked at.
    looked_at: Instant,
}

/// A certificate in a file, read again whenever the file changes.
///
/// The file is looked at (opened and its stamp taken) at most once per
/// [`RECHECK_INTERVAL`], and the last look answers in between, so a path on a slow or hung
/// mount costs one request a stall every few seconds and not every handshake. While one
/// request is looking, the others are answered with the previous look instead of waiting
/// for it; a stall of the system call itself stays with the request that made it.
#[derive(Debug)]
pub struct FileCertificate {
    path: PathBuf,
    key_blob: Vec<u8>,
    /// Whether the user named the path. A convention path with no file is no certificate;
    /// a named one with no file is a mistake worth reporting.
    named: bool,
    recheck_every: Duration,
    max_age: Duration,
    latest: Mutex<Option<Look>>,
    /// Held by the request that is looking at the file.
    looking: Mutex<()>,
}

impl FileCertificate {
    /// The certificate of the key whose private half is at `key_path`, by the OpenSSH
    /// convention: `<key_path>-cert.pub` beside it.
    #[must_use]
    pub fn beside(key_path: &Path, key_blob: Vec<u8>) -> Self {
        let mut path = key_path.as_os_str().to_owned();
        path.push(CERTIFICATE_FILE_SUFFIX);
        Self::at(PathBuf::from(path), key_blob, false)
    }

    /// The certificate in `path`, which the user named.
    #[must_use]
    pub fn named(path: PathBuf, key_blob: Vec<u8>) -> Self {
        Self::at(path, key_blob, true)
    }

    fn at(path: PathBuf, key_blob: Vec<u8>, named: bool) -> Self {
        Self {
            path,
            key_blob,
            named,
            recheck_every: RECHECK_INTERVAL,
            max_age: MAX_READING_AGE,
            latest: Mutex::new(None),
            looking: Mutex::new(()),
        }
    }

    /// Looks at the file every `recheck_every` and reads it again when it is older than
    /// `max_age`, instead of the defaults. Zero for either turns that wait off.
    #[must_use]
    pub fn with_timing(mut self, recheck_every: Duration, max_age: Duration) -> Self {
        self.recheck_every = recheck_every;
        self.max_age = max_age;
        self
    }

    /// The file this reads.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the file for reading, after checking what it is, and takes its stamp from
    /// the open handle.
    fn open(&self) -> Result<(fs::File, FileStamp), CertificateError> {
        let io_error = |error| CertificateError::Io { path: self.path.clone(), error };
        let metadata = fs::metadata(&self.path).map_err(io_error)?;
        // Opening a FIFO waits for a writer: only a regular file is opened, and the open
        // handle is checked again.
        if !metadata.is_file() {
            return Err(CertificateError::Unreadable(
                "a FIFO, socket, device or directory".to_owned(),
            ));
        }
        if metadata.len() > MAX_CERTIFICATE_FILE_SIZE {
            return Err(CertificateError::Unreadable(format!(
                "a file of {} bytes",
                metadata.len()
            )));
        }
        let file = fs::File::open(&self.path).map_err(io_error)?;
        let opened = file.metadata().map_err(io_error)?;
        if !opened.is_file() {
            return Err(CertificateError::Unreadable(
                "a FIFO, socket, device or directory".to_owned(),
            ));
        }
        let stamp = FileStamp::of(&file, &opened);
        Ok((file, stamp))
    }

    fn read(&self, file: fs::File) -> Result<CertificateReading, CertificateError> {
        let io_error = |error| CertificateError::Io { path: self.path.clone(), error };
        let mut bytes = Vec::new();
        file.take(MAX_CERTIFICATE_FILE_SIZE + 1).read_to_end(&mut bytes).map_err(io_error)?;
        if u64::try_from(bytes.len()).is_ok_and(|read| read > MAX_CERTIFICATE_FILE_SIZE) {
            return Err(CertificateError::Unreadable(format!("a file of {} bytes", bytes.len())));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| CertificateError::Malformed("bytes that are not text".to_owned()))?;
        // The first line is the certificate, as ssh reads a `-cert.pub` file.
        let line = text.lines().next().unwrap_or_default();
        Ok(CertificateReading::from_openssh_line(line, &self.key_blob))
    }

    /// What the file holds now, reusing `previous` when the file is the one it read and
    /// the reading is not too old.
    fn look(&self, previous: Option<&Look>) -> Look {
        let now = Instant::now();
        let failed = |error: CertificateError| {
            let reading = match &error {
                CertificateError::Io { error, .. }
                    if error.kind() == io::ErrorKind::NotFound && !self.named =>
                {
                    CertificateReading::Absent
                }
                _ => CertificateReading::Unusable(error.to_string()),
            };
            Look { stamp: None, reading, read_at: now, looked_at: now }
        };
        let (file, stamp) = match self.open() {
            Ok(opened) => opened,
            Err(error) => return failed(error),
        };
        if let Some(previous) = previous
            && previous.stamp == Some(stamp)
            && now.saturating_duration_since(previous.read_at) < self.max_age
        {
            return Look { looked_at: now, ..previous.clone() };
        }
        match self.read(file) {
            Ok(reading) => Look { stamp: Some(stamp), reading, read_at: now, looked_at: now },
            // Not kept as a reading of this stamp: the next look reads again.
            Err(error) => failed(error),
        }
    }
}

impl CertificateSource for FileCertificate {
    fn current(&self) -> CertificateReading {
        let previous = {
            let latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(look) = latest.as_ref()
                && look.looked_at.elapsed() < self.recheck_every
            {
                return look.reading.clone();
            }
            latest.clone()
        };
        let _turn = match self.looking.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            // Another request is looking: it may be stalled in the system, and this one
            // does not wait for it.
            Err(TryLockError::WouldBlock) => {
                return previous.map_or_else(
                    || CertificateReading::Unusable("the file is being looked at".to_owned()),
                    |look| look.reading,
                );
            }
        };
        let look = self.look(previous.as_ref());
        let reading = look.reading.clone();
        *self.latest.lock().unwrap_or_else(PoisonError::into_inner) = Some(look);
        reading
    }
}

/// Certificates for tests, here and in the crates that serve keys: made with fixed seeds,
/// so they are the same every run and no key in them is worth anything.
#[cfg(any(test, feature = "test-support"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test fixtures: a failure here is a broken test, and the message says what"
)]
pub mod testing {
    use ssh_key::certificate::{Builder, CertType};
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::{Certificate, PrivateKey, PublicKey};

    /// A certificate to make: the defaults are a user certificate for `alice` with the
    /// key id `alice@example.com`, serial 7, valid from Unix time 1000 for ever.
    #[derive(Debug, Clone)]
    pub struct CertificateSpec {
        /// Seed of the authority's key.
        pub authority_seed: u8,
        /// User or host certificate.
        pub cert_type: CertType,
        /// The key id.
        pub key_id: String,
        /// The serial.
        pub serial: u64,
        /// The principals; empty for any.
        pub principals: Vec<String>,
        /// Start of the validity window, Unix time.
        pub valid_after: u64,
        /// End of the validity window, Unix time.
        pub valid_before: u64,
    }

    impl Default for CertificateSpec {
        fn default() -> Self {
            Self {
                authority_seed: 1,
                cert_type: CertType::User,
                key_id: "alice@example.com".to_owned(),
                serial: 7,
                principals: vec!["alice".to_owned()],
                valid_after: 1_000,
                valid_before: u64::MAX,
            }
        }
    }

    /// A key made from `seed`, the same every time.
    #[must_use]
    pub fn key_from_seed(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    /// The certificate `spec` describes for `subject`, signed by the authority of the spec.
    ///
    /// # Panics
    ///
    /// When `spec` is not one `ssh-key` can sign: a window that ends before it starts.
    #[must_use]
    pub fn certificate_for(subject: &PublicKey, spec: &CertificateSpec) -> Certificate {
        let mut builder = Builder::new(
            vec![spec.authority_seed; 16],
            subject.key_data().clone(),
            spec.valid_after,
            spec.valid_before,
        )
        .unwrap_or_else(|error| {
            panic!("(certificate window): expected a valid one | received: {error}")
        });
        builder.serial(spec.serial).unwrap();
        builder.cert_type(spec.cert_type).unwrap();
        builder.key_id(spec.key_id.clone()).unwrap();
        if spec.principals.is_empty() {
            builder.all_principals_valid().unwrap();
        }
        for principal in &spec.principals {
            builder.valid_principal(principal.clone()).unwrap();
        }
        builder
            .sign(&key_from_seed(spec.authority_seed))
            .unwrap_or_else(|error| panic!("(certificate): expected it signed | received: {error}"))
    }

    /// The certificate as the line of a `-cert.pub` file.
    ///
    /// # Panics
    ///
    /// When the certificate does not encode.
    #[must_use]
    pub fn certificate_line(subject: &PublicKey, spec: &CertificateSpec) -> String {
        certificate_for(subject, spec).to_openssh().unwrap()
    }

    /// The line of a `-cert.pub` file for the key whose wire encoding is `key_blob`, which
    /// is how a served key is known to the crates that serve keys.
    ///
    /// # Panics
    ///
    /// When `key_blob` is not a public key.
    #[must_use]
    pub fn certificate_line_for_blob(key_blob: &[u8], spec: &CertificateSpec) -> String {
        let subject = PublicKey::from_bytes(key_blob).unwrap_or_else(|error| {
            panic!("(key blob): expected a public key | received: {error}")
        });
        certificate_line(&subject, spec)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, SystemTime};

    use chaveiro_platform::scratch_directory::ScratchDirectory;
    use ssh_key::PublicKey;
    use ssh_key::certificate::CertType;

    use super::testing::{CertificateSpec, certificate_for, certificate_line, key_from_seed};
    use super::*;

    fn subject() -> PublicKey {
        key_from_seed(9).public_key().clone()
    }

    fn subject_blob() -> Vec<u8> {
        subject().to_bytes().unwrap()
    }

    fn authority_fingerprint(seed: u8) -> String {
        key_from_seed(seed).public_key().fingerprint(HashAlg::Sha256).to_string()
    }

    #[test]
    fn a_user_certificate_is_read_with_the_fields_the_agent_shows() {
        let spec = CertificateSpec {
            key_id: "alice laptop".to_owned(),
            serial: 42,
            principals: vec!["alice".to_owned(), "deploy".to_owned()],
            valid_after: 2_000,
            valid_before: 9_000,
            ..CertificateSpec::default()
        };
        let line = certificate_line(&subject(), &spec);

        let certificate = UserCertificate::from_openssh_line(&line).unwrap();

        assert_eq!(certificate.key_id, "alice laptop", "(key id)");
        assert_eq!(certificate.serial, 42, "(serial)");
        assert_eq!(certificate.principals, ["alice", "deploy"], "(principals)");
        assert_eq!((certificate.valid_after, certificate.valid_before), (2_000, 9_000), "(window)");
        assert_eq!(certificate.authority, authority_fingerprint(1), "(authority fingerprint)");
        assert_eq!(certificate.algorithm, "ssh-ed25519-cert-v01@openssh.com", "(algorithm)");
        assert_eq!(certificate.key_blob, subject_blob(), "(subject key)");
    }

    #[test]
    fn the_blob_of_a_line_is_the_wire_encoding_clients_name_and_parses_back_equal() {
        let line = certificate_line(&subject(), &CertificateSpec::default());

        let from_line = UserCertificate::from_openssh_line(&line).unwrap();
        let from_blob = UserCertificate::from_blob(&from_line.blob).unwrap();

        assert_eq!(from_blob, from_line, "(certificate parsed from its own blob)");
    }

    #[test]
    fn a_host_certificate_is_not_a_user_certificate() {
        let spec = CertificateSpec { cert_type: CertType::Host, ..CertificateSpec::default() };
        let line = certificate_line(&subject(), &spec);

        let error = UserCertificate::from_openssh_line(&line).unwrap_err();

        assert_eq!(
            error.to_string(),
            "(certificate): expected a user certificate | received: a host certificate"
        );
    }

    #[test]
    fn a_certificate_of_another_key_is_refused_naming_that_key() {
        let line = certificate_line(&subject(), &CertificateSpec::default());
        let other = key_from_seed(10).public_key().to_bytes().unwrap();

        let error = UserCertificate::from_openssh_line(&line).unwrap().for_key(&other).unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "(certificate): expected one for this key | received: one for the key {}",
                subject().fingerprint(HashAlg::Sha256)
            )
        );
    }

    #[test]
    fn the_validity_window_opens_the_skew_before_valid_after_and_closes_exactly_at_valid_before() {
        let (start, end) = (10_000, 20_000);
        let spec =
            CertificateSpec { valid_after: start, valid_before: end, ..CertificateSpec::default() };
        let certificate =
            UserCertificate::from_openssh_line(&certificate_line(&subject(), &spec)).unwrap();
        let open = Validity::Valid { until: Some(end) };

        for (now, expected) in [
            (start - OPENING_SKEW_SECONDS - 1, Validity::NotYetValid { from: start }),
            (start - OPENING_SKEW_SECONDS, open),
            (start - 1, open),
            (start, open),
            (end - 1, open),
            (end, Validity::Expired { at: end }),
            (end + OPENING_SKEW_SECONDS, Validity::Expired { at: end }),
            (u64::MAX, Validity::Expired { at: end }),
        ] {
            assert_eq!(certificate.validity_at(now), expected, "(validity at {now})");
        }
    }

    #[test]
    fn a_certificate_with_no_end_is_valid_until_none() {
        let certificate = UserCertificate::from_openssh_line(&certificate_line(
            &subject(),
            &CertificateSpec::default(),
        ))
        .unwrap();

        assert_eq!(certificate.validity_at(5_000), Validity::Valid { until: None });
        assert!(certificate.validity_at(5_000).is_valid());
        assert!(!certificate.validity_at(10).is_valid(), "(before it opens)");
    }

    #[test]
    fn no_prefix_of_a_certificate_parses_and_none_panics() {
        let line = certificate_line(&subject(), &CertificateSpec::default());
        let blob = UserCertificate::from_openssh_line(&line).unwrap().blob;
        for length in 0..blob.len() {
            let result = UserCertificate::from_blob(&blob[..length]);
            assert!(
                result.is_err(),
                "(certificate cut to {length} of {} bytes): expected an error | received: {result:?}",
                blob.len()
            );
        }
        let mut longer = blob.clone();
        longer.push(0);
        assert!(
            UserCertificate::from_blob(&longer).is_err(),
            "(certificate with a trailing byte): expected an error"
        );
    }

    #[test]
    fn a_certificate_with_any_byte_changed_never_panics() {
        let line = certificate_line(&subject(), &CertificateSpec::default());
        let blob = UserCertificate::from_openssh_line(&line).unwrap().blob;
        for position in 0..blob.len() {
            for replacement in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut changed = blob.clone();
                changed[position] = replacement;
                // The result may be a certificate or an error. It has to come back.
                let _ = UserCertificate::from_blob(&changed);
            }
        }
    }

    #[test]
    fn garbage_is_an_error_naming_what_was_expected() {
        let long_line = format!("ssh-ed25519-cert-v01@openssh.com {}", "A".repeat(200_000));
        for (label, text) in [
            ("empty", String::new()),
            ("words", "not a certificate".to_owned()),
            (
                "a plain key",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    .to_owned(),
            ),
            ("a bad base64 body", "ssh-ed25519-cert-v01@openssh.com !!!!".to_owned()),
            ("a huge line", long_line),
        ] {
            let error = UserCertificate::from_openssh_line(&text).unwrap_err();
            assert!(
                error.to_string().starts_with(
                    "(certificate): expected an OpenSSH user certificate | received: "
                ),
                "({label}): expected a malformed certificate error | received: {error}"
            );
        }
        for blob in [&[][..], &[0, 0, 0, 1][..], &[0xff; 64][..], &[0, 0, 0, 0xff, 1, 2][..]] {
            assert!(
                UserCertificate::from_blob(blob).is_err(),
                "(blob {blob:?}): expected an error"
            );
        }
    }

    #[test]
    fn a_certificate_comment_does_not_change_what_is_read() {
        let certificate = certificate_for(&subject(), &CertificateSpec::default());
        let line = certificate.to_openssh().unwrap();
        let with_comment = format!("{} laptop key", line.trim_end());

        let plain = UserCertificate::from_openssh_line(&line).unwrap();
        let commented = UserCertificate::from_openssh_line(&with_comment).unwrap();

        assert_eq!(commented, plain);
    }

    #[test]
    fn a_reading_made_from_a_line_is_found_unusable_or_absent_as_the_line_says() {
        let good = certificate_line(&subject(), &CertificateSpec::default());
        let other = key_from_seed(10).public_key().to_bytes().unwrap();

        let found = CertificateReading::from_openssh_line(&good, &subject_blob());
        let CertificateReading::Found(certificate) = &found else {
            panic!("(reading of a good line): expected Found | received: {found:?}");
        };
        assert_eq!(certificate.key_id, "alice@example.com");
        assert_eq!(found.current(), found, "(a reading is its own source)");

        let wrong_key = CertificateReading::from_openssh_line(&good, &other);
        assert!(
            matches!(&wrong_key, CertificateReading::Unusable(reason) if reason.contains("one for the key")),
            "(reading for another key): expected Unusable | received: {wrong_key:?}"
        );
        let garbage = CertificateReading::from_openssh_line("nonsense", &subject_blob());
        assert!(
            matches!(garbage, CertificateReading::Unusable(_)),
            "(reading of garbage): expected Unusable | received: {garbage:?}"
        );
    }

    fn found_serial(reading: &CertificateReading) -> u64 {
        match reading {
            CertificateReading::Found(certificate) => certificate.serial,
            other => panic!("expected Found | received: {other:?}"),
        }
    }

    #[test]
    fn the_certificate_beside_a_key_file_is_named_by_the_openssh_convention() {
        let source = FileCertificate::beside(Path::new("/home/ana/.ssh/id_ed25519"), Vec::new());

        assert_eq!(source.path(), Path::new("/home/ana/.ssh/id_ed25519-cert.pub"));
    }

    #[test]
    fn a_missing_conventional_file_is_no_certificate_and_a_missing_named_file_is_a_problem() {
        let directory = ScratchDirectory::created("ssh-certificate-missing");
        let key = directory.path().join("id_ed25519");

        let beside = FileCertificate::beside(&key, subject_blob())
            .with_timing(Duration::ZERO, MAX_READING_AGE)
            .current();
        let named = FileCertificate::named(directory.path().join("gone-cert.pub"), subject_blob())
            .current();

        assert_eq!(beside, CertificateReading::Absent, "(conventional file, missing)");
        assert!(
            matches!(&named, CertificateReading::Unusable(reason) if reason.starts_with("(certificate file ") && reason.contains("expected a readable file")),
            "(named file, missing): expected Unusable naming the file | received: {named:?}"
        );
    }

    #[test]
    fn a_file_is_read_once_until_its_size_or_modification_time_changes() {
        let directory = ScratchDirectory::created("ssh-certificate-renew");
        let key = directory.path().join("id_ed25519");
        let file = directory.path().join("id_ed25519-cert.pub");
        let source = FileCertificate::beside(&key, subject_blob())
            .with_timing(Duration::ZERO, MAX_READING_AGE);
        let first = CertificateSpec { serial: 1, ..CertificateSpec::default() };
        fs::write(&file, certificate_line(&subject(), &first)).unwrap();
        let before = fs::metadata(&file).unwrap().modified().unwrap();
        assert_eq!(found_serial(&source.current()), 1, "(first read)");

        // Same size, same modification time: the cache answers, and shows it by holding
        // the old certificate while the bytes beneath it changed.
        let swapped = CertificateSpec { serial: 2, ..CertificateSpec::default() };
        let renewed = certificate_line(&subject(), &swapped);
        assert_eq!(renewed.len(), fs::metadata(&file).unwrap().len() as usize, "(same length)");
        fs::write(&file, &renewed).unwrap();
        fs::File::options().write(true).open(&file).unwrap().set_modified(before).unwrap();
        assert_eq!(
            found_serial(&source.current()),
            1,
            "(unchanged stamp is served from the cache)"
        );

        // A new modification time is read again.
        let later = before + Duration::from_secs(5);
        fs::File::options().write(true).open(&file).unwrap().set_modified(later).unwrap();
        assert_eq!(found_serial(&source.current()), 2, "(changed modification time)");

        // A new size is read again, whatever the time: one more principal makes it longer.
        let wider = CertificateSpec {
            serial: 3,
            principals: vec!["alice".to_owned(), "deploy".to_owned()],
            ..CertificateSpec::default()
        };
        fs::write(&file, certificate_line(&subject(), &wider)).unwrap();
        fs::File::options().write(true).open(&file).unwrap().set_modified(later).unwrap();
        assert_eq!(found_serial(&source.current()), 3, "(changed size, same modification time)");
    }

    #[test]
    fn a_removed_file_stops_the_certificate_and_a_restored_one_brings_it_back() {
        let directory = ScratchDirectory::created("ssh-certificate-remove");
        let file = directory.path().join("id_ed25519-cert.pub");
        let source = FileCertificate::beside(&directory.path().join("id_ed25519"), subject_blob())
            .with_timing(Duration::ZERO, MAX_READING_AGE);
        fs::write(&file, certificate_line(&subject(), &CertificateSpec::default())).unwrap();
        assert_eq!(found_serial(&source.current()), 7, "(present)");

        fs::remove_file(&file).unwrap();
        assert_eq!(source.current(), CertificateReading::Absent, "(removed)");

        fs::write(&file, certificate_line(&subject(), &CertificateSpec::default())).unwrap();
        assert_eq!(found_serial(&source.current()), 7, "(restored)");
    }

    #[test]
    fn a_file_that_is_not_a_certificate_is_unusable_and_is_not_read_again_while_unchanged() {
        let directory = ScratchDirectory::created("ssh-certificate-garbage");
        let file = directory.path().join("id_ed25519-cert.pub");
        fs::write(&file, "not a certificate\n").unwrap();
        let source = FileCertificate::named(file, subject_blob());

        let first = source.current();

        assert!(
            matches!(&first, CertificateReading::Unusable(reason) if reason.starts_with("(certificate): expected an OpenSSH user certificate")),
            "(garbage file): expected Unusable | received: {first:?}"
        );
        assert_eq!(source.current(), first, "(second look)");
    }

    #[test]
    fn a_file_over_the_size_limit_and_a_directory_are_refused_without_being_parsed() {
        let directory = ScratchDirectory::created("ssh-certificate-limits");
        let big = directory.path().join("big-cert.pub");
        fs::write(&big, vec![b'a'; 70 * 1024]).unwrap();
        let too_large = FileCertificate::named(big, subject_blob()).current();
        assert!(
            matches!(&too_large, CertificateReading::Unusable(reason) if reason.contains("a file of 71680 bytes")),
            "(oversized file): expected Unusable naming the size | received: {too_large:?}"
        );

        let not_a_file =
            FileCertificate::named(directory.path().to_owned(), subject_blob()).current();
        assert!(
            matches!(&not_a_file, CertificateReading::Unusable(reason) if reason.contains("a FIFO, socket, device or directory")),
            "(directory): expected Unusable | received: {not_a_file:?}"
        );
    }

    #[test]
    fn only_the_first_line_of_a_file_is_the_certificate() {
        let directory = ScratchDirectory::created("ssh-certificate-lines");
        let file = directory.path().join("a-cert.pub");
        let line = certificate_line(&subject(), &CertificateSpec::default());
        fs::write(&file, format!("{line}\nthis line is ignored\n")).unwrap();

        let reading = FileCertificate::named(file, subject_blob()).current();

        assert_eq!(found_serial(&reading), 7);
    }

    /// A certificate line for `serial`; all of them have the same length.
    fn line_for_serial(serial: u64) -> String {
        certificate_line(&subject(), &CertificateSpec { serial, ..CertificateSpec::default() })
    }

    #[test]
    fn a_file_replaced_by_a_rename_with_the_same_size_and_time_is_read_again() {
        let directory = ScratchDirectory::created("ssh-certificate-rename");
        let file = directory.path().join("id_ed25519-cert.pub");
        let source = FileCertificate::beside(&directory.path().join("id_ed25519"), subject_blob())
            .with_timing(Duration::ZERO, MAX_READING_AGE);
        fs::write(&file, line_for_serial(1)).unwrap();
        let modified = fs::metadata(&file).unwrap().modified().unwrap();
        assert_eq!(found_serial(&source.current()), 1, "(first read)");

        // The renewed file is written elsewhere, given the time of the old one and moved
        // over it, as a tool that keeps times does: the path, size and time all match.
        let renewed = directory.path().join("renewed");
        fs::write(&renewed, line_for_serial(2)).unwrap();
        fs::File::options().write(true).open(&renewed).unwrap().set_modified(modified).unwrap();
        fs::rename(&renewed, &file).unwrap();
        let stamp = fs::metadata(&file).unwrap();
        assert_eq!(
            (stamp.len(), stamp.modified().unwrap()),
            (line_for_serial(1).len() as u64, modified),
            "(the replacement has the old size and time)"
        );

        assert_eq!(found_serial(&source.current()), 2, "(renamed over, same size and time)");
    }

    #[test]
    fn a_reading_older_than_the_limit_is_read_again_whatever_the_stamp_says() {
        let directory = ScratchDirectory::created("ssh-certificate-age");
        let file = directory.path().join("id_ed25519-cert.pub");
        let aged = FileCertificate::beside(&directory.path().join("id_ed25519"), subject_blob())
            .with_timing(Duration::ZERO, Duration::ZERO);
        let fresh = FileCertificate::beside(&directory.path().join("id_ed25519"), subject_blob())
            .with_timing(Duration::ZERO, MAX_READING_AGE);
        fs::write(&file, line_for_serial(1)).unwrap();
        let modified = fs::metadata(&file).unwrap().modified().unwrap();
        assert_eq!(found_serial(&aged.current()), 1);
        assert_eq!(found_serial(&fresh.current()), 1);

        // Rewritten in place with the same size and time, which only the age can notice.
        fs::write(&file, line_for_serial(2)).unwrap();
        fs::File::options().write(true).open(&file).unwrap().set_modified(modified).unwrap();

        assert_eq!(found_serial(&aged.current()), 2, "(reading past its age)");
        assert_eq!(found_serial(&fresh.current()), 1, "(reading within its age)");
    }

    #[test]
    fn the_file_is_not_looked_at_again_within_the_recheck_interval() {
        let directory = ScratchDirectory::created("ssh-certificate-interval");
        let file = directory.path().join("id_ed25519-cert.pub");
        let source = FileCertificate::beside(&directory.path().join("id_ed25519"), subject_blob());
        fs::write(&file, line_for_serial(1)).unwrap();
        assert_eq!(found_serial(&source.current()), 1, "(first read)");

        // A new size and a removal are both unseen until the interval has passed.
        fs::write(&file, format!("{} \n", line_for_serial(2))).unwrap();
        assert_eq!(found_serial(&source.current()), 1, "(changed within the interval)");
        fs::remove_file(&file).unwrap();
        assert_eq!(found_serial(&source.current()), 1, "(removed within the interval)");
        assert!(
            RECHECK_INTERVAL <= Duration::from_secs(2),
            "(recheck interval): expected a renewal to show within 2 s | received: {RECHECK_INTERVAL:?}"
        );
    }

    #[test]
    fn a_request_that_finds_another_looking_gets_the_previous_reading_and_does_not_wait() {
        let directory = ScratchDirectory::created("ssh-certificate-busy");
        let file = directory.path().join("id_ed25519-cert.pub");
        let source = FileCertificate::beside(&directory.path().join("id_ed25519"), subject_blob())
            .with_timing(Duration::ZERO, MAX_READING_AGE);
        fs::write(&file, line_for_serial(1)).unwrap();

        // Stands in for a request stalled in the file system.
        let stalled = source.looking.lock().unwrap();
        let unseen = source.current();
        drop(stalled);
        assert!(
            matches!(&unseen, CertificateReading::Unusable(reason) if reason.contains("being looked at")),
            "(nothing read yet while another looks): expected Unusable | received: {unseen:?}"
        );

        assert_eq!(found_serial(&source.current()), 1, "(first read)");
        fs::write(&file, format!("{} \n", line_for_serial(2))).unwrap();
        let stalled = source.looking.lock().unwrap();
        assert_eq!(found_serial(&source.current()), 1, "(previous reading while another looks)");
        drop(stalled);
        assert_eq!(found_serial(&source.current()), 2, "(after the other finished)");
    }

    #[test]
    fn the_modification_time_of_a_new_file_is_recent() {
        // The cache key means nothing if the platform reports no modification time; this
        // would show a platform where that is so.
        let directory = ScratchDirectory::created("ssh-certificate-mtime");
        let file = directory.path().join("a");
        fs::write(&file, "x").unwrap();
        let modified = fs::metadata(&file).unwrap().modified().unwrap();
        let age = SystemTime::now().duration_since(modified).unwrap_or_default();
        assert!(
            age < Duration::from_secs(3600),
            "(file age): expected under an hour | received: {age:?}"
        );
    }
}
