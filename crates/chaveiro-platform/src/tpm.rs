// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys kept in the machine's TPM, through Windows' Platform Crypto Provider (NCrypt).
//!
//! A key made there cannot be exported: the TPM signs with it and never gives it out, so
//! another machine cannot be handed a copy, even by a program running as the user or as
//! administrator while the key is usable. [`TpmKeyStore`] is that provider's surface, split from
//! what the SSH side makes of it so both can be tested without a TPM: `SystemTpm` (Windows
//! only) is the real one, and the types here, the error classification and the key blob
//! parsing included, build everywhere.
//!
//! Only ECDSA P-256 is made. The provider's raw signature is `r || s` in 64 bytes, and its
//! public key is the SEC1 point `0x04 || X || Y`; the SSH side turns both into SSH wire
//! encodings.

use std::fmt;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::SystemTpm;

/// The algorithm name the provider reports for an ECDSA P-256 key (`BCRYPT_ECDSA_P256_ALGORITHM`).
pub const ECDSA_P256: &str = "ECDSA_P256";

/// Length of the SEC1 uncompressed point of a P-256 public key: `0x04 || X || Y`.
pub const P256_POINT_LENGTH: usize = 1 + 32 + 32;

/// Length of an ECDSA P-256 signature as the provider gives it: `r || s`, 32 bytes each.
pub const P256_SIGNATURE_LENGTH: usize = 64;

/// What the provider says about a key it holds. Read back from the provider, not from what
/// was asked for when the key was made.
#[derive(Clone, PartialEq, Eq)]
pub struct TpmKeyDescription {
    /// The algorithm name the provider reports: [`ECDSA_P256`] for the keys this program
    /// makes.
    pub algorithm: String,
    /// The key's export policy, as the `NCRYPT_ALLOW_*_FLAG` bits. Zero means the private
    /// key cannot be exported in any form.
    pub export_policy: u32,
    /// The public key as a SEC1 uncompressed point.
    pub public_point: Vec<u8>,
    /// Whether the key wants a PIN (its usage authorization) before it signs.
    pub pin_required: bool,
}

impl fmt::Debug for TpmKeyDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmKeyDescription")
            .field("algorithm", &self.algorithm)
            .field("export_policy", &format_args!("{:#x}", self.export_policy))
            .field("public_point_length", &self.public_point.len())
            .field("pin_required", &self.pin_required)
            .finish()
    }
}

/// Why the provider did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmFailure {
    /// There is no usable TPM 2.0 behind the provider: it does not open, is not hardware, or
    /// is a TPM 1.2. Holds the whole reason for the user, as `(what): expected X | received: Y`.
    NoTpm(String),
    /// The provider has no key of that name.
    KeyMissing,
    /// The provider already has a key of that name; nothing was replaced.
    KeyExists,
    /// The key wants its PIN and none was given.
    PinRequired,
    /// The PIN given is not the key's.
    WrongPin,
    /// The TPM refuses authorizations for now, after too many wrong ones. Not the key's
    /// fault: the whole TPM is in lockout until its timer runs out or it is reset.
    LockedOut,
    /// The user cancelled a system prompt, or the request was cancelled.
    Cancelled,
    /// The provider cannot make or use a key of this kind: a TPM without ECC, or an
    /// algorithm it does not offer.
    Unsupported {
        /// The call that failed.
        call: &'static str,
        /// Its `HRESULT`.
        hresult: u32,
    },
    /// Anything else: the call and the `HRESULT` it answered.
    Failed {
        /// The call that failed.
        call: &'static str,
        /// Its `HRESULT`.
        hresult: u32,
    },
    /// The provider answered with something that is not what it documents, such as a public
    /// key blob of another curve. Holds the whole reason.
    Malformed(String),
}

impl fmt::Display for TpmFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTpm(reason) | Self::Malformed(reason) => f.write_str(reason),
            Self::KeyMissing => f.write_str(
                "(TPM key): expected a key of that name in the Platform Crypto Provider | received: none",
            ),
            Self::KeyExists => f.write_str(
                "(TPM key): expected an unused key name | received: a key of that name already exists",
            ),
            Self::PinRequired => {
                f.write_str("(TPM key PIN): expected the key's PIN | received: none given")
            }
            Self::WrongPin => f.write_str("(TPM key PIN): expected the key's PIN | received: another"),
            Self::LockedOut => f.write_str(
                "(TPM): expected authorizations to be accepted | received: the TPM is in lockout after too many wrong ones; wait or clear the lockout in Windows",
            ),
            Self::Cancelled => f.write_str("(TPM request): expected it to finish | received: cancelled"),
            Self::Unsupported { call, hresult } => write!(
                f,
                "({call}): expected the TPM to support ECDSA P-256 | received: HRESULT {hresult:#010x}"
            ),
            Self::Failed { call, hresult } => {
                write!(f, "({call}): expected success | received: HRESULT {hresult:#010x}")
            }
        }
    }
}

impl std::error::Error for TpmFailure {}

/// The Platform Crypto Provider, as far as this program uses it. Every method names a key by
/// its provider key name, which belongs to the current user.
///
/// A PIN is lent as text for one call: the implementation wipes its own copies, and nothing
/// here keeps it.
pub trait TpmKeyStore: Send + Sync {
    /// Makes a key of [`ECDSA_P256`] named `key_name`, with export policy none and, when
    /// `pin` is given, that PIN as its usage authorization, and describes it as the provider
    /// reports it afterwards.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyExists`] when the name is taken (nothing is replaced), and the
    /// others as the provider answers.
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure>;

    /// Describes the key named `key_name`, as the provider reports it now.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyMissing`] when there is none.
    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure>;

    /// Signs `digest`, the SHA-256 of the data, with the key named `key_name`, and returns
    /// the provider's signature: `r || s`, [`P256_SIGNATURE_LENGTH`] bytes. A key with a PIN
    /// takes it in `pin`; one without ignores it.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::PinRequired`] or [`TpmFailure::WrongPin`] for a key whose PIN was not
    /// given or is not right, [`TpmFailure::LockedOut`] while the TPM refuses
    /// authorizations, and the others as the provider answers.
    fn sign_digest(
        &self,
        key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure>;

    /// Deletes the key named `key_name` from the provider for good.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::KeyMissing`] when there is none.
    fn delete_key(&self, key_name: &str) -> Result<(), TpmFailure>;
}

/// The failure an `HRESULT` of `call` means, in the terms the SSH side acts on.
#[must_use]
pub fn failure_from_hresult(call: &'static str, hresult: u32) -> TpmFailure {
    // `NTE_*`, `TPM_E_*` and `TPM_20_E_*` values, spelled out so that the table builds on
    // every system and a test can name each one.
    match hresult {
        0x8009_0033 // NTE_INCORRECT_PASSWORD
        | 0x8028_008E // TPM_20_E_AUTH_FAIL
        | 0x8028_00A2 // TPM_20_E_BAD_AUTH
        | 0x8028_0001 // TPM_E_AUTHFAIL
        => TpmFailure::WrongPin,
        0x8009_0022 // NTE_SILENT_CONTEXT
        | 0x8009_002E // NTE_UI_REQUIRED
        | 0x8028_0125 // TPM_20_E_AUTH_MISSING
        => TpmFailure::PinRequired,
        0x8028_0921 // TPM_20_E_LOCKOUT
        | 0x8028_0803 // TPM_E_DEFEND_LOCK_RUNNING
        | 0x8029_041B // TPM_E_LOCKED_OUT
        => TpmFailure::LockedOut,
        0x8009_0036 // NTE_USER_CANCELLED
        | 0x8007_04C7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)
        | 0x8010_006E // SCARD_W_CANCELLED_BY_USER
        => TpmFailure::Cancelled,
        // The same answer a provider that does not open gives: no TPM that is ready to use.
        0x8009_0030 // NTE_DEVICE_NOT_READY
        => TpmFailure::NoTpm(format!(
            "({call}): expected a TPM 2.0 that is ready | received: HRESULT {hresult:#010x}; \
             this machine has no TPM, or it is off or disabled"
        )),
        0x8009_0016 // NTE_BAD_KEYSET
        | 0x8009_0019 // NTE_KEYSET_NOT_DEF
        | 0x8009_0011 // NTE_NOT_FOUND
        => TpmFailure::KeyMissing,
        0x8009_000F // NTE_EXISTS
        => TpmFailure::KeyExists,
        0x8009_0029 // NTE_NOT_SUPPORTED
        | 0x8009_0008 // NTE_BAD_ALGID
        => TpmFailure::Unsupported { call, hresult },
        _ => TpmFailure::Failed { call, hresult },
    }
}

/// Reads the SEC1 point out of the provider's `ECCPUBLICBLOB` of a P-256 key: a
/// `BCRYPT_ECCKEY_BLOB` header (magic, key length in bytes) and the two coordinates.
///
/// # Errors
///
/// The reason, as `(TPM public key): expected … | received: …`, for a blob that is not a
/// P-256 public key.
pub fn point_from_ecc_public_blob(blob: &[u8]) -> Result<Vec<u8>, String> {
    /// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC`: "ECS1".
    const ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
    let bad = |expected: &str, received: String| {
        format!("(TPM public key): expected {expected} | received: {received}")
    };
    let (Some(magic), Some(length)) = (
        blob.get(0..4).and_then(|bytes| bytes.try_into().ok()).map(u32::from_le_bytes),
        blob.get(4..8).and_then(|bytes| bytes.try_into().ok()).map(u32::from_le_bytes),
    ) else {
        return Err(bad("an ECC public key blob", format!("{} bytes", blob.len())));
    };
    if magic != ECDSA_PUBLIC_P256_MAGIC {
        return Err(bad("the ECDSA P-256 magic 0x31534345", format!("magic {magic:#010x}")));
    }
    if length != 32 || blob.len() != 8 + 64 {
        return Err(bad(
            "a 32-byte coordinate in a 72-byte blob",
            format!("coordinates of {length} bytes in a blob of {} bytes", blob.len()),
        ));
    }
    let mut point = Vec::with_capacity(P256_POINT_LENGTH);
    point.push(0x04);
    point.extend_from_slice(blob.get(8..).unwrap_or_default());
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_hresult_the_provider_answers_maps_to_the_failure_the_agent_acts_on() {
        let table: [(u32, TpmFailure); 17] = [
            (
                0x8009_0030,
                TpmFailure::NoTpm(
                    "(call): expected a TPM 2.0 that is ready | received: HRESULT 0x80090030; this machine has no TPM, or it is off or disabled"
                        .to_owned(),
                ),
            ),
            (0x8010_006E, TpmFailure::Cancelled),
            (0x8009_0033, TpmFailure::WrongPin),
            (0x8028_008E, TpmFailure::WrongPin),
            (0x8028_00A2, TpmFailure::WrongPin),
            (0x8028_0001, TpmFailure::WrongPin),
            (0x8009_0022, TpmFailure::PinRequired),
            (0x8009_002E, TpmFailure::PinRequired),
            (0x8028_0125, TpmFailure::PinRequired),
            (0x8028_0921, TpmFailure::LockedOut),
            (0x8028_0803, TpmFailure::LockedOut),
            (0x8009_0036, TpmFailure::Cancelled),
            (0x8007_04C7, TpmFailure::Cancelled),
            (0x8009_0016, TpmFailure::KeyMissing),
            (0x8009_0011, TpmFailure::KeyMissing),
            (0x8009_000F, TpmFailure::KeyExists),
            (0x8009_0029, TpmFailure::Unsupported { call: "call", hresult: 0x8009_0029 }),
        ];
        for (hresult, expected) in table {
            assert_eq!(
                failure_from_hresult("call", hresult),
                expected,
                "(HRESULT {hresult:#010x}): expected the failure the table names"
            );
        }
        assert_eq!(
            failure_from_hresult("NCryptSignHash", 0x8000_4005),
            TpmFailure::Failed { call: "NCryptSignHash", hresult: 0x8000_4005 },
            "(unlisted HRESULT): expected a failure naming the call and the value"
        );
    }

    #[test]
    fn a_failure_names_what_was_expected_and_what_was_received() {
        for failure in [
            TpmFailure::KeyMissing,
            TpmFailure::KeyExists,
            TpmFailure::PinRequired,
            TpmFailure::WrongPin,
            TpmFailure::LockedOut,
            TpmFailure::Cancelled,
            TpmFailure::Unsupported { call: "NCryptCreatePersistedKey", hresult: 0x8009_0029 },
            TpmFailure::Failed { call: "NCryptSignHash", hresult: 0x8000_4005 },
        ] {
            let text = failure.to_string();
            assert!(
                text.starts_with('(') && text.contains("expected") && text.contains("| received:"),
                "(failure {failure:?}): expected the form `(what): expected X | received: Y` | received: {text}"
            );
        }
        assert_eq!(
            TpmFailure::Failed { call: "NCryptSignHash", hresult: 0x8000_4005 }.to_string(),
            "(NCryptSignHash): expected success | received: HRESULT 0x80004005"
        );
    }

    /// The blob the provider returns for a P-256 key: header, X, Y.
    fn ecc_blob(magic: u32, length: u32, coordinates: &[u8]) -> Vec<u8> {
        let mut blob = magic.to_le_bytes().to_vec();
        blob.extend_from_slice(&length.to_le_bytes());
        blob.extend_from_slice(coordinates);
        blob
    }

    #[test]
    fn a_p256_public_blob_becomes_the_sec1_point() {
        let coordinates: Vec<u8> = (1..=64).collect();
        let point = point_from_ecc_public_blob(&ecc_blob(0x3153_4345, 32, &coordinates)).unwrap();
        assert_eq!(point.len(), P256_POINT_LENGTH);
        assert_eq!(point.first(), Some(&0x04), "(point tag): expected an uncompressed point");
        assert_eq!(point.get(1..), Some(coordinates.as_slice()));
    }

    #[test]
    fn a_blob_that_is_not_a_p256_public_key_is_refused_with_what_it_is() {
        let coordinates = [7u8; 64];
        let cases: [(&str, Vec<u8>, &str); 5] = [
            ("empty", Vec::new(), "0 bytes"),
            ("truncated header", vec![0x45, 0x43, 0x53], "3 bytes"),
            // ECDSA_PUBLIC_P384 ("ECS3").
            ("P-384 magic", ecc_blob(0x3353_4345, 48, &[0; 96]), "magic 0x33534345"),
            ("wrong coordinate length", ecc_blob(0x3153_4345, 48, &coordinates), "of 48 bytes"),
            ("short body", ecc_blob(0x3153_4345, 32, &coordinates[..40]), "a blob of 48 bytes"),
        ];
        for (label, blob, expected) in cases {
            let error = point_from_ecc_public_blob(&blob).unwrap_err();
            assert!(
                error.starts_with("(TPM public key): expected ") && error.contains(expected),
                "({label}): expected a refusal naming {expected:?} | received: {error}"
            );
        }
    }
}
