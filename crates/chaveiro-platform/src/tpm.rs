// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys kept in the machine's TPM: through Windows' Platform Crypto Provider (NCrypt), or on
//! Linux through the kernel's TPM resource manager (`/dev/tpmrm0`).
//!
//! A key made there cannot be exported: the TPM signs with it and never gives it out, so
//! another machine cannot be handed a copy, even by a program running as the user or as
//! administrator while the key is usable. [`TpmKeyStore`] is that surface, split from what
//! the SSH side makes of it so both can be tested without a TPM: `SystemTpm` (Windows and
//! Linux) is the real one, and the types here, the error classification and the key blob
//! parsing included, build everywhere.
//!
//! Only ECDSA P-256 is made. The raw signature is `r || s` in 64 bytes, and the public key is
//! the SEC1 point `0x04 || X || Y`; the SSH side turns both into SSH wire encodings.
//!
//! On Linux the TPM keeps no key by name: a key is a TPM-wrapped blob (the private part
//! encrypted under the TPM's storage key), which this program keeps in a file named after the
//! key and loads into the TPM for each use. The blob is no secret off the TPM: another TPM
//! cannot load it.

use std::fmt;

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::SystemTpm;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{DEVICE_PATH, DeviceTransport, SystemTpm, TpmTransport};

/// A software TPM (`swtpm`) to test against, and the transport that reaches it.
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod swtpm;

/// The algorithm name the provider reports for an ECDSA P-256 key (`BCRYPT_ECDSA_P256_ALGORITHM`).
pub const ECDSA_P256: &str = "ECDSA_P256";

/// Length of the SEC1 uncompressed point of a P-256 public key: `0x04 || X || Y`.
pub const P256_POINT_LENGTH: usize = 1 + 32 + 32;

/// Length of an ECDSA P-256 signature as the provider gives it: `r || s`, 32 bytes each.
pub const P256_SIGNATURE_LENGTH: usize = 64;

/// [`TpmKeyDescription::export_policy`] on Linux: the key's `fixedTPM` attribute is clear.
pub const MISSING_FIXED_TPM: u32 = 0x1;

/// [`TpmKeyDescription::export_policy`] on Linux: the key's `fixedParent` attribute is clear.
pub const MISSING_FIXED_PARENT: u32 = 0x2;

/// [`TpmKeyDescription::export_policy`] on Linux: the key's `sensitiveDataOrigin` attribute
/// is clear.
pub const MISSING_SENSITIVE_DATA_ORIGIN: u32 = 0x4;

/// What the provider says about a key it holds. Read back from the provider, not from what
/// was asked for when the key was made.
#[derive(Clone, PartialEq, Eq)]
pub struct TpmKeyDescription {
    /// The algorithm name the provider reports: [`ECDSA_P256`] for the keys this program
    /// makes.
    pub algorithm: String,
    /// The key's export policy. Zero means the private key cannot be exported in any form.
    ///
    /// On Windows these are the `NCRYPT_ALLOW_*_FLAG` bits the provider reports. On Linux
    /// they are the `TPMA_OBJECT` protections the key lacks: [`MISSING_FIXED_TPM`] when it
    /// is not bound to this TPM, [`MISSING_FIXED_PARENT`] when it can be duplicated under
    /// another parent, and [`MISSING_SENSITIVE_DATA_ORIGIN`] when its private part was not
    /// made inside the TPM.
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
    /// The TPM answered a command with a response code (`TPM_RC`) that has no better name
    /// here, on Linux, where the commands are the TPM's own. Holds the command and the code,
    /// which [`tpm_rc_name`] names when it is a known one.
    ResponseCode {
        /// The TCG name of the command, such as `TPM2_Sign`.
        call: &'static str,
        /// The `TPM_RC` it answered.
        code: u32,
    },
    /// The key's wrapped blob does not load into this TPM (`TPM_RC_INTEGRITY`): another TPM
    /// wrapped it, since the storage key is derived from each TPM's own seed, or the blob was
    /// changed. Linux only.
    KeyNotOfThisTpm,
    /// The TPM's storage key is not the one the key file was made under: the TPM answered
    /// `TPM2_CreatePrimary` with another public key than the one whose Name the file
    /// records. The TPM was cleared or replaced, or something on the way to it answered in its
    /// place. Refused before any secret is sent. Linux only.
    StorageKeyChanged,
    /// The provider answered with something that is not what it documents, such as a public
    /// key blob of another curve. Holds the whole reason.
    Malformed(String),
}

impl fmt::Display for TpmFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTpm(reason) | Self::Malformed(reason) => f.write_str(reason),
            Self::KeyMissing => f.write_str(if cfg!(windows) {
                "(TPM key): expected a key of that name in the Platform Crypto Provider | received: none"
            } else {
                "(TPM key): expected a wrapped key of that name in the agent's TPM key directory | received: none"
            }),
            Self::KeyExists => f.write_str(
                "(TPM key): expected an unused key name | received: a key of that name already exists",
            ),
            Self::PinRequired => {
                f.write_str("(TPM key PIN): expected the key's PIN | received: none given")
            }
            Self::WrongPin => f.write_str("(TPM key PIN): expected the key's PIN | received: another"),
            Self::LockedOut => f.write_str(if cfg!(windows) {
                "(TPM): expected authorizations to be accepted | received: the TPM is in lockout after too many wrong ones; wait or clear the lockout in Windows"
            } else {
                "(TPM): expected authorizations to be accepted | received: TPM_RC_LOCKOUT, the TPM is in lockout after too many wrong ones; wait for the lockout to end, or clear it with the TPM's lockout password (`tpm2_dictionarylockout --clear-lockout`)"
            }),
            Self::Cancelled => f.write_str("(TPM request): expected it to finish | received: cancelled"),
            Self::Unsupported { call, hresult } => write!(
                f,
                "({call}): expected the TPM to support ECDSA P-256 | received: HRESULT {hresult:#010x}"
            ),
            Self::Failed { call, hresult } => {
                write!(f, "({call}): expected success | received: HRESULT {hresult:#010x}")
            }
            // The storage key is made under the owner, whose authorization is sent empty.
            Self::ResponseCode { call: call @ "TPM2_CreatePrimary", code }
                if matches!(tpm_rc_number(*code), 0x8E | 0xA2) =>
            {
                write!(
                    f,
                    "({call}): expected a TPM whose owner has no password | received: {}, its owner has one, and chaveiro needs it empty",
                    tpm_rc_text(*code)
                )
            }
            Self::ResponseCode { call, code } => {
                write!(f, "({call}): expected success | received: {}", tpm_rc_text(*code))
            }
            Self::StorageKeyChanged => f.write_str(
                "(TPM storage key): expected the key this TPM made when the key file was written | received: another public key; the TPM was cleared or replaced, or something between this program and the TPM answered in its place",
            ),
            Self::KeyNotOfThisTpm => f.write_str(
                "(TPM key): expected a key wrapped by this TPM's storage key | received: one it cannot load (TPM_RC_INTEGRITY); another TPM made it, or its file was changed",
            ),
        }
    }
}

impl std::error::Error for TpmFailure {}

/// The TPM, as far as this program uses it (Windows' Platform Crypto Provider, or the TPM
/// behind `/dev/tpmrm0`). Every method names a key by its provider key name, which belongs to
/// the current user.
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

/// A secret kept by the TPM behind a PIN, as quick unlock keeps the one that opens a vault.
/// What [`TpmSealer::seal`] returns is no secret off the TPM that made it; the caller stores
/// it. Linux only: a fake stands in for it in the tests of every system.
pub trait TpmSealer: Send + Sync {
    /// Seals `secret` in this TPM so that only `pin` gets it back. Wrong PINs count toward
    /// the TPM's lockout.
    ///
    /// # Errors
    ///
    /// As the TPM answers.
    fn seal(&self, secret: &[u8], pin: &str) -> Result<Vec<u8>, TpmFailure>;

    /// The secret in `sealed`.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::WrongPin`], [`TpmFailure::LockedOut`],
    /// [`TpmFailure::StorageKeyChanged`] for a blob of a TPM that was cleared or is another
    /// one, and the others as the TPM answers.
    fn unseal(&self, sealed: &[u8], pin: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, TpmFailure>;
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

/// The `TPM_RC` of a TPM 2.0 command's answer split into its parts (TCG TPM 2.0 Library Part 2,
/// section 6.6.1): the error number, with the version and format bits that tell which of
/// the four families it belongs to. Parameter, handle and session numbers (`P` and `N`) are
/// left out: a response code names what went wrong, not in which argument.
fn tpm_rc_number(code: u32) -> u32 {
    if code & 0x80 != 0 {
        // Format one: bit 7 set, the number in bits 0 to 5, `P` in bit 6, `N` in bits 8 to 11.
        0x80 | (code & 0x3F)
    } else {
        // Version one and warnings (`RC_VER1` 0x100, `RC_WARN` 0x900): the number is in the
        // low byte, the family above it.
        code & 0xFFF
    }
}

/// The TCG name of a `TPM_RC`, when it is one this program knows.
#[must_use]
pub fn tpm_rc_name(code: u32) -> Option<&'static str> {
    Some(match tpm_rc_number(code) {
        0x100 => "TPM_RC_INITIALIZE",
        0x101 => "TPM_RC_FAILURE",
        0x120 => "TPM_RC_DISABLED",
        0x125 => "TPM_RC_AUTH_MISSING",
        0x143 => "TPM_RC_COMMAND_CODE",
        0x155 => "TPM_RC_SENSITIVE",
        0x81 => "TPM_RC_ASYMMETRIC",
        0x82 => "TPM_RC_ATTRIBUTES",
        0x84 => "TPM_RC_VALUE",
        0x8B => "TPM_RC_HANDLE",
        0x8E => "TPM_RC_AUTH_FAIL",
        0x92 => "TPM_RC_SCHEME",
        0x95 => "TPM_RC_SIZE",
        0x9F => "TPM_RC_INTEGRITY",
        0xA2 => "TPM_RC_BAD_AUTH",
        0xA5 => "TPM_RC_BINDING",
        0xA6 => "TPM_RC_CURVE",
        0x902 => "TPM_RC_OBJECT_MEMORY",
        0x903 => "TPM_RC_SESSION_MEMORY",
        0x904 => "TPM_RC_MEMORY",
        0x905 => "TPM_RC_SESSION_HANDLES",
        0x906 => "TPM_RC_OBJECT_HANDLES",
        0x908 => "TPM_RC_YIELDED",
        0x909 => "TPM_RC_CANCELED",
        0x90A => "TPM_RC_TESTING",
        0x920 => "TPM_RC_NV_RATE",
        0x921 => "TPM_RC_LOCKOUT",
        0x922 => "TPM_RC_RETRY",
        0x923 => "TPM_RC_NV_UNAVAILABLE",
        _ => return None,
    })
}

/// A `TPM_RC` as text: `TPM_RC 0x98e (TPM_RC_AUTH_FAIL)`, or without the name when it has
/// none here.
#[must_use]
pub fn tpm_rc_text(code: u32) -> String {
    match tpm_rc_name(code) {
        Some(name) => format!("TPM_RC {code:#05x} ({name})"),
        None => format!("TPM_RC {code:#05x}"),
    }
}

/// The failure a `TPM_RC` of `call` means, in the terms the SSH side acts on.
///
/// `key_authorization` says whether the command proved the authorization of a key with a
/// PIN. A bad authorization is then a wrong PIN; on a command that carried no PIN (the
/// owner's or the storage key's authorization is empty) it is a TPM set up with a password
/// where this program expects none, and is reported as the response code it is.
#[must_use]
pub fn failure_from_tpm_rc(call: &'static str, code: u32, key_authorization: bool) -> TpmFailure {
    match tpm_rc_number(code) {
        0x8E /* TPM_RC_AUTH_FAIL */ | 0xA2 /* TPM_RC_BAD_AUTH */ if key_authorization => {
            TpmFailure::WrongPin
        }
        0x125 /* TPM_RC_AUTH_MISSING */ if key_authorization => TpmFailure::PinRequired,
        0x921 /* TPM_RC_LOCKOUT */ => TpmFailure::LockedOut,
        0x909 /* TPM_RC_CANCELED */ => TpmFailure::Cancelled,
        // `TPM2_Load` of a blob another TPM wrapped.
        0x9F /* TPM_RC_INTEGRITY */ if call == "TPM2_Load" => TpmFailure::KeyNotOfThisTpm,
        // A TPM that was never started, or that is in failure mode, serves nothing.
        0x100 /* TPM_RC_INITIALIZE */ | 0x101 /* TPM_RC_FAILURE */ | 0x120 /* TPM_RC_DISABLED */ => {
            TpmFailure::NoTpm(format!(
                "({call}): expected a TPM 2.0 that is started and ready | received: {}; the TPM is not started, is in failure mode or is disabled",
                tpm_rc_text(code)
            ))
        }
        _ => TpmFailure::ResponseCode { call, code },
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
            TpmFailure::ResponseCode { call: "TPM2_Sign", code: 0x9A2 },
            TpmFailure::KeyNotOfThisTpm,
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

    #[test]
    fn a_response_code_is_named_without_its_parameter_handle_or_session_number() {
        // TPM_RC_AUTH_FAIL (0x08E) as the TPM answers it for the first session: N = 1 (0x100).
        assert_eq!(tpm_rc_name(0x98E), Some("TPM_RC_AUTH_FAIL"));
        assert_eq!(tpm_rc_name(0x18E), Some("TPM_RC_AUTH_FAIL"));
        assert_eq!(tpm_rc_name(0x9F), Some("TPM_RC_INTEGRITY"));
        // Parameter 1 (P set, N = 1) of TPM_RC_VALUE.
        assert_eq!(tpm_rc_name(0x1C4), Some("TPM_RC_VALUE"));
        assert_eq!(tpm_rc_name(0x921), Some("TPM_RC_LOCKOUT"));
        assert_eq!(tpm_rc_name(0x909), Some("TPM_RC_CANCELED"));
        assert_eq!(tpm_rc_name(0x7FF), None, "(unlisted code)");
        assert_eq!(tpm_rc_text(0x921), "TPM_RC 0x921 (TPM_RC_LOCKOUT)");
        assert_eq!(tpm_rc_text(0x7FF), "TPM_RC 0x7ff");
    }

    #[test]
    fn every_response_code_the_tpm_answers_maps_to_the_failure_the_agent_acts_on() {
        let table: [(&str, u32, bool, TpmFailure); 12] = [
            ("TPM2_Sign", 0x98E, true, TpmFailure::WrongPin),
            ("TPM2_Sign", 0x9A2, true, TpmFailure::WrongPin),
            ("TPM2_Sign", 0x125, true, TpmFailure::PinRequired),
            ("TPM2_Sign", 0x921, true, TpmFailure::LockedOut),
            ("TPM2_CreatePrimary", 0x921, false, TpmFailure::LockedOut),
            ("TPM2_Sign", 0x909, true, TpmFailure::Cancelled),
            ("TPM2_Load", 0x29F, false, TpmFailure::KeyNotOfThisTpm),
            // Without a PIN in play, an authorization failure is the TPM's setup, not a PIN.
            (
                "TPM2_CreatePrimary",
                0x98E,
                false,
                TpmFailure::ResponseCode { call: "TPM2_CreatePrimary", code: 0x98E },
            ),
            (
                "TPM2_Sign",
                0x125,
                false,
                TpmFailure::ResponseCode { call: "TPM2_Sign", code: 0x125 },
            ),
            // Integrity is a key of another TPM only when loading one.
            ("TPM2_Sign", 0x9F, true, TpmFailure::ResponseCode { call: "TPM2_Sign", code: 0x9F }),
            ("TPM2_Sign", 0x7FF, true, TpmFailure::ResponseCode { call: "TPM2_Sign", code: 0x7FF }),
            (
                "TPM2_Create",
                0x904,
                false,
                TpmFailure::ResponseCode { call: "TPM2_Create", code: 0x904 },
            ),
        ];
        for (call, code, key_authorization, expected) in table {
            assert_eq!(
                failure_from_tpm_rc(call, code, key_authorization),
                expected,
                "({call}, TPM_RC {code:#05x}, key authorization {key_authorization}): expected the failure the table names"
            );
        }
        for code in [0x100, 0x101, 0x120] {
            let failure = failure_from_tpm_rc("TPM2_Sign", code, true);
            assert!(
                matches!(&failure, TpmFailure::NoTpm(reason) if reason.contains(&tpm_rc_text(code))),
                "(TPM_RC {code:#05x}): expected NoTpm naming the code | received: {failure:?}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn the_lockout_text_names_the_response_code_and_how_to_clear_it() {
        let text = TpmFailure::LockedOut.to_string();
        assert!(
            text.contains("TPM_RC_LOCKOUT") && text.contains("tpm2_dictionarylockout"),
            "(lockout text): expected the code and the way out | received: {text}"
        );
        assert_eq!(
            TpmFailure::ResponseCode { call: "TPM2_Sign", code: 0x98E }.to_string(),
            "(TPM2_Sign): expected success | received: TPM_RC 0x98e (TPM_RC_AUTH_FAIL)"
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
