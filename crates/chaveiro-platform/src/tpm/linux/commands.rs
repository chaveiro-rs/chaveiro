// SPDX-License-Identifier: GPL-3.0-or-later

//! The eight TPM 2.0 commands this program sends, built and parsed by hand: `TPM2_CreatePrimary`
//! (the storage key), `TPM2_StartAuthSession` (a salted HMAC session), `TPM2_Create` (the
//! signing key or a sealed secret, wrapped by the storage key), `TPM2_Load`,
//! `TPM2_ReadPublic`, `TPM2_Sign`, `TPM2_Unseal` and `TPM2_FlushContext`.
//!
//! Sources, all TCG TPM 2.0 Library: Part 2 (Structures) for the layouts (`TPMT_PUBLIC` 12.2.4,
//! `TPMS_ECC_PARMS` 12.2.3.6, `TPMT_SIGNATURE` 11.3.4, `TPMS_SENSITIVE_CREATE` 12.1.7, command
//! and response headers in 6.9 and 18); Part 3 (Commands) for each command's handles and
//! parameters; Part 4 (Supporting Routines) of the reference implementation for the response
//! codes. The command codes and the constants below are from Part 2, section 6.5.2 (`TPM_CC`),
//! 6.3 (`TPM_ALG_ID`), 7.4 (`TPM_RH`) and 8.3 (`TPMA_OBJECT`).

use super::session::{
    DIGEST_LENGTH, HmacSession, PendingResponse, SESSION_DECRYPT, SESSION_ENCRYPT, kdfe,
};
use super::transport::TpmTransport;
use super::wire::{Reader, Writer};
use crate::tpm::TpmFailure;
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
/// `TPM_ST_HASHCHECK`, the tag of a validation ticket for a digest the TPM did not compute.
const TPM_ST_HASHCHECK: u16 = 0x8024;

pub(super) const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_SIGN: u32 = 0x0000_015D;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
pub(super) const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
pub(super) const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;

const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RS_PW: u32 = 0x4000_0009;

const TPM_ALG_XOR: u16 = 0x000A;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_SE_HMAC: u8 = 0x00;

/// `TPMA_OBJECT` bits.
pub(super) mod object_attributes {
    pub(in super::super) const FIXED_TPM: u32 = 1 << 1;
    pub(in super::super) const FIXED_PARENT: u32 = 1 << 4;
    pub(in super::super) const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    pub(in super::super) const USER_WITH_AUTH: u32 = 1 << 6;
    pub(in super::super) const NO_DA: u32 = 1 << 10;
    pub(in super::super) const RESTRICTED: u32 = 1 << 16;
    pub(in super::super) const DECRYPT: u32 = 1 << 17;
    pub(in super::super) const SIGN_ENCRYPT: u32 = 1 << 18;

    /// The storage key of the TCG provisioning guidance: `fixedTPM | fixedParent |
    /// sensitiveDataOrigin | userWithAuth | noDA | restricted | decrypt` (0x30472).
    pub(in super::super) const STORAGE_KEY: u32 = FIXED_TPM
        | FIXED_PARENT
        | SENSITIVE_DATA_ORIGIN
        | USER_WITH_AUTH
        | NO_DA
        | RESTRICTED
        | DECRYPT;

    /// A signing key that cannot leave this TPM or its storage key, and whose authorization
    /// failures count toward the TPM's lockout (`noDA` is not set): `fixedTPM | fixedParent |
    /// sensitiveDataOrigin | userWithAuth | sign` (0x40072).
    pub(in super::super) const SIGNING_KEY: u32 =
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | SIGN_ENCRYPT;
}

/// Why a command did not give its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CommandError {
    /// The TPM answered with this response code.
    Code {
        /// The TCG name of the command.
        call: &'static str,
        /// The response code (`TPM_RC`).
        code: u32,
    },
    /// The device failed, or the answer is not what the specification says.
    Other(TpmFailure),
}

impl CommandError {
    fn malformed(call: &'static str, reason: &str) -> Self {
        Self::Other(TpmFailure::Malformed(format!(
            "({call}): expected a well-formed TPM answer | received: {reason}"
        )))
    }
}

/// The public area of a key, as far as this program reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PublicArea {
    /// `TPMI_ALG_PUBLIC`: `TPM_ALG_ECC` (0x23) for the keys made here.
    pub(super) algorithm: u16,
    /// `TPMA_OBJECT`.
    pub(super) attributes: u32,
    /// The curve of an ECC key.
    pub(super) curve: Option<u16>,
    /// The point of an ECC key: x, then y.
    pub(super) point: Option<(Vec<u8>, Vec<u8>)>,
}

impl PublicArea {
    /// The SEC1 uncompressed point `0x04 || X || Y`, each coordinate left-padded to 32 bytes.
    pub(super) fn sec1_point(&self) -> Option<Vec<u8>> {
        let (x, y) = self.point.as_ref()?;
        if x.len() > 32 || y.len() > 32 {
            return None;
        }
        let mut point = vec![0x04];
        for coordinate in [x, y] {
            point.extend(std::iter::repeat_n(0u8, 32 - coordinate.len()));
            point.extend_from_slice(coordinate);
        }
        Some(point)
    }

    /// `TPM_ALG_ECC` with `TPM_ECC_NIST_P256`.
    pub(super) fn is_p256(&self) -> bool {
        self.algorithm == TPM_ALG_ECC && self.curve == Some(TPM_ECC_NIST_P256)
    }
}

/// Reads a `TPMT_PUBLIC` (the contents of a `TPM2B_PUBLIC`). Of an ECC key it reads
/// everything down to the point; of any other type only the first fields, since nothing here
/// uses one.
pub(super) fn parse_public_area(contents: &[u8]) -> Result<PublicArea, String> {
    let mut reader = Reader::new(contents);
    let algorithm = reader.u16("public area type")?;
    let _name_alg = reader.u16("public area nameAlg")?;
    let attributes = reader.u32("public area objectAttributes")?;
    reader.sized("public area authPolicy")?;
    if algorithm != TPM_ALG_ECC {
        return Ok(PublicArea { algorithm, attributes, curve: None, point: None });
    }
    // TPMS_ECC_PARMS: symmetric, scheme, curveID, kdf.
    if reader.u16("ECC symmetric algorithm")? != TPM_ALG_NULL {
        reader.u16("ECC symmetric key bits")?;
        reader.u16("ECC symmetric mode")?;
    }
    let scheme = reader.u16("ECC scheme")?;
    if scheme != TPM_ALG_NULL {
        reader.u16("ECC scheme hash")?;
    }
    let curve = reader.u16("ECC curve")?;
    if reader.u16("ECC KDF scheme")? != TPM_ALG_NULL {
        reader.u16("ECC KDF hash")?;
    }
    let x = reader.sized("ECC unique x")?.to_vec();
    let y = reader.sized("ECC unique y")?.to_vec();
    Ok(PublicArea { algorithm, attributes, curve: Some(curve), point: Some((x, y)) })
}

/// A `TPMT_PUBLIC` for an ECC P-256 key.
fn ecc_p256_template(
    attributes: u32,
    symmetric_cfb_aes_128: bool,
    sign_with_ecdsa_sha256: bool,
    unique_zero_bytes: usize,
) -> Vec<u8> {
    let mut template = Writer::new();
    template.u16(TPM_ALG_ECC).u16(TPM_ALG_SHA256).u32(attributes).sized(&[]);
    if symmetric_cfb_aes_128 {
        template.u16(TPM_ALG_AES).u16(128).u16(TPM_ALG_CFB);
    } else {
        template.u16(TPM_ALG_NULL);
    }
    if sign_with_ecdsa_sha256 {
        template.u16(TPM_ALG_ECDSA).u16(TPM_ALG_SHA256);
    } else {
        template.u16(TPM_ALG_NULL);
    }
    template.u16(TPM_ECC_NIST_P256).u16(TPM_ALG_NULL);
    let zeros = vec![0u8; unique_zero_bytes];
    template.sized(&zeros).sized(&zeros);
    template.into_bytes()
}

/// The storage key every key of this program is wrapped by: the ECC P-256 template of the TCG
/// provisioning guidance (restricted decryption key, AES-128-CFB, a unique field of 32 zero
/// bytes per coordinate). It is derived from the TPM's owner seed, so the same template gives
/// the same key on the same TPM each time and another key on any other TPM.
fn storage_key_template() -> Vec<u8> {
    ecc_p256_template(object_attributes::STORAGE_KEY, true, false, 32)
}

/// The template of a signing key: ECDSA with SHA-256 only, and a unique field the TPM fills.
fn signing_key_template() -> Vec<u8> {
    ecc_p256_template(object_attributes::SIGNING_KEY, false, true, 0)
}

/// The template of a sealed data object: `TPM2_Unseal` gives its data to whoever proves its
/// authorization value. `noDA` is not set, so wrong guesses count toward the TPM's lockout,
/// and `sensitiveDataOrigin` is not, as the data comes from this program.
fn sealed_data_template() -> Vec<u8> {
    let mut template = Writer::new();
    template
        .u16(TPM_ALG_KEYEDHASH)
        .u16(TPM_ALG_SHA256)
        .u32(
            object_attributes::FIXED_TPM
                | object_attributes::FIXED_PARENT
                | object_attributes::USER_WITH_AUTH,
        )
        // authPolicy, the scheme and the unique field, all empty.
        .sized(&[])
        .u16(TPM_ALG_NULL)
        .sized(&[]);
    template.into_bytes()
}

/// A key the TPM holds in a transient slot: its handle, and its `Name` that commands hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LoadedKey {
    pub(super) handle: u32,
    pub(super) name: Vec<u8>,
}

/// The storage key, and what a salted session needs of its public half.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StorageKey {
    pub(super) key: LoadedKey,
    x: Vec<u8>,
    y: Vec<u8>,
}

/// A key as `TPM2_Create` gives it: the two structures a later `TPM2_Load` takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WrappedKey {
    /// `TPM2B_PRIVATE`, size field included: the private part, encrypted under the storage key.
    pub(super) private: Vec<u8>,
    /// `TPM2B_PUBLIC`, size field included.
    pub(super) public: Vec<u8>,
}

/// The parts of a response a command's parser needs.
struct Response {
    handles: Vec<u32>,
    parameters: Vec<u8>,
    /// The authorization area: one `nonce`, `attributes`, `hmac` entry per session.
    authorization: Vec<u8>,
}

/// The commands, over a transport. Handles it loads stay loaded until [`Commands::flush`].
pub(super) struct Commands<'t> {
    transport: &'t mut dyn TpmTransport,
}

/// How a command that takes the authorization of one entity proves it.
enum Proof<'s> {
    /// The password session with an empty password: for an entity whose value is empty.
    EmptyPassword,
    /// A salted HMAC session and the entity's authorization value, which is only keyed with.
    Session { session: &'s HmacSession, auth_value: &'s [u8] },
}

impl<'t> Commands<'t> {
    pub(super) fn new(transport: &'t mut dyn TpmTransport) -> Self {
        Self { transport }
    }

    /// Builds the command, sends it and splits the answer.
    ///
    /// `handles` is the handle area, `authorization` the entries of the authorization area
    /// (none: no sessions), `parameters` the rest. `response_handles` is how many handles the
    /// response starts with.
    fn execute(
        &mut self,
        call: &'static str,
        command_code: u32,
        handles: &[u32],
        authorization: &[Vec<u8>],
        parameters: &[u8],
        response_handles: usize,
    ) -> Result<Response, CommandError> {
        let sessions = !authorization.is_empty();
        let mut body = Writer::new();
        for handle in handles {
            body.u32(*handle);
        }
        if sessions {
            let area: Vec<u8> = authorization.iter().flatten().copied().collect();
            body.u32(u32::try_from(area.len()).unwrap_or(u32::MAX)).raw(&area);
        }
        body.raw(parameters);
        let body = body.into_bytes();

        let mut command = Writer::new();
        command
            .u16(if sessions { TPM_ST_SESSIONS } else { TPM_ST_NO_SESSIONS })
            .u32(u32::try_from(10 + body.len()).unwrap_or(u32::MAX))
            .u32(command_code)
            .raw(&body);
        let answer = self.transport.exchange(&command.into_bytes()).map_err(CommandError::Other)?;
        parse_response(call, &answer, response_handles)
    }

    /// The entry of the password session with an empty password.
    fn empty_password_entry() -> Vec<u8> {
        let mut entry = Writer::new();
        entry.u32(TPM_RS_PW).sized(&[]).u8(0x01).sized(&[]);
        entry.into_bytes()
    }

    /// `TPM2_CreatePrimary` under the owner hierarchy with the storage key template.
    ///
    /// The owner's authorization is empty on a machine that nobody took ownership of, as
    /// Linux distributions leave it; a password set on it makes the TPM answer
    /// `TPM_RC_BAD_AUTH`, which the caller reports.
    pub(super) fn create_storage_key(&mut self) -> Result<StorageKey, CommandError> {
        const CALL: &str = "TPM2_CreatePrimary";
        let mut sensitive = Writer::new();
        sensitive.sized(&[]).sized(&[]);
        let mut parameters = Writer::new();
        parameters
            .sized(&sensitive.into_bytes())
            .sized(&storage_key_template())
            .sized(&[])
            // creationPCR: an empty TPML_PCR_SELECTION.
            .u32(0);
        let response = self.execute(
            CALL,
            TPM_CC_CREATE_PRIMARY,
            &[TPM_RH_OWNER],
            &[Self::empty_password_entry()],
            &parameters.into_bytes(),
            1,
        )?;
        let handle = response.handles.first().copied().unwrap_or_default();
        let storage = (|| {
            let mut reader = Reader::new(&response.parameters);
            let public = reader.sized("outPublic")?;
            reader.sized("creationData")?;
            reader.sized("creationHash")?;
            // creationTicket: tag, hierarchy, digest.
            reader.u16("creationTicket tag")?;
            reader.u32("creationTicket hierarchy")?;
            reader.sized("creationTicket digest")?;
            let reported_name = reader.sized("name")?;
            // The name is computed from the public area, never taken from the answer: it is
            // what a key file records, and what every later use is compared with.
            let name = object_name(public);
            if reported_name != name {
                return Err(
                    "name: expected the Name of outPublic (nameAlg and its SHA-256) | received: another"
                        .to_owned(),
                );
            }
            let area = parse_public_area(public)?;
            let is_p256 = area.is_p256();
            let (x, y) = area
                .point
                .filter(|_| is_p256)
                .ok_or_else(|| "outPublic: expected an ECC P-256 storage key".to_owned())?;
            Ok::<_, String>(StorageKey { key: LoadedKey { handle, name }, x, y })
        })();
        match storage {
            Ok(storage) => Ok(storage),
            Err(reason) => {
                // The TPM made a key this program cannot use; do not leave it loaded.
                let _ = self.flush(handle);
                Err(CommandError::malformed(CALL, &reason))
            }
        }
    }

    /// `TPM2_StartAuthSession` of an HMAC session salted for `storage`: a random ephemeral
    /// P-256 key is agreed with the storage key by ECDH, and the salt is `KDFe` of the shared
    /// x coordinate, so only the TPM can recover it from the encrypted salt it is sent.
    ///
    /// The session obfuscates parameters with `XOR` keyed by SHA-256 (Part 1, section 21.2).
    pub(super) fn start_salted_session(
        &mut self,
        storage: &StorageKey,
    ) -> Result<HmacSession, CommandError> {
        const CALL: &str = "TPM2_StartAuthSession";
        let other = |reason: String| {
            CommandError::Other(TpmFailure::Malformed(format!(
                "({CALL}): expected a session salt to be made | received: {reason}"
            )))
        };
        let ephemeral = SecretKey::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|error| other(error.to_string()))?;
        let ephemeral_point = ephemeral.public_key().to_sec1_point(false);
        let ephemeral_bytes = ephemeral_point.as_bytes();
        let (Some(ephemeral_x), Some(ephemeral_y)) =
            (ephemeral_bytes.get(1..33), ephemeral_bytes.get(33..65))
        else {
            return Err(other("an ephemeral key that is not a 65-byte point".to_owned()));
        };
        let storage_public = PublicKey::from_sec1_bytes(
            &storage_point_bytes(storage).ok_or_else(|| other("a storage key point".to_owned()))?,
        )
        .map_err(|error| other(format!("a storage key that is not on the curve: {error}")))?;
        let shared =
            p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), storage_public.as_affine());
        // KDFe(SHA-256, Z, "SECRET", ephemeral x, TPM key x, 256 bits).
        let salt = kdfe(shared.raw_secret_bytes(), "SECRET", ephemeral_x, &storage.x, 256);

        let mut nonce_caller = [0u8; DIGEST_LENGTH];
        getrandom::fill(&mut nonce_caller)
            .map_err(|error| other(format!("no random source: {error}")))?;
        let mut encrypted_salt = Writer::new();
        encrypted_salt.sized(ephemeral_x).sized(ephemeral_y);
        let mut parameters = Writer::new();
        parameters
            .sized(&nonce_caller)
            .sized(&encrypted_salt.into_bytes())
            .u8(TPM_SE_HMAC)
            // symmetric: XOR obfuscation with SHA-256.
            .u16(TPM_ALG_XOR)
            .u16(TPM_ALG_SHA256)
            // authHash.
            .u16(TPM_ALG_SHA256);
        let response = self.execute(
            CALL,
            TPM_CC_START_AUTH_SESSION,
            &[storage.key.handle, TPM_RH_NULL],
            &[],
            &parameters.into_bytes(),
            1,
        )?;
        let handle = response.handles.first().copied().unwrap_or_default();
        // The TPM holds the session from here: one that cannot be used is flushed, or each
        // such answer would use up one of the TPM's few session slots.
        let session = Reader::new(&response.parameters)
            .sized("nonceTPM")
            .map_err(|reason| CommandError::malformed(CALL, &reason))
            .and_then(|nonce_tpm| {
                HmacSession::new(handle, &salt, &nonce_caller, nonce_tpm).map_err(other)
            });
        if session.is_err() {
            let _ = self.flush(handle);
        }
        session
    }

    /// The authorization entry and the check of the answer for one command.
    fn prove(
        proof: &Proof<'_>,
        command_code: u32,
        names: &[&[u8]],
        parameters: &mut [u8],
        attributes: u8,
    ) -> Result<(Vec<u8>, Option<PendingResponse>), CommandError> {
        match proof {
            Proof::EmptyPassword => Ok((Self::empty_password_entry(), None)),
            Proof::Session { session, auth_value } => {
                let authorization = session
                    .authorize(command_code, names, parameters, auth_value, attributes)
                    .map_err(|reason| {
                        CommandError::Other(TpmFailure::Malformed(format!(
                            "(TPM session): expected an authorization | received: {reason}"
                        )))
                    })?;
                Ok((authorization.entry, Some(authorization.pending)))
            }
        }
    }

    /// Checks the session HMAC of the answer to a command sent under `pending`.
    fn check_answer(
        call: &'static str,
        response: &Response,
        pending: Option<&PendingResponse>,
    ) -> Result<(), CommandError> {
        let Some(pending) = pending else { return Ok(()) };
        let mut reader = Reader::new(&response.authorization);
        let entry = (|| {
            let nonce = reader.sized("response nonce")?;
            let attributes = reader.u8("response session attributes")?;
            let proof = reader.sized("response hmac")?;
            Ok::<_, String>((nonce, attributes, proof))
        })();
        let (nonce, attributes, proof) =
            entry.map_err(|reason| CommandError::malformed(call, &reason))?;
        if pending.verifies(&response.parameters, nonce, attributes, proof) {
            Ok(())
        } else {
            Err(CommandError::Other(TpmFailure::Malformed(format!(
                "({call}): expected the session HMAC of the TPM's answer to verify | received: one that does not; the answer did not come from the TPM that holds the session"
            ))))
        }
    }

    /// `TPM2_Create` of a signing key under `storage`. With a non-empty `user_auth` the
    /// session obfuscates it on the way in (the `decrypt` attribute) and the key's own
    /// authorization will be an HMAC key, never a password on the bus.
    ///
    /// Returns the wrapped key, and the public area the TPM made.
    pub(super) fn create_signing_key(
        &mut self,
        storage: &StorageKey,
        user_auth: &[u8],
    ) -> Result<(WrappedKey, PublicArea), CommandError> {
        self.create(storage, user_auth, &[], &signing_key_template())
    }

    /// `TPM2_Create` of a data object that seals `data` behind `user_auth`, both obfuscated
    /// on the way in. `user_auth` is not empty: without a session the data would cross the
    /// bus in the clear.
    pub(super) fn create_sealed_data(
        &mut self,
        storage: &StorageKey,
        user_auth: &[u8],
        data: &[u8],
    ) -> Result<WrappedKey, CommandError> {
        if user_auth.is_empty() {
            return Err(CommandError::malformed("TPM2_Create", "an empty authorization value"));
        }
        let (wrapped, _) = self.create(storage, user_auth, data, &sealed_data_template())?;
        Ok(wrapped)
    }

    /// `TPM2_Create` under `storage` of the object `template` describes.
    fn create(
        &mut self,
        storage: &StorageKey,
        user_auth: &[u8],
        data: &[u8],
        template: &[u8],
    ) -> Result<(WrappedKey, PublicArea), CommandError> {
        const CALL: &str = "TPM2_Create";
        let session =
            if user_auth.is_empty() { None } else { Some(self.start_salted_session(storage)?) };
        // The authorization value is in these buffers in the clear until the session masks
        // it: they are sized for it up front, so that no copy is left in a freed allocation,
        // and wiped when dropped.
        let mut sensitive = Writer::with_capacity(user_auth.len() + data.len() + 4);
        sensitive.sized(user_auth).sized(data);
        let sensitive = sensitive.into_zeroizing();
        let mut parameters = Writer::with_capacity(sensitive.len() + template.len() + 10);
        parameters.sized(&sensitive).sized(template).sized(&[]).u32(0);
        let mut parameters = parameters.into_zeroizing();
        let outcome = (|| {
            let proof = match &session {
                // The storage key's own authorization is empty.
                Some(session) => Proof::Session { session, auth_value: &[] },
                None => Proof::EmptyPassword,
            };
            let (entry, pending) = Self::prove(
                &proof,
                TPM_CC_CREATE,
                &[&storage.key.name],
                &mut parameters,
                SESSION_DECRYPT * u8::from(session.is_some()),
            )?;
            let response =
                self.execute(CALL, TPM_CC_CREATE, &[storage.key.handle], &[entry], &parameters, 0)?;
            Self::check_answer(CALL, &response, pending.as_ref())?;
            let mut reader = Reader::new(&response.parameters);
            let wrapped = (|| {
                let private = reader.sized_with_size("outPrivate")?.to_vec();
                let public = reader.sized_with_size("outPublic")?.to_vec();
                Ok::<_, String>(WrappedKey { private, public })
            })()
            .map_err(|reason| CommandError::malformed(CALL, &reason))?;
            let area = public_area_of(&wrapped.public)
                .map_err(|reason| CommandError::malformed(CALL, &reason))?;
            Ok((wrapped, area))
        })();
        if let Some(session) = &session {
            self.flush_ignoring_gone(session.handle);
        }
        outcome
    }

    /// `TPM2_Unseal` of the loaded data object `key`, whose authorization value is
    /// `auth_value`: a salted session proves it, and the TPM obfuscates the data it answers
    /// with.
    pub(super) fn unseal(
        &mut self,
        storage: &StorageKey,
        key: &LoadedKey,
        auth_value: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CommandError> {
        const CALL: &str = "TPM2_Unseal";
        let session = self.start_salted_session(storage)?;
        let outcome = (|| {
            let proof = Proof::Session { session: &session, auth_value };
            let (entry, pending) =
                Self::prove(&proof, TPM_CC_UNSEAL, &[&key.name], &mut [], SESSION_ENCRYPT)?;
            let mut response =
                self.execute(CALL, TPM_CC_UNSEAL, &[key.handle], &[entry], &[], 0)?;
            let nonce = Reader::new(&response.authorization)
                .sized("response nonce")
                .map_err(|reason| CommandError::malformed(CALL, &reason))?
                .to_vec();
            let Some(pending) = pending else {
                return Err(CommandError::malformed(CALL, "no session to check the answer with"));
            };
            Self::check_answer(CALL, &response, Some(&pending))?;
            let mut parameters = Zeroizing::new(std::mem::take(&mut response.parameters));
            pending
                .reveal(&mut parameters, &nonce)
                .map_err(|reason| CommandError::malformed(CALL, &reason))?;
            let data = Reader::new(&parameters)
                .sized("outData")
                .map_err(|reason| CommandError::malformed(CALL, &reason))?;
            Ok(Zeroizing::new(data.to_vec()))
        })();
        self.flush_ignoring_gone(session.handle);
        outcome
    }

    /// `TPM2_Load` of `wrapped` under `storage`. The TPM refuses a key it did not wrap:
    /// `TPM_RC_INTEGRITY` is the answer to one wrapped under another storage key.
    pub(super) fn load(
        &mut self,
        storage: &StorageKey,
        wrapped: &WrappedKey,
    ) -> Result<LoadedKey, CommandError> {
        const CALL: &str = "TPM2_Load";
        let mut parameters = Writer::new();
        parameters.raw(&wrapped.private).raw(&wrapped.public);
        let response = self.execute(
            CALL,
            TPM_CC_LOAD,
            &[storage.key.handle],
            &[Self::empty_password_entry()],
            &parameters.into_bytes(),
            1,
        )?;
        let handle = response.handles.first().copied().unwrap_or_default();
        // The TPM holds the key from here: an answer that cannot be read still has to be
        // flushed.
        match Reader::new(&response.parameters).sized("name") {
            Ok(name) => Ok(LoadedKey { handle, name: name.to_vec() }),
            Err(reason) => {
                let _ = self.flush(handle);
                Err(CommandError::malformed(CALL, &reason))
            }
        }
    }

    /// `TPM2_ReadPublic`: the public area the TPM holds for a loaded key.
    pub(super) fn read_public(&mut self, key: &LoadedKey) -> Result<PublicArea, CommandError> {
        const CALL: &str = "TPM2_ReadPublic";
        let response = self.execute(CALL, TPM_CC_READ_PUBLIC, &[key.handle], &[], &[], 0)?;
        let public = Reader::new(&response.parameters)
            .sized("outPublic")
            .map_err(|reason| CommandError::malformed(CALL, &reason))?;
        parse_public_area(public).map_err(|reason| CommandError::malformed(CALL, &reason))
    }

    /// `TPM2_Sign` of the SHA-256 `digest` with ECDSA. With a non-empty `auth_value` a
    /// salted HMAC session proves it; with an empty one the empty password does.
    ///
    /// Returns `r || s`, 32 bytes each.
    pub(super) fn sign(
        &mut self,
        storage: &StorageKey,
        key: &LoadedKey,
        digest: &[u8; 32],
        auth_value: &[u8],
    ) -> Result<Vec<u8>, CommandError> {
        const CALL: &str = "TPM2_Sign";
        let session =
            if auth_value.is_empty() { None } else { Some(self.start_salted_session(storage)?) };
        let mut parameters = Writer::new();
        parameters
            .sized(digest)
            .u16(TPM_ALG_ECDSA)
            .u16(TPM_ALG_SHA256)
            // The validation ticket of a digest the TPM did not hash: a null ticket.
            .u16(TPM_ST_HASHCHECK)
            .u32(TPM_RH_NULL)
            .sized(&[]);
        let mut parameters = parameters.into_bytes();
        let outcome = (|| {
            let proof = match &session {
                Some(session) => Proof::Session { session, auth_value },
                None => Proof::EmptyPassword,
            };
            let (entry, pending) =
                Self::prove(&proof, TPM_CC_SIGN, &[&key.name], &mut parameters, 0)?;
            let response =
                self.execute(CALL, TPM_CC_SIGN, &[key.handle], &[entry], &parameters, 0)?;
            Self::check_answer(CALL, &response, pending.as_ref())?;
            parse_ecdsa_signature(&response.parameters)
                .map_err(|reason| CommandError::malformed(CALL, &reason))
        })();
        if let Some(session) = &session {
            self.flush_ignoring_gone(session.handle);
        }
        outcome
    }

    /// `TPM2_FlushContext`: frees a transient object or session.
    pub(super) fn flush(&mut self, handle: u32) -> Result<(), CommandError> {
        let mut parameters = Writer::new();
        parameters.u32(handle);
        self.execute(
            "TPM2_FlushContext",
            TPM_CC_FLUSH_CONTEXT,
            &[],
            &[],
            &parameters.into_bytes(),
            0,
        )
        .map(|_| ())
    }

    /// Flushes a session the TPM may already have ended: a command without
    /// `continueSession` ends its session, so "no such handle" is the expected answer.
    fn flush_ignoring_gone(&mut self, handle: u32) {
        let _ = self.flush(handle);
    }
}

/// The `Name` of an object whose public area is `public_contents` (a `TPMT_PUBLIC`): its
/// `nameAlg` as two bytes, then the digest of the area with that algorithm. Every key this
/// program makes has SHA-256 as its `nameAlg`.
pub(super) fn object_name(public_contents: &[u8]) -> Vec<u8> {
    let mut name = TPM_ALG_SHA256.to_be_bytes().to_vec();
    name.extend_from_slice(&Sha256::digest(public_contents));
    name
}

/// The SEC1 point of a storage key, from its coordinates.
fn storage_point_bytes(storage: &StorageKey) -> Option<Vec<u8>> {
    PublicArea {
        algorithm: TPM_ALG_ECC,
        attributes: 0,
        curve: Some(TPM_ECC_NIST_P256),
        point: Some((storage.x.clone(), storage.y.clone())),
    }
    .sec1_point()
}

/// The public area inside a `TPM2B_PUBLIC` (size field included).
pub(super) fn public_area_of(sized_public: &[u8]) -> Result<PublicArea, String> {
    let contents = Reader::new(sized_public).sized("TPM2B_PUBLIC")?;
    parse_public_area(contents)
}

/// Reads a `TPMT_SIGNATURE` of ECDSA with SHA-256 and returns `r || s` of 32 bytes each.
fn parse_ecdsa_signature(parameters: &[u8]) -> Result<Vec<u8>, String> {
    let mut reader = Reader::new(parameters);
    let algorithm = reader.u16("signature algorithm")?;
    if algorithm != TPM_ALG_ECDSA {
        return Err(format!("signature algorithm {algorithm:#06x}, not ECDSA (0x0018)"));
    }
    let hash = reader.u16("signature hash")?;
    if hash != TPM_ALG_SHA256 {
        return Err(format!("signature hash {hash:#06x}, not SHA-256 (0x000b)"));
    }
    let r = reader.sized("signature r")?;
    let s = reader.sized("signature s")?;
    let mut raw = Vec::with_capacity(64);
    for (label, number) in [("r", r), ("s", s)] {
        if number.len() > 32 {
            return Err(format!("signature {label} of {} bytes, more than 32", number.len()));
        }
        raw.extend(std::iter::repeat_n(0u8, 32 - number.len()));
        raw.extend_from_slice(number);
    }
    Ok(raw)
}

/// Splits an answer into its handles, parameters and authorization area, or the response
/// code it carries.
fn parse_response(
    call: &'static str,
    answer: &[u8],
    response_handles: usize,
) -> Result<Response, CommandError> {
    let malformed = |reason: String| CommandError::malformed(call, &reason);
    let mut reader = Reader::new(answer);
    let tag = reader.u16("response tag").map_err(&malformed)?;
    let size = reader.u32("response size").map_err(&malformed)?;
    let code = reader.u32("response code").map_err(&malformed)?;
    if usize::try_from(size).ok() != Some(answer.len()) {
        return Err(malformed(format!(
            "a response whose size field says {size} bytes, received {} bytes",
            answer.len()
        )));
    }
    if code != 0 {
        return Err(CommandError::Code { call, code });
    }
    let mut handles = Vec::with_capacity(response_handles);
    for _ in 0..response_handles {
        handles.push(reader.u32("response handle").map_err(&malformed)?);
    }
    match tag {
        TPM_ST_NO_SESSIONS => {
            Ok(Response { handles, parameters: reader.rest().to_vec(), authorization: Vec::new() })
        }
        TPM_ST_SESSIONS => {
            let parameter_size = reader.u32("parameterSize").map_err(&malformed)?;
            let parameters = reader
                .take("response parameters", usize::try_from(parameter_size).unwrap_or(usize::MAX))
                .map_err(&malformed)?
                .to_vec();
            Ok(Response { handles, parameters, authorization: reader.rest().to_vec() })
        }
        other => Err(malformed(format!("a response tag of {other:#06x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TPM_ALG_RSA`: a key type this program does not make, for the test of one it reads.
    const TPM_ALG_RSA: u16 = 0x0001;

    #[test]
    fn the_storage_key_template_is_the_tcg_ecc_srk_template() {
        let template = storage_key_template();
        let mut expected = vec![
            0x00, 0x23, // type: ECC
            0x00, 0x0B, // nameAlg: SHA-256
            0x00, 0x03, 0x04,
            0x72, // fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|noDA|restricted|decrypt
            0x00, 0x00, // authPolicy: empty
            0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // symmetric: AES-128-CFB
            0x00, 0x10, // scheme: null
            0x00, 0x03, // curve: NIST P-256
            0x00, 0x10, // kdf: null
            0x00, 0x20,
        ];
        expected.extend([0u8; 32]);
        expected.extend([0x00, 0x20]);
        expected.extend([0u8; 32]);
        assert_eq!(template, expected, "(TPMT_PUBLIC of the storage key)");
    }

    #[test]
    fn the_signing_key_template_signs_with_ecdsa_sha256_and_cannot_leave_the_tpm() {
        let template = signing_key_template();
        assert_eq!(
            template,
            [
                0x00, 0x23, // type: ECC
                0x00, 0x0B, // nameAlg: SHA-256
                0x00, 0x04, 0x00,
                0x72, // fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|sign
                0x00, 0x00, // authPolicy: empty
                0x00, 0x10, // symmetric: null
                0x00, 0x18, 0x00, 0x0B, // scheme: ECDSA, SHA-256
                0x00, 0x03, // curve: NIST P-256
                0x00, 0x10, // kdf: null
                0x00, 0x00, 0x00, 0x00, // unique: empty x and y
            ],
            "(TPMT_PUBLIC of the signing key)"
        );
        assert_eq!(object_attributes::SIGNING_KEY & object_attributes::NO_DA, 0, "(noDA)");
        assert_eq!(object_attributes::SIGNING_KEY & object_attributes::RESTRICTED, 0);
    }

    #[test]
    fn a_public_area_is_read_down_to_its_point_and_the_point_becomes_sec1() {
        let mut area = signing_key_template();
        // Replace the empty unique field with a point.
        area.truncate(area.len() - 4);
        let x: Vec<u8> = (1..=32).collect();
        let y: Vec<u8> = (33..=64).collect();
        area.extend(Writer::new().sized(&x).sized(&y).to_bytes());
        let parsed = parse_public_area(&area).unwrap();
        assert_eq!(parsed.attributes, object_attributes::SIGNING_KEY);
        assert!(parsed.is_p256());
        let point = parsed.sec1_point().unwrap();
        assert_eq!(
            (point.first(), point.get(1..33), point.get(33..)),
            (Some(&4), Some(&x[..]), Some(&y[..]))
        );
    }

    #[test]
    fn a_short_coordinate_is_padded_and_a_long_one_refused() {
        let area = PublicArea {
            algorithm: TPM_ALG_ECC,
            attributes: 0,
            curve: Some(TPM_ECC_NIST_P256),
            point: Some((vec![1, 2], vec![3])),
        };
        let point = area.sec1_point().unwrap();
        assert_eq!(point.len(), 65);
        assert_eq!(point.get(31..34), Some(&[1u8, 2, 0][..]));
        let long = PublicArea { point: Some((vec![1; 33], vec![3])), ..area };
        assert_eq!(long.sec1_point(), None, "(33-byte coordinate): expected none");
    }

    #[test]
    fn a_public_area_of_another_type_is_named_and_read_no_further() {
        let mut other = Writer::new();
        other.u16(TPM_ALG_RSA).u16(TPM_ALG_SHA256).u32(0x72).sized(&[]).raw(&[0xFF; 4]);
        let parsed = parse_public_area(&other.into_bytes()).unwrap();
        assert_eq!((parsed.algorithm, parsed.point.is_none(), parsed.is_p256()), (1, true, false));
    }

    #[test]
    fn an_ecdsa_signature_becomes_r_then_s_of_32_bytes_each() {
        let mut signature = Writer::new();
        signature.u16(TPM_ALG_ECDSA).u16(TPM_ALG_SHA256).sized(&[0xAA; 32]).sized(&[0x01, 0x02]);
        let raw = parse_ecdsa_signature(&signature.into_bytes()).unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!(raw.get(..32), Some(&[0xAA; 32][..]));
        assert_eq!(raw.get(62..), Some(&[0x01, 0x02][..]), "(short s): expected it left-padded");
        assert_eq!(raw.get(32..62), Some(&[0u8; 30][..]));

        let mut rsa = Writer::new();
        rsa.u16(TPM_ALG_RSA).u16(TPM_ALG_SHA256);
        let error = parse_ecdsa_signature(&rsa.into_bytes()).unwrap_err();
        assert!(error.contains("not ECDSA"), "{error}");
    }

    /// A response as a TPM frames it.
    fn answer(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = Writer::new();
        bytes.u16(tag).u32(10 + u32::try_from(body.len()).unwrap()).u32(code).raw(body);
        bytes.into_bytes()
    }

    #[test]
    fn a_response_code_other_than_success_is_returned_with_the_call() {
        let error =
            parse_response("TPM2_Sign", &answer(TPM_ST_NO_SESSIONS, 0x921, &[]), 0).err().unwrap();
        assert_eq!(error, CommandError::Code { call: "TPM2_Sign", code: 0x921 });
    }

    #[test]
    fn a_response_is_split_into_handles_parameters_and_authorization() {
        let mut body = Writer::new();
        body.u32(0x8000_0001).u32(3).raw(&[7, 8, 9]).raw(&[0, 0, 0, 0, 0]);
        let parsed =
            parse_response("call", &answer(TPM_ST_SESSIONS, 0, &body.into_bytes()), 1).unwrap();
        assert_eq!(parsed.handles, [0x8000_0001]);
        assert_eq!(parsed.parameters, [7, 8, 9]);
        assert_eq!(parsed.authorization, [0, 0, 0, 0, 0]);

        let no_sessions =
            parse_response("call", &answer(TPM_ST_NO_SESSIONS, 0, &[1, 2, 3]), 0).unwrap();
        assert_eq!(no_sessions.parameters, [1, 2, 3]);
    }

    #[test]
    fn an_answer_whose_size_field_lies_or_whose_tag_is_unknown_is_refused() {
        let mut lying = answer(TPM_ST_NO_SESSIONS, 0, &[1]);
        lying.push(0);
        let error = parse_response("TPM2_Load", &lying, 0).err().unwrap();
        assert!(
            matches!(&error, CommandError::Other(TpmFailure::Malformed(text)) if text.contains("size field says 11 bytes, received 12")),
            "{error:?}"
        );
        let error = parse_response("TPM2_Load", &answer(0x1234, 0, &[]), 0).err().unwrap();
        assert!(
            matches!(&error, CommandError::Other(TpmFailure::Malformed(text)) if text.contains("0x1234")),
            "{error:?}"
        );
    }

    /// A transport that answers each command with the next canned answer and keeps the
    /// commands.
    struct Canned {
        answers: Vec<Vec<u8>>,
        seen: Vec<Vec<u8>>,
    }

    impl TpmTransport for Canned {
        fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>, TpmFailure> {
            self.seen.push(command.to_vec());
            Ok(self.answers.remove(0))
        }
    }

    #[test]
    fn a_flush_is_a_command_without_sessions_whose_one_parameter_is_the_handle() {
        let mut transport =
            Canned { answers: vec![answer(TPM_ST_NO_SESSIONS, 0, &[])], seen: Vec::new() };
        Commands::new(&mut transport).flush(0x8000_0002).unwrap();
        assert_eq!(
            transport.seen,
            [vec![0x80, 0x01, 0, 0, 0, 14, 0, 0, 0x01, 0x65, 0x80, 0, 0, 0x02]],
            "(TPM2_FlushContext bytes)"
        );
    }

    #[test]
    fn a_sign_with_the_empty_password_is_the_bytes_of_the_specification() {
        let digest = [0x11u8; 32];
        let mut canned_signature = Writer::new();
        canned_signature.u16(TPM_ALG_ECDSA).u16(TPM_ALG_SHA256).sized(&[1; 32]).sized(&[2; 32]);
        let mut body = Writer::new();
        let signature = canned_signature.into_bytes();
        body.u32(u32::try_from(signature.len()).unwrap())
            .raw(&signature)
            // One response authorization entry: empty nonce, attributes, empty hmac.
            .raw(&[0, 0, 1, 0, 0]);
        let mut transport = Canned {
            answers: vec![answer(TPM_ST_SESSIONS, 0, &body.into_bytes())],
            seen: Vec::new(),
        };
        let storage = StorageKey {
            key: LoadedKey { handle: 0x8000_0000, name: vec![] },
            x: vec![0; 32],
            y: vec![0; 32],
        };
        let key = LoadedKey { handle: 0x8000_0001, name: vec![0, 0x0B, 1] };
        let raw = Commands::new(&mut transport).sign(&storage, &key, &digest, &[]).unwrap();
        assert_eq!((raw.get(..32), raw.get(32..)), (Some(&[1u8; 32][..]), Some(&[2u8; 32][..])));

        let mut expected = Writer::new();
        expected
            .u16(TPM_ST_SESSIONS)
            .u32(10 + 4 + 4 + 9 + 2 + 32 + 2 + 2 + 2 + 4 + 2)
            .u32(TPM_CC_SIGN)
            .u32(0x8000_0001)
            // authorizationSize and the password session entry.
            .u32(9)
            .u32(TPM_RS_PW)
            .u16(0)
            .u8(1)
            .u16(0)
            // digest, inScheme, validation.
            .sized(&digest)
            .u16(TPM_ALG_ECDSA)
            .u16(TPM_ALG_SHA256)
            .u16(TPM_ST_HASHCHECK)
            .u32(TPM_RH_NULL)
            .u16(0);
        assert_eq!(transport.seen, [expected.into_bytes()], "(TPM2_Sign bytes)");
    }

    /// The bytes of a `TPM2_FlushContext` of `handle`.
    fn flush_command(handle: u32) -> Vec<u8> {
        let mut bytes = Writer::new();
        bytes.u16(TPM_ST_NO_SESSIONS).u32(14).u32(TPM_CC_FLUSH_CONTEXT).u32(handle);
        bytes.into_bytes()
    }

    /// A storage key on the curve, for the commands that derive a secret from its point.
    fn storage_key_on_the_curve() -> StorageKey {
        let secret = SecretKey::try_generate_from_rng(&mut getrandom::SysRng).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        StorageKey {
            key: LoadedKey { handle: 0x8000_0000, name: vec![] },
            x: bytes.get(1..33).unwrap().to_vec(),
            y: bytes.get(33..65).unwrap().to_vec(),
        }
    }

    #[test]
    fn a_loaded_key_whose_answer_has_no_name_is_flushed_not_left_in_the_tpm() {
        // The TPM loaded the key (it answers with a handle) and then the answer ends where the
        // name should be.
        let mut transport = Canned {
            answers: vec![
                answer(TPM_ST_NO_SESSIONS, 0, &0x8000_0001u32.to_be_bytes()),
                answer(TPM_ST_NO_SESSIONS, 0, &[]),
            ],
            seen: Vec::new(),
        };
        let storage = storage_key_on_the_curve();
        let wrapped = WrappedKey { private: vec![0, 0], public: vec![0, 0] };
        let error = Commands::new(&mut transport).load(&storage, &wrapped).unwrap_err();
        assert!(
            matches!(&error, CommandError::Other(TpmFailure::Malformed(text)) if text.contains("TPM2_Load")),
            "(truncated TPM2_Load answer): expected a malformed-answer refusal | received: {error:?}"
        );
        assert_eq!(transport.seen.len(), 2, "(commands sent): expected Load, then FlushContext");
        assert_eq!(
            transport.seen.get(1),
            Some(&flush_command(0x8000_0001)),
            "(second command): expected the flush of the loaded handle 0x80000001"
        );
    }

    #[test]
    fn a_session_whose_answer_has_no_nonce_is_flushed_not_left_in_the_tpm() {
        let mut transport = Canned {
            answers: vec![
                answer(TPM_ST_NO_SESSIONS, 0, &0x0200_0000u32.to_be_bytes()),
                answer(TPM_ST_NO_SESSIONS, 0, &[]),
            ],
            seen: Vec::new(),
        };
        let storage = storage_key_on_the_curve();
        let error = Commands::new(&mut transport).start_salted_session(&storage).unwrap_err();
        assert!(
            matches!(&error, CommandError::Other(TpmFailure::Malformed(text)) if text.contains("TPM2_StartAuthSession")),
            "(truncated TPM2_StartAuthSession answer): expected a malformed-answer refusal | received: {error:?}"
        );
        assert_eq!(transport.seen.len(), 2, "(commands sent): expected Start, then FlushContext");
        assert_eq!(
            transport.seen.get(1),
            Some(&flush_command(0x0200_0000)),
            "(second command): expected the flush of the session handle 0x02000000"
        );
    }

    #[test]
    fn a_storage_key_whose_name_is_not_the_digest_of_its_public_area_is_flushed_and_refused() {
        let secret = SecretKey::try_generate_from_rng(&mut getrandom::SysRng).unwrap();
        let point = secret.public_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let mut public = storage_key_template();
        public.truncate(public.len() - 4);
        public.extend(
            Writer::new()
                .sized(bytes.get(1..33).unwrap())
                .sized(bytes.get(33..65).unwrap())
                .to_bytes(),
        );
        let mut lying_name = object_name(&public);
        *lying_name.last_mut().unwrap() ^= 1;
        let mut body = Writer::new();
        body.u32(0x8000_0000)
            .sized(&public)
            .sized(&[])
            .sized(&[])
            .u16(0x8021)
            .u32(TPM_RH_OWNER)
            .sized(&[])
            .sized(&lying_name);
        let mut transport = Canned {
            answers: vec![
                answer(TPM_ST_NO_SESSIONS, 0, &body.into_bytes()),
                answer(TPM_ST_NO_SESSIONS, 0, &[]),
            ],
            seen: Vec::new(),
        };
        let error = Commands::new(&mut transport).create_storage_key().unwrap_err();
        assert!(
            matches!(&error, CommandError::Other(TpmFailure::Malformed(text)) if text.contains("expected the Name of outPublic")),
            "(storage key with a name that does not match its area): expected a refusal | received: {error:?}"
        );
        assert_eq!(transport.seen.get(1), Some(&flush_command(0x8000_0000)), "(flush)");
    }
}
