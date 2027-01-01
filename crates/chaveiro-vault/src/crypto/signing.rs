// SPDX-License-Identifier: GPL-3.0-or-later

//! The signed objects of V2 accounts: COSE_Sign1 (RFC 9052 section 4.2) under ML-DSA-44
//! (FIPS 204), the account's verifying key, and the two objects it signs.
//!
//! The format, as the Bitwarden SDK writes it:
//!
//! - The signing key is a COSE_Key of key type AKP (7) and alg -48 (ML-DSA-44) holding the
//!   32-byte seed (label -2) and the encoded verifying key (label -1), wrapped under the user
//!   key as a type 7 EncString of content type 101.
//! - A signed object is an untagged COSE_Sign1. Its protected header is
//!   `{1: -48, 3: 60 (CBOR), 4: signing key id, -80000: namespace}`, its unprotected header
//!   is empty and its CBOR payload is embedded. The signature is pure ML-DSA-44 with an
//!   empty context over the `Sig_structure` `["Signature1", protected, h'', payload]`, so it
//!   covers the namespace and the content type as well as the payload.
//! - Namespace 1 is the public-key ownership claim,
//!   `{"algorithm": 0 (RSA-OAEP-SHA1), "contentFormat": 0 (SPKI), "publicKey": SPKI DER}`;
//!   namespace 2 is the security state, `{"version": n}`.
//!
//! [`SignedPublicKey`] and [`SignedSecurityState`] give out nothing of their payload. Only
//! verification against a [`VerifyingKey`] turns them into a [`VerifiedPublicKey`] or a
//! [`SecurityState`], so code that needs a trusted public key cannot take one unverified.

use std::fmt;

use ml_dsa::signature::Verifier as _;
use ml_dsa::{B32, ExpandedSigningKey, MlDsa44, Signature};
use zeroize::Zeroizing;

use super::cbor::{self, Value, describe};
use super::encoding::b64_decode;
use super::keys::{KeyId, SymmetricKey};
use super::{ContentFormat, CryptoError, EncString};

/// COSE alg: ML-DSA-44 (IANA).
pub(crate) const ALG_ML_DSA_44: i128 = -48;
/// Private-use COSE header label carrying the signing namespace.
pub(crate) const LABEL_SIGNING_NAMESPACE: i128 = -80_000;
/// Size of an encoded ML-DSA-44 signature.
pub(crate) const ML_DSA_44_SIGNATURE_SIZE: usize = 2420;
/// Size of an encoded ML-DSA-44 verifying key.
pub(crate) const ML_DSA_44_VERIFYING_KEY_SIZE: usize = 1312;
const ML_DSA_SEED_SIZE: usize = 32;

const LABEL_ALG: i128 = 1;
const LABEL_CRIT: i128 = 2;
const LABEL_CONTENT_TYPE: i128 = 3;
const LABEL_KID: i128 = 4;
const CONTENT_TYPE_CBOR: i128 = 60;

// COSE_Key labels and values (RFC 9052; AKP key type and parameters, RFC 9964).
const COSE_KEY_KTY: i128 = 1;
const COSE_KEY_KID: i128 = 2;
const COSE_KEY_ALG: i128 = 3;
const COSE_KEY_OPS: i128 = 4;
const COSE_KEY_AKP_PUB: i128 = -1;
const COSE_KEY_AKP_PRIV: i128 = -2;
const COSE_KTY_AKP: i128 = 7;
const KEY_OP_SIGN: i128 = 1;
const KEY_OP_VERIFY: i128 = 2;

const WHAT_SIGNED_PUBLIC_KEY: &str = "signedPublicKey";
const WHAT_SECURITY_STATE: &str = "securityState";

/// What a signed object attests. Signatures are domain-separated by namespace, so a
/// signature made for one kind of object never verifies as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningNamespace {
    /// 1: a claim of owning a public encryption key.
    PublicKey,
    /// 2: the account's security state.
    SecurityState,
}

impl SigningNamespace {
    /// The value in the protected header.
    #[must_use]
    pub const fn value(self) -> i64 {
        match self {
            Self::PublicKey => 1,
            Self::SecurityState => 2,
        }
    }

    fn expectation(self) -> &'static str {
        match self {
            Self::PublicKey => "a signed object of namespace 1 (public key)",
            Self::SecurityState => "a signed object of namespace 2 (security state)",
        }
    }
}

/// An ML-DSA-44 verifying key and its key id. Public data.
pub struct VerifyingKey {
    id: KeyId,
    key: Box<ml_dsa::VerifyingKey<MlDsa44>>,
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey(ML-DSA-44, {})", self.id)
    }
}

impl VerifyingKey {
    /// Opens `signatureKeyPair.wrappedSigningKey` with the user key and keeps only its
    /// verifying half. The seed is wiped before this returns.
    ///
    /// # Errors
    /// [`CryptoError::Unauthentic`] when the user key does not open it;
    /// [`CryptoError::Malformed`], [`CryptoError::Unsupported`] or
    /// [`CryptoError::InconsistentAccount`] for a key that is not a consistent ML-DSA-44
    /// signing key.
    pub fn from_wrapped_signing_key(
        user_key: &SymmetricKey,
        wrapped_signing_key: &str,
    ) -> Result<Self, CryptoError> {
        const WHAT: &str = "signatureKeyPair.wrappedSigningKey";
        let wrapped: EncString = wrapped_signing_key.parse()?;
        if !matches!(wrapped, EncString::CoseEncrypt0 { .. }) {
            return Err(CryptoError::unsupported(
                WHAT,
                "a type 7 EncString",
                format!("type {}", wrapped.type_number()),
            ));
        }
        // Errors name the field rather than the EncString type.
        let (format, plaintext) = wrapped.decrypt_raw(user_key).map_err(|error| match error {
            CryptoError::Unauthentic { .. } => CryptoError::Unauthentic { what: WHAT },
            CryptoError::WrongKey { expected, received, .. } => {
                CryptoError::WrongKey { what: WHAT, expected, received }
            }
            other => other,
        })?;
        if format != Some(ContentFormat::CoseKey) {
            return Err(CryptoError::malformed(
                WHAT,
                "content type 101 (COSE_Key)",
                format!("{format:?}"),
            ));
        }
        Self::from_signing_key_cose(&plaintext)
    }

    /// Reads an unwrapped signing key COSE_Key, derives the verifying key from its seed and
    /// checks that the stored verifying key is that one.
    pub(crate) fn from_signing_key_cose(bytes: &[u8]) -> Result<Self, CryptoError> {
        const WHAT: &str = "signing key";
        let value = cbor::decode(WHAT, bytes)?;
        let entries = value.as_map(WHAT)?;
        let (id, stored) = read_akp_key(WHAT, entries, KEY_OP_SIGN)?;
        let seed = match Value::map_get_int(entries, COSE_KEY_AKP_PRIV) {
            Some(Value::Bytes(seed)) if seed.len() == ML_DSA_SEED_SIZE => *seed,
            other => {
                return Err(CryptoError::malformed(
                    WHAT,
                    "a 32-byte ML-DSA seed in label -2",
                    describe(other),
                ));
            }
        };
        // Filled in place so no unwiped copy of the seed stays behind. The expanded key
        // wipes itself on drop, but `ml-dsa` leaves scratch copies of its secret parts on
        // the stack while deriving it; callers cannot reach those.
        let mut seed_array = Zeroizing::new(B32::default());
        seed_array.copy_from_slice(seed);
        let derived = ExpandedSigningKey::<MlDsa44>::from_seed(&seed_array).verifying_key();
        if derived.encode().as_slice() != stored {
            return Err(CryptoError::InconsistentAccount {
                what: WHAT,
                expected: "a verifying key (label -1) derived from the seed (label -2)",
                received: "another verifying key".to_owned(),
            });
        }
        Ok(Self { id, key: Box::new(derived) })
    }

    /// Reads a verifying key COSE_Key (key type AKP, alg ML-DSA-44), as the SDK publishes
    /// one, for the tests against its published signatures. A key that also carries a
    /// private seed is refused.
    #[cfg(test)]
    pub(crate) fn from_cose_key(bytes: &[u8]) -> Result<Self, CryptoError> {
        const WHAT: &str = "verifying key";
        let value = cbor::decode(WHAT, bytes)?;
        let entries = value.as_map(WHAT)?;
        let (id, stored) = read_akp_key(WHAT, entries, KEY_OP_VERIFY)?;
        if Value::map_get_int(entries, COSE_KEY_AKP_PRIV).is_some() {
            return Err(CryptoError::malformed(
                WHAT,
                "a public key without label -2",
                "a private seed",
            ));
        }
        Ok(Self { id, key: Box::new(decode_verifying_key(WHAT, stored)?) })
    }

    /// The key id signed objects name in their protected header.
    #[must_use]
    pub fn id(&self) -> KeyId {
        self.id
    }

    /// The encoded verifying key, 1312 bytes.
    #[cfg(test)]
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.key.encode().to_vec()
    }

    fn verify(
        &self,
        what: &'static str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        // Decoding refuses a non-canonical hint encoding, which keeps signatures
        // non-malleable; the length was checked when the object was parsed.
        let signature = Signature::<MlDsa44>::try_from(signature)
            .map_err(|_| CryptoError::BadSignature { what })?;
        self.key.verify(message, &signature).map_err(|_| CryptoError::BadSignature { what })
    }
}

/// Reads the labels an AKP ML-DSA-44 COSE_Key shares in both its private and public form,
/// refusing labels outside the format. Returns the key id and the stored verifying key.
fn read_akp_key<'a>(
    what: &'static str,
    entries: &[(Value<'a>, Value<'a>)],
    required_operation: i128,
) -> Result<(KeyId, &'a [u8]), CryptoError> {
    for (label, _) in entries {
        match label {
            Value::Int(
                COSE_KEY_KTY | COSE_KEY_KID | COSE_KEY_ALG | COSE_KEY_OPS | COSE_KEY_AKP_PUB
                | COSE_KEY_AKP_PRIV,
            ) => {}
            other => {
                return Err(CryptoError::malformed(
                    what,
                    "labels 1, 2, 3, 4, -1 and -2 only",
                    format!("label {}", other.kind()),
                ));
            }
        }
    }
    let get = |label| Value::map_get_int(entries, label);
    match get(COSE_KEY_KTY) {
        Some(Value::Int(COSE_KTY_AKP)) => {}
        other => return Err(CryptoError::malformed(what, "key type 7 (AKP)", describe(other))),
    }
    match get(COSE_KEY_ALG) {
        Some(Value::Int(ALG_ML_DSA_44)) => {}
        other => {
            return Err(CryptoError::unsupported(what, "alg -48 (ML-DSA-44)", describe(other)));
        }
    }
    let id = match get(COSE_KEY_KID) {
        Some(Value::Bytes(kid)) => KeyId::from_slice(what, kid)?,
        other => {
            return Err(CryptoError::malformed(
                what,
                "a 16-byte key id in label 2",
                describe(other),
            ));
        }
    };
    match get(COSE_KEY_OPS) {
        None => {}
        Some(Value::Array(operations))
            if operations
                .iter()
                .all(|operation| matches!(operation, Value::Int(KEY_OP_SIGN | KEY_OP_VERIFY)))
                && operations.contains(&Value::Int(required_operation)) => {}
        Some(other) => {
            let expected = if required_operation == KEY_OP_SIGN {
                "key_ops allowing sign (1)"
            } else {
                "key_ops allowing verify (2)"
            };
            return Err(CryptoError::malformed(what, expected, other.kind()));
        }
    }
    match get(COSE_KEY_AKP_PUB) {
        Some(Value::Bytes(stored)) if stored.len() == ML_DSA_44_VERIFYING_KEY_SIZE => {
            Ok((id, *stored))
        }
        other => Err(CryptoError::malformed(
            what,
            "a 1312-byte ML-DSA-44 verifying key in label -1",
            describe(other),
        )),
    }
}

#[cfg(test)]
fn decode_verifying_key(
    what: &'static str,
    bytes: &[u8],
) -> Result<ml_dsa::VerifyingKey<MlDsa44>, CryptoError> {
    let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(bytes).map_err(|_| {
        CryptoError::malformed(
            what,
            "a 1312-byte ML-DSA-44 verifying key",
            format!("{} bytes", bytes.len()),
        )
    })?;
    Ok(ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded))
}

/// A parsed COSE_Sign1 of the account format. Byte fields borrow from the input.
struct Sign1<'a> {
    protected_raw: &'a [u8],
    kid: KeyId,
    payload: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Sign1<'a> {
    /// Parses an untagged COSE_Sign1 and checks every header against the format and
    /// `namespace`. Does not check the signature.
    fn parse(
        what: &'static str,
        bytes: &'a [u8],
        namespace: SigningNamespace,
    ) -> Result<Self, CryptoError> {
        const SHAPE: &str = "a COSE_Sign1 array of 4 items";
        let message = cbor::decode(what, bytes)?;
        let Value::Array(items) = &message else {
            return Err(CryptoError::malformed(what, SHAPE, message.kind()));
        };
        let [protected, unprotected, payload, signature] = items.as_slice() else {
            return Err(CryptoError::malformed(what, SHAPE, message.kind()));
        };
        let Value::Bytes(protected_raw) = protected else {
            return Err(CryptoError::malformed(
                what,
                "a protected header byte string",
                protected.kind(),
            ));
        };

        let header = cbor::decode(what, protected_raw)?;
        let header = header.as_map(what)?;
        for (label, _) in header {
            match label {
                Value::Int(
                    LABEL_ALG | LABEL_CONTENT_TYPE | LABEL_KID | LABEL_SIGNING_NAMESPACE,
                ) => {}
                Value::Int(LABEL_CRIT) => {
                    return Err(CryptoError::unsupported(
                        what,
                        "no critical headers",
                        "a crit header (label 2)",
                    ));
                }
                other => {
                    return Err(CryptoError::malformed(
                        what,
                        "protected header labels 1, 3, 4 and -80000 only",
                        format!("label {}", other.kind()),
                    ));
                }
            }
        }
        let get = |label| Value::map_get_int(header, label);
        // The namespace goes first: a swapped field is the likeliest mistake to name.
        match get(LABEL_SIGNING_NAMESPACE) {
            Some(Value::Int(found)) if *found == i128::from(namespace.value()) => {}
            other => {
                return Err(CryptoError::InconsistentAccount {
                    what,
                    expected: namespace.expectation(),
                    received: other.map_or_else(|| "no namespace".to_owned(), Value::kind),
                });
            }
        }
        match get(LABEL_ALG) {
            Some(Value::Int(ALG_ML_DSA_44)) => {}
            other => {
                return Err(CryptoError::unsupported(what, "alg -48 (ML-DSA-44)", describe(other)));
            }
        }
        match get(LABEL_CONTENT_TYPE) {
            Some(Value::Int(CONTENT_TYPE_CBOR)) => {}
            other => {
                return Err(CryptoError::malformed(
                    what,
                    "content type 60 (CBOR)",
                    describe(other),
                ));
            }
        }
        let kid = match get(LABEL_KID) {
            Some(Value::Bytes(kid)) => KeyId::from_slice(what, kid)?,
            other => {
                return Err(CryptoError::malformed(
                    what,
                    "a 16-byte key id in label 4",
                    describe(other),
                ));
            }
        };

        // Unprotected headers are not signed; the format leaves them empty.
        match unprotected {
            Value::Map(entries) if entries.is_empty() => {}
            other => {
                return Err(CryptoError::malformed(
                    what,
                    "an empty unprotected header",
                    other.kind(),
                ));
            }
        }
        let Value::Bytes(payload) = payload else {
            return Err(CryptoError::malformed(
                what,
                "an embedded payload byte string",
                payload.kind(),
            ));
        };
        let signature = match signature {
            Value::Bytes(signature) if signature.len() == ML_DSA_44_SIGNATURE_SIZE => *signature,
            other => {
                return Err(CryptoError::malformed(
                    what,
                    "a 2420-byte ML-DSA-44 signature",
                    other.kind(),
                ));
            }
        };
        Ok(Self { protected_raw, kid, payload, signature })
    }

    /// Checks that `key` made the signature and returns the payload.
    fn verify(&self, what: &'static str, key: &VerifyingKey) -> Result<&'a [u8], CryptoError> {
        if self.kid != key.id() {
            return Err(CryptoError::wrong_key(
                what,
                format!("a signature by signing key {}", key.id()),
                format!("key id {}", self.kid),
            ));
        }
        key.verify(what, &sig_structure(self.protected_raw, self.payload), self.signature)?;
        Ok(self.payload)
    }
}

/// CBOR of the RFC 9052 `Sig_structure` for COSE_Sign1 with empty external AAD.
pub(crate) fn sig_structure(protected_raw: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protected_raw.len() + payload.len() + 24);
    cbor::write::array(&mut out, 4);
    cbor::write::text(&mut out, "Signature1");
    cbor::write::bytes(&mut out, protected_raw);
    cbor::write::bytes(&mut out, &[]);
    cbor::write::bytes(&mut out, payload);
    out
}

/// `publicKeyEncryptionKeyPair.signedPublicKey`: a public-key ownership claim, parsed but
/// not verified. Its public key is only reachable through [`SignedPublicKey::verify`].
#[derive(Clone)]
pub struct SignedPublicKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for SignedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedPublicKey(<unverified, {} bytes>)", self.bytes.len())
    }
}

impl SignedPublicKey {
    /// Parses the base64 field and checks the envelope: headers, namespace 1, signature
    /// size. Does not check the signature.
    ///
    /// # Errors
    /// [`CryptoError::Malformed`], [`CryptoError::Unsupported`], or
    /// [`CryptoError::InconsistentAccount`] for an object of another namespace.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let bytes = b64_decode(WHAT_SIGNED_PUBLIC_KEY, text)?;
        Sign1::parse(WHAT_SIGNED_PUBLIC_KEY, &bytes, SigningNamespace::PublicKey)?;
        Ok(Self { bytes })
    }

    /// Verifies the signature under `key` and returns the claimed public key.
    ///
    /// # Errors
    /// [`CryptoError::WrongKey`] when the object names another signing key,
    /// [`CryptoError::BadSignature`] when the signature does not verify, and
    /// [`CryptoError::Malformed`] or [`CryptoError::Unsupported`] for a claim this crate
    /// cannot read.
    pub fn verify(&self, key: &VerifyingKey) -> Result<VerifiedPublicKey, CryptoError> {
        const WHAT: &str = "signedPublicKey claim";
        let object =
            Sign1::parse(WHAT_SIGNED_PUBLIC_KEY, &self.bytes, SigningNamespace::PublicKey)?;
        let payload = object.verify(WHAT_SIGNED_PUBLIC_KEY, key)?;
        let value = cbor::decode(WHAT, payload)?;
        // Keys beyond these three are ignored, as the SDK's reader does: the payload is
        // already authenticated, and a new message shape would come with a new namespace.
        let entries = value.as_map(WHAT)?;
        match Value::map_get_text(entries, "algorithm") {
            Some(Value::Int(0)) => {}
            other => {
                return Err(CryptoError::unsupported(
                    WHAT,
                    "algorithm 0 (RSA-OAEP-SHA1)",
                    describe(other),
                ));
            }
        }
        match Value::map_get_text(entries, "contentFormat") {
            Some(Value::Int(0)) => {}
            other => {
                return Err(CryptoError::unsupported(
                    WHAT,
                    "content format 0 (SPKI)",
                    describe(other),
                ));
            }
        }
        let spki_der = match Value::map_get_text(entries, "publicKey") {
            Some(Value::Bytes(spki_der)) => *spki_der,
            other => {
                return Err(CryptoError::malformed(
                    WHAT,
                    "a publicKey byte string",
                    describe(other),
                ));
            }
        };
        {
            use rsa::pkcs8::DecodePublicKey as _;
            rsa::PublicKey::from_public_key_der(spki_der).map_err(|error| {
                CryptoError::malformed(WHAT, "SPKI DER of an RSA public key", error.to_string())
            })?;
        }
        Ok(VerifiedPublicKey { spki_der: spki_der.to_vec() })
    }
}

/// A public encryption key whose ownership claim verified under the owner's signing key.
/// Only [`SignedPublicKey::verify`] makes one.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPublicKey {
    spki_der: Vec<u8>,
}

impl fmt::Debug for VerifiedPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifiedPublicKey(RSA, {} bytes of SPKI)", self.spki_der.len())
    }
}

impl VerifiedPublicKey {
    /// The RSA public key as SPKI DER, for RSA-OAEP-SHA1.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }
}

/// `securityState.securityState`: the account's signed security state, parsed but not
/// verified. Its version is only reachable through [`SignedSecurityState::verify`].
#[derive(Clone)]
pub struct SignedSecurityState {
    bytes: Vec<u8>,
}

impl fmt::Debug for SignedSecurityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedSecurityState(<unverified, {} bytes>)", self.bytes.len())
    }
}

impl SignedSecurityState {
    /// Parses the base64 field and checks the envelope: headers, namespace 2, signature
    /// size. Does not check the signature.
    ///
    /// # Errors
    /// As [`SignedPublicKey::parse`].
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let bytes = b64_decode(WHAT_SECURITY_STATE, text)?;
        Sign1::parse(WHAT_SECURITY_STATE, &bytes, SigningNamespace::SecurityState)?;
        Ok(Self { bytes })
    }

    /// Verifies the signature under `key` and returns the state.
    ///
    /// # Errors
    /// As [`SignedPublicKey::verify`].
    pub fn verify(&self, key: &VerifyingKey) -> Result<SecurityState, CryptoError> {
        const WHAT: &str = "securityState payload";
        let object =
            Sign1::parse(WHAT_SECURITY_STATE, &self.bytes, SigningNamespace::SecurityState)?;
        let payload = object.verify(WHAT_SECURITY_STATE, key)?;
        let value = cbor::decode(WHAT, payload)?;
        // Other keys are ignored, as for the public-key claim.
        match Value::map_get_text(value.as_map(WHAT)?, "version") {
            Some(Value::Int(version)) => {
                u64::try_from(*version).map(|version| SecurityState { version }).map_err(|_| {
                    CryptoError::malformed(WHAT, "an unsigned version", format!("{version}"))
                })
            }
            other => Err(CryptoError::malformed(WHAT, "an unsigned version", describe(other))),
        }
    }
}

/// A verified security state. Its version only ever grows; features and formats are gated
/// on it (the SDK seals items as blobs from version 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityState {
    version: u64,
}

impl SecurityState {
    /// The security version.
    #[must_use]
    pub fn version(self) -> u64 {
        self.version
    }

    /// A state of `version` that was never signed, for tests of code that compares states.
    #[cfg(test)]
    pub(crate) fn with_version(version: u64) -> Self {
        Self { version }
    }
}

#[cfg(test)]
mod tests;
