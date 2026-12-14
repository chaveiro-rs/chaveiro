// SPDX-License-Identifier: GPL-3.0-or-later

//! Symmetric keys, their ids and serialized forms, and the RSA private key.

use std::fmt;

use chaveiro_core::secret::SecretBytes;
use rand_core::CryptoRng;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::CryptoError;
use super::cbor::{self, Value};
use super::cose::{self, ContentFormat};
use super::enc_string::EncString;
use super::encoding::hex_encode;
use super::primitives::{pad_to_minimum, unpad};

/// Size of a key id.
pub const KEY_ID_SIZE: usize = 16;

/// A 16-byte key id. Shown and parsed as 32 lowercase hex characters, the JSON form.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; KEY_ID_SIZE]);

impl KeyId {
    /// Wraps raw id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_ID_SIZE]) -> Self {
        Self(bytes)
    }

    /// The raw id bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_SIZE] {
        &self.0
    }

    /// Parses the 32-character lowercase hex form.
    ///
    /// # Errors
    /// [`CryptoError::Malformed`] for any other text.
    pub fn from_hex(text: &str) -> Result<Self, CryptoError> {
        let malformed =
            || CryptoError::malformed("key id", "32 lowercase hex characters", format!("{text:?}"));
        if text.len() != KEY_ID_SIZE * 2
            || !text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(malformed());
        }
        let mut bytes = [0u8; KEY_ID_SIZE];
        for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let pair = std::str::from_utf8(pair).map_err(|_| malformed())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| malformed())?;
        }
        Ok(Self(bytes))
    }

    pub(crate) fn from_slice(what: &'static str, bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; KEY_ID_SIZE]>::try_from(bytes).map(Self).map_err(|_| {
            CryptoError::malformed(what, "a 16-byte key id", format!("{} bytes", bytes.len()))
        })
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_encode(&self.0))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Algorithm of a [`SymmetricKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymmetricAlgorithm {
    /// 64-byte AES-256-CBC + HMAC-SHA256: V1 user keys, organization keys, item keys.
    Aes256CbcHmac,
    /// XAES-256-GCM (COSE alg -70010): V2 user keys.
    XAes256Gcm,
    /// AES-256-GCM (COSE alg 3): content-encryption keys of sealed item blobs.
    Aes256Gcm,
}

impl SymmetricAlgorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Aes256CbcHmac => "AES-256-CBC-HMAC",
            Self::XAes256Gcm => "XAES-256-GCM",
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }
}

/// COSE key operations (RFC 9052 table 5) a COSE key may list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyOperations {
    /// 3: encrypt.
    pub encrypt: bool,
    /// 4: decrypt.
    pub decrypt: bool,
    /// 5: wrap key.
    pub wrap_key: bool,
    /// 6: unwrap key.
    pub unwrap_key: bool,
}

impl KeyOperations {
    /// All four operations, as new keys carry.
    pub const ALL: Self = Self { encrypt: true, decrypt: true, wrap_key: true, unwrap_key: true };

    fn labels(self) -> Vec<i64> {
        [(self.encrypt, 3), (self.decrypt, 4), (self.wrap_key, 5), (self.unwrap_key, 6)]
            .into_iter()
            .filter_map(|(present, label)| present.then_some(label))
            .collect()
    }
}

// COSE_Key labels and values (RFC 9052, IANA COSE registries).
const COSE_KEY_KTY: i128 = 1;
const COSE_KEY_KID: i128 = 2;
const COSE_KEY_ALG: i128 = 3;
const COSE_KEY_OPS: i128 = 4;
const COSE_KEY_K: i128 = -1;
const COSE_KTY_SYMMETRIC: i128 = 4;

/// Unwrapped key plaintexts shorter than this are padded up to it; see [`pad_to_minimum`].
const KEY_PAD_MINIMUM: usize = 65;

/// A symmetric key. Key bytes live in [`SecretBytes`]; `Debug` shows only the algorithm
/// and id. Not `Clone`: ask for a copy with [`SymmetricKey::duplicate`].
pub struct SymmetricKey {
    inner: Inner,
}

enum Inner {
    /// `enc(32) || mac(32)`; the id is derived from the bytes.
    CbcHmac { key: SecretBytes, id: KeyId },
    /// A COSE key: 32 key bytes with a stored id and operations.
    Cose { algorithm: SymmetricAlgorithm, id: KeyId, operations: KeyOperations, key: SecretBytes },
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricKey")
            .field("algorithm", &self.algorithm())
            .field("id", &self.id())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl SymmetricKey {
    /// Builds a 64-byte AES-CBC-HMAC key from a buffer the caller wipes.
    pub(crate) fn aes256_cbc_hmac_from_array(bytes: &[u8; 64]) -> Self {
        let id = derive_cbc_hmac_id(bytes);
        let mut key = Vec::with_capacity(64);
        key.extend_from_slice(bytes);
        Self { inner: Inner::CbcHmac { key: SecretBytes::new(key), id } }
    }

    /// Generates a new 64-byte AES-CBC-HMAC key, the kind items and attachments use.
    pub fn generate_aes256_cbc_hmac(rng: &mut impl CryptoRng) -> Self {
        let mut bytes = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(bytes.as_mut_slice());
        Self::aes256_cbc_hmac_from_array(&bytes)
    }

    /// Generates a new XAES-256-GCM COSE key with a random id and all four operations.
    pub fn generate_xaes256_gcm(rng: &mut impl CryptoRng) -> Self {
        let mut id = [0u8; KEY_ID_SIZE];
        rng.fill_bytes(&mut id);
        let mut key = vec![0u8; 32];
        rng.fill_bytes(&mut key);
        Self {
            inner: Inner::Cose {
                algorithm: SymmetricAlgorithm::XAes256Gcm,
                id: KeyId(id),
                operations: KeyOperations::ALL,
                key: SecretBytes::new(key),
            },
        }
    }

    /// Reads a decrypted key blob: 64 bytes are an AES-CBC-HMAC key, more than 64 a padded
    /// COSE_Key. A 32-byte AES-CBC key without a MAC key is refused: the formats only use
    /// one as the legacy master key, which never travels as a blob.
    ///
    /// # Errors
    /// [`CryptoError::Malformed`] or [`CryptoError::Unsupported`] for anything else.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            64 => {
                let mut array = Zeroizing::new([0u8; 64]);
                array.copy_from_slice(bytes);
                Ok(Self::aes256_cbc_hmac_from_array(&array))
            }
            length if length > 64 => {
                let mut unpadded = Zeroizing::new(bytes.to_vec());
                unpad("padded COSE key", &mut unpadded)?;
                Self::from_cose_key(&unpadded)
            }
            32 => Err(CryptoError::unsupported(
                "symmetric key",
                "a 64-byte AES-CBC-HMAC key or a padded COSE key",
                "a 32-byte AES-CBC key without MAC",
            )),
            length => Err(CryptoError::malformed(
                "symmetric key",
                "64 bytes or a padded COSE key over 64 bytes",
                format!("{length} bytes"),
            )),
        }
    }

    /// Reads an unpadded COSE_Key (RFC 9052 section 7) of key type Symmetric.
    ///
    /// # Errors
    /// [`CryptoError::Malformed`] for a missing or invalid label, [`CryptoError::Unsupported`]
    /// for an algorithm this crate does not implement.
    pub fn from_cose_key(bytes: &[u8]) -> Result<Self, CryptoError> {
        const WHAT: &str = "COSE key";
        let value = cbor::decode(WHAT, bytes)?;
        let entries = value.as_map(WHAT)?;
        let get = |label| Value::map_get_int(entries, label);

        match get(COSE_KEY_KTY) {
            Some(Value::Int(COSE_KTY_SYMMETRIC)) => {}
            other => {
                return Err(CryptoError::malformed(
                    "COSE key kty",
                    "4 (Symmetric)",
                    describe(other),
                ));
            }
        }
        let id = match get(COSE_KEY_KID) {
            Some(Value::Bytes(bytes)) => KeyId::from_slice("COSE key kid", bytes)?,
            other => {
                return Err(CryptoError::malformed(
                    "COSE key kid",
                    "a 16-byte byte string",
                    describe(other),
                ));
            }
        };
        let algorithm = match get(COSE_KEY_ALG) {
            Some(Value::Int(cose::ALG_XAES_256_GCM)) => SymmetricAlgorithm::XAes256Gcm,
            Some(Value::Int(cose::ALG_A256GCM)) => SymmetricAlgorithm::Aes256Gcm,
            Some(Value::Int(cose::ALG_XCHACHA20_POLY1305)) => {
                return Err(CryptoError::unsupported(
                    "COSE key alg",
                    "-70010 (XAES-256-GCM) | 3 (A256GCM)",
                    "-70000 (XChaCha20-Poly1305, used only by PIN envelopes)",
                ));
            }
            other => {
                return Err(CryptoError::unsupported(
                    "COSE key alg",
                    "-70010 (XAES-256-GCM) | 3 (A256GCM)",
                    describe(other),
                ));
            }
        };
        let operations = match get(COSE_KEY_OPS) {
            None => KeyOperations::default(),
            Some(Value::Array(items)) => {
                let mut operations = KeyOperations::default();
                for item in items {
                    match item {
                        Value::Int(3) => operations.encrypt = true,
                        Value::Int(4) => operations.decrypt = true,
                        Value::Int(5) => operations.wrap_key = true,
                        Value::Int(6) => operations.unwrap_key = true,
                        other => {
                            return Err(CryptoError::malformed(
                                "COSE key key_ops",
                                "operations 3 | 4 | 5 | 6",
                                other.kind(),
                            ));
                        }
                    }
                }
                operations
            }
            Some(other) => {
                return Err(CryptoError::malformed("COSE key key_ops", "an array", other.kind()));
            }
        };
        let key = match get(COSE_KEY_K) {
            Some(Value::Bytes(bytes)) if bytes.len() == 32 => {
                let mut key = Vec::with_capacity(32);
                key.extend_from_slice(bytes);
                SecretBytes::new(key)
            }
            other => {
                return Err(CryptoError::malformed(
                    "COSE key k",
                    "a 32-byte byte string",
                    describe(other),
                ));
            }
        };
        Ok(Self { inner: Inner::Cose { algorithm, id, operations, key } })
    }

    /// The key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> SymmetricAlgorithm {
        match &self.inner {
            Inner::CbcHmac { .. } => SymmetricAlgorithm::Aes256CbcHmac,
            Inner::Cose { algorithm, .. } => *algorithm,
        }
    }

    /// The key id: stored for COSE keys; for AES-CBC-HMAC keys the first 16 bytes of the
    /// RFC 9679 thumbprint of `{1: 4, -1: key}`.
    #[must_use]
    pub fn id(&self) -> KeyId {
        match &self.inner {
            Inner::CbcHmac { id, .. } | Inner::Cose { id, .. } => *id,
        }
    }

    /// The operations a COSE key lists. AES-CBC-HMAC keys allow everything.
    #[must_use]
    pub fn operations(&self) -> KeyOperations {
        match &self.inner {
            Inner::CbcHmac { .. } => KeyOperations::ALL,
            Inner::Cose { operations, .. } => *operations,
        }
    }

    /// A second, independently wiped copy.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        let inner = match &self.inner {
            Inner::CbcHmac { key, id } => Inner::CbcHmac { key: key.duplicate(), id: *id },
            Inner::Cose { algorithm, id, operations, key } => Inner::Cose {
                algorithm: *algorithm,
                id: *id,
                operations: *operations,
                key: key.duplicate(),
            },
        };
        Self { inner }
    }

    /// The blob [`SymmetricKey::from_bytes`] reads back: the 64 key bytes of an
    /// AES-CBC-HMAC key, or the padded COSE_Key. For a caller that carries its own secret
    /// in a key (as a quick unlock envelope does) and needs the bytes again; wiped when
    /// dropped.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.wrap_plaintext()
    }

    /// Raw key bytes: 64 for AES-CBC-HMAC, 32 for COSE keys.
    pub(crate) fn material(&self) -> &[u8] {
        match &self.inner {
            Inner::CbcHmac { key, .. } | Inner::Cose { key, .. } => key.expose(),
        }
    }

    /// The unpadded COSE_Key encoding; `None` for AES-CBC-HMAC keys, which have none.
    pub(crate) fn cose_key_bytes(&self) -> Option<Zeroizing<Vec<u8>>> {
        let Inner::Cose { algorithm, id, operations, key } = &self.inner else {
            return None;
        };
        let alg = match algorithm {
            SymmetricAlgorithm::XAes256Gcm => cose::ALG_XAES_256_GCM,
            SymmetricAlgorithm::Aes256Gcm => cose::ALG_A256GCM,
            SymmetricAlgorithm::Aes256CbcHmac => return None,
        };
        let labels = operations.labels();
        let mut out = Zeroizing::new(Vec::with_capacity(96));
        cbor::write::map(&mut out, if labels.is_empty() { 4 } else { 5 });
        cbor::write::int(&mut out, 1);
        cbor::write::int(&mut out, 4);
        cbor::write::int(&mut out, 2);
        cbor::write::bytes(&mut out, id.as_bytes());
        cbor::write::int(&mut out, 3);
        cbor::write::int(&mut out, i64::try_from(alg).unwrap_or_default());
        if !labels.is_empty() {
            cbor::write::int(&mut out, 4);
            cbor::write::array(&mut out, labels.len());
            for label in labels {
                cbor::write::int(&mut out, label);
            }
        }
        cbor::write::int(&mut out, -1);
        cbor::write::bytes(&mut out, key.expose());
        Some(out)
    }

    /// The plaintext of this key when wrapped as type 2 or RSA: 64 raw bytes, or the
    /// COSE_Key padded to at least 65 bytes.
    pub(crate) fn wrap_plaintext(&self) -> Zeroizing<Vec<u8>> {
        match self.cose_key_bytes() {
            None => {
                let mut out = Zeroizing::new(Vec::with_capacity(64));
                out.extend_from_slice(self.material());
                out
            }
            Some(cose_key) => {
                let mut out = Zeroizing::new(Vec::with_capacity(cose_key.len() + KEY_PAD_MINIMUM));
                out.extend_from_slice(&cose_key);
                pad_to_minimum(&mut out, KEY_PAD_MINIMUM);
                out
            }
        }
    }

    /// Unwraps a key wrapped by `wrapping_key` (type 2 or type 7).
    ///
    /// # Errors
    /// Whatever decryption reports, or [`CryptoError::Malformed`] when the plaintext is not
    /// a key.
    pub fn unwrap_with(
        wrapping_key: &SymmetricKey,
        wrapped: &EncString,
    ) -> Result<Self, CryptoError> {
        match wrapped {
            EncString::AesCbc256HmacSha256 { .. } => {
                let plaintext = wrapped.decrypt(wrapping_key)?;
                Self::from_bytes(plaintext.bytes.expose())
            }
            EncString::CoseEncrypt0 { .. } => {
                let plaintext = wrapped.decrypt(wrapping_key)?;
                match plaintext.format {
                    Some(ContentFormat::BitwardenLegacyKey) => {
                        Self::from_bytes(plaintext.bytes.expose())
                    }
                    Some(ContentFormat::CoseKey) => Self::from_cose_key(plaintext.bytes.expose()),
                    other => Err(CryptoError::malformed(
                        "wrapped key content type",
                        "application/x.bitwarden.legacy-key | 101 (COSE_Key)",
                        format!("{other:?}"),
                    )),
                }
            }
            other => Err(CryptoError::unsupported(
                "wrapped symmetric key",
                "a type 2 or type 7 EncString",
                format!("type {}", other.type_number()),
            )),
        }
    }

    /// Wraps this key with `wrapping_key`: type 2 under an AES-CBC-HMAC key, type 7 under an
    /// XAES-256-GCM key.
    ///
    /// # Errors
    /// [`CryptoError::WrongKey`] when `wrapping_key` cannot encrypt.
    pub fn wrap_with(
        &self,
        wrapping_key: &SymmetricKey,
        rng: &mut impl CryptoRng,
    ) -> Result<EncString, CryptoError> {
        match wrapping_key.algorithm() {
            SymmetricAlgorithm::Aes256CbcHmac => EncString::encrypt(
                wrapping_key,
                &self.wrap_plaintext(),
                ContentFormat::OctetStream,
                rng,
            ),
            _ => match self.cose_key_bytes() {
                Some(cose_key) => {
                    EncString::encrypt(wrapping_key, &cose_key, ContentFormat::CoseKey, rng)
                }
                None => EncString::encrypt(
                    wrapping_key,
                    self.material(),
                    ContentFormat::BitwardenLegacyKey,
                    rng,
                ),
            },
        }
    }

    /// Checks that this key has `expected` algorithm, naming `what` in the error.
    pub(crate) fn require(
        &self,
        what: &'static str,
        expected: SymmetricAlgorithm,
    ) -> Result<(), CryptoError> {
        if self.algorithm() == expected {
            Ok(())
        } else {
            Err(CryptoError::wrong_key(what, expected.name(), self.algorithm().name()))
        }
    }

    #[cfg(test)]
    pub(crate) fn expose_for_tests(&self) -> &[u8] {
        self.material()
    }
}

fn describe(value: Option<&Value<'_>>) -> String {
    value.map_or_else(|| "nothing".to_owned(), Value::kind)
}

/// First 16 bytes of SHA-256 over the CBOR map `{1: 4, -1: h'<64 key bytes>'}`.
fn derive_cbc_hmac_id(key: &[u8; 64]) -> KeyId {
    let digest = Sha256::new()
        .chain_update([0xa2, 0x01, 0x04, 0x20, 0x58, 0x40])
        .chain_update(key)
        .finalize();
    let mut id = [0u8; KEY_ID_SIZE];
    for (out, byte) in id.iter_mut().zip(digest.iter()) {
        *out = *byte;
    }
    KeyId(id)
}

/// An RSA private key as PKCS#8 DER, the form both account versions store.
///
/// Only [`RsaPrivateKey::decrypt`] turns the key into the `rsa` crate's big integers. That
/// crate frees the intermediate values of the work (resized copies of the primes, their
/// Montgomery parameters, `p - 1`) without wiping them, so an unlock, which only needs to
/// know that the key is well formed and which public key it has, reads the DER in place.
pub struct RsaPrivateKey {
    der: SecretBytes,
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RsaPrivateKey(<{} bytes of PKCS#8 redacted>)", self.der.len())
    }
}

impl RsaPrivateKey {
    /// Takes PKCS#8 DER and checks that it encodes a two-prime RSA key. The check reads
    /// the encoding in place and copies none of the key's numbers.
    ///
    /// # Errors
    /// [`CryptoError::Malformed`] when it does not parse.
    pub fn from_pkcs8_der(der: SecretBytes) -> Result<Self, CryptoError> {
        rsa_key_fields(der.expose())?;
        Ok(Self { der })
    }

    /// The PKCS#8 DER bytes.
    #[must_use]
    pub fn pkcs8_der(&self) -> &[u8] {
        self.der.expose()
    }

    /// Whether `spki_der`, an RSA public key as SPKI DER, is the public half of this key.
    /// Compares modulus and exponent, not encodings.
    ///
    /// # Errors
    /// [`CryptoError::Malformed`] when `spki_der` is not an RSA public key.
    pub(crate) fn has_public_key(&self, spki_der: &[u8]) -> Result<bool, CryptoError> {
        let claimed = rsa::PublicKey::from_public_key_der(spki_der).map_err(|error| {
            CryptoError::malformed("RSA public key", "SPKI DER of an RSA key", error.to_string())
        })?;
        // Only the public fields become numbers here.
        let own = rsa::PublicKey::try_from(rsa_key_fields(self.der.expose())?.public_key())
            .map_err(|error| {
                CryptoError::malformed(
                    "RSA private key",
                    "PKCS#8 DER of an RSA key",
                    error.to_string(),
                )
            })?;
        Ok(own == claimed)
    }

    /// Decrypts an RSA EncString (types 3 to 6): OAEP with SHA-256 for 3 and 5, SHA-1 for 4
    /// and 6, empty label. The MAC part of 5 and 6 is ignored, as the reference does. `rng`
    /// blinds the private-key operation.
    ///
    /// # Errors
    /// [`CryptoError::WrongKey`] for a symmetric EncString; [`CryptoError::Unauthentic`] when
    /// OAEP decoding fails.
    pub fn decrypt(
        &self,
        encrypted: &EncString,
        rng: &mut impl CryptoRng,
    ) -> Result<SecretBytes, CryptoError> {
        const WHAT: &str = "RSA EncString";
        let key = parse_rsa(self.der.expose())?;
        let result = match encrypted {
            EncString::RsaOaepSha256 { data } | EncString::RsaOaepSha256HmacSha256 { data, .. } => {
                key.decrypt_blinded(rng, rsa::Oaep::<Sha256>::new(), data)
            }
            EncString::RsaOaepSha1 { data } | EncString::RsaOaepSha1HmacSha256 { data, .. } => {
                key.decrypt_blinded(rng, rsa::Oaep::<sha1::Sha1>::new(), data)
            }
            other => {
                return Err(CryptoError::wrong_key(
                    WHAT,
                    "a symmetric key",
                    format!("an RSA key for a type {} EncString", other.type_number()),
                ));
            }
        };
        result.map(SecretBytes::new).map_err(|_| CryptoError::Unauthentic { what: WHAT })
    }
}

/// Builds the `rsa` crate's key, for a private-key operation. What this frees unwiped stays
/// in the heap: see `docs/security.md`.
fn parse_rsa(der: &[u8]) -> Result<rsa::PrivateKey, CryptoError> {
    rsa::PrivateKey::from_pkcs8_der(der).map_err(|error| {
        CryptoError::malformed("RSA private key", "PKCS#8 DER of an RSA key", error.to_string())
    })
}

/// The PKCS#1 fields of a PKCS#8 RSA private key, borrowed from `der`: decoding them
/// allocates nothing and copies no byte of the key. Refuses what [`parse_rsa`] refuses
/// for its form: another algorithm, and multi-prime keys.
fn rsa_key_fields(der: &[u8]) -> Result<rsa::pkcs1::RsaPrivateKeyRef<'_>, CryptoError> {
    use rsa::pkcs8::der::Decode as _;
    let malformed = |received: String| {
        CryptoError::malformed("RSA private key", "PKCS#8 DER of an RSA key", received)
    };
    let info = rsa::pkcs8::PrivateKeyInfoRef::from_der(der)
        .map_err(|error| malformed(error.to_string()))?;
    if info.algorithm.oid != rsa::pkcs1::ALGORITHM_OID {
        return Err(malformed(format!("algorithm {}", info.algorithm.oid)));
    }
    let fields = rsa::pkcs1::RsaPrivateKeyRef::try_from(info.private_key)
        .map_err(|error| malformed(error.to_string()))?;
    if fields.version() != rsa::pkcs1::Version::TwoPrime {
        return Err(malformed("a multi-prime RSA key".to_owned()));
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encoding::b64_decode;
    use crate::crypto::test_rng::ScriptedRng;
    use crate::crypto::test_vectors::v2;

    #[test]
    fn reads_a_padded_cose_key() {
        let bytes = b64_decode("t", v2::USER_KEY).unwrap();
        let key = SymmetricKey::from_bytes(&bytes).unwrap();
        assert_eq!(key.algorithm(), SymmetricAlgorithm::XAes256Gcm);
        assert_eq!(key.id().to_string(), "b16642850e9a7bd0fe6658f98e8dfdf1");
        assert_eq!(key.operations(), KeyOperations::ALL);
        // Writing it back gives the same bytes: the same label order and one pad byte.
        assert_eq!(key.wrap_plaintext().as_slice(), bytes.as_slice());
    }

    #[test]
    fn to_bytes_gives_back_what_from_bytes_read() {
        let cbc_hmac: Vec<u8> = (0..64u8).collect();
        let key = SymmetricKey::from_bytes(&cbc_hmac).unwrap();
        assert_eq!(
            key.to_bytes().as_slice(),
            cbc_hmac.as_slice(),
            "(AES-CBC-HMAC key bytes): expected the 64 bytes it was made from"
        );
        let cose = b64_decode("t", v2::USER_KEY).unwrap();
        let key = SymmetricKey::from_bytes(&cose).unwrap();
        assert_eq!(
            key.to_bytes().as_slice(),
            cose.as_slice(),
            "(COSE key bytes): expected the padded COSE_Key it was made from"
        );
    }

    #[test]
    fn cbc_hmac_key_id_is_the_thumbprint_prefix() {
        // The type 7 AES-CBC-HMAC vector of the reference client uses key bytes 0..64 and
        // carries this kid; see the EncString tests.
        let bytes: [u8; 64] = std::array::from_fn(|i| i as u8);
        let key = SymmetricKey::aes256_cbc_hmac_from_array(&bytes);
        assert_eq!(key.id().to_string(), "ac4ecffb2e087a59180d1dd19950b8e9");
    }

    #[test]
    fn key_ids_round_trip_through_hex_and_reject_other_text() {
        let id = KeyId::from_hex("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(id.as_bytes()[15], 0xff);
        assert_eq!(id.to_string(), "00112233445566778899aabbccddeeff");
        for bad in [
            "",
            "00112233445566778899AABBCCDDEEFF",
            "00112233445566778899aabbccddee",
            "zz112233445566778899aabbccddeeff",
        ] {
            let error = KeyId::from_hex(bad).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("(key id): expected 32 lowercase hex characters | received: {bad:?}")
            );
        }
    }

    #[test]
    fn rejects_key_blobs_of_other_sizes() {
        assert_eq!(
            SymmetricKey::from_bytes(&[0; 32]).unwrap_err().to_string(),
            "(symmetric key): expected a 64-byte AES-CBC-HMAC key or a padded COSE key | received: a 32-byte AES-CBC key without MAC"
        );
        assert_eq!(
            SymmetricKey::from_bytes(&[0; 63]).unwrap_err().to_string(),
            "(symmetric key): expected 64 bytes or a padded COSE key over 64 bytes | received: 63 bytes"
        );
    }

    #[test]
    fn rejects_cose_keys_with_bad_labels() {
        let kid = "50 00112233445566778899aabbccddeeff";
        let k = "58 20 0000000000000000000000000000000000000000000000000000000000000000";
        let cases = [
            (
                format!("a4 01 01 02 {kid} 03 3a00011179 20 {k}"),
                "(COSE key kty): expected 4 (Symmetric) | received: integer 1",
            ),
            (
                format!("a3 01 04 03 3a00011179 20 {k}"),
                "(COSE key kid): expected a 16-byte byte string | received: nothing",
            ),
            (
                format!("a4 01 04 02 41 00 03 3a00011179 20 {k}"),
                "(COSE key kid): expected a 16-byte key id | received: 1 bytes",
            ),
            (
                format!("a3 01 04 02 {kid} 20 {k}"),
                "(COSE key alg): expected -70010 (XAES-256-GCM) | 3 (A256GCM) | received: nothing",
            ),
            (
                format!("a4 01 04 02 {kid} 03 3a0001116f 20 {k}"),
                "(COSE key alg): expected -70010 (XAES-256-GCM) | 3 (A256GCM) | received: -70000 (XChaCha20-Poly1305, used only by PIN envelopes)",
            ),
            (
                format!("a5 01 04 02 {kid} 03 03 04 81 07 20 {k}"),
                "(COSE key key_ops): expected operations 3 | 4 | 5 | 6 | received: integer 7",
            ),
            (
                format!("a4 01 04 02 {kid} 03 03 20 41 00"),
                "(COSE key k): expected a 32-byte byte string | received: byte string of 1 bytes",
            ),
        ];
        for (input, expected) in cases {
            let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes: Vec<u8> = (0..clean.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
                .collect();
            let error = SymmetricKey::from_cose_key(&bytes).unwrap_err();
            assert_eq!(error.to_string(), expected, "input {input}");
        }
    }

    #[test]
    fn missing_key_ops_parse_as_none() {
        let mut rng = ScriptedRng::new(&[]);
        let key = SymmetricKey::generate_xaes256_gcm(&mut rng);
        let Inner::Cose { algorithm, id, key: material, .. } = &key.inner else { unreachable!() };
        let bare = SymmetricKey {
            inner: Inner::Cose {
                algorithm: *algorithm,
                id: *id,
                operations: KeyOperations::default(),
                key: material.duplicate(),
            },
        };
        let reread = SymmetricKey::from_cose_key(&bare.cose_key_bytes().unwrap()).unwrap();
        assert_eq!(reread.operations(), KeyOperations::default());
        assert_eq!(reread.id(), key.id());
    }

    #[test]
    fn wraps_and_unwraps_both_ways() {
        let mut rng = ScriptedRng::new(&[]);
        let cbc = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let xaes = SymmetricKey::generate_xaes256_gcm(&mut rng);

        for (wrapping, wrapped) in [(&cbc, &xaes), (&xaes, &cbc), (&cbc, &cbc), (&xaes, &xaes)] {
            let enc = wrapped.wrap_with(wrapping, &mut rng).unwrap();
            let back = SymmetricKey::unwrap_with(wrapping, &enc).unwrap();
            assert_eq!(back.algorithm(), wrapped.algorithm());
            assert_eq!(back.id(), wrapped.id());
            assert_eq!(back.material(), wrapped.material());
        }
    }

    #[test]
    fn debug_never_shows_key_bytes() {
        let key = SymmetricKey::aes256_cbc_hmac_from_array(&[0xab; 64]);
        let text = format!("{key:?}");
        assert!(text.contains("<redacted>") && text.contains("Aes256CbcHmac"), "{text}");
        assert!(!text.to_lowercase().contains("abab"), "{text}");
    }

    fn rsa_key(der: Vec<u8>) -> Result<RsaPrivateKey, CryptoError> {
        RsaPrivateKey::from_pkcs8_der(SecretBytes::new(der))
    }

    #[test]
    fn rsa_key_fields_borrow_every_component_from_the_der() {
        use crate::crypto::test_support::test_private_key_der;
        let der = test_private_key_der();
        let fields = rsa_key_fields(&der).unwrap();
        let range = der.as_ptr_range();
        for (name, value) in [
            ("modulus", fields.modulus.as_bytes()),
            ("private exponent", fields.private_exponent.as_bytes()),
            ("prime1", fields.prime1.as_bytes()),
            ("prime2", fields.prime2.as_bytes()),
            ("coefficient", fields.coefficient.as_bytes()),
        ] {
            assert!(
                range.contains(&value.as_ptr()),
                "({name}): expected a slice of the DER | received: a copy elsewhere"
            );
        }
        assert_eq!(fields.modulus.as_bytes().len(), 256, "(modulus): expected 2048 bits");
    }

    #[test]
    fn an_rsa_key_reads_without_being_parsed_into_numbers_and_still_refuses_other_keys() {
        use crate::crypto::test_support::test_private_key_der;
        rsa_key(test_private_key_der()).unwrap();

        let refused = |der: Vec<u8>| rsa_key(der).unwrap_err().to_string();
        assert!(
            refused(vec![1, 2, 3])
                .starts_with("(RSA private key): expected PKCS#8 DER of an RSA key | received: "),
            "{}",
            refused(vec![1, 2, 3])
        );
        // An Ed25519 key in PKCS#8 (RFC 8410 section 10.3): well-formed, of another algorithm.
        let mut ed25519 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        ed25519.extend([7; 32]);
        assert_eq!(
            refused(ed25519),
            "(RSA private key): expected PKCS#8 DER of an RSA key | received: algorithm 1.3.101.112"
        );
        // The test key with its last byte cut: the outer length no longer matches.
        let mut truncated = test_private_key_der();
        truncated.pop();
        assert!(refused(truncated).starts_with("(RSA private key): expected PKCS#8 DER"));
    }

    #[test]
    fn has_public_key_compares_the_public_fields_of_the_der() {
        use crate::crypto::test_support::{test_private_key_der, test_public_key_spki};
        use crate::crypto::test_vectors::signing::OTHER_RSA_PUBLIC_KEY;
        let key = rsa_key(test_private_key_der()).unwrap();
        assert!(key.has_public_key(&test_public_key_spki()).unwrap(), "(own public key)");
        let other = b64_decode("t", OTHER_RSA_PUBLIC_KEY).unwrap();
        assert!(!key.has_public_key(&other).unwrap(), "(another account's public key)");
        assert!(
            key.has_public_key(&[0x30, 0x00])
                .unwrap_err()
                .to_string()
                .starts_with("(RSA public key): expected SPKI DER of an RSA key"),
            "(empty SPKI): expected a malformed public key"
        );
    }
}
