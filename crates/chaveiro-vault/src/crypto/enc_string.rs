// SPDX-License-Identifier: GPL-3.0-or-later

//! EncString: the `<type>.<b64>|<b64>…` text form of every encrypted value on the wire.

use std::fmt;
use std::str::FromStr;

use chaveiro_core::secret::SecretBytes;
use rand_core::CryptoRng;
use zeroize::{Zeroize, Zeroizing};

use super::CryptoError;
use super::cose::{self, ContentFormat, Encrypt0};
use super::encoding::{b64_decode, b64_encode, hex_encode};
use super::keys::{SymmetricAlgorithm, SymmetricKey};
use super::primitives::{
    BLOCK, aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_cbc_hmac_aead_decrypt, hmac_sha256,
    hmac_sha256_verify, pad_utf8, split_cbc_hmac_key, unpad, xaes256_gcm_decrypt,
    xaes256_gcm_encrypt,
};

const MAC_SIZE: usize = 32;
const XAES_NONCE_SIZE: usize = 24;

/// An encrypted value. Ciphertext is not secret, so the fields are public; decrypting
/// needs the right key.
#[derive(Clone, PartialEq, Eq)]
pub enum EncString {
    /// Type 0: AES-256-CBC without a MAC. Only legacy accounts' master-key-wrapped user key.
    AesCbc256 {
        /// CBC IV.
        iv: [u8; BLOCK],
        /// Ciphertext.
        data: Vec<u8>,
    },
    /// Type 2: AES-256-CBC then HMAC-SHA256 over `iv || data`.
    AesCbc256HmacSha256 {
        /// CBC IV.
        iv: [u8; BLOCK],
        /// Ciphertext.
        data: Vec<u8>,
        /// HMAC-SHA256 tag.
        mac: [u8; MAC_SIZE],
    },
    /// Type 3: RSA-OAEP with SHA-256.
    RsaOaepSha256 {
        /// RSA ciphertext.
        data: Vec<u8>,
    },
    /// Type 4: RSA-OAEP with SHA-1, what writers emit for key sharing.
    RsaOaepSha1 {
        /// RSA ciphertext.
        data: Vec<u8>,
    },
    /// Type 5: RSA-OAEP-SHA256 with a MAC that readers ignore.
    RsaOaepSha256HmacSha256 {
        /// RSA ciphertext.
        data: Vec<u8>,
        /// Ignored MAC, kept to write the value back unchanged.
        mac: Vec<u8>,
    },
    /// Type 6: RSA-OAEP-SHA1 with a MAC that readers ignore.
    RsaOaepSha1HmacSha256 {
        /// RSA ciphertext.
        data: Vec<u8>,
        /// Ignored MAC, kept to write the value back unchanged.
        mac: Vec<u8>,
    },
    /// Type 7: an untagged COSE_Encrypt0.
    CoseEncrypt0 {
        /// The CBOR message.
        data: Vec<u8>,
    },
}

/// A decrypted value and, for type 7, the content format its header declared.
#[derive(Debug)]
pub struct Decrypted {
    /// `None` for types 0 and 2, which do not record one.
    pub format: Option<ContentFormat>,
    /// The plaintext, with any type 7 Utf8 padding removed.
    pub bytes: SecretBytes,
}

impl fmt::Debug for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let length = match self {
            Self::AesCbc256 { data, .. }
            | Self::AesCbc256HmacSha256 { data, .. }
            | Self::RsaOaepSha256 { data }
            | Self::RsaOaepSha1 { data }
            | Self::RsaOaepSha256HmacSha256 { data, .. }
            | Self::RsaOaepSha1HmacSha256 { data, .. }
            | Self::CoseEncrypt0 { data } => data.len(),
        };
        write!(f, "EncString(type {}, {length} bytes)", self.type_number())
    }
}

impl EncString {
    /// The type number in the text header.
    #[must_use]
    pub fn type_number(&self) -> u8 {
        match self {
            Self::AesCbc256 { .. } => 0,
            Self::AesCbc256HmacSha256 { .. } => 2,
            Self::RsaOaepSha256 { .. } => 3,
            Self::RsaOaepSha1 { .. } => 4,
            Self::RsaOaepSha256HmacSha256 { .. } => 5,
            Self::RsaOaepSha1HmacSha256 { .. } => 6,
            Self::CoseEncrypt0 { .. } => 7,
        }
    }

    /// Encrypts `plaintext` under `key`: type 2 for an AES-CBC-HMAC key, type 7 for an
    /// XAES-256-GCM key. `format` is recorded in type 7 and ignored by type 2, which has
    /// nowhere to put it; Utf8 is padded in type 7. `rng` supplies the IV or nonce.
    ///
    /// # Errors
    /// [`CryptoError::WrongKey`] for an AES-256-GCM key, which only seals blob envelopes, or
    /// a COSE key that does not list the encrypt operation.
    pub fn encrypt(
        key: &SymmetricKey,
        plaintext: &[u8],
        format: ContentFormat,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, CryptoError> {
        match key.algorithm() {
            SymmetricAlgorithm::Aes256CbcHmac => {
                let (enc_key, mac_key) = split_cbc_hmac_key("type 2 key", key.material())?;
                let mut iv = [0u8; BLOCK];
                rng.fill_bytes(&mut iv);
                let data = aes256_cbc_encrypt(enc_key, &iv, plaintext)?;
                let mac = hmac_sha256(mac_key, &[&iv, &data]);
                Ok(Self::AesCbc256HmacSha256 { iv, data, mac })
            }
            SymmetricAlgorithm::XAes256Gcm => {
                if !key.operations().encrypt {
                    return Err(CryptoError::wrong_key(
                        "type 7 encryption",
                        "a key that lists the encrypt operation",
                        "a key without it",
                    ));
                }
                let mut nonce = [0u8; XAES_NONCE_SIZE];
                rng.fill_bytes(&mut nonce);
                let header = cose::protected_header(
                    i64::try_from(cose::ALG_XAES_256_GCM).unwrap_or_default(),
                    format,
                    key.id().as_bytes(),
                );
                let mut content = Zeroizing::new(Vec::with_capacity(plaintext.len() + 32));
                content.extend_from_slice(plaintext);
                if format == ContentFormat::Utf8 {
                    pad_utf8(&mut content);
                }
                let sealed = xaes256_gcm_encrypt(
                    key.material(),
                    &nonce,
                    &cose::enc_structure(&header),
                    &content,
                )?;
                Ok(Self::CoseEncrypt0 { data: cose::encode_encrypt0(&header, &nonce, &sealed) })
            }
            SymmetricAlgorithm::Aes256Gcm => Err(CryptoError::wrong_key(
                "EncString encryption",
                "an AES-CBC-HMAC or XAES-256-GCM key",
                "an AES-256-GCM content-encryption key",
            )),
        }
    }

    /// Encrypts text: [`EncString::encrypt`] with the Utf8 format.
    ///
    /// # Errors
    /// As [`EncString::encrypt`].
    pub fn encrypt_text(
        key: &SymmetricKey,
        plaintext: &str,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, CryptoError> {
        Self::encrypt(key, plaintext.as_bytes(), ContentFormat::Utf8, rng)
    }

    /// Decrypts a symmetric EncString (types 2 and 7) with `key`. Type 2 checks the MAC in
    /// constant time before decrypting. Type 7 checks alg, content type and kid, then the
    /// AEAD tag, then strips Utf8 padding.
    ///
    /// # Errors
    /// [`CryptoError::WrongKey`] when the key does not fit the value,
    /// [`CryptoError::Unauthentic`] when the MAC or tag fails, [`CryptoError::Malformed`] for
    /// broken structure. Type 0 values are refused here: only the legacy unlock path reads
    /// them.
    pub fn decrypt(&self, key: &SymmetricKey) -> Result<Decrypted, CryptoError> {
        let (format, bytes) = self.decrypt_raw(key)?;
        Ok(Decrypted { format, bytes: into_secret(bytes) })
    }

    /// Decrypts to text. Type 7 values must declare the Utf8 format.
    ///
    /// # Errors
    /// As [`EncString::decrypt`], and [`CryptoError::Malformed`] for another content format
    /// or invalid UTF-8.
    pub fn decrypt_text(&self, key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError> {
        let (format, bytes) = self.decrypt_raw(key)?;
        if let Some(format) = format.filter(|format| *format != ContentFormat::Utf8) {
            return Err(CryptoError::malformed(
                "EncString text",
                "content type application/x.bitwarden.utf8-padded",
                format!("{format:?}"),
            ));
        }
        secret_utf8("EncString text", bytes)
    }

    pub(crate) fn decrypt_raw(
        &self,
        key: &SymmetricKey,
    ) -> Result<(Option<ContentFormat>, Zeroizing<Vec<u8>>), CryptoError> {
        match self {
            Self::AesCbc256HmacSha256 { iv, data, mac } => {
                const WHAT: &str = "type 2 EncString";
                key.require(WHAT, SymmetricAlgorithm::Aes256CbcHmac)?;
                let (enc_key, mac_key) = split_cbc_hmac_key(WHAT, key.material())?;
                if !hmac_sha256_verify(mac_key, &[iv, data], mac) {
                    return Err(CryptoError::Unauthentic { what: WHAT });
                }
                Ok((None, aes256_cbc_decrypt(WHAT, enc_key, iv, data)?))
            }
            Self::CoseEncrypt0 { data } => decrypt_cose(key, data),
            Self::AesCbc256 { .. } => Err(CryptoError::unsupported(
                "type 0 EncString",
                "a MAC-protected EncString (type 0 is read only as a legacy wrapped user key)",
                "type 0",
            )),
            other => Err(CryptoError::wrong_key(
                "RSA EncString",
                "an RSA private key",
                format!("a symmetric key for type {}", other.type_number()),
            )),
        }
    }

    /// Type 0 decryption with the raw 32-byte master key, for legacy wrapped user keys.
    pub(crate) fn decrypt_type0(&self, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        match self {
            Self::AesCbc256 { iv, data } => aes256_cbc_decrypt("type 0 EncString", key, iv, data),
            other => Err(CryptoError::wrong_key(
                "EncString",
                "a type 0 EncString for a raw master key",
                format!("type {}", other.type_number()),
            )),
        }
    }
}

fn decrypt_cose(
    key: &SymmetricKey,
    data: &[u8],
) -> Result<(Option<ContentFormat>, Zeroizing<Vec<u8>>), CryptoError> {
    const WHAT: &str = "type 7 EncString";
    let message = Encrypt0::parse(WHAT, data)?;
    let key_alg = match key.algorithm() {
        SymmetricAlgorithm::XAes256Gcm => cose::ALG_XAES_256_GCM,
        SymmetricAlgorithm::Aes256CbcHmac => cose::ALG_AES256_CBC_HMAC_AEAD,
        SymmetricAlgorithm::Aes256Gcm => {
            return Err(CryptoError::wrong_key(
                WHAT,
                "an XAES-256-GCM or AES-CBC-HMAC key",
                "an AES-256-GCM key",
            ));
        }
    };
    match message.alg {
        Some(alg) if alg == key_alg => {}
        Some(cose::ALG_XCHACHA20_POLY1305) => {
            return Err(CryptoError::unsupported(
                WHAT,
                "alg -70010 | -70011",
                "-70000 (XChaCha20-Poly1305)",
            ));
        }
        Some(alg) => {
            return Err(CryptoError::wrong_key(
                WHAT,
                format!("a key for alg {alg}"),
                format!("{:?}", key.algorithm()),
            ));
        }
        None => {
            return Err(CryptoError::malformed(WHAT, "an alg in the protected header", "nothing"));
        }
    }
    let format = message.content_format.clone()?;
    match message.kid {
        Some(kid) if kid == key.id().as_bytes() => {}
        Some(kid) => {
            return Err(CryptoError::wrong_key(
                WHAT,
                format!("key {}", hex_encode(kid)),
                format!("key {}", key.id()),
            ));
        }
        None => {
            return Err(CryptoError::malformed(WHAT, "a kid in the protected header", "nothing"));
        }
    }
    let aad = message.aad();
    let mut plaintext = if key_alg == cose::ALG_XAES_256_GCM {
        xaes256_gcm_decrypt(WHAT, key.material(), message.nonce, &aad, message.ciphertext)?
    } else {
        aes256_cbc_hmac_aead_decrypt(WHAT, key.material(), message.nonce, &aad, message.ciphertext)?
    };
    if format == ContentFormat::Utf8 {
        unpad("type 7 Utf8 padding", &mut plaintext)?;
    }
    Ok((Some(format), plaintext))
}

/// Moves a zeroizing buffer into [`SecretBytes`] without leaving an unwiped copy.
pub(crate) fn into_secret(mut bytes: Zeroizing<Vec<u8>>) -> SecretBytes {
    SecretBytes::new(std::mem::take(&mut *bytes))
}

/// Turns a zeroizing buffer into a zeroizing string, wiping the bytes when they are not
/// UTF-8.
pub(crate) fn secret_utf8(
    what: &'static str,
    mut bytes: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<String>, CryptoError> {
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let valid = error.utf8_error().valid_up_to();
            error.into_bytes().zeroize();
            Err(CryptoError::malformed(
                what,
                "UTF-8 text",
                format!("invalid UTF-8 after {valid} valid bytes"),
            ))
        }
    }
}

impl FromStr for EncString {
    type Err = CryptoError;

    /// Parses the text form. A string without a `.` header is legacy: two parts are type 0,
    /// three parts are the removed type 1 and fail.
    fn from_str(text: &str) -> Result<Self, CryptoError> {
        const WHAT: &str = "EncString";
        let (type_number, body) = match text.split_once('.') {
            Some((header, body)) => {
                let type_number = header.parse::<u8>().map_err(|_| {
                    CryptoError::malformed(
                        WHAT,
                        "a numeric type before the '.'",
                        format!("{} characters", header.len()),
                    )
                })?;
                if body.contains('.') {
                    return Err(CryptoError::malformed(
                        WHAT,
                        "one '.' after the type",
                        "more than one",
                    ));
                }
                (type_number, body)
            }
            None => (if text.split('|').count() == 3 { 1 } else { 0 }, text),
        };
        let parts: Vec<&str> = body.split('|').collect();
        let decode = |what: &'static str, index: usize| match parts.get(index) {
            Some(part) => b64_decode(what, part),
            None => Err(CryptoError::malformed(WHAT, "another '|' part", "fewer parts")),
        };
        let expect_parts = |count: usize, shape: &'static str| {
            if parts.len() == count {
                Ok(())
            } else {
                Err(CryptoError::malformed(
                    WHAT,
                    shape,
                    format!("type {type_number} with {} parts", parts.len()),
                ))
            }
        };
        match type_number {
            0 => {
                expect_parts(2, "iv|data for type 0")?;
                Ok(Self::AesCbc256 {
                    iv: fixed("EncString iv", decode("EncString iv", 0)?)?,
                    data: decode("EncString data", 1)?,
                })
            }
            1 => Err(CryptoError::unsupported(
                WHAT,
                "type 0 | 2 | 3 | 4 | 5 | 6 | 7",
                "type 1 (AES-128-CBC, removed)",
            )),
            2 => {
                expect_parts(3, "iv|data|mac for type 2")?;
                Ok(Self::AesCbc256HmacSha256 {
                    iv: fixed("EncString iv", decode("EncString iv", 0)?)?,
                    data: decode("EncString data", 1)?,
                    mac: fixed("EncString mac", decode("EncString mac", 2)?)?,
                })
            }
            3 | 4 => {
                expect_parts(1, "data for types 3 and 4")?;
                let data = decode("EncString data", 0)?;
                Ok(if type_number == 3 {
                    Self::RsaOaepSha256 { data }
                } else {
                    Self::RsaOaepSha1 { data }
                })
            }
            5 | 6 => {
                expect_parts(2, "data|mac for types 5 and 6")?;
                let data = decode("EncString data", 0)?;
                let mac = decode("EncString mac", 1)?;
                Ok(if type_number == 5 {
                    Self::RsaOaepSha256HmacSha256 { data, mac }
                } else {
                    Self::RsaOaepSha1HmacSha256 { data, mac }
                })
            }
            7 => {
                expect_parts(1, "data for type 7")?;
                Ok(Self::CoseEncrypt0 { data: decode("EncString data", 0)? })
            }
            other => Err(CryptoError::unsupported(
                WHAT,
                "type 0 | 2 | 3 | 4 | 5 | 6 | 7",
                format!("type {other}"),
            )),
        }
    }
}

fn fixed<const N: usize>(what: &'static str, bytes: Vec<u8>) -> Result<[u8; N], CryptoError> {
    let length = bytes.len();
    <[u8; N]>::try_from(bytes).map_err(|_| {
        let expected = if N == BLOCK { "16 bytes" } else { "32 bytes" };
        CryptoError::malformed(what, expected, format!("{length} bytes"))
    })
}

impl fmt::Display for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let number = self.type_number();
        match self {
            Self::AesCbc256 { iv, data } => {
                write!(f, "{number}.{}|{}", b64_encode(iv), b64_encode(data))
            }
            Self::AesCbc256HmacSha256 { iv, data, mac } => {
                write!(f, "{number}.{}|{}|{}", b64_encode(iv), b64_encode(data), b64_encode(mac))
            }
            Self::RsaOaepSha256 { data }
            | Self::RsaOaepSha1 { data }
            | Self::CoseEncrypt0 { data } => {
                write!(f, "{number}.{}", b64_encode(data))
            }
            Self::RsaOaepSha256HmacSha256 { data, mac }
            | Self::RsaOaepSha1HmacSha256 { data, mac } => {
                write!(f, "{number}.{}|{}", b64_encode(data), b64_encode(mac))
            }
        }
    }
}

#[cfg(test)]
mod tests;
