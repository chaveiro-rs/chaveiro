// SPDX-License-Identifier: GPL-3.0-or-later

//! `authenticatorClientPIN`: the PIN/UV auth protocols (CTAP 2.1, section 6.5) and the
//! subcommands that turn a PIN into a `pinUvAuthToken`.
//!
//! The platform and the device agree on a key over P-256 ECDH, the platform encrypts the
//! first 16 bytes of the PIN's SHA-256 under it, and the device answers with a token, which
//! the platform then uses as the key of a MAC over the request it wants served. Protocol 1
//! derives the key with SHA-256 and encrypts with a zero IV; protocol 2 derives two keys
//! with HKDF-SHA-256, encrypts with a random IV that travels with the ciphertext, and keeps
//! the whole MAC.
//!
//! Everything here is a function of bytes, tested without a device; `authenticator` runs the
//! exchange. Nothing derived from the PIN, nor the PIN, outlives its use: hashes, keys and
//! tokens are held in [`Zeroizing`] buffers, and none of the types prints its contents.

use std::fmt;

use aes::Aes256;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cbor::{self, Value};
use super::ctap2::Status;
use crate::security_key::AuthenticatorError;

/// `authenticatorClientPIN`.
pub const COMMAND_CLIENT_PIN: u8 = 0x06;
/// The permission `ga` of a token: it may authorize `authenticatorGetAssertion`.
pub const PERMISSION_GET_ASSERTION: u64 = 0x02;
/// The shortest PIN CTAP 2.1 allows, in Unicode code points. A device may ask for more
/// (`minPINLength`).
pub const PIN_MIN_CODE_POINTS: usize = 4;
/// The longest PIN, in UTF-8 bytes.
pub const PIN_MAX_BYTES: usize = 63;

const SUBCOMMAND_GET_PIN_RETRIES: u64 = 0x01;
const SUBCOMMAND_GET_KEY_AGREEMENT: u64 = 0x02;
const SUBCOMMAND_GET_PIN_TOKEN: u64 = 0x05;
const SUBCOMMAND_GET_TOKEN_WITH_PIN_AND_PERMISSIONS: u64 = 0x09;

/// The `alg` of the COSE key of a key agreement: ECDH-ES with HKDF-256.
const COSE_ALGORITHM_ECDH_ES_HKDF_256: u64 = 24; // -25 as a CBOR negative integer
/// The `crv` of the COSE key: P-256.
const COSE_CURVE_P256: u64 = 1;
const AES_BLOCK: usize = 16;

/// Which PIN/UV auth protocol the two sides speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Protocol 1: SHA-256 of the shared point, a zero IV, a MAC cut to 16 bytes.
    One,
    /// Protocol 2: HKDF-SHA-256 keys, a random IV, the whole MAC.
    Two,
}

impl Protocol {
    /// The number the commands carry.
    #[must_use]
    pub const fn number(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// The first of the device's `supported` protocols (in its order of preference) that
    /// this agent speaks; protocol 1 when the device lists none, as CTAP 2.0 devices do.
    #[must_use]
    pub fn preferred(supported: &[u64]) -> Option<Self> {
        if supported.is_empty() {
            return Some(Self::One);
        }
        supported.iter().find_map(|number| match number {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            _ => None,
        })
    }

    /// The MAC of `message` under `key`: `authenticate` of the specification.
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] when the MAC cannot be keyed, which no key length
    /// causes.
    pub fn authenticate(self, key: &[u8], message: &[u8]) -> Result<Vec<u8>, AuthenticatorError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| {
            AuthenticatorError::Failed(format!(
                "(PIN/UV auth MAC): expected a usable key | received: {} bytes",
                key.len()
            ))
        })?;
        mac.update(message);
        let full = mac.finalize().into_bytes();
        let kept = match self {
            Self::One => 16,
            Self::Two => 32,
        };
        Ok(full.get(..kept).unwrap_or_default().to_vec())
    }
}

/// The keys the platform and the device both hold after the key agreement.
pub struct SharedSecret {
    protocol: Protocol,
    aes_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").field("protocol", &self.protocol).finish_non_exhaustive()
    }
}

impl SharedSecret {
    /// The keys of `protocol` from the x coordinate `point_x` of the ECDH point (`kdf` of
    /// the specification).
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] if HKDF refuses the output length, which cannot happen
    /// for 32 bytes.
    pub fn derive(protocol: Protocol, point_x: &[u8; 32]) -> Result<Self, AuthenticatorError> {
        let mut aes_key = Zeroizing::new([0u8; 32]);
        match protocol {
            Protocol::One => aes_key.copy_from_slice(&Sha256::digest(point_x)),
            Protocol::Two => {
                // Protocol 2 also derives a key for the MAC, which only `setPIN` and
                // `changePIN` use; this agent does neither.
                Hkdf::<Sha256>::new(Some(&[0u8; 32]), point_x)
                    .expand(b"CTAP2 AES key", &mut *aes_key)
                    .map_err(|error| {
                        AuthenticatorError::Failed(format!(
                            "(PIN/UV auth protocol 2 key): expected 32 bytes from HKDF | received: {error}"
                        ))
                    })?;
            }
        }
        Ok(Self { protocol, aes_key })
    }

    /// `encrypt` of the specification, with the IV protocol 2 prefixes to the ciphertext
    /// given (protocol 1 uses zeros, whatever `iv` is).
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] for a plaintext that is not whole 16-byte blocks.
    pub fn encrypt_with_iv(
        &self,
        plaintext: &[u8],
        iv: [u8; AES_BLOCK],
    ) -> Result<Vec<u8>, AuthenticatorError> {
        if plaintext.is_empty() || !plaintext.len().is_multiple_of(AES_BLOCK) {
            return Err(AuthenticatorError::Failed(format!(
                "(PIN/UV auth encryption): expected whole 16-byte blocks | received: {} bytes",
                plaintext.len()
            )));
        }
        let iv = if self.protocol == Protocol::One { [0u8; AES_BLOCK] } else { iv };
        let encryptor = cbc::Encryptor::<Aes256>::new_from_slices(&*self.aes_key, &iv)
            .map_err(|_| internal("AES-256-CBC key and IV"))?;
        let mut buffer = Zeroizing::new(plaintext.to_vec());
        let length = buffer.len();
        encryptor
            .encrypt_padded::<NoPadding>(&mut buffer, length)
            .map_err(|_| internal("room for the ciphertext"))?;
        let mut out = Vec::with_capacity(AES_BLOCK + length);
        if self.protocol == Protocol::Two {
            out.extend_from_slice(&iv);
        }
        out.extend_from_slice(&buffer);
        Ok(out)
    }

    /// [`Self::encrypt_with_iv`] with a fresh random IV, which only protocol 2 uses.
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] for a plaintext that is not whole 16-byte blocks, or
    /// when the system has no random source.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, AuthenticatorError> {
        let mut iv = [0u8; AES_BLOCK];
        if self.protocol == Protocol::Two {
            getrandom::fill(&mut iv).map_err(|error| {
                AuthenticatorError::Failed(format!(
                    "(random source): expected an IV for the device | received: {error}"
                ))
            })?;
        }
        self.encrypt_with_iv(plaintext, iv)
    }

    /// `decrypt` of the specification.
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] for a ciphertext that is not whole 16-byte blocks (with
    /// the IV in front, for protocol 2).
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthenticatorError> {
        let (iv, body) = match self.protocol {
            Protocol::One => ([0u8; AES_BLOCK], ciphertext),
            Protocol::Two => {
                let Some((iv, body)) = ciphertext.split_at_checked(AES_BLOCK) else {
                    return Err(malformed_ciphertext(ciphertext.len()));
                };
                let mut array = [0u8; AES_BLOCK];
                array.copy_from_slice(iv);
                (array, body)
            }
        };
        if body.is_empty() || !body.len().is_multiple_of(AES_BLOCK) {
            return Err(malformed_ciphertext(ciphertext.len()));
        }
        let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(&*self.aes_key, &iv)
            .map_err(|_| internal("AES-256-CBC key and IV"))?;
        let mut buffer = Zeroizing::new(body.to_vec());
        decryptor
            .decrypt_padded::<NoPadding>(&mut buffer)
            .map_err(|_| malformed_ciphertext(ciphertext.len()))?;
        Ok(buffer)
    }
}

fn malformed_ciphertext(length: usize) -> AuthenticatorError {
    AuthenticatorError::Failed(format!(
        "(PIN/UV auth decryption): expected whole 16-byte blocks (with a 16-byte IV in front \
         for protocol 2) | received: {length} bytes"
    ))
}

fn internal(what: &str) -> AuthenticatorError {
    AuthenticatorError::Failed(format!("(PIN/UV auth cipher): expected {what} | received: none"))
}

/// The platform's half of a key agreement: a P-256 key made for one exchange.
pub struct PlatformKey {
    secret: SecretKey,
}

impl fmt::Debug for PlatformKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformKey").finish_non_exhaustive()
    }
}

impl PlatformKey {
    /// A new key, from the system's random source.
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] when the system has no random source.
    pub fn generate() -> Result<Self, AuthenticatorError> {
        SecretKey::try_generate_from_rng(&mut getrandom::SysRng)
            .map(|secret| Self { secret })
            .map_err(|error| {
                AuthenticatorError::Failed(format!(
                    "(random source): expected a key for the PIN exchange | received: {error}"
                ))
            })
    }

    /// The key made from `scalar`, a big-endian P-256 scalar. For the tests' known answers.
    ///
    /// # Errors
    ///
    /// [`AuthenticatorError::Failed`] for bytes that are no valid scalar.
    #[cfg(test)]
    pub fn from_scalar(scalar: &[u8]) -> Result<Self, AuthenticatorError> {
        SecretKey::from_slice(scalar).map(|secret| Self { secret }).map_err(|_| {
            AuthenticatorError::Failed(
                "(platform key): expected a P-256 scalar of 32 bytes | received: another value"
                    .to_owned(),
            )
        })
    }

    /// The public half as the COSE key the `keyAgreement` parameter carries.
    #[must_use]
    pub fn cose_key(&self) -> Value {
        let point = self.secret.public_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        // An uncompressed point is 0x04, x, y.
        let x = bytes.get(1..33).unwrap_or_default().to_vec();
        let y = bytes.get(33..65).unwrap_or_default().to_vec();
        Value::Map(vec![
            (Value::Unsigned(1), Value::Unsigned(2)),
            (Value::Unsigned(3), Value::Negative(COSE_ALGORITHM_ECDH_ES_HKDF_256)),
            (Value::Negative(0), Value::Unsigned(COSE_CURVE_P256)),
            (Value::Negative(1), Value::Bytes(x)),
            (Value::Negative(2), Value::Bytes(y)),
        ])
    }

    /// The x coordinate of the ECDH point with the device's public key.
    #[must_use]
    pub fn point_x(&self, device: &PublicKey) -> Zeroizing<[u8; 32]> {
        let shared =
            p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), device.as_affine());
        let mut x = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(shared.raw_secret_bytes());
        x
    }

    /// The keys both sides derive for `protocol` with the device's public key.
    ///
    /// # Errors
    ///
    /// See [`SharedSecret::derive`].
    pub fn agree(
        &self,
        protocol: Protocol,
        device: &PublicKey,
    ) -> Result<SharedSecret, AuthenticatorError> {
        SharedSecret::derive(protocol, &self.point_x(device))
    }
}

/// The first 16 bytes of the SHA-256 of `pin`: what the device compares against.
#[must_use]
pub fn pin_hash_left(pin: &[u8]) -> Zeroizing<[u8; 16]> {
    let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(pin)));
    let mut left = Zeroizing::new([0u8; 16]);
    left.copy_from_slice(digest.get(..16).unwrap_or_default());
    left
}

/// What a PIN's bytes must look like to be worth sending: the device counts every wrong
/// try against its retries, so a PIN that cannot be right is not sent. The error names what
/// is wrong with the length, never the PIN.
///
/// # Errors
///
/// The sentence the dialog shows.
pub fn check_pin_length(pin: &[u8], device_minimum: Option<u64>) -> Result<(), String> {
    let minimum =
        usize::try_from(device_minimum.unwrap_or(0)).unwrap_or(usize::MAX).max(PIN_MIN_CODE_POINTS);
    let Ok(text) = std::str::from_utf8(pin) else {
        return Err("The PIN is not text.".to_owned());
    };
    if text.chars().count() < minimum {
        Err(format!("The PIN has at least {minimum} characters."))
    } else if pin.len() > PIN_MAX_BYTES {
        Err(format!("The PIN has at most {PIN_MAX_BYTES} bytes."))
    } else {
        Ok(())
    }
}

/// A `pinUvAuthToken` the device gave. It authorizes what its permissions say until the
/// device is unplugged or the request ends; it is wiped when dropped and never printed.
pub struct PinUvAuthToken(Zeroizing<Vec<u8>>);

impl fmt::Debug for PinUvAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PinUvAuthToken({} bytes)", self.0.len())
    }
}

impl PinUvAuthToken {
    /// The `pinUvAuthParam` that authorizes the request whose client data hash is
    /// `client_data_hash`.
    ///
    /// # Errors
    ///
    /// See [`Protocol::authenticate`].
    pub fn param(
        &self,
        protocol: Protocol,
        client_data_hash: &[u8; 32],
    ) -> Result<Vec<u8>, AuthenticatorError> {
        protocol.authenticate(&self.0, client_data_hash)
    }
}

fn client_pin_command(entries: Vec<(Value, Value)>) -> Vec<u8> {
    let mut command = vec![COMMAND_CLIENT_PIN];
    command.extend_from_slice(&cbor::encode(&Value::Map(entries)));
    command
}

fn entry(key: u64, value: Value) -> (Value, Value) {
    (Value::Unsigned(key), value)
}

/// `getPinRetries`.
#[must_use]
pub fn encode_get_pin_retries(protocol: Protocol) -> Vec<u8> {
    client_pin_command(vec![
        entry(1, Value::Unsigned(protocol.number())),
        entry(2, Value::Unsigned(SUBCOMMAND_GET_PIN_RETRIES)),
    ])
}

/// `getKeyAgreement`.
#[must_use]
pub fn encode_get_key_agreement(protocol: Protocol) -> Vec<u8> {
    client_pin_command(vec![
        entry(1, Value::Unsigned(protocol.number())),
        entry(2, Value::Unsigned(SUBCOMMAND_GET_KEY_AGREEMENT)),
    ])
}

/// `getPinToken`, which CTAP 2.0 devices have: a token for every permission.
#[must_use]
pub fn encode_get_pin_token(
    protocol: Protocol,
    platform_key: Value,
    pin_hash_enc: &[u8],
) -> Vec<u8> {
    client_pin_command(vec![
        entry(1, Value::Unsigned(protocol.number())),
        entry(2, Value::Unsigned(SUBCOMMAND_GET_PIN_TOKEN)),
        entry(3, platform_key),
        entry(6, Value::Bytes(pin_hash_enc.to_vec())),
    ])
}

/// `getPinUvAuthTokenUsingPinWithPermissions`, which CTAP 2.1 devices have: a token for the
/// `permissions` and the relying party `rp_id` only.
#[must_use]
pub fn encode_get_token_with_permissions(
    protocol: Protocol,
    platform_key: Value,
    pin_hash_enc: &[u8],
    permissions: u64,
    rp_id: &str,
) -> Vec<u8> {
    client_pin_command(vec![
        entry(1, Value::Unsigned(protocol.number())),
        entry(2, Value::Unsigned(SUBCOMMAND_GET_TOKEN_WITH_PIN_AND_PERMISSIONS)),
        entry(3, platform_key),
        entry(6, Value::Bytes(pin_hash_enc.to_vec())),
        entry(9, Value::Unsigned(permissions)),
        entry(10, Value::Text(rp_id.to_owned())),
    ])
}

/// The CBOR map of an `authenticatorClientPIN` answer that has one.
fn client_pin_map(answer: &[u8]) -> Result<Value, AuthenticatorError> {
    super::ctap2::answer_map(answer)
}

/// The device's public key in the answer to `getKeyAgreement`.
///
/// # Errors
///
/// [`AuthenticatorError`] for a status other than OK, or for an answer without a COSE key
/// that is a point on P-256.
pub fn parse_key_agreement(answer: &[u8]) -> Result<PublicKey, AuthenticatorError> {
    let map = client_pin_map(answer)?;
    let bad = |received: &str| {
        AuthenticatorError::Failed(format!(
            "(CTAP2 key agreement): expected a P-256 COSE key under key 1 | received: {received}"
        ))
    };
    let key = map.get_unsigned_key(1).ok_or_else(|| bad("none"))?;
    let coordinate = |index: u64| {
        key.as_map()
            .and_then(|entries| {
                entries.iter().find_map(|(name, value)| match name {
                    Value::Negative(found) if *found == index => value.as_bytes(),
                    _ => None,
                })
            })
            .filter(|bytes| bytes.len() == 32)
    };
    let (Some(x), Some(y)) = (coordinate(1), coordinate(2)) else {
        return Err(bad("a key without 32-byte x and y"));
    };
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    PublicKey::from_sec1_bytes(&point).map_err(|_| bad("a point that is not on the curve"))
}

/// How many tries the PIN has left, from the answer to `getPinRetries` (key 3).
///
/// # Errors
///
/// [`AuthenticatorError`] for a status other than OK, or for an answer without the count.
pub fn parse_pin_retries(answer: &[u8]) -> Result<u8, AuthenticatorError> {
    let map = client_pin_map(answer)?;
    map.get_unsigned_key(3)
        .and_then(Value::as_unsigned)
        .and_then(|retries| u8::try_from(retries).ok())
        .ok_or_else(|| {
            AuthenticatorError::Failed(
                "(CTAP2 PIN retries): expected a count under key 3 | received: none".to_owned(),
            )
        })
}

/// What a device answers to a request for a `pinUvAuthToken`.
#[derive(Debug)]
pub enum TokenAnswer {
    /// The token, decrypted.
    Token(PinUvAuthToken),
    /// `CTAP2_ERR_PIN_INVALID`: the PIN was wrong. The device has the next try waiting on a
    /// new key agreement.
    Invalid,
    /// `CTAP2_ERR_PIN_BLOCKED`: no tries are left.
    Blocked,
    /// `CTAP2_ERR_PIN_AUTH_BLOCKED`: no more tries until the device is plugged in again.
    AuthBlocked,
    /// `CTAP2_ERR_PIN_NOT_SET`: the device has no PIN.
    NotSet,
}

/// The answer to `getPinToken` or `getPinUvAuthTokenUsingPinWithPermissions`, decrypted with
/// `secret`.
///
/// # Errors
///
/// [`AuthenticatorError`] for a status that is none of the four PIN ones, and for an answer
/// without a token that decrypts.
pub fn parse_token_answer(
    answer: &[u8],
    secret: &SharedSecret,
) -> Result<TokenAnswer, AuthenticatorError> {
    match answer.first().map(|&status| Status(status)) {
        Some(Status::PIN_INVALID) => return Ok(TokenAnswer::Invalid),
        Some(Status::PIN_BLOCKED) => return Ok(TokenAnswer::Blocked),
        Some(Status::PIN_AUTH_BLOCKED) => return Ok(TokenAnswer::AuthBlocked),
        Some(Status::PIN_NOT_SET) => return Ok(TokenAnswer::NotSet),
        _ => {}
    }
    let map = client_pin_map(answer)?;
    let encrypted = map.get_unsigned_key(2).and_then(Value::as_bytes).ok_or_else(|| {
        AuthenticatorError::Failed(
            "(CTAP2 PIN token): expected an encrypted token under key 2 | received: none"
                .to_owned(),
        )
    })?;
    let token = secret.decrypt(encrypted)?;
    Ok(TokenAnswer::Token(PinUvAuthToken(token)))
}

#[cfg(test)]
mod tests;
