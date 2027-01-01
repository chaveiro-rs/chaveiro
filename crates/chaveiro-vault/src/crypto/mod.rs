// SPDX-License-Identifier: GPL-3.0-or-later

//! Vault cryptography: pure functions, no I/O.
//!
//! - [`kdf`]: KDF settings, the master key, the server password hash, the stretched key.
//! - [`EncString`]: the encrypted-value text format, types 0 and 2 to 7.
//! - [`keys`]: symmetric keys with their ids and serialized forms, the RSA private key.
//! - [`unlock`]: from the server's fields and the master password to the user key and the
//!   private key, for V1 and V2 accounts, and organization keys.
//! - [`signing`]: the ML-DSA-44 signed objects of V2 accounts and their verification.
//! - [`cipher`]: item key selection, field decryption and sealed item blobs.
//! - [`totp`]: TOTP codes, re-exported from `chaveiro-totp`.
//!
//! Functions that need randomness take it as a [`rand_core::CryptoRng`] argument. Every
//! error is a [`CryptoError`], which never carries key bytes or plaintext.

mod cbor;
pub mod cipher;
mod cose;
mod enc_string;
pub(crate) mod encoding;
mod error;
pub mod export_file;
pub mod kdf;
pub mod keys;
mod primitives;
pub(crate) use primitives::{hkdf_sha256, hmac_sha256, hmac_sha256_verify};
mod rsa_oaep;
pub mod signing;
pub use chaveiro_totp as totp;
pub mod unlock;

#[cfg(test)]
pub(crate) mod test_rng;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) mod test_vectors;

pub use cose::ContentFormat;
pub use enc_string::{Decrypted, EncString};
pub use error::CryptoError;
