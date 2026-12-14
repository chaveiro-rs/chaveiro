// SPDX-License-Identifier: GPL-3.0-or-later

//! The credentials of a database and the key they transform into.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::KdbxError;
use crate::keyfile::key_file_key;

/// The composite key: SHA-256 over the SHA-256 of the password (if any) followed by the
/// 32-byte key of the key file (if any). This is the value the KDF transforms.
///
/// Wiped on drop. `Debug` prints no contents.
pub struct CompositeKey {
    // Boxed so that the digest has one place: a move copies the pointer, and the copy a
    // move of the array would leave behind (in a channel, a job, a vector) is never wiped.
    digest: Box<Zeroizing<[u8; 32]>>,
}

impl CompositeKey {
    /// Builds the composite key from a password, a key file or both.
    ///
    /// `key_file` is the content of the file. An empty password (`Some("")`) is a password.
    ///
    /// # Errors
    /// [`KdbxError::InvalidKey`] when both are `None`, or when the key file is a recognised
    /// format that is malformed (see the crate documentation for the accepted forms).
    pub fn new(password: Option<&str>, key_file: Option<&[u8]>) -> Result<Self, KdbxError> {
        if password.is_none() && key_file.is_none() {
            return Err(KdbxError::invalid_key(
                "credentials",
                "a password, a key file or both",
                "neither",
            ));
        }
        let mut hasher = Sha256::new();
        if let Some(password) = password {
            let part = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(password.as_bytes())));
            hasher.update(*part);
        }
        if let Some(key_file) = key_file {
            let part = key_file_key(key_file)?;
            hasher.update(*part);
        }
        Ok(Self { digest: Box::new(Zeroizing::new(hasher.finalize().into())) })
    }

    /// Rebuilds a composite key from the digest [`CompositeKey::expose_digest`] returned,
    /// for a caller that sealed it and unseals it to reopen the database.
    ///
    /// The array passed by value is a copy this cannot wipe; prefer
    /// [`CompositeKey::copied_from_digest`], which reads the caller's bytes in place.
    #[must_use]
    pub fn from_digest(digest: [u8; 32]) -> Self {
        Self::copied_from_digest(&Zeroizing::new(digest))
    }

    /// Rebuilds a composite key from a digest the caller holds, copied straight into the
    /// key's own wiped allocation: no copy of it is left on the stack.
    #[must_use]
    pub fn copied_from_digest(digest: &[u8; 32]) -> Self {
        Self { digest: boxed_copy(digest) }
    }

    /// The 32-byte digest that goes into the KDF. Treat it as a password: seal it, and wipe
    /// any copy.
    #[must_use]
    pub fn expose_digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

impl fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CompositeKey(<redacted>)")
    }
}

/// The composite key after the KDF: the slow step's result, which is all
/// [`crate::Database::open`] needs besides the file.
///
/// A transformed key is bound to the KDF parameters it was derived under
/// ([`crate::Header::kdf_digest`]). KeePass clients re-randomise the KDF seed or salt on
/// every save, so a transformed key opens the file it was made for and not a later save of
/// the same database; keep the [`CompositeKey`] digest to derive again.
///
/// Wiped on drop. `Debug` prints no contents.
pub struct TransformedKey {
    // Boxed for the same reason as `CompositeKey::digest`.
    bytes: Box<Zeroizing<[u8; 32]>>,
}

impl TransformedKey {
    /// Wraps 32 bytes returned earlier by [`TransformedKey::as_bytes`].
    ///
    /// The array passed by value is a copy this cannot wipe; prefer
    /// [`TransformedKey::copied_from`], which reads the caller's bytes in place.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::copied_from(&Zeroizing::new(bytes))
    }

    /// Wraps 32 bytes the caller holds, copied straight into the key's own wiped
    /// allocation: no copy of them is left on the stack.
    #[must_use]
    pub fn copied_from(bytes: &[u8; 32]) -> Self {
        Self { bytes: boxed_copy(bytes) }
    }

    /// The key bytes, for sealing. Treat them as a password.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Debug for TransformedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransformedKey(<redacted>)")
    }
}

/// A wiped heap array holding a copy of `bytes`. The allocation is made zeroed and filled
/// in place, so the secret is never an argument or a return value passed by value.
fn boxed_copy(bytes: &[u8; 32]) -> Box<Zeroizing<[u8; 32]>> {
    let mut boxed = Box::new(Zeroizing::new([0u8; 32]));
    boxed.copy_from_slice(bytes);
    boxed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256("password") is 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8.
    /// A password-only composite key is the SHA-256 of that digest.
    #[test]
    fn a_password_only_key_is_sha256_of_the_password_digest() {
        let key = CompositeKey::new(Some("password"), None).unwrap();
        let inner = Sha256::digest(b"password");
        assert_eq!(
            inner.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
        );
        let expected: [u8; 32] = Sha256::digest(inner).into();
        assert_eq!(key.expose_digest(), &expected);
    }

    #[test]
    fn password_then_key_file_hash_in_that_order() {
        let key_file = [9u8; 32];
        let key = CompositeKey::new(Some("pw"), Some(&key_file)).unwrap();
        let expected: [u8; 32] = Sha256::new()
            .chain_update(Sha256::digest(b"pw"))
            .chain_update(key_file)
            .finalize()
            .into();
        assert_eq!(key.expose_digest(), &expected);
        let swapped: [u8; 32] = Sha256::new()
            .chain_update(key_file)
            .chain_update(Sha256::digest(b"pw"))
            .finalize()
            .into();
        assert_ne!(key.expose_digest(), &swapped);
    }

    #[test]
    fn a_key_file_only_key_hashes_the_file_key_alone() {
        let key = CompositeKey::new(None, Some(&[9u8; 32])).unwrap();
        let expected: [u8; 32] = Sha256::digest([9u8; 32]).into();
        assert_eq!(key.expose_digest(), &expected);
    }

    #[test]
    fn an_empty_password_is_still_a_password() {
        let empty = CompositeKey::new(Some(""), None).unwrap();
        let expected: [u8; 32] = Sha256::digest(Sha256::digest(b"")).into();
        assert_eq!(empty.expose_digest(), &expected);
    }

    #[test]
    fn no_credentials_is_refused() {
        assert_eq!(
            CompositeKey::new(None, None).unwrap_err().to_string(),
            "(credentials): expected a password, a key file or both | received: neither"
        );
    }

    #[test]
    fn a_bad_key_file_is_refused_with_the_key_file_error() {
        assert!(matches!(
            CompositeKey::new(Some("pw"), Some(b"")),
            Err(KdbxError::InvalidKey { what: "key file", .. })
        ));
    }

    #[test]
    fn the_digest_round_trips_through_from_digest() {
        let original = CompositeKey::new(Some("pw"), None).unwrap();
        let rebuilt = CompositeKey::from_digest(*original.expose_digest());
        assert_eq!(rebuilt.expose_digest(), original.expose_digest());
    }

    #[test]
    fn transformed_key_round_trips_through_bytes() {
        let key = TransformedKey::from_bytes([7u8; 32]);
        assert_eq!(TransformedKey::from_bytes(*key.as_bytes()).as_bytes(), &[7u8; 32]);
    }

    #[test]
    fn a_key_made_from_borrowed_bytes_copies_them_into_its_own_allocation() {
        let held = Zeroizing::new([5u8; 32]);
        let composite = CompositeKey::copied_from_digest(&held);
        let transformed = TransformedKey::copied_from(&held);
        for (what, bytes) in [
            ("composite key", composite.expose_digest()),
            ("transformed key", transformed.as_bytes()),
        ] {
            assert_eq!(bytes, &*held, "({what}): expected the caller's bytes");
            assert_ne!(
                bytes.as_ptr(),
                held.as_ptr(),
                "({what}): expected its own allocation, not the caller's buffer"
            );
        }
        // The two keys do not share one allocation either.
        assert_ne!(composite.expose_digest().as_ptr(), transformed.as_bytes().as_ptr());
    }

    #[test]
    fn moving_a_key_leaves_its_bytes_where_they_were() {
        let composite = CompositeKey::new(Some("pw"), None).unwrap();
        let transformed = TransformedKey::from_bytes([7u8; 32]);
        let (digest_at, bytes_at) =
            (composite.expose_digest().as_ptr(), transformed.as_bytes().as_ptr());
        // Into the heap and out again, as a job sent to another thread does.
        let moved = *Box::new((composite, transformed));
        assert_eq!(
            (moved.0.expose_digest().as_ptr(), moved.1.as_bytes().as_ptr()),
            (digest_at, bytes_at),
            "(key bytes after a move): expected them at the address they were made at"
        );
    }

    #[test]
    fn debug_output_holds_no_key_material() {
        let composite = CompositeKey::from_digest([0xAB; 32]);
        let transformed = TransformedKey::from_bytes([0xCD; 32]);
        let shown = format!("{composite:?} {transformed:?}");
        assert_eq!(shown, "CompositeKey(<redacted>) TransformedKey(<redacted>)");
    }
}
