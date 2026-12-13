// SPDX-License-Identifier: GPL-3.0-or-later

//! The one error type of [`crate::crypto`].

use std::fmt;

/// Why a cryptographic operation failed.
///
/// No variant ever holds key bytes or plaintext. `received` fields describe the shape of
/// what arrived (a length, a type number, a header value), never its secret contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The master password, salt or KDF settings did not produce the key that wraps the
    /// user key: the MAC of the wrapped user key did not match, or the legacy unauthenticated
    /// form decrypted to garbage.
    WrongPassword,
    /// A MAC or AEAD tag did not verify. The data was changed, or the key is not the one it
    /// was encrypted with.
    Unauthentic {
        /// What was being decrypted.
        what: &'static str,
    },
    /// A signature did not verify under the signing key it names: the signed object was
    /// changed, or someone else signed it.
    BadSignature {
        /// The signed object.
        what: &'static str,
    },
    /// Input that does not have the shape the format requires.
    Malformed {
        /// What was being read.
        what: &'static str,
        /// The shape the format requires.
        expected: &'static str,
        /// What arrived instead.
        received: String,
    },
    /// A key of the wrong algorithm, operations or id for this operation.
    WrongKey {
        /// The operation or object the key was used for.
        what: &'static str,
        /// The key the data asks for.
        expected: String,
        /// The key that was given.
        received: String,
    },
    /// Well-formed input that uses an algorithm or version this crate does not implement.
    Unsupported {
        /// What was being read.
        what: &'static str,
        /// What this crate implements.
        expected: &'static str,
        /// What arrived.
        received: String,
    },
    /// KDF settings outside the accepted range.
    InvalidKdf {
        /// The parameter at fault.
        what: &'static str,
        /// The accepted range.
        expected: String,
        /// The value received.
        received: String,
    },
    /// A required server field is missing, or fields that must appear together do not.
    InconsistentAccount {
        /// The field or combination at fault.
        what: &'static str,
        /// What the account state requires.
        expected: &'static str,
        /// What arrived.
        received: String,
    },
    /// A key sealed in memory did not seal or open: the vault locked meanwhile, or the
    /// sealing backend failed.
    Sealing(chaveiro_core::seal::SealError),
}

impl CryptoError {
    pub(crate) fn malformed(
        what: &'static str,
        expected: &'static str,
        received: impl Into<String>,
    ) -> Self {
        Self::Malformed { what, expected, received: received.into() }
    }

    pub(crate) fn unsupported(
        what: &'static str,
        expected: &'static str,
        received: impl Into<String>,
    ) -> Self {
        Self::Unsupported { what, expected, received: received.into() }
    }

    pub(crate) fn wrong_key(
        what: &'static str,
        expected: impl Into<String>,
        received: impl Into<String>,
    ) -> Self {
        Self::WrongKey { what, expected: expected.into(), received: received.into() }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str(
                "(master password): expected the password that unlocks the user key \
                 | received: a password, salt or KDF setting that does not",
            ),
            Self::Unauthentic { what } => write!(
                f,
                "({what}): expected data that verifies under the key | received: a MAC or tag mismatch"
            ),
            Self::BadSignature { what } => write!(
                f,
                "({what}): expected a signature that verifies under the signing key \
                 | received: a signature that does not"
            ),
            Self::Malformed { what, expected, received }
            | Self::Unsupported { what, expected, received }
            | Self::InconsistentAccount { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
            Self::InvalidKdf { what, expected, received }
            | Self::WrongKey { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
            Self::Sealing(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CryptoError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_name_the_subject_the_expectation_and_what_arrived() {
        assert_eq!(
            CryptoError::malformed("EncString iv", "16 bytes", "12 bytes").to_string(),
            "(EncString iv): expected 16 bytes | received: 12 bytes"
        );
        assert_eq!(
            CryptoError::Unauthentic { what: "type 2 EncString" }.to_string(),
            "(type 2 EncString): expected data that verifies under the key | received: a MAC or tag mismatch"
        );
        assert_eq!(
            CryptoError::BadSignature { what: "securityState" }.to_string(),
            "(securityState): expected a signature that verifies under the signing key | received: a signature that does not"
        );
        assert!(CryptoError::WrongPassword.to_string().starts_with("(master password): expected"));
    }
}
