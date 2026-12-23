// SPDX-License-Identifier: GPL-3.0-or-later

//! The password-protected export file of the official clients
//! (`libs/tools/export-vault-core` and the importer of `bitwarden/clients`).
//!
//! The file is JSON with the key derivation in the clear, `salt` (base64 text, used as
//! salt exactly as written), `encKeyValidation_DO_NOT_EDIT` (an EncString of a random id,
//! which tells a wrong password from a damaged file) and `data`, an EncString of the
//! unencrypted export. The key is the derivation of the password, stretched as a master
//! key is.

use zeroize::Zeroizing;

use super::kdf::{Kdf, MasterKey};
use super::{CryptoError, EncString};

/// Why a protected export did not open.
#[derive(Debug)]
pub enum ExportFileError {
    /// The password does not open it.
    WrongPassword,
    /// The key derivation or an encrypted value is not one a client writes.
    Crypto(CryptoError),
}

/// The text inside a protected export. `salt`, `kdf`, `validation` and `data` are what
/// the file says.
///
/// # Errors
/// [`ExportFileError::WrongPassword`] for the wrong password;
/// [`ExportFileError::Crypto`] for a derivation out of range, which is refused before
/// anything is derived, or a value that is not an EncString.
pub fn open_export(
    password: &str,
    salt: &str,
    kdf: &Kdf,
    validation: &str,
    data: &str,
) -> Result<Zeroizing<String>, ExportFileError> {
    let validation: EncString = validation.parse().map_err(ExportFileError::Crypto)?;
    let data: EncString = data.parse().map_err(ExportFileError::Crypto)?;
    let key = MasterKey::derive_salted(password, salt.as_bytes(), kdf)
        .map_err(ExportFileError::Crypto)?
        .stretch();
    validation.decrypt_text(&key).map_err(|_| ExportFileError::WrongPassword)?;
    data.decrypt_text(&key).map_err(ExportFileError::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::test_rng::HashRng;

    const SALT: &str = "mVQvrtz8+LqZzGBFd7lSpQ==";
    const KDF: Kdf = Kdf::Pbkdf2 { iterations: 5_000 };

    fn sealed(password: &str, plaintext: &str) -> (String, String) {
        let key = MasterKey::derive_salted(password, SALT.as_bytes(), &KDF).unwrap().stretch();
        let mut rng = HashRng::new(1);
        let mut seal =
            |text: &str| EncString::encrypt_text(&key, text, &mut rng).unwrap().to_string();
        (seal("7f0b3c2e-validation"), seal(plaintext))
    }

    #[test]
    fn an_export_opens_with_its_password_and_no_other() {
        let (validation, data) = sealed("correct horse", "{\"items\":[]}");

        let opened = open_export("correct horse", SALT, &KDF, &validation, &data).unwrap();
        assert_eq!(opened.as_str(), "{\"items\":[]}");

        let wrong = open_export("Correct horse", SALT, &KDF, &validation, &data);
        assert!(
            matches!(wrong, Err(ExportFileError::WrongPassword)),
            "(protected export): expected a wrong password | received: {wrong:?}"
        );
    }

    /// The salt is base64: lowercased as an account's email is, it derives another key.
    #[test]
    fn the_salt_of_an_export_keeps_its_case() {
        let (validation, data) = sealed("pw", "{}");

        let folded = open_export("pw", &SALT.to_lowercase(), &KDF, &validation, &data);
        assert!(
            matches!(folded, Err(ExportFileError::WrongPassword)),
            "(protected export under a lowercased salt): expected a wrong password | \
             received: {folded:?}"
        );
    }

    /// Made with Python's `hashlib` and OpenSSL, not with this crate: the derivation, the
    /// HKDF stretch and the EncStrings are what another implementation makes of them.
    #[test]
    fn a_file_another_implementation_sealed_opens() {
        let opened = open_export(
            "file password",
            "AAECAwQFBgcICQoLDA0ODw==",
            &KDF,
            "2.AQEBAQEBAQEBAQEBAQEBAQ==|IYrRQr8JoWvLcJhRMEDPg0zYgRK3VropaKI5IHD5yIZsh7/V/0aErhLr4V4GHO+u|cfyyPKf1f8+Gwzqtis2AjrzH5J0SaXODEpetnLOTNk8=",
            "2.AgICAgICAgICAgICAgICAg==|yFpee/hFmRpoi7R0WNrHtjWHvVWXkporCYF9DSc/ygbFRjvOZ3j/XBW/KrYAouGCDCbrFXr1ywBEMBb83yaif65zoyp57gS2vz7yyyweNEx0pJLdPWsWnSTdAqLieCI9yaIjvVdPtT5hhCrqkZdGrA==|MpVN8ZAPksp9TA4y0bfRYJOf6WQUSoqudaEqt2Gkbbk=",
        )
        .unwrap();

        assert!(opened.contains("\"name\":\"Sealed\""), "{}", opened.as_str());
    }

    #[test]
    fn a_derivation_out_of_range_is_refused() {
        let (validation, data) = sealed("pw", "{}");
        let kdf = Kdf::Argon2id { iterations: 2, memory_mib: 1_000_000, parallelism: 1 };

        let refused = open_export("pw", SALT, &kdf, &validation, &data);
        assert!(
            matches!(refused, Err(ExportFileError::Crypto(CryptoError::InvalidKdf { .. }))),
            "(protected export with 1 TB of Argon2 memory): expected an invalid kdf | \
             received: {refused:?}"
        );
    }
}
