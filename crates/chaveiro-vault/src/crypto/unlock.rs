// SPDX-License-Identifier: GPL-3.0-or-later

//! From the server's account fields and the master password to the user key and the RSA
//! private key, for V1 and V2 accounts; and organization keys.
//!
//! # What a V2 unlock verifies
//!
//! A V2 account also carries an ML-DSA-44 signing key, wrapped under the user key, and two
//! objects signed with it (see [`super::signing`]). The unlock opens the signing key and
//! refuses the account unless both signatures verify under it:
//!
//! - `signedPublicKey` binds the account's RSA public key to the signing key. Its claim must
//!   also be the public half of the account's own private key.
//! - `securityState` carries the security version a writer gates formats on, such as
//!   sealing items as blobs instead of field-level encryption.
//!
//! The unlocked account keeps only the verified forms, so later code that encrypts to the
//! account or reads its security version cannot use what the server sent unchecked.

use std::collections::HashMap;
use std::fmt;

use chaveiro_core::seal::{SealError, SealedValue, SealingSession};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use super::enc_string::{EncString, into_secret};
use super::kdf::{Kdf, MasterKey};
use super::keys::{RsaPrivateKey, SymmetricAlgorithm, SymmetricKey};
use super::signing::{
    SecurityState, SignedPublicKey, SignedSecurityState, VerifiedPublicKey, VerifyingKey,
};
use super::{ContentFormat, CryptoError};

/// Account cryptography version, decided by the form of the wrapped private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountVersion {
    /// AES-CBC-HMAC user key, type 2 private key.
    V1,
    /// XAES-256-GCM user key, type 7 private key, signature key pair and security state.
    V2,
}

/// The master password unlock fields: `userDecryption.masterPasswordUnlock` in sync, or
/// `UserDecryptionOptions.MasterPasswordUnlock` in the token response.
#[derive(Debug, Clone, Copy)]
pub struct MasterPasswordUnlock<'a> {
    /// `kdf`, validated.
    pub kdf: Kdf,
    /// `salt`, or the account email when the server sends null.
    pub salt: &'a str,
    /// `masterKeyEncryptedUserKey` (or the legacy `Key`).
    pub master_key_wrapped_user_key: &'a str,
}

/// The wrapped account keys: `profile.accountKeys` (or the legacy `privateKey`).
/// Absent and null fields are `None`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WrappedAccountKeys<'a> {
    /// `publicKeyEncryptionKeyPair.wrappedPrivateKey`.
    pub wrapped_private_key: Option<&'a str>,
    /// `signatureKeyPair.wrappedSigningKey`, V2 only.
    pub wrapped_signing_key: Option<&'a str>,
    /// `publicKeyEncryptionKeyPair.signedPublicKey`, V2 only.
    pub signed_public_key: Option<&'a str>,
    /// `securityState.securityState`, V2 only.
    pub security_state: Option<&'a str>,
}

/// An unlocked account.
#[derive(Debug)]
pub struct UnlockedAccount {
    version: AccountVersion,
    user_key: SymmetricKey,
    private_key: Result<RsaPrivateKey, CryptoError>,
    /// V2 only, and only once both signed objects verified under it.
    signatures: Option<VerifiedSignatures>,
}

/// What a V2 unlock verified.
#[derive(Debug)]
struct VerifiedSignatures {
    verifying_key: VerifyingKey,
    public_key: VerifiedPublicKey,
    security_state: SecurityState,
}

impl UnlockedAccount {
    /// The account version.
    #[must_use]
    pub fn version(&self) -> AccountVersion {
        self.version
    }

    /// The user key: owner key of personal items and folders.
    #[must_use]
    pub fn user_key(&self) -> &SymmetricKey {
        &self.user_key
    }

    /// The RSA private key, needed for organization keys.
    ///
    /// A V1 account unlocks even when its private key is missing or does not decrypt, as
    /// the official clients do; organization items are then unavailable and this returns
    /// the reason.
    ///
    /// # Errors
    /// Why the private key is unavailable.
    pub fn private_key(&self) -> Result<&RsaPrivateKey, CryptoError> {
        self.private_key.as_ref().map_err(Clone::clone)
    }

    /// The verifying half of the account's signing key; `None` on a V1 account.
    #[must_use]
    pub fn verifying_key(&self) -> Option<&VerifyingKey> {
        self.signatures.as_ref().map(|signatures| &signatures.verifying_key)
    }

    /// The account's public key, verified under its signing key and checked against its
    /// private key; `None` on a V1 account.
    #[must_use]
    pub fn public_key(&self) -> Option<&VerifiedPublicKey> {
        self.signatures.as_ref().map(|signatures| &signatures.public_key)
    }

    /// The verified security state; `None` on a V1 account.
    #[must_use]
    pub fn security_state(&self) -> Option<SecurityState> {
        self.signatures.as_ref().map(|signatures| signatures.security_state)
    }
}

/// The keys of an unlocked account, sealed in memory between two uses: the user key, the
/// private key and the organization keys, each a [`SealedValue`] of a [`SealingSession`]
/// this value owns. What is not secret (the version, the verified security state) stays
/// as it is.
///
/// Each use opens the one key it needs into a value the caller drops right after: nothing
/// stays open between two requests. Dropping this ends the session, so a sealed copy of a
/// key left anywhere opens nothing.
pub struct SealedAccountKeys {
    session: SealingSession,
    version: AccountVersion,
    user_key: SealedValue,
    /// A V1 account unlocks without its private key: see [`UnlockedAccount::private_key`].
    private_key: Result<SealedValue, CryptoError>,
    signatures: Option<VerifiedSignatures>,
    /// By organization id.
    organization_keys: HashMap<String, SealedValue>,
}

impl fmt::Debug for SealedAccountKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedAccountKeys")
            .field("session", &self.session)
            .field("version", &self.version)
            .field("organizations", &self.organization_keys.len())
            .finish_non_exhaustive()
    }
}

impl From<SealError> for CryptoError {
    fn from(error: SealError) -> Self {
        Self::Sealing(error)
    }
}

impl SealedAccountKeys {
    /// Seals the keys of `account` and `organization_keys` under a new session, and drops
    /// the plain ones.
    ///
    /// # Errors
    /// The [`SealError`] when no session starts or a key does not seal.
    pub fn seal(
        account: UnlockedAccount,
        organization_keys: HashMap<String, SymmetricKey>,
    ) -> Result<Self, SealError> {
        let session = SealingSession::start()?;
        // Every key in one call, so the backend takes the session key out once for them:
        // the user key, the private key when there is one, then the organization keys.
        let user_key = account.user_key.to_bytes();
        let organization_keys: Vec<(String, Zeroizing<Vec<u8>>)> =
            organization_keys.into_iter().map(|(id, key)| (id, key.to_bytes())).collect();
        let mut plaintexts: Vec<&[u8]> = vec![&user_key];
        plaintexts.extend(account.private_key.as_ref().ok().map(RsaPrivateKey::pkcs8_der));
        plaintexts.extend(organization_keys.iter().map(|(_, key)| key.as_slice()));
        let count = plaintexts.len();
        let mut sealed = session.seal_all(&plaintexts)?.into_iter();
        drop(plaintexts);
        // `seal_all` returns one value for each it is given; this names a backend that did not.
        let missing = || SealError::Backend {
            backend: session.backend(),
            step: "seal the account's keys",
            detail: format!("fewer sealed values than the {count} keys"),
        };
        let user_key = sealed.next().ok_or_else(missing)?;
        let private_key = match account.private_key {
            Ok(_) => Ok(sealed.next().ok_or_else(missing)?),
            Err(error) => Err(error),
        };
        let organization_keys = organization_keys
            .into_iter()
            .map(|(id, _)| Ok((id, sealed.next().ok_or_else(missing)?)))
            .collect::<Result<_, SealError>>()?;
        Ok(Self {
            session,
            version: account.version,
            user_key,
            private_key,
            signatures: account.signatures,
            organization_keys,
        })
    }

    /// The account version.
    #[must_use]
    pub fn version(&self) -> AccountVersion {
        self.version
    }

    /// The verified security state; `None` on a V1 account.
    #[must_use]
    pub fn security_state(&self) -> Option<SecurityState> {
        self.signatures.as_ref().map(|signatures| signatures.security_state)
    }

    /// How many organization keys opened at unlock.
    #[must_use]
    pub fn organization_count(&self) -> usize {
        self.organization_keys.len()
    }

    /// The user key, opened for one use.
    ///
    /// # Errors
    /// [`CryptoError::Sealing`] when it does not open.
    pub fn user_key(&self) -> Result<SymmetricKey, CryptoError> {
        SymmetricKey::from_bytes(self.user_key.unseal()?.expose())
    }

    /// The RSA private key, opened for one use.
    ///
    /// # Errors
    /// Why a V1 account has none, as [`UnlockedAccount::private_key`]; [`CryptoError::Sealing`]
    /// when it does not open.
    pub fn private_key(&self) -> Result<RsaPrivateKey, CryptoError> {
        let sealed = self.private_key.as_ref().map_err(Clone::clone)?;
        RsaPrivateKey::from_pkcs8_der(sealed.unseal()?)
    }

    /// The owner key of an item, opened for one use: the key of organization
    /// `organization_id`, or the user key for a personal item.
    ///
    /// # Errors
    /// [`CryptoError::WrongKey`] for an organization whose key did not open at unlock;
    /// [`CryptoError::Sealing`] when the key does not open.
    pub fn owner_key(&self, organization_id: Option<&str>) -> Result<SymmetricKey, CryptoError> {
        let Some(id) = organization_id else { return self.user_key() };
        let sealed = self.organization_keys.get(id).ok_or_else(|| {
            CryptoError::wrong_key(
                "organization item",
                format!("the key of organization {id}"),
                "no key for it",
            )
        })?;
        SymmetricKey::from_bytes(sealed.unseal()?.expose())
    }

    /// Seals `secret` under the same session as the keys, so it opens exactly as long as
    /// they do: for a secret the account's unlock gives access to, such as the private
    /// key of an SSH key item that the agent keeps.
    ///
    /// # Errors
    /// The session's [`SealError`].
    pub fn seal_secret(&self, secret: &[u8]) -> Result<SealedValue, SealError> {
        self.session.seal(secret)
    }

    /// The backend that holds the session's key.
    #[must_use]
    pub fn sealing_backend(&self) -> &'static str {
        self.session.backend()
    }
}

/// Derives the master key, decrypts the user key and the private key.
///
/// # Errors
/// [`CryptoError::WrongPassword`] when the password (or salt, or KDF) is wrong;
/// [`CryptoError::InvalidKdf`], [`CryptoError::Malformed`],
/// [`CryptoError::InconsistentAccount`] or [`CryptoError::WrongKey`] for bad server data.
pub fn unlock_with_master_password(
    password: &str,
    unlock: &MasterPasswordUnlock<'_>,
    keys: &WrappedAccountKeys<'_>,
) -> Result<UnlockedAccount, CryptoError> {
    let master_key = MasterKey::derive(password, unlock.salt, &unlock.kdf)?;
    let user_key = decrypt_user_key(&master_key, unlock.master_key_wrapped_user_key)?;
    unlock_with_user_key(user_key, keys)
}

/// Decrypts the master-key-wrapped user key: type 2 under the stretched master key, or the
/// legacy type 0 under the master key itself.
///
/// # Errors
/// [`CryptoError::WrongPassword`] when the MAC fails (type 2) or the plaintext is not a key
/// (type 0, which has no MAC). Other errors mean the server data is malformed.
pub fn decrypt_user_key(
    master_key: &MasterKey,
    wrapped_user_key: &str,
) -> Result<SymmetricKey, CryptoError> {
    let wrapped: EncString = wrapped_user_key.parse()?;
    match &wrapped {
        EncString::AesCbc256HmacSha256 { .. } => {
            let stretched = master_key.stretch();
            let (_, plaintext) = wrapped.decrypt_raw(&stretched).map_err(|error| match error {
                CryptoError::Unauthentic { .. } => CryptoError::WrongPassword,
                other => other,
            })?;
            SymmetricKey::from_bytes(&plaintext)
        }
        EncString::AesCbc256 { .. } => {
            // No MAC: a wrong key shows up as bad padding or a plaintext of the wrong size.
            let plaintext = wrapped
                .decrypt_type0(master_key.expose())
                .map_err(|_| CryptoError::WrongPassword)?;
            if plaintext.len() != 64 {
                return Err(CryptoError::WrongPassword);
            }
            SymmetricKey::from_bytes(&plaintext)
        }
        other => Err(CryptoError::unsupported(
            "master-key-wrapped user key",
            "a type 2 or legacy type 0 EncString",
            format!("type {}", other.type_number()),
        )),
    }
}

/// Finishes an unlock from a decrypted user key: decides the account version, checks that
/// the fields agree with it, and decrypts the private key.
///
/// # Errors
/// [`CryptoError::InconsistentAccount`] when fields contradict the version,
/// [`CryptoError::WrongKey`] when the user key does not match the version, and decryption
/// errors of the V2 private key (a V1 private key failure is kept in the result instead).
pub fn unlock_with_user_key(
    user_key: SymmetricKey,
    keys: &WrappedAccountKeys<'_>,
) -> Result<UnlockedAccount, CryptoError> {
    let wrapped_private_key = keys.wrapped_private_key.map(str::parse::<EncString>).transpose()?;
    let version = match wrapped_private_key {
        Some(EncString::CoseEncrypt0 { .. }) => AccountVersion::V2,
        _ => AccountVersion::V1,
    };

    match version {
        AccountVersion::V1 => {
            for (field, value) in [
                ("signatureKeyPair.wrappedSigningKey", keys.wrapped_signing_key),
                ("securityState", keys.security_state),
            ] {
                if value.is_some() {
                    return Err(CryptoError::InconsistentAccount {
                        what: field,
                        expected: "null on a V1 account (type 2 private key)",
                        received: "a value".to_owned(),
                    });
                }
            }
            user_key.require("V1 user key", SymmetricAlgorithm::Aes256CbcHmac)?;
            let private_key = match &wrapped_private_key {
                Some(wrapped) => decrypt_private_key(&user_key, wrapped, None),
                None => Err(CryptoError::InconsistentAccount {
                    what: "wrappedPrivateKey",
                    expected: "a wrapped private key",
                    received: "null".to_owned(),
                }),
            };
            Ok(UnlockedAccount { version, user_key, private_key, signatures: None })
        }
        AccountVersion::V2 => {
            let missing = |field| CryptoError::InconsistentAccount {
                what: field,
                expected: "a value on a V2 account (type 7 private key)",
                received: "null".to_owned(),
            };
            let wrapped_signing_key = keys
                .wrapped_signing_key
                .ok_or_else(|| missing("signatureKeyPair.wrappedSigningKey"))?;
            let signed_public_key = keys
                .signed_public_key
                .ok_or_else(|| missing("publicKeyEncryptionKeyPair.signedPublicKey"))?;
            let security_state =
                keys.security_state.ok_or_else(|| missing("securityState.securityState"))?;
            user_key.require("V2 user key", SymmetricAlgorithm::XAes256Gcm)?;
            let Some(wrapped) = &wrapped_private_key else {
                return Err(CryptoError::malformed(
                    "wrappedPrivateKey",
                    "a type 7 EncString",
                    "nothing",
                ));
            };
            // Parsed before any key is opened, so a swapped or truncated field is named
            // as such.
            let signed_public_key = SignedPublicKey::parse(signed_public_key)?;
            let security_state = SignedSecurityState::parse(security_state)?;
            let private_key =
                decrypt_private_key(&user_key, wrapped, Some(ContentFormat::Pkcs8PrivateKey))?;
            let signatures = verify_signatures(
                &user_key,
                &private_key,
                wrapped_signing_key,
                &signed_public_key,
                &security_state,
            )?;
            Ok(UnlockedAccount {
                version,
                user_key,
                private_key: Ok(private_key),
                signatures: Some(signatures),
            })
        }
    }
}

/// Opens the signing key and verifies both signed objects under it. The public-key claim
/// must also name the public half of `private_key`: a claim the account signed over some
/// other key would otherwise pass for its own.
fn verify_signatures(
    user_key: &SymmetricKey,
    private_key: &RsaPrivateKey,
    wrapped_signing_key: &str,
    signed_public_key: &SignedPublicKey,
    signed_security_state: &SignedSecurityState,
) -> Result<VerifiedSignatures, CryptoError> {
    let verifying_key = VerifyingKey::from_wrapped_signing_key(user_key, wrapped_signing_key)?;
    let public_key = signed_public_key.verify(&verifying_key)?;
    if !private_key.has_public_key(public_key.spki_der())? {
        return Err(CryptoError::InconsistentAccount {
            what: "signedPublicKey",
            expected: "a claim on the public half of the account's private key",
            received: "a claim on another public key".to_owned(),
        });
    }
    let security_state = signed_security_state.verify(&verifying_key)?;
    Ok(VerifiedSignatures { verifying_key, public_key, security_state })
}

fn decrypt_private_key(
    user_key: &SymmetricKey,
    wrapped: &EncString,
    expected_format: Option<ContentFormat>,
) -> Result<RsaPrivateKey, CryptoError> {
    let (format, plaintext) = wrapped.decrypt_raw(user_key)?;
    if format != expected_format {
        return Err(CryptoError::malformed(
            "wrapped private key content type",
            "284 (PKCS#8) for type 7, none for type 2",
            format!("{format:?}"),
        ));
    }
    RsaPrivateKey::from_pkcs8_der(into_secret(plaintext))
}

/// Decrypts an organization key (`profile.organizations[].key`, RSA types 3 to 6) with the
/// account's private key. `rng` blinds the RSA operation.
///
/// # Errors
/// [`CryptoError::Unauthentic`] when OAEP decoding fails, [`CryptoError::Malformed`] when
/// the plaintext is not a key.
pub fn decrypt_organization_key(
    private_key: &RsaPrivateKey,
    wrapped_organization_key: &str,
    rng: &mut impl CryptoRng,
) -> Result<SymmetricKey, CryptoError> {
    let wrapped: EncString = wrapped_organization_key.parse()?;
    let plaintext = private_key.decrypt(&wrapped, rng)?;
    SymmetricKey::from_bytes(plaintext.expose())
}

#[cfg(test)]
mod tests;
