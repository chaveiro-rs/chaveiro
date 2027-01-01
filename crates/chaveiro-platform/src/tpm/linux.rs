// SPDX-License-Identifier: GPL-3.0-or-later

//! The TPM of a Linux machine, through its kernel resource manager (`/dev/tpmrm0`).
//!
//! The commands are sent by this crate itself ([`commands`]) and not through `libtss2`: a
//! signing key and a sealed secret need eight of them, and writing those against the specification keeps a C
//! library and its build-time dependencies out of the agent, which holds the user's keys.
//! `docs/security.md` has the comparison.
//!
//! A key is made by `TPM2_Create` under a storage key (an ECC P-256 primary key the TPM
//! derives from its owner seed, so that it is the same each time and exists on no other TPM),
//! and comes back as two structures: the public area and the private part encrypted under
//! the storage key. A file keeps them ([`blob`]). A signature loads the key into the TPM,
//! signs, and flushes it again, so nothing stays in the TPM between requests and the
//! kernel's resource manager has nothing to swap for this program.
//!
//! A key with a PIN uses it as the key's authorization value: the SHA-256 of the PIN text,
//! so that any length of PIN fits the TPM's limit, which the TPM compares with an HMAC proof
//! in a salted session and never reads from the bus (see [`session`]).

use std::path::Path;
use std::sync::{Mutex, PoisonError};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use self::blob::{KeyDirectory, KeyFile};
use self::commands::{
    CommandError, Commands, LoadedKey, PublicArea, StorageKey, object_attributes,
};
pub use self::transport::{DEVICE_PATH, DeviceTransport, TpmTransport};
use super::{
    ECDSA_P256, MISSING_FIXED_PARENT, MISSING_FIXED_TPM, MISSING_SENSITIVE_DATA_ORIGIN,
    P256_SIGNATURE_LENGTH, TpmFailure, TpmKeyDescription, TpmKeyStore, TpmSealer,
    failure_from_tpm_rc,
};

mod blob;
mod commands;
mod session;
mod transport;
mod wire;

#[cfg(test)]
mod tests;

/// The directory under the agent's state directory that holds the key files.
const KEY_DIRECTORY_NAME: &str = "tpm-keys";

/// The TPM of this machine, and the directory of the keys it wrapped.
pub struct SystemTpm {
    /// One command at a time: the answer to each is read before the next is sent.
    transport: Mutex<Box<dyn TpmTransport>>,
    keys: KeyDirectory,
}

impl std::fmt::Debug for SystemTpm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemTpm").field("keys", &self.keys).finish_non_exhaustive()
    }
}

impl SystemTpm {
    /// Opens `/dev/tpmrm0` and keeps the key files in `state_directory/tpm-keys`.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::NoTpm`] naming the device and why it did not open: no TPM 2.0 (or no
    /// driver), or no access (the user is not in the `tss` group).
    pub fn open(state_directory: &Path) -> Result<Self, TpmFailure> {
        let device = DeviceTransport::open(Path::new(DEVICE_PATH))?;
        Ok(Self::with_transport(Box::new(device), state_directory.join(KEY_DIRECTORY_NAME)))
    }

    /// A TPM reached through `transport`, keeping its key files in `key_directory`. For a
    /// software TPM in the tests.
    #[must_use]
    pub fn with_transport(
        transport: Box<dyn TpmTransport>,
        key_directory: std::path::PathBuf,
    ) -> Self {
        Self { transport: Mutex::new(transport), keys: KeyDirectory::new(key_directory) }
    }

    /// Runs `operation` with the storage key made and loaded, and flushes it afterwards.
    ///
    /// `recorded_name` is the Name the key file holds for the storage key. The storage key is
    /// made again on every use, from the TPM's owner seed, and its public point is what the
    /// salted session's secret is derived from: a point that something between this program
    /// and the TPM swapped would let it learn the session key and, with it, the PIN. The Name
    /// is the digest of that public area, so one that is not the recorded one is refused
    /// here, before the session or any secret is sent. `None` is the first creation of a key,
    /// where there is nothing to compare with (trust on first use).
    fn with_storage_key<T>(
        &self,
        recorded_name: Option<&[u8]>,
        operation: impl FnOnce(&mut Commands<'_>, &StorageKey) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        let mut transport = self.transport.lock().unwrap_or_else(PoisonError::into_inner);
        let mut commands = Commands::new(transport.as_mut());
        let storage = commands.create_storage_key()?;
        if recorded_name.is_some_and(|recorded| recorded != storage.key.name.as_slice()) {
            let _ = commands.flush(storage.key.handle);
            return Err(CommandError::Other(TpmFailure::StorageKeyChanged));
        }
        let outcome = operation(&mut commands, &storage);
        let _ = commands.flush(storage.key.handle);
        outcome
    }

    /// Runs `operation` with the key of `file` loaded under the storage key, and flushes it
    /// afterwards. An authorization failure of the command that uses a key with a PIN is a
    /// wrong PIN.
    fn with_loaded_key<T>(
        &self,
        file: &KeyFile,
        operation: impl FnOnce(&mut Commands<'_>, &StorageKey, &LoadedKey) -> Result<T, CommandError>,
    ) -> Result<T, TpmFailure> {
        self.with_storage_key(Some(&file.storage_name), |commands, storage| {
            let loaded = commands.load(storage, &file.wrapped)?;
            let outcome = operation(commands, storage, &loaded);
            let _ = commands.flush(loaded.handle);
            outcome
        })
        .map_err(|error| failure_of(error, file.pin_required))
    }
}

/// What a command's failure means to the caller. `pin_required` says that the command was sent
/// to use a key with a PIN. Only the commands that prove the PIN can find it wrong: the ones
/// before them prove the owner's and the storage key's authorization, which this program
/// takes to be empty.
fn failure_of(error: CommandError, pin_required: bool) -> TpmFailure {
    match error {
        CommandError::Code { call, code } => {
            let proves_the_pin = matches!(call, "TPM2_Sign" | "TPM2_Unseal");
            failure_from_tpm_rc(call, code, pin_required && proves_the_pin)
        }
        CommandError::Other(failure) => failure,
    }
}

/// The authorization value of a key with the PIN `pin`: the SHA-256 of the PIN's bytes, with
/// the trailing zero bytes a TPM ignores dropped. Wiped when dropped.
fn auth_value_of(pin: &str) -> Zeroizing<Vec<u8>> {
    let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(pin.as_bytes()).into());
    Zeroizing::new(session::trimmed_auth(&*digest).to_vec())
}

/// The description of a key from its public area.
fn describe(area: &PublicArea, pin_required: bool) -> Result<TpmKeyDescription, TpmFailure> {
    let algorithm = if area.is_p256() {
        ECDSA_P256.to_owned()
    } else {
        format!("TPM_ALG {:#06x}, curve {:?}", area.algorithm, area.curve)
    };
    let missing = |bit: u32, flag: u32| if area.attributes & bit == 0 { flag } else { 0 };
    let export_policy = missing(object_attributes::FIXED_TPM, MISSING_FIXED_TPM)
        | missing(object_attributes::FIXED_PARENT, MISSING_FIXED_PARENT)
        | missing(object_attributes::SENSITIVE_DATA_ORIGIN, MISSING_SENSITIVE_DATA_ORIGIN);
    let public_point = area.sec1_point().ok_or_else(|| {
        TpmFailure::Malformed(
            "(TPM public key): expected an ECC point of at most 32 bytes per coordinate | received: none"
                .to_owned(),
        )
    })?;
    Ok(TpmKeyDescription { algorithm, export_policy, public_point, pin_required })
}

impl TpmKeyStore for SystemTpm {
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure> {
        // Refused before the TPM is asked: nothing is made for a name that is taken.
        self.keys.ensure_unused(key_name)?;
        let auth = pin.map(auth_value_of);
        let auth_bytes = auth.as_deref().map_or(&[][..], Vec::as_slice);
        let (storage_name, wrapped, area) = self
            .with_storage_key(None, |commands, storage| {
                let (wrapped, area) = commands.create_signing_key(storage, auth_bytes)?;
                Ok((storage.key.name.clone(), wrapped, area))
            })
            .map_err(|error| failure_of(error, false))?;
        let description = describe(&area, pin.is_some())?;
        self.keys
            .write_new(key_name, &KeyFile { storage_name, wrapped, pin_required: pin.is_some() })?;
        Ok(description)
    }

    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure> {
        let file = self.keys.read(key_name)?;
        let area =
            self.with_loaded_key(&file, |commands, _, loaded| commands.read_public(loaded))?;
        describe(&area, file.pin_required)
    }

    fn sign_digest(
        &self,
        key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure> {
        let file = self.keys.read(key_name)?;
        // A key with a PIN is not tried without one: each authorization failure counts
        // toward the TPM's lockout, and a missing PIN is known without asking the TPM.
        let auth = match (file.pin_required, pin) {
            (true, None) => return Err(TpmFailure::PinRequired),
            (true, Some(pin)) => Some(auth_value_of(pin)),
            (false, _) => None,
        };
        let auth_bytes = auth.as_deref().map_or(&[][..], Vec::as_slice);
        let raw = self.with_loaded_key(&file, |commands, storage, loaded| {
            commands.sign(storage, loaded, digest, auth_bytes)
        })?;
        if raw.len() == P256_SIGNATURE_LENGTH {
            Ok(raw)
        } else {
            Err(TpmFailure::Malformed(format!(
                "(TPM signature): expected {P256_SIGNATURE_LENGTH} bytes, r || s | received: {} bytes",
                raw.len()
            )))
        }
    }

    fn delete_key(&self, key_name: &str) -> Result<(), TpmFailure> {
        self.keys.remove(key_name)
    }
}

impl TpmSealer for SystemTpm {
    fn seal(&self, secret: &[u8], pin: &str) -> Result<Vec<u8>, TpmFailure> {
        let auth = auth_value_of(pin);
        let (storage_name, wrapped) = self
            .with_storage_key(None, |commands, storage| {
                let wrapped = commands.create_sealed_data(storage, &auth, secret)?;
                Ok((storage.key.name.clone(), wrapped))
            })
            .map_err(|error| failure_of(error, false))?;
        Ok(KeyFile { storage_name, wrapped, pin_required: true }.to_bytes())
    }

    fn unseal(&self, sealed: &[u8], pin: &str) -> Result<Zeroizing<Vec<u8>>, TpmFailure> {
        let file = KeyFile::parse(sealed).map_err(TpmFailure::Malformed)?;
        let auth = auth_value_of(pin);
        self.with_loaded_key(&file, |commands, storage, loaded| {
            commands.unseal(storage, loaded, &auth)
        })
    }
}
