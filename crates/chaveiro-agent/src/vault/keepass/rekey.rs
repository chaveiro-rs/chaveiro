// SPDX-License-Identifier: GPL-3.0-or-later

//! A change of the database's master key: its password, its key file or both.
//!
//! The change is a save, as a write is (see `write`), with two differences. Nothing in the
//! entries changes, so a file another program saved since the unlock is not merged into:
//! it is saved as it is, under the new key, which keeps what that program did. And the copy
//! is opened again with the *new* key before it takes the database's place, so a save the
//! new key does not open never replaces one the old key does.
//!
//! Once the file is in place the account holds the new key and the new key file, and
//! quick unlock is turned off: its envelope sealed the old key, which opens nothing now.
//! The configuration still names the old key file until the user edits it; the account
//! uses the new one until the agent restarts.

use std::path::PathBuf;
use std::sync::Arc;

use chaveiro_kdbx::{CompositeKey, Editor, Header, ParseLimits};
use chaveiro_platform::safe_replace::ReplaceSteps;
use sha2::{Digest, Sha256};

use super::backup::{Backups, When};
use super::write::{
    Landed, OnDisk, SavePlace, back_up, fill_random, newer_file_failure, nothing_written,
    read_on_disk, unix_seconds,
};
use super::{
    FileRead, KeePassAccount, KeePassLocation, ReadForWrite, candidate_keys, check_key_file_for,
    in_database, read_key_file, read_only_reason, same_key_bytes, transform_limits,
};
use crate::diagnostics;
use crate::vault::{
    KeyChangeError, KeyChanged, KeyFileChange, MasterKeyChange, SentWrite, VaultError,
    VaultKeyChanging, WriteError, WriteSend,
};

impl VaultKeyChanging for KeePassAccount {
    fn start_key_change(&mut self, change: &MasterKeyChange<'_>) -> Result<WriteSend, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(master key): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        if let Some(reason) = read_only_reason(&self.location.database) {
            return Err(WriteError::Refused(reason));
        }
        if let Err(reason) = &unlocked.editable {
            return Err(WriteError::Refused(reason.clone()));
        }
        let old_key = unlocked.composite_key().map_err(WriteError::Unavailable)?;
        let kept_password = current_password(&self.location, &old_key, change)?;
        let password = match change.new_password {
            Some("") => {
                return Err(WriteError::Refused(
                    "(new master password): expected at least one character | received: an \
                     empty password"
                        .to_owned(),
                ));
            }
            Some(new) => Some(new),
            None => kept_password,
        };
        let key_file: Option<PathBuf> = match change.key_file {
            KeyFileChange::Keep => self.location.key_file.clone(),
            KeyFileChange::Remove => None,
            KeyFileChange::Use(path) => {
                check_key_file_for(path, &self.location.database).map_err(|reason| {
                    WriteError::Refused(format!("{reason}; nothing was written"))
                })?;
                Some(path.to_path_buf())
            }
        };
        let key_file_bytes =
            key_file.as_deref().map(read_key_file).transpose().map_err(key_file_failure)?;
        if password.is_none() && key_file_bytes.is_none() {
            return Err(WriteError::Refused(
                "(new master key): expected a password, a key file or both | received: neither; \
                 a database that needs nothing to open is open to anyone who reads it"
                    .to_owned(),
            ));
        }
        let new_key =
            CompositeKey::new(password, key_file_bytes.as_ref().map(|bytes| bytes.as_slice()))
                .map_err(|error| WriteError::Refused(error.to_string()))?;
        // The key only: the file is opened in the job, as a write opens it.
        let source = unlocked.for_write().map_err(WriteError::Unavailable)?;
        let job = KeyChangeJob {
            generation: self.generation,
            location: self.location.clone(),
            new_location: KeePassLocation { key_file, ..self.location.clone() },
            old_key,
            new_key,
            password_in_new_key: password.is_some_and(|password| !password.is_empty()),
            source,
            read: unlocked.file,
            steps: Arc::clone(&self.replace_steps),
            backups: self.backups.clone(),
        };
        Ok(Box::new(move || SentWrite::new(job.send())))
    }

    fn finish_key_change(&mut self, sent: SentWrite) -> Result<KeyChanged, KeyChangeError> {
        let Some(SentKeyChange {
            generation,
            new_location,
            new_key,
            password_in_new_key,
            landed,
            file_unchanged,
        }) = sent.into_inner::<SentKeyChange>()
        else {
            return Err(KeyChangeError {
                error: WriteError::Unavailable(
                    "(master key change result): expected what this database's own change \
                     sent | received: something else"
                        .to_owned(),
                ),
                nothing_written: false,
            });
        };
        let Landed { opened, .. } =
            landed.map_err(|error| KeyChangeError { error, nothing_written: file_unchanged })?;
        // From here the file holds the new key, whatever happened to the account meanwhile:
        // the next unlock and quick unlock have to know.
        self.location = new_location;
        if self.quick_unlock.is_some() {
            let _ = self.drop_quick_unlock("the master key of the database changed");
        }
        let current = generation == self.generation && self.unlocked.is_some();
        // Whatever unlock or quick unlock was on its way started from the old key.
        self.generation += 1;
        // A key that did not seal leaves the account with the old one, which opens the file
        // no more: locked, as below, and the log says why.
        let taken = match opened {
            Some(opened) if current => match self.take(opened, new_key) {
                Ok(_) => true,
                Err(reason) => {
                    diagnostics::warning(format_args!(
                        "vault {}: (database under its new master key): expected it sealed \
                         as read | received: {reason}; locked",
                        self.name
                    ));
                    false
                }
            },
            _ => false,
        };
        let locked = if taken {
            self.password_in_key = password_in_new_key;
            false
        } else {
            // Another program saved right after, or the vault locked or unlocked again: what
            // the account holds is not the file, and the old key opens it no more.
            self.unlocked = None;
            true
        };
        Ok(KeyChanged {
            key_file: self.location.key_file.clone(),
            key_file_changed: self.location.key_file != self.configured_key_file,
            locked,
            old_copies: self.backups.as_ref().map(|backups| backups.directory().to_path_buf()),
        })
    }
}

/// The password the key the vault is unlocked with was made of, proved by `change`'s
/// current password: `None` when that key has none (a key file alone).
///
/// # Errors
/// [`WriteError::Refused`] when the password does not make the key the vault holds.
fn current_password<'a>(
    location: &KeePassLocation,
    held: &CompositeKey,
    change: &MasterKeyChange<'a>,
) -> Result<Option<&'a str>, WriteError> {
    let candidates = candidate_keys(location, change.current_password).map_err(key_file_failure)?;
    // Compared in full whatever differs first: the digest is the key.
    let matched = candidates
        .iter()
        .position(|candidate| same_key_bytes(candidate.expose_digest(), held.expose_digest()));
    match matched {
        // An empty password with a key file is tried as none at all first.
        Some(0) if candidates.len() > 1 => Ok(None),
        Some(_) => Ok(Some(change.current_password)),
        None => Err(WriteError::Refused(
            "(master password): expected the one the vault is unlocked with | received: \
             another; nothing was written"
                .to_owned(),
        )),
    }
}

fn key_file_failure(error: VaultError) -> WriteError {
    match error {
        VaultError::Unavailable(reason) => {
            WriteError::Refused(format!("{reason}; nothing was written"))
        }
        VaultError::WrongPassword => WriteError::Refused(error.to_string()),
    }
}

/// What the account sends to the thread that saves under the new key.
struct KeyChangeJob {
    generation: u64,
    location: KeePassLocation,
    /// `location` with the key file the new key takes.
    new_location: KeePassLocation,
    old_key: CompositeKey,
    new_key: CompositeKey,
    password_in_new_key: bool,
    /// The database as the account read it, still to open.
    source: ReadForWrite,
    read: FileRead,
    steps: Arc<dyn ReplaceSteps + Send + Sync>,
    backups: Option<Arc<Backups>>,
}

/// What the save brings back for [`VaultKeyChanging::finish_key_change`].
struct SentKeyChange {
    generation: u64,
    new_location: KeePassLocation,
    new_key: CompositeKey,
    password_in_new_key: bool,
    landed: Result<Landed, WriteError>,
    /// After a failure, the database file read again is the one the save started from.
    file_unchanged: bool,
}

impl KeyChangeJob {
    fn send(self) -> SentKeyChange {
        let digest_of = |path: &std::path::Path| {
            std::fs::read(path).ok().map(|bytes| <[u8; 32]>::from(Sha256::digest(&bytes)))
        };
        let before = digest_of(&self.location.database);
        let landed = self.save();
        // A failed replacement can still have put the new file in place (a rename that
        // reports an error after it happened): only the bytes on disk prove it did not.
        let file_unchanged =
            landed.is_err() && before.is_some() && digest_of(&self.location.database) == before;
        SentKeyChange {
            file_unchanged,
            generation: self.generation,
            new_location: self.new_location,
            new_key: self.new_key,
            password_in_new_key: self.password_in_new_key,
            landed,
        }
    }

    fn save(&self) -> Result<Landed, WriteError> {
        let database = &self.location.database;
        let OnDisk { path, bytes, stamp } = read_on_disk(database)?;
        let mut editor = if <[u8; 32]>::from(Sha256::digest(&bytes)) == self.read.digest {
            self.source.open().map_err(nothing_written)?
        } else {
            // Another program saved since the unlock: its file is the one that gets the new
            // key, so what it did stays.
            let unreadable = |error| newer_file_failure(database, &error);
            let header = Header::parse(&bytes).map_err(unreadable)?;
            let transformed =
                header.transform(&self.old_key, &transform_limits()).map_err(unreadable)?;
            Editor::open(&bytes, &header, &transformed, &ParseLimits::default())
                .map_err(unreadable)?
        };
        let saved = editor
            .save_with_new_key(&self.new_key, unix_seconds(), &transform_limits(), &mut fill_random)
            .map_err(|error| {
                WriteError::Unavailable(format!(
                    "{}; nothing was written",
                    in_database(database, &error)
                ))
            })?;
        back_up(self.backups.as_deref(), &bytes, When::Always)?;
        let place = SavePlace { location: &self.location, path: &path, stamp };
        place.put_in_place(&editor, saved, self.steps.as_ref())
    }
}
