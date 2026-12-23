// SPDX-License-Identifier: GPL-3.0-or-later

//! A new database file, for `vault-keepass-create`, and the key files that it and a change
//! of master key may need.
//!
//! The database is KDBX 4 with KeePassXC 2.7's settings ([`NewDatabase::new`]): AES-256,
//! Argon2id at 64 MiB, 10 passes and 2 lanes, gzip. It goes through the same replacement a
//! save does: written beside its place, flushed, opened again with the key the save made,
//! and only then renamed into place, after a last look that nothing appeared there
//! meanwhile. A file that is there already is never replaced.
//!
//! A key file that does not exist is made: 32 random bytes in KeePassXC's XML version 2
//! format, private to the user where the system has modes. One that exists is used as it
//! is, as KeePassXC does.

use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

use chaveiro_kdbx::{CompositeKey, Database, Editor, Header, Kdf, NewDatabase, new_key_file};
use chaveiro_platform::file_identity::identity_of;
use chaveiro_platform::safe_replace::{ReplaceSteps, replace_file};
use zeroize::Zeroizing;

use super::write::{add_items, fill_random, random_uuid, unix_seconds};
use super::{accepted_cost, cost_of, read_key_file, transform_limits};
use crate::vault::VaultError;
use crate::vault::transfer::ImportedItem;

/// What `vault-keepass-create` asks for.
#[derive(Debug, Clone, Copy)]
pub struct NewDatabaseFile<'a> {
    /// Where the database goes: an absolute path where nothing is.
    pub path: &'a Path,
    /// The key file it also needs, made when it does not exist.
    pub key_file: Option<&'a Path>,
}

/// What [`create_database`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedDatabase {
    /// The key file was made for the database.
    pub key_file_created: bool,
    /// The key derivation the database is saved with, in words.
    pub key_derivation: String,
}

/// The key derivation of a new database, in the words the dialog and the answer use.
#[must_use]
pub fn new_database_key_derivation() -> String {
    cost_of(Kdf::KEEPASSXC_DEFAULT).map_or_else(|reason| reason, |cost| cost.to_string())
}

/// Why `new` cannot be created, found before anybody is asked for a password: the path is
/// relative or taken, its folder is missing, or the key file there is not one.
///
/// # Errors
/// The reason, in `expected | received` words.
pub fn check_new_database(new: &NewDatabaseFile<'_>) -> Result<(), String> {
    let path = new.path;
    if !path.is_absolute() {
        return Err(format!(
            "(database {}): expected an absolute path | received: a relative one, which the \
             agent would read from its own working directory",
            path.display()
        ));
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(format!(
                "(database {}): expected a path where nothing is | received: an existing \
                 file; chaveiro does not replace a database with an empty one",
                path.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "(database {}): expected a path that can be looked at | received: {error}",
                path.display()
            ));
        }
    }
    let folder = path.parent().filter(|parent| !parent.as_os_str().is_empty());
    if !folder.is_some_and(Path::is_dir) {
        return Err(format!(
            "(database {}): expected an existing folder to create it in | received: none; \
             create the folder first",
            path.display()
        ));
    }
    if let Some(key_file) = new.key_file {
        check_key_file_for(key_file, path)?;
        check_key_file(key_file)?;
    }
    Ok(())
}

/// Why `key_file` cannot be the key file of a database: it is relative, or it exists and
/// is not a file that reads, or it is missing and its folder too.
///
/// # Errors
/// The reason, in `expected | received` words.
pub fn check_key_file(key_file: &Path) -> Result<(), String> {
    if !key_file.is_absolute() {
        return Err(format!(
            "(key file {}): expected an absolute path | received: a relative one",
            key_file.display()
        ));
    }
    match fs::symlink_metadata(key_file) {
        Ok(_) => read_key_file(key_file).map(drop).map_err(|error| error.to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let folder = key_file.parent().filter(|parent| !parent.as_os_str().is_empty());
            if folder.is_some_and(Path::is_dir) {
                Ok(())
            } else {
                Err(format!(
                    "(key file {}): expected an existing folder to make it in | received: none",
                    key_file.display()
                ))
            }
        }
        Err(error) => Err(format!(
            "(key file {}): expected a path that can be looked at | received: {error}",
            key_file.display()
        )),
    }
}

/// The first eight bytes of every KDBX file, 3.1 and 4 alike.
const KDBX_SIGNATURE: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];

/// Why `key_file` cannot be the key file of the database at `database`: it is that
/// database under any name (the same path however spelled, a symbolic or a hard link), or
/// any KeePass database. A database's bytes change with every save, so a key made of them
/// is gone after the first one, and the database with it.
///
/// # Errors
/// The reason, in `expected | received` words.
pub fn check_key_file_for(key_file: &Path, database: &Path) -> Result<(), String> {
    let refuse = |what: &str| {
        Err(format!(
            "(key file {}): expected a file other than a KeePass database | received: {what}; \
             a database's bytes change with every save, and a key made of them would be lost \
             with the next one",
            key_file.display()
        ))
    };
    if key_file == database || where_it_is(key_file) == where_it_is(database) {
        return refuse("the database itself");
    }
    if let (Ok(key), Ok(base)) = (fs::File::open(key_file), fs::File::open(database))
        && let (Ok(key), Ok(base)) = (identity_of(&key), identity_of(&base))
        && key == base
    {
        return refuse("the database under another name");
    }
    let mut head = [0u8; 8];
    let read = fs::File::open(key_file).and_then(|mut file| file.read_exact(&mut head));
    if read.is_ok() && head == KDBX_SIGNATURE {
        return refuse("a KeePass database");
    }
    Ok(())
}

/// `path` with its folder resolved (`..`, links), for comparing two paths of which either
/// may not exist yet. `None` when the folder does not resolve.
fn where_it_is(path: &Path) -> Option<std::path::PathBuf> {
    if let Ok(resolved) = fs::canonicalize(path) {
        return Some(resolved);
    }
    let folder = path.parent().filter(|parent| !parent.as_os_str().is_empty())?;
    Some(fs::canonicalize(folder).ok()?.join(path.file_name()?))
}

/// Makes a key file at `key_file` when there is none: a random key in KeePassXC's format.
/// Returns whether it made one.
///
/// # Errors
/// Why the file could not be made or read; nothing is left behind.
pub fn make_key_file(key_file: &Path, steps: &dyn ReplaceSteps) -> Result<bool, String> {
    if fs::symlink_metadata(key_file).is_ok() {
        read_key_file(key_file).map_err(|error| error.to_string())?;
        return Ok(false);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    fill_random(key.as_mut_slice()).map_err(|error| {
        format!(
            "(key file {}): expected the system's random source to answer | received: {error}",
            key_file.display()
        )
    })?;
    let text = new_key_file(&key);
    replace_file(key_file, text.as_bytes(), steps, &mut |_| nothing_there(key_file))
        .map_err(|error| error.to_string())?;
    Ok(true)
}

/// Refuses when something is at `path`: a file another program made while chaveiro was
/// writing its own beside it.
fn nothing_there(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "({}): expected a path where nothing is | received: a file that appeared \
                 meanwhile; it was left as it is",
                path.display()
            ),
        )),
        Err(error) => Err(error),
    }
}

/// Creates the database `new` under `password` (and its key file), as the module says.
///
/// # Errors
/// Why it was not created, in `expected | received` words. Nothing is left behind: a key
/// file made for it is deleted again.
pub fn create_database(
    new: &NewDatabaseFile<'_>,
    password: &str,
    steps: &dyn ReplaceSteps,
) -> Result<CreatedDatabase, String> {
    create_database_holding(new, password, &[], steps)
}

/// [`create_database`] with `items` in it from the start: an export. The file appears
/// with all of them or not at all.
///
/// # Errors
/// As [`create_database`], and why an item could not be put in.
pub(crate) fn create_database_holding(
    new: &NewDatabaseFile<'_>,
    password: &str,
    items: &[ImportedItem],
    steps: &dyn ReplaceSteps,
) -> Result<CreatedDatabase, String> {
    check_new_database(new)?;
    if password.is_empty() {
        return Err("(new master password): expected at least one character | received: an \
                    empty password"
            .to_owned());
    }
    let key_file_created = match new.key_file {
        Some(key_file) => make_key_file(key_file, steps)?,
        None => false,
    };
    let created = write_new_database(new, password, items, steps);
    if created.is_err()
        && key_file_created
        && let Some(key_file) = new.key_file
    {
        // Made for this database alone, which does not exist.
        let _ = fs::remove_file(key_file);
    }
    created.map(|key_derivation| CreatedDatabase { key_file_created, key_derivation })
}

/// Saves the empty database and puts it in place; returns its key derivation in words.
fn write_new_database(
    new: &NewDatabaseFile<'_>,
    password: &str,
    items: &[ImportedItem],
    steps: &dyn ReplaceSteps,
) -> Result<String, String> {
    let path = new.path;
    let in_file =
        |error: &dyn std::fmt::Display| format!("{error}; in the database {}", path.display());
    let key_file = new
        .key_file
        .map(read_key_file)
        .transpose()
        .map_err(|error: VaultError| error.to_string())?;
    let key = CompositeKey::new(Some(password), key_file.as_ref().map(|bytes| bytes.as_slice()))
        .map_err(|error| in_file(&error))?;
    let name = path
        .file_stem()
        .map_or_else(|| "Passwords".to_owned(), |stem| stem.to_string_lossy().into_owned());
    let root_group = random_uuid().map_err(|error| error.to_string())?;
    let settings = NewDatabase::new(name, root_group);
    let limits = transform_limits();
    let mut editor =
        Editor::create(&settings, unix_seconds(), &limits).map_err(|error| in_file(&error))?;
    add_items(&mut editor, items).map_err(|error| in_file(&error))?;
    let saved = editor.save(&key, &limits, &mut fill_random).map_err(|error| in_file(&error))?;
    let mut key_derivation = String::new();
    replace_file(path, &saved.bytes, steps, &mut |copy| {
        // The copy as the disk holds it opens with the key the save made, or it does not
        // take the path.
        let read_back = fs::read(copy)?;
        let header = Header::parse(&read_back).map_err(io::Error::other)?;
        let cost = accepted_cost(&header, false).map_err(io::Error::other)?;
        Database::open(&read_back, &header, &saved.transformed)
            .map_err(|error| io::Error::other(format!("(saved copy): {error}")))?;
        key_derivation = cost.to_string();
        nothing_there(path)
    })
    .map_err(|error| error.to_string())?;
    Ok(key_derivation)
}
