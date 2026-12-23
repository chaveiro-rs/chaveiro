// SPDX-License-Identifier: GPL-3.0-or-later

//! A KeePass (KDBX 3.1, 4.0 and 4.1) database reader and editor, with no I/O.
//!
//! The caller hands over the bytes of a file and gets groups, entries and attachments back,
//! or changes the database and gets the bytes of the new file. Nothing here touches the file
//! system, the network, the clock or a random source: the caller passes the time and the
//! random bytes in. Opening is three steps, so the caller decides what runs and when:
//!
//! 1. [`Header::parse`] reads the outer header. It derives nothing, so it is cheap and safe
//!    on any input. It tells the caller the version, ciphers and the [`Kdf`] parameters.
//! 2. [`Header::transform`] runs the key derivation function on a [`CompositeKey`] (a
//!    password, a key file or both). It is the only slow step, and it refuses parameters
//!    above the [`TransformLimits`] the caller passes (and above [`TransformLimits::HARD`]
//!    whatever the caller passes) before it spends any time.
//! 3. [`Database::open`] verifies the header, checks the key, decrypts and reads. A wrong
//!    key is [`KdbxError::WrongKey`], told apart from a damaged file.
//!
//! ```no_run
//! use chaveiro_kdbx::{CompositeKey, Database, Header, TransformLimits};
//!
//! # fn demo(bytes: &[u8]) -> Result<(), chaveiro_kdbx::KdbxError> {
//! let header = Header::parse(bytes)?;
//! let composite = CompositeKey::new(Some("correct horse"), None)?;
//! let transformed = header.transform(&composite, &TransformLimits::default())?;
//! let database = Database::open(bytes, &header, &transformed)?;
//! for entry in database.entries().iter().filter(|entry| !entry.in_recycle_bin) {
//!     println!("{:?}", entry.title());
//! }
//! # Ok(()) }
//! ```
//!
//! # Keys
//!
//! A [`CompositeKey`] is the SHA-256 of the password's SHA-256, followed by the 32-byte key
//! of the key file if there is one. Key files are read as KeePassXC reads them
//! (`FileKey::load`): XML version 1 (base64 `Data`) and version 2 (hex `Data` with a `Hash`
//! attribute that is checked); otherwise exactly 32 bytes are the key, exactly 64 hex
//! characters are the key in hex, and anything else is hashed with SHA-256. An XML key
//! must be 32 bytes; this crate refuses other sizes where KeePassXC pads or truncates.
//! [`new_key_file`] writes a version 2 key file for a new random key. Challenge-response
//! keys are not supported.
//!
//! KeePass clients draw a new master seed on every save, and KeePassXC a new KDF seed too,
//! so a [`TransformedKey`] only opens the exact file it was derived for. A caller that must
//! reopen a file another program may have saved keeps the [`CompositeKey`] (see
//! [`CompositeKey::expose_digest`] and [`CompositeKey::copied_from_digest`]) and transforms
//! again.
//!
//! # Limits
//!
//! Every size read from the file is checked against a cap before anything is allocated or
//! computed from it. [`ParseLimits`] holds the parsing caps (file, decrypted payload,
//! block, inflated size, XML depth and element count, groups, entries, fields, binaries),
//! [`TransformLimits`] the key derivation caps (AES-KDF rounds, Argon2 memory, passes and
//! lanes). Both have a hard ceiling that no caller value can raise. Exceeding one is
//! [`KdbxError::LimitExceeded`].
//!
//! # Secrets
//!
//! Passwords, keys, decrypted values and attachments live in [`zeroize::Zeroizing`]
//! buffers or types that wipe on drop, and none of them prints in `Debug`. Errors name
//! what was wrong and the shape expected, never a secret.
//!
//! # `KeeAgent` settings
//!
//! [`Entry::keeagent_settings`] parses the `KeeAgent.settings` attachment that the KeeAgent
//! plugin and KeePassXC keep with an SSH key: whether the key may be used, and whether it
//! is an attachment of the entry or a file. See [`KeeAgentSettings`].
//!
//! # Editing
//!
//! An [`Editor`] reads the whole document, keeps every element and attribute it does not
//! understand (custom data, icons, deleted objects, plugin settings, history), and applies
//! a [`Change`]: adding, editing, removing or restoring an entry. [`Editor::save`] writes it
//! as a new file with a new master seed, IV, KDF seed and inner stream key, the same KDF cost
//! and ciphers, and an attachment pool that is garbage-collected and deduplicated. A file is
//! written in the version it was read: a KDBX 3.1 file stays KDBX 3.1, attachments in
//! `Meta/Binaries` and the header hash in `Meta`, and a change that needs KDBX 4 is refused
//! ([`Editor::needs_kdbx4`]). Attachments stored inside an entry move to the pool. Comments
//! in the XML are dropped.
//!
//! [`Editor::apply_over`] applies a change made on one version of a file to a newer version
//! another program saved, and refuses when the two touched the same field of an entry.
//!
//! # Test support
//!
//! The `test-support` feature exposes the `test_support` module, a KDBX writer for building files
//! with arbitrary parameters in tests. It is not for production use.

#![forbid(unsafe_code)]

mod blocks;
mod bytes;
mod crypto;
mod database;
mod document;
mod editor;
mod error;
mod gzip;
mod header;
mod kdf;
mod keeagent;
mod key;
mod keyfile;
mod limits;
mod model;
mod save;
mod time;
mod tree;
mod variant;
mod wiped;
mod xml;

#[cfg(test)]
mod mutation_tests;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use editor::{
    Applied, Change, Context, DatabaseSettings, Difference, EarlierVersion, EditError, Editor,
    EntryEdit, EntrySettings, GroupEdit, GroupSummary, HistoryDifferences, NewAttachment,
    NewDatabase, NewEntry, NewField, NewGroup, SettingsEdit,
};
pub use error::KdbxError;
pub use header::{Cipher, Compression, Header, Version};
pub use kdf::{Argon2Variant, Kdf, TransformLimits};
pub use keeagent::{KeeAgentLocation, KeeAgentSettings};
pub use key::{CompositeKey, TransformedKey};
pub use keyfile::new_key_file;
pub use limits::ParseLimits;
pub use model::{
    Attachment, Database, Entry, Field, Group, KEEAGENT_SETTINGS_ATTACHMENT, SecretBytes,
    SecretString, Times, Uuid,
};
pub use save::Saved;
