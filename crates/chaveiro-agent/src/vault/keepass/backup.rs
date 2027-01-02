// SPDX-License-Identifier: GPL-3.0-or-later

//! Copies of a KeePass database from before chaveiro changed it.
//!
//! A save keeps an edited entry's earlier version in the file and is checked before it is put
//! in place, but nothing in the file undoes a merge the user regrets, a removed folder or a
//! forgotten new master password. So the first save after an unlock, one a day while the
//! vault stays unlocked, and every change of the master key first copy the file as it is on
//! disk, byte for byte: still encrypted, under the key it had then.
//!
//! The copies of one database are in a directory of their own under the state directory, not
//! beside the database, which may be in a synchronised folder. Their names are the time they
//! were made, so the oldest sort first and are the ones dropped above the number to keep.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use chaveiro_core::timestamp::rfc3339_utc;
use chaveiro_platform::safe_replace::{SystemSteps, replace_file};
use sha2::{Digest, Sha256};

use crate::diagnostics;

/// The directory of every database's copies, in the state directory.
const DIRECTORY: &str = "keepass-backups";

/// While a vault stays unlocked, how old the last copy gets before a save makes another.
const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// When a save makes a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum When {
    /// Unless this unlock already made one in the last [`INTERVAL`].
    OncePerUnlock {
        /// The account's count of locks and unlocks, which names the unlock.
        generation: u64,
    },
    /// Always: the file is about to get another master key.
    Always,
}

/// Where the copies of one database go and how many are kept.
#[derive(Debug)]
pub struct Backups {
    directory: PathBuf,
    /// The database's file name without its extension, for the names of the copies.
    stem: String,
    keep: u32,
    /// The unlock that made the last copy, and when.
    last: Mutex<Option<(u64, SystemTime)>>,
}

impl Backups {
    /// The copies of `database` under `state_directory`, `keep` of them; none are made with
    /// `keep` at 0.
    #[must_use]
    pub fn of(database: &Path, state_directory: &Path, keep: u32) -> Self {
        let stem = database
            .file_stem()
            .map_or_else(|| "database".to_owned(), |stem| stem.to_string_lossy().into_owned());
        // Two databases of one name in different folders do not share a directory.
        let digest = Sha256::digest(database.as_os_str().as_encoded_bytes());
        let id: String = digest.iter().take(4).map(|byte| format!("{byte:02x}")).collect();
        Self {
            directory: state_directory.join(DIRECTORY).join(format!("{stem}-{id}")),
            stem,
            keep,
            last: Mutex::new(None),
        }
    }

    /// Where the copies are.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Whether any copy is made.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.keep > 0
    }

    /// Copies `bytes`, the database as a save found it at `now`, when `when` asks for it, and
    /// drops the oldest copies above the number to keep.
    ///
    /// # Errors
    /// The copy could not be written. The save must not go on: the user counts on the copy.
    pub(super) fn before_save(&self, bytes: &[u8], when: When, now: SystemTime) -> io::Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        // Held through the copy: two saves at once would both find that none was made.
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if let (When::OncePerUnlock { generation }, Some((made_by, made_at))) = (when, *last)
            && generation == made_by
            // A clock set back does not hold copies off until it catches up.
            && now.duration_since(made_at).is_ok_and(|age| age < INTERVAL)
        {
            return Ok(());
        }
        fs::create_dir_all(&self.directory)?;
        let copies = self.copies()?;
        let unchanged = copies
            .last()
            .and_then(|newest| fs::read(newest).ok())
            .is_some_and(|newest| newest == bytes);
        if !unchanged {
            let made = self.path_for(now);
            replace_file(&made, bytes, &SystemSteps::new(), &mut |_| Ok(()))?;
            self.drop_oldest(&made);
        }
        if let When::OncePerUnlock { generation } = when {
            *last = Some((generation, now));
        }
        Ok(())
    }

    /// `<stem>.2026-12-22T14-05-09.123Z.kdbx`: a colon cannot be in a file name on Windows.
    fn path_for(&self, now: SystemTime) -> PathBuf {
        let time = rfc3339_utc(now).replace(':', "-");
        self.directory.join(format!("{}.{time}.kdbx", self.stem))
    }

    /// The copies there are, oldest first. Only names this makes count, so a file the user
    /// put there is never dropped.
    fn copies(&self) -> io::Result<Vec<PathBuf>> {
        let mut copies = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();
            let ours = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix(self.stem.as_str())?.strip_prefix('.'))
                .and_then(|rest| rest.strip_suffix(".kdbx"))
                .is_some_and(is_a_copy_time);
            if ours {
                copies.push(path);
            }
        }
        copies.sort();
        Ok(copies)
    }

    /// Deletes the oldest copies above the number to keep, `made` being one to keep whatever
    /// its name says: it sorts first when the clock was set back. It is written by then, so a
    /// failure costs disk space and nothing else.
    fn drop_oldest(&self, made: &Path) {
        let others = match self.copies() {
            Ok(mut copies) => {
                copies.retain(|copy| copy != made);
                copies
            }
            Err(error) => {
                diagnostics::warning(format_args!(
                    "(database backups {}): expected the list of copies | received: {error}",
                    self.directory.display()
                ));
                return;
            }
        };
        let keep = usize::try_from(self.keep).unwrap_or(usize::MAX);
        for old in others.iter().take((others.len() + 1).saturating_sub(keep)) {
            if let Err(error) = fs::remove_file(old) {
                diagnostics::warning(format_args!(
                    "(database backup {}): expected it deleted, {keep} newer ones are kept | \
                     received: {error}",
                    old.display()
                ));
            }
        }
    }
}

/// Whether `text` is a time as [`Backups::path_for`] writes it: `2026-12-22T14-05-09.123Z`.
fn is_a_copy_time(text: &str) -> bool {
    const SHAPE: &[u8] = b"0000-00-00T00-00-00.000Z";
    text.len() == SHAPE.len()
        && text.bytes().zip(SHAPE).all(|(byte, shape)| match shape {
            b'0' => byte.is_ascii_digit(),
            other => byte == *other,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScratchDirectory;

    const DAY: Duration = INTERVAL;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000 + seconds)
    }

    fn contents(backups: &Backups) -> Vec<String> {
        backups
            .copies()
            .unwrap()
            .iter()
            .map(|path| String::from_utf8(fs::read(path).unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn one_copy_is_made_for_an_unlock_and_another_after_a_day() {
        let state = ScratchDirectory::created("keepass-backup-interval");
        let backups = Backups::of(Path::new("/home/ana/work.kdbx"), state.path(), 10);
        let first = When::OncePerUnlock { generation: 1 };
        backups.before_save(b"one", first, at(0)).unwrap();
        backups.before_save(b"two", first, at(60)).unwrap();
        assert_eq!(contents(&backups), ["one"], "(second save of an unlock)");
        backups.before_save(b"three", When::OncePerUnlock { generation: 2 }, at(120)).unwrap();
        assert_eq!(contents(&backups), ["one", "three"], "(first save of the next unlock)");
        let later = at(120) + DAY;
        backups.before_save(b"four", When::OncePerUnlock { generation: 2 }, later).unwrap();
        assert_eq!(contents(&backups), ["one", "three", "four"], "(a day later)");
    }

    #[test]
    fn a_key_change_always_makes_a_copy_and_the_same_bytes_are_kept_once() {
        let state = ScratchDirectory::created("keepass-backup-rekey");
        let backups = Backups::of(Path::new("/home/ana/work.kdbx"), state.path(), 10);
        backups.before_save(b"one", When::OncePerUnlock { generation: 1 }, at(0)).unwrap();
        backups.before_save(b"one", When::Always, at(1)).unwrap();
        assert_eq!(contents(&backups), ["one"], "(the same bytes)");
        backups.before_save(b"two", When::Always, at(2)).unwrap();
        assert_eq!(contents(&backups), ["one", "two"], "(other bytes, same unlock)");
    }

    #[test]
    fn the_oldest_copies_go_and_a_file_of_the_user_stays() {
        let state = ScratchDirectory::created("keepass-backup-keep");
        let backups = Backups::of(Path::new("/home/ana/work.kdbx"), state.path(), 2);
        fs::create_dir_all(backups.directory()).unwrap();
        let mine = backups.directory().join("work.before-the-move.kdbx");
        fs::write(&mine, "mine").unwrap();
        for (second, text) in [(0, "one"), (1, "two"), (2, "three")] {
            backups.before_save(text.as_bytes(), When::Always, at(second)).unwrap();
        }
        assert_eq!(contents(&backups), ["two", "three"]);
        assert!(mine.exists(), "(file the user put there): expected it kept");
    }

    /// Regression: a copy made after the clock was set back has the oldest name, and was
    /// deleted as soon as it was made.
    #[test]
    fn a_copy_made_after_the_clock_was_set_back_is_kept() {
        let state = ScratchDirectory::created("keepass-backup-clock");
        let backups = Backups::of(Path::new("/home/ana/work.kdbx"), state.path(), 2);
        for (second, text) in [(100, "ahead"), (101, "further ahead"), (0, "set back")] {
            backups.before_save(text.as_bytes(), When::Always, at(second)).unwrap();
        }
        assert_eq!(contents(&backups), ["set back", "further ahead"]);
    }

    #[test]
    fn none_are_made_at_zero_and_a_copy_that_fails_is_an_error() {
        let state = ScratchDirectory::created("keepass-backup-off");
        let off = Backups::of(Path::new("/home/ana/work.kdbx"), state.path(), 0);
        off.before_save(b"one", When::Always, at(0)).unwrap();
        assert!(!off.directory().exists(), "(backups = 0): expected no directory");

        // A file where the directory goes.
        fs::write(state.path().join(DIRECTORY), "in the way").unwrap();
        let blocked = Backups::of(Path::new("/home/ana/work.kdbx"), state.path(), 1);
        assert!(blocked.before_save(b"one", When::Always, at(0)).is_err());
    }

    #[test]
    fn databases_of_one_name_have_directories_of_their_own() {
        let state = Path::new("/state");
        let one = Backups::of(Path::new("/home/ana/work.kdbx"), state, 1);
        let other = Backups::of(Path::new("/mnt/usb/work.kdbx"), state, 1);
        assert_ne!(one.directory(), other.directory());
        assert!(one.directory().starts_with("/state/keepass-backups"), "{one:?}");
    }
}
