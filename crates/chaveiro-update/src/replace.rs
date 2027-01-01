// SPDX-License-Identifier: GPL-3.0-or-later

//! Putting the programs of a downloaded archive in place of the installed ones.
//!
//! The archive was verified against the signed manifest before it gets here, and is handed
//! over as the very bytes that were hashed, never as a path to read again. Its contents are
//! still treated as hostile: it is unpacked entry by entry with path checks of its own,
//! never by a library that writes where the archive says. Only regular files and
//! directories are made; a link, a device or a path that leaves the archive's top directory
//! is refused, and so is more data than [`Limits::unpacked`].
//!
//! Two installs are replaced by renaming, never by writing over a program in use:
//!
//! * [`Placement::Programs`], a Linux archive: the files of the archive's top directory
//!   that are programs of chaveiro (`chaveiro*`), the install receipt, or files already in
//!   the install directory.
//! * [`Placement::Bundle`], the macOS `Chaveiro.app`: the whole bundle directory.
//!
//! Everything is unpacked first into a directory beside the install, so that the renames
//! stay on one file system. Where the system can swap two paths in one step
//! ([`chaveiro_platform::self_update::exchange`]: Linux and macOS on most file systems) each
//! program is swapped with its new file, so that no program is ever missing. Elsewhere the old
//! file gets a second name and the new one is renamed over it, and only where the file system
//! has no hard links either is the old one renamed aside first. The directory is removed at the
//! end. If a step fails, the ones done are undone in reverse order, so a failed update leaves
//! the old install; if an undo fails as well, the directory is kept with the old files in it,
//! and the error says so.
//!
//! `chaveiro` itself goes last: a run that was killed then leaves the old command, for which the
//! same download is still an update, so running it again finishes the job.
//!
//! A run that was killed leaves its directory behind (`.chaveiro-update-*`). The next one
//! first puts back a program that the install is missing from the old files one of them
//! holds, and removes them once its own files are in place.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use chaveiro_platform::self_update::exchange;
use flate2::read::GzDecoder;

use crate::receipt::RECEIPT_FILE;

/// How much an archive may unpack to. Release archives are tens of megabytes.
const LARGEST_UNPACKED: u64 = 1024 * 1024 * 1024;

/// How many entries an archive may have.
const MOST_ENTRIES: usize = 10_000;

/// The bounds on what an archive may unpack to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of file contents.
    pub unpacked: u64,
    /// The most entries.
    pub entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { unpacked: LARGEST_UNPACKED, entries: MOST_ENTRIES }
    }
}

/// Where the archive's programs go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// The files of the archive's top directory, into `directory`.
    Programs {
        /// The install directory: the one that holds `chaveiro`.
        directory: PathBuf,
    },
    /// `Chaveiro.app` of the archive, as the bundle at `bundle`.
    Bundle {
        /// The path of the installed `Chaveiro.app`.
        bundle: PathBuf,
    },
}

/// What was put in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// The names of the files, or `["Chaveiro.app"]` for a bundle.
    pub names: Vec<String>,
}

/// Why the programs could not be replaced.
#[derive(Debug, PartialEq, Eq)]
pub struct ReplaceError {
    what: String,
    detail: String,
    old_files_elsewhere: bool,
}

impl ReplaceError {
    fn new(what: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { what: what.into(), detail: detail.into(), old_files_elsewhere: false }
    }

    /// Whether the install is not the old one: a failed undo left an old file only in the
    /// work directory, which the message names.
    #[must_use]
    pub fn leaves_old_files_elsewhere(&self) -> bool {
        self.old_files_elsewhere
    }

    fn io(path: &Path, expected: &str, error: &io::Error) -> Self {
        Self::new(path.display().to_string(), format!("expected to {expected} | received: {error}"))
    }
}

impl fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}): {}", self.what, self.detail)
    }
}

impl std::error::Error for ReplaceError {}

/// One rename the replacement makes, kept to undo it.
type Rename<'a> = &'a dyn Fn(&Path, &Path) -> io::Result<()>;

/// Two paths swapped in one step, or [`io::ErrorKind::Unsupported`].
type Exchange<'a> = &'a dyn Fn(&Path, &Path) -> io::Result<()>;

/// The ways the replacement moves files, which a test replaces with ones that fail.
struct Moves<'a> {
    rename: Rename<'a>,
    exchange: Exchange<'a>,
    /// A second name for a file, which not every file system has.
    hard_link: Rename<'a>,
}

/// The name of the archive in messages: its bytes come from memory, so there is no path.
const ARCHIVE_NAME: &str = "downloaded archive";

impl Moves<'static> {
    /// The file system's own.
    fn real() -> Self {
        Self {
            rename: &|from, to| fs::rename(from, to),
            exchange: &exchange,
            hard_link: &|from, to| fs::hard_link(from, to),
        }
    }
}

/// An archive unpacked beside the install it is for, with nothing of the install changed
/// yet. Dropping it removes what was unpacked.
#[derive(Debug)]
pub struct UnpackedArchive {
    /// The private directory the files are in.
    work: PathBuf,
    /// The directory the install is in, which `work` is in too.
    parent: PathBuf,
    placement: Placement,
    /// What to put in place, in that order.
    names: Vec<String>,
    /// The work directories of earlier runs.
    leftovers: Vec<PathBuf>,
    /// Whether `work` holds the only copy of an old file, and is not removed.
    keeps_old_files: bool,
}

impl Drop for UnpackedArchive {
    fn drop(&mut self) {
        if !self.keeps_old_files {
            let _ = fs::remove_dir_all(&self.work);
        }
    }
}

/// Unpacks `archive` (the bytes of a `.tar.gz`), whose top directory is `root`, beside the
/// install. Nothing of the install is changed, but for a program it is missing because an
/// earlier run was killed, which goes back to its place.
///
/// # Errors
///
/// [`ReplaceError`]: an archive that is not gzip or not tar, an entry that is not a regular
/// file or a directory, a path outside `root`, more data or entries than `limits` allow, no
/// `chaveiro` program in it, or a file that cannot be written. What was unpacked is removed.
pub fn unpack_archive(
    archive: &[u8],
    root: &str,
    placement: &Placement,
    limits: Limits,
) -> Result<UnpackedArchive, ReplaceError> {
    unpack_with(archive, root, placement, limits, &Moves::real())
}

/// [`unpack_archive`] with the rename given, so that a test can make one fail.
fn unpack_with(
    archive: &[u8],
    root: &str,
    placement: &Placement,
    limits: Limits,
    moves: &Moves<'_>,
) -> Result<UnpackedArchive, ReplaceError> {
    let parent = match placement {
        Placement::Programs { directory } => directory.as_path(),
        Placement::Bundle { bundle } => bundle.parent().ok_or_else(|| {
            ReplaceError::new(
                bundle.display().to_string(),
                "expected a bundle inside a directory | received: none",
            )
        })?,
    };
    let leftovers = leftovers_in(parent);
    restore_missing_programs(&leftovers, parent, moves.rename);
    let mut unpacked = UnpackedArchive {
        work: make_work_directory(parent)?,
        parent: parent.to_path_buf(),
        placement: placement.clone(),
        names: Vec::new(),
        leftovers,
        keeps_old_files: false,
    };
    unpacked.names = unpack(archive, root, placement, limits, &unpacked.work)?;
    Ok(unpacked)
}

impl UnpackedArchive {
    /// Where the program `name` of the archive was unpacked, when it holds one.
    #[must_use]
    pub fn program(&self, name: &str) -> Option<PathBuf> {
        let directory = match self.placement {
            Placement::Programs { .. } => self.work.clone(),
            Placement::Bundle { .. } => self.work.join("Chaveiro.app").join("Contents/MacOS"),
        };
        Some(directory.join(name)).filter(|program| program.is_file())
    }

    /// Puts the unpacked programs in place of the installed ones.
    ///
    /// # Errors
    ///
    /// [`ReplaceError`]: a file that cannot be renamed. The install is the old one after it,
    /// unless [`ReplaceError::leaves_old_files_elsewhere`] says otherwise.
    pub fn swap_in(self) -> Result<Replaced, ReplaceError> {
        self.swap_in_with(&Moves::real())
    }

    /// [`UnpackedArchive::swap_in`] with the moves given, so that a test can make one fail.
    fn swap_in_with(mut self, moves: &Moves<'_>) -> Result<Replaced, ReplaceError> {
        let installed_name = match &self.placement {
            Placement::Programs { .. } => None,
            Placement::Bundle { bundle } => {
                bundle.file_name().map(|name| name.to_string_lossy().into_owned())
            }
        };
        let swapped = swap_in(
            &self.work,
            &self.parent,
            &self.placement,
            installed_name.as_deref(),
            &self.names,
            moves,
        );
        match swapped {
            Ok(names) => {
                // The new files that were moved out of the work directory are in place, and
                // the old ones it holds are the install's copy, kept only until now.
                let _ = fs::remove_dir_all(&self.work);
                remove_leftovers(&self.leftovers, &self.parent);
                // The caller deletes the download next: the renames must outlast a power cut
                // first.
                #[cfg(unix)]
                let _ = fs::File::open(&self.parent).and_then(|directory| directory.sync_all());
                Ok(Replaced { names })
            }
            Err(failed) => {
                // The old files could not all be put back: then they are in the work
                // directory, the only copy of them, and the error names where.
                self.keeps_old_files = failed.old_files_are_in_work;
                Err(failed.error)
            }
        }
    }
}

/// A replacement that stopped, and whether the work directory holds the only copy of an old
/// file.
struct Failed {
    error: ReplaceError,
    old_files_are_in_work: bool,
}

impl Failed {
    /// A failure after which the install is the old one and nothing is kept.
    fn clean(error: ReplaceError) -> Self {
        Self { error, old_files_are_in_work: false }
    }
}

/// The name every work directory starts with.
const WORK_PREFIX: &str = ".chaveiro-update-";

/// The work directories that an earlier run left in `parent`: one that was killed, or one
/// that could not put every old file back. A link by such a name is not one of them.
fn leftovers_in(parent: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(parent) else { return Vec::new() };
    entries
        .flatten()
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(|name| name.starts_with(WORK_PREFIX))
        })
        .map(|entry| entry.path())
        .filter(|path| fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()))
        .collect()
}

/// The old files in `previous/` of `leftover` that the install in `parent` is missing, each
/// with its place there. A kill between the two renames of a swap leaves exactly that.
fn missing_programs(leftover: &Path, parent: &Path) -> Vec<(PathBuf, PathBuf)> {
    let Ok(kept) = fs::read_dir(leftover.join("previous")) else { return Vec::new() };
    kept.flatten()
        .map(|old| (old.path(), parent.join(old.file_name())))
        .filter(|(_, installed)| fs::symlink_metadata(installed).is_err())
        .collect()
}

/// Puts back every program that the install is missing and one of `leftovers` kept. Best
/// effort: one that cannot be moved stays where it is, and the replacement goes on.
fn restore_missing_programs(leftovers: &[PathBuf], parent: &Path, rename: Rename<'_>) {
    for (old, installed) in leftovers.iter().flat_map(|path| missing_programs(path, parent)) {
        let _ = rename(&old, &installed);
    }
}

/// Removes `leftovers`, once a whole install is in place and the old files in them are of no
/// use. One that still holds a program the install is missing is the only copy, and stays.
fn remove_leftovers(leftovers: &[PathBuf], parent: &Path) {
    for leftover in leftovers {
        if missing_programs(leftover, parent).is_empty() {
            let _ = fs::remove_dir_all(leftover);
        }
    }
}

/// A new empty directory in `parent`, which only the user can enter.
fn make_work_directory(parent: &Path) -> Result<PathBuf, ReplaceError> {
    #[cfg_attr(not(unix), allow(unused_mut, reason = "only Unix sets a mode"))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    for attempt in 0..100u32 {
        let work = parent.join(format!("{WORK_PREFIX}{}-{attempt}", std::process::id()));
        match builder.create(&work) {
            Ok(()) => return Ok(work),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(ReplaceError::io(&work, "make a directory beside the install", &error));
            }
        }
    }
    Err(ReplaceError::new(
        parent.display().to_string(),
        "expected a free work directory name | received: all taken",
    ))
}

/// Whether the top-level file `name` of a programs archive is installed.
fn installs_program_file(name: &str, directory: &Path) -> bool {
    name.starts_with("chaveiro") || name == RECEIPT_FILE || directory.join(name).is_file()
}

/// A path of an archive as clean components under `root`, or why it is refused.
fn components_under_root(path: &Path, root: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::CurDir => {}
            other => return Err(format!("a path with {other:?}")),
        }
    }
    if parts.first().map(String::as_str) != Some(root) {
        return Err(format!("a path outside {root}/"));
    }
    parts.remove(0);
    if parts.iter().any(|part| part.is_empty() || part.contains(['\\', ':'])) {
        return Err("a path with a separator or a drive in a name".to_owned());
    }
    Ok(parts)
}

/// Unpacks the wanted entries into `work`; returns the names to put in place, in that order:
/// the files of a programs archive with `chaveiro` last, or `Chaveiro.app`.
fn unpack(
    archive: &[u8],
    root: &str,
    placement: &Placement,
    limits: Limits,
    work: &Path,
) -> Result<Vec<String>, ReplaceError> {
    let unreadable = |expected: &str, error: &io::Error| {
        ReplaceError::new(ARCHIVE_NAME, format!("expected to {expected} | received: {error}"))
    };
    let mut tar = tar::Archive::new(GzDecoder::new(archive));
    let entries =
        tar.entries().map_err(|error| unreadable("read the archive as tar.gz", &error))?;
    let bad = |detail: String| ReplaceError::new(ARCHIVE_NAME, detail);
    let mut names = BTreeSet::new();
    let (mut total, mut count) = (0u64, 0usize);
    for entry in entries {
        let mut entry = entry.map_err(|error| unreadable("read an entry", &error))?;
        count += 1;
        if count > limits.entries {
            return Err(bad(format!(
                "expected at most {} entries | received: more",
                limits.entries
            )));
        }
        let kind = entry.header().entry_type();
        let path = entry
            .path()
            .map_err(|error| unreadable("read the name of an entry", &error))?
            .into_owned();
        // Anything but a file or a directory could point outside the install.
        if !(kind.is_file() || kind.is_dir()) {
            return Err(bad(format!(
                "expected only files and directories | received: {kind:?} at {}",
                path.display()
            )));
        }
        let parts = components_under_root(&path, root).map_err(|why| {
            bad(format!("expected paths under {root}/ | received: {why}: {}", path.display()))
        })?;
        let relative: Vec<String> = match placement {
            Placement::Programs { directory } => match (parts.as_slice(), kind.is_dir()) {
                ([], true) => continue,
                ([name], false) if installs_program_file(name, directory) => parts.clone(),
                // Documents that the install does not have, and the like: not installed.
                ([_], false) => continue,
                _ => {
                    return Err(bad(format!(
                        "expected files directly in {root}/ | received: {}",
                        path.display()
                    )));
                }
            },
            Placement::Bundle { .. } => match parts.first().map(String::as_str) {
                Some("Chaveiro.app") => parts.clone(),
                // The documents beside the bundle.
                _ => continue,
            },
        };
        let Some(first) = relative.first() else { continue };
        names.insert(first.clone());
        let mut target = work.to_path_buf();
        target.extend(&relative);
        if kind.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|error| ReplaceError::io(&target, "make a directory", &error))?;
            continue;
        }
        if let Some(directory) = target.parent() {
            fs::create_dir_all(directory)
                .map_err(|error| ReplaceError::io(directory, "make a directory", &error))?;
        }
        let size = entry.header().size().map_err(|error| unreadable("read a size", &error))?;
        total = total.saturating_add(size);
        if total > limits.unpacked {
            return Err(bad(format!(
                "expected at most {} bytes unpacked | received: more",
                limits.unpacked
            )));
        }
        let mode = entry.header().mode().unwrap_or(0o644);
        write_new_file(&target, &mut entry, size, mode)?;
    }
    // An archive without the main program is not a release of chaveiro, whatever else it holds.
    // Only `tar.gz` and `app.tar.gz` assets are unpacked here, and both are Unix programs.
    let required = match placement {
        Placement::Programs { .. } => "chaveiro",
        Placement::Bundle { .. } => "Chaveiro.app/Contents/MacOS/chaveiro",
    };
    if !required.split('/').fold(work.to_path_buf(), |path, part| path.join(part)).is_file() {
        return Err(bad(format!(
            "expected the archive to hold {required} | received: no such file"
        )));
    }
    let mut names: Vec<String> = names.into_iter().collect();
    names.sort_by_key(|name| name == "chaveiro");
    Ok(names)
}

/// Writes exactly `size` bytes of `source` to a new file at `target`, executable when the
/// archive says so and nothing more.
fn write_new_file(
    target: &Path,
    source: &mut impl Read,
    size: u64,
    mode: u32,
) -> Result<(), ReplaceError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Never setuid, setgid or writable by others, whatever the archive says.
        let clean = if mode & 0o100 != 0 { 0o755 } else { 0o644 };
        options.mode(clean);
        fs::Permissions::from_mode(clean)
    };
    #[cfg(not(unix))]
    let _ = mode;
    let mut file =
        options.open(target).map_err(|error| ReplaceError::io(target, "make the file", &error))?;
    // The mode given to open is cut by the umask; the file gets exactly the clean one.
    #[cfg(unix)]
    file.set_permissions(permissions)
        .map_err(|error| ReplaceError::io(target, "set the file's mode", &error))?;
    let copied = io::copy(&mut source.take(size), &mut file)
        .map_err(|error| ReplaceError::io(target, "write the file", &error))?;
    if copied != size {
        return Err(ReplaceError::new(
            target.display().to_string(),
            format!("expected {size} bytes | received: {copied}"),
        ));
    }
    file.sync_all().map_err(|error| ReplaceError::io(target, "write the file", &error))
}

/// One program moved: where it is installed, where the old one went (if there was one), and
/// the new one's place in the work directory.
struct Step {
    installed: PathBuf,
    old_kept_at: Option<PathBuf>,
    incoming: PathBuf,
    new_is_in: bool,
    /// Whether the new file and the old one traded places in one step: then the old one is
    /// at `incoming`, and undoing is the same trade.
    exchanged: bool,
}

/// Puts the unpacked `names` of `work` in place of the installed ones, undoing every step
/// if one fails.
fn swap_in(
    work: &Path,
    parent: &Path,
    placement: &Placement,
    installed_name: Option<&str>,
    names: &[String],
    moves: &Moves<'_>,
) -> Result<Vec<String>, Failed> {
    let previous = work.join("previous");
    fs::create_dir(&previous)
        .map_err(|error| Failed::clean(ReplaceError::io(&previous, "make a directory", &error)))?;
    let mut steps: Vec<Step> = Vec::new();
    let mut failure: Option<ReplaceError> = None;
    let mut can_exchange = true;
    for name in names {
        let installed = match (placement, installed_name) {
            (Placement::Bundle { bundle }, _) => bundle.clone(),
            _ => parent.join(name),
        };
        let kept = previous.join(name);
        let incoming = work.join(name);
        let had_old = installed.exists();
        if had_old && can_exchange {
            match (moves.exchange)(&incoming, &installed) {
                Ok(()) => {
                    steps.push(Step {
                        installed,
                        old_kept_at: Some(incoming.clone()),
                        incoming,
                        new_is_in: true,
                        exchanged: true,
                    });
                    continue;
                }
                // This system or file system cannot swap: rename, here and for the rest.
                Err(error) if error.kind() == io::ErrorKind::Unsupported => can_exchange = false,
                Err(error) => {
                    failure = Some(ReplaceError::io(
                        &installed,
                        "swap the new file with the old one",
                        &error,
                    ));
                    break;
                }
            }
        }
        // A second name keeps the old file and leaves it installed until the rename below
        // replaces it. Where there are none, or for a bundle, the old one is moved first.
        if had_old
            && (moves.hard_link)(&installed, &kept).is_err()
            && let Err(error) = (moves.rename)(&installed, &kept)
        {
            failure = Some(ReplaceError::io(&installed, "move the old file aside", &error));
            break;
        }
        steps.push(Step {
            installed: installed.clone(),
            old_kept_at: had_old.then_some(kept),
            incoming: incoming.clone(),
            new_is_in: false,
            exchanged: false,
        });
        if let Err(error) = (moves.rename)(&incoming, &installed) {
            failure = Some(ReplaceError::io(&installed, "move the new file into place", &error));
            break;
        }
        if let Some(step) = steps.last_mut() {
            step.new_is_in = true;
        }
    }
    let Some(error) = failure else { return Ok(names.to_vec()) };
    // Undo in reverse: the new one back out (if it got in), then the old one back. Every
    // undo that fails is kept, because the old file it was to put back is then somewhere
    // else, and the person must be told where.
    let mut undo_failures: Vec<String> = Vec::new();
    for step in steps.iter().rev() {
        if step.exchanged {
            if let Err(undo) = (moves.exchange)(&step.installed, &step.incoming) {
                undo_failures.push(format!(
                    "{} could not be swapped back with {}: {undo}",
                    step.installed.display(),
                    step.incoming.display()
                ));
            }
            continue;
        }
        if step.new_is_in
            && let Err(undo) = (moves.rename)(&step.installed, &step.incoming)
        {
            undo_failures.push(format!(
                "{} could not be moved out of the way: {undo}",
                step.installed.display()
            ));
            // The old file cannot go back over the new one that is still there.
            continue;
        }
        if let Some(kept) = &step.old_kept_at
            && let Err(undo) = (moves.rename)(kept, &step.installed)
        {
            undo_failures.push(format!(
                "{} could not be put back from {}: {undo}",
                step.installed.display(),
                kept.display()
            ));
        }
    }
    if undo_failures.is_empty() {
        return Err(Failed::clean(error));
    }
    let mut broken = ReplaceError::new(
        work.display().to_string(),
        format!(
            "expected the old files put back after {error} | received: {}; the old files \
             that are not in the install are in {}, move them back by hand",
            undo_failures.join("; "),
            work.display()
        ),
    );
    broken.old_files_elsewhere = true;
    Err(Failed { error: broken, old_files_are_in_work: true })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::TempState;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ROOT: &str = "chaveiro-0.2.0-x86_64-unknown-linux-gnu";

    /// One entry of a test archive: name, tar type flag, contents.
    struct Entry {
        name: String,
        flag: u8,
        data: Vec<u8>,
        mode: u32,
    }

    fn file(name: &str, data: &[u8]) -> Entry {
        file_with_mode(name, data, 0o755)
    }

    /// A file whose header carries `mode` as the archive's maker wrote it, setuid bits and all.
    fn file_with_mode(name: &str, data: &[u8], mode: u32) -> Entry {
        Entry { name: name.to_owned(), flag: b'0', data: data.to_vec(), mode }
    }

    fn link(name: &str, flag: u8) -> Entry {
        Entry { name: name.to_owned(), flag, data: Vec::new(), mode: 0o755 }
    }

    fn directory(name: &str) -> Entry {
        Entry { name: name.to_owned(), flag: b'5', data: Vec::new(), mode: 0o755 }
    }

    /// A gzipped tar made by hand, so that names the `tar` crate's builder refuses (`..`,
    /// absolute paths) can be in it.
    fn archive_of(entries: &[Entry]) -> Vec<u8> {
        let mut tar = Vec::new();
        for entry in entries {
            let mut header = [0u8; 512];
            header[..entry.name.len()].copy_from_slice(entry.name.as_bytes());
            header[100..108].copy_from_slice(format!("{:07o}\0", entry.mode).as_bytes());
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", entry.data.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].copy_from_slice(b"        ");
            header[156] = entry.flag;
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(&entry.data);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        }
        tar.extend_from_slice(&[0u8; 1024]);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    }

    struct Install {
        // Held so the directory outlives the test.
        _state: TempState,
        directory: PathBuf,
        archive: Vec<u8>,
    }

    fn install_with(name: &str, existing: &[(&str, &str)], entries: &[Entry]) -> Install {
        let state = TempState::new(name);
        let directory = state.path().join("bin");
        fs::create_dir(&directory).unwrap();
        for (file_name, text) in existing {
            fs::write(directory.join(file_name), text).unwrap();
        }
        Install { _state: state, directory, archive: archive_of(entries) }
    }

    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn programs(install: &Install) -> Placement {
        Placement::Programs { directory: install.directory.clone() }
    }

    /// Unpacks an archive and puts its programs in place.
    fn replace_from_archive(
        archive: &[u8],
        root: &str,
        placement: &Placement,
        limits: Limits,
    ) -> Result<Replaced, ReplaceError> {
        replace_with(archive, root, placement, limits, &Moves::real())
    }

    /// [`replace_from_archive`] with the moves given.
    fn replace_with(
        archive: &[u8],
        root: &str,
        placement: &Placement,
        limits: Limits,
        moves: &Moves<'_>,
    ) -> Result<Replaced, ReplaceError> {
        unpack_with(archive, root, placement, limits, moves)?.swap_in_with(moves)
    }

    #[test]
    fn an_unpacked_archive_that_is_not_put_in_place_leaves_the_install_as_it_was() {
        let install = install_with(
            "unpack-only",
            &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent")],
            &[
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
            ],
        );
        let unpacked =
            unpack_archive(&install.archive, ROOT, &programs(&install), Limits::default()).unwrap();
        let agent = unpacked.program("chaveiro-agent").unwrap();
        assert_eq!(text(&agent), "new agent");
        assert_eq!(unpacked.program("chaveiro-gui"), None, "(program the archive lacks)");
        drop(unpacked);
        assert_eq!(names_in(&install.directory), ["chaveiro", "chaveiro-agent"]);
        assert_eq!(text(&install.directory.join("chaveiro-agent")), "old agent");
    }

    fn replace(install: &Install) -> Result<Replaced, ReplaceError> {
        replace_from_archive(&install.archive, ROOT, &programs(install), Limits::default())
    }

    fn text(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn a_programs_archive_replaces_programs_the_receipt_and_files_already_there() {
        let install = install_with(
            "replace-programs",
            &[
                ("chaveiro", "old cli"),
                ("chaveiro-agent", "old agent"),
                ("LICENSE", "old licence"),
                ("unrelated", "mine"),
            ],
            &[
                directory(&format!("{ROOT}/")),
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
                file(&format!("{ROOT}/chaveiro-gui"), b"new gui"),
                file(&format!("{ROOT}/install-receipt.json"), b"{\"schema\":1}"),
                file(&format!("{ROOT}/LICENSE"), b"new licence"),
                file(&format!("{ROOT}/README.md"), b"readme the install never had"),
            ],
        );
        let replaced = replace(&install).unwrap();
        assert_eq!(
            replaced.names,
            ["LICENSE", "chaveiro-agent", "chaveiro-gui", "install-receipt.json", "chaveiro"]
        );
        let bin = &install.directory;
        assert_eq!(text(&bin.join("chaveiro")), "new cli");
        assert_eq!(text(&bin.join("chaveiro-agent")), "new agent");
        assert_eq!(text(&bin.join("chaveiro-gui")), "new gui");
        assert_eq!(text(&bin.join("LICENSE")), "new licence");
        assert_eq!(text(&bin.join("unrelated")), "mine");
        assert_eq!(
            names_in(bin),
            [
                "LICENSE",
                "chaveiro",
                "chaveiro-agent",
                "chaveiro-gui",
                "install-receipt.json",
                "unrelated"
            ],
            "(install directory): expected the new files, the untouched one, no README, no work directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unpacked_files_are_never_setuid_or_writable_by_others() {
        use std::os::unix::fs::PermissionsExt;
        let install = install_with(
            "replace-modes",
            &[],
            &[
                // Setuid, setgid, sticky and writable by everyone, as a hostile archive says.
                file_with_mode(&format!("{ROOT}/chaveiro"), b"cli", 0o7777),
                file_with_mode(&format!("{ROOT}/chaveiro-agent"), b"agent", 0o4755),
                file_with_mode(&format!("{ROOT}/chaveiro-notes"), b"text", 0o666),
                file_with_mode(&format!("{ROOT}/chaveiro-private"), b"text", 0o2600),
            ],
        );
        replace(&install).unwrap();
        let mode = |name: &str| {
            fs::metadata(install.directory.join(name)).unwrap().permissions().mode() & 0o7777
        };
        assert_eq!(mode("chaveiro"), 0o755, "(chaveiro, archive mode 7777)");
        assert_eq!(mode("chaveiro-agent"), 0o755, "(chaveiro-agent, archive mode 4755)");
        assert_eq!(mode("chaveiro-notes"), 0o644, "(chaveiro-notes, archive mode 0666)");
        assert_eq!(mode("chaveiro-private"), 0o644, "(chaveiro-private, archive mode 2600)");
    }

    #[test]
    fn an_archive_with_a_link_a_foreign_path_or_nesting_is_refused_and_changes_nothing() {
        let hostile: [(&str, Vec<Entry>, &str); 6] = [
            (
                "a symbolic link",
                vec![
                    file(&format!("{ROOT}/chaveiro"), b"x"),
                    link(&format!("{ROOT}/chaveiro-link"), b'2'),
                ],
                "expected only files and directories",
            ),
            (
                "a hard link",
                vec![link(&format!("{ROOT}/chaveiro"), b'1')],
                "expected only files and directories",
            ),
            ("a parent directory", vec![file("../chaveiro", b"x")], "expected paths under"),
            ("an absolute path", vec![file("/etc/chaveiro", b"x")], "expected paths under"),
            ("another top directory", vec![file("other/chaveiro", b"x")], "expected paths under"),
            (
                "a nested file",
                vec![
                    file(&format!("{ROOT}/chaveiro"), b"x"),
                    file(&format!("{ROOT}/chaveiro-dir/inner"), b"x"),
                ],
                "expected files directly in",
            ),
        ];
        for (what, entries, expected) in hostile {
            let install = install_with("replace-hostile", &[("chaveiro", "old cli")], &entries);
            let error = replace(&install).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "({what}): expected {expected:?} | received: {error}"
            );
            assert_eq!(
                text(&install.directory.join("chaveiro")),
                "old cli",
                "({what}): the install changed"
            );
            assert_eq!(names_in(&install.directory), ["chaveiro"], "({what}): left files behind");
        }
    }

    #[test]
    fn an_archive_without_the_main_program_or_over_the_limits_is_refused() {
        let install = install_with(
            "replace-no-cli",
            &[("chaveiro", "old cli")],
            &[file(&format!("{ROOT}/chaveiro-agent"), b"agent only")],
        );
        let error = replace(&install).unwrap_err();
        assert!(error.to_string().contains("expected the archive to hold chaveiro"), "{error}");
        assert_eq!(names_in(&install.directory), ["chaveiro"]);

        let install = install_with(
            "replace-limits",
            &[("chaveiro", "old cli")],
            &[
                file(&format!("{ROOT}/chaveiro"), &[b'a'; 100]),
                file(&format!("{ROOT}/chaveiro-agent"), &[b'b'; 100]),
            ],
        );
        let bytes = replace_from_archive(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits { unpacked: 150, entries: 10 },
        );
        assert!(
            bytes.unwrap_err().to_string().contains("at most 150 bytes unpacked"),
            "(unpacked limit)"
        );
        let entries = replace_from_archive(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits { unpacked: 10_000, entries: 1 },
        );
        assert!(entries.unwrap_err().to_string().contains("at most 1 entries"), "(entry limit)");
        assert_eq!(text(&install.directory.join("chaveiro")), "old cli");
    }

    #[test]
    fn something_that_is_not_a_gzip_tar_is_refused() {
        let state = TempState::new("replace-not-tar");
        let directory = state.path().join("bin");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("chaveiro"), "old cli").unwrap();
        let error = replace_from_archive(
            b"this is not gzip",
            ROOT,
            &Placement::Programs { directory: directory.clone() },
            Limits::default(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("expected to read an entry | received: invalid gzip header"),
            "{error}"
        );
        assert_eq!(names_in(&directory), ["chaveiro"]);
    }

    /// The moves of a system that cannot swap two paths: renames only, which is what the
    /// tests of the rename order and of the undo need on every system.
    fn renaming_only<'a>(rename: Rename<'a>) -> Moves<'a> {
        Moves { rename, exchange: &unsupported, hard_link: &unsupported }
    }

    fn unsupported(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// The work directory a failed run left in the install directory.
    fn kept_work_directory(install: &Install) -> PathBuf {
        let kept = names_in(&install.directory)
            .into_iter()
            .find(|name| name.starts_with(WORK_PREFIX))
            .unwrap_or_else(|| panic!("(install directory): expected the work directory kept"));
        install.directory.join(kept)
    }

    /// A rename that fails on the calls numbered in `fail_on` (counting from one), and works
    /// otherwise.
    struct FailingRename {
        calls: AtomicUsize,
        fail_on: Vec<usize>,
    }

    impl FailingRename {
        fn on(fail_on: usize) -> Self {
            Self::on_each(&[fail_on])
        }

        fn on_each(fail_on: &[usize]) -> Self {
            Self { calls: AtomicUsize::new(0), fail_on: fail_on.to_vec() }
        }

        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.fail_on.contains(&call) {
                return Err(io::Error::other(format!("injected failure {call}")));
            }
            fs::rename(from, to)
        }
    }

    #[test]
    fn a_rename_that_fails_part_way_puts_every_old_file_back() {
        // Two files: the renames are old-aside, new-in for the first, then the same for the
        // second, so the call numbers 1 to 4. Each failure point must leave the old install.
        for fail_on in 1..=4 {
            let install = install_with(
                "replace-rollback",
                &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent")],
                &[
                    file(&format!("{ROOT}/chaveiro"), b"new cli"),
                    file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
                ],
            );
            let failing = FailingRename::on(fail_on);
            let result = replace_with(
                &install.archive,
                ROOT,
                &programs(&install),
                Limits::default(),
                &renaming_only(&|from, to| failing.rename(from, to)),
            );
            let error = result.unwrap_err();
            assert!(error.to_string().contains("injected failure"), "(call {fail_on}): {error}");
            assert_eq!(
                text(&install.directory.join("chaveiro")),
                "old cli",
                "(call {fail_on}): chaveiro"
            );
            assert_eq!(
                text(&install.directory.join("chaveiro-agent")),
                "old agent",
                "(call {fail_on}): chaveiro-agent"
            );
            assert_eq!(
                names_in(&install.directory),
                ["chaveiro", "chaveiro-agent"],
                "(call {fail_on}): leftovers"
            );
        }
    }

    #[test]
    fn a_failed_undo_keeps_the_old_files_and_says_where_they_are() {
        // Calls: 1 old agent aside, 2 new agent in, 3 old cli aside, 4 new cli in (fails).
        // The undo is call 5, the old cli back, 6 the new agent out, 7 the old agent back,
        // which fails: the old agent is then only in the work directory.
        let install = install_with(
            "replace-undo-fails",
            &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent")],
            &[
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
            ],
        );
        let failing = FailingRename::on_each(&[4, 7]);
        let error = replace_with(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits::default(),
            &renaming_only(&|from, to| failing.rename(from, to)),
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(
            error.leaves_old_files_elsewhere(),
            "(error): expected it to say the install is broken"
        );
        assert!(
            message.contains("expected the old files put back after")
                && message.contains("injected failure 4")
                && message.contains("injected failure 7"),
            "(error): expected both the failure and the failed undo | received: {message}"
        );
        // The message names the directory that holds the old agent, and it does.
        let work = kept_work_directory(&install);
        assert!(
            message.contains(&work.display().to_string()),
            "(error): expected it to name {} | received: {message}",
            work.display()
        );
        let kept = work.join("previous").join("chaveiro-agent");
        assert_eq!(text(&kept), "old agent", "(kept old agent)");
        assert_eq!(text(&install.directory.join("chaveiro")), "old cli");
    }

    /// Every program is swapped with its new file in one step, so none is ever missing: no
    /// old file is renamed aside, and each program takes part in one exchange.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn programs_are_swapped_in_one_step_where_the_system_can() {
        use std::sync::Mutex;
        let install = install_with(
            "replace-exchange",
            &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent")],
            &[
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
                file(&format!("{ROOT}/chaveiro-gui"), b"a program that is new"),
            ],
        );
        let renames: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        let exchanges = AtomicUsize::new(0);
        replace_with(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits::default(),
            &Moves {
                rename: &|from, to| {
                    renames.lock().unwrap().push(to.to_path_buf());
                    fs::rename(from, to)
                },
                exchange: &|first, second| {
                    exchanges.fetch_add(1, Ordering::SeqCst);
                    exchange(first, second)
                },
                hard_link: &unsupported,
            },
        )
        .unwrap();
        assert_eq!(exchanges.load(Ordering::SeqCst), 2, "(exchanges): one per installed program");
        let aside: Vec<_> = renames
            .lock()
            .unwrap()
            .iter()
            .filter(|to| to.components().any(|part| part.as_os_str() == "previous"))
            .cloned()
            .collect();
        assert!(aside.is_empty(), "(old files renamed aside): expected none | received: {aside:?}");
        assert_eq!(text(&install.directory.join("chaveiro")), "new cli");
        assert_eq!(text(&install.directory.join("chaveiro-agent")), "new agent");
        assert_eq!(text(&install.directory.join("chaveiro-gui")), "a program that is new");
        assert_eq!(
            names_in(&install.directory),
            ["chaveiro", "chaveiro-agent", "chaveiro-gui"],
            "(install directory): expected no work directory left"
        );
    }

    /// A swap that fails after one program was swapped swaps it back.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_failed_exchange_swaps_the_programs_done_back() {
        let install = install_with(
            "replace-exchange-fails",
            &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent")],
            &[
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
            ],
        );
        let calls = AtomicUsize::new(0);
        let error = replace_with(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits::default(),
            &Moves {
                rename: &|from, to| fs::rename(from, to),
                exchange: &|first, second| {
                    // The second program's swap fails; the swap back is the third call.
                    if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                        return Err(io::Error::other("injected exchange failure"));
                    }
                    exchange(first, second)
                },
                hard_link: &unsupported,
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected exchange failure"), "{error}");
        assert!(!error.leaves_old_files_elsewhere(), "{error}");
        assert_eq!(text(&install.directory.join("chaveiro")), "old cli");
        assert_eq!(text(&install.directory.join("chaveiro-agent")), "old agent");
        assert_eq!(names_in(&install.directory), ["chaveiro", "chaveiro-agent"]);
    }

    /// The same, when swapping back fails too: the old file is where the error says.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_failed_swap_back_keeps_the_old_files_and_names_them() {
        let install = install_with(
            "replace-exchange-undo-fails",
            &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent")],
            &[
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
            ],
        );
        let calls = AtomicUsize::new(0);
        let error = replace_with(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits::default(),
            &Moves {
                rename: &|from, to| fs::rename(from, to),
                exchange: &|first, second| match calls.fetch_add(1, Ordering::SeqCst) {
                    1 => Err(io::Error::other("injected exchange failure")),
                    2 => Err(io::Error::other("injected swap back failure")),
                    _ => exchange(first, second),
                },
                hard_link: &unsupported,
            },
        )
        .unwrap_err();
        assert!(error.leaves_old_files_elsewhere(), "{error}");
        let work = kept_work_directory(&install);
        assert!(error.to_string().contains(&work.display().to_string()), "{error}");
        // The agent was swapped and not swapped back: the old one is in the work directory.
        assert_eq!(
            text(&work.join("chaveiro-agent")),
            "old agent",
            "(old agent, kept in the work directory)"
        );
        assert_eq!(text(&install.directory.join("chaveiro-agent")), "new agent");
    }

    #[test]
    fn a_work_directory_left_by_a_killed_run_is_swept_and_a_missing_program_comes_back() {
        let install =
            install_with("replace-sweep", &[("chaveiro-agent", "agent that is still there")], &[]);
        let bin = &install.directory;
        // A run killed between the two renames of a swap: chaveiro was moved aside and the
        // new one never came in. The agent was never touched, and its old copy is stale.
        let leftover = bin.join(format!("{WORK_PREFIX}4242-0"));
        fs::create_dir_all(leftover.join("previous")).unwrap();
        fs::write(leftover.join("previous").join("chaveiro"), "the old cli").unwrap();
        fs::write(leftover.join("previous").join("chaveiro-agent"), "a stale agent").unwrap();
        fs::write(leftover.join("chaveiro-gui"), "half unpacked").unwrap();
        // Something else that merely starts alike is not ours.
        let other = bin.join(".chaveiro-updated-notes");
        fs::create_dir(&other).unwrap();
        let leftovers = leftovers_in(bin);
        restore_missing_programs(&leftovers, bin, &|from, to| fs::rename(from, to));
        remove_leftovers(&leftovers, bin);
        assert_eq!(text(&bin.join("chaveiro")), "the old cli", "(missing program): restored");
        assert_eq!(
            text(&bin.join("chaveiro-agent")),
            "agent that is still there",
            "(program in the install): expected it not overwritten"
        );
        assert!(!leftover.exists(), "(leftover work directory): expected it removed");
        assert!(other.exists(), "(directory of another name): expected it left alone");
        assert!(!bin.join("chaveiro-gui").exists(), "(half unpacked file): expected it dropped");
    }

    #[test]
    fn a_new_run_sweeps_what_an_old_one_left_before_it_replaces() {
        let install = install_with(
            "replace-sweeps-first",
            &[],
            &[file(&format!("{ROOT}/chaveiro"), b"new cli")],
        );
        let leftover = install.directory.join(format!("{WORK_PREFIX}1-0"));
        fs::create_dir_all(leftover.join("previous")).unwrap();
        fs::write(leftover.join("previous").join("chaveiro-agent"), "old agent").unwrap();
        replace(&install).unwrap();
        assert_eq!(text(&install.directory.join("chaveiro")), "new cli");
        assert_eq!(text(&install.directory.join("chaveiro-agent")), "old agent");
        assert_eq!(names_in(&install.directory), ["chaveiro", "chaveiro-agent"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_named_like_a_work_directory_is_not_followed() {
        let install = install_with("replace-sweep-link", &[], &[]);
        let elsewhere = install.directory.parent().unwrap().join("elsewhere");
        fs::create_dir_all(elsewhere.join("previous")).unwrap();
        fs::write(elsewhere.join("previous").join("chaveiro"), "not ours").unwrap();
        let link = install.directory.join(format!("{WORK_PREFIX}9-0"));
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let leftovers = leftovers_in(&install.directory);
        assert!(leftovers.is_empty(), "(leftovers): expected none | received: {leftovers:?}");
    }

    /// A killed run is a rename that never returns: everything done before it stays done.
    #[test]
    fn a_run_killed_before_its_last_step_can_be_run_again() {
        let install = install_with(
            "replace-killed",
            &[("chaveiro", "old cli"), ("chaveiro-agent", "old agent"), (RECEIPT_FILE, "old")],
            &[
                file(&format!("{ROOT}/chaveiro"), b"new cli"),
                file(&format!("{ROOT}/chaveiro-agent"), b"new agent"),
                file(&format!("{ROOT}/{RECEIPT_FILE}"), b"new"),
            ],
        );
        let cli = install.directory.join("chaveiro");
        let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            replace_with(
                &install.archive,
                ROOT,
                &programs(&install),
                Limits::default(),
                &Moves {
                    rename: &|from, to| {
                        assert_ne!(to, cli, "killed here");
                        fs::rename(from, to)
                    },
                    exchange: &unsupported,
                    hard_link: &|from, to| fs::hard_link(from, to),
                },
            )
        }));
        assert!(killed.is_err(), "(run): expected it killed | received: {killed:?}");
        // The old command is what makes the download still an update.
        assert_eq!(text(&cli), "old cli", "(chaveiro after the kill)");
        assert_eq!(text(&install.directory.join("chaveiro-agent")), "new agent");
        assert_eq!(text(&install.directory.join(RECEIPT_FILE)), "new");

        replace(&install).unwrap();
        assert_eq!(text(&cli), "new cli");
        assert_eq!(names_in(&install.directory), ["chaveiro", "chaveiro-agent", RECEIPT_FILE]);
    }

    #[test]
    fn the_only_copy_of_a_program_is_not_deleted_with_a_leftover() {
        let install = install_with(
            "replace-only-copy",
            &[("chaveiro", "old cli")],
            &[file(&format!("{ROOT}/chaveiro"), b"new cli")],
        );
        let kept = install.directory.join(format!("{WORK_PREFIX}7-0")).join("previous");
        fs::create_dir_all(&kept).unwrap();
        fs::write(kept.join("chaveiro-agent"), "old agent").unwrap();
        replace_with(
            &install.archive,
            ROOT,
            &programs(&install),
            Limits::default(),
            &Moves {
                rename: &|from, to| {
                    if from.starts_with(&kept) {
                        return Err(io::Error::other("held by another program"));
                    }
                    fs::rename(from, to)
                },
                exchange: &unsupported,
                hard_link: &unsupported,
            },
        )
        .unwrap();
        assert_eq!(text(&install.directory.join("chaveiro")), "new cli");
        assert_eq!(text(&kept.join("chaveiro-agent")), "old agent", "(the only copy)");
    }

    #[test]
    fn a_failed_run_leaves_the_old_files_an_earlier_one_kept() {
        let install = install_with("replace-keeps-leftover", &[("chaveiro", "new cli")], &[]);
        // What a run whose undo failed told the person to move back by hand.
        let old = install.directory.join(format!("{WORK_PREFIX}7-0")).join("chaveiro");
        fs::create_dir(old.parent().unwrap()).unwrap();
        fs::write(&old, "old cli").unwrap();
        replace(&install).unwrap_err();
        assert_eq!(text(&old), "old cli", "(old file after a failed run): expected it kept");
    }

    #[test]
    fn a_bundle_is_replaced_whole_and_the_documents_beside_it_are_not_installed() {
        let state = TempState::new("replace-bundle");
        let applications = state.path().join("Applications");
        let bundle = applications.join("Chaveiro.app");
        fs::create_dir_all(bundle.join("Contents").join("MacOS")).unwrap();
        fs::write(bundle.join("Contents").join("MacOS").join("chaveiro"), "old cli").unwrap();
        fs::write(bundle.join("Contents").join("MacOS").join("removed-program"), "gone in 0.2.0")
            .unwrap();
        let archive = archive_of(&[
            directory(&format!("{ROOT}/")),
            directory(&format!("{ROOT}/Chaveiro.app/")),
            directory(&format!("{ROOT}/Chaveiro.app/Contents/")),
            directory(&format!("{ROOT}/Chaveiro.app/Contents/MacOS/")),
            file(&format!("{ROOT}/Chaveiro.app/Contents/MacOS/chaveiro"), b"new cli"),
            file(&format!("{ROOT}/Chaveiro.app/Contents/Resources/install-receipt.json"), b"{}"),
            file(&format!("{ROOT}/LICENSE"), b"licence"),
        ]);
        let replaced = replace_from_archive(
            &archive,
            ROOT,
            &Placement::Bundle { bundle: bundle.clone() },
            Limits::default(),
        )
        .unwrap();
        assert_eq!(replaced.names, ["Chaveiro.app"]);
        assert_eq!(text(&bundle.join("Contents/MacOS/chaveiro")), "new cli");
        assert!(
            !bundle.join("Contents/MacOS/removed-program").exists(),
            "(bundle): a program the new release dropped must not survive"
        );
        assert!(bundle.join("Contents/Resources/install-receipt.json").is_file());
        assert_eq!(
            names_in(&applications),
            ["Chaveiro.app"],
            "(Applications): expected only the bundle"
        );
    }

    #[test]
    fn a_bundle_archive_without_the_main_program_leaves_the_bundle_alone() {
        let state = TempState::new("replace-bundle-bad");
        let bundle = state.path().join("Chaveiro.app");
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        fs::write(bundle.join("Contents/MacOS/chaveiro"), "old cli").unwrap();
        let archive =
            archive_of(&[file(&format!("{ROOT}/Chaveiro.app/Contents/Info.plist"), b"x")]);
        let error = replace_from_archive(
            &archive,
            ROOT,
            &Placement::Bundle { bundle: bundle.clone() },
            Limits::default(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("Contents/MacOS/chaveiro"), "{error}");
        assert_eq!(text(&bundle.join("Contents/MacOS/chaveiro")), "old cli");
    }
}
