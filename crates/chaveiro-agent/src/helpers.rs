// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs the agent starts: `chaveiro-prompt`, the dialog, and `chaveiro-gui`, the
//! window, from beside its own executable, or the prompter the configuration names.
//!
//! The agent trusts what these programs tell it: the dialog's answer approves a signature
//! and the window reads vault fields without a dialog. A program of the user's that can
//! write the file can be what the agent starts. So the agent records what each program is
//! when it starts ([`HelperGuard::record`]) and, before each launch, compares it with the
//! record ([`HelperGuard::open_for_launch`]). A program that changed is not started, the
//! refusal is written to the audit log, and [`HelperGuard::problem`] reports it to
//! `chaveiro status`. A swap then takes effect at the next start of the agent, which is
//! the point where what the user installed is read again.
//!
//! On Linux the file that was recorded is the file that runs: the agent keeps the
//! descriptor it opened at start and hands it to the kernel to start the program from. A
//! package manager replaces files by rename, which leaves the old inode alive while the
//! descriptor is open, so after an upgrade the agent still starts the program it checked,
//! and hashes the content at each launch to catch a write in place. Elsewhere there is no
//! descriptor to start from: the program is opened by its path at each launch, compared,
//! and started by its path after the check, and the two steps can be told apart by a
//! program quick enough. A script, and a prompter of the user's that is neither a script
//! nor an ELF file for this machine (which `binfmt_misc` runs through an interpreter that
//! opens it by its path: a Windows `.exe`, or an ELF file for another architecture that
//! `qemu-user` runs), are started that way on Linux too.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::explanation::Explanation;
use chaveiro_platform::file_identity::FileStamp;
use chaveiro_platform::helper_file::{self, HelperFingerprint};
use chaveiro_proto::{Problem, ProblemKind};

use crate::diagnostics;

/// What to do about a refusal, which every message of one ends with.
const RESTART_HINT: &str = "restart chaveiro-agent to use the file that is there now";

/// What the log and `chaveiro status` say of a program that could not be recorded. The
/// platform's own refusal already names the file; another error gets the sentence around it.
fn record_failure_words(program: &Path, error: &io::Error) -> String {
    let received = error.to_string();
    if received.starts_with("(helper ") {
        received
    } else {
        format!(
            "(helper {}): expected a program to record at start | received: {received}",
            program.display()
        )
    }
}

/// Whether the agent keeps the descriptor of a program from the start, to launch it from.
/// Linux starts a program from one (`execveat`); the other systems start it by its path.
const HOLDS_DESCRIPTOR: bool = cfg!(target_os = "linux");

/// A program, opened, and what it is.
pub struct OpenedHelper {
    /// What the file is.
    pub fingerprint: HelperFingerprint,
    /// The open file, to start the program from. `None` where there is none to give.
    pub file: Option<File>,
    /// Whether the file starts with `#!`: the kernel cannot start it from a descriptor.
    pub is_script: bool,
    /// Whether the kernel loads the file itself: an ELF executable for this machine. Another
    /// file that is not a script (a Windows `.exe`, an ELF file for another architecture)
    /// runs only if `binfmt_misc` hands it to an interpreter, which opens it by a path and
    /// so cannot be given a descriptor either, unless the registration opens the file for
    /// it (the `O` flag): that cannot be told from here.
    pub is_native_elf: bool,
}

/// How the agent looks at a program's file. The system reads the real file; a test gives
/// the answers it needs.
pub trait HelperFiles: Send + Sync {
    /// Opens the program at `path` once and says what it is.
    ///
    /// # Errors
    ///
    /// Why the file cannot be opened, or is not a program.
    fn open(&self, path: &Path) -> io::Result<OpenedHelper>;

    /// The stamp of the program at `path`, from a look that reads none of its content.
    ///
    /// # Errors
    ///
    /// Why the file cannot be opened.
    fn look(&self, path: &Path) -> io::Result<FileStamp>;
}

/// Reads the files of the system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHelperFiles;

impl HelperFiles for SystemHelperFiles {
    fn open(&self, path: &Path) -> io::Result<OpenedHelper> {
        let helper = helper_file::open_helper(path)?;
        let fingerprint = *helper.fingerprint();
        let (is_script, is_native_elf) = (helper.is_script(), helper.is_native_elf());
        Ok(OpenedHelper { fingerprint, file: Some(helper.into_file()), is_script, is_native_elf })
    }

    fn look(&self, path: &Path) -> io::Result<FileStamp> {
        helper_file::look_at_helper(path)
    }
}

/// The helper `name` (`chaveiro-prompt`, `chaveiro-gui`) in the directory of `executable`,
/// with the system's executable suffix. In the macOS app bundle that directory is
/// `Chaveiro.app/Contents/MacOS`, which holds every program, so the lookup needs no case
/// of its own. `None` when `executable` has no directory.
pub(crate) fn helper_beside(executable: &Path, name: &str) -> Option<PathBuf> {
    executable.parent().map(|directory| directory.join(program_file_name(name)))
}

/// The helper `name` beside the running executable, or the bare file name (looked up on
/// the `PATH` when started) when the system cannot say where this program is.
pub(crate) fn helper_beside_this_executable(name: &str) -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|executable| helper_beside(&executable, name))
        .unwrap_or_else(|| PathBuf::from(program_file_name(name)))
}

fn program_file_name(name: &str) -> String {
    if cfg!(windows) { format!("{name}.exe") } else { name.to_owned() }
}

/// What the agent recorded about one program when it started, and the check that goes
/// with it.
pub struct HelperGuard {
    program: PathBuf,
    /// The program's file name, which the audit log and `chaveiro status` call it by.
    name: String,
    /// `None` when the program could not be read at the start: whatever is there later is
    /// not what the agent started with.
    baseline: Option<HelperFingerprint>,
    /// The file opened at the start, which every launch starts the program from, when
    /// [`HelperGuard::descriptor_to_start_from`] says it can. Only where the kernel can
    /// start a program from a descriptor ([`HOLDS_DESCRIPTOR`]), and not for a script,
    /// which it cannot: those are opened by their path at each launch.
    held: Option<File>,
    /// Whether the recorded file is one the kernel loads itself (an ELF executable for this
    /// machine). A program of the user's own choosing that is not, and is not a script
    /// either, is one that `binfmt_misc` runs through an interpreter, which cannot open the
    /// file by the `/dev/fd/N` a descriptor start gives it: it is started by its path, like
    /// a script.
    loaded_by_the_kernel: bool,
    /// Why the program was not recorded, when it was there and could not be trusted by what
    /// can be seen of it: a file the user cannot read that someone besides root can write.
    /// It is not started, and `chaveiro status` says why, until the agent restarts.
    unrecordable: Option<String>,
    files: Arc<dyn HelperFiles>,
    audit: Arc<dyn AuditSink>,
    tracing: Arc<dyn ProcessTracing>,
    /// Whether the program is chaveiro's own and hardens itself when it starts.
    hardens_itself: bool,
    /// Why the last launch was refused, until a launch passes again.
    refused: Mutex<Option<String>>,
}

/// Who is attached to a process to read or change it. The system reads it from the kernel;
/// a test gives the answers it needs.
pub trait ProcessTracing: Send + Sync {
    /// The process attached to `pid`, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// Why the record could not be read, such as `NotFound` for a process that is gone.
    fn tracer_of(&self, pid: u32) -> io::Result<Option<u32>>;
}

/// Reads the record of the kernel: `/proc/<pid>/status` on Linux. Elsewhere there is none,
/// and no process is reported as attached to.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessTracing;

impl ProcessTracing for SystemProcessTracing {
    fn tracer_of(&self, pid: u32) -> io::Result<Option<u32>> {
        chaveiro_platform::process_tracing::tracer_of(pid)
    }
}

/// Why the answer of a helper that is running is not to be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRefusal {
    /// The reason for the audit log: `helper-traced`, or `helper-unchecked` when the record
    /// could not be read, which counts against the helper as well.
    pub reason: &'static str,
    /// What was found.
    pub purpose: String,
}

impl std::fmt::Display for TraceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.purpose)
    }
}

impl HelperGuard {
    /// Records what the program at `program` is now, and on Linux keeps the open file to
    /// start it from.
    #[must_use]
    pub fn record(
        program: PathBuf,
        files: Arc<dyn HelperFiles>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let name = file_name_of(&program);
        let (baseline, held, loaded_by_the_kernel, unrecordable) = match files.open(&program) {
            Ok(opened) => {
                let held = opened.file.filter(|_| HOLDS_DESCRIPTOR && !opened.is_script);
                (Some(opened.fingerprint), held, opened.is_native_elf, None)
            }
            Err(error) => {
                // A program that is not there is reported where it is started and in
                // `chaveiro status`; this says that nothing was recorded.
                let words = record_failure_words(&program, &error);
                diagnostics::warning(format_args!("{words}"));
                // A file that is there and cannot be trusted by what can be seen of it is
                // a problem the user can fix: it is reported until the agent restarts.
                let unrecordable = (error.kind() == io::ErrorKind::PermissionDenied)
                    .then(|| format!("{words}; fix that and restart chaveiro-agent"));
                (None, None, false, unrecordable)
            }
        };
        Self {
            program,
            name,
            baseline,
            held,
            loaded_by_the_kernel,
            unrecordable,
            files,
            audit,
            tracing: Arc::new(SystemProcessTracing),
            hardens_itself: false,
            refused: Mutex::new(None),
        }
    }

    /// Says the program is chaveiro's own (`chaveiro-prompt`, `chaveiro-gui`), which
    /// hardens itself when it starts. What is attached to it, and whether the user can
    /// read it, then matter; for a program the user named they say nothing.
    #[must_use]
    pub fn hardening_itself(mut self) -> Self {
        self.hardens_itself = true;
        self
    }

    /// Whether the program hardens itself: see [`HelperGuard::hardening_itself`].
    #[must_use]
    pub fn hardens_itself(&self) -> bool {
        self.hardens_itself
    }

    /// Reads who is attached to a running program from `tracing`, instead of the kernel.
    #[must_use]
    pub fn with_tracing(mut self, tracing: Arc<dyn ProcessTracing>) -> Self {
        self.tracing = tracing;
        self
    }

    /// Whether the running program `pid` has another program attached to it. Asked when it
    /// has answered, which it does after it hardened itself: that closes the door to new
    /// attachments by the user's other programs, so a tracer found then attached before,
    /// and what the program says is not to be trusted. `None` when nothing is attached.
    ///
    /// A record that cannot be read refuses as well: the check is what the answer is
    /// trusted on. Systems with no such record never refuse.
    #[must_use]
    pub fn trace_refusal(&self, pid: u32) -> Option<TraceRefusal> {
        match self.tracing.tracer_of(pid) {
            Ok(None) => None,
            Ok(Some(tracer)) => Some(TraceRefusal {
                reason: "helper-traced",
                purpose: format!("attached to by process {tracer}"),
            }),
            Err(error) => Some(TraceRefusal {
                reason: "helper-unchecked",
                purpose: format!("could not read what is attached to process {pid}: {error}"),
            }),
        }
    }

    /// Writes the refusal of a running program to the audit log and to the log file.
    pub fn audit_trace_refusal(&self, refusal: &TraceRefusal) {
        diagnostics::error(format_args!(
            "helper {}: its answer is not trusted: {refusal}",
            self.program.display()
        ));
        self.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            subject: Some(self.name.clone()),
            purpose: Some(refusal.purpose.clone()),
            ..AuditEvent::new(AuditAction::Helper, AuditOutcome::Refused)
        });
    }

    /// Whether the guard holds the program's file from the start. Such a program is started
    /// from the file it holds, so its path being gone, or naming something else, is for
    /// [`HelperGuard::open_for_launch`] to judge and not a reason to refuse before it.
    #[must_use]
    pub fn holds_descriptor(&self) -> bool {
        self.descriptor_to_start_from().is_some()
    }

    /// Whether a program that is not a script is started from a descriptor: the kernel
    /// loads an ELF file for this machine itself, and a file of chaveiro's own
    /// (`hardening_itself`) is started that way whatever it starts with. Any other file the
    /// user named runs through a `binfmt_misc` interpreter if it runs at all (a Windows
    /// `.exe`, an ELF file for another architecture under `qemu-user`), and the interpreter
    /// opens it by the path it is given; for a descriptor that is `/dev/fd/N`, which is
    /// gone, and the start fails with `ENOENT`. Such a program is started by its path, as a
    /// script is.
    fn starts_from_descriptor(&self, is_native_elf: bool) -> bool {
        is_native_elf || self.hardens_itself
    }

    /// The file held from the start, when the program is started from it.
    fn descriptor_to_start_from(&self) -> Option<&File> {
        self.held.as_ref().filter(|_| self.starts_from_descriptor(self.loaded_by_the_kernel))
    }

    /// The file name of the program.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The program's path.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Checks the program against the record for a launch.
    ///
    /// Returns the open file to start the program from, when it can be started that way:
    /// on Linux the file opened at the start, which is the recorded program even when
    /// another file has taken its path since. A script cannot be started that way, nor can a
    /// program of the user's naming that is not an ELF file for this machine (`binfmt_misc`
    /// hands it to an interpreter that opens it by a path), and on the other systems there is no
    /// descriptor: the program is then opened by its path here and compared with the record,
    /// and the caller starts it by its path. The file started is whatever the path names
    /// when the kernel gets to it, which a directory only an administrator can write keeps
    /// from being another one.
    ///
    /// A file held from the start is hashed again here, so a write in place is caught. One
    /// the user cannot read was held as a bare reference and has no content to hash: its
    /// identity, size and modification time are what is compared (`docs/security.md`). That
    /// is only trusted of a file root owns and others cannot write: any other such file was
    /// not recorded at the start, and is refused here with the reason.
    ///
    /// # Errors
    ///
    /// A program that changed, was not there at the start or is gone is refused with the
    /// reason, after an entry in the audit log. A file that cannot be opened for another
    /// reason, or that could not be recorded for its owner and mode, gives that error, which
    /// is not a change and is not audited.
    pub fn open_for_launch(&self) -> io::Result<Option<File>> {
        if let Some(words) = &self.unrecordable {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, words.clone()));
        }
        if let (Some(held), Some(baseline)) = (self.descriptor_to_start_from(), &self.baseline) {
            let now =
                helper_file::inspect_open_helper(&self.program, held, baseline.content_was_read())?;
            let differences = baseline.differences(&now);
            if !differences.is_empty() {
                let what = differences.join(", ");
                return Err(
                    self.refuse(&format!("it changed since the agent started ({what})"), &what)
                );
            }
            *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = None;
            return held.try_clone().map(Some);
        }
        let opened = match self.files.open(&self.program) {
            Ok(opened) => opened,
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.baseline.is_some() => {
                return Err(self.refuse("it is gone", "gone since the agent started"));
            }
            Err(error) => return Err(error),
        };
        let changed = match &self.baseline {
            None => Some("not there when the agent started".to_owned()),
            Some(baseline) => {
                let differences = baseline.differences(&opened.fingerprint);
                (!differences.is_empty()).then(|| differences.join(", "))
            }
        };
        if let Some(what) = changed {
            let words = if self.baseline.is_some() {
                format!("it changed since the agent started ({what})")
            } else {
                format!("it was {what}")
            };
            return Err(self.refuse(&words, &what));
        }
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = None;
        Ok(opened
            .file
            .filter(|_| !opened.is_script && self.starts_from_descriptor(opened.is_native_elf)))
    }

    /// Refuses the launch: writes the audit record and the log line, remembers the reason
    /// for [`HelperGuard::problem`], and returns the error to give back.
    fn refuse(&self, words: &str, purpose: &str) -> io::Error {
        let message = format!("{words}; {RESTART_HINT}");
        diagnostics::error(format_args!(
            "helper {}: not started: {message}",
            self.program.display()
        ));
        self.audit.record(AuditEvent {
            reason: Some("helper-changed".to_owned()),
            subject: Some(self.name.clone()),
            purpose: Some(purpose.to_owned()),
            ..AuditEvent::new(AuditAction::Helper, AuditOutcome::Refused)
        });
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(message.clone());
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    /// What `chaveiro status` says about the program, when it is not what the agent
    /// started with: a launch that was refused, or a look at the file now that finds it
    /// changed. The look reads no content, so a change that kept the stamp shows only
    /// once a launch finds it.
    #[must_use]
    pub fn problem(&self) -> Option<Problem> {
        let message = self
            .unrecordable
            .clone()
            .or_else(|| self.refused.lock().unwrap_or_else(PoisonError::into_inner).clone())
            .or_else(|| self.changed_by_look())?;
        Some(Problem {
            explanation: None,
            kind: Some(ProblemKind::Helper),
            subject: self.name.clone(),
            message,
        })
    }

    fn changed_by_look(&self) -> Option<String> {
        // A file held from the start is looked at through its descriptor: a rename over
        // the path leaves it as it was, and the program that runs is still the recorded one.
        let looked = match self.descriptor_to_start_from() {
            Some(held) => helper_file::look_at_open_helper(&self.program, held),
            None => self.files.look(&self.program),
        };
        let words = match (&self.baseline, looked) {
            (Some(baseline), Ok(stamp)) => {
                let differences = baseline.stamp().differences(&stamp);
                if differences.is_empty() {
                    return None;
                }
                format!("it changed since the agent started ({})", differences.join(", "))
            }
            (Some(_), Err(error)) if error.kind() == io::ErrorKind::NotFound => {
                "it is gone".to_owned()
            }
            (Some(_), Err(error)) => format!("it cannot be opened ({error})"),
            (None, Ok(_)) => "it was not there when the agent started".to_owned(),
            (None, Err(_)) => return None,
        };
        Some(format!("{words}; {RESTART_HINT}"))
    }
}

/// What the user's own programs can do to a file or a directory. The system asks its
/// access check; a test gives the answers it needs.
pub trait InstallAccess: Send + Sync {
    /// Whether the user's programs can write `path`: change a file, or add and remove the
    /// entries of a directory.
    ///
    /// # Errors
    ///
    /// Why the check could not be made, such as `NotFound` for a path that is not there.
    fn can_write(&self, path: &Path) -> io::Result<bool>;

    /// Whether the user's programs can read the content of `path`.
    ///
    /// # Errors
    ///
    /// Why the check could not be made, such as `NotFound` for a path that is not there.
    fn can_read(&self, path: &Path) -> io::Result<bool>;
}

/// Asks the system's own access check.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemInstallAccess;

impl InstallAccess for SystemInstallAccess {
    fn can_write(&self, path: &Path) -> io::Result<bool> {
        chaveiro_platform::install_access::user_can_write(path)
    }

    fn can_read(&self, path: &Path) -> io::Result<bool> {
        chaveiro_platform::install_access::user_can_read(path)
    }
}

/// Whether the user's programs can read the helpers in `programs`, which harden
/// themselves when they start. On Linux the kernel starts a program the user cannot read
/// as one that cannot be dumped or attached to from its exec; one the user can read is
/// open to that until it has hardened itself (`docs/security.md`). `Some(true)` when any
/// of them is readable, `Some(false)` when none is, `None` when none could be measured.
#[must_use]
pub fn helpers_readable(access: &dyn InstallAccess, programs: &[PathBuf]) -> Option<bool> {
    let measured: Vec<bool> =
        programs.iter().filter_map(|program| access.can_read(program).ok()).collect();
    (!measured.is_empty()).then(|| measured.contains(&true))
}

/// A reason to doubt the install: what is writable by the user's own programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallWarning {
    /// What is writable: `install directory`, or the file name of a program.
    pub subject: String,
    /// Why it matters.
    pub message: String,
    /// [`message`](Self::message) as a reason a client words in its own language.
    pub explanation: Explanation,
}

impl InstallWarning {
    fn new(subject: String, why: Explanation) -> Self {
        Self { subject, message: why.english(), explanation: why }
    }
}

impl From<InstallWarning> for Problem {
    fn from(warning: InstallWarning) -> Self {
        Self {
            kind: Some(ProblemKind::Helper),
            subject: warning.subject,
            message: warning.message,
            explanation: Some(warning.explanation),
        }
    }
}

/// The directories of `programs` and the programs themselves that the user's own programs
/// can write. A program in a writable directory can be replaced whatever its own mode is,
/// and a writable program can be rewritten in a directory that is not. A path that is not
/// there, or that cannot be checked, is left out: a missing program is reported where it
/// is started.
#[must_use]
pub fn install_warnings(access: &dyn InstallAccess, programs: &[PathBuf]) -> Vec<InstallWarning> {
    let mut warnings = Vec::new();
    let mut directories: Vec<&Path> = Vec::new();
    for program in programs {
        if let Some(directory) = program.parent()
            && !directories.contains(&directory)
        {
            directories.push(directory);
        }
    }
    for directory in directories {
        if !access.can_write(directory).unwrap_or(false) {
            continue;
        }
        let names: Vec<String> = programs
            .iter()
            .filter(|program| program.parent() == Some(directory))
            .map(|program| file_name_of(program))
            .collect();
        warnings.push(InstallWarning::new(
            "install directory".to_owned(),
            Explanation::WritableDirectory {
                directory: directory.display().to_string(),
                programs: names,
            },
        ));
    }
    for program in programs {
        if access.can_write(program).unwrap_or(false) {
            warnings.push(InstallWarning::new(
                file_name_of(program),
                Explanation::WritableProgram { program: program.display().to_string() },
            ));
        }
    }
    warnings
}

/// The file name of `path`, or all of it when it has none.
fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::fs;

    use super::*;
    use crate::test_support::ScratchDirectory;

    /// What a fake path holds: its fingerprint, the stamp a look sees, and whether it is a
    /// script (any other fake file is an ELF program); or the error that opening it gives.
    type FakeProgram = Result<(HelperFingerprint, FileStamp, bool), io::ErrorKind>;

    /// A file system of named programs: each path has the fingerprint a test gave it, or
    /// the error a test chose. Nothing is read from disk.
    #[derive(Default)]
    pub(crate) struct FakeHelperFiles {
        programs: Mutex<HashMap<PathBuf, FakeProgram>>,
    }

    impl FakeHelperFiles {
        /// The program at `path` is now what `fingerprint` says.
        pub(crate) fn has(&self, path: &Path, fingerprint: HelperFingerprint, is_script: bool) {
            self.programs
                .lock()
                .unwrap()
                .insert(path.to_owned(), Ok((fingerprint, fingerprint.stamp(), is_script)));
        }

        /// The program at `path` is now a file that cannot be opened for `kind`.
        pub(crate) fn fails(&self, path: &Path, kind: io::ErrorKind) {
            self.programs.lock().unwrap().insert(path.to_owned(), Err(kind));
        }

        /// The program at `path` has this stamp to a look, whatever its fingerprint says.
        pub(crate) fn looks_like(&self, path: &Path, stamp: FileStamp) {
            if let Some(Ok(entry)) = self.programs.lock().unwrap().get_mut(path) {
                entry.1 = stamp;
            }
        }
    }

    impl HelperFiles for FakeHelperFiles {
        fn open(&self, path: &Path) -> io::Result<OpenedHelper> {
            match self.programs.lock().unwrap().get(path) {
                Some(Ok((fingerprint, _, is_script))) => Ok(OpenedHelper {
                    fingerprint: *fingerprint,
                    file: None,
                    is_script: *is_script,
                    is_native_elf: !*is_script,
                }),
                Some(Err(kind)) => Err(io::Error::new(*kind, "(fake): chosen by the test")),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "(fake): no such program")),
            }
        }

        fn look(&self, path: &Path) -> io::Result<FileStamp> {
            match self.programs.lock().unwrap().get(path) {
                Some(Ok((_, stamp, _))) => Ok(*stamp),
                Some(Err(kind)) => Err(io::Error::new(*kind, "(fake): chosen by the test")),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "(fake): no such program")),
            }
        }
    }

    /// What the kernel says about attachments to every process: one answer, or an error.
    pub(crate) struct FakeProcessTracing {
        answer: Result<Option<u32>, io::ErrorKind>,
        asked: Mutex<Vec<u32>>,
    }

    impl FakeProcessTracing {
        /// Nothing is attached to any process.
        pub(crate) fn nothing_attached() -> Self {
            Self { answer: Ok(None), asked: Mutex::new(Vec::new()) }
        }

        /// Process `tracer` is attached to every process.
        pub(crate) fn attached_by(tracer: u32) -> Self {
            Self { answer: Ok(Some(tracer)), asked: Mutex::new(Vec::new()) }
        }

        /// The record of every process cannot be read, for `kind`.
        pub(crate) fn unreadable(kind: io::ErrorKind) -> Self {
            Self { answer: Err(kind), asked: Mutex::new(Vec::new()) }
        }

        /// The processes that were asked about, in order.
        pub(crate) fn asked(&self) -> Vec<u32> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl ProcessTracing for FakeProcessTracing {
        fn tracer_of(&self, pid: u32) -> io::Result<Option<u32>> {
            self.asked.lock().unwrap().push(pid);
            match self.answer {
                Ok(tracer) => Ok(tracer),
                Err(kind) => Err(io::Error::new(kind, "(fake): chosen by the test")),
            }
        }
    }

    #[test]
    fn helpers_are_beside_the_agent_in_a_plain_directory_and_in_an_app_bundle() {
        for directory in ["/opt/chaveiro", "/Applications/Chaveiro.app/Contents/MacOS"] {
            let agent = Path::new(directory).join(program_file_name("chaveiro-agent"));
            for helper in ["chaveiro-prompt", "chaveiro-gui"] {
                assert_eq!(
                    helper_beside(&agent, helper),
                    Some(Path::new(directory).join(program_file_name(helper))),
                    "(helper {helper} beside {})",
                    agent.display()
                );
            }
        }
        assert_eq!(helper_beside(Path::new("/"), "chaveiro-prompt"), None);
    }

    #[test]
    fn the_helpers_of_this_executable_are_in_its_directory() {
        let directory = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        assert_eq!(
            helper_beside_this_executable("chaveiro-gui"),
            directory.join(program_file_name("chaveiro-gui"))
        );
    }

    /// The Linux packages install the programs in `/usr/lib/chaveiro` and link the agent from
    /// `/usr/bin`, so most agents start through a link. The helpers are where the link
    /// points, not beside it, because Linux's `current_exe` is the resolved `/proc/self/exe`.
    /// The test starts itself through a link and has the child say where it looks.
    #[cfg(target_os = "linux")]
    #[test]
    fn helpers_are_beside_the_program_a_link_points_to_not_beside_the_link() {
        const REPORT_VARIABLE: &str = "CHAVEIRO_TEST_REPORT_HELPER_LOOKUP";
        const REPORT_PREFIX: &str = "helper-lookup: ";

        if std::env::var_os(REPORT_VARIABLE).is_some() {
            // The child: say where the gui helper is looked for.
            println!("{REPORT_PREFIX}{}", helper_beside_this_executable("chaveiro-gui").display());
            return;
        }

        let links = ScratchDirectory::created("helper-lookup-through-a-link");
        let link = links.path().join("chaveiro-agent");
        let real = std::env::current_exe().unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let output = std::process::Command::new(&link)
            .args([
                "--exact",
                "helpers::tests::helpers_are_beside_the_program_a_link_points_to_not_beside_the_link",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(REPORT_VARIABLE, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let reported = stdout
            .lines()
            // libtest starts the line with the name of the test, so the prefix is not first.
            .find_map(|line| line.split_once(REPORT_PREFIX).map(|(_, path)| path))
            .unwrap_or_else(|| {
                panic!(
                    "(helper lookup through {}): expected a line with `{REPORT_PREFIX}` | received: {} with stdout {stdout:?} and stderr {:?}",
                    link.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                )
            });

        let expected = real.parent().unwrap().join("chaveiro-gui");
        assert_eq!(
            Path::new(reported),
            expected,
            "(chaveiro-gui looked for through {}): expected beside the linked program | received: {reported}",
            link.display()
        );
    }

    #[test]
    fn a_program_nothing_is_attached_to_is_trusted_and_nothing_is_audited() {
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let tracing = Arc::new(FakeProcessTracing::nothing_attached());
        let guard = guard_over(&files, &audit, Path::new("/opt/chaveiro/chaveiro-prompt"))
            .with_tracing(Arc::clone(&tracing) as Arc<dyn ProcessTracing>);

        assert_eq!(guard.trace_refusal(31), None);
        assert_eq!(tracing.asked(), [31], "(trace check): expected the process to be asked about");
        assert_eq!(audit.events(), []);
    }

    #[test]
    fn a_program_that_is_attached_to_is_refused_and_the_tracer_is_named() {
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let guard = guard_over(&files, &audit, Path::new("/opt/chaveiro/chaveiro-gui"))
            .with_tracing(Arc::new(FakeProcessTracing::attached_by(777)));

        let refusal = guard.trace_refusal(31).expect("(attached program): expected a refusal");
        assert_eq!(refusal.reason, "helper-traced");
        assert_eq!(refusal.purpose, "attached to by process 777");

        // The check alone writes nothing: a caller that asks often audits once.
        assert_eq!(audit.events(), []);
        guard.audit_trace_refusal(&refusal);
        let events = audit.events();
        assert_eq!(events.len(), 1, "(refusal): expected one audit entry | received: {events:?}");
        assert_eq!(
            (events[0].action, events[0].outcome),
            (AuditAction::Helper, AuditOutcome::Refused)
        );
        assert_eq!(events[0].reason.as_deref(), Some("helper-traced"));
        assert_eq!(events[0].subject.as_deref(), Some("chaveiro-gui"));
        assert_eq!(events[0].purpose.as_deref(), Some("attached to by process 777"));
    }

    #[test]
    fn a_record_that_cannot_be_read_refuses_the_program_too() {
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let guard = guard_over(&files, &audit, Path::new("/opt/chaveiro/chaveiro-prompt"))
            .with_tracing(Arc::new(FakeProcessTracing::unreadable(
                io::ErrorKind::PermissionDenied,
            )));

        let refusal = guard.trace_refusal(31).expect("(unreadable record): expected a refusal");
        assert_eq!(refusal.reason, "helper-unchecked");
        assert!(
            refusal.purpose.starts_with("could not read what is attached to process 31: "),
            "(unreadable record): expected the process and the error | received: {}",
            refusal.purpose
        );
    }

    /// An audit sink that keeps what it is given.
    #[derive(Default)]
    pub(crate) struct CollectedAudit(Mutex<Vec<AuditEvent>>);

    impl CollectedAudit {
        pub(crate) fn events(&self) -> Vec<AuditEvent> {
            self.0.lock().unwrap().clone()
        }
    }

    impl AuditSink for CollectedAudit {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    /// The fingerprint and the stamp of a real file with `content`, made in `directory`.
    /// `FileStamp` has no other constructor, and what a stamp holds is the system's own
    /// reading of a file.
    pub(crate) fn fingerprint_of_a_file(
        directory: &ScratchDirectory,
        name: &str,
        content: &[u8],
    ) -> HelperFingerprint {
        let path = directory.path().join(name);
        fs::write(&path, content).unwrap();
        *helper_file::open_helper(&path).unwrap().fingerprint()
    }

    fn guard_over(
        files: &Arc<FakeHelperFiles>,
        audit: &Arc<CollectedAudit>,
        program: &Path,
    ) -> HelperGuard {
        HelperGuard::record(
            program.to_owned(),
            Arc::clone(files) as Arc<dyn HelperFiles>,
            Arc::clone(audit) as Arc<dyn AuditSink>,
        )
    }

    #[test]
    fn a_program_that_is_as_recorded_is_started_and_nothing_is_audited() {
        let directory = ScratchDirectory::created("guard-same");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program"), false);
        let guard = guard_over(&files, &audit, &program);

        assert!(guard.open_for_launch().unwrap().is_none(), "(fake gives no file)");
        assert_eq!(guard.name(), "chaveiro-prompt");
        assert!(guard.problem().is_none(), "(unchanged): expected no problem");
        assert!(audit.events().is_empty(), "(unchanged): expected no audit entry");
    }

    #[test]
    fn a_program_whose_content_changed_is_refused_audited_and_reported() {
        let directory = ScratchDirectory::created("guard-content");
        let program = PathBuf::from("/install/chaveiro-gui");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program A"), false);
        let guard = guard_over(&files, &audit, &program);

        // Another program of the same size, as an edit in place that kept the stamp.
        files.has(&program, fingerprint_of_a_file(&directory, "b", b"program B"), false);
        let refused = guard.open_for_launch().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            refused.to_string().starts_with("it changed since the agent started ("),
            "(refusal): expected what changed | received: {refused}"
        );
        assert!(
            refused.to_string().ends_with(RESTART_HINT),
            "(refusal): expected what to do | received: {refused}"
        );

        let events = audit.events();
        assert_eq!(events.len(), 1, "(audit): expected one entry | received: {events:?}");
        assert_eq!(events[0].action, AuditAction::Helper);
        assert_eq!(events[0].outcome, AuditOutcome::Refused);
        assert_eq!(events[0].reason.as_deref(), Some("helper-changed"));
        assert_eq!(events[0].subject.as_deref(), Some("chaveiro-gui"));

        let problem = guard.problem().expect("(refused launch): expected a problem");
        assert_eq!(problem.kind, Some(ProblemKind::Helper));
        assert_eq!(problem.subject, "chaveiro-gui");
        assert_eq!(problem.message, refused.to_string());
    }

    #[test]
    fn a_program_put_back_is_started_again_and_the_problem_goes() {
        let directory = ScratchDirectory::created("guard-restored");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let original = fingerprint_of_a_file(&directory, "a", b"program A");
        files.has(&program, original, false);
        let guard = guard_over(&files, &audit, &program);

        files.has(&program, fingerprint_of_a_file(&directory, "b", b"program B"), false);
        assert!(guard.open_for_launch().is_err());
        files.has(&program, original, false);
        assert!(guard.open_for_launch().is_ok(), "(original back): expected the launch to pass");
        assert!(guard.problem().is_none(), "(original back): expected no problem");
    }

    #[test]
    fn a_program_that_was_not_there_at_the_start_is_not_started_when_it_appears() {
        let directory = ScratchDirectory::created("guard-late");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let guard = guard_over(&files, &audit, &program);

        // Still missing: the plain error, no entry, no problem. Where it is started the
        // missing file is already reported.
        let missing = guard.open_for_launch().unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(audit.events().is_empty(), "(still missing): expected no audit entry");
        assert!(guard.problem().is_none(), "(still missing): expected no problem");

        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program"), false);
        let refused = guard.open_for_launch().unwrap_err();
        assert!(
            refused.to_string().starts_with("it was not there when the agent started"),
            "(appeared later): expected the refusal to say so | received: {refused}"
        );
        assert_eq!(audit.events().len(), 1);
    }

    #[test]
    fn a_program_that_is_gone_is_refused_and_one_that_cannot_be_opened_is_not_a_change() {
        let directory = ScratchDirectory::created("guard-gone");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"program"), false);
        let guard = guard_over(&files, &audit, &program);

        files.fails(&program, io::ErrorKind::PermissionDenied);
        let unreadable = guard.open_for_launch().unwrap_err();
        assert_eq!(unreadable.kind(), io::ErrorKind::PermissionDenied);
        assert!(audit.events().is_empty(), "(cannot be opened): expected no audit entry");

        files.fails(&program, io::ErrorKind::NotFound);
        let gone = guard.open_for_launch().unwrap_err();
        assert!(gone.to_string().starts_with("it is gone"), "(removed): {gone}");
        assert_eq!(audit.events().len(), 1, "(removed): expected one audit entry");
    }

    #[test]
    fn a_script_is_checked_but_not_handed_over_to_start_from() {
        let directory = ScratchDirectory::created("guard-script");
        let program = PathBuf::from("/install/prompter-wrapper");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        files.has(&program, fingerprint_of_a_file(&directory, "a", b"#!/bin/sh\n"), true);
        let guard = guard_over(&files, &audit, &program);
        assert!(guard.open_for_launch().unwrap().is_none());
    }

    #[test]
    fn a_look_reports_a_change_before_any_launch() {
        let directory = ScratchDirectory::created("guard-look");
        let program = PathBuf::from("/install/chaveiro-prompt");
        let files = Arc::new(FakeHelperFiles::default());
        let audit = Arc::new(CollectedAudit::default());
        let original = fingerprint_of_a_file(&directory, "a", b"program A");
        files.has(&program, original, false);
        let guard = guard_over(&files, &audit, &program);
        assert!(guard.problem().is_none(), "(unchanged look): expected no problem");

        let longer = fingerprint_of_a_file(&directory, "b", b"a longer program");
        files.looks_like(&program, longer.stamp());
        files.has(&program, original, false);
        files.looks_like(&program, longer.stamp());
        let problem = guard.problem().expect("(changed stamp): expected a problem");
        assert!(
            problem.message.starts_with("it changed since the agent started ("),
            "(changed stamp): expected what changed | received: {}",
            problem.message
        );
        assert!(audit.events().is_empty(), "(a look): expected no audit entry");

        files.fails(&program, io::ErrorKind::NotFound);
        let gone = guard.problem().expect("(removed): expected a problem");
        assert!(gone.message.starts_with("it is gone"), "(removed): {}", gone.message);
    }

    /// What the user's programs can write and read, by path. A path not listed is not there.
    #[derive(Default)]
    pub(crate) struct FakeInstallAccess {
        writing: Mutex<HashMap<PathBuf, io::Result<bool>>>,
        reading: Mutex<HashMap<PathBuf, io::Result<bool>>>,
    }

    impl FakeInstallAccess {
        pub(crate) fn writable(&self, path: &str, writable: bool) {
            self.writing.lock().unwrap().insert(PathBuf::from(path), Ok(writable));
        }

        pub(crate) fn readable(&self, path: &str, readable: bool) {
            self.reading.lock().unwrap().insert(PathBuf::from(path), Ok(readable));
        }

        pub(crate) fn unreadable_answer(&self, path: &str) {
            let refused = || {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "(fake): chosen by the test"))
            };
            self.writing.lock().unwrap().insert(PathBuf::from(path), refused());
            self.reading.lock().unwrap().insert(PathBuf::from(path), refused());
        }

        fn answer(
            table: &Mutex<HashMap<PathBuf, io::Result<bool>>>,
            path: &Path,
        ) -> io::Result<bool> {
            match table.lock().unwrap().get(path) {
                Some(Ok(allowed)) => Ok(*allowed),
                Some(Err(error)) => Err(io::Error::new(error.kind(), error.to_string())),
                None => Err(io::Error::new(io::ErrorKind::NotFound, "(fake): no such path")),
            }
        }
    }

    impl InstallAccess for FakeInstallAccess {
        fn can_write(&self, path: &Path) -> io::Result<bool> {
            Self::answer(&self.writing, path)
        }

        fn can_read(&self, path: &Path) -> io::Result<bool> {
            Self::answer(&self.reading, path)
        }
    }

    #[test]
    fn installed_helpers_are_readable_when_any_of_them_is() {
        let access = FakeInstallAccess::default();
        access.readable("/opt/chaveiro/chaveiro-prompt", false);
        access.readable("/opt/chaveiro/chaveiro-gui", true);
        assert_eq!(helpers_readable(&access, &two_programs()), Some(true));
    }

    #[test]
    fn installed_helpers_none_of_which_is_readable_say_so() {
        let access = FakeInstallAccess::default();
        access.readable("/opt/chaveiro/chaveiro-prompt", false);
        access.readable("/opt/chaveiro/chaveiro-gui", false);
        assert_eq!(helpers_readable(&access, &two_programs()), Some(false));
    }

    #[test]
    fn helpers_that_cannot_be_measured_leave_the_question_open() {
        let access = FakeInstallAccess::default();
        // Not there, and one that errors: neither is a measurement.
        access.unreadable_answer("/opt/chaveiro/chaveiro-gui");
        assert_eq!(helpers_readable(&access, &two_programs()), None);
        assert_eq!(helpers_readable(&access, &[]), None);
        // One that was measured is enough to answer for those that were.
        access.readable("/opt/chaveiro/chaveiro-prompt", false);
        assert_eq!(helpers_readable(&access, &two_programs()), Some(false));
    }

    fn two_programs() -> Vec<PathBuf> {
        vec![
            PathBuf::from("/opt/chaveiro/chaveiro-prompt"),
            PathBuf::from("/opt/chaveiro/chaveiro-gui"),
        ]
    }

    #[test]
    fn an_install_only_an_administrator_can_write_has_no_warning() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", false);
        access.writable("/opt/chaveiro/chaveiro-prompt", false);
        access.writable("/opt/chaveiro/chaveiro-gui", false);
        assert_eq!(install_warnings(&access, &two_programs()), []);
    }

    #[test]
    fn a_writable_directory_is_one_warning_that_names_the_programs_in_it() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", true);
        access.writable("/opt/chaveiro/chaveiro-prompt", false);
        access.writable("/opt/chaveiro/chaveiro-gui", false);
        let warnings = install_warnings(&access, &two_programs());
        assert_eq!(warnings.len(), 1, "(writable directory): expected one warning: {warnings:?}");
        assert_eq!(warnings[0].subject, "install directory");
        assert!(
            warnings[0].message.starts_with("/opt/chaveiro can be written by your programs")
                && warnings[0].message.contains("replace chaveiro-prompt and chaveiro-gui"),
            "(writable directory): expected the path and the programs | received: {}",
            warnings[0].message
        );
    }

    #[test]
    fn a_writable_program_in_a_directory_that_is_not_is_its_own_warning() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", false);
        access.writable("/opt/chaveiro/chaveiro-prompt", false);
        access.writable("/opt/chaveiro/chaveiro-gui", true);
        let warnings = install_warnings(&access, &two_programs());
        assert_eq!(
            warnings.iter().map(|warning| warning.subject.as_str()).collect::<Vec<_>>(),
            ["chaveiro-gui"],
            "(writable program): expected one warning, about the program"
        );
    }

    #[test]
    fn a_path_that_is_missing_or_cannot_be_checked_is_not_a_warning() {
        let access = FakeInstallAccess::default();
        access.unreadable_answer("/opt/chaveiro");
        assert_eq!(install_warnings(&access, &two_programs()), []);
    }

    #[test]
    fn programs_in_two_directories_warn_once_per_writable_directory() {
        let access = FakeInstallAccess::default();
        access.writable("/opt/chaveiro", false);
        access.writable("/home/ana/bin", true);
        let programs = vec![
            PathBuf::from("/opt/chaveiro/chaveiro-gui"),
            PathBuf::from("/home/ana/bin/my-prompter"),
        ];
        let warnings = install_warnings(&access, &programs);
        assert_eq!(warnings.len(), 1, "(one writable directory of two): {warnings:?}");
        assert!(
            warnings[0].message.contains("/home/ana/bin")
                && warnings[0].message.contains("my-prompter"),
            "(writable directory of the custom prompter): {}",
            warnings[0].message
        );
    }

    #[test]
    fn the_system_finds_a_program_in_the_users_own_temporary_directory_writable() {
        let directory = ScratchDirectory::created("install-real");
        let program = directory.path().join("chaveiro-prompt");
        fs::write(&program, b"program").unwrap();
        let warnings = install_warnings(&SystemInstallAccess, std::slice::from_ref(&program));
        let subjects: Vec<&str> = warnings.iter().map(|warning| warning.subject.as_str()).collect();
        assert_eq!(
            subjects,
            ["install directory", "chaveiro-prompt"],
            "(a directory and a file this process made): expected both to be writable"
        );
    }

    #[test]
    fn the_real_files_are_read_and_a_replacement_is_refused() {
        let directory = ScratchDirectory::created("guard-real");
        let program = directory.path().join("chaveiro-prompt");
        fs::write(&program, b"program A").unwrap();
        let audit = Arc::new(CollectedAudit::default());
        // `chaveiro-prompt` is chaveiro's own: held whatever its first bytes are.
        let guard = HelperGuard::record(
            program.clone(),
            Arc::new(SystemHelperFiles),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        )
        .hardening_itself();
        assert!(guard.open_for_launch().unwrap().is_some(), "(real file): expected its handle");

        fs::write(&program, b"program B").unwrap();
        let refused = guard.open_for_launch().unwrap_err();
        assert!(refused.to_string().contains("content"), "(rewritten): {refused}");
        let problem = guard.problem().expect("(rewritten): expected a problem");
        assert_eq!(problem.subject, "chaveiro-prompt");
        assert_eq!(audit.events().len(), 1);
    }

    /// A guard over the real file `program`, and the audit log it writes to.
    #[cfg(unix)]
    fn real_guard(program: &Path) -> (HelperGuard, Arc<CollectedAudit>) {
        let audit = Arc::new(CollectedAudit::default());
        let guard = HelperGuard::record(
            program.to_owned(),
            Arc::new(SystemHelperFiles),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        );
        (guard, audit)
    }

    /// A copy of the system shell at `path`: a real executable that exits with the status
    /// its `-c` argument names, to tell which file ran.
    #[cfg(unix)]
    fn install_shell_at(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        fs::copy("/bin/sh", path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Takes `path` with a new file by rename, as dpkg and rpm replace an installed file.
    #[cfg(unix)]
    fn replace_by_rename(path: &Path, content: &[u8]) {
        use std::os::unix::fs::PermissionsExt;

        let incoming = path.with_extension("incoming");
        fs::write(&incoming, content).unwrap();
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&incoming, path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn renaming_a_new_file_over_a_recorded_helper_keeps_the_dialog_launchable_and_runs_the_recorded_program()
     {
        use chaveiro_platform::process::ChildRequest;

        let directory = ScratchDirectory::created("guard-rename-over");
        let program = directory.path().join("chaveiro-prompt");
        install_shell_at(&program);
        let (guard, audit) = real_guard(&program);

        // An upgrade: another file takes the path. If it ran, it would exit 7.
        replace_by_rename(&program, b"#!/bin/sh\nexit 7\n");

        let launchable = guard.open_for_launch();
        let file = match launchable {
            Ok(Some(file)) => file,
            other => panic!(
                "(helper chaveiro-prompt): expected state: launchable with the recorded file | \
                 received: {other:?}"
            ),
        };
        let status = ChildRequest::new(&program)
            .args(["-c", "exit 0"])
            .executing_file(file)
            .spawn()
            .unwrap()
            .wait()
            .unwrap();
        assert!(
            status.success(),
            "(helper chaveiro-prompt): expected to run the program recorded at start (exit 0) | \
             received: {status}"
        );
        assert!(
            guard.problem().is_none(),
            "(helper chaveiro-prompt): expected no problem after a rename | received: {:?}",
            guard.problem()
        );
        assert_eq!(audit.events(), [], "(rename over): expected no audit entry");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_recorded_helper_written_in_place_is_still_refused_with_helper_changed() {
        let directory = ScratchDirectory::created("guard-in-place");
        let program = directory.path().join("chaveiro-gui");
        install_shell_at(&program);
        let (guard, audit) = real_guard(&program);
        assert!(guard.open_for_launch().is_ok(), "(as recorded): expected a launch to pass");
        let modified = fs::metadata(&program).unwrap().modified().unwrap();

        // The same bytes but one, and the modification time put back: only the hash sees it.
        let mut content = fs::read(&program).unwrap();
        let last = content.len() - 1;
        content[last] ^= 0xff;
        let writer = File::options().write(true).open(&program).unwrap();
        io::Write::write_all(&mut &writer, &content).unwrap();
        writer.set_modified(modified).unwrap();
        drop(writer);

        let refused = guard.open_for_launch().unwrap_err();
        assert!(
            refused.to_string().starts_with("it changed since the agent started (content)"),
            "(helper chaveiro-gui): expected state: helper-changed by content | received: \
             {refused}"
        );
        let events = audit.events();
        assert_eq!(events.len(), 1, "(audit): expected one entry | received: {events:?}");
        assert_eq!(events[0].reason.as_deref(), Some("helper-changed"));
        let problem = guard.problem().expect("(written in place): expected a helper problem");
        assert_eq!(problem.kind, Some(ProblemKind::Helper));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_helper_the_user_cannot_read_and_owns_is_not_recorded_and_is_reported() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let directory = ScratchDirectory::created("guard-unreadable");
        let program = directory.path().join("chaveiro-prompt");
        install_shell_at(&program);
        fs::set_permissions(&program, fs::Permissions::from_mode(0o111)).unwrap();
        if File::open(&program).is_ok() {
            // The account can read it whatever the mode says, as root can.
            return;
        }
        let owner = fs::metadata(&program).unwrap().uid();
        let (guard, audit) = real_guard(&program);

        // Its owner can make it writable, change it and close it again, and the stamp would
        // not show it: it is not started, and the problem says what is wrong with it.
        let refused = guard.open_for_launch().unwrap_err();
        assert_eq!(
            refused.kind(),
            io::ErrorKind::PermissionDenied,
            "(helper chaveiro-prompt, 0111 owned by uid {owner}): expected state: refused | \
             received: {refused}"
        );
        assert!(!guard.holds_descriptor(), "(not recorded): expected no descriptor held");
        let problem = guard.problem().expect("(0111 owned by the user): expected a problem");
        assert_eq!(problem.kind, Some(ProblemKind::Helper));
        assert_eq!(problem.subject, "chaveiro-prompt");
        for expected in [
            program.display().to_string(),
            format!("received: owner uid {owner}, mode 0111"),
            "expected a file you can read, or one owned by uid 0".to_owned(),
        ] {
            assert!(
                problem.message.contains(&expected),
                "(0111 owned by uid {owner}): expected the problem to say {expected:?} | \
                 received: {}",
                problem.message
            );
        }
        assert_eq!(audit.events(), [], "(not recorded): expected no audit entry");
    }

    #[cfg(unix)]
    #[test]
    fn a_script_is_not_held_so_a_rename_over_it_is_refused() {
        let directory = ScratchDirectory::created("guard-script-rename");
        let program = directory.path().join("my-prompter");
        fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
        let (guard, audit) = real_guard(&program);
        assert!(guard.open_for_launch().unwrap().is_none(), "(script): expected no descriptor");

        replace_by_rename(&program, b"#!/bin/sh\nexit 7\n");
        let refused = guard.open_for_launch().unwrap_err();
        assert_refused_as_another_file("my-prompter", &refused, &audit);
    }

    /// What `binfmt_misc` hands to an interpreter: not an ELF file and not a script, such as
    /// the start of a Windows program under WSL.
    #[cfg(target_os = "linux")]
    const NEITHER_ELF_NOR_SCRIPT: &[u8] = b"MZ\x90\x00 a program for an interpreter";

    #[cfg(target_os = "linux")]
    #[test]
    fn a_prompter_that_is_neither_elf_nor_script_is_checked_and_started_by_its_path() {
        let directory = ScratchDirectory::created("guard-binfmt-by-path");
        let program = directory.path().join("my-prompter.exe");
        fs::write(&program, NEITHER_ELF_NOR_SCRIPT).unwrap();
        let (guard, audit) = real_guard(&program);

        assert!(
            !guard.holds_descriptor(),
            "(prompter {} that starts with `MZ`): expected no descriptor to start from",
            program.display()
        );
        assert!(
            guard.open_for_launch().unwrap().is_none(),
            "(prompter {} that starts with `MZ`): expected a start by its path",
            program.display()
        );
        assert_eq!(audit.events(), [], "(unchanged prompter): expected no audit entry");

        // Started by its path, the check at each launch is the one a script has: another
        // file renamed over it, or a write in place, is refused.
        let mut written = fs::read(&program).unwrap();
        written.push(b'!');
        fs::write(&program, &written).unwrap();
        let refused = guard.open_for_launch().unwrap_err();
        assert!(
            refused.to_string().starts_with("it changed since the agent started ("),
            "(prompter written in place): expected helper-changed | received: {refused}"
        );
        assert_eq!(audit.events().len(), 1, "(prompter written in place): expected one entry");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_rename_over_a_prompter_that_is_neither_elf_nor_script_is_refused() {
        let directory = ScratchDirectory::created("guard-binfmt-rename");
        let program = directory.path().join("my-prompter.exe");
        fs::write(&program, NEITHER_ELF_NOR_SCRIPT).unwrap();
        let (guard, audit) = real_guard(&program);

        replace_by_rename(&program, NEITHER_ELF_NOR_SCRIPT);
        let refused = guard.open_for_launch().unwrap_err();
        assert_refused_as_another_file("my-prompter.exe", &refused, &audit);
    }

    /// The start of an ELF file for a machine (MIPS, `e_machine` 8, 64-bit little-endian)
    /// that no kernel this is built for loads itself: what `qemu-user` runs through
    /// `binfmt_misc` on an x86-64 or aarch64 machine.
    #[cfg(target_os = "linux")]
    fn elf_for_another_architecture() -> Vec<u8> {
        let mut file = b"\x7fELF\x02\x01\x01\0".to_vec();
        // The rest of `e_ident` and `e_type`, then `e_machine` and what follows it.
        file.resize(18, 0);
        file.extend([8, 0, 1, 0, 0, 0]);
        file.extend(b" and the rest of a program for an emulator");
        file
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_prompter_that_is_an_elf_file_for_another_architecture_is_started_by_its_path() {
        let directory = ScratchDirectory::created("guard-foreign-elf");
        let program = directory.path().join("my-prompter");
        fs::write(&program, elf_for_another_architecture()).unwrap();
        let (guard, audit) = real_guard(&program);

        assert!(
            !guard.holds_descriptor(),
            "(prompter {} with a foreign e_machine): expected no descriptor to start from",
            program.display()
        );
        assert!(
            guard.open_for_launch().unwrap().is_none(),
            "(prompter {} with a foreign e_machine): expected a start by its path",
            program.display()
        );
        assert_eq!(audit.events(), [], "(unchanged prompter): expected no audit entry");

        replace_by_rename(&program, &elf_for_another_architecture());
        let refused = guard.open_for_launch().unwrap_err();
        assert_refused_as_another_file("my-prompter", &refused, &audit);
    }

    /// The bundled helpers are started from the held descriptor whatever they start with, and
    /// so is an ELF prompter the user named for this machine: only a program of the user's own
    /// that the kernel does not load itself falls back to its path.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_bundled_helpers_and_a_native_elf_prompter_are_still_started_from_the_held_descriptor() {
        let directory = ScratchDirectory::created("guard-binfmt-held");
        let other = directory.path().join("chaveiro-prompt");
        fs::write(&other, NEITHER_ELF_NOR_SCRIPT).unwrap();
        let foreign = directory.path().join("chaveiro-gui");
        fs::write(&foreign, elf_for_another_architecture()).unwrap();
        // The system shell is an ELF file for this machine.
        let native = directory.path().join("my-prompter");
        install_shell_at(&native);

        let (bundled_guard, _) = real_guard(&other);
        let bundled_guard = bundled_guard.hardening_itself();
        let (bundled_foreign_guard, _) = real_guard(&foreign);
        let bundled_foreign_guard = bundled_foreign_guard.hardening_itself();
        let (configured_native_guard, _) = real_guard(&native);
        for (who, guard) in [
            ("bundled helper that starts with `MZ`", &bundled_guard),
            ("bundled helper with a foreign e_machine", &bundled_foreign_guard),
            ("configured prompter with this machine's e_machine", &configured_native_guard),
        ] {
            assert!(guard.holds_descriptor(), "({who}): expected the descriptor to be held");
            assert!(
                guard.open_for_launch().unwrap().is_some(),
                "({who}): expected a start from the held descriptor"
            );
        }
    }

    /// A `binfmt_misc` registration of the test's own, removed when it goes out of scope.
    #[cfg(target_os = "linux")]
    struct BinfmtRegistration {
        entry: PathBuf,
    }

    #[cfg(target_os = "linux")]
    impl BinfmtRegistration {
        const DIRECTORY: &'static str = "/proc/sys/fs/binfmt_misc";

        /// Has the kernel run a file that starts with `magic` through `/bin/sh`, with no
        /// flags (the interpreter is given the path, not an open file). `None` when the
        /// kernel refuses: registering needs root and a mounted `binfmt_misc`.
        fn through_the_shell(name: &str, magic: &str) -> Option<Self> {
            let registration = format!(":{name}:M::{magic}::/bin/sh:");
            fs::write(Path::new(Self::DIRECTORY).join("register"), registration).ok()?;
            Some(Self { entry: Path::new(Self::DIRECTORY).join(name) })
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for BinfmtRegistration {
        fn drop(&mut self) {
            // `-1` removes the entry.
            let _ = fs::write(&self.entry, "-1");
        }
    }

    /// The kernel itself, under a registration of its own: a prompter that `binfmt_misc`
    /// runs through an interpreter, as a Windows `.exe` runs under WSL, starts when the
    /// guard has it started by its path, and does not from a descriptor. Needs root to
    /// register, so it returns early without it: `wsl -u root` runs it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_prompter_that_binfmt_misc_runs_through_an_interpreter_starts() {
        use chaveiro_platform::process::ChildRequest;
        use std::os::unix::fs::PermissionsExt;

        let id = std::process::id();
        let magic = format!("#CHAVEIRO-BINFMT-TEST-{id}");
        let Some(_registration) =
            BinfmtRegistration::through_the_shell(&format!("chaveiro-test-{id}"), &magic)
        else {
            eprintln!("(binfmt_misc): skipped, a registration needs root and binfmt_misc mounted");
            return;
        };
        let directory = ScratchDirectory::created("guard-binfmt-real");
        let program = directory.path().join("my-prompter");
        fs::write(&program, format!("{magic}\nexit 7\n")).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();

        // What the issue reports: from a descriptor, the interpreter would be given
        // `/dev/fd/N`, and the kernel refuses with `ENOENT`.
        let from_descriptor = ChildRequest::new(&program)
            .executing_file(File::open(&program).unwrap())
            .spawn()
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            from_descriptor.kind(),
            io::ErrorKind::NotFound,
            "(binfmt_misc program started from a descriptor): expected ENOENT | received: \
             {from_descriptor}"
        );

        let (guard, audit) = real_guard(&program);
        let launch = guard.open_for_launch().unwrap();
        assert!(
            launch.is_none(),
            "(binfmt_misc prompter): expected no descriptor to start from | received: {launch:?}"
        );
        let status = ChildRequest::new(&program).spawn().unwrap().wait().unwrap();
        assert_eq!(
            status.code(),
            Some(7),
            "(binfmt_misc prompter started by its path): expected the interpreter to run it \
             (exit 7) | received: {status}"
        );
        assert_eq!(audit.events(), [], "(binfmt_misc prompter): expected no audit entry");
    }

    /// `refused` is the refusal of a launch for the reason `helper-changed`, with `file`
    /// first among what changed: every refusal ends with the hint to restart, so the
    /// reason is read from the start of the message and from the audit entry.
    #[cfg(unix)]
    fn assert_refused_as_another_file(who: &str, refused: &io::Error, audit: &CollectedAudit) {
        assert!(
            refused.to_string().starts_with("it changed since the agent started (file"),
            "({who}): expected state: helper-changed by file | received: {refused}"
        );
        let events = audit.events();
        assert_eq!(events.len(), 1, "({who}): expected one audit entry | received: {events:?}");
        assert_eq!(
            events[0].reason.as_deref(),
            Some("helper-changed"),
            "({who}): expected the reason helper-changed | received: {:?}",
            events[0].reason
        );
        assert!(
            events[0].purpose.as_deref().is_some_and(|purpose| purpose.starts_with("file")),
            "({who}): expected the purpose to name the file first | received: {:?}",
            events[0].purpose
        );
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn without_a_descriptor_a_rename_over_a_recorded_helper_is_refused() {
        let directory = ScratchDirectory::created("guard-rename-no-descriptor");
        let program = directory.path().join("chaveiro-prompt");
        install_shell_at(&program);
        let (guard, audit) = real_guard(&program);

        replace_by_rename(&program, b"another program");
        let refused = guard.open_for_launch().unwrap_err();
        assert_refused_as_another_file("helper chaveiro-prompt", &refused, &audit);
        assert!(guard.problem().is_some(), "(renamed over): expected a helper problem");
    }
}
