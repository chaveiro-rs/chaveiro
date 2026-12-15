// SPDX-License-Identifier: GPL-3.0-or-later

//! The form of a new SSH key in the vault: one the agent generates, or a key file this
//! process reads.
//!
//! The window never writes the vault. Create sends the name, the source and the policy to
//! the agent, which asks the user in its own dialog and writes the item, as `chaveiro ssh
//! new` and `ssh import` do. The policy is chosen with the policy editor's own controls,
//! starting from the vault default; only the settings that differ from it are sent.
//!
//! An import reads the file on a worker thread, with the checks the agent makes of its own
//! key files (a regular file, at most 64 KiB, on Unix readable by its owner only), and
//! sends it as read, with the passphrase typed here. The agent decrypts it before its
//! dialog, which then shows the key's fingerprint; a wrong passphrase opens no dialog and
//! is typed again. Decrypting here would link the key parsers and ciphers into the window,
//! which the agent already holds. The passphrase is held in a [`Zeroizing`] buffer, handed
//! to the job as a [`SecretText`] on Create and wiped from the form at once.

use std::path::Path;

use chaveiro_i18n::tr;
use chaveiro_proto::{ErrorCode, SecretText, VaultSshKeyCreated};
use zeroize::Zeroizing;

use crate::daemon::DaemonError;
use crate::folder_draft::FolderDraft;
use crate::policy_editor::{ChoiceView, PolicyEdit, PolicyEditor, PolicyEditorView};
use crate::view::Tone;
use crate::words::{self, WriteKind};
use crate::worker::{NewKeyJob, NewKeySource};

/// The sources the form offers, in order, in the language in use.
#[must_use]
pub fn key_sources() -> [&'static str; 2] {
    [tr!("Generate a new key"), tr!("Import a key file")]
}

/// What the user changes in the form.
#[derive(Clone, PartialEq, Eq)]
pub enum NewKeyEdit {
    /// The source at this index of [`key_sources`].
    Source(usize),
    /// The item's name.
    Name(String),
    /// The key file's path.
    Path(String),
    /// The key file's passphrase.
    Passphrase(String),
    /// The folder the item goes in.
    Folder(String),
    /// A change to the policy.
    Policy(PolicyEdit),
}

impl std::fmt::Debug for NewKeyEdit {
    /// Names the edit, never the passphrase typed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(index) => write!(f, "Source({index})"),
            Self::Name(name) => write!(f, "Name({name:?})"),
            Self::Path(path) => write!(f, "Path({path:?})"),
            Self::Passphrase(_) => f.write_str("Passphrase(<secret>)"),
            Self::Folder(folder) => write!(f, "Folder({folder:?})"),
            Self::Policy(edit) => write!(f, "Policy({edit:?})"),
        }
    }
}

impl NewKeyEdit {
    /// The edit of the window's `newkey-text(what, text)`; `None` for a name it does not
    /// know.
    #[must_use]
    pub fn typed(what: &str, text: String) -> Option<Self> {
        Some(match what {
            "name" => Self::Name(text),
            "path" => Self::Path(text),
            "passphrase" => Self::Passphrase(text),
            "folder" => Self::Folder(text),
            _ => return None,
        })
    }

    /// Whether the edit types a secret: the key file's passphrase.
    #[must_use]
    pub fn types_a_secret(&self) -> bool {
        matches!(self, Self::Passphrase(text) if !text.is_empty())
    }
}

/// Where the form stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Editing,
    /// Sent; the agent's dialog is up, and the form waits as long as it does.
    Waiting {
        write: u64,
    },
    /// The last Create did not create the key, for this reason; the draft is kept.
    Outcome {
        tone: Tone,
        text: String,
    },
    /// The agent made the item.
    Created(Box<VaultSshKeyCreated>),
}

/// What the form shows once the key is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedKeyView {
    /// "Created deploy", in the words the window uses for a write that went through.
    pub title: String,
    /// The public key, as a line for `authorized_keys`.
    pub authorized_key: String,
    /// The algorithm and the fingerprint.
    pub fingerprint: String,
    /// Whether the agent serves the key now, or why not, in words.
    pub served: String,
    /// The tone of `served`: good when served.
    pub served_tone: Tone,
}

/// The form as the window shows it. `Debug` leaves the passphrase out.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyCreatorView {
    /// [`key_sources`], the chosen one selected.
    pub sources: Vec<ChoiceView>,
    /// The form imports a file.
    pub import: bool,
    /// The name typed.
    pub name: String,
    /// What the empty name says.
    pub name_placeholder: String,
    /// The path typed.
    pub path: String,
    /// What the empty path says, with an example for this system.
    pub path_placeholder: String,
    /// The passphrase typed; emptied once sent.
    pub passphrase: Zeroizing<String>,
    /// The folder typed.
    pub folder: String,
    /// The folder input shows: the agent takes a folder for a new key.
    pub folder_shown: bool,
    /// What the empty folder input says.
    pub folder_placeholder: String,
    /// What is wrong with the draft, one problem per line; empty when nothing is.
    pub problems: String,
    /// What Create would do, in words.
    pub summary: String,
    /// Create is allowed.
    pub can_save: bool,
    /// The agent's dialog is up.
    pub waiting: bool,
    /// How the last Create ended, when it did not create the key.
    pub outcome: Option<(Tone, String)>,
    /// The key made, once it is.
    pub created: Option<CreatedKeyView>,
    /// The policy, with the policy editor's own controls.
    pub policy: PolicyEditorView,
}

impl std::fmt::Debug for KeyCreatorView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCreatorView")
            .field("import", &self.import)
            .field("name", &self.name)
            .field("path", &self.path)
            .field("problems", &self.problems)
            .field("can_save", &self.can_save)
            .field("waiting", &self.waiting)
            .field("outcome", &self.outcome)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

/// The form of a new SSH key. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyCreator {
    import: bool,
    /// The agent takes a key file to decrypt; an older one offers Generate only.
    imports_files: bool,
    name: String,
    /// The name was typed in: an empty one is then a problem worth showing.
    name_touched: bool,
    path: String,
    path_touched: bool,
    passphrase: Zeroizing<String>,
    /// The folder of the new item; its input shows only for an agent that takes one.
    folder: FolderDraft,
    policy: PolicyEditor,
    phase: Phase,
}

impl std::fmt::Debug for KeyCreator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCreator")
            .field("import", &self.import)
            .field("name", &self.name)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl Default for KeyCreator {
    fn default() -> Self {
        Self::new()
    }
}

/// An example of a full path to a key file on this system, for the empty path.
const PATH_EXAMPLE: &str =
    if cfg!(windows) { r"C:\Users\ana\.ssh\id_ed25519" } else { "/home/ana/.ssh/id_ed25519" };

impl KeyCreator {
    /// An empty form that generates a key, with the vault default policy.
    #[must_use]
    pub fn new() -> Self {
        Self {
            import: false,
            imports_files: true,
            name: String::new(),
            name_touched: false,
            path: String::new(),
            path_touched: false,
            passphrase: Zeroizing::new(String::new()),
            folder: FolderDraft::default(),
            policy: PolicyEditor::for_new_key(),
            phase: Phase::Editing,
        }
    }

    /// The same form, showing the folder input when `taken`: the agent takes a folder for
    /// a new key. An older one would save the key in no folder.
    #[must_use]
    pub fn taking_folders(mut self, taken: bool) -> Self {
        self.folder = std::mem::take(&mut self.folder).offering(taken);
        self
    }

    /// The form for an agent that does, or does not, take a key file to decrypt.
    #[must_use]
    pub const fn importing_files(mut self, imports_files: bool) -> Self {
        self.imports_files = imports_files;
        self
    }

    /// The write whose dialog the form waits for.
    #[must_use]
    pub const fn waiting_write(&self) -> Option<u64> {
        match self.phase {
            Phase::Waiting { write } => Some(write),
            _ => None,
        }
    }

    /// The key was made: the form shows it, and takes no more edits.
    #[must_use]
    pub const fn created(&self) -> bool {
        matches!(self.phase, Phase::Created(_))
    }

    /// The public key made, as a line for `authorized_keys`, once it is.
    #[must_use]
    pub fn created_line(&self) -> Option<&str> {
        match &self.phase {
            Phase::Created(created) => Some(&created.public_key),
            _ => None,
        }
    }

    /// Takes in what the user changed. Nothing changes while the dialog is up or once the
    /// key is made.
    pub fn apply(&mut self, edit: NewKeyEdit) {
        if self.waiting_write().is_some() || self.created() {
            return;
        }
        if matches!(self.phase, Phase::Outcome { .. }) {
            self.phase = Phase::Editing;
        }
        match edit {
            NewKeyEdit::Source(index) => {
                if index < key_sources().len() && (index == 0 || self.imports_files) {
                    self.import = index == 1;
                }
            }
            NewKeyEdit::Name(name) => {
                self.name = name;
                self.name_touched = true;
            }
            NewKeyEdit::Path(path) => {
                self.path = path;
                self.path_touched = true;
            }
            NewKeyEdit::Passphrase(text) => self.passphrase = Zeroizing::new(text),
            NewKeyEdit::Folder(text) => self.folder.type_text(text),
            NewKeyEdit::Policy(edit) => self.policy.apply(edit),
        }
    }

    /// What is wrong with the draft, one line each. `all` names the empty fields too,
    /// not only the ones typed in: Create asks for them.
    fn problems(&self, all: bool) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.import && (self.name_touched || all) && self.name.trim().is_empty() {
            problems.push(
                tr!("(name): expected a name for the new key | received: an empty one").to_owned(),
            );
        }
        if self.import && (self.path_touched || all) {
            problems.extend(path_problem(self.path.trim()));
        }
        if let Err(policy) = self.policy.new_key_policy() {
            problems.extend(policy);
        }
        problems
    }

    /// Starts a Create as write number `write`: the job to run, or `None` when the draft
    /// has a problem. The passphrase moves into the job and leaves the form.
    pub fn save(&mut self, write: u64) -> Option<NewKeyJob> {
        if self.waiting_write().is_some() || self.created() || !self.problems(true).is_empty() {
            return None;
        }
        let policy = self.policy.new_key_policy().ok()?;
        let source = if self.import {
            let typed = std::mem::replace(&mut self.passphrase, Zeroizing::new(String::new()));
            NewKeySource::Import {
                path: self.path.trim().to_owned(),
                passphrase: Some(typed)
                    .filter(|typed| !typed.is_empty())
                    .map(|typed| SecretText::new(typed.as_str().to_owned())),
            }
        } else {
            NewKeySource::Generate
        };
        self.phase = Phase::Waiting { write };
        self.policy.hold(true);
        Some(NewKeyJob {
            name: self.name.trim().to_owned(),
            source,
            policy,
            folder: self.folder.created(),
        })
    }

    /// The agent's answer to the Create.
    pub fn finished(&mut self, outcome: Result<VaultSshKeyCreated, DaemonError>) {
        self.policy.hold(false);
        self.phase = match outcome {
            Ok(created) => Phase::Created(Box::new(created)),
            // No dialog opened: the passphrase is typed again.
            Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::WrongPassphrase => {
                let text = if refusal.message.contains("received: none") {
                    tr!("Not created: the key file has a passphrase. Type it under Passphrase.")
                } else {
                    tr!("Not created: the passphrase does not decrypt the key file. Type it again.")
                };
                Phase::Outcome { tone: Tone::Caution, text: text.to_owned() }
            }
            Err(error) => {
                let (tone, text) = words::write_failure_words(WriteKind::NewKey, &error);
                Phase::Outcome { tone, text }
            }
        };
    }

    /// The Create was withdrawn while the dialog was up: the draft is kept.
    pub fn withdrawn(&mut self) {
        self.policy.hold(false);
        self.phase = Phase::Outcome {
            tone: Tone::Neutral,
            text: tr!(
                "Withdrawn: the dialog closes and no key is made. If it was approved a moment before, the key was made and the list shows it."
            )
            .to_owned(),
        };
    }

    /// The form as the window shows it.
    #[must_use]
    pub fn view(&self) -> KeyCreatorView {
        let waiting = self.waiting_write().is_some();
        let problems = self.problems(false);
        let ready = self.problems(true).is_empty();
        let summary = match (self.import, self.name.trim()) {
            (false, "") => tr!("Name the key to create it.").to_owned(),
            (false, name) => tr!(
                "Create asks the agent to generate an Ed25519 key named {name} and keep it in the vault.",
                name = name
            ),
            (true, _) if path_problem(self.path.trim()).is_some() => {
                tr!("Give the full path of a private key file.").to_owned()
            }
            (true, "") => tr!(
                "Create sends the file and its passphrase to the agent, which decrypts it and keeps it in the vault. It is named after the key's comment, else the file."
            )
            .to_owned(),
            (true, name) => tr!(
                "Create sends the file and its passphrase to the agent, which decrypts it and keeps it in the vault, named {name}.",
                name = name
            ),
        };
        KeyCreatorView {
            sources: key_sources()
                .iter()
                .enumerate()
                .map(|(index, label)| ChoiceView {
                    label: (*label).to_owned(),
                    explanation: if index == 1 && !self.imports_files {
                        tr!(
                            "This agent is older than the window and cannot import a key file from here; restart it with the new version."
                        )
                        .to_owned()
                    } else {
                        String::new()
                    },
                    selected: self.import == (index == 1),
                    enabled: !waiting && (index == 0 || self.imports_files),
                })
                .collect(),
            import: self.import,
            name: self.name.clone(),
            name_placeholder: if self.import {
                tr!("The key's comment, else the file's name").to_owned()
            } else {
                tr!("Shown in the vault and the key list").to_owned()
            },
            path: self.path.clone(),
            path_placeholder: PATH_EXAMPLE.to_owned(),
            passphrase: self.passphrase.clone(),
            folder: self.folder.text().to_owned(),
            folder_shown: self.folder.shown(),
            folder_placeholder: self.folder.placeholder().to_owned(),
            problems: problems.join("\n"),
            summary,
            can_save: ready && !waiting && !self.created(),
            waiting,
            outcome: match &self.phase {
                Phase::Outcome { tone, text } => Some((*tone, text.clone())),
                _ => None,
            },
            created: match &self.phase {
                Phase::Created(created) => Some(created_view(created)),
                _ => None,
            },
            policy: self.policy.view(),
        }
    }
}

/// Why `path` names no key file the form can read; `None` when it may. Only the shape is
/// checked here: the file itself is read on Create.
fn path_problem(path: &str) -> Option<String> {
    if path.is_empty() {
        return Some(
            tr!(
                "(key file): expected the full path of a private key file | received: an empty one"
            )
            .to_owned(),
        );
    }
    // A relative path would be read from wherever the window was started.
    (!Path::new(path).is_absolute()).then(|| {
        tr!(
            "(key file): expected a full path, such as {example} | received: {path}",
            example = PATH_EXAMPLE,
            path = format!("{path:?}")
        )
    })
}

/// What the form says of the key made.
fn created_view(created: &VaultSshKeyCreated) -> CreatedKeyView {
    let (served, served_tone) = match (&created.not_served, created.served) {
        (_, true) => (tr!("The agent serves it now.").to_owned(), Tone::Good),
        (Some(why), false) => {
            (tr!("The agent does not serve it yet: {why}.", why = why), Tone::Caution)
        }
        (None, false) => (tr!("The agent does not serve it yet.").to_owned(), Tone::Caution),
    };
    let served = match &created.sync_problem {
        Some(problem) => tr!(
            "{served} The sync after it did not go through: {problem}",
            served = served,
            problem = problem
        ),
        None => served,
    };
    CreatedKeyView {
        title: tr!("Created {item}", item = created.item),
        authorized_key: created.public_key.clone(),
        fingerprint: format!("{} · {}", created.algorithm, created.fingerprint),
        served,
        served_tone,
    }
}

/// The largest key file read, as the agent bounds its own: an RSA 16384 key in OpenSSH
/// format is under 13 KiB.
pub const MAX_KEY_FILE_SIZE: u64 = 64 * 1024;

/// Reads the private key file at `path` as it is sent to the agent, with the checks the
/// agent makes of its own key files: a regular file (a FIFO would block the read for
/// good), at most [`MAX_KEY_FILE_SIZE`], on Unix readable by its owner only, as `ssh`
/// wants. Nothing is parsed or decrypted here.
///
/// # Errors
///
/// A message that names the file and what is wrong, never its content.
pub fn read_key_file(path: &str) -> Result<SecretText, String> {
    use std::io::Read as _;
    let failed = |error: &dyn std::fmt::Display| {
        tr!(
            "(key file {path}): expected a readable private key file | received: {error}",
            path = path,
            error = error
        )
    };
    let not_a_file = || failed(&tr!("a FIFO, socket, device or directory, not a regular file"));
    let too_large = |size: u64| {
        failed(&tr!(
            "{size} bytes, more than the {limit} byte limit",
            size = size,
            limit = MAX_KEY_FILE_SIZE
        ))
    };
    let metadata = std::fs::metadata(path).map_err(|error| failed(&error))?;
    if !metadata.is_file() {
        return Err(not_a_file());
    }
    if metadata.len() > MAX_KEY_FILE_SIZE {
        return Err(too_large(metadata.len()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(failed(&tr!(
                "mode {mode}, readable by other users; `chmod 600 {path}` first",
                mode = format!("{mode:o}"),
                path = path
            )));
        }
    }
    let file = std::fs::File::open(path).map_err(|error| failed(&error))?;
    // The path may have been swapped since it was looked at.
    if !file.metadata().map_err(|error| failed(&error))?.is_file() {
        return Err(not_a_file());
    }
    // Sized up front so the buffer never reallocates and leaves a copy unwiped.
    let capacity = usize::try_from(MAX_KEY_FILE_SIZE + 1).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(MAX_KEY_FILE_SIZE + 1).read_to_end(&mut bytes).map_err(|error| failed(&error))?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > MAX_KEY_FILE_SIZE {
        return Err(too_large(read));
    }
    // An OpenSSH private key is ASCII; anything else is not one, and not worth sending.
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| failed(&tr!("bytes that are not text, so not an OpenSSH private key")))?;
    Ok(SecretText::new(text.to_owned()))
}

/// The file's name without its directory and extension, which names an imported key that
/// has no comment when no name is typed, as `chaveiro ssh import` names it.
#[must_use]
pub fn key_file_name(path: &str) -> Option<String> {
    Path::new(path).file_stem().map(|stem| stem.to_string_lossy().into_owned())
}

#[cfg(test)]
pub(crate) mod owner_only_keys;
#[cfg(test)]
mod tests;
