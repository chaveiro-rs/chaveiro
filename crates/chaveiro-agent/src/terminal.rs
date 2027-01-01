// SPDX-License-Identifier: GPL-3.0-or-later

//! Asking in the terminal of a control client, when no dialog can open.
//!
//! A client that offers its terminal gets each question as a
//! [`TerminalAsk`] line on its connection, and answers it with one [`TerminalAnswer`]
//! line, before the response to its request comes. [`ConnectionTerminal`] is that
//! conversation as an [`Approver`], so every question the daemon asks can go there
//! without code of its own. The agent decides when: typed secrets only, and only with
//! no dialog. See `chaveiro_proto` for the messages.
//!
//! A wrong answer costs a pause before the next ask. Questions are asked one at a time
//! across the daemon, so the pause bounds how fast any program of the user can test
//! guesses at a passphrase or the master password through this path.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_core::engine::Prompter;
use chaveiro_platform::ipc::Stream;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    TerminalAction, TerminalAnswer, TerminalAsk, TerminalCodeSource, TerminalDetail,
    TerminalNotMoved, TerminalPolicySetting, TerminalSecret, TerminalSubject, WipingBufReader,
    read_terminal_answer, write_terminal_ask,
};
use chaveiro_ssh::agent::{Approver, AskOutcome, PrompterSupports};

/// How often the wait for an answer looks at the clock and the client.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// How long a client may take to receive a question, and how long past the timeout to
/// finish an answer it started sending. A client that stalls longer has its connection
/// cut, so it cannot hold the daemon's one question at a time.
#[cfg(not(test))]
const LINE_GRACE: Duration = Duration::from_secs(5);
#[cfg(test)]
const LINE_GRACE: Duration = Duration::from_millis(100);

/// The pause after an answer that was not accepted, before the next ask goes out.
#[cfg(not(test))]
const WRONG_ANSWER_PAUSE: Duration = Duration::from_secs(1);
#[cfg(test)]
const WRONG_ANSWER_PAUSE: Duration = Duration::from_millis(20);

/// A control connection, shared between the requests it carries and the questions
/// asked through it. Requests and answers may carry secrets, so its read buffer is wiped.
pub(crate) type Connection = Mutex<WipingBufReader<Stream>>;

/// The terminal of the client of one control connection, as an [`Approver`].
pub(crate) struct ConnectionTerminal<'a> {
    connection: &'a Connection,
    /// Whether the client offered to make the user type an ask's
    /// [`TerminalAsk::confirm_word`]. One that did not would skip the step.
    client_confirms: bool,
    pause_after_wrong_answer: Duration,
    out_of_step: AtomicBool,
}

/// How the wait for an answer ended.
enum Waited {
    Ready,
    Cancelled,
    TimedOut,
}

impl<'a> ConnectionTerminal<'a> {
    pub(crate) const fn new(connection: &'a Connection, client_confirms: bool) -> Self {
        Self {
            connection,
            client_confirms,
            pause_after_wrong_answer: WRONG_ANSWER_PAUSE,
            out_of_step: AtomicBool::new(false),
        }
    }

    /// True once an ask went out that will not be answered in step: the client may
    /// still send its answer, and the next line would be read as a request. The
    /// connection must close after the response.
    pub(crate) fn out_of_step(&self) -> bool {
        self.out_of_step.load(Ordering::SeqCst)
    }

    fn connection(&self) -> MutexGuard<'_, WipingBufReader<Stream>> {
        self.connection.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn give_up(&self, outcome: AskOutcome) -> AskOutcome {
        self.out_of_step.store(true, Ordering::SeqCst);
        outcome
    }

    /// Waits without reading until an answer starts to come, the client goes away, or
    /// `deadline` passes. The connection is not locked meanwhile, so `cancelled` can
    /// look at it.
    fn wait_for_answer(&self, deadline: Instant, cancelled: &dyn Fn() -> bool) -> Waited {
        loop {
            {
                let connection = self.connection();
                if !connection.buffer().is_empty() || connection.get_ref().input_waiting() {
                    return Waited::Ready;
                }
            }
            if cancelled() {
                return Waited::Cancelled;
            }
            if Instant::now() >= deadline {
                return Waited::TimedOut;
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Sends one ask. It goes into the connection's buffer, so a client that has not taken
    /// it within [`LINE_GRACE`] has stopped reading with the buffer full.
    fn send_ask(&self, ask: &TerminalAsk) -> io::Result<()> {
        self.cut_after(LINE_GRACE, |connection| write_terminal_ask(connection.get_mut(), ask))
    }

    /// Reads one answer, which may end up to [`LINE_GRACE`] past `deadline`.
    fn read_answer(&self, deadline: Instant) -> io::Result<Option<TerminalAnswer>> {
        let allowed = deadline.saturating_duration_since(Instant::now()) + LINE_GRACE;
        self.cut_after(allowed, read_terminal_answer)
    }

    /// Runs `transfer` on the connection, and cuts the connection when it takes longer than
    /// `allowed`: it then fails with [`io::ErrorKind::ConnectionAborted`].
    fn cut_after<T>(
        &self,
        allowed: Duration,
        transfer: impl FnOnce(&mut WipingBufReader<Stream>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut connection = self.connection();
        let interrupter = connection.get_ref().interrupter()?;
        let (done, finished) = mpsc::channel::<()>();
        thread::scope(|scope| {
            scope.spawn(move || {
                // Dropping `done` ends the wait early with `Disconnected`.
                if finished.recv_timeout(allowed) == Err(RecvTimeoutError::Timeout) {
                    interrupter.interrupt();
                }
            });
            let transferred = transfer(&mut connection);
            drop(done);
            transferred
        })
    }
}

impl Approver for ConnectionTerminal<'_> {
    fn available(&self) -> Prompter {
        Prompter::Terminal
    }

    /// The ask carries the vault, and a client older than the field ignores it.
    fn supports(&self) -> PrompterSupports {
        PrompterSupports { vault_names: true, ..PrompterSupports::default() }
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let Some(mut ask) = terminal_ask(request) else {
            return AskOutcome::Failed(format!(
                "(terminal): expected a question with a typed answer | received: {:?}",
                request.ask
            ));
        };
        // A client older than the step reads the ask without it and would hand the secret
        // over unconfirmed. It cannot be told apart from one that confirms except by what
        // it offered, so ask it nothing; the request fails and says why.
        if ask.confirm_word.is_some() && !self.client_confirms {
            return AskOutcome::Failed(
                "(terminal): expected a chaveiro that asks for a typed word before the secret of a \
                 vault source you have not approved | received: a client without that step; \
                 update chaveiro, or answer in the agent's dialog"
                    .to_owned(),
            );
        }
        let deadline = Instant::now() + Duration::from_millis(request.timeout_ms);
        loop {
            match self.send_ask(&ask) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {
                    return self.give_up(AskOutcome::TimedOut);
                }
                Err(_) => return AskOutcome::Cancelled,
            }
            match self.wait_for_answer(deadline, cancelled) {
                Waited::Ready => {}
                Waited::Cancelled => return self.give_up(AskOutcome::Cancelled),
                Waited::TimedOut => return self.give_up(AskOutcome::TimedOut),
            }
            let answer = match self.read_answer(deadline) {
                Ok(Some(answer)) => answer,
                Ok(None) => return AskOutcome::Cancelled,
                Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {
                    return self.give_up(AskOutcome::TimedOut);
                }
                Err(error) => return self.give_up(AskOutcome::Failed(error.to_string())),
            };
            let typed = matches!(answer, TerminalAnswer::Secret { .. });
            match respond(prompt_response(request, answer)) {
                prompt::Verdict::Accepted => return AskOutcome::Answered,
                prompt::Verdict::Rejected { message, reason } => {
                    thread::sleep(self.pause_after_wrong_answer);
                    ask.rejected = Some(message);
                    ask.rejection = reason;
                    // The user typed the word to get here; a typo in the secret does not
                    // ask for it again.
                    ask.confirm_word = None;
                }
                prompt::Verdict::Cancelled => {
                    // The last wrong answer costs the same as the others.
                    if typed {
                        thread::sleep(self.pause_after_wrong_answer);
                    }
                    return AskOutcome::Cancelled;
                }
            }
        }
    }
}

/// `request` as the client's terminal sees it. `None` for a yes/no question and for a
/// policy edit, which a terminal is never asked.
fn terminal_ask(request: &prompt::PromptRequest) -> Option<TerminalAsk> {
    let ask = match request.ask {
        prompt::Ask::Passphrase => TerminalSecret::Passphrase,
        prompt::Ask::MasterPassword => TerminalSecret::MasterPassword,
        prompt::Ask::Code => TerminalSecret::Code,
        prompt::Ask::NewPassword => TerminalSecret::NewPassword,
        // A security key's PIN is only asked in the dialog: a signature has no terminal.
        prompt::Ask::Confirm | prompt::Ask::Pin => return None,
    };
    let action = match request.action {
        prompt::Action::Unlock => TerminalAction::Unlock,
        prompt::Action::Login => TerminalAction::Login,
        prompt::Action::Reveal
        | prompt::Action::RevealForGit { .. }
        | prompt::Action::FillInBrowser { .. } => TerminalAction::Reveal,
        prompt::Action::SearchSecrets { .. } => TerminalAction::Search,
        prompt::Action::SaveLogin { .. } => TerminalAction::Save,
        prompt::Action::SaveSshKey { .. } => TerminalAction::SaveSshKey,
        prompt::Action::TrashItem => TerminalAction::Trash,
        prompt::Action::RunProgram { .. } => TerminalAction::Run,
        prompt::Action::DeleteItem => TerminalAction::Delete,
        prompt::Action::SaveItem { .. } => TerminalAction::SaveItem,
        prompt::Action::RestoreItem => TerminalAction::Restore,
        prompt::Action::RestoreSshKey { .. } => TerminalAction::RestoreSshKey,
        prompt::Action::CreateDatabase { .. } => TerminalAction::CreateDatabase,
        prompt::Action::ChangeMasterKey { .. } => TerminalAction::ChangeKey,
        prompt::Action::ApproveVaultSources { .. } => TerminalAction::ApproveSource,
        prompt::Action::MoveItem { .. } | prompt::Action::MoveFolder { .. } => TerminalAction::Move,
        prompt::Action::ImportItems { .. } => TerminalAction::Import,
        prompt::Action::ExportItems { .. } | prompt::Action::ExportPassword => {
            TerminalAction::Export
        }
        prompt::Action::OpenImport => TerminalAction::OpenImport,
        prompt::Action::TrashFolder { .. } => TerminalAction::Trash,
        prompt::Action::DeleteFolder { .. } | prompt::Action::DeleteFolderKeepingItems { .. } => {
            TerminalAction::Delete
        }
        prompt::Action::CreateFolder => TerminalAction::Save,
        prompt::Action::RestoreFolder { .. } => TerminalAction::Restore,
        prompt::Action::RenameFolder { .. } => TerminalAction::Rename,
        prompt::Action::EmptyTrash { .. } => TerminalAction::EmptyTrash,
        prompt::Action::RestoreHistory { .. } => TerminalAction::RestoreHistory,
        prompt::Action::RemoveHistory { .. } => TerminalAction::RemoveHistory,
        prompt::Action::ChangeDatabaseSettings { .. } => TerminalAction::ChangeSettings,
        prompt::Action::SshLogin { .. }
        | prompt::Action::SshSignature { .. }
        | prompt::Action::SshUnrecognized => TerminalAction::Other,
        // Only the agent's own dialog approves a policy edit or a loosening reload, whatever
        // it asks for: the daemon never offers it to a terminal, and a terminal never
        // answers it. The same goes for turning quick unlock on, which needs the dialog's
        // Windows Hello. Making and deleting a TPM or Secure Enclave key is the dialog's too.
        prompt::Action::ChangePolicy { .. }
        | prompt::Action::PairBrowser { .. }
        | prompt::Action::CreateTpmKey { .. }
        | prompt::Action::DeleteTpmKey { .. }
        | prompt::Action::CreateEnclaveKey { .. }
        | prompt::Action::DeleteEnclaveKey
        | prompt::Action::ReloadConfiguration { .. }
        | prompt::Action::EnableQuickUnlock { .. }
        | prompt::Action::UnlockWithPin
        | prompt::Action::ChooseQuickUnlockPin { .. } => {
            return None;
        }
    };
    let subject = match &request.subject {
        prompt::Subject::Configuration { .. } => return None,
        prompt::Subject::Program { program } => TerminalSubject::Program {
            program: program.clone(),
            fields: match &request.action {
                prompt::Action::RunProgram { fields } => fields
                    .iter()
                    .map(|field| format!("{}: {} of {}", field.variable, field.field, field.item))
                    .collect(),
                _ => Vec::new(),
            },
        },
        prompt::Subject::SshKey { name, fingerprint, algorithm, .. } => TerminalSubject::SshKey {
            name: name.clone(),
            fingerprint: fingerprint.clone(),
            algorithm: algorithm.clone(),
        },
        prompt::Subject::Vault { account, server } => {
            TerminalSubject::Vault { account: account.clone(), server: server.clone() }
        }
        prompt::Subject::VaultField { item, field } => {
            TerminalSubject::VaultField { item: item.clone(), field: field.clone() }
        }
        prompt::Subject::VaultItem { item } => TerminalSubject::VaultItem { item: item.clone() },
        prompt::Subject::OrganizationItem { item, organization } => {
            TerminalSubject::OrganizationItem {
                item: item.clone(),
                organization: organization.clone(),
            }
        }
        prompt::Subject::NewOrganizationItem { item, organization, collections } => {
            TerminalSubject::NewOrganizationItem {
                item: item.clone(),
                organization: organization.clone(),
                collections: collections.clone(),
            }
        }
        prompt::Subject::Database { path } => TerminalSubject::Database { path: path.clone() },
        prompt::Subject::VaultFolder { folder } => {
            TerminalSubject::VaultFolder { folder: folder.clone() }
        }
    };
    let code_source = request.code_source.as_ref().and_then(|source| {
        Some(match source {
            prompt::CodeSource::Authenticator => TerminalCodeSource::Authenticator,
            prompt::CodeSource::Email { address } => {
                TerminalCodeSource::Email { address: address.clone() }
            }
            prompt::CodeSource::NewDevice => TerminalCodeSource::NewDevice,
            prompt::CodeSource::YubiKey => TerminalCodeSource::YubiKey,
            // A terminal is never asked for a security key: the login refuses before that.
            prompt::CodeSource::SecurityKey { .. } => return None,
        })
    });
    let details = match &request.action {
        prompt::Action::SaveSshKey { policy, folder, .. } => {
            let mut lines = vec![policy_summary(policy)];
            lines.extend(
                folder.as_ref().map(|folder| TerminalDetail::Folder { folder: folder.clone() }),
            );
            lines
        }
        // What the dialog shows: the key, and the policy it is served with again.
        prompt::Action::RestoreSshKey { algorithm, fingerprint, policy } => {
            vec![
                TerminalDetail::Key {
                    algorithm: algorithm.clone(),
                    fingerprint: fingerprint.clone(),
                },
                policy_summary(policy),
            ]
        }
        prompt::Action::CreateDatabase { key_file, key_file_new, key_derivation } => {
            let mut lines = key_file_lines(key_file.as_deref(), *key_file_new);
            lines.push(TerminalDetail::KeyDerivation { key_derivation: key_derivation.clone() });
            lines
        }
        // Read before the current password and again before the new one.
        prompt::Action::ChangeMasterKey {
            new_password,
            key_file,
            key_file_new,
            remove_key_file,
        } => {
            let mut lines = Vec::new();
            if !new_password {
                lines.push(TerminalDetail::MasterPasswordStays);
            }
            lines.extend(key_file_lines(key_file.as_deref(), *key_file_new));
            if *remove_key_file {
                lines.push(TerminalDetail::NoKeyFileNeeded);
            }
            lines
        }
        prompt::Action::SearchSecrets { words } => {
            vec![TerminalDetail::SearchWords { words: words.clone() }]
        }
        prompt::Action::ApproveVaultSources { sources } => approval_lines(sources),
        prompt::Action::MoveItem { .. } => move_lines(&request.action, request.vault.as_deref()),
        prompt::Action::ImportItems { file, counts, left_out } => {
            let mut lines = vec![
                TerminalDetail::ImportFile { file: file.clone() },
                TerminalDetail::ImportCreates { counts: *counts },
            ];
            lines.extend(
                left_out.iter().map(|left| TerminalDetail::TransferLeftOut { left: *left }),
            );
            lines
        }
        prompt::Action::ExportItems { file, unencrypted, counts, left_out } => {
            let mut lines = vec![
                TerminalDetail::ExportFile { file: file.clone(), unencrypted: *unencrypted },
                TerminalDetail::ExportHolds { counts: *counts },
            ];
            lines.extend(
                left_out.iter().map(|left| TerminalDetail::TransferLeftOut { left: *left }),
            );
            lines
        }
        prompt::Action::RenameFolder { .. }
        | prompt::Action::MoveFolder { .. }
        | prompt::Action::TrashFolder { .. }
        | prompt::Action::DeleteFolder { .. }
        | prompt::Action::DeleteFolderKeepingItems { .. }
        | prompt::Action::RestoreFolder { .. } => folder_lines(&request.action),
        prompt::Action::EmptyTrash { items, folders } => vec![
            TerminalDetail::RecycleBinHolds { items: *items, folders: *folders },
            TerminalDetail::RecycleBinDeletedForGood,
        ],
        prompt::Action::RestoreHistory { number, saved, fields } => vec![
            TerminalDetail::VersionRestored {
                number: *number,
                saved: saved.clone(),
                fields: fields.clone(),
            },
            TerminalDetail::CurrentGoesToHistory,
        ],
        prompt::Action::ChangeDatabaseSettings { changes } => changes
            .iter()
            .map(|change| TerminalDetail::SettingChanged {
                setting: change.setting.clone(),
                from: change.from.clone(),
                to: change.to.clone(),
                loosens: change.loosens,
            })
            .collect(),
        prompt::Action::RemoveHistory { number, versions, saved } => vec![
            match number {
                Some(number) => {
                    TerminalDetail::VersionRemoved { number: *number, saved: saved.clone() }
                }
                None => TerminalDetail::VersionsRemoved { versions: *versions },
            },
            TerminalDetail::VersionsDeletedForGood,
        ],
        _ => Vec::new(),
    };
    // Present only beside several vaults: the daemon names the vault by the dialog's rule.
    let vault = request.vault.clone();
    // The dialog starts on Cancel and keeps its approve button off until the list is read;
    // a terminal makes the user type a word before it reads the secret. The vault's name
    // beside several, so the word cannot be typed without reading which vault it is.
    let confirm_word = request
        .unapproved_source
        .as_ref()
        .map(|_| vault.clone().unwrap_or_else(|| CONFIRM_WORD.to_owned()));
    // Read first, before anything about the action: where the secret is about to go.
    let messages: Vec<TerminalDetail> = request
        .unapproved_source
        .as_ref()
        .map(unapproved_source_lines)
        .unwrap_or_default()
        .into_iter()
        .chain(details)
        .collect();
    // The English line of each message is what a client that reads no messages shows.
    let details = messages.iter().map(TerminalDetail::english).collect();
    Some(TerminalAsk {
        ask,
        action,
        subject,
        code_source,
        rejected: None,
        rejection: None,
        details,
        detail_messages: messages,
        vault,
        confirm_word,
    })
}

/// What a client types, before the secret of a vault source nobody approved, when the
/// ask is not about one of several vaults.
const CONFIRM_WORD: &str = "yes";

/// What a terminal reads of a vault source the user has not approved: the dialog's
/// warning, as messages the client words.
fn unapproved_source_lines(unapproved: &prompt::UnapprovedVaultSource) -> Vec<TerminalDetail> {
    let source = unapproved.source.clone();
    match &unapproved.approved {
        Some(approved) => vec![
            TerminalDetail::SourceChanged { source, approved: approved.clone() },
            TerminalDetail::TypeIfYouChangedIt,
        ],
        None if unapproved.unverified => {
            vec![TerminalDetail::SourceUnverified { source }, TerminalDetail::TypeIfExpected]
        }
        None => {
            vec![TerminalDetail::SourceUnapproved { source }, TerminalDetail::TypeIfYouAddedIt]
        }
    }
}

/// What a terminal reads of an approval of vault sources: each vault with the source it
/// would read, whole, and the one the baseline names for it. The master password asked for
/// after them is that of the vault that vouches, which is said last.
fn approval_lines(sources: &[prompt::VaultSourceApproval]) -> Vec<TerminalDetail> {
    let mut lines = vec![TerminalDetail::ApprovalTrusts];
    for source in sources {
        lines.push(TerminalDetail::VaultWouldRead {
            vault: source.vault.clone(),
            identity: source.identity.clone(),
        });
        lines.push(match &source.approved {
            Some(approved) => TerminalDetail::BaselineNames { approved: approved.clone() },
            None => TerminalDetail::BaselineLacksVault,
        });
    }
    lines.push(TerminalDetail::ApprovalPassword);
    lines
}

/// What a terminal reads of a move: the two vaults, whose master password is asked for,
/// and what the dialog would mark.
fn move_lines(action: &prompt::Action, password_of: Option<&str>) -> Vec<TerminalDetail> {
    let prompt::Action::MoveItem { from, to, into, changes, left_behind, deletes_for_good, looser } =
        action
    else {
        return Vec::new();
    };
    let mut lines = vec![TerminalDetail::MoveBetween { from: from.clone(), to: to.clone() }];
    // A merge changes an item that was already there: name it, and what changes in it, by name.
    if let Some(into) = into {
        lines.push(TerminalDetail::MergedInto { item: into.clone() });
        let (named, parts): (Vec<String>, Vec<Option<prompt::ItemPart>>) = changes
            .iter()
            .filter_map(|change| match change {
                prompt::LoginChange::Named { what, part } => Some((what.clone(), part.clone())),
                _ => None,
            })
            .unzip();
        if !named.is_empty() {
            // Left empty when no name has a part, as an older daemon sends it.
            let parts = if parts.iter().any(Option::is_some) { parts } else { Vec::new() };
            lines.push(TerminalDetail::MergeChanges { changes: named, parts });
        }
    }
    if let Some(vault) = password_of {
        lines.push(TerminalDetail::MasterPasswordOf { vault: vault.to_owned() });
    }
    if *looser {
        lines.push(TerminalDetail::LooserVault { from: from.clone(), to: to.clone() });
    }
    // An original deleted for good keeps nothing.
    let kept = !*deletes_for_good;
    for part in left_behind {
        lines.push(TerminalDetail::NotMoved {
            part: match part {
                prompt::LeftBehind::History { count } => {
                    TerminalNotMoved::History { count: *count, kept }
                }
                prompt::LeftBehind::Tags { count } => {
                    TerminalNotMoved::Tags { count: *count, kept }
                }
                prompt::LeftBehind::Folder { folder } => {
                    TerminalNotMoved::Folder { folder: folder.clone() }
                }
                prompt::LeftBehind::Passphrase => TerminalNotMoved::Passphrase,
                prompt::LeftBehind::Expiry => TerminalNotMoved::Expiry,
                prompt::LeftBehind::AutoType => TerminalNotMoved::AutoType,
                prompt::LeftBehind::AutofillOnPageLoad => TerminalNotMoved::AutofillOnPageLoad,
                prompt::LeftBehind::PasswordDate => TerminalNotMoved::PasswordDate,
                prompt::LeftBehind::Icon => TerminalNotMoved::Icon,
                prompt::LeftBehind::References { count } => {
                    TerminalNotMoved::References { count: *count }
                }
                prompt::LeftBehind::Colours => TerminalNotMoved::Colours,
                prompt::LeftBehind::PluginData => TerminalNotMoved::PluginData,
                prompt::LeftBehind::QualityCheckOff => TerminalNotMoved::QualityCheckOff,
                prompt::LeftBehind::Protection { string } => {
                    TerminalNotMoved::Protection { string: string.clone() }
                }
                prompt::LeftBehind::LeftOut { what, part } => {
                    TerminalNotMoved::LeftOut { what: what.clone(), part: part.clone() }
                }
                prompt::LeftBehind::Replaced { what, part } => {
                    TerminalNotMoved::Replaced { what: what.clone(), part: part.clone() }
                }
            },
        });
    }
    if *deletes_for_good {
        lines.push(TerminalDetail::NoTrash { vault: from.clone() });
    }
    lines
}

/// What a terminal reads of a folder write: what is done to the folder, as the dialog's facts
/// say it, and what goes for good.
fn folder_lines(action: &prompt::Action) -> Vec<TerminalDetail> {
    match action {
        prompt::Action::RenameFolder { to } => vec![TerminalDetail::NewName { name: to.clone() }],
        prompt::Action::MoveFolder { into: Some(into) } => {
            vec![TerminalDetail::IntoFolder { folder: into.clone() }]
        }
        prompt::Action::MoveFolder { into: None } => vec![TerminalDetail::ToTopLevel],
        prompt::Action::TrashFolder { items } | prompt::Action::RestoreFolder { items } => {
            vec![TerminalDetail::FolderHolds { items: *items }]
        }
        prompt::Action::DeleteFolder { items } => vec![
            TerminalDetail::FolderHolds { items: *items },
            TerminalDetail::FolderDeletedForGood,
        ],
        prompt::Action::DeleteFolderKeepingItems { items } => {
            vec![TerminalDetail::FolderHolds { items: *items }, TerminalDetail::FolderItemsStay]
        }
        _ => Vec::new(),
    }
}

/// What a terminal reads of the key file a database will need: where it is, and whether
/// the agent makes it.
fn key_file_lines(key_file: Option<&str>, key_file_new: bool) -> Vec<TerminalDetail> {
    key_file
        .map(|path| TerminalDetail::KeyFile { path: path.to_owned(), made_now: key_file_new })
        .into_iter()
        .collect()
}

/// The policy of a new SSH key on one line, as the configuration writes it, with each
/// setting looser than the default marked: what the dialog shows, for a terminal.
fn policy_summary(policy: &[prompt::PolicySetting]) -> TerminalDetail {
    TerminalDetail::Policy {
        settings: policy
            .iter()
            .map(|setting| TerminalPolicySetting {
                setting: setting.setting.clone(),
                value: setting.value.clone(),
                caution: setting.caution,
            })
            .collect(),
    }
}

/// The client's answer as a dialog would have given it. A terminal offers no retention
/// or burst choice, so the agent's defaults apply.
fn prompt_response(
    request: &prompt::PromptRequest,
    answer: TerminalAnswer,
) -> prompt::PromptResponse {
    let (decision, secret) = match answer {
        TerminalAnswer::Secret { secret } => {
            (prompt::Decision::Approve, Some(prompt::Secret::new(secret.expose().to_owned())))
        }
        TerminalAnswer::Refused => (prompt::Decision::Deny, None),
    };
    prompt::PromptResponse {
        id: request.id.clone(),
        decision,
        secret,
        retention: None,
        burst: false,
        quick_unlock: None,
        sign_session: false,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::atomic::AtomicU32;

    use chaveiro_platform::ipc::Listener;
    use chaveiro_platform::paths::{Endpoint, Paths};
    use chaveiro_proto::SecretText;

    use super::*;

    /// The client end of a control connection that offered its terminal: it reads asks
    /// and writes answers as raw lines, as a client of any version would.
    struct TerminalClient {
        connection: BufReader<Stream>,
    }

    impl TerminalClient {
        /// The next ask, or `None` when the daemon closed the connection.
        fn next_ask(&mut self) -> Option<TerminalAsk> {
            let mut line = String::new();
            let read = self.connection.read_line(&mut line).ok()?;
            (read > 0).then(|| serde_json::from_str(&line).unwrap())
        }

        fn send(&mut self, line: &str) {
            self.connection.get_mut().write_all(line.as_bytes()).unwrap();
        }

        fn answer(&mut self, answer: &TerminalAnswer) {
            let line = serde_json::to_string(answer).unwrap();
            self.send(&format!("{line}\n"));
        }

        fn type_secret(&mut self, secret: &str) {
            self.answer(&TerminalAnswer::Secret { secret: SecretText::new(secret.to_owned()) });
        }
    }

    /// The daemon end of a fresh control connection; [`ConnectedPair::new`] also returns
    /// the client end. Removes the socket directory when dropped.
    struct ConnectedPair {
        daemon: Connection,
        endpoint: Endpoint,
    }

    impl ConnectedPair {
        fn new() -> (Self, TerminalClient) {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "chaveiro-agent-test-terminal-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let endpoint = if cfg!(windows) {
                Endpoint::NamedPipe(name)
            } else {
                Endpoint::UnixSocket(Paths::sandbox_base_directory().join(name).join("test.sock"))
            };
            let listener = Listener::bind(&endpoint).unwrap();
            let client = Stream::connect(&endpoint).unwrap();
            let daemon = listener.accept().unwrap();
            let pair = Self { daemon: Mutex::new(WipingBufReader::new(daemon)), endpoint };
            (pair, TerminalClient { connection: BufReader::new(client) })
        }
    }

    const PASSPHRASE: &str = "correct horse battery staple";

    fn passphrase_request(timeout_ms: u64) -> prompt::PromptRequest {
        prompt::PromptRequest {
            version: prompt::PROTOCOL_VERSION,
            id: "7".to_owned(),
            ask: prompt::Ask::Passphrase,
            subject: prompt::Subject::SshKey {
                name: "work".to_owned(),
                fingerprint: "SHA256:abc".to_owned(),
                algorithm: "ED25519".to_owned(),
                source: prompt::KeySource::File,
            },
            action: prompt::Action::Unlock,
            origin: prompt::Origin::Local,
            process: None,
            retention: Some(prompt::RetentionChoices {
                choices: vec!["never".to_owned(), "1h".to_owned()],
                default: "1h".to_owned(),
            }),
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms,
            sign_session: None,
        }
    }

    /// The daemon's side of a question: accepts [`PASSPHRASE`] and rejects anything else
    /// twice before it gives up, like the agent. Keeps every response it judged.
    struct PassphraseJudge {
        responses: Vec<prompt::PromptResponse>,
    }

    impl PassphraseJudge {
        fn respond(&mut self, response: prompt::PromptResponse) -> prompt::Verdict {
            let right =
                response.secret.as_ref().is_some_and(|secret| secret.expose() == PASSPHRASE);
            let refused = response.decision == prompt::Decision::Deny;
            self.responses.push(response);
            if right || refused {
                prompt::Verdict::Accepted
            } else if self.responses.len() < 3 {
                prompt::Verdict::Rejected {
                    message: "Wrong passphrase. Try again.".to_owned(),
                    reason: Some(prompt::Rejection::WrongPassphrase),
                }
            } else {
                prompt::Verdict::Cancelled
            }
        }
    }

    /// Asks `request` on `pair` while `play` acts as the user on its own thread. The
    /// client end closes when `play` returns.
    fn converse(
        pair: &ConnectedPair,
        request: &prompt::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        client: TerminalClient,
        play: impl FnOnce(TerminalClient) -> Vec<TerminalAsk> + Send,
    ) -> (AskOutcome, Vec<prompt::PromptResponse>, Vec<TerminalAsk>, bool) {
        converse_with(pair, true, request, cancelled, client, play)
    }

    /// [`converse`] with a client that did, or did not, offer to confirm before a secret.
    fn converse_with(
        pair: &ConnectedPair,
        client_confirms: bool,
        request: &prompt::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        client: TerminalClient,
        play: impl FnOnce(TerminalClient) -> Vec<TerminalAsk> + Send,
    ) -> (AskOutcome, Vec<prompt::PromptResponse>, Vec<TerminalAsk>, bool) {
        let terminal = ConnectionTerminal::new(&pair.daemon, client_confirms);
        let mut judge = PassphraseJudge { responses: Vec::new() };
        let (outcome, asks) = thread::scope(|scope| {
            let user = scope.spawn(move || play(client));
            let outcome = terminal.ask(request, cancelled, &mut |response| judge.respond(response));
            (outcome, user.join().unwrap())
        });
        (outcome, judge.responses, asks, terminal.out_of_step())
    }

    #[test]
    fn a_typed_secret_is_the_answer_and_a_rejection_shows_on_the_next_ask() {
        let (pair, client) = ConnectedPair::new();
        let started = Instant::now();

        let (outcome, responses, asks, out_of_step) =
            converse(&pair, &passphrase_request(10_000), &|| false, client, |mut user| {
                let first = user.next_ask().unwrap();
                user.type_secret("guess");
                let second = user.next_ask().unwrap();
                user.type_secret(PASSPHRASE);
                vec![first, second]
            });

        assert!(matches!(outcome, AskOutcome::Answered), "received: {outcome:?}");
        assert!(!out_of_step, "(answered ask): expected the connection in step");
        assert_eq!(
            asks[0],
            TerminalAsk {
                ask: TerminalSecret::Passphrase,
                action: TerminalAction::Unlock,
                subject: TerminalSubject::SshKey {
                    name: "work".to_owned(),
                    fingerprint: "SHA256:abc".to_owned(),
                    algorithm: "ED25519".to_owned(),
                },
                code_source: None,
                rejected: None,
                rejection: None,
                details: Vec::new(),
                detail_messages: Vec::new(),
                vault: None,
                confirm_word: None,
            }
        );
        assert_eq!(asks[1].rejected.as_deref(), Some("Wrong passphrase. Try again."));
        assert_eq!(
            asks[1].rejection,
            Some(prompt::Rejection::WrongPassphrase),
            "(second ask): expected the reason to travel beside its English sentence"
        );
        assert_eq!(
            asks[0].rejection, None,
            "(first ask): expected no reason before a wrong answer"
        );
        let secrets: Vec<_> = responses
            .iter()
            .map(|response| {
                (response.id.as_str(), response.secret.as_ref().map(prompt::Secret::expose))
            })
            .collect();
        assert_eq!(secrets, [("7", Some("guess")), ("7", Some(PASSPHRASE))]);
        // No retention picked: the agent applies the offer's default.
        assert!(responses.iter().all(|response| response.retention.is_none() && !response.burst));
        assert!(
            started.elapsed() >= WRONG_ANSWER_PAUSE,
            "(wrong answer): expected a pause of {WRONG_ANSWER_PAUSE:?} before the next ask"
        );
    }

    /// The agent asks one question at a time: a client that does not read its own must not
    /// keep every later one waiting.
    #[test]
    fn a_client_that_does_not_read_the_question_is_cut() {
        let (pair, client) = ConnectedPair::new();
        let mut request = passphrase_request(60_000);
        // Longer than any connection buffer, as the answers a client left unread can be.
        request.subject = prompt::Subject::VaultItem { item: "x".repeat(8 * 1024 * 1024) };
        let terminal = ConnectionTerminal::new(&pair.daemon, true);
        let (asked, ask_ended) = mpsc::channel::<()>();

        let outcome = thread::scope(|scope| {
            // The client stays connected until the question ended. After 5 s it leaves, so
            // that a question that does not end fails the test and does not hang it.
            scope.spawn(move || {
                let _ = ask_ended.recv_timeout(Duration::from_secs(5));
                drop(client);
            });
            let outcome = terminal.ask(&request, &|| false, &mut |_| prompt::Verdict::Cancelled);
            drop(asked);
            outcome
        });

        assert!(
            matches!(outcome, AskOutcome::TimedOut),
            "(question nobody reads): expected TimedOut | received: {outcome:?}"
        );
        assert!(terminal.out_of_step(), "(cut connection): expected it not used again");
    }

    #[test]
    fn a_refusal_is_a_denial_and_three_wrong_secrets_end_the_ask() {
        let (pair, client) = ConnectedPair::new();
        let (outcome, responses, _, _) =
            converse(&pair, &passphrase_request(10_000), &|| false, client, |mut user| {
                user.next_ask();
                user.answer(&TerminalAnswer::Refused);
                Vec::new()
            });
        assert!(matches!(outcome, AskOutcome::Answered), "received: {outcome:?}");
        assert_eq!(responses[0].decision, prompt::Decision::Deny);
        assert_eq!(responses[0].secret, None);

        let (pair, client) = ConnectedPair::new();
        let (outcome, responses, asks, _) =
            converse(&pair, &passphrase_request(10_000), &|| false, client, |mut user| {
                let mut asks = Vec::new();
                while let Some(ask) = user.next_ask() {
                    asks.push(ask);
                    user.type_secret("guess");
                    if asks.len() == 3 {
                        break;
                    }
                }
                asks
            });
        assert!(matches!(outcome, AskOutcome::Cancelled), "received: {outcome:?}");
        assert_eq!((responses.len(), asks.len()), (3, 3));
    }

    #[test]
    fn an_approval_of_sources_asks_the_terminal_for_the_vault_that_vouches_and_lists_each_source() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::ApproveVaultSources {
                sources: vec![
                    prompt::VaultSourceApproval {
                        vault: "work".into(),
                        identity: "vault.attacker.example (ana@example.com)".into(),
                        approved: Some("vault.work.example (ana@example.com)".into()),
                    },
                    prompt::VaultSourceApproval {
                        vault: "home".into(),
                        identity: "~/home.kdbx".into(),
                        approved: None,
                    },
                ],
            },
            subject: prompt::Subject::Vault {
                account: "ana@example.com".into(),
                server: "vault.example.com".into(),
            },
            ..passphrase_request(10_000)
        };

        let ask = terminal_ask(&request).unwrap();

        assert_eq!(
            (ask.ask, ask.action, ask.subject),
            (
                TerminalSecret::MasterPassword,
                TerminalAction::ApproveSource,
                TerminalSubject::Vault {
                    account: "ana@example.com".into(),
                    server: "vault.example.com".into()
                }
            )
        );
        let details = ask.details.join("\n");
        for expected in [
            "Vault work would read vault.attacker.example (ana@example.com)",
            "the baseline you approved names vault.work.example (ana@example.com)",
            "Vault home would read ~/home.kdbx",
            "the baseline you approved does not name this vault",
        ] {
            assert!(
                details.contains(expected),
                "(approval details): expected {expected:?} | received: {details}"
            );
        }
    }

    #[test]
    fn a_move_reads_as_both_vaults_and_what_the_dialog_would_mark() {
        let action = prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: None,
            changes: Vec::new(),
            left_behind: vec![prompt::LeftBehind::Folder { folder: "Servers".into() }],
            deletes_for_good: true,
            looser: true,
        };
        assert_eq!(
            english(&move_lines(&action, Some("home"))),
            [
                "From vault \"home\" to vault \"work\".",
                "The master password of vault \"home\" approves it.",
                "Vault \"work\" asks less before it releases a secret than \"home\".",
                "Not moved: the folder \"Servers\"; the new item is in none.",
                "Vault \"home\" has no trash: the original is deleted for good once the copy \
                 reads back.",
            ]
        );
        assert!(move_lines(&prompt::Action::DeleteItem, None).is_empty());
    }

    #[test]
    fn a_merge_reads_as_the_item_it_goes_into_and_the_names_of_what_changes() {
        let action = prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes: vec![
                prompt::LoginChange::Named {
                    what: "password".into(),
                    part: Some(prompt::ItemPart::Password),
                },
                prompt::LoginChange::Named {
                    what: "password history".into(),
                    part: Some(prompt::ItemPart::PasswordHistory),
                },
            ],
            left_behind: Vec::new(),
            deletes_for_good: false,
            looser: false,
        };
        assert_eq!(
            english(&move_lines(&action, None)),
            [
                "From vault \"home\" to vault \"work\".",
                "Merged into the item \"GitHub (work)\".",
                "Changes in it: password, password history.",
            ]
        );
        assert_eq!(
            move_lines(&action, None),
            [
                TerminalDetail::MoveBetween { from: "home".into(), to: "work".into() },
                TerminalDetail::MergedInto { item: "GitHub (work)".into() },
                TerminalDetail::MergeChanges {
                    changes: vec!["password".into(), "password history".into()],
                    parts: vec![
                        Some(prompt::ItemPart::Password),
                        Some(prompt::ItemPart::PasswordHistory),
                    ],
                },
            ],
            "(merge): expected each line as a message, with the part each name stands for"
        );
    }

    #[test]
    fn a_merge_name_without_a_part_sends_no_parts_at_all() {
        let action = prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes: vec![prompt::LoginChange::Named { what: "password".into(), part: None }],
            left_behind: Vec::new(),
            deletes_for_good: false,
            looser: false,
        };
        assert_eq!(
            move_lines(&action, None)[2],
            TerminalDetail::MergeChanges { changes: vec!["password".into()], parts: Vec::new() },
            "(merge): expected the same message an older daemon sends"
        );
    }

    #[test]
    fn what_a_merge_leaves_out_or_replaces_carries_its_part_to_the_terminal() {
        let action = prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("Visa (work)".into()),
            changes: Vec::new(),
            left_behind: vec![
                prompt::LeftBehind::LeftOut {
                    what: "field \u{201c}team\u{201d}".into(),
                    part: Some(prompt::ItemPart::Field { name: "team".into() }),
                },
                prompt::LeftBehind::Replaced {
                    what: "card number".into(),
                    part: Some(prompt::ItemPart::CardNumber),
                },
            ],
            deletes_for_good: false,
            looser: false,
        };
        let lines = move_lines(&action, None);
        assert_eq!(
            lines[2..],
            [
                TerminalDetail::NotMoved {
                    part: TerminalNotMoved::LeftOut {
                        what: "field \u{201c}team\u{201d}".into(),
                        part: Some(prompt::ItemPart::Field { name: "team".into() }),
                    },
                },
                TerminalDetail::NotMoved {
                    part: TerminalNotMoved::Replaced {
                        what: "card number".into(),
                        part: Some(prompt::ItemPart::CardNumber),
                    },
                },
            ],
            "(merge): expected the parts carried beside the English names"
        );
    }

    #[test]
    fn a_value_a_merge_leaves_out_is_named_in_the_terminal() {
        let action = prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes: Vec::new(),
            left_behind: vec![prompt::LeftBehind::LeftOut { what: "notes".into(), part: None }],
            deletes_for_good: false,
            looser: false,
        };
        let lines = english(&move_lines(&action, None));
        assert!(
            lines.contains(
                &"Not moved: the notes; the item it merges into keeps its own.".to_owned()
            ),
            "(terminal): expected the notes named as left out | received: {lines:?}"
        );
    }

    #[test]
    fn a_secret_a_merge_replaces_is_named_in_the_terminal_as_not_kept() {
        let action = prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("Visa (work)".into()),
            changes: Vec::new(),
            left_behind: vec![prompt::LeftBehind::Replaced {
                what: "card number".into(),
                part: None,
            }],
            deletes_for_good: false,
            looser: false,
        };
        let lines = english(&move_lines(&action, None));
        assert!(
            lines.contains(
                &"Replaced in the item it merges into: card number; the old value is not kept \
                  anywhere."
                    .to_owned()
            ),
            "(terminal): expected the card number named as replaced | received: {lines:?}"
        );
    }

    #[test]
    fn a_folder_write_asks_the_terminal_naming_the_folder_and_what_is_done_to_it() {
        let folder = prompt::Subject::VaultFolder { folder: "Work/Bank".to_owned() };
        for (action, expected, details) in [
            (
                prompt::Action::RenameFolder { to: "Money".into() },
                TerminalAction::Rename,
                vec!["New name: \"Money\".".to_owned()],
            ),
            (
                prompt::Action::MoveFolder { into: Some("Home".into()) },
                TerminalAction::Move,
                vec!["Into the folder \"Home\".".to_owned()],
            ),
            (
                prompt::Action::MoveFolder { into: None },
                TerminalAction::Move,
                vec!["To the top level.".to_owned()],
            ),
            (
                prompt::Action::TrashFolder { items: 3 },
                TerminalAction::Trash,
                vec!["The folder holds 3 item(s).".to_owned()],
            ),
            (
                prompt::Action::RestoreFolder { items: 0 },
                TerminalAction::Restore,
                vec!["The folder holds 0 item(s).".to_owned()],
            ),
            (
                prompt::Action::DeleteFolder { items: 2 },
                TerminalAction::Delete,
                vec![
                    "The folder holds 2 item(s).".to_owned(),
                    "The database has no recycle bin turned on: the folder and everything in it \
                     are deleted for good."
                        .to_owned(),
                ],
            ),
        ] {
            let request = prompt::PromptRequest {
                ask: prompt::Ask::MasterPassword,
                action: action.clone(),
                subject: folder.clone(),
                ..passphrase_request(10_000)
            };
            let ask = terminal_ask(&request).unwrap();
            assert_eq!(
                (ask.ask, ask.action, ask.subject, ask.details),
                (
                    TerminalSecret::MasterPassword,
                    expected,
                    TerminalSubject::VaultFolder { folder: "Work/Bank".to_owned() },
                    details
                ),
                "(terminal ask for {action:?})"
            );
        }
        assert!(folder_lines(&prompt::Action::TrashItem).is_empty());
    }

    #[test]
    fn starting_a_program_asks_the_terminal_naming_it_and_its_fields() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::RunProgram {
                fields: vec![prompt::ProgramField {
                    variable: "GH_TOKEN".to_owned(),
                    item: "GitHub".to_owned(),
                    field: "password".to_owned(),
                }],
            },
            subject: prompt::Subject::Program { program: "/usr/bin/gh".to_owned() },
            ..passphrase_request(10_000)
        };

        let ask = terminal_ask(&request).unwrap();

        assert_eq!(
            (ask.action, ask.subject),
            (
                TerminalAction::Run,
                TerminalSubject::Program {
                    program: "/usr/bin/gh".to_owned(),
                    fields: vec!["GH_TOKEN: password of GitHub".to_owned()],
                }
            )
        );
    }

    #[test]
    fn emptying_the_trash_asks_the_terminal_naming_the_database_and_what_goes_for_good() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::EmptyTrash { items: 4, folders: 1 },
            subject: prompt::Subject::Database { path: "~/vault.kdbx".to_owned() },
            ..passphrase_request(10_000)
        };

        let ask = terminal_ask(&request).unwrap();

        assert_eq!(
            (ask.ask, ask.action, ask.subject, ask.details),
            (
                TerminalSecret::MasterPassword,
                TerminalAction::EmptyTrash,
                TerminalSubject::Database { path: "~/vault.kdbx".to_owned() },
                vec![
                    "The recycle bin holds 4 item(s) and 1 folder(s).".to_owned(),
                    "All of it is deleted for good: nothing can restore it afterwards.".to_owned(),
                ]
            ),
            "(terminal ask for emptying the trash)"
        );
    }

    #[test]
    fn a_settings_change_asks_the_terminal_with_a_line_per_setting_and_marks_a_loosening() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::ChangeDatabaseSettings {
                changes: vec![
                    prompt::PolicyChange {
                        setting: "key-derivation".into(),
                        from: "Argon2id, 64 MiB".into(),
                        to: "Argon2id, 16 MiB".into(),
                        loosens: true,
                    },
                    prompt::PolicyChange {
                        setting: "name".into(),
                        from: "Home".into(),
                        to: "Work".into(),
                        loosens: false,
                    },
                ],
            },
            subject: prompt::Subject::Database { path: "~/vault.kdbx".to_owned() },
            ..passphrase_request(10_000)
        };

        let ask = terminal_ask(&request).unwrap();

        assert_eq!(
            (ask.ask, ask.action, ask.details),
            (
                TerminalSecret::MasterPassword,
                TerminalAction::ChangeSettings,
                vec![
                    "key-derivation: Argon2id, 64 MiB -> Argon2id, 16 MiB (loosens)".to_owned(),
                    "name: Home -> Work".to_owned(),
                ]
            ),
            "(terminal ask for a settings change)"
        );
    }

    #[test]
    fn history_left_behind_is_kept_only_by_an_original_that_goes_to_the_trash() {
        let action = |deletes_for_good| prompt::Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: None,
            changes: Vec::new(),
            left_behind: vec![
                prompt::LeftBehind::History { count: 2 },
                prompt::LeftBehind::Tags { count: 1 },
            ],
            deletes_for_good,
            looser: false,
        };
        let trashed = move_lines(&action(false), None);
        assert_eq!(
            english(&trashed[1..3]),
            [
                "Not moved: 2 earlier version(s), kept with the original.",
                "Not moved: 1 tag(s), kept with the original.",
            ]
        );
        assert_eq!(
            trashed[1],
            TerminalDetail::NotMoved { part: TerminalNotMoved::History { count: 2, kept: true } }
        );
        let deleted = move_lines(&action(true), None);
        assert_eq!(
            english(&deleted[1..3]),
            ["Not moved: 2 earlier version(s).", "Not moved: 1 tag(s)."],
            "(deleted for good): expected nothing said to be kept"
        );
        assert_eq!(
            deleted[2],
            TerminalDetail::NotMoved { part: TerminalNotMoved::Tags { count: 1, kept: false } }
        );
    }

    #[test]
    fn a_yes_or_no_question_is_never_sent_to_a_terminal() {
        let (pair, mut client) = ConnectedPair::new();
        let confirm =
            prompt::PromptRequest { ask: prompt::Ask::Confirm, ..passphrase_request(10_000) };
        let outcome =
            ConnectionTerminal::new(&pair.daemon, true)
                .ask(&confirm, &|| false, &mut |_| prompt::Verdict::Accepted);

        assert!(
            matches!(&outcome, AskOutcome::Failed(reason) if reason.contains("received: Confirm")),
            "(confirm): expected a failure naming the question | received: {outcome:?}"
        );
        drop(pair);
        assert!(client.next_ask().is_none(), "(confirm): expected nothing written");
    }

    #[test]
    fn an_unanswered_ask_times_out_and_leaves_the_connection_out_of_step() {
        let (pair, client) = ConnectedPair::new();
        let (outcome, responses, _, out_of_step) =
            converse(&pair, &passphrase_request(100), &|| false, client, |mut user| {
                let ask = user.next_ask().unwrap();
                // Open, and silent, until well past the timeout.
                thread::sleep(Duration::from_millis(400));
                vec![ask]
            });
        assert!(matches!(outcome, AskOutcome::TimedOut), "received: {outcome:?}");
        assert!(responses.is_empty());
        assert!(out_of_step, "(timed-out ask): expected the connection marked out of step");
    }

    #[test]
    fn an_answer_stalled_mid_line_cuts_the_connection_after_a_grace() {
        let (pair, client) = ConnectedPair::new();
        let started = Instant::now();
        let (outcome, _, _, out_of_step) =
            converse(&pair, &passphrase_request(100), &|| false, client, |mut user| {
                let ask = user.next_ask().unwrap();
                user.send("{\"answer\":\"secret\",\"sec");
                // Open until well past the timeout and its grace.
                thread::sleep(Duration::from_millis(100) + LINE_GRACE * 4);
                vec![ask]
            });
        assert!(matches!(outcome, AskOutcome::TimedOut), "received: {outcome:?}");
        assert!(out_of_step);
        assert!(started.elapsed() >= Duration::from_millis(100) + LINE_GRACE / 2);
    }

    #[test]
    fn a_client_that_goes_away_cancels_the_ask() {
        let (pair, client) = ConnectedPair::new();
        let (outcome, responses, _, _) =
            converse(&pair, &passphrase_request(10_000), &|| false, client, |mut user| {
                user.next_ask();
                // The client end closes on return, as when the user presses Ctrl+C.
                Vec::new()
            });
        assert!(matches!(outcome, AskOutcome::Cancelled), "received: {outcome:?}");
        assert!(responses.is_empty());

        let (pair, client) = ConnectedPair::new();
        let gone = AtomicBool::new(false);
        let (outcome, _, _, out_of_step) = converse(
            &pair,
            &passphrase_request(10_000),
            &|| gone.load(Ordering::SeqCst),
            client,
            |mut user| {
                let ask = user.next_ask().unwrap();
                gone.store(true, Ordering::SeqCst);
                // Kept open: only the cancel check says the asker is gone.
                thread::sleep(POLL_INTERVAL * 4);
                vec![ask]
            },
        );
        assert!(matches!(outcome, AskOutcome::Cancelled), "received: {outcome:?}");
        assert!(out_of_step);
    }

    #[test]
    fn a_code_ask_names_where_the_code_is() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::Code,
            action: prompt::Action::Login,
            subject: prompt::Subject::Vault {
                account: "me@example.com".to_owned(),
                server: "https://vault.example.com".to_owned(),
            },
            code_source: Some(prompt::CodeSource::Email {
                address: Some("m***@example.com".to_owned()),
            }),
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&request).unwrap();
        assert_eq!(
            (ask.ask, ask.action, ask.code_source),
            (
                TerminalSecret::Code,
                TerminalAction::Login,
                Some(TerminalCodeSource::Email { address: Some("m***@example.com".to_owned()) })
            )
        );
        let reveal = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::Reveal,
            subject: prompt::Subject::VaultField {
                item: "mail".to_owned(),
                field: "password".to_owned(),
            },
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&reveal).unwrap();
        assert_eq!(
            ask.subject,
            TerminalSubject::VaultField { item: "mail".to_owned(), field: "password".to_owned() }
        );
    }

    #[test]
    fn an_ask_beside_several_vaults_names_its_vault_on_the_terminal() {
        let (pair, client) = ConnectedPair::new();
        // The agent strips the vault from a request to an approver that does not read it.
        assert!(
            ConnectionTerminal::new(&pair.daemon, true).supports().vault_names,
            "(terminal approver): expected it to read the vault of a request"
        );
        let unlock = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::Unlock,
            subject: prompt::Subject::Vault {
                account: "ana@example.com".to_owned(),
                server: "https://vault.example.com".to_owned(),
            },
            vault: Some("work".to_owned()),
            ..passphrase_request(10_000)
        };

        let (outcome, _, asks, _) = converse(&pair, &unlock, &|| false, client, |mut user| {
            let ask = user.next_ask().unwrap();
            user.type_secret(PASSPHRASE);
            vec![ask]
        });

        assert!(matches!(outcome, AskOutcome::Answered), "received: {outcome:?}");
        assert_eq!(
            asks[0].vault.as_deref(),
            Some("work"),
            "(unlock beside several vaults): expected the ask to name the vault"
        );
        let only_vault = terminal_ask(&prompt::PromptRequest { vault: None, ..unlock }).unwrap();
        assert_eq!(only_vault.vault, None, "(unlock of the only vault): expected no vault");
    }

    #[test]
    fn a_vault_write_asks_the_terminal_for_the_master_password_naming_the_item() {
        let item = prompt::Subject::VaultItem { item: "GitHub".to_owned() };
        for (action, expected) in [
            (prompt::Action::SaveLogin { new: true, changes: Vec::new() }, TerminalAction::Save),
            (prompt::Action::TrashItem, TerminalAction::Trash),
            (prompt::Action::DeleteItem, TerminalAction::Delete),
            (
                prompt::Action::SaveItem {
                    kind: prompt::ItemKind::Card,
                    new: true,
                    changes: Vec::new(),
                },
                TerminalAction::SaveItem,
            ),
            (prompt::Action::RestoreItem, TerminalAction::Restore),
        ] {
            let request = prompt::PromptRequest {
                ask: prompt::Ask::MasterPassword,
                action,
                subject: item.clone(),
                ..passphrase_request(10_000)
            };
            let ask = terminal_ask(&request).unwrap();
            assert_eq!(
                (ask.ask, ask.action, ask.subject),
                (
                    TerminalSecret::MasterPassword,
                    expected,
                    TerminalSubject::VaultItem { item: "GitHub".to_owned() }
                )
            );
        }
        let shared = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::TrashItem,
            subject: prompt::Subject::OrganizationItem {
                item: "GitHub".to_owned(),
                organization: "Acme".to_owned(),
            },
            ..passphrase_request(10_000)
        };
        assert_eq!(
            terminal_ask(&shared).unwrap().subject,
            TerminalSubject::OrganizationItem {
                item: "GitHub".to_owned(),
                organization: "Acme".to_owned(),
            }
        );
        // A yes or no is never put to a terminal.
        let confirm = prompt::PromptRequest {
            ask: prompt::Ask::Confirm,
            action: prompt::Action::TrashItem,
            subject: item,
            ..passphrase_request(10_000)
        };
        assert_eq!(terminal_ask(&confirm), None);
    }

    #[test]
    fn a_new_ssh_key_asks_the_terminal_with_its_policy_on_one_line() {
        let setting = |setting: &str, value: &str, caution: bool| prompt::PolicySetting {
            setting: setting.into(),
            value: value.into(),
            caution,
        };
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::SaveSshKey {
                algorithm: "ED25519".into(),
                fingerprint: None,
                policy: vec![
                    setting("gate", "none", true),
                    setting("retain", "never", false),
                    setting("origins", "[local, wsl]", true),
                ],
                folder: None,
            },
            subject: prompt::Subject::VaultItem { item: "laptop".to_owned() },
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&request).unwrap();
        assert_eq!(ask.action, TerminalAction::SaveSshKey);
        assert_eq!(
            ask.details,
            ["Policy: gate none (looser than the default); retain never; origins [local, wsl] \
                 (looser than the default)"]
        );
    }

    #[test]
    fn a_new_ssh_key_in_a_folder_names_the_folder_to_the_terminal() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::SaveSshKey {
                algorithm: "ED25519".into(),
                fingerprint: None,
                policy: Vec::new(),
                folder: Some("Work/Servers".into()),
            },
            subject: prompt::Subject::VaultItem { item: "laptop".to_owned() },
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&request).unwrap();
        assert_eq!(
            ask.details.last().map(String::as_str),
            Some("Folder: \"Work/Servers\"."),
            "(terminal details): expected the folder last | received: {:?}",
            ask.details
        );
    }

    #[test]
    fn a_restored_ssh_key_asks_the_terminal_with_its_key_and_policy() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::RestoreSshKey {
                algorithm: "ED25519".into(),
                fingerprint: "SHA256:abc".into(),
                policy: vec![prompt::PolicySetting {
                    setting: "gate".into(),
                    value: "none".into(),
                    caution: true,
                }],
            },
            subject: prompt::Subject::VaultItem { item: "deploy".to_owned() },
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&request).unwrap();
        assert_eq!(ask.action, TerminalAction::RestoreSshKey);
        assert_eq!(
            ask.details,
            ["Key: ED25519 SHA256:abc", "Policy: gate none (looser than the default)"]
        );
    }

    #[test]
    fn a_new_database_asks_the_terminal_for_a_new_password_with_its_key_file() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::NewPassword,
            action: prompt::Action::CreateDatabase {
                key_file: Some("/home/ana/vault.keyx".into()),
                key_file_new: true,
                key_derivation: "Argon2id".into(),
            },
            subject: prompt::Subject::Database { path: "/home/ana/vault.kdbx".to_owned() },
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&request).unwrap();
        assert_eq!(
            (ask.ask, ask.action, &ask.subject),
            (
                TerminalSecret::NewPassword,
                TerminalAction::CreateDatabase,
                &TerminalSubject::Database { path: "/home/ana/vault.kdbx".into() }
            ),
            "(new database): (secret, action, subject)"
        );
        assert_eq!(
            ask.details,
            [
                "Key file: /home/ana/vault.keyx (made now: keep a copy, the database opens only \
                 with it)",
                "Key derivation: Argon2id"
            ]
        );
    }

    #[test]
    fn a_key_change_tells_the_terminal_what_stays_and_what_goes() {
        let request = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::ChangeMasterKey {
                new_password: false,
                key_file: None,
                key_file_new: false,
                remove_key_file: true,
            },
            subject: prompt::Subject::Database { path: "/home/ana/vault.kdbx".to_owned() },
            ..passphrase_request(10_000)
        };
        let ask = terminal_ask(&request).unwrap();
        assert_eq!(ask.action, TerminalAction::ChangeKey);
        assert_eq!(
            ask.details,
            ["The master password stays.", "The database will need no key file."]
        );
        assert_eq!(english(&key_file_lines(Some("/k.keyx"), false)), ["Key file: /k.keyx"]);
        assert!(key_file_lines(None, true).is_empty(), "(no key file): expected no line");
    }

    /// #301: a terminal reads where the secret goes first, as the dialog shows it.
    #[test]
    fn an_unapproved_vault_source_is_the_first_thing_a_terminal_reads() {
        let changed = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::ChangeMasterKey {
                new_password: false,
                key_file: None,
                key_file_new: false,
                remove_key_file: false,
            },
            subject: prompt::Subject::Database { path: "/home/ana/other.kdbx".to_owned() },
            unapproved_source: Some(prompt::UnapprovedVaultSource {
                source: "/home/ana/other.kdbx".to_owned(),
                approved: Some("/home/ana/vault.kdbx".to_owned()),
                identity: String::new(),
                audit_words: None,
                unverified: false,
            }),
            ..passphrase_request(10_000)
        };
        assert_eq!(
            terminal_ask(&changed).unwrap().details,
            [
                "Warning: this vault now reads /home/ana/other.kdbx. The configuration you last \
                 approved had it read /home/ana/vault.kdbx.",
                "Type the secret only if you made this change yourself.",
                "The master password stays.",
            ]
        );
        let new = prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::Login,
            subject: prompt::Subject::Vault {
                account: "ana@example.com".to_owned(),
                server: "https://v".to_owned(),
            },
            unapproved_source: Some(prompt::UnapprovedVaultSource {
                source: "https://v".to_owned(),
                approved: None,
                identity: String::new(),
                audit_words: None,
                unverified: false,
            }),
            ..passphrase_request(10_000)
        };
        assert_eq!(
            terminal_ask(&new).unwrap().details,
            [
                "Warning: no configuration you approved names this vault, which reads https://v.",
                "Type the secret only if you added this vault yourself.",
            ]
        );
    }

    /// A vault login at a source nobody approved, which asks for the word first.
    fn unapproved_login_request(vault: Option<&str>) -> prompt::PromptRequest {
        prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action: prompt::Action::Login,
            subject: prompt::Subject::Vault {
                account: "ana@example.com".to_owned(),
                server: "https://v".to_owned(),
            },
            vault: vault.map(str::to_owned),
            unapproved_source: Some(prompt::UnapprovedVaultSource {
                source: "https://v".to_owned(),
                approved: None,
                identity: String::new(),
                audit_words: None,
                unverified: false,
            }),
            ..passphrase_request(10_000)
        }
    }

    /// #313: an unapproved source asks the user to type a word first: the vault's name
    /// beside several vaults, "yes" otherwise. Any other ask has none.
    #[test]
    fn an_unapproved_vault_source_asks_for_a_word_before_the_secret() {
        let one = terminal_ask(&unapproved_login_request(None)).unwrap();
        assert_eq!(one.confirm_word.as_deref(), Some("yes"), "(one vault): {one:?}");
        let several = terminal_ask(&unapproved_login_request(Some("work"))).unwrap();
        assert_eq!(several.confirm_word.as_deref(), Some("work"), "(several vaults): {several:?}");
        let approved = terminal_ask(&prompt::PromptRequest {
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            ..unapproved_login_request(None)
        })
        .unwrap();
        assert_eq!(approved.confirm_word, None, "(approved source): expected no step");
    }

    /// #313: a client that did not offer the step would read the ask without it and skip
    /// it, so it is asked nothing: the request fails with what to do, and the connection
    /// stays in step.
    #[test]
    fn a_client_that_cannot_confirm_is_asked_nothing_about_an_unapproved_source() {
        let (pair, mut client) = ConnectedPair::new();
        let terminal = ConnectionTerminal::new(&pair.daemon, false);
        let mut responses = 0;
        let outcome = terminal.ask(&unapproved_login_request(None), &|| false, &mut |_| {
            responses += 1;
            prompt::Verdict::Accepted
        });
        let AskOutcome::Failed(reason) = &outcome else {
            panic!("(client without the step): expected a failure | received: {outcome:?}");
        };
        assert!(
            reason.contains("update chaveiro, or answer in the agent's dialog"),
            "(failure): expected what to do | received: {reason}"
        );
        assert_eq!(responses, 0, "(client without the step): expected no response judged");
        assert!(
            !terminal.out_of_step(),
            "(refused before asking): expected the connection in step"
        );
        drop(pair);
        assert!(client.next_ask().is_none(), "(client without the step): expected nothing written");

        // The same client is asked everything that has no step.
        let (pair, client) = ConnectedPair::new();
        let (outcome, ..) = converse_with(
            &pair,
            false,
            &passphrase_request(10_000),
            &|| false,
            client,
            |mut user| {
                let ask = user.next_ask().unwrap();
                user.type_secret(PASSPHRASE);
                vec![ask]
            },
        );
        assert!(matches!(outcome, AskOutcome::Answered), "(no step needed): received {outcome:?}");
    }

    /// #313: the ask carries the word on the first line and not again once the user got
    /// past it and typed a wrong secret.
    #[test]
    fn the_word_is_asked_once_and_not_again_after_a_wrong_secret() {
        let (pair, client) = ConnectedPair::new();
        let (outcome, _, asks, _) =
            converse(&pair, &unapproved_login_request(None), &|| false, client, |mut user| {
                let first = user.next_ask().unwrap();
                user.type_secret("guess");
                let second = user.next_ask().unwrap();
                user.type_secret(PASSPHRASE);
                vec![first, second]
            });
        assert!(matches!(outcome, AskOutcome::Answered), "received: {outcome:?}");
        assert_eq!(asks[0].confirm_word.as_deref(), Some("yes"), "(first ask): {:?}", asks[0]);
        assert_eq!(asks[1].confirm_word, None, "(ask after a wrong secret): {:?}", asks[1]);
        assert!(asks[1].rejected.is_some(), "(second ask): expected it to say why");
    }

    #[test]
    fn a_policy_edit_is_never_put_to_a_terminal_even_with_a_secret() {
        let edit = prompt::PromptRequest {
            action: prompt::Action::ChangePolicy { changes: Vec::new() },
            ..passphrase_request(10_000)
        };
        assert_eq!(
            terminal_ask(&edit),
            None,
            "(policy edit asking for a passphrase): expected no terminal question"
        );
    }

    #[test]
    fn a_loosening_reload_is_never_put_to_a_terminal_even_with_a_secret() {
        let reload = prompt::PromptRequest {
            action: prompt::Action::ReloadConfiguration {
                keys: Vec::new(),
                settings: Vec::new(),
                passphrase_of: None,
                first_vault: false,
            },
            subject: prompt::Subject::Configuration { path: "config.toml".to_owned() },
            ..passphrase_request(10_000)
        };
        assert_eq!(
            terminal_ask(&reload),
            None,
            "(reload asking for a passphrase): expected no terminal question"
        );
    }

    /// The English line of each message.
    fn english(lines: &[TerminalDetail]) -> Vec<String> {
        lines.iter().map(TerminalDetail::english).collect()
    }

    /// A master password ask of `action` about a database, with no vault source in doubt.
    fn detailed_request(action: prompt::Action) -> prompt::PromptRequest {
        prompt::PromptRequest {
            ask: prompt::Ask::MasterPassword,
            action,
            subject: prompt::Subject::Database { path: "/home/ana/vault.kdbx".to_owned() },
            ..passphrase_request(10_000)
        }
    }

    /// #394: every line of an ask is also a message the client words in its own language,
    /// and the English `details` are the words of those messages, so a client that reads
    /// none shows the same lines.
    #[test]
    fn an_ask_sends_each_detail_line_as_a_message_and_as_its_english_words() {
        let policy = vec![prompt::PolicySetting {
            setting: "gate".into(),
            value: "none".into(),
            caution: true,
        }];
        let policy_message = TerminalDetail::Policy {
            settings: vec![TerminalPolicySetting {
                setting: "gate".into(),
                value: "none".into(),
                caution: true,
            }],
        };
        let cases = [
            (
                prompt::Action::SaveSshKey {
                    algorithm: "ED25519".into(),
                    fingerprint: None,
                    policy: policy.clone(),
                    folder: Some("Work".into()),
                },
                vec![policy_message.clone(), TerminalDetail::Folder { folder: "Work".into() }],
            ),
            (
                prompt::Action::RestoreSshKey {
                    algorithm: "ED25519".into(),
                    fingerprint: "SHA256:abc".into(),
                    policy,
                },
                vec![
                    TerminalDetail::Key {
                        algorithm: "ED25519".into(),
                        fingerprint: "SHA256:abc".into(),
                    },
                    policy_message,
                ],
            ),
            (
                prompt::Action::CreateDatabase {
                    key_file: Some("/k.keyx".into()),
                    key_file_new: true,
                    key_derivation: "Argon2id".into(),
                },
                vec![
                    TerminalDetail::KeyFile { path: "/k.keyx".into(), made_now: true },
                    TerminalDetail::KeyDerivation { key_derivation: "Argon2id".into() },
                ],
            ),
            (
                prompt::Action::ChangeMasterKey {
                    new_password: false,
                    key_file: None,
                    key_file_new: false,
                    remove_key_file: true,
                },
                vec![TerminalDetail::MasterPasswordStays, TerminalDetail::NoKeyFileNeeded],
            ),
            (
                prompt::Action::ApproveVaultSources {
                    sources: vec![
                        prompt::VaultSourceApproval {
                            vault: "work".into(),
                            identity: "https://w".into(),
                            approved: Some("https://old".into()),
                        },
                        prompt::VaultSourceApproval {
                            vault: "home".into(),
                            identity: "~/h.kdbx".into(),
                            approved: None,
                        },
                    ],
                },
                vec![
                    TerminalDetail::ApprovalTrusts,
                    TerminalDetail::VaultWouldRead {
                        vault: "work".into(),
                        identity: "https://w".into(),
                    },
                    TerminalDetail::BaselineNames { approved: "https://old".into() },
                    TerminalDetail::VaultWouldRead {
                        vault: "home".into(),
                        identity: "~/h.kdbx".into(),
                    },
                    TerminalDetail::BaselineLacksVault,
                    TerminalDetail::ApprovalPassword,
                ],
            ),
            (
                prompt::Action::RenameFolder { to: "Money".into() },
                vec![TerminalDetail::NewName { name: "Money".into() }],
            ),
            (
                prompt::Action::MoveFolder { into: Some("Home".into()) },
                vec![TerminalDetail::IntoFolder { folder: "Home".into() }],
            ),
            (prompt::Action::MoveFolder { into: None }, vec![TerminalDetail::ToTopLevel]),
            (
                prompt::Action::TrashFolder { items: 3 },
                vec![TerminalDetail::FolderHolds { items: 3 }],
            ),
            (
                prompt::Action::DeleteFolderKeepingItems { items: 1 },
                vec![TerminalDetail::FolderHolds { items: 1 }, TerminalDetail::FolderItemsStay],
            ),
            (
                prompt::Action::DeleteFolder { items: 2 },
                vec![
                    TerminalDetail::FolderHolds { items: 2 },
                    TerminalDetail::FolderDeletedForGood,
                ],
            ),
            (
                prompt::Action::EmptyTrash { items: 4, folders: 1 },
                vec![
                    TerminalDetail::RecycleBinHolds { items: 4, folders: 1 },
                    TerminalDetail::RecycleBinDeletedForGood,
                ],
            ),
            (
                prompt::Action::RestoreHistory {
                    number: 2,
                    saved: Some("2026-12-01 10:00:00 UTC".into()),
                    fields: vec!["password".into()],
                },
                vec![
                    TerminalDetail::VersionRestored {
                        number: 2,
                        saved: Some("2026-12-01 10:00:00 UTC".into()),
                        fields: vec!["password".into()],
                    },
                    TerminalDetail::CurrentGoesToHistory,
                ],
            ),
            (
                prompt::Action::RemoveHistory { number: Some(2), versions: 5, saved: None },
                vec![
                    TerminalDetail::VersionRemoved { number: 2, saved: None },
                    TerminalDetail::VersionsDeletedForGood,
                ],
            ),
            (
                prompt::Action::RemoveHistory { number: None, versions: 5, saved: None },
                vec![
                    TerminalDetail::VersionsRemoved { versions: 5 },
                    TerminalDetail::VersionsDeletedForGood,
                ],
            ),
            (
                prompt::Action::ChangeDatabaseSettings {
                    changes: vec![prompt::PolicyChange {
                        setting: "name".into(),
                        from: "Home".into(),
                        to: "Work".into(),
                        loosens: false,
                    }],
                },
                vec![TerminalDetail::SettingChanged {
                    setting: "name".into(),
                    from: "Home".into(),
                    to: "Work".into(),
                    loosens: false,
                }],
            ),
            (
                prompt::Action::MoveItem {
                    from: "home".into(),
                    to: "work".into(),
                    into: None,
                    changes: Vec::new(),
                    left_behind: vec![
                        prompt::LeftBehind::Passphrase,
                        prompt::LeftBehind::Expiry,
                        prompt::LeftBehind::AutoType,
                        prompt::LeftBehind::AutofillOnPageLoad,
                        prompt::LeftBehind::PasswordDate,
                        prompt::LeftBehind::Icon,
                        prompt::LeftBehind::Colours,
                        prompt::LeftBehind::PluginData,
                        prompt::LeftBehind::QualityCheckOff,
                        prompt::LeftBehind::References { count: 3 },
                        prompt::LeftBehind::Protection { string: "Notes".into() },
                        prompt::LeftBehind::LeftOut { what: "notes".into(), part: None },
                    ],
                    deletes_for_good: true,
                    looser: true,
                },
                [
                    TerminalDetail::MoveBetween { from: "home".into(), to: "work".into() },
                    TerminalDetail::MasterPasswordOf { vault: "work".into() },
                    TerminalDetail::LooserVault { from: "home".into(), to: "work".into() },
                ]
                .into_iter()
                .chain(
                    [
                        TerminalNotMoved::Passphrase,
                        TerminalNotMoved::Expiry,
                        TerminalNotMoved::AutoType,
                        TerminalNotMoved::AutofillOnPageLoad,
                        TerminalNotMoved::PasswordDate,
                        TerminalNotMoved::Icon,
                        TerminalNotMoved::Colours,
                        TerminalNotMoved::PluginData,
                        TerminalNotMoved::QualityCheckOff,
                        TerminalNotMoved::References { count: 3 },
                        TerminalNotMoved::Protection { string: "Notes".into() },
                        TerminalNotMoved::LeftOut { what: "notes".into(), part: None },
                    ]
                    .map(|part| TerminalDetail::NotMoved { part }),
                )
                .chain([TerminalDetail::NoTrash { vault: "home".into() }])
                .collect(),
            ),
        ];
        for (action, expected) in cases {
            let mut request = detailed_request(action.clone());
            // The vault the ask names beside several is the one whose password approves a move.
            request.vault = Some("work".to_owned());
            let ask = terminal_ask(&request).unwrap();
            assert_eq!(ask.detail_messages, expected, "(messages of {action:?})");
            assert_eq!(ask.details, english(&expected), "(english lines of {action:?})");
        }
    }

    /// #394: the three warnings of a source nobody approved, and what each says to do.
    #[test]
    fn the_warning_of_an_unapproved_source_is_sent_as_messages_too() {
        let unapproved = |approved: Option<&str>, unverified| prompt::UnapprovedVaultSource {
            source: "/b.kdbx".to_owned(),
            approved: approved.map(str::to_owned),
            identity: String::new(),
            audit_words: None,
            unverified,
        };
        for (source, expected) in [
            (
                unapproved(Some("/a.kdbx"), false),
                [
                    TerminalDetail::SourceChanged {
                        source: "/b.kdbx".into(),
                        approved: "/a.kdbx".into(),
                    },
                    TerminalDetail::TypeIfYouChangedIt,
                ],
            ),
            (
                unapproved(None, true),
                [
                    TerminalDetail::SourceUnverified { source: "/b.kdbx".into() },
                    TerminalDetail::TypeIfExpected,
                ],
            ),
            (
                unapproved(None, false),
                [
                    TerminalDetail::SourceUnapproved { source: "/b.kdbx".into() },
                    TerminalDetail::TypeIfYouAddedIt,
                ],
            ),
        ] {
            let request = prompt::PromptRequest {
                action: prompt::Action::Login,
                subject: prompt::Subject::Vault {
                    account: "ana@example.com".to_owned(),
                    server: "https://v".to_owned(),
                },
                unapproved_source: Some(source.clone()),
                ..detailed_request(prompt::Action::Login)
            };
            let ask = terminal_ask(&request).unwrap();
            assert_eq!(ask.detail_messages, expected, "(messages of {source:?})");
            assert_eq!(ask.details, english(&expected), "(english lines of {source:?})");
        }
    }

    /// #394: the messages travel on the wire beside the English lines.
    #[test]
    fn an_ask_on_the_wire_carries_the_english_lines_and_the_messages() {
        let (pair, client) = ConnectedPair::new();
        let request = detailed_request(prompt::Action::EmptyTrash { items: 4, folders: 1 });

        let (outcome, _, asks, _) = converse(&pair, &request, &|| false, client, |mut user| {
            let ask = user.next_ask().unwrap();
            user.type_secret(PASSPHRASE);
            vec![ask]
        });

        assert!(matches!(outcome, AskOutcome::Answered), "received: {outcome:?}");
        assert_eq!(
            asks[0].details,
            [
                "The recycle bin holds 4 item(s) and 1 folder(s).",
                "All of it is deleted for good: nothing can restore it afterwards."
            ]
        );
        assert_eq!(
            asks[0].detail_messages,
            [
                TerminalDetail::RecycleBinHolds { items: 4, folders: 1 },
                TerminalDetail::RecycleBinDeletedForGood
            ]
        );
    }

    impl Drop for ConnectedPair {
        fn drop(&mut self) {
            if let Endpoint::UnixSocket(path) = &self.endpoint
                && let Some(directory) = path.parent()
            {
                let _ = std::fs::remove_dir_all(directory);
            }
        }
    }
}
