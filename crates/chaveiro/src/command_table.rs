// SPDX-License-Identifier: GPL-3.0-or-later

//! What the program knows about each command besides how to carry it out: its words, what
//! follows them, who carries it out, and whether it takes `--vault` and `--json` and may be
//! asked for a secret.
//!
//! [`Command::row`] has no catch-all arm, so a new command does not compile until it has a
//! row here. The dispatch, the hardening of the process, the option checks and the usage
//! errors all read the row.

use crate::cli::{Command, QuickUnlockAction, UpdateAction};

/// Which part of the program carries a command out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The executable, without the connection to the agent that the others share.
    Local,
    /// [`crate::run::execute`]: a request and the text of its answer.
    Request,
    /// [`crate::run::write_to_vault`].
    Write,
    /// [`crate::run::create_ssh_key`].
    NewSshKey,
    /// A function of its own in [`crate::run`], for what it reads or hands back besides the
    /// text to print.
    Own,
}

/// One command.
#[derive(Debug, PartialEq, Eq)]
pub struct CommandRow {
    /// The words that name it, such as `vault trash delete`. A form that only an option
    /// selects has the option here too: see [`CommandRow::is_form`].
    pub words: &'static str,
    /// What follows the words, as the usage text writes it; empty for nothing.
    pub arguments: &'static str,
    /// Who carries it out.
    pub route: Route,
    /// Whether it acts on one vault, so that `--vault` may name it.
    pub takes_vault: bool,
    /// Whether it has a JSON form, so that it takes `--json`.
    pub takes_json: bool,
    /// Whether the agent may ask for something typed while it carries the command out, so
    /// that the terminal is offered to it and the process is hardened.
    pub may_ask_for_a_secret: bool,
}

impl CommandRow {
    const fn new(words: &'static str, arguments: &'static str, route: Route) -> Self {
        Self {
            words,
            arguments,
            route,
            takes_vault: false,
            takes_json: false,
            may_ask_for_a_secret: false,
        }
    }

    const fn vault(self) -> Self {
        Self { takes_vault: true, ..self }
    }

    const fn json(self) -> Self {
        Self { takes_json: true, ..self }
    }

    const fn asks(self) -> Self {
        Self { may_ask_for_a_secret: true, ..self }
    }

    /// Whether this is a form of another command that an option selects, such as
    /// `stop --force`. The lists leave it out: the command itself is in them.
    #[must_use]
    pub fn is_form(&self) -> bool {
        self.words.contains("--")
    }

    /// The words without the option of a form: `vault keepass settings`.
    #[must_use]
    pub fn command_name(&self) -> &'static str {
        self.words.split_once(" --").map_or(self.words, |(name, _)| name)
    }

    /// The words and what follows them.
    fn with_arguments(&self) -> String {
        format!("{} {}", self.words, self.arguments).trim_end().to_owned()
    }
}

/// Every command, in the order of the usage text.
pub(crate) static ROWS: [CommandRow; 73] = [
    CommandRow::new("help", "", Route::Local),
    CommandRow::new("--version", "", Route::Local),
    CommandRow::new("status", "", Route::Request).json(),
    CommandRow::new("ssh keys", "", Route::Request).json(),
    CommandRow::new("ssh status", "", Route::Request).json(),
    CommandRow::new("ssh lock", "[<key>]", Route::Request),
    CommandRow::new("ssh unlock", "<key>", Route::Request).asks(),
    CommandRow::new("ssh new", "<name>", Route::NewSshKey).vault().json().asks(),
    CommandRow::new("ssh import", "<file>", Route::NewSshKey).vault().json().asks(),
    // Approved in the agent's dialog only, where a PIN is typed.
    CommandRow::new("ssh new --source tpm", "<name>", Route::Request).json(),
    CommandRow::new("ssh new --source secure-enclave", "<name>", Route::Request).json(),
    CommandRow::new("ssh add", "<file>", Route::Request).json(),
    CommandRow::new("ssh rm", "<name>", Route::Request).json(),
    CommandRow::new("ssh setup", "", Route::Local),
    CommandRow::new("vault", "", Route::Request).vault().json(),
    CommandRow::new("vault status", "", Route::Request).vault().json(),
    CommandRow::new("vault unlock", "", Route::Request).vault().asks(),
    CommandRow::new("vault lock", "", Route::Request).vault(),
    CommandRow::new("vault sync", "", Route::Request).vault(),
    // Asks for the master password of the vault that authenticated the baseline.
    CommandRow::new("vault approve", "[<vault>]", Route::Request).vault().asks(),
    CommandRow::new("vault list", "[<search>]", Route::Request).vault().json().asks(),
    CommandRow::new("vault get", "<item> [<field>]", Route::Request).vault().json().asks(),
    CommandRow::new("vault get --copy", "<item> [<field>]", Route::Own).vault().json().asks(),
    CommandRow::new("run", "--env NAME=<item>/<field> -- <program>", Route::Own).vault().asks(),
    CommandRow::new("git-credential", "get|store|erase", Route::Own).vault().asks(),
    CommandRow::new("vault attachment get", "<item> <name>", Route::Request).vault().asks(),
    CommandRow::new("vault add", "<name>", Route::Write).vault().json().asks(),
    CommandRow::new("vault edit", "<item>", Route::Write).vault().json().asks(),
    CommandRow::new("vault rm", "<item>", Route::Write).vault().json().asks(),
    CommandRow::new("vault import", "<file>", Route::Write).vault().json().asks(),
    CommandRow::new("vault export", "<file>", Route::Request).vault().json().asks(),
    CommandRow::new("vault move", "<item> --to <vault>", Route::Write).vault().json().asks(),
    CommandRow::new("vault restore", "<item>", Route::Write).vault().json().asks(),
    CommandRow::new("vault folder list", "", Route::Request).vault().json().asks(),
    CommandRow::new("vault folder create", "<name>", Route::Write).vault().json().asks(),
    CommandRow::new("vault folder rename", "<folder> <name>", Route::Write).vault().json().asks(),
    CommandRow::new("vault folder move", "<folder>", Route::Write).vault().json().asks(),
    CommandRow::new("vault folder remove", "<folder>", Route::Write).vault().json().asks(),
    CommandRow::new("vault folder restore", "<folder>", Route::Write).vault().json().asks(),
    CommandRow::new("vault trash empty", "", Route::Write).vault().json().asks(),
    CommandRow::new("vault trash delete", "<item>", Route::Write).vault().json().asks(),
    CommandRow::new("vault history", "<item>", Route::Request).vault().json().asks(),
    CommandRow::new("vault history show", "<item> <number>", Route::Request).vault().json().asks(),
    CommandRow::new("vault history restore", "<item> <number>", Route::Write).vault().json().asks(),
    CommandRow::new("vault history remove", "<item> [<number>]", Route::Write)
        .vault()
        .json()
        .asks(),
    // Made here, and it needs no agent.
    CommandRow::new("vault generate", "", Route::Local),
    CommandRow::new("vault login", "[<email>]", Route::Request).vault().asks(),
    CommandRow::new("vault login --api-key", "", Route::Own).vault().asks(),
    CommandRow::new("vault logout", "", Route::Request).vault(),
    CommandRow::new("vault quick-unlock", "", Route::Request).vault().json(),
    // The master password is typed in the agent's dialog only.
    CommandRow::new("vault quick-unlock enable", "", Route::Own).vault(),
    CommandRow::new("vault quick-unlock disable", "", Route::Request).vault(),
    // About a database no vault has opened yet, so `--vault` names nothing here.
    CommandRow::new("vault keepass create", "<file>", Route::Request).json().asks(),
    CommandRow::new("vault keepass change-key", "", Route::Request).vault().json().asks(),
    CommandRow::new("vault keepass settings", "", Route::Request).vault().json().asks(),
    CommandRow::new("vault keepass settings --<option>", "", Route::Write).vault().json().asks(),
    CommandRow::new("browser list", "", Route::Request).vault().json(),
    CommandRow::new("browser revoke", "<name>", Route::Request).vault().json().asks(),
    CommandRow::new("browser setup", "", Route::Local),
    CommandRow::new("gui", "", Route::Request),
    CommandRow::new("log", "", Route::Own).json(),
    CommandRow::new("reload", "", Route::Request),
    CommandRow::new("stop", "", Route::Request),
    CommandRow::new("stop --force", "", Route::Local),
    CommandRow::new("autostart", "", Route::Local),
    CommandRow::new("autostart enable", "", Route::Local),
    CommandRow::new("autostart disable", "", Route::Local),
    CommandRow::new("wsl install", "[<distribution>]", Route::Local),
    CommandRow::new("wsl status", "[<distribution>]", Route::Local),
    CommandRow::new("wsl uninstall", "[<distribution>]", Route::Local),
    CommandRow::new("update check", "", Route::Local).json(),
    CommandRow::new("update stage", "", Route::Local).json(),
    CommandRow::new("update apply", "", Route::Local).json(),
];

/// The row whose words are `words`. Evaluated while compiling, where a name without a row
/// is an error.
#[expect(clippy::panic, reason = "evaluated while compiling only")]
const fn named(words: &str) -> &'static CommandRow {
    let mut rows = ROWS.as_slice();
    while let [row, others @ ..] = rows {
        if same_text(row.words, words) {
            return row;
        }
        rows = others;
    }
    panic!("(command words): expected the words of a row | received: a name without one")
}

/// `left == right`, which a constant cannot ask of two strings.
const fn same_text(left: &str, right: &str) -> bool {
    let (mut left, mut right) = (left.as_bytes(), right.as_bytes());
    while let ([a, left_rest @ ..], [b, right_rest @ ..]) = (left, right) {
        if *a != *b {
            return false;
        }
        (left, right) = (left_rest, right_rest);
    }
    left.is_empty() && right.is_empty()
}

impl Command {
    /// What the program knows about this command.
    #[must_use]
    pub const fn row(&self) -> &'static CommandRow {
        match self {
            Self::Help => const { named("help") },
            Self::Version => const { named("--version") },
            Self::Status => const { named("status") },
            Self::SshKeys { .. } => const { named("ssh keys") },
            Self::SshLock { .. } => const { named("ssh lock") },
            Self::SshUnlock { .. } => const { named("ssh unlock") },
            Self::SshNew { .. } => const { named("ssh new") },
            Self::SshImport { .. } => const { named("ssh import") },
            Self::SshTpmNew { .. } => const { named("ssh new --source tpm") },
            Self::SshEnclaveNew { .. } => const { named("ssh new --source secure-enclave") },
            Self::SshAdd(_) => const { named("ssh add") },
            Self::SshTpmRemove { .. } => const { named("ssh rm") },
            Self::SshSetup | Self::SshSetupApply { .. } | Self::SshSetupUndo { .. } => {
                const { named("ssh setup") }
            }
            Self::VaultStatus => const { named("vault") },
            Self::VaultUnlock => const { named("vault unlock") },
            Self::VaultLock => const { named("vault lock") },
            Self::VaultSync => const { named("vault sync") },
            Self::VaultApproveSource => const { named("vault approve") },
            Self::VaultList { .. } => const { named("vault list") },
            Self::VaultGet { copy: true, .. } => const { named("vault get --copy") },
            Self::VaultGet { previous: Some(_), .. } => const { named("vault history show") },
            Self::VaultGet { .. } => const { named("vault get") },
            Self::Run { .. } => const { named("run") },
            Self::GitCredential { .. } => const { named("git-credential") },
            Self::VaultAttachmentGet { .. } => const { named("vault attachment get") },
            Self::VaultAdd { .. } | Self::VaultAddItem { .. } => const { named("vault add") },
            Self::VaultEdit { .. } | Self::VaultEditItem { .. } => const { named("vault edit") },
            Self::VaultRm { .. } => const { named("vault rm") },
            Self::VaultImport { .. } => const { named("vault import") },
            Self::VaultExport { .. } => const { named("vault export") },
            Self::VaultMove { .. } => const { named("vault move") },
            Self::VaultRestore { .. } => const { named("vault restore") },
            Self::VaultFolderList { .. } => const { named("vault folder list") },
            Self::VaultFolderCreate { .. } => const { named("vault folder create") },
            Self::VaultFolderRename { .. } => const { named("vault folder rename") },
            Self::VaultFolderMove { .. } => const { named("vault folder move") },
            Self::VaultFolderRemove { .. } => const { named("vault folder remove") },
            Self::VaultFolderRestore { .. } => const { named("vault folder restore") },
            Self::VaultTrashEmpty => const { named("vault trash empty") },
            Self::VaultTrashDelete { .. } => const { named("vault trash delete") },
            Self::VaultHistory { .. } => const { named("vault history") },
            Self::VaultHistoryRestore { .. } => const { named("vault history restore") },
            Self::VaultHistoryRemove { .. } => const { named("vault history remove") },
            Self::VaultGenerate { .. } => const { named("vault generate") },
            Self::VaultLogin { .. } | Self::VaultLoginSso { .. } => const { named("vault login") },
            Self::VaultLoginApiKey { .. } => const { named("vault login --api-key") },
            Self::VaultLogout => const { named("vault logout") },
            Self::VaultQuickUnlock(action) => match action {
                QuickUnlockAction::Status => const { named("vault quick-unlock") },
                QuickUnlockAction::Enable { .. } => const { named("vault quick-unlock enable") },
                QuickUnlockAction::Disable => const { named("vault quick-unlock disable") },
            },
            Self::VaultKeepassCreate { .. } => const { named("vault keepass create") },
            Self::VaultKeepassChangeKey { .. } => const { named("vault keepass change-key") },
            Self::VaultKeepassSettings => const { named("vault keepass settings") },
            Self::VaultKeepassSettingsSet { .. } => {
                const { named("vault keepass settings --<option>") }
            }
            Self::BrowserList => const { named("browser list") },
            Self::BrowserRevoke { .. } => const { named("browser revoke") },
            Self::BrowserSetup | Self::BrowserSetupApply { .. } | Self::BrowserSetupUndo { .. } => {
                const { named("browser setup") }
            }
            Self::Gui => const { named("gui") },
            Self::Log { .. } => const { named("log") },
            Self::Reload => const { named("reload") },
            Self::Stop => const { named("stop") },
            Self::ForceStop { .. } => const { named("stop --force") },
            Self::Autostart(_) => const { named("autostart") },
            Self::Wsl(_) => const { named("wsl status") },
            Self::Update { action } => match action {
                UpdateAction::Check { .. } => const { named("update check") },
                UpdateAction::Stage => const { named("update stage") },
                UpdateAction::Apply { .. } => const { named("update apply") },
            },
        }
    }
}

/// The rows a list of commands shows.
fn listed() -> impl Iterator<Item = &'static CommandRow> {
    ROWS.iter().filter(|row| !row.is_form())
}

/// Whether `words` is `name` or starts with it and more words.
fn starts_with_words(words: &str, name: &str) -> bool {
    words.strip_prefix(name).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// Every command with what follows it, for the error that answers an unknown one.
pub(crate) fn every_command() -> String {
    listed().map(CommandRow::with_arguments).collect::<Vec<_>>().join(" | ")
}

/// The commands `takes` is true of. A group all of whose commands qualify is named once,
/// as `vault folder`.
pub(crate) fn commands_that(takes: impl Fn(&CommandRow) -> bool) -> Vec<&'static str> {
    let mut names = Vec::new();
    for row in listed().filter(|row| takes(row)) {
        let groups = row.words.match_indices(' ').filter_map(|(end, _)| row.words.get(..end));
        let whole_group = groups.into_iter().find(|group| {
            listed().filter(|other| starts_with_words(other.words, group)).all(&takes)
        });
        let name = whole_group.unwrap_or(row.words);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// `names` in a sentence: `a, b or c`.
pub(crate) fn one_of<T: AsRef<str>>(names: &[T]) -> String {
    let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
    match names.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, others)) => format!("{} or {last}", others.join(", ")),
        None => String::new(),
    }
}

/// The words of `words` that name a command or a group of them, joined, and how many words
/// follow. Errors name a command by these and count the rest, never quote them: the rest
/// may be a secret given where an option's value was meant to go.
pub(crate) fn command_words(words: &[String]) -> (String, usize) {
    (1..=words.len().min(3))
        .rev()
        .filter_map(|count| Some((words.get(..count)?.join(" "), words.len() - count)))
        .find(|(name, _)| listed().any(|row| starts_with_words(row.words, name)))
        .unwrap_or((String::new(), words.len()))
}

/// What the command or group `name` expects after its words.
pub(crate) enum Expected {
    /// Nothing.
    Nothing,
    /// These arguments.
    Arguments(&'static str),
    /// One of these words, each with its own arguments.
    Subcommand(Vec<String>),
}

/// What `name`, as [`command_words`] gave it, expects after it.
pub(crate) fn expected_after(name: &str) -> Expected {
    if let Some(row) = listed().find(|row| row.words == name && !row.arguments.is_empty()) {
        return Expected::Arguments(row.arguments);
    }
    let subcommands: Vec<String> = listed()
        .filter(|row| row.words != name && starts_with_words(row.words, name))
        .map(|row| {
            row.with_arguments().strip_prefix(name).unwrap_or_default().trim_start().to_owned()
        })
        .collect();
    if subcommands.is_empty() { Expected::Nothing } else { Expected::Subcommand(subcommands) }
}

#[cfg(test)]
mod tests {
    use chaveiro_i18n::{Language, with_language};

    use super::*;

    #[test]
    fn each_command_has_one_row_and_one_line_of_the_usage_text() {
        for (index, row) in ROWS.iter().enumerate() {
            assert_eq!(
                ROWS.iter().position(|other| other.words == row.words),
                Some(index),
                "({}): expected one row with these words | received: two",
                row.words
            );
        }
        for language in Language::ALL {
            let text = with_language(language, crate::cli::usage);
            let (commands, _) = text.split_once("\n      --vault").unwrap();
            for name in listed().map(CommandRow::with_arguments) {
                let shown = commands.lines().any(|line| {
                    line.strip_prefix("  ")
                        .and_then(|line| line.strip_prefix(&name))
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with("  "))
                });
                assert!(shown, "(usage in {}): expected a line for {name:?}", language.tag());
            }
        }
    }

    #[test]
    fn two_texts_are_the_same_only_when_all_their_bytes_are() {
        for (left, right, same) in
            [("log", "log", true), ("log", "lo", false), ("lo", "log", false), ("a", "b", false)]
        {
            assert_eq!(same_text(left, right), same, "({left:?}, {right:?})");
        }
        assert_eq!(named("vault trash delete").arguments, "<item>");
    }

    #[test]
    fn a_group_is_named_once_when_all_its_commands_qualify() {
        let json = commands_that(|row| row.takes_json);
        for name in ["vault trash", "vault folder", "vault keepass", "update", "browser revoke"] {
            assert!(json.contains(&name), "expected {name:?} | received: {json:?}");
        }
        for name in ["browser", "vault trash delete", "ssh new --source tpm", "stop"] {
            assert!(!json.contains(&name), "expected no {name:?} | received: {json:?}");
        }
        assert_eq!(one_of(&["a", "b", "c"]), "a, b or c");
        assert_eq!(one_of(&["a"]), "a");
        assert_eq!(one_of::<&str>(&[]), "");
    }

    #[test]
    fn a_command_is_named_by_the_words_that_are_its_own() {
        for (line, name, rest) in [
            ("vault import a b", "vault import", 2),
            ("vault trash delete Old", "vault trash delete", 1),
            ("vault history GitHub", "vault history", 1),
            ("vault attachment", "vault attachment", 0),
            ("git-credential", "git-credential", 0),
            ("vault s3cret", "vault", 1),
            ("s3cret status", "", 2),
            ("", "", 0),
        ] {
            let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            assert_eq!(command_words(&words), (name.to_owned(), rest), "({line:?})");
        }
    }

    /// The command line's documentation lists the commands and the ones with a JSON form.
    #[test]
    fn the_documentation_lists_each_command_and_each_json_form() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/command-line.md");
        let text = std::fs::read_to_string(path).unwrap();
        let missing: Vec<&str> = listed()
            .filter(|row| !text.contains(&format!("\nchaveiro {}", row.words)))
            .map(|row| row.words)
            .collect();
        assert_eq!(missing, ["help"], "({path}): expected a line for every other command");
        let start = text.find("`--json` prints machine-readable output").unwrap();
        let paragraph = text[start..].split("Colour is used").next().unwrap();
        for name in commands_that(|row| row.takes_json) {
            assert!(
                paragraph.contains(&format!("`{name}`")),
                "({path}, --json): expected `{name}` | received: {paragraph}"
            );
        }
    }

    #[test]
    fn what_follows_a_command_comes_from_its_row() {
        assert!(matches!(expected_after("vault get"), Expected::Arguments("<item> [<field>]")));
        assert!(matches!(expected_after("vault history"), Expected::Arguments("<item>")));
        assert!(matches!(expected_after("vault lock"), Expected::Nothing));
        let Expected::Subcommand(words) = expected_after("vault keepass") else {
            panic!("(vault keepass): expected its commands | received: no group");
        };
        assert_eq!(words, ["create <file>", "change-key", "settings"]);
    }
}
