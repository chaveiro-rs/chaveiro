// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro` executable.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

// The catalog `tr!` reads: it names `crate::CATALOG`, which in this executable is the
// library's.
use chaveiro::CATALOG;
use chaveiro::api_key_input::{
    ApiKeyInput, read_api_key_from_standard_input, read_api_key_from_terminal,
};
use chaveiro::cli::{
    self, Command, Invocation, KeyFileToAdd, PasswordSource, QuickUnlockAction, WslAction,
};
use chaveiro::copy::{self, CopyGuard, RealTime};
use chaveiro::password_input::{
    read_hidden_value, read_new_password, read_password_from_standard_input,
};
use chaveiro::quick_unlock_input::{confirm_quick_unlock, says_yes, warning_text};
use chaveiro::render::{self, Style};
use chaveiro::secrets_stdin::SecretsFromStdin;
use chaveiro::ssh_setup::{self, GitCli};
use chaveiro::terminal_prompt::TerminalPrompter;
use chaveiro::{
    autostart, browser_setup, force_stop, git_credential, hardening, program_launch, run, ssh_add,
    update, wsl,
};
use chaveiro_clipboard::{ClearOutcome, SystemClipboard};
#[cfg(windows)]
use chaveiro_core::config::Config;
use chaveiro_i18n::tr;
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::{Paths, System};
use chaveiro_platform::terminal::{
    self, ControllingTerminal, Echo, TerminalDevice as _, read_line,
};
use chaveiro_platform::termination::on_termination;
use chaveiro_platform::text_encoding;
#[cfg(windows)]
use chaveiro_platform::user_environment::RegistryEnvironment;
use chaveiro_platform::user_environment::UserEnvironment;
use chaveiro_proto::{
    AnswerDeadline, Client, DaemonGaveUp, Request, Response, SecretText, SshKey, TerminalAnswer,
    TerminalAsk, VaultFieldValue, VaultQuickUnlock, VaultRunField,
};

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;
/// Exit status when the agent is not running.
const EXIT_NOT_RUNNING: u8 = 3;
/// Exit status after Ctrl+C or another request to end, as shells report `SIGINT`.
const EXIT_INTERRUPTED: u8 = 130;

/// What `run` starts, settled before the agent is asked for anything.
struct Launch {
    path: PathBuf,
    typed: OsString,
    arguments: Vec<OsString>,
    fields: Vec<VaultRunField>,
}

impl Launch {
    /// The error is the message and the exit status: 2 for a request that makes no sense,
    /// 127 for a program that is not there, as shells report it.
    fn resolve(
        env: &[String],
        env_files: &[String],
        program: &[OsString],
    ) -> Result<Self, (String, u8)> {
        let fields = program_launch::requested_fields(env, env_files)
            .map_err(|message| (message, EXIT_USAGE))?;
        let (typed, arguments) = program
            .split_first()
            .ok_or_else(|| ("(run): expected a program after -- | received: none".into(), 2))?;
        let current_directory = std::env::current_dir().map_err(|error| {
            (format!("(current directory): expected to read it | received: {error}"), 1)
        })?;
        let path = program_launch::find_program(
            typed,
            std::env::var_os("PATH").as_deref(),
            &current_directory,
        )
        .map_err(|message| (message, 127))?;
        Ok(Self { path, typed: typed.clone(), arguments: arguments.to_vec(), fields })
    }

    fn start(self, values: Vec<VaultFieldValue>) -> ExitCode {
        match program_launch::launch(&self.path, &self.typed, &self.arguments, &self.fields, values)
        {
            // Windows statuses are 32 bits wide, such as the one Ctrl+C ends a program with.
            Ok(status) => std::process::exit(status),
            Err(failed) => {
                eprintln!("chaveiro: {}", failed.message);
                ExitCode::from(u8::try_from(failed.status).unwrap_or(1))
            }
        }
    }
}

/// Ends the program on Ctrl+C and the other requests to end, after what it has to put back:
/// the terminal's echo, which a prompt may have turned off, and the clipboard, which a
/// copied secret would otherwise stay on once nobody is left to clear it.
///
/// # Errors
///
/// The system refused the listener, or one is registered already.
fn end_cleanly_on_termination(copied: CopyGuard) -> io::Result<()> {
    on_termination(move |_| {
        if program_launch::program_is_running() {
            return;
        }
        terminal::restore_after_termination();
        match copied.clear_now() {
            ClearOutcome::Failed(message) => eprintln!("\nchaveiro: {message}"),
            ClearOutcome::Unconfirmed(message) => {
                eprintln!("\nchaveiro: {}", copy::unconfirmed_clear_notice(&message));
            }
            ClearOutcome::NotYet | ClearOutcome::Cleared | ClearOutcome::Replaced => {}
        }
        // Letting go before exiting is part of clearing on X11: ending the process under
        // the empty text it just set would let a clipboard bridge (WSLg) offer the secret
        // again.
        copied.release();
        eprintln!();
        std::process::exit(i32::from(EXIT_INTERRUPTED));
    })
}

/// The terminal to answer the agent in, when `command` may be asked something and the
/// program has a controlling terminal. Standard input does not matter: it may be a pipe.
/// The caller makes sure Ctrl+C ends the program cleanly before it is used (see
/// [`end_cleanly_on_termination`]).
fn terminal_for(command: &Command) -> Option<TerminalPrompter<ControllingTerminal>> {
    if !run::may_ask_for_a_secret(command) {
        return None;
    }
    let device = ControllingTerminal::open().ok()?;
    Some(TerminalPrompter::new(device))
}

/// The personal API key: typed without echo when standard input is a terminal, otherwise
/// two lines of standard input, so that a script can pipe it from a file.
fn read_api_key() -> Result<ApiKeyInput, String> {
    if !io::stdin().is_terminal() {
        return read_api_key_from_standard_input();
    }
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!("(terminal): expected one to type the API key in | received: {error}")
    })?;
    read_api_key_from_terminal(&mut device)
}

/// The password of a login to write, for `item`: the first line of standard input, or
/// typed twice without echo at the controlling terminal.
fn read_password(source: PasswordSource, item: &str) -> Result<SecretText, String> {
    if source == PasswordSource::Stdin {
        return read_password_from_standard_input();
    }
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!(
            "(terminal): expected one to type the password in | received: {error}; give it \
             with --secrets-stdin or --password-stdin, or make one with --generate"
        )
    })?;
    read_new_password(&mut device, item)
}

/// A secret option given without its value, typed once without echo at the controlling
/// terminal after `prompt`.
fn read_hidden(prompt: &str, what: &str) -> Result<SecretText, String> {
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!("(terminal): expected one to type the {what} in | received: {error}")
    })?;
    read_hidden_value(&mut device, prompt, what)
}

/// The passphrase of a key file to import, typed once without echo at the controlling
/// terminal after `prompt`.
fn read_key_passphrase(prompt: &str, what: &str) -> Result<SecretText, String> {
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!(
            "(terminal): expected one to type the {what} of the key file in | received: {error}"
        )
    })?;
    read_hidden_value(&mut device, prompt, what)
}

/// Shows what quick unlock gives up and asks at the controlling terminal; with `--yes`, only
/// shows it, on standard error.
fn confirm_quick_unlock_here(held: &VaultQuickUnlock, yes: bool) -> Result<bool, String> {
    if yes {
        eprint!("{}", warning_text(held));
        return Ok(true);
    }
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!(
            "(terminal): expected one to ask whether to turn quick unlock on | received: \
             {error}; add --yes to turn it on without asking here"
        )
    })?;
    confirm_quick_unlock(&mut device, held)
}

/// Colors when a person is reading: a terminal, and no `NO_COLOR` (<https://no-color.org>).
/// The classic Windows console shows escape sequences as text unless a program switches
/// it over, so there colors wait for a terminal that announces itself.
fn style_for_stdout() -> Style {
    let wanted = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let understood = !cfg!(windows)
        || ["WT_SESSION", "TERM", "TERM_PROGRAM"]
            .iter()
            .any(|variable| std::env::var_os(variable).is_some());
    Style { color: wanted && understood }
}

/// `chaveiro wsl`: the exit status is the one of the program inside WSL.
#[cfg(windows)]
fn manage_wsl_listener(action: &WslAction) -> Result<ExitCode, String> {
    let executable = autostart::running_executable()
        .map_err(|error| format!("(current executable): expected its path | received: {error}"))?;
    let prefix = std::env::var("CHAVEIRO_PIPE_PREFIX").ok();
    wsl::execute(action, &executable, prefix.as_deref(), &wsl::SystemWsl)
}

#[cfg(not(windows))]
fn manage_wsl_listener(_action: &WslAction) -> Result<ExitCode, String> {
    Err(wsl::only_on_windows())
}

/// Prints `text`. A reader that went away (`chaveiro log | head`) is not an error.
fn print(text: &str) -> ExitCode {
    print_bytes(text.as_bytes())
}

/// Prints `bytes` as they are, for text already in the encoding its reader wants.
fn print_bytes(bytes: &[u8]) -> ExitCode {
    match io::stdout().write_all(bytes).and_then(|()| io::stdout().flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("chaveiro: (standard output): expected to write | received: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `ssh add` with no agent running: writes the entry and says how to start the agent.
fn add_without_agent(add: &KeyFileToAdd, paths: &Paths, json: bool) -> ExitCode {
    let config_file = paths.config_file();
    let written = ssh_add::entry_text(add)
        .and_then(|entry| ssh_add::write_without_agent(add, &config_file).map(|()| entry));
    match written {
        Ok(entry) => {
            let file = config_file.display().to_string();
            if json {
                return print(&format!(
                    "{}\n",
                    serde_json::json!({ "config_file": file, "name": add.name, "served": false })
                ));
            }
            let printed = print(&render::file_key_written(&file, &entry));
            eprintln!(
                "chaveiro: {}",
                render::agent_not_running(
                    System::current(),
                    &paths.control,
                    &paths.state_dir.join("agent.log"),
                    None,
                )
            );
            printed
        }
        Err(message) => {
            eprintln!("chaveiro: {message}");
            ExitCode::FAILURE
        }
    }
}

/// What `ssh setup`, printed or applied, ends with on Windows.
fn setup_notes(style: Style, paths: &Paths) -> String {
    #[cfg(windows)]
    {
        // A file that does not read is the agent's to report; with a pipe prefix the
        // agent serves another name than OpenSSH's.
        let openssh_pipe = std::env::var_os("CHAVEIRO_PIPE_PREFIX").is_none()
            && std::fs::read_to_string(paths.config_file())
                .ok()
                .and_then(|text| text.parse::<Config>().ok())
                .is_some_and(|config| config.agent.openssh_pipe);
        let distributions = chaveiro_platform::wsl_distributions::registered();
        render::ssh_setup_notes(style, openssh_pipe, &distributions)
    }
    #[cfg(not(windows))]
    {
        let _ = (style, paths);
        String::new()
    }
}

/// `ssh setup --apply` or `--undo` on the user's own files and settings.
fn set_up_ssh(command: &Command, paths: &Paths) -> Result<String, String> {
    let home = std::env::home_dir()
        .ok_or_else(|| "(home directory): expected one | received: none".to_owned())?;
    let git = GitCli::found();
    #[cfg(windows)]
    let registry = RegistryEnvironment::current_user();
    #[cfg(windows)]
    let environment: Option<&dyn UserEnvironment> = Some(&registry);
    #[cfg(not(windows))]
    let environment: Option<&dyn UserEnvironment> = None;
    let targets = ssh_setup::Targets {
        ssh_config: home.join(".ssh").join("config"),
        state_file: paths.state_dir.join("ssh-setup.json"),
        git: git.as_ref().map(|git| git as &dyn ssh_setup::GitConfig),
        environment,
    };
    let yes = matches!(
        command,
        Command::SshSetupApply { yes: true, .. } | Command::SshSetupUndo { yes: true }
    );
    let mut confirm = |preview: &str| confirm_setup_here(preview, yes);
    let Command::SshSetupApply { signing_key, .. } = command else {
        return ssh_setup::run_undo(&targets, &mut confirm);
    };
    let wanted = ssh_setup::Wanted {
        identity_agent: paths.agent.identity_agent(),
        auth_sock: paths.agent.to_string(),
        openssh: cfg!(windows)
            .then(|| ssh_setup::OpenSsh::detect(&|name| std::env::var_os(name)))
            .flatten(),
        signing_key: None,
    };
    let shell_line = environment.is_none().then(|| {
        let socket = ssh_setup::shell_word(&paths.agent.to_string());
        format!("export SSH_AUTH_SOCK={socket}")
    });
    let run = ssh_setup::Apply {
        targets,
        wanted,
        served: served_keys(paths)?,
        signing_key: signing_key.clone(),
        shell_line,
        notes: setup_notes(style_for_stdout(), paths),
    };
    ssh_setup::run_apply(run, &mut confirm)
}

/// `browser setup`, with `--apply`, `--undo` or neither, on the user's own browsers.
fn set_up_browsers(command: &Command, paths: &Paths) -> Result<String, String> {
    #[cfg(windows)]
    let registry = chaveiro_platform::user_registry::CurrentUserRegistry;
    let targets = browser_setup::Targets {
        state_directory: paths.state_dir.clone(),
        #[cfg(windows)]
        registry: Some(&registry),
        #[cfg(not(windows))]
        registry: None,
    };
    let yes = matches!(
        command,
        Command::BrowserSetupApply { yes: true } | Command::BrowserSetupUndo { yes: true }
    );
    let mut confirm = |preview: &str| confirm_setup_here(preview, yes);
    if matches!(command, Command::BrowserSetupUndo { .. }) {
        return browser_setup::run_undo(&targets, &mut confirm);
    }
    let executable = autostart::running_executable()
        .map_err(|error| format!("(current executable): expected its path | received: {error}"))?;
    let host = browser_setup::host_beside(&executable)?;
    let browsers =
        browser_setup::Browsers::find(System::current(), &|name| std::env::var_os(name), &|path| {
            path.is_dir()
        });
    if matches!(command, Command::BrowserSetupApply { .. }) {
        browser_setup::run_apply(&browsers, &host, &targets, &mut confirm)
    } else {
        browser_setup::status(&browsers, &host, &targets)
    }
}

/// The keys the agent serves, or `None` when it does not run.
fn served_keys(paths: &Paths) -> Result<Option<Vec<SshKey>>, String> {
    let failed = |error: &dyn std::fmt::Display| {
        format!("(control endpoint {}): expected the keys | received: {error}", paths.control)
    };
    let stream = match Stream::connect(&paths.control) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(failed(&error)),
    };
    let interrupter = stream.interrupter().map_err(|error| failed(&error))?;
    let deadline = AnswerDeadline::new(paths.control.to_string(), move || interrupter.interrupt());
    let mut client = Client::with_answer_deadline(stream, deadline);
    match client.call(&Request::SshKeys).map_err(|error| failed(&error))? {
        Response::SshKeys { keys } => Ok(Some(keys)),
        _ => Err(failed(&"an answer to another request")),
    }
}

/// Shows what `ssh setup` or `browser setup` would change and asks at the controlling terminal; with `--yes`,
/// only shows it, on standard error.
fn confirm_setup_here(preview: &str, yes: bool) -> Result<bool, String> {
    if yes {
        eprint!("{preview}");
        return Ok(true);
    }
    let failed = |error: io::Error| {
        format!(
            "(terminal): expected to ask before changing settings | received: {error}; add \
             --yes to change them without asking"
        )
    };
    let mut device = ControllingTerminal::open().map_err(failed)?;
    device.write_text(preview).map_err(failed)?;
    let question = tr!("Apply these changes? [y/N] ");
    let answer = read_line(&mut device, question, Echo::Shown).map_err(failed)?;
    Ok(answer.is_some_and(|answer| says_yes(&answer)))
}

fn main() -> ExitCode {
    // First thing: a library loaded from here on comes from System32, never from the
    // working directory or PATH. Best effort; nothing to report from this program.
    let _ = chaveiro_platform::mitigation::restrict_library_search();
    // Before anything that can panic: the default hook would print the message, and with it
    // whatever value the program was holding.
    chaveiro_platform::panic_report::install();
    // First, so that `--help`, `--version` and a usage error come out in the language too.
    chaveiro::language::select_process_language();
    let Invocation { command, vault, json } =
        match cli::parse_invocation(std::env::args_os().skip(1)) {
            Ok(invocation) => invocation,
            Err(message) => {
                // `message` names the invalid value and the expected shape, in English.
                eprintln!(
                    "chaveiro: {message}\n\n{}",
                    tr!("Run `chaveiro --help` for the commands.")
                );
                return ExitCode::from(EXIT_USAGE);
            }
        };
    // The master password, a passphrase, a key or a released field passes through this
    // process: keep it out of dumps and swap, and out of the reach of the user's other
    // programs, before any of it is typed or read. Best effort, as for the agent.
    let _hardening = hardening::harden_for(&command);
    match command {
        Command::Help => return print(&cli::usage()),
        Command::Version => return print(&format!("chaveiro {}\n", env!("CARGO_PKG_VERSION"))),
        // Made here: no agent is needed, and the password crosses no channel.
        Command::VaultGenerate { rules } => {
            return match run::generate_password(&rules) {
                Ok(password) => print(&run::secret_line(&password)),
                Err(failure) => {
                    eprintln!("chaveiro: {failure}");
                    ExitCode::FAILURE
                }
            };
        }
        _ => {}
    }

    // A secret on a terminal stays in its scrollback: say so before anything is asked of the
    // agent, so that no dialog opens and no read is logged for a value that is not printed.
    if let Err(failure) = run::refuse_a_secret_on_a_terminal(&command, io::stdout().is_terminal()) {
        eprintln!("chaveiro: {failure}");
        return ExitCode::from(EXIT_USAGE);
    }
    // `--secrets-stdin`: every line is read now, before the agent is asked anything, so that
    // input the command cannot use is refused as an argument would be.
    let secrets_from_stdin = match command.secrets_stdin_names() {
        Some(names) => match SecretsFromStdin::read_standard_input(&names) {
            Ok(secrets) => Some(secrets),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                return ExitCode::from(EXIT_USAGE);
            }
        },
        None => None,
    };
    // Both readers of a write take from it.
    let secrets_from_stdin = RefCell::new(secrets_from_stdin);

    let paths = match Paths::from_process_environment() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("chaveiro: {error}");
            return ExitCode::FAILURE;
        }
    };
    let style = style_for_stdout();
    // Checked here, before the agent is asked, so that a file that cannot be served is
    // refused the same way with and without one.
    let command = match command {
        Command::SshAdd(add) => {
            let prepared = std::env::home_dir()
                .zip(std::env::current_dir().ok())
                .ok_or_else(|| {
                    "(home and current directory): expected both | received: neither".to_owned()
                })
                .and_then(|(home, directory)| ssh_add::prepare(add, &home, &directory));
            match prepared {
                Ok(prepared) => Command::SshAdd(prepared),
                Err(message) => {
                    eprintln!("chaveiro: {message}");
                    return ExitCode::FAILURE;
                }
            }
        }
        other => other,
    };
    if command == Command::SshSetup {
        let openssh = ssh_setup::OpenSsh::detect(&|name| std::env::var_os(name));
        let text = render::ssh_setup(style, &paths.agent, openssh.as_ref());
        return print(&(text + &setup_notes(style, &paths)));
    }
    if matches!(command, Command::SshSetupApply { .. } | Command::SshSetupUndo { .. }) {
        return match set_up_ssh(&command, &paths) {
            Ok(text) => print(&text),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if matches!(
        command,
        Command::BrowserSetup
            | Command::BrowserSetupApply { .. }
            | Command::BrowserSetupUndo { .. }
    ) {
        return match set_up_browsers(&command, &paths) {
            Ok(text) => print(&text),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::ForceStop { ansi_code_page } = command {
        // The result and the failure both go where the installer's log reads them, and so
        // are encoded alike: it merges the two streams.
        let encode = |text: &str| {
            if ansi_code_page {
                text_encoding::to_ansi_code_page(text)
            } else {
                text.as_bytes().to_vec()
            }
        };
        let fail = |message: &str| {
            let _ = io::stderr().write_all(&encode(&format!("chaveiro: {message}\n")));
            ExitCode::FAILURE
        };
        let access = match autostart::running_executable() {
            Ok(executable) => force_stop::ControlChannelAccess {
                control: paths.control.clone(),
                agent_program: autostart::agent_path_beside(&executable),
            },
            Err(error) => {
                return fail(&format!(
                    "(current executable): expected its path | received: {error}"
                ));
            }
        };
        let waits = force_stop::FORCE_STOP_WAITS;
        return match force_stop::force_stop(&access, &waits) {
            Ok(outcome) => print_bytes(&encode(&force_stop::render_force_stop(&outcome, &waits))),
            Err(message) => fail(&message),
        };
    }
    if let Command::Autostart(action) = command {
        return match autostart::execute(action, &paths.control) {
            Ok(text) => print(&text),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Wsl(action) = command {
        return manage_wsl_listener(&action).unwrap_or_else(|message| {
            eprintln!("chaveiro: {message}");
            ExitCode::FAILURE
        });
    }
    // The agent does not download; this command does. It reaches the agent itself, to stop and
    // start it, so it never needs the shared connection below.
    if let Command::Update { action } = command {
        return match update::execute(action, json, &paths) {
            Ok(text) => print(&text),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
    }

    // Git's lines are read before the agent is asked, and by every operation: Git writes
    // them to `store` and `erase` too, which keep nothing.
    let credential_query = match &command {
        Command::GitCredential { operation } => match git_credential::read_query(
            operation,
            chaveiro::standard_input::unbuffered_standard_input(),
        ) {
            Ok(Some(query)) => Some(query),
            Ok(None) => return ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("chaveiro: {message}");
                return ExitCode::FAILURE;
            }
        },
        _ => None,
    };

    // What `run` asks for and which file it starts are settled before the agent is asked.
    let launch_of = match &command {
        Command::Run { env, env_files, program } => {
            match Launch::resolve(env, env_files, program) {
                Ok(launch) => Some(launch),
                Err((message, status)) => {
                    eprintln!("chaveiro: {message}");
                    return ExitCode::from(status);
                }
            }
        }
        _ => None,
    };

    let stream = match Stream::connect(&paths.control) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            if command == Command::Stop {
                return print(tr!("The agent is not running.\n"));
            }
            // The first command of a new install: the agent reads the file when it starts.
            if let Command::SshAdd(add) = &command {
                return add_without_agent(add, &paths, json);
            }
            let system = System::current();
            let variable = render::endpoint_variable(system);
            let in_this_shell = std::env::var(variable).ok().filter(|value| !value.is_empty());
            eprintln!(
                "chaveiro: {}",
                render::agent_not_running(
                    system,
                    &paths.control,
                    // The agent's own file name: `chaveiro-agent` writes it in the state directory.
                    &paths.state_dir.join("agent.log"),
                    in_this_shell.as_deref().map(|value| (variable, value)),
                )
            );
            return ExitCode::from(EXIT_NOT_RUNNING);
        }
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            eprintln!(
                "chaveiro: {}",
                tr!("{error}; if the agent hangs, `chaveiro stop --force` ends it", error = error)
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!(
                "chaveiro: (control endpoint {}): expected to connect | received: {error}",
                paths.control
            );
            return ExitCode::FAILURE;
        }
    };
    // What to read on the side goes to stderr: stdout is the command's answer, which for
    // `vault get` is a value meant for a pipe.
    let mut notice = |text: &str| eprintln!("{text}");
    let mut prompter = terminal_for(&command);
    // A copied secret is taken off the clipboard by this process, so Ctrl+C has to reach
    // it; a prompt needs the same to put the terminal's echo back. Without that guarantee
    // the terminal is not used at all, and a copy is not made.
    let copying = matches!(command, Command::VaultGet { copy: true, .. });
    let copied = CopyGuard::new(Box::new(SystemClipboard::new()));
    // On Windows `run` stays while the program runs, and Ctrl+C is the program's.
    if prompter.is_some() || copying || (cfg!(windows) && launch_of.is_some()) {
        let listening = end_cleanly_on_termination(copied.clone());
        if let Err(error) = listening {
            if copying {
                eprintln!(
                    "chaveiro: (termination): expected a listener, so that Ctrl+C takes the \
                     copied secret off the clipboard | received: {error}"
                );
                return ExitCode::FAILURE;
            }
            prompter = None;
        }
    }
    // A copy needs somewhere to go before a secret is taken out of the vault for it.
    if copying && let Err(message) = copied.check_ready() {
        eprintln!("chaveiro: {message}");
        return ExitCode::FAILURE;
    }
    let has_terminal = prompter.is_some();
    let mut answer = |ask: &TerminalAsk, gave_up: DaemonGaveUp<'_>| {
        prompter.as_mut().map_or(TerminalAnswer::Refused, |prompter| prompter.answer(ask, gave_up))
    };
    // The agent sends nothing while it waits for an answer: input, or a hang-up, means it
    // stopped waiting.
    let input_pending = |stream: &Stream| stream.input_waiting() || stream.peer_has_hung_up();
    let terminal = has_terminal
        .then_some(run::TerminalAnswerer { input_pending: &input_pending, answer: &mut answer });
    // A hung agent takes the connection and never answers: give up on a late answer.
    let interrupter = match stream.interrupter() {
        Ok(interrupter) => interrupter,
        Err(error) => {
            eprintln!(
                "chaveiro: (control connection {}): expected a way to bound the wait for the \
                 agent | received: {error}",
                paths.control
            );
            return ExitCode::FAILURE;
        }
    };
    let deadline = AnswerDeadline::new(paths.control.to_string(), move || interrupter.interrupt());
    let mut client = Client::with_answer_deadline(stream, deadline);
    // Before the command's first request: an agent that cannot tell vaults apart would
    // answer for the wrong one.
    if let Err(failure) = run::name_the_vault(&mut client, vault.as_deref()) {
        eprintln!("chaveiro: {failure}");
        return ExitCode::FAILURE;
    }
    if command == Command::Reload {
        // Only for a file that reads: otherwise no dialog opens and the notice misleads.
        // The file is the one the agent says it reads, which `--config` may have moved.
        match run::reload_notice_wanted(&mut client) {
            Ok(true) => notice(run::reload_notice()),
            Ok(false) => {}
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                return ExitCode::FAILURE;
            }
        }
        return match run::reload(&mut client, style) {
            // The report is the answer; the status says whether it is a clean one.
            Ok(reloaded) => {
                let printed = print(&reloaded.report);
                if reloaded.problems_left { ExitCode::FAILURE } else { printed }
            }
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                ExitCode::FAILURE
            }
        };
    }
    if copying {
        let fetched = run::fetch_field_to_copy(&command, &mut client, &mut notice, terminal);
        // The agent serves few connections at once: this one is not needed while the
        // secret waits on the clipboard.
        drop(client);
        let copy = fetched
            .map_err(|failure| failure.to_string())
            .and_then(|fetched| copy::copy_field(&copied, &fetched, &mut notice, &mut RealTime));
        copied.release();
        return match copy {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(query) = credential_query {
        let fetched = run::fetch_git_credential(query, &mut client, &mut notice, terminal);
        return match fetched {
            Ok(None) => ExitCode::SUCCESS,
            Ok(Some(credential)) => match git_credential::answer(&credential) {
                Ok(lines) => print(&lines),
                Err(message) => {
                    eprintln!("chaveiro: {message}");
                    ExitCode::FAILURE
                }
            },
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(launch) = launch_of {
        let fetched = run::fetch_fields_for_program(
            launch.path.to_string_lossy().into_owned(),
            launch.fields.clone(),
            &mut client,
            &mut notice,
            terminal,
        );
        // The program may run for hours, and the agent serves few connections at once.
        drop(client);
        return match fetched {
            Ok(values) => launch.start(values),
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Log { lines } = command {
        return match run::log(&mut client, style, lines, json) {
            // The entries are the answer. What the check of the chain found goes beside it, on
            // standard error so that `--json` stays a stream of entries, and the status says
            // whether the log can be trusted.
            Ok(logged) => {
                let printed = print(&logged.listing);
                eprint!("{}", logged.findings);
                if logged.chain_broken { ExitCode::FAILURE } else { printed }
            }
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                ExitCode::FAILURE
            }
        };
    }
    let outcome = match command {
        Command::VaultLoginApiKey { accept_kdf_change } => run::login_with_api_key(
            &mut client,
            accept_kdf_change,
            &mut read_api_key,
            &mut notice,
            terminal,
        ),
        Command::VaultAdd { .. }
        | Command::VaultEdit { .. }
        | Command::VaultAddItem { .. }
        | Command::VaultEditItem { .. }
        | Command::VaultRm { .. }
        | Command::VaultMove { .. }
        | Command::VaultImport { .. }
        | Command::VaultRestore { .. }
        | Command::VaultFolderCreate { .. }
        | Command::VaultFolderRename { .. }
        | Command::VaultFolderMove { .. }
        | Command::VaultFolderRemove { .. }
        | Command::VaultFolderRestore { .. }
        | Command::VaultTrashEmpty
        | Command::VaultHistoryRestore { .. }
        | Command::VaultHistoryRemove { .. }
        | Command::VaultKeepassSettingsSet { .. } => run::write_to_vault(
            &command,
            json,
            &mut client,
            &mut |source, item| match secrets_from_stdin.borrow_mut().as_mut() {
                // The password that would be typed is the line `password=`.
                Some(secrets) if source == PasswordSource::Prompt => secrets.take("password"),
                _ => read_password(source, item),
            },
            &mut |secret, prompt, what| match secrets_from_stdin.borrow_mut().as_mut() {
                Some(secrets) => secrets.take(&secret.stdin_name()),
                None => read_hidden(prompt, what),
            },
            &mut notice,
            terminal,
        ),
        Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes }) => run::enable_quick_unlock(
            &mut client,
            &mut |held| confirm_quick_unlock_here(held, yes),
            &mut notice,
        ),
        Command::SshNew { .. } | Command::SshImport { .. } => run::create_ssh_key(
            &command,
            json,
            &mut client,
            &mut read_key_passphrase,
            &mut notice,
            terminal,
        ),
        _ => run::execute(&command, json, &mut client, style, &mut notice, terminal),
    };
    match outcome {
        Ok(text) => print(&text),
        Err(failure) => {
            eprintln!("chaveiro: {failure}");
            ExitCode::FAILURE
        }
    }
}
