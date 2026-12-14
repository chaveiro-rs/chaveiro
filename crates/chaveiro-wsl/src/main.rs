// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-wsl` executable: the listener when built for Linux, the relay when built
//! for Windows.

use std::process::ExitCode;

use chaveiro_wsl::arguments::{self, Invocation, Options, Role, ServiceCommand};

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    // First thing: a library loaded from here on comes from System32, never from the
    // working directory or PATH. Best effort; nothing to report from this program.
    let _ = chaveiro_platform::mitigation::restrict_library_search();
    // Before anything that can panic: the default hook would print the message, and with it
    // whatever value the program was holding.
    chaveiro_platform::panic_report::install();
    let role = Role::current();
    match arguments::parse(role, std::env::args_os().skip(1)) {
        Ok(Invocation::Run(options)) => run(options),
        Ok(Invocation::Service(command)) => match manage_service(command) {
            Ok((text, status)) => {
                print!("{text}");
                ExitCode::from(status)
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
        Ok(Invocation::Help) => {
            print!("{}", role.usage());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("chaveiro-wsl {} ({role})", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}\n\n{}", role.usage());
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// The relay has no service: the command line of its role has no such command.
#[cfg(windows)]
fn manage_service(command: ServiceCommand) -> Result<(String, u8), String> {
    Err(format!("(command): expected one for the listener inside WSL | received: {command:?}"))
}

/// Installs, reports or removes the listener's systemd user service, and returns what to
/// print and the exit status: 0, or for `status` the one its [`ListenerHealth`] names.
///
/// [`ListenerHealth`]: chaveiro_wsl::service::ListenerHealth
#[cfg(not(windows))]
fn manage_service(command: ServiceCommand) -> Result<(String, u8), String> {
    use std::path::Path;
    use std::time::Duration;

    use chaveiro_platform::autostart::systemd::{self, OnInstall, OnRemove};
    use chaveiro_wsl::probe::{SocketAnswer, probe_socket};
    use chaveiro_wsl::service::{self, ListenerSetup, SERVICE_NAME};

    /// How long a probe waits for the agent's answer, through the relay.
    const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long `install` waits for the restarted listener to open its socket.
    const START_ATTEMPTS: u32 = 50;
    const START_INTERVAL: Duration = Duration::from_millis(100);

    let variable = |name: &str| std::env::var_os(name);
    match command {
        ServiceCommand::Install(options) => {
            service::check_interop(Path::new(service::BINFMT_DIRECTORY))?;
            service::check_systemd(Path::new(service::SYSTEMD_BOOTED_DIRECTORY))?;
            let relay = arguments::relay_program(
                options.relay,
                variable("CHAVEIRO_WSL_RELAY"),
                variable("PATH"),
            )?;
            let socket = match options.socket {
                Some(socket) => std::path::absolute(&socket).map_err(|error| {
                    format!(
                        "(--socket {}): expected a usable path | received: {error}",
                        socket.display()
                    )
                })?,
                None => service::default_socket(&variable)?,
            };
            let program = std::env::current_exe().map_err(|error| {
                format!("(current executable): expected its path | received: {error}")
            })?;
            let distribution =
                std::env::var("WSL_DISTRO_NAME").ok().filter(|name| !name.is_empty());
            if distribution.is_none() {
                eprintln!("warning: {}", service::NO_DISTRIBUTION_WARNING);
            }
            let setup = ListenerSetup {
                program,
                relay,
                socket,
                pipe_prefix: options.pipe_prefix,
                distribution,
            };
            let unit = service::listener_service(&setup)?;
            // Restart, so a changed relay or socket takes effect now rather than at the
            // next boot.
            systemd::install(&unit, OnInstall::Restart).map_err(|error| error.to_string())?;
            let mut answer = SocketAnswer::NotListening("not started yet".to_owned());
            for _ in 0..START_ATTEMPTS {
                answer = probe_socket(&setup.socket, PROBE_TIMEOUT);
                if !matches!(answer, SocketAnswer::NotListening(_)) {
                    break;
                }
                std::thread::sleep(START_INTERVAL);
            }
            Ok((service::installed_text(&setup, &answer), 0))
        }
        ServiceCommand::Status => {
            let state = systemd::state(SERVICE_NAME).map_err(|error| error.to_string())?;
            let (active, installed_socket) = match &state {
                systemd::UserServiceState::NotInstalled => (None, None),
                systemd::UserServiceState::Installed { arguments, .. } => (
                    Some(systemd::is_active(SERVICE_NAME).map_err(|error| error.to_string())?),
                    service::installed_options(arguments).and_then(|options| options.socket),
                ),
            };
            let socket = match installed_socket {
                Some(socket) => socket,
                None => service::default_socket(&variable)?,
            };
            let answer = probe_socket(&socket, PROBE_TIMEOUT);
            let health = service::ListenerHealth::of(&state, active, &answer);
            Ok((service::status_text(&state, active, &socket, &answer), health.exit_status()))
        }
        ServiceCommand::Uninstall => {
            // Stop it too, unlike `chaveiro autostart disable`, which leaves the agent
            // running: a listener left without its unit is only a socket nobody manages.
            if systemd::remove(SERVICE_NAME, OnRemove::Stop).map_err(|error| error.to_string())? {
                Ok((format!("{SERVICE_NAME} stopped and removed\n"), 0))
            } else {
                Ok((format!("no {SERVICE_NAME} to remove\n"), 0))
            }
        }
    }
}

/// The relay: carries the link on standard input and output to the agent's WSL pipe.
#[cfg(windows)]
fn run(options: Options) -> ExitCode {
    use std::sync::Arc;

    use chaveiro_platform::ipc::Stream;
    use chaveiro_platform::paths::Paths;
    use chaveiro_wsl::diagnostics;
    use chaveiro_wsl::relay::{Connector, run_relay};

    // Variables do not cross from WSL into a Windows program, so a sandboxed agent's
    // prefix comes on the command line.
    let pipe_prefix = options.pipe_prefix;
    let paths = Paths::from_variables(&|name| match &pipe_prefix {
        Some(prefix) if name == "CHAVEIRO_PIPE_PREFIX" => Some(prefix.into()),
        _ => std::env::var_os(name),
    });
    let endpoint = match paths.map(|paths| paths.wsl) {
        Ok(Some(endpoint)) => endpoint,
        Ok(None) => {
            diagnostics::error(format_args!(
                "(agent's WSL pipe): expected one on Windows | received: none"
            ));
            return ExitCode::FAILURE;
        }
        Err(error) => {
            diagnostics::error(format_args!("{error}"));
            return ExitCode::FAILURE;
        }
    };
    let connect: Arc<Connector> = Arc::new(move || Stream::connect(&endpoint));
    match run_relay(std::io::stdin().lock(), std::io::stdout(), connect) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            diagnostics::error(format_args!("{error}"));
            ExitCode::FAILURE
        }
    }
}

/// The listener: serves `ssh` on a socket until asked to stop.
#[cfg(not(windows))]
fn run(options: Options) -> ExitCode {
    use std::ffi::OsString;
    use std::sync::mpsc;
    use std::{fs, io, thread};

    use chaveiro_platform::ipc::Listener;
    use chaveiro_platform::paths::Endpoint;
    use chaveiro_platform::termination;
    use chaveiro_wsl::child::start_child_relay;
    use chaveiro_wsl::diagnostics;
    use chaveiro_wsl::listener::{Bridge, serve_clients};
    use chaveiro_wsl::service;

    /// Exit status when something already listens on the socket.
    const EXIT_ALREADY_RUNNING: u8 = 3;

    let relay = match arguments::relay_program(
        options.relay,
        std::env::var_os("CHAVEIRO_WSL_RELAY"),
        std::env::var_os("PATH"),
    ) {
        Ok(relay) => relay,
        Err(message) => {
            // Its own status, not the usage one: the command line was understood, and the
            // relay may only be on a drive that is not mounted yet, which a restart fixes.
            diagnostics::error(format_args!("{message}"));
            return ExitCode::from(service::EXIT_RELAY_MISSING);
        }
    };
    let socket = match options.socket {
        Some(socket) => socket,
        None => match service::default_socket(&|name| std::env::var_os(name)) {
            Ok(socket) => socket,
            Err(message) => {
                diagnostics::error(format_args!("{message}"));
                return ExitCode::FAILURE;
            }
        },
    };
    let endpoint = Endpoint::UnixSocket(socket.clone());
    let listener = match Listener::bind(&endpoint) {
        Ok(listener) => listener,
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            diagnostics::error(format_args!(
                "(socket {endpoint}): expected it free | received: something listens there, \
                 another chaveiro-wsl or a chaveiro-agent of this distribution"
            ));
            return ExitCode::from(EXIT_ALREADY_RUNNING);
        }
        Err(error) => {
            diagnostics::error(format_args!(
                "(socket {endpoint}): expected to listen | received: {error}"
            ));
            return ExitCode::FAILURE;
        }
    };

    let mut relay_arguments: Vec<OsString> = Vec::new();
    if let Some(prefix) = options.pipe_prefix {
        relay_arguments.extend(["--pipe-prefix".into(), prefix.into()]);
    }
    let distribution = std::env::var("WSL_DISTRO_NAME").ok().filter(|name| !name.is_empty());
    let relay_program = relay.clone();
    let bridge = Bridge::new(
        Box::new(move || start_child_relay(&relay_program, &relay_arguments)),
        distribution,
        Box::new(|line| diagnostics::warning(format_args!("{line}"))),
    );
    if let Err(error) = bridge.start() {
        diagnostics::error(format_args!(
            "(relay {}): expected it to start | received: {error}",
            relay.display()
        ));
        let _ = fs::remove_file(&socket);
        return ExitCode::FAILURE;
    }

    let (stop, stopped) = mpsc::channel::<String>();
    let on_signal = stop.clone();
    if let Err(error) = termination::on_termination(move |termination| {
        let _ = on_signal.send(termination.to_string());
    }) {
        diagnostics::warning(format_args!(
            "a request to terminate will leave the socket behind: {error}"
        ));
    }
    let serving = std::sync::Arc::clone(&bridge);
    let accepting = thread::Builder::new().name("wsl-accept".to_owned()).spawn(move || {
        let error = serve_clients(&listener, &serving);
        let _ =
            stop.send(format!("(socket): expected to keep accepting clients | received: {error}"));
    });
    if let Err(error) = accepting {
        diagnostics::error(format_args!("(thread): expected it to start | received: {error}"));
        return ExitCode::FAILURE;
    }
    diagnostics::info(format_args!(
        "listening on {endpoint}, relaying through {}",
        relay.display()
    ));

    let reason = stopped.recv().unwrap_or_else(|_| "every sender is gone".to_owned());
    diagnostics::info(format_args!("stopping: {reason}"));
    bridge.stop();
    // The listener is still blocked accepting on its thread and is never dropped, so the
    // socket is removed here. Nothing else can have bound the path while it listened.
    let _ = fs::remove_file(&socket);
    ExitCode::SUCCESS
}
