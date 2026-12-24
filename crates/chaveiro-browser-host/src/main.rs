// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-browser-host` executable, which a browser starts.

use std::io::{self, IsTerminal as _};
use std::process::ExitCode;

use chaveiro_browser_host::host;
use chaveiro_platform::memory::{HardeningScope, harden_process};
use chaveiro_platform::paths::Paths;

/// The exit status of a command line it does not take.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    // First thing: a library loaded from here on comes from System32, never from the
    // working directory or PATH. Best effort; nothing to report from this program.
    let _ = chaveiro_platform::mitigation::restrict_library_search();
    // Before anything that can panic: the default hook would print the message, and with it
    // whatever value the program was holding.
    chaveiro_platform::panic_report::install();
    // The browser picks the arguments (the caller's origin, the manifest's path, a window),
    // and its manifest already names who may call: they are not read.
    if std::env::args_os().nth(1).is_some_and(|argument| argument == "--version") {
        println!("chaveiro-browser-host {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if io::stdin().is_terminal() {
        eprintln!(
            "chaveiro-browser-host: a browser starts this program; run `chaveiro browser setup`"
        );
        return ExitCode::from(EXIT_USAGE);
    }
    // Before a password passes through. Best effort, as in the other programs.
    let _ = harden_process(HardeningScope::Leaf);

    let paths = match Paths::from_process_environment() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("chaveiro-browser-host: {error}");
            return ExitCode::FAILURE;
        }
    };
    match host::serve(io::stdin(), io::stdout(), &paths.control) {
        Ok(()) => ExitCode::SUCCESS,
        // A browser shows it in its own log.
        Err(error) => {
            eprintln!("chaveiro-browser-host: {error}");
            ExitCode::FAILURE
        }
    }
}
