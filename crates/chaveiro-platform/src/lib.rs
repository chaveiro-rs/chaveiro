// SPDX-License-Identifier: GPL-3.0-or-later

//! Operating system glue for chaveiro.
//!
//! - [`paths`]: where configuration, cache, state and the IPC endpoints live on each
//!   system, with environment overrides.
//! - [`ipc`]: the local transport the agent, the control channel and the WSL relay share:
//!   a Unix socket in a private directory, or a Windows named pipe only its owner can open.
//! - [`memory`]: secret buffers pinned in RAM, and the process-wide hardening against core
//!   dumps, crash reports and other processes of the same user reading the daemon's memory.
//! - [`sealing`]: where the key that seals unlocked secrets in memory lives on this system.
//! - [`process`]: starting children with the user's normal access from a hardened daemon.
//! - [`environment`]: the agent started again without the variables that load code into
//!   it, and the variables its dialog and window keep.
//! - [`restart`]: the agent starting itself again, out of reach of whoever launched it, on
//!   Windows.
//! - [`mitigation`]: the Windows mitigation policies the agent and its helpers are born
//!   with, and the library search path every program limits to System32.
//! - [`autostart`]: starting the agent at login, with a systemd user unit on Linux, a
//!   LaunchAgent on macOS and the per-user `Run` key on Windows; [`autostart::systemd`] installs other user
//!   services the same way.
//! - [`config_file`]: the configuration file, replaced in one step when the agent edits it.
//! - [`safe_replace`]: replacing a file whole (the configuration, a password database) so a
//!   failure at any step leaves the old one.
//! - [`console`]: giving a Windows program without a console the one that started it, to
//!   print `--help` and `--check` in.
//! - [`credentials`]: the few named secrets kept across restarts, in Credential Manager on
//!   Windows and in private files elsewhere.
//! - [`file_identity`]: telling a file replaced by a rename from the one it replaced.
//! - [`helper_file`]: a helper program as one open file, to compare with what it was and to
//!   start it from.
//! - [`install_access`]: whether the user's own programs can write or read a file or a
//!   directory, to warn about an install they can swap programs in.
//! - [`machine_settings`]: the machine settings the agent's protections depend on (disk
//!   and swap encryption, hibernation, Yama, System Integrity Protection), read without
//!   elevation.
//! - [`self_update`]: the staged download opened so that what is hashed is what is used, and
//!   two paths swapped in one step, and whether the process is elevated.
//! - [`own_executable`]: whether the running program was replaced on disk, an update that
//!   waits for a restart.
//! - [`process_tracing`]: whether another program is attached to a process.
//! - [`display`]: finding the user's display from a daemon that started before the
//!   graphical session.
//! - [`screen`]: where a dialog belongs on the monitor the user is working on.
//! - [`capture`]: whether screenshots and screen sharing may capture the dialog and the
//!   window.
//! - [`secure_input`]: macOS secure event input while a secret field has the keyboard.
//! - [`system_log`]: the journal and the Application event log, where the agent mirrors its
//!   audit entries out of reach of the user's programs.
//! - [`hello`]: Windows Hello, whose signature of a challenge is the key of quick unlock.
//! - [`webauthn`]: asking a FIDO security key for an assertion through Windows' WebAuthn
//!   service, which owns the device.
//! - `hidraw` (Linux only): a FIDO security key's `/dev/hidraw*` node, read and written one
//!   report at a time with every wait bounded.
//! - [`tpm`]: keys kept in the machine's TPM, made and signed with through Windows' Platform
//!   Crypto Provider, or on Linux through the kernel's TPM device (`/dev/tpmrm0`).
//! - [`enclave_key`]: SSH keys made in a Mac's Secure Enclave, kept as the blob that gives
//!   them back and signed with through the Security framework.
//! - [`iohid`]: a FIDO security key on macOS through IOKit's `IOHIDManager`, read and written
//!   one report at a time with every wait bounded. Its IOKit calls run on macOS only; the
//!   queue, the job mailbox and the choice of devices are tested everywhere.
//! - [`termination`]: hearing `SIGTERM`, Ctrl+C and a closing console in time to clean up.
//! - [`terminal`]: reading a secret from the terminal a command runs in, without echo.
//! - [`standard_input`]: standard input read without a buffer that would keep a secret,
//!   and a Windows console read as text rather than in its code page.
//! - [`agent_process`]: finding the agent's process by what the kernel says and ending it,
//!   for an agent that no longer answers.
//! - [`text_encoding`]: text in the Windows ANSI code page, for the one reader of a pipe
//!   that decodes it so (Windows Installer's `WixQuietExec`).
//! - [`panic_report`]: what a panic writes to standard error, which leaves the message out of
//!   a release build.
//! - `wsl_distributions` (Windows): the registered WSL distributions, without starting WSL.
//! - `scratch_directory` (test support only): a directory of a test's own, removed when
//!   the test ends.

pub mod agent_process;
pub mod autostart;
pub mod capture;
#[cfg(windows)]
mod com;
pub mod config_file;
pub mod console;
#[cfg(target_os = "macos")]
mod corefoundation;
pub mod credentials;
pub mod display;
pub mod enclave_key;
pub mod environment;
pub mod file_identity;
#[cfg(all(windows, test))]
mod handle_table;
pub mod hello;
pub mod helper_file;
#[cfg(target_os = "linux")]
pub mod hidraw;
pub mod install_access;
pub mod iohid;
pub mod ipc;
#[cfg(all(test, unix))]
mod killed_on_drop;
pub mod local_time;
pub mod machine_settings;
pub mod memory;
pub mod mitigation;
pub mod own_executable;
pub mod panic_report;
pub mod paths;
pub mod process;
pub mod process_tracing;
#[cfg(windows)]
mod registry;
pub mod restart;
pub mod safe_replace;
#[cfg(any(test, feature = "test-support"))]
pub mod scratch_directory;
pub mod screen;
pub mod sealing;
#[cfg(target_os = "macos")]
mod sec_key;
pub mod secure_input;
pub mod self_update;
pub mod standard_input;
pub mod system_log;
pub mod terminal;
pub mod termination;
pub mod text_encoding;
pub mod tpm;
pub mod user_environment;
pub mod user_registry;
pub mod web_address;
pub mod webauthn;
#[cfg(windows)]
mod win32;
#[cfg(windows)]
pub mod wsl_distributions;
