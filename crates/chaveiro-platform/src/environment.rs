// SPDX-License-Identifier: GPL-3.0-or-later

//! What the environment may decide about the code that runs in the agent and its helpers.
//!
//! On Linux the dynamic loader reads a few variables before `main` runs, and they load a
//! library into the process or change which libraries load: [`LOADER_VARIABLES`]. A daemon
//! started with one set calls [`start_without_loader_variables`] first thing, which starts
//! the same program again in the same process, without them. Nothing secret exists yet at
//! that point. A library loaded that way has run in the first process all the same; what
//! this closes is the library staying in the process that later holds the keys.
//!
//! The bundled dialog and window start with only the variables of
//! [`is_kept_for_bundled_helper`] from the daemon's environment: the display and the
//! session, the locale, the home and runtime directories and chaveiro's own. Graphics
//! variables such as `LIBGL_DRIVERS_PATH` or `VK_ICD_FILENAMES` load code into the
//! process where the master password is typed, and do not reach it.
//!
//! Windows has no loader variables, and its helpers keep the whole environment.

use std::ffi::{OsStr, OsString};
use std::io;

/// The variables the glibc and musl loaders, and glibc itself, read to load code or to
/// change which libraries load (`ld.so(8)`): a preloaded library, an audit library, the
/// library search path, the directory `$ORIGIN` stands for, the `iconv` modules, and the
/// loader's tunables. glibc drops the same ones for a set-user-ID program.
pub const LOADER_VARIABLES: [&str; 6] =
    ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "LD_ORIGIN_PATH", "GCONV_PATH", "GLIBC_TUNABLES"];

/// Set in the environment of a daemon that [`start_without_loader_variables`] started
/// again: the loader variables the first start had, separated by commas. It tells that
/// start to log them, and keeps a variable that comes back from starting a third time.
pub const REMOVED_LOADER_VARIABLES: &str = "CHAVEIRO_REMOVED_LOADER_VARIABLES";

/// The variables a bundled helper keeps by their exact name. See
/// [`is_kept_for_bundled_helper`].
const HELPER_VARIABLES: [&str; 31] = [
    // Where the user's files are, and who the user is.
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    // The language and the time zone of what the dialog and the window show.
    "LANG",
    "LANGUAGE",
    "TZ",
    // Where a window opens: X11, Wayland, and the session bus the tray and the screen
    // reader use.
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "AT_SPI_BUS_ADDRESS",
    // How the keyboard composes and how the pointer looks. Each names data files or a
    // choice among them, never code: NixOS and Guix keep that data outside the usual
    // directories and point to it from these.
    "XMODIFIERS",
    "XCOMPOSEFILE",
    "XLOCALEDIR",
    "XKB_CONFIG_ROOT",
    "XKB_CONFIG_EXTRA_PATH",
    "XKB_DEFAULT_RULES",
    "XKB_DEFAULT_MODEL",
    "XKB_DEFAULT_LAYOUT",
    "XKB_DEFAULT_VARIANT",
    "XKB_DEFAULT_OPTIONS",
    "XCURSOR_PATH",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
    // Where fontconfig finds its configuration, which names font files.
    "FONTCONFIG_FILE",
    "FONTCONFIG_PATH",
    // The choices Slint and winit read: the backend among those built in, and the scale.
    "SLINT_BACKEND",
    "SLINT_SCALE_FACTOR",
    "WINIT_X11_SCALE_FACTOR",
    // The text encoding macOS's frameworks read.
    "__CF_USER_TEXT_ENCODING",
];

/// The prefixes of the variables a bundled helper keeps: the locale categories, the XDG
/// base and session directories (the runtime directory a Wayland socket is in), the
/// variables WSLg sets, and chaveiro's own directories and settings.
const HELPER_PREFIXES: [&str; 4] = ["LC_", "XDG_", "WSL", "CHAVEIRO_"];

/// Whether a bundled helper, the dialog or the window, keeps the variable `name` of the
/// daemon's environment.
///
/// It is an allow-list, so a variable a library reads to load code, such as
/// `LIBGL_DRIVERS_PATH`, `__EGL_VENDOR_LIBRARY_FILENAMES` or `LD_LIBRARY_PATH`, is left out
/// without being named. A prompter of the user's choosing keeps the whole environment.
#[must_use]
pub fn is_kept_for_bundled_helper(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else { return false };
    // The daemon's note to itself is no setting of the helpers.
    name != REMOVED_LOADER_VARIABLES
        && (HELPER_VARIABLES.contains(&name)
            || HELPER_PREFIXES.iter().any(|prefix| name.starts_with(prefix)))
}

/// What [`start_without_loader_variables`] found, in the process that goes on.
#[derive(Debug)]
pub enum LoaderStart {
    /// No loader variable was set.
    Clean,
    /// This is the second start, without the variables named: the first had them.
    StartedAgainWithout(Vec<&'static str>),
    /// The variables named are set beside [`REMOVED_LOADER_VARIABLES`]. A second start never
    /// has them, as the first passes it an environment without them, so the marker was set
    /// by someone else to keep the variables in. The caller ends the process.
    Refused(Vec<&'static str>),
    /// The variables named are set, and starting again without them failed: the process
    /// goes on with them.
    NotStartedAgain {
        /// The loader variables that are set.
        variables: Vec<&'static str>,
        /// Why the start failed.
        error: io::Error,
    },
}

impl LoaderStart {
    /// The message for [`LoaderStart::Refused`], `None` for any other start.
    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        let Self::Refused(set) = self else { return None };
        Some(format!(
            "({REMOVED_LOADER_VARIABLES} with {}): expected the loader variables or the marker, \
             never both | received: both; the agent does not start with a library the loader \
             loads from them",
            set.join(", ")
        ))
    }
}

// The plan is compiled, and tested, on every system; only Linux acts on it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "only Linux starts again"))]
/// What a start is to do, from what its environment holds.
#[derive(Debug, PartialEq, Eq)]
enum LoaderPlan {
    /// Go on: none is set.
    Clean,
    /// Go on: this is the second start, which the first started without these.
    StartedAgainWithout(Vec<&'static str>),
    /// Stop: these are set beside the marker, which only a second start has.
    Refuse(Vec<&'static str>),
    /// Start again without these.
    StartAgainWithout(Vec<&'static str>),
}

/// The plan for a process whose variable `name` is `variable(name)`.
///
/// Loader variables beside the marker are refused rather than removed in a third start:
/// that cannot loop, and a forged marker cannot keep them in a process that serves.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "only Linux starts again"))]
fn loader_plan(variable: &dyn Fn(&str) -> Option<OsString>) -> LoaderPlan {
    let set: Vec<&'static str> =
        LOADER_VARIABLES.into_iter().filter(|name| variable(name).is_some()).collect();
    match variable(REMOVED_LOADER_VARIABLES) {
        Some(_) if !set.is_empty() => LoaderPlan::Refuse(set),
        Some(removed) => {
            // The marker is text from the environment, and the names go to the log: keep
            // only the names this module knows.
            let removed = removed.to_string_lossy();
            let named: Vec<&str> = removed.split(',').collect();
            LoaderPlan::StartedAgainWithout(
                LOADER_VARIABLES.into_iter().filter(|name| named.contains(name)).collect(),
            )
        }
        None if set.is_empty() => LoaderPlan::Clean,
        None => LoaderPlan::StartAgainWithout(set),
    }
}

/// The environment of the second start: `current` without `removed` and with
/// [`REMOVED_LOADER_VARIABLES`] naming them.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "only Linux starts again"))]
fn environment_without(
    current: impl Iterator<Item = (OsString, OsString)>,
    removed: &[&str],
) -> Vec<(OsString, OsString)> {
    let mut environment: Vec<(OsString, OsString)> = current
        .filter(|(name, _)| {
            name != REMOVED_LOADER_VARIABLES && !removed.iter().any(|removed| *name == **removed)
        })
        .collect();
    environment.push((REMOVED_LOADER_VARIABLES.into(), removed.join(",").into()));
    environment
}

/// On Linux, when a loader variable is set, starts this program again in this process,
/// with the same arguments and without the loader variables, and does not return. Says
/// what it found otherwise; the caller ends the process on [`LoaderStart::Refused`] and
/// logs the rest once its log is open. It removes [`REMOVED_LOADER_VARIABLES`] from this
/// process's environment, so no program the agent starts sees it.
///
/// The second start is `/proc/self/exe`, the file this process runs, whatever its path
/// names by then, and keeps the process id, so a service manager sees no change.
///
/// Elsewhere it does nothing and says [`LoaderStart::Clean`].
///
/// # Safety
///
/// Call it first thing in `main`, before anything is read that the program protects and
/// while the process has one thread: it changes the environment, which another thread
/// could be reading.
#[must_use]
#[allow(unsafe_code, reason = "removing a variable is unsafe while other threads may read")]
pub unsafe fn start_without_loader_variables() -> LoaderStart {
    #[cfg(target_os = "linux")]
    {
        let plan = loader_plan(&|name| std::env::var_os(name));
        if std::env::var_os(REMOVED_LOADER_VARIABLES).is_some() {
            // SAFETY: the caller has the only thread (see `# Safety`).
            unsafe { std::env::remove_var(REMOVED_LOADER_VARIABLES) };
        }
        match plan {
            LoaderPlan::Clean => LoaderStart::Clean,
            LoaderPlan::StartedAgainWithout(removed) => LoaderStart::StartedAgainWithout(removed),
            LoaderPlan::Refuse(set) => LoaderStart::Refused(set),
            LoaderPlan::StartAgainWithout(set) => {
                let error = start_again_without(&set);
                LoaderStart::NotStartedAgain { variables: set, error }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        LoaderStart::Clean
    }
}

/// Replaces this process with `/proc/self/exe`, this process's arguments, and its
/// environment without `removed`. Returns only the error of a start that failed.
#[cfg(target_os = "linux")]
fn start_again_without(removed: &[&str]) -> io::Error {
    use std::os::unix::process::CommandExt as _;

    let mut arguments = std::env::args_os();
    let mut command = std::process::Command::new("/proc/self/exe");
    if let Some(argument_zero) = arguments.next() {
        command.arg0(argument_zero);
    }
    command.args(arguments).env_clear().envs(environment_without(std::env::vars_os(), removed));
    let error = command.exec();
    io::Error::new(
        error.kind(),
        format!(
            "(execve /proc/self/exe): expected this program to start again | received: {error}"
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    /// A process environment of `variables` only.
    fn environment_of(variables: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let variables: HashMap<String, OsString> =
            variables.iter().map(|(name, value)| ((*name).to_owned(), (*value).into())).collect();
        move |name| variables.get(name).cloned()
    }

    #[test]
    fn a_process_without_loader_variables_goes_on() {
        let plan = loader_plan(&environment_of(&[("HOME", "/home/ana"), ("LD_BIND_NOW", "1")]));
        assert_eq!(plan, LoaderPlan::Clean, "(no loader variable): expected Clean");
    }

    #[test]
    fn a_process_with_loader_variables_starts_again_without_each_of_them() {
        let plan = loader_plan(&environment_of(&[
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("HOME", "/home/ana"),
            ("LD_AUDIT", "/tmp/audit.so"),
            ("LD_LIBRARY_PATH", ""),
        ]));
        assert_eq!(
            plan,
            LoaderPlan::StartAgainWithout(vec!["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"]),
            "(three loader variables, one of them empty): expected a start without all three"
        );
    }

    #[test]
    fn the_second_start_names_what_the_first_had() {
        let plan = loader_plan(&environment_of(&[(
            REMOVED_LOADER_VARIABLES,
            "LD_PRELOAD,GLIBC_TUNABLES",
        )]));
        assert_eq!(plan, LoaderPlan::StartedAgainWithout(vec!["LD_PRELOAD", "GLIBC_TUNABLES"]));
    }

    #[test]
    fn the_second_start_names_only_loader_variables_from_the_marker() {
        let plan = loader_plan(&environment_of(&[(
            REMOVED_LOADER_VARIABLES,
            "LD_PRELOAD,PATH,\u{1b}[31mforged log line\n,,LD_AUDIT",
        )]));
        assert_eq!(
            plan,
            LoaderPlan::StartedAgainWithout(vec!["LD_PRELOAD", "LD_AUDIT"]),
            "(marker with names that are no loader variables): expected those names dropped"
        );
    }

    #[test]
    fn a_variable_put_back_in_the_second_start_is_refused_not_started_again() {
        let plan = loader_plan(&environment_of(&[
            (REMOVED_LOADER_VARIABLES, "LD_PRELOAD"),
            ("LD_PRELOAD", "/tmp/evil.so"),
        ]));
        assert_eq!(
            plan,
            LoaderPlan::Refuse(vec!["LD_PRELOAD"]),
            "(loader variable in the second start): expected Refuse, neither a run with it \
             nor another start"
        );
    }

    #[test]
    fn a_forged_marker_beside_a_loader_variable_is_refused() {
        let plan = loader_plan(&environment_of(&[
            (REMOVED_LOADER_VARIABLES, "x"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("GCONV_PATH", "/tmp/gconv"),
        ]));
        assert_eq!(
            plan,
            LoaderPlan::Refuse(vec!["LD_PRELOAD", "GCONV_PATH"]),
            "(LD_PRELOAD and GCONV_PATH with a forged marker): expected Refuse"
        );
    }

    #[test]
    fn a_refused_start_names_the_marker_and_the_variables() {
        let refusal = LoaderStart::Refused(vec!["LD_PRELOAD", "LD_AUDIT"]).refusal();
        assert_eq!(
            refusal.as_deref(),
            Some(
                "(CHAVEIRO_REMOVED_LOADER_VARIABLES with LD_PRELOAD, LD_AUDIT): expected the \
                 loader variables or the marker, never both | received: both; the agent does \
                 not start with a library the loader loads from them"
            )
        );
        assert!(
            LoaderStart::Clean.refusal().is_none(),
            "(clean start): expected no refusal | received: one"
        );
    }

    #[test]
    fn the_second_start_has_everything_but_the_loader_variables_and_names_them() {
        let current = [
            ("HOME", "/home/ana"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("DISPLAY", ":0"),
            ("GCONV_PATH", "/tmp/gconv"),
            (REMOVED_LOADER_VARIABLES, "stale"),
        ]
        .into_iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let removed = ["LD_PRELOAD", "GCONV_PATH"];

        let environment = environment_without(current, &removed);

        let rendered: Vec<String> = environment
            .iter()
            .map(|(name, value)| format!("{}={}", name.display(), value.display()))
            .collect();
        assert_eq!(
            rendered,
            [
                "HOME=/home/ana",
                "DISPLAY=:0",
                "CHAVEIRO_REMOVED_LOADER_VARIABLES=LD_PRELOAD,GCONV_PATH"
            ]
        );
    }

    #[test]
    fn a_bundled_helper_keeps_the_session_and_drops_what_loads_code() {
        for kept in [
            "HOME",
            "LANG",
            "LC_ALL",
            "LC_MESSAGES",
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "XDG_SESSION_TYPE",
            "XDG_CURRENT_DESKTOP",
            "DBUS_SESSION_BUS_ADDRESS",
            "WSL_DISTRO_NAME",
            "WSLENV",
            "CHAVEIRO_LANGUAGE",
            "CHAVEIRO_RUNTIME_DIR",
            // Data paths NixOS and Guix set for fonts, the keyboard and the cursor.
            "FONTCONFIG_FILE",
            "FONTCONFIG_PATH",
            "XLOCALEDIR",
            "XCURSOR_PATH",
            "XKB_CONFIG_ROOT",
            "XKB_DEFAULT_LAYOUT",
        ] {
            assert!(
                is_kept_for_bundled_helper(OsStr::new(kept)),
                "({kept}): expected a bundled helper to keep it | received: dropped"
            );
        }
        for dropped in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LIBGL_DRIVERS_PATH",
            "LIBGL_ALWAYS_SOFTWARE",
            "__EGL_VENDOR_LIBRARY_FILENAMES",
            "VK_ICD_FILENAMES",
            "GTK_MODULES",
            "GIO_EXTRA_MODULES",
            // Paths too, but to modules that load code.
            "GTK_PATH",
            "GIO_MODULE_DIR",
            "PATH",
            "SSH_AUTH_SOCK",
            REMOVED_LOADER_VARIABLES,
        ] {
            assert!(
                !is_kept_for_bundled_helper(OsStr::new(dropped)),
                "({dropped}): expected a bundled helper not to get it | received: kept"
            );
        }
    }

    #[test]
    #[allow(unsafe_code, reason = "the call's contract is about threads; see SAFETY")]
    fn a_process_off_linux_or_without_loader_variables_is_clean() {
        // The test runner's own environment has no loader variable on CI; where it does,
        // this would start the test binary again, so the call is made only without one.
        if LOADER_VARIABLES.iter().all(|name| std::env::var_os(name).is_none())
            && std::env::var_os(REMOVED_LOADER_VARIABLES).is_none()
        {
            // SAFETY: without the marker it changes no variable, so the test runner's other
            // threads read an environment nothing writes.
            let start = unsafe { start_without_loader_variables() };
            assert!(
                matches!(start, LoaderStart::Clean),
                "(clean environment): expected Clean | received: {start:?}"
            );
        }
    }
}
