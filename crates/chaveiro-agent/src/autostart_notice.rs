// SPDX-License-Identifier: GPL-3.0-or-later

//! What the agent says at start about its own start at login.
//!
//! An uninstall removes the programs but cannot reach the registration of every user: on
//! Windows the `Run` value is under each user's own hive. A registration that names a
//! program that is gone starts nothing at login, and nothing else says so until the user
//! runs `chaveiro autostart`. An agent started by hand, or from another install, is the
//! first place the user looks.

use std::path::Path;

use chaveiro_platform::autostart::{self, AutostartState};

use crate::diagnostics;

/// The warning for a registration whose program `exists` finds no file for, or `None` when
/// there is nothing to say.
#[must_use]
pub fn stale_registration_warning(
    state: &AutostartState,
    exists: impl Fn(&Path) -> bool,
) -> Option<String> {
    state.missing_program(exists).map(|program| {
        format!(
            "start at login is registered for {}, which no longer exists, so nothing starts \
             the agent at login; run `chaveiro autostart enable` to register this install, \
             or `chaveiro autostart disable` to remove the registration",
            program.display()
        )
    })
}

/// Logs [`stale_registration_warning`] for the registration of this user. A registration
/// that cannot be read is not a problem to report here: `chaveiro autostart` says why.
pub fn warn_if_registration_is_stale() {
    if let Ok(state) = autostart::status()
        && let Some(warning) = stale_registration_warning(&state, Path::is_file)
    {
        diagnostics::warning(format_args!("{warning}"));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// The files a test says exist, standing in for the file system.
    struct FakeFiles(Vec<PathBuf>);

    impl FakeFiles {
        fn exists(&self, path: &Path) -> bool {
            self.0.iter().any(|file| file == path)
        }
    }

    #[test]
    fn a_registration_of_a_program_that_is_gone_is_warned_about_by_name() {
        let gone = PathBuf::from(r"C:\Program Files\chaveiro\chaveiro-agent.exe");
        let files = FakeFiles(Vec::new());

        let warning =
            stale_registration_warning(&AutostartState::Registered { program: gone }, |path| {
                files.exists(path)
            });

        assert_eq!(
            warning.as_deref(),
            Some(
                "start at login is registered for C:\\Program Files\\chaveiro\\chaveiro-agent.exe, \
                 which no longer exists, so nothing starts the agent at login; run `chaveiro \
                 autostart enable` to register this install, or `chaveiro autostart disable` to \
                 remove the registration"
            )
        );
    }

    #[test]
    fn a_registration_that_works_or_is_absent_is_not_warned_about() {
        let present = PathBuf::from("agent");
        let files = FakeFiles(vec![present.clone()]);
        for state in [
            AutostartState::NotRegistered,
            AutostartState::Registered { program: present.clone() },
            AutostartState::NeedsApproval { program: present },
        ] {
            assert_eq!(
                stale_registration_warning(&state, |path| files.exists(path)),
                None,
                "(warning for {state:?}): expected none, the program exists or nothing is registered"
            );
        }
    }
}
