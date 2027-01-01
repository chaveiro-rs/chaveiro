// SPDX-License-Identifier: GPL-3.0-or-later

//! `autostart`: what starts the agent at login.

use std::path::Path;

use chaveiro_i18n::tr;
use chaveiro_platform::autostart::AutostartState;

/// `chaveiro autostart`: whether the agent starts at login. `agent` is the agent beside
/// this command, when there is one, so a registration of another program is pointed out.
#[must_use]
pub fn autostart_status(state: &AutostartState, agent: Option<&Path>) -> String {
    match (state, agent) {
        (AutostartState::NotRegistered, _) => {
            tr!("The agent does not start at login. Enable it with `chaveiro autostart enable`.\n")
                .to_owned()
        }
        (AutostartState::NeedsApproval { program }, _) => tr!(
            "The agent is registered for {program}, but macOS has not allowed it to start at login.\nAllow Chaveiro in System Settings > General > Login Items, then run `chaveiro autostart` again.\n",
            program = program.display(),
        ),
        (AutostartState::Registered { program }, Some(agent)) if program != agent => tr!(
            "The agent starts at login from {program}, not from {agent}.\nRun `chaveiro autostart enable` to start this one instead.\n",
            program = program.display(),
            agent = agent.display(),
        ),
        (AutostartState::Registered { program }, _) => {
            tr!("The agent starts at login ({program}).\n", program = program.display())
        }
    }
}

/// `chaveiro autostart` when the registered program is no longer there, as after an
/// uninstall that could not reach this user's registration: nothing starts at login.
/// `agent` is the agent beside this command, when there is one.
#[must_use]
pub fn autostart_program_missing(program: &Path, agent: Option<&Path>) -> String {
    match agent {
        Some(agent) => tr!(
            "The agent is registered to start at login from {program}, but that program no longer exists, so nothing starts at login.\nRun `chaveiro autostart enable` to register {agent} instead, or `chaveiro autostart disable` to remove the registration.\n",
            program = program.display(),
            agent = agent.display(),
        ),
        None => tr!(
            "The agent is registered to start at login from {program}, but that program no longer exists, so nothing starts at login.\nInstall chaveiro again and run `chaveiro autostart enable`, or run `chaveiro autostart disable` to remove the registration.\n",
            program = program.display(),
        ),
    }
}

/// Appended to `chaveiro autostart enable` when the registration it replaced named a
/// program that was no longer there.
#[must_use]
pub fn autostart_replaced_missing_program(program: &Path, agent: &Path) -> String {
    tr!(
        "The earlier registration named {program}, which no longer exists. It now starts {agent}.\n",
        program = program.display(),
        agent = agent.display(),
    )
}

/// `chaveiro autostart enable`. `running` says whether the agent answered afterwards.
#[must_use]
pub fn autostart_enabled(running: bool) -> String {
    if running {
        tr!("The agent starts at login, and is running now.\n").to_owned()
    } else {
        tr!(
            "The agent starts at login, but it has not answered yet. `chaveiro status` shows whether it started.\n"
        )
        .to_owned()
    }
}

/// `chaveiro autostart enable` with no login session to start the agent in now, such as
/// macOS over SSH while nobody is logged in at the screen.
#[must_use]
pub fn autostart_enabled_at_next_login() -> String {
    tr!(
        "The agent is registered and starts at your next login. There is no login session to start it in now.\n"
    )
    .to_owned()
}

/// `chaveiro autostart enable` on macOS when the registration waits for the user to allow it
/// in System Settings, so the agent starts neither now nor at the next login yet.
#[must_use]
pub fn autostart_needs_approval() -> String {
    tr!(
        "The agent is registered, but macOS needs your approval before it starts at login.\nAllow Chaveiro in System Settings > General > Login Items, then run `chaveiro autostart` to check.\n"
    )
    .to_owned()
}

/// The `chaveiro` inside `bundle`, the program that sees the login item the app registered.
fn bundled_command(bundle: &Path) -> String {
    // Written with `/`: an app bundle exists on macOS alone.
    format!("{}/Contents/MacOS/chaveiro", bundle.display())
}

/// Appended to `chaveiro autostart` on macOS when this program is outside every app bundle
/// and `bundle` holds an app that registers its own login item: macOS shows a registration
/// only to the app that made it, so `status` cannot read it.
#[must_use]
pub fn autostart_status_beyond_reach(bundle: &Path) -> String {
    tr!(
        "{bundle} may hold a login item of its own, which this command cannot see.\nCheck System Settings > General > Login Items, or run `{command} autostart` instead.\n",
        bundle = bundle.display(),
        command = bundled_command(bundle),
    )
}

/// Appended to `chaveiro autostart enable` in the same case: a LaunchAgent made here would
/// start the agent beside the app's login item.
#[must_use]
pub fn autostart_enable_beyond_reach(bundle: &Path) -> String {
    tr!(
        "{bundle} may already register its own login item, and this adds a LaunchAgent beside it.\nTo keep one, run `{command} autostart enable` instead and `chaveiro autostart disable` here.\n",
        bundle = bundle.display(),
        command = bundled_command(bundle),
    )
}

/// Appended to `chaveiro autostart disable` in the same case: the app's login item stays.
#[must_use]
pub fn autostart_disable_beyond_reach(bundle: &Path) -> String {
    tr!(
        "A login item registered by {bundle} stays: this command cannot remove it.\nSwitch it off in System Settings > General > Login Items, or run `{command} autostart disable`.\n",
        bundle = bundle.display(),
        command = bundled_command(bundle),
    )
}

/// `chaveiro autostart disable`. `was_registered` says whether anything was removed.
#[must_use]
pub fn autostart_disabled(was_registered: bool) -> String {
    if was_registered {
        tr!(
            "The agent no longer starts at login. A running agent keeps running until `chaveiro stop`.\n"
        )
        .to_owned()
    } else {
        tr!("The agent did not start at login; nothing changed.\n").to_owned()
    }
}

#[cfg(test)]
mod tests;
