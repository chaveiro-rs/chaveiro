// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;

use super::*;
use crate::render::test_support::assert_translated_around;

#[test]
fn autostart_says_when_the_registered_program_is_gone() {
    let gone = Path::new(r"C:\Program Files\chaveiro\chaveiro-agent.exe");
    let here = Path::new(r"D:\tools\chaveiro-agent.exe");
    assert_eq!(
        autostart_program_missing(gone, Some(here)),
        "The agent is registered to start at login from C:\\Program Files\\chaveiro\\chaveiro-agent.exe, but that program no longer exists, so nothing starts at login.\nRun `chaveiro autostart enable` to register D:\\tools\\chaveiro-agent.exe instead, or `chaveiro autostart disable` to remove the registration.\n"
    );
    let without_agent = autostart_program_missing(gone, None);
    assert!(
        without_agent.contains(gone.to_str().unwrap_or_default())
            && without_agent.contains("Install chaveiro again")
            && without_agent.contains("`chaveiro autostart disable`"),
        "(autostart with no agent beside): expected the missing program and both ways out | received: {without_agent}"
    );
    assert_eq!(
        autostart_replaced_missing_program(gone, here),
        "The earlier registration named C:\\Program Files\\chaveiro\\chaveiro-agent.exe, which no longer exists. It now starts D:\\tools\\chaveiro-agent.exe.\n"
    );
}

#[test]
fn autostart_status_points_out_a_moved_agent() {
    let here = PathBuf::from("/opt/chaveiro/chaveiro-agent");
    let registered = AutostartState::Registered { program: here.clone() };
    assert_eq!(
        autostart_status(&AutostartState::NotRegistered, Some(&here)),
        "The agent does not start at login. Enable it with `chaveiro autostart enable`.\n"
    );
    assert_eq!(
        autostart_status(&registered, Some(&here)),
        "The agent starts at login (/opt/chaveiro/chaveiro-agent).\n"
    );
    assert_eq!(
        autostart_status(&registered, None),
        "The agent starts at login (/opt/chaveiro/chaveiro-agent).\n"
    );
    assert_eq!(
        autostart_status(&registered, Some(Path::new("/usr/bin/chaveiro-agent"))),
        "The agent starts at login from /opt/chaveiro/chaveiro-agent, not from /usr/bin/chaveiro-agent.\nRun `chaveiro autostart enable` to start this one instead.\n"
    );
}

#[test]
fn autostart_changes_say_what_happened() {
    assert_eq!(autostart_enabled(true), "The agent starts at login, and is running now.\n");
    assert!(autostart_enabled(false).contains("has not answered yet"));
    assert_eq!(
        autostart_enabled_at_next_login(),
        "The agent is registered and starts at your next login. There is no login session to start it in now.\n"
    );
    assert!(autostart_disabled(true).contains("keeps running until `chaveiro stop`"));
    assert_eq!(autostart_disabled(false), "The agent did not start at login; nothing changed.\n");
}

#[test]
fn autostart_that_waits_for_approval_names_the_settings_pane() {
    let waiting = AutostartState::NeedsApproval {
        program: PathBuf::from("/Applications/Chaveiro.app/Contents/MacOS/chaveiro-agent"),
    };
    let status = autostart_status(&waiting, None);
    assert!(
        status.contains("/Applications/Chaveiro.app/Contents/MacOS/chaveiro-agent")
            && status.contains("System Settings > General > Login Items"),
        "(status of a registration waiting for approval): expected the program and the \
         pane | received: {status}"
    );
    let enabled = autostart_needs_approval();
    assert!(
        enabled.contains("System Settings > General > Login Items")
            && enabled.contains("`chaveiro autostart`"),
        "(enable of a registration waiting for approval): expected the pane and the command \
         to check | received: {enabled}"
    );
}

#[test]
fn autostart_beyond_reach_names_the_app_and_where_to_look() {
    let bundle = Path::new("/Applications/Chaveiro.app");
    let command = "/Applications/Chaveiro.app/Contents/MacOS/chaveiro";
    for (what, text, expected) in [
        ("status", autostart_status_beyond_reach(bundle), format!("`{command} autostart`")),
        ("enable", autostart_enable_beyond_reach(bundle), format!("`{command} autostart enable`")),
        (
            "disable",
            autostart_disable_beyond_reach(bundle),
            format!("`{command} autostart disable`"),
        ),
    ] {
        assert!(
            text.contains(&expected),
            "(autostart {what} beyond reach): expected the command {expected} | received: \
             {text}"
        );
    }
    let disable = autostart_disable_beyond_reach(bundle);
    assert!(
        disable.contains("cannot remove it") && disable.contains("Login Items"),
        "(disable beyond reach): expected it to say the login item stays and where to \
         switch it off | received: {disable}"
    );
}

#[test]
fn autostart_in_each_language_names_the_programs() {
    let here = PathBuf::from("/opt/chaveiro/chaveiro-agent");
    let registered = AutostartState::Registered { program: here.clone() };
    assert_translated_around("autostart status", &["/opt/chaveiro/chaveiro-agent"], || {
        autostart_status(&registered, Some(&here))
    });
    assert_translated_around(
        "autostart moved",
        &["/opt/chaveiro/chaveiro-agent", "/usr/bin/chaveiro-agent"],
        || autostart_status(&registered, Some(Path::new("/usr/bin/chaveiro-agent"))),
    );
    let waiting = AutostartState::NeedsApproval { program: here.clone() };
    assert_translated_around("autostart waiting", &["/opt/chaveiro/chaveiro-agent"], || {
        autostart_status(&waiting, Some(&here))
    });
    assert_translated_around("autostart needs approval", &["chaveiro autostart"], || {
        autostart_needs_approval()
    });
    let gone = Path::new("/opt/old/chaveiro-agent");
    assert_translated_around(
        "autostart missing",
        &["/opt/old/chaveiro-agent", "/opt/chaveiro/chaveiro-agent"],
        || autostart_program_missing(gone, Some(&here)),
    );
    assert_translated_around("autostart missing, no agent", &["/opt/old/chaveiro-agent"], || {
        autostart_program_missing(gone, None)
    });
    assert_translated_around(
        "autostart replaced",
        &["/opt/old/chaveiro-agent", "/opt/chaveiro/chaveiro-agent"],
        || autostart_replaced_missing_program(gone, &here),
    );
    assert_translated_around("autostart enabled", &[], || autostart_enabled(true));
    assert_translated_around("autostart disabled", &[], || autostart_disabled(true));
}
