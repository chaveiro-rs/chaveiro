// SPDX-License-Identifier: GPL-3.0-or-later

//! The offer to type a login into the program that was in front when the global shortcut
//! was pressed: which program that was, how long the offer lasts, and the words for it.
//!
//! `chaveiro-autotype` does the typing and checks, before every key, that the program
//! still has the keyboard. The model decides when to offer it (see
//! [`crate::model::AppModel::type_into`]).

use std::path::Path;
use std::time::{Duration, Instant};

use chaveiro_autotype::{TargetWindow, TypingError, Unavailable};
use chaveiro_i18n::tr;
use zeroize::Zeroizing;

/// How long after the shortcut the window offers to type into the program that was in
/// front: long enough to find a login, short enough that the offer does not outlive the
/// errand. A typing asked for within it is carried out however long the dialog takes.
pub const TARGET_KEPT_FOR: Duration = Duration::from_secs(60);

/// How long the window may be without the keyboard before the program is forgotten. An X
/// server takes the keyboard away and gives it straight back as the shortcut's keys are
/// released, with the window already forward; a person who went elsewhere takes longer.
pub const AWAY_FOR: Duration = Duration::from_millis(500);

/// The longest title shown, in characters.
const TITLE_SHOWN: usize = 40;

/// The programs of chaveiro that have windows, by file name.
const OWN_PROGRAMS: [&str; 2] = ["chaveiro-gui", "chaveiro-prompt"];

/// The window's offer as it shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeOffer {
    /// The title of the program's window, cut to fit.
    pub title: String,
    /// The user name can be typed too, not the password alone.
    pub login: bool,
}

/// A typing asked for, waiting for the agent to release the password.
#[derive(Debug)]
pub(crate) struct PendingTyping {
    pub(crate) item_id: String,
    pub(crate) window: TargetWindow,
    /// `None` when the password alone is to be typed.
    pub(crate) username: Option<Zeroizing<String>>,
}

/// What the window keeps for auto-type.
#[derive(Debug, Default)]
pub(crate) struct AutoType {
    /// Why this system has no typing, if it has not.
    pub(crate) unavailable: Option<Unavailable>,
    /// The program in front at the last shortcut, and until when it is offered.
    target: Option<(TargetWindow, Instant)>,
    /// Since when the window is without the keyboard it had.
    left_at: Option<Instant>,
    pub(crate) pending: Option<PendingTyping>,
}

impl AutoType {
    /// The shortcut was pressed with `front` in front. A window of chaveiro's own is never
    /// a target; `prompter` is the program the agent asks its questions with.
    pub(crate) fn noted(
        &mut self,
        front: Option<TargetWindow>,
        prompter: Option<&str>,
        now: Instant,
    ) {
        self.target = front
            .filter(|window| !is_chaveiros_own(window, std::process::id(), prompter))
            .map(|window| (window, now + TARGET_KEPT_FOR));
        self.left_at = None;
    }

    /// The window lost the keyboard: the program is forgotten if it stays away.
    pub(crate) fn left(&mut self, now: Instant) {
        self.left_at = Some(now);
    }

    /// The window has the keyboard again.
    pub(crate) fn came_back(&mut self, now: Instant) {
        self.expire(now);
        self.left_at = None;
    }

    /// Drops the target: the window was put away.
    pub(crate) fn forget(&mut self) {
        self.target = None;
    }

    /// The program offered at `now`.
    pub(crate) fn offered(&self, now: Instant) -> Option<&TargetWindow> {
        let lasting = self.deadline().is_some_and(|deadline| now < deadline);
        self.target.as_ref().filter(|_| lasting).map(|(window, _)| window)
    }

    /// Takes the target to type into it: it is offered once.
    pub(crate) fn take(&mut self) -> Option<TargetWindow> {
        self.target.take().map(|(window, _)| window)
    }

    /// When the offer runs out.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let (_, until) = self.target.as_ref()?;
        Some(self.left_at.map_or(*until, |left| (*until).min(left + AWAY_FOR)))
    }

    /// Drops a target whose time is up.
    pub(crate) fn expire(&mut self, now: Instant) {
        if self.deadline().is_some_and(|until| until <= now) {
            self.target = None;
        }
    }
}

/// Whether `window` belongs to chaveiro: this process, another window of it, or a dialog
/// of the agent. A secret typed into the dialog that asks for the master password would be
/// read as one.
#[must_use]
pub fn is_chaveiros_own(window: &TargetWindow, own_pid: u32, prompter: Option<&str>) -> bool {
    let name = |program: &str| {
        let file = Path::new(program).file_name().and_then(|name| name.to_str()).unwrap_or(program);
        let file = file.to_ascii_lowercase();
        file.strip_suffix(".exe").map(str::to_owned).unwrap_or(file)
    };
    let program = name(&window.program);
    window.pid == own_pid
        || OWN_PROGRAMS.contains(&program.as_str())
        // Linux keeps 15 bytes of a program's name when its file cannot be read.
        || prompter.map(name).is_some_and(|prompter| {
            program == prompter || (program.len() == 15 && prompter.starts_with(&program))
        })
}

/// The window's title on one line and short enough for a button; its program's name when
/// it has no title.
#[must_use]
pub fn shown_title(window: &TargetWindow) -> String {
    let title: String = window.title.chars().filter(|character| !character.is_control()).collect();
    let title = if title.trim().is_empty() { window.program.as_str() } else { title.trim() };
    if title.chars().count() <= TITLE_SHOWN {
        return title.to_owned();
    }
    let cut: String = title.chars().take(TITLE_SHOWN - 1).collect();
    format!("{cut}\u{2026}")
}

/// Why this system offers no auto-type, for the Settings page.
#[must_use]
pub fn unavailable_words(reason: Unavailable) -> &'static str {
    match reason {
        Unavailable::Wayland => {
            tr!("Not offered under Wayland, which does not say which window has the keyboard")
        }
        Unavailable::NoDisplay => tr!("There is no display to type on"),
        Unavailable::NoXTest => tr!("This X server has no XTEST or XKB extension"),
        Unavailable::System if cfg!(target_os = "macos") => tr!("Not supported on macOS yet"),
        Unavailable::System => tr!("Not supported on this system yet"),
    }
}

/// What to say of a typing that did not end well.
#[must_use]
pub fn failure_words(error: &TypingError) -> String {
    match error {
        TypingError::Elevated => tr!("Nothing was typed: that program runs elevated, and Windows \
                                      drops what a program without that right types into it.")
        .to_owned(),
        TypingError::NotFocused => {
            tr!("Nothing was typed: the program did not get the keyboard.").to_owned()
        }
        TypingError::ModifiersHeld => {
            tr!("Nothing was typed: a modifier key such as Ctrl or Shift stayed held down.")
                .to_owned()
        }
        TypingError::Unmappable => tr!("Nothing was typed: this keyboard layout has no way to \
                                        type one of the characters.")
        .to_owned(),
        TypingError::Interrupted => tr!("Typing stopped part way: another window got the \
                                         keyboard, or a modifier key was pressed. Check what \
                                         was typed, and where.")
        .to_owned(),
        TypingError::Failed { message, part_typed: false } => {
            tr!("Nothing was typed: {message}", message = message)
        }
        TypingError::Failed { message, part_typed: true } => {
            tr!("Typing stopped part way: {message}", message = message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(pid: u32, program: &str, title: &str) -> TargetWindow {
        TargetWindow {
            id: 1,
            pid,
            started: None,
            program: program.to_owned(),
            title: title.to_owned(),
            elevated: false,
        }
    }

    #[test]
    fn every_failure_says_whether_anything_was_typed() {
        let failed = |part_typed| TypingError::Failed { message: "(XTEST)".into(), part_typed };
        let none = "Nothing was typed";
        let part = "Typing stopped part way";
        for (error, expected) in [
            (TypingError::Elevated, none),
            (TypingError::NotFocused, none),
            (TypingError::ModifiersHeld, none),
            (TypingError::Unmappable, none),
            (TypingError::Interrupted, part),
            (failed(false), none),
            (failed(true), part),
        ] {
            let words = failure_words(&error);
            assert!(words.starts_with(expected), "({error:?}): expected {expected:?} | {words:?}");
        }
    }

    #[test]
    fn every_reason_for_no_auto_type_has_words_of_its_own() {
        let reasons = [
            Unavailable::Wayland,
            Unavailable::NoDisplay,
            Unavailable::NoXTest,
            Unavailable::System,
        ];
        let words: std::collections::BTreeSet<_> = reasons.map(unavailable_words).into();
        assert_eq!(words.len(), reasons.len(), "(reasons): received: {words:?}");
    }

    #[test]
    fn the_windows_of_chaveiro_are_never_a_target() {
        let prompter = Some("/opt/approve/my-long-prompter-program");
        for (pid, program, own) in [
            (7, "firefox", true),
            (1, "chaveiro-gui", true),
            (1, "Chaveiro-Prompt.EXE", true),
            (1, "my-long-prompter-program", true),
            (1, "my-long-prompte", true),
            (1, "firefox", false),
            (1, "my-long", false),
            (1, "chaveiro", false),
        ] {
            let received = is_chaveiros_own(&window(pid, program, ""), 7, prompter);
            assert_eq!(received, own, "(pid {pid}, {program}): expected own = {own}");
        }
    }

    #[test]
    fn a_title_is_one_line_cut_to_fit_and_falls_back_on_the_program() {
        let long = "a".repeat(60);
        let cut = format!("{}\u{2026}", "a".repeat(39));
        for (title, expected) in
            [("Sign in\n- Mail", "Sign in- Mail"), ("  ", "firefox"), (&long, &cut)]
        {
            let received = shown_title(&window(1, "firefox", title));
            assert_eq!(received, expected, "(title {title:?}): received: {received:?}");
        }
    }

    #[test]
    fn a_target_lasts_its_time_and_is_offered_once() {
        let now = Instant::now();
        let mut auto_type = AutoType::default();
        auto_type.noted(Some(window(1, "firefox", "Mail")), None, now);
        let last = now + TARGET_KEPT_FOR - Duration::from_millis(1);
        assert!(auto_type.offered(last).is_some(), "(within its time): expected offered");
        assert!(auto_type.offered(now + TARGET_KEPT_FOR).is_none(), "(after it): expected gone");
        auto_type.expire(now + TARGET_KEPT_FOR);
        assert_eq!(auto_type.deadline(), None, "(expired): expected no deadline");

        auto_type.noted(Some(window(1, "firefox", "Mail")), None, now);
        assert!(auto_type.take().is_some() && auto_type.take().is_none(), "(taken): once");
        auto_type.noted(None, None, now);
        assert!(auto_type.offered(now).is_none(), "(nothing in front): expected no offer");
    }
}
