// SPDX-License-Identifier: GPL-3.0-or-later

//! The question `chaveiro vault quick-unlock enable` asks at the terminal before it sends
//! anything: what turning quick unlock on gives up, then yes or no.
//!
//! The agent's dialog shows the same warning again and takes the master password; this
//! question only keeps a user who did not read the documentation from finding the
//! dialog without having been told.

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::{Language, language, tr};
use chaveiro_platform::terminal::{Echo, TerminalDevice, read_line};
use chaveiro_proto::VaultQuickUnlock;

/// The question after the warning.
#[must_use]
pub fn question() -> &'static str {
    tr!("Turn quick unlock on? [y/N] ")
}

/// Whether `answer` says yes: `y` or `yes` in any case, and in Portuguese also `s` or
/// `sim`, which the question's `[s/N]` offers. Anything else is no.
pub fn says_yes(answer: &str) -> bool {
    let answer = answer.trim();
    let in_the_language = match language() {
        Language::English => &[][..],
        Language::BrazilianPortuguese => &["s", "sim"][..],
    };
    ["y", "yes"].iter().chain(in_the_language).any(|yes| answer.eq_ignore_ascii_case(yes))
}

/// Shows the warning of `held` at `device`, then asks [`question`]. True only for a yes
/// (`y` or `yes`, and `s` or `sim` in Portuguese); anything else, and the end of input, is
/// no.
///
/// # Errors
/// A message for a terminal that cannot be written or read.
pub fn confirm_quick_unlock(
    device: &mut impl TerminalDevice,
    held: &VaultQuickUnlock,
) -> Result<bool, String> {
    let failed = |error: std::io::Error| {
        format!("(terminal): expected to ask whether to turn quick unlock on | received: {error}")
    };
    device.write_text(&warning_text(held)).map_err(failed)?;
    let answer = read_line(device, question(), Echo::Shown).map_err(failed)?;
    Ok(answer.is_some_and(|answer| says_yes(&answer)))
}

/// The warning of `held`, one point per line, for the terminal. The points are the
/// agent's own sentences, in English.
#[must_use]
pub fn warning_text(held: &VaultQuickUnlock) -> String {
    let mut text = tr!(
        "Quick unlock opens the vault with {mechanism}.\n",
        mechanism = Mechanism::of_this_system().name()
    );
    for line in &held.warning {
        text.push_str("  - ");
        text.push_str(line);
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use chaveiro_i18n::with_language;

    use super::*;

    /// A terminal that types `typed` and keeps what it showed.
    #[derive(Default)]
    struct AnsweringTerminal {
        typed: VecDeque<u8>,
        shown: String,
    }

    impl AnsweringTerminal {
        fn typing(text: &str) -> Self {
            Self { typed: text.bytes().collect(), ..Self::default() }
        }
    }

    impl TerminalDevice for AnsweringTerminal {
        fn write_text(&mut self, text: &str) -> io::Result<()> {
            self.shown.push_str(text);
            Ok(())
        }

        fn hide_input(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn restore_input(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(byte) = self.typed.pop_front() else { return Ok(0) };
            buffer[0] = byte;
            Ok(1)
        }
    }

    fn held() -> VaultQuickUnlock {
        VaultQuickUnlock {
            enabled: false,
            unusable: None,
            unavailable: None,
            expires_in_seconds: None,
            needs_password_first: false,
            max_age_seconds: 14 * 24 * 3600,
            login_password: false,
            key_login_password: None,
            warning: vec!["Your Windows PIN also unlocks the vault.".into(), "Second.".into()],
        }
    }

    #[test]
    fn only_yes_turns_it_on_after_the_warning_is_shown() {
        for (typed, expected) in [
            ("y\n", true),
            ("YES\n", true),
            (" yes \n", true),
            ("n\n", false),
            ("\n", false),
            ("", false),
            ("sure\n", false),
        ] {
            let mut terminal = AnsweringTerminal::typing(typed);
            assert_eq!(
                confirm_quick_unlock(&mut terminal, &held()),
                Ok(expected),
                "(answer {typed:?}): expected {expected}"
            );
            assert!(
                terminal
                    .shown
                    .contains("  - Your Windows PIN also unlocks the vault.\n  - Second.\n"),
                "(terminal): expected every warning line | received: {:?}",
                terminal.shown
            );
            assert!(terminal.shown.ends_with(question()), "received: {:?}", terminal.shown);
        }
    }

    #[test]
    fn the_question_and_the_yes_follow_the_language() {
        let ask = |language, typed: &str| {
            with_language(language, || {
                let mut terminal = AnsweringTerminal::typing(typed);
                let answer = confirm_quick_unlock(&mut terminal, &held());
                (answer, terminal.shown)
            })
        };

        for (typed, english, portuguese) in [
            ("y\n", true, true),
            ("yes\n", true, true),
            ("s\n", false, true),
            ("SIM\n", false, true),
            ("n\n", false, false),
            ("nao\n", false, false),
        ] {
            let (answer, _) = ask(Language::English, typed);
            assert_eq!(answer, Ok(english), "(English answer {typed:?}): expected {english}");
            let (answer, _) = ask(Language::BrazilianPortuguese, typed);
            assert_eq!(answer, Ok(portuguese), "(pt-BR answer {typed:?}): expected {portuguese}");
        }
        let (_, english) = ask(Language::English, "n\n");
        let (_, portuguese) = ask(Language::BrazilianPortuguese, "n\n");
        assert!(english.ends_with("[y/N] "), "received: {english:?}");
        assert!(portuguese.ends_with("[s/N] "), "received: {portuguese:?}");
        assert!(
            english.starts_with(&format!(
                "Quick unlock opens the vault with {}.\n",
                Mechanism::of_this_system().name()
            )),
            "received: {english:?}"
        );
        assert!(!portuguese.starts_with("Quick unlock opens"), "received: {portuguese:?}");
    }
}
