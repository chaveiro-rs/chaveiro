// SPDX-License-Identifier: GPL-3.0-or-later

//! A system-wide shortcut, as `window.shortcut` writes it: `Ctrl+Alt+K`.

use std::fmt;
use std::str::FromStr;

/// The key of a shortcut, besides its modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutKey {
    /// An upper-case ASCII letter or a digit.
    Character(char),
    /// `F1` to `F12`.
    Function(u8),
    /// The space bar.
    Space,
}

/// Modifiers and a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// Control.
    pub ctrl: bool,
    /// Alt, Option on macOS.
    pub alt: bool,
    /// Shift.
    pub shift: bool,
    /// The Windows, Command or Super key.
    pub meta: bool,
    /// The key.
    pub key: ShortcutKey,
}

const EXPECTED: &str = "expected Ctrl, Alt or Super, optionally Shift, and one of A-Z, 0-9, F1-F12 \
                        or Space, joined by +, such as Ctrl+Alt+K";

impl FromStr for Shortcut {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let refused = || format!("{EXPECTED} | received: {text:?}");
        let mut parts = text.split('+').map(str::trim).rev();
        let key = parts.next().and_then(parse_key).ok_or_else(refused)?;
        let mut shortcut = Self { ctrl: false, alt: false, shift: false, meta: false, key };
        for part in parts {
            let held = match part.to_ascii_lowercase().as_str() {
                "ctrl" => &mut shortcut.ctrl,
                "alt" => &mut shortcut.alt,
                "shift" => &mut shortcut.shift,
                "super" => &mut shortcut.meta,
                _ => return Err(refused()),
            };
            if std::mem::replace(held, true) {
                return Err(refused());
            }
        }
        // A key alone, or with Shift, is one the user types in other programs.
        if !(shortcut.ctrl || shortcut.alt || shortcut.meta) {
            return Err(refused());
        }
        Ok(shortcut)
    }
}

fn parse_key(text: &str) -> Option<ShortcutKey> {
    if text.eq_ignore_ascii_case("space") {
        return Some(ShortcutKey::Space);
    }
    let mut characters = text.chars();
    let first = characters.next()?;
    let rest = characters.as_str();
    if rest.is_empty() {
        return first
            .is_ascii_alphanumeric()
            .then(|| ShortcutKey::Character(first.to_ascii_uppercase()));
    }
    let number = rest.parse().ok().filter(|number| (1..=12).contains(number))?;
    // `F01` is not how anyone writes it.
    (first.eq_ignore_ascii_case(&'f') && !rest.starts_with('0'))
        .then_some(ShortcutKey::Function(number))
}

impl fmt::Display for Shortcut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (held, name) in
            [(self.ctrl, "Ctrl"), (self.alt, "Alt"), (self.shift, "Shift"), (self.meta, "Super")]
        {
            if held {
                write!(f, "{name}+")?;
            }
        }
        match self.key {
            ShortcutKey::Character(character) => write!(f, "{character}"),
            ShortcutKey::Function(number) => write!(f, "F{number}"),
            ShortcutKey::Space => f.write_str("Space"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Shortcut;

    #[test]
    fn a_shortcut_is_read_in_any_case_and_written_one_way() {
        for (text, written) in [
            ("Ctrl+Alt+K", "Ctrl+Alt+K"),
            ("alt + ctrl + k", "Ctrl+Alt+K"),
            ("SUPER+shift+space", "Shift+Super+Space"),
            ("ctrl+f12", "Ctrl+F12"),
            ("Alt+7", "Alt+7"),
            ("ctrl+f", "Ctrl+F"),
        ] {
            let read = text.parse::<Shortcut>().map(|shortcut| shortcut.to_string());
            assert_eq!(read.as_deref(), Ok(written), "(shortcut {text:?}): received: {read:?}");
        }
    }

    #[test]
    fn a_key_one_types_or_cannot_name_is_refused() {
        for text in [
            "",
            "K",
            "Shift+K",
            "Ctrl",
            "Ctrl+",
            "Ctrl+Alt",
            "Ctrl+Ctrl+K",
            "Hyper+K",
            "Ctrl+F13",
            "Ctrl+F0",
            "Ctrl+F01",
            "Ctrl+é",
            "Ctrl+Enter",
        ] {
            let error = text.parse::<Shortcut>().expect_err(text);
            assert!(
                error.starts_with("expected Ctrl") && error.ends_with(&format!("{text:?}")),
                "(shortcut {text:?}): expected the shape and the value | received: {error}"
            );
        }
    }
}
