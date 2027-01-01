//! Text that comes from another program, or from a vault other people write to, and ends up in
//! a line of a dialog or a terminal.
//!
//! A requester names its own folder, its own program and its own distribution. Those names
//! may hold characters that change how the line around them is laid out or read: a line
//! break adds lines to the value column, a right-to-left override reorders what follows, a
//! zero-width character makes two names look alike, and in a terminal an escape sequence
//! paints over what is already there. [`without_disguises`] removes them. It is a filter for
//! display and decides nothing.

/// True for a character that has no place in a name shown on one line: a control character,
/// a line or paragraph separator, or an invisible formatting character.
///
/// This is the general categories Cc, Zl, Zp and Cf, without a Unicode table: control
/// characters and the formatting characters of the common scripts are listed, and every
/// range below is a block of such characters.
#[must_use]
pub fn is_hidden_in_display(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            // Soft hyphen.
            '\u{00AD}'
            // Arabic number signs, the Arabic letter mark and the Syriac abbreviation mark.
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            // Mongolian vowel separator.
            | '\u{180E}'
            // Zero-width characters, direction marks, line and paragraph separators,
            // direction embeddings and overrides, word joiner, invisible operators and
            // the deprecated format characters up to U+206F.
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            // Byte order mark, and the interlinear annotation characters.
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            // Kaithi number signs, Egyptian hieroglyph format controls, Shorthand format
            // controls and musical format controls.
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            // Tag characters.
            | '\u{E0000}'..='\u{E007F}'
        )
}

/// `text` without the characters [`is_hidden_in_display`] names.
#[must_use]
pub fn without_disguises(text: &str) -> String {
    text.chars().filter(|&character| !is_hidden_in_display(character)).collect()
}

/// As [`without_disguises`], with the line breaks left in: for a message that may have
/// several lines, such as an error.
#[must_use]
pub fn lines_without_disguises(text: &str) -> String {
    text.chars()
        .filter(|&character| character == '\n' || !is_hidden_in_display(character))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_character_that_breaks_or_reorders_a_line_is_hidden() {
        let hidden = [
            ('\n', "line feed"),
            ('\r', "carriage return"),
            ('\u{1b}', "escape"),
            ('\u{85}', "next line"),
            ('\u{AD}', "soft hyphen"),
            ('\u{61C}', "Arabic letter mark"),
            ('\u{180E}', "Mongolian vowel separator"),
            ('\u{200B}', "zero width space"),
            ('\u{200F}', "right-to-left mark"),
            ('\u{2028}', "line separator"),
            ('\u{2029}', "paragraph separator"),
            ('\u{202A}', "left-to-right embedding"),
            ('\u{202E}', "right-to-left override"),
            ('\u{2060}', "word joiner"),
            ('\u{2066}', "left-to-right isolate"),
            ('\u{2069}', "pop directional isolate"),
            ('\u{206F}', "nominal digit shapes"),
            ('\u{FEFF}', "byte order mark"),
            ('\u{FFF9}', "interlinear annotation anchor"),
            ('\u{FFFB}', "interlinear annotation terminator"),
            ('\u{E0041}', "tag latin capital letter a"),
            ('\u{E007F}', "cancel tag"),
        ];
        for (character, name) in hidden {
            assert!(
                is_hidden_in_display(character),
                "({name}, U+{:04X}): expected hidden | received: shown",
                u32::from(character)
            );
        }
    }

    #[test]
    fn ordinary_names_in_any_script_are_shown() {
        for character in [
            'a', 'Z', '0', ' ', '/', '\\', ':', '~', '·', '…', 'é', 'ß', 'д', 'ع', '日', '한',
            '🙂', '\u{200A}', '\u{2027}', '\u{202F}', '\u{2070}',
        ] {
            assert!(
                !is_hidden_in_display(character),
                "({character:?}, U+{:04X}): expected shown | received: hidden",
                u32::from(character)
            );
        }
    }

    #[test]
    fn a_name_is_cleaned_without_losing_its_visible_text() {
        assert_eq!(
            without_disguises("/home/ana/\u{202E}gpj.exe\nrepo\u{1b}[2J"),
            "/home/ana/gpj.exerepo[2J"
        );
        assert_eq!(without_disguises("a\u{2028}b\u{2029}c\u{61C}d"), "abcd");
        assert_eq!(without_disguises("日本語/プロジェクト"), "日本語/プロジェクト");
        assert_eq!(without_disguises("\n\u{202E}\u{2028}"), "");
        assert_eq!(lines_without_disguises("a\u{1b}[2K\r\nb\u{2028}\u{202E}c"), "a[2K\nbc");
    }
}
