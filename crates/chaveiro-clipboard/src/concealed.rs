// SPDX-License-Identifier: GPL-3.0-or-later

//! The order a concealed secret goes onto the macOS pasteboard. Compiled, and tested, on
//! every system; only macOS has a pasteboard that runs it.

#![cfg_attr(not(target_os = "macos"), allow(dead_code, reason = "only macOS writes this way"))]

/// The pasteboard type of plain text, `NSPasteboardTypeString`, named here rather than read
/// from AppKit's extern constant.
pub(crate) const TEXT_TYPE: &str = "public.utf8-plain-text";

/// The marker of nspasteboard.org that clipboard history managers skip. Its value is
/// ignored; an empty string is what the convention writes.
pub(crate) const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

/// What [`put_concealed_on`] asks of a pasteboard.
pub(crate) trait ConcealablePasteboard {
    /// Empties the pasteboard for new contents that stay on this Mac.
    fn prepare_for_this_host_only(&mut self);
    /// Adds `value` as `pasteboard_type`; `false` when the pasteboard refused it.
    fn set_string(&mut self, value: &str, pasteboard_type: &str) -> bool;
    /// Empties the pasteboard.
    fn clear(&mut self);
}

/// Puts `text` on `pasteboard` for this Mac only, marked as concealed.
///
/// The marker goes first. A clipboard history manager polls the pasteboard's change count
/// and reads whatever is there: written after the text, the marker would leave a moment in
/// which the text is on it unmarked. A write that fails empties the pasteboard, so a text
/// without its marker is not left behind for the caller, which reports the error and
/// schedules no clear.
///
/// # Errors
///
/// The pasteboard refused the marker or the text; the message says which.
pub(crate) fn put_concealed_on(
    pasteboard: &mut impl ConcealablePasteboard,
    text: &str,
) -> Result<(), String> {
    pasteboard.prepare_for_this_host_only();
    for (value, pasteboard_type, what) in
        [("", CONCEALED_TYPE, "the marker"), (text, TEXT_TYPE, "the text")]
    {
        if !pasteboard.set_string(value, pasteboard_type) {
            pasteboard.clear();
            return Err(format!(
                "(pasteboard): expected it to take {what} as {pasteboard_type} | received: a \
                 refusal; the pasteboard was emptied"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pasteboard that records what it was asked and refuses the type named in
    /// `refuses`.
    #[derive(Debug, Default)]
    struct RecordingPasteboard {
        refuses: Option<&'static str>,
        calls: Vec<String>,
        /// What it holds, type then value.
        contents: Vec<(String, String)>,
    }

    impl ConcealablePasteboard for RecordingPasteboard {
        fn prepare_for_this_host_only(&mut self) {
            self.calls.push("prepare".to_owned());
            self.contents.clear();
        }

        fn set_string(&mut self, value: &str, pasteboard_type: &str) -> bool {
            self.calls.push(format!("set {pasteboard_type}"));
            if self.refuses == Some(pasteboard_type) {
                return false;
            }
            self.contents.push((pasteboard_type.to_owned(), value.to_owned()));
            true
        }

        fn clear(&mut self) {
            self.calls.push("clear".to_owned());
            self.contents.clear();
        }
    }

    #[test]
    fn the_marker_is_on_the_pasteboard_before_the_text() {
        let mut pasteboard = RecordingPasteboard::default();
        put_concealed_on(&mut pasteboard, "hunter2")
            .unwrap_or_else(|error| panic!("(accepting pasteboard): {error}"));
        assert_eq!(
            pasteboard.calls,
            ["prepare", "set org.nspasteboard.ConcealedType", "set public.utf8-plain-text"],
            "(calls): expected the marker written before the text"
        );
        assert_eq!(
            pasteboard.contents,
            [
                (CONCEALED_TYPE.to_owned(), String::new()),
                (TEXT_TYPE.to_owned(), "hunter2".to_owned())
            ]
        );
    }

    #[test]
    fn a_refused_write_leaves_the_pasteboard_empty() {
        for (refused, what) in [(TEXT_TYPE, "the text"), (CONCEALED_TYPE, "the marker")] {
            let mut pasteboard =
                RecordingPasteboard { refuses: Some(refused), ..RecordingPasteboard::default() };
            let error = put_concealed_on(&mut pasteboard, "hunter2")
                .err()
                .unwrap_or_else(|| panic!("(pasteboard refusing {refused}): expected an error"));
            assert!(
                error.contains(what) && error.contains(refused),
                "(error for {refused}): expected it to name {what} and the type | received: \
                 {error}"
            );
            assert_eq!(
                pasteboard.calls.last().map(String::as_str),
                Some("clear"),
                "(pasteboard refusing {refused}): expected a clear last | received: {:?}",
                pasteboard.calls
            );
            assert!(
                pasteboard.contents.is_empty(),
                "(pasteboard refusing {refused}): expected it empty | received: {:?}",
                pasteboard.contents
            );
        }
    }
}
