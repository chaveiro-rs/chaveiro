// SPDX-License-Identifier: GPL-3.0-or-later

//! A secret on the macOS pasteboard: concealed from clipboard history managers and kept off
//! Universal Clipboard.

use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions};
use objc2_foundation::NSString;

use crate::concealed::{ConcealablePasteboard, put_concealed_on};

/// The general pasteboard, as [`put_concealed_on`] writes to it.
struct GeneralPasteboard<'a>(&'a NSPasteboard);

impl ConcealablePasteboard for GeneralPasteboard<'_> {
    fn prepare_for_this_host_only(&mut self) {
        // Takes the place of `clearContents`, with the option that keeps the new contents
        // off the user's other devices.
        let _ =
            self.0.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
    }

    fn set_string(&mut self, value: &str, pasteboard_type: &str) -> bool {
        self.0.setString_forType(&NSString::from_str(value), &NSString::from_str(pasteboard_type))
    }

    fn clear(&mut self) {
        // The new change count; nothing to do with it.
        let _ = self.0.clearContents();
    }
}

/// Puts `text` on the general pasteboard for this Mac only, marked as concealed.
///
/// # Errors
///
/// The pasteboard refused the marker or the text; the message says which.
pub(crate) fn put_concealed(text: &str) -> Result<(), String> {
    let pasteboard = NSPasteboard::generalPasteboard();
    put_concealed_on(&mut GeneralPasteboard(&pasteboard), text)
}

/// The types the general pasteboard holds now, as their names.
#[cfg(test)]
pub(crate) fn pasteboard_types() -> Vec<String> {
    NSPasteboard::generalPasteboard()
        .types()
        .map(|types| types.iter().map(|name| name.to_string()).collect())
        .unwrap_or_default()
}
