// SPDX-License-Identifier: GPL-3.0-or-later

//! A secret on the macOS pasteboard: concealed from clipboard history managers and kept off
//! Universal Clipboard.

use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions};
use objc2_foundation::{NSString, ns_string};

/// The pasteboard type of plain text, `NSPasteboardTypeString`, named here rather than read
/// from AppKit's extern constant.
const TEXT_TYPE: &str = "public.utf8-plain-text";

/// The marker of nspasteboard.org that clipboard history managers skip. Its value is
/// ignored; an empty string is what the convention writes.
pub(crate) const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

/// Puts `text` on the general pasteboard for this Mac only, marked as concealed.
///
/// # Errors
///
/// The pasteboard refused the text or the marker; the message says which.
pub(crate) fn put_concealed(text: &str) -> Result<(), String> {
    let pasteboard = NSPasteboard::generalPasteboard();
    // Takes the place of `clearContents`, with the option that keeps the new contents off
    // the user's other devices.
    pasteboard.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
    let text_type = NSString::from_str(TEXT_TYPE);
    if !pasteboard.setString_forType(&NSString::from_str(text), &text_type) {
        return Err(format!("(pasteboard): expected it to take the text as {TEXT_TYPE}"));
    }
    if !pasteboard.setString_forType(ns_string!(""), &NSString::from_str(CONCEALED_TYPE)) {
        return Err(format!("(pasteboard): expected it to take the marker {CONCEALED_TYPE}"));
    }
    Ok(())
}

/// The types the general pasteboard holds now, as their names.
#[cfg(test)]
pub(crate) fn pasteboard_types() -> Vec<String> {
    NSPasteboard::generalPasteboard()
        .types()
        .map(|types| types.iter().map(|name| name.to_string()).collect())
        .unwrap_or_default()
}
