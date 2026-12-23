// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening the address of a login in the user's browser.
//!
//! The address comes from a vault item, which other people may have written, so only a
//! [`WebAddress`] is ever opened: an `http` or `https` URL that a parser reads back as the
//! same text. No shell sees it: Windows takes it as the file of the `open` verb, and the
//! other systems as one argument of a program or of a D-Bus call.

use url::Url;

/// An address that may be handed to the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAddress(String);

impl WebAddress {
    /// `text` as an address to open; `None` for anything but an `http` or `https` URL
    /// that names no user or password and is written the way a parser writes it back,
    /// save for the `/` of an empty path (`https://example.com`).
    pub fn parse(text: &str) -> Option<Self> {
        if text.chars().any(|character| character.is_control() || character.is_whitespace()) {
            return None;
        }
        let url = Url::parse(text).ok()?;
        let web = matches!(url.scheme(), "http" | "https");
        // `https://bank.example@evil.example/` goes to the second name.
        let credentials = !url.username().is_empty() || url.password().is_some();
        let written = url.as_str();
        // What is opened has to be what the window showed: `url` rewrites upper case,
        // backslashes, names outside ASCII and dot segments.
        let same = written == text
            || (url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
                && written.strip_suffix('/') == Some(text));
        (web && !credentials && same).then(|| Self(written.to_owned()))
    }

    /// The URL.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Hands an address to whatever opens web pages.
pub trait AddressOpener: Send + Sync {
    /// Opens `address`, or says why the system could not. Blocks while the system is asked.
    fn open(&self, address: &WebAddress) -> Result<(), String>;
}

/// The system's opener.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemOpener;

impl AddressOpener for SystemOpener {
    fn open(&self, address: &WebAddress) -> Result<(), String> {
        system::open(address)
    }
}

#[cfg_attr(unix, path = "web_address/unix.rs")]
#[cfg_attr(windows, path = "web_address/windows.rs")]
mod system;

#[cfg(test)]
mod tests;
