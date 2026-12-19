// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the bytes of an update come from.
//!
//! The updater asks an [`UpdateSource`] for a URL and a limit and gets bytes back, so the
//! checks above it are tested against a named fake (`fake::ScriptedFeed`, with the
//! `test-support` feature) and never the network. `http::UreqSource`, with the `network`
//! feature, is the real one.

use std::fmt;
use std::io::Write;

/// Why a source could not give the bytes of a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// The server answered with a status other than success.
    Status {
        /// The URL asked for.
        url: String,
        /// The HTTP status.
        status: u16,
    },
    /// There are more bytes than the limit, which the source stops reading at.
    TooLarge {
        /// The URL asked for.
        url: String,
        /// The most it may have.
        limit: u64,
    },
    /// The connection, the TLS handshake or the transfer failed, or the URL is not one the
    /// source follows (not `https`, too many redirects).
    Network {
        /// The URL asked for.
        url: String,
        /// What went wrong.
        detail: String,
    },
    /// The bytes could not be written to the sink.
    Sink {
        /// The URL asked for.
        url: String,
        /// What the sink said.
        detail: String,
    },
}

impl SourceError {
    /// Whether the server said the file is not there (HTTP 404), which for a feed channel
    /// means no release was published on it.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Status { status: 404, .. })
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status { url, status } => write!(
                f,
                "({url}): expected a successful response | received: HTTP status {status}"
            ),
            Self::TooLarge { url, limit } => {
                write!(f, "({url}): expected at most {limit} bytes | received: more")
            }
            Self::Network { url, detail } => {
                write!(f, "({url}): expected a response | received: {detail}")
            }
            Self::Sink { url, detail } => {
                write!(f, "({url}): expected the download to be written | received: {detail}")
            }
        }
    }
}

impl std::error::Error for SourceError {}

/// Fetches the bytes behind a URL, never more than it is told.
pub trait UpdateSource {
    /// The body of `url` in memory, at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// [`SourceError`]: a status that is not success, more than `limit` bytes, or a transfer
    /// that failed.
    fn fetch(&self, url: &str, limit: usize) -> Result<Vec<u8>, SourceError>;

    /// The body of `url` written to `sink` as it arrives, at most `limit` bytes. Returns how
    /// many were written. What was written before an error is not valid.
    ///
    /// # Errors
    ///
    /// [`SourceError`], as [`fetch`](Self::fetch), and a sink that failed.
    fn download(&self, url: &str, limit: u64, sink: &mut dyn Write) -> Result<u64, SourceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_404_is_not_found() {
        let status = |status| SourceError::Status { url: "https://x/y".into(), status };
        assert!(status(404).is_not_found());
        assert!(!status(403).is_not_found());
        assert!(!status(500).is_not_found());
        assert!(!SourceError::TooLarge { url: "u".into(), limit: 1 }.is_not_found());
    }

    #[test]
    fn errors_name_the_url_and_what_was_received() {
        let status = SourceError::Status { url: "https://x/y".into(), status: 503 };
        assert_eq!(
            status.to_string(),
            "(https://x/y): expected a successful response | received: HTTP status 503"
        );
        let large = SourceError::TooLarge { url: "https://x/y".into(), limit: 10 };
        assert_eq!(large.to_string(), "(https://x/y): expected at most 10 bytes | received: more");
        let network =
            SourceError::Network { url: "https://x/y".into(), detail: "timed out".into() };
        assert!(network.to_string().ends_with("received: timed out"), "{network}");
        let sink = SourceError::Sink { url: "https://x/y".into(), detail: "disk full".into() };
        assert!(sink.to_string().ends_with("received: disk full"), "{sink}");
    }
}
