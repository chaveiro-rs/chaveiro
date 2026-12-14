// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platforms without a backend. Starting fails with `Unsupported`, so no monitor exists and
//! the type has no values.

use std::io;
use std::sync::Arc;

use crate::delivery::Delivery;

pub(crate) enum Monitor {}

impl Monitor {
    pub(crate) fn start(_delivery: Arc<Delivery>) -> io::Result<Monitor> {
        Err(io::Error::new(io::ErrorKind::Unsupported, unsupported_message()))
    }

    pub(crate) fn suspend_wait_reader(&self) -> crate::SuspendWaitReader {
        match *self {}
    }
}

fn unsupported_message() -> String {
    format!("(platform): expected Linux, macOS or Windows | received: {}", std::env::consts::OS)
}

#[cfg(test)]
mod tests {
    use crate::SessionMonitor;
    use std::io;

    #[test]
    fn start_is_unsupported() {
        let error = SessionMonitor::start(|_| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "received: {error}");
    }

    #[test]
    fn the_message_names_the_supported_systems() {
        let message = super::unsupported_message();
        let expected = "(platform): expected Linux, macOS or Windows";
        assert!(message.starts_with(expected), "expected {expected:?} | received: {message}");
    }
}
