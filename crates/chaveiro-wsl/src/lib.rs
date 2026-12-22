// SPDX-License-Identifier: GPL-3.0-or-later

//! Lets `ssh` inside WSL 2 use the chaveiro agent running on Windows.
//!
//! One program, two roles, chosen by the system it is built for:
//!
//! - built for Linux, it is the [`listener`]: it runs inside WSL, owns a private socket
//!   for `ssh` and starts the relay;
//! - built for Windows, it is the [`relay`]: the listener starts it through WSL interop,
//!   and it carries every connection to the agent's WSL pipe.
//!
//! The two talk over the relay's standard input and output, with the framing of [`link`].
//! The listener names each client to the agent with the hello of
//! [`chaveiro_core::wsl_hello`].
//!
//! - [`arguments`]: the command line of both roles.
//! - [`child`]: the relay as a child process of the listener.
//! - [`diagnostics`]: what both roles say on standard error.
//! - [`service`]: the listener as a systemd user service, for `chaveiro-wsl install`.
//! - [`probe`]: asking the listener's socket whether the agent answers.

#![forbid(unsafe_code)]

pub mod arguments;
pub mod child;
pub mod diagnostics;
pub mod link;
pub mod listener;
pub mod probe;
pub mod relay;
pub mod service;
#[cfg(test)]
mod test_support;

use std::io::{self, Write};

/// Writes `body` as one ssh-agent frame, in one write with its length.
fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame over 4 GiB"))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(body);
    stream.write_all(&frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_the_body_behind_its_length() {
        let mut written = Vec::new();
        write_frame(&mut written, &[11, 12]).unwrap();
        write_frame(&mut written, &[]).unwrap();
        assert_eq!(written, [0, 0, 0, 2, 11, 12, 0, 0, 0, 0]);
    }
}
