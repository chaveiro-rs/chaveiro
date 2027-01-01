// SPDX-License-Identifier: GPL-3.0-or-later

//! What the tests of more than one part of the command line share.

use std::ffi::OsString;

use chaveiro_proto::SecretText;

use crate::cli::{Command, parse_invocation};

/// The command of `arguments`. A parsed one asks for JSON exactly when `--json` is
/// among them.
pub(super) fn parse_all(arguments: &[&str]) -> Result<Command, String> {
    let invocation = parse_invocation(arguments.iter().map(OsString::from))?;
    assert_eq!(invocation.json, arguments.contains(&"--json"), "({arguments:?}): --json");
    Ok(invocation.command)
}

/// [`parse_all`] of the arguments of `line`, split at blanks. An argument that holds a
/// blank, or is empty, needs [`parse_all`].
pub(super) fn parse_line(line: &str) -> Result<Command, String> {
    parse_all(&line.split_whitespace().collect::<Vec<_>>())
}

pub(super) fn secret(text: &str) -> SecretText {
    SecretText::new(text.to_owned())
}
