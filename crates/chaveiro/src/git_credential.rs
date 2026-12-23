// SPDX-License-Identifier: GPL-3.0-or-later

//! Git's side of `chaveiro git-credential`: the `key=value` lines of its credential
//! protocol, read and written without leaving copies of a password behind.
//!
//! See gitcredentials(7) and the "INPUT/OUTPUT FORMAT" section of git-credential(1).

use std::io::{self, Read};

use chaveiro_proto::{VaultCredential, VaultCredentialQuery};
use zeroize::Zeroizing;

/// The most Git's lines may take, a stored password and its extras included.
const MAX_INPUT: usize = 64 * 1024;

/// What Git sent: the input up to its first empty line, or to its end.
///
/// # Errors
/// The input did not read, or is longer than 64 KiB.
pub fn read_input(source: &mut impl Read) -> Result<Zeroizing<Vec<u8>>, String> {
    let failed = |received: &str| {
        format!("(git-credential input): expected Git's key=value lines | received: {received}")
    };
    // Sized once: growing would leave copies of a password behind.
    let mut input = Zeroizing::new(Vec::with_capacity(MAX_INPUT));
    loop {
        let mut byte = [0_u8; 1];
        match source.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' && (input.is_empty() || input.ends_with(b"\n")) => break,
            Ok(_) if input.len() == MAX_INPUT => {
                return Err(failed(&format!("more than {MAX_INPUT} bytes")));
            }
            Ok(_) => input.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failed(&error.to_string())),
        }
    }
    Ok(input)
}

/// What `input` asks for. Keys chaveiro has no use for are passed over, and the last of a
/// repeated one stands, as Git has it.
///
/// # Errors
/// A line without `=`, a value that is not UTF-8 or holds a control character, or no
/// protocol or host. No value is repeated in the message.
pub fn query(input: &[u8]) -> Result<VaultCredentialQuery, String> {
    let mut protocol = None;
    let mut host = None;
    let mut path = None;
    let mut username = None;
    for (number, line) in input.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let refused = |received: &str| {
            format!(
                "(git-credential input line {}): expected key=value in UTF-8 without control \
                 characters | received: {received}",
                number + 1
            )
        };
        let split = line.iter().position(|byte| *byte == b'=');
        let Some((key, value)) = split.and_then(|at| line.split_at_checked(at)) else {
            return Err(refused("a line without ="));
        };
        let slot = match key {
            b"protocol" => &mut protocol,
            b"host" => &mut host,
            b"path" => &mut path,
            b"username" => &mut username,
            _ => continue,
        };
        let value = std::str::from_utf8(value.get(1..).unwrap_or_default())
            .map_err(|_| refused("bytes that are not UTF-8"))?;
        if value.chars().any(char::is_control) {
            return Err(refused("a control character"));
        }
        *slot = (!value.is_empty()).then(|| value.to_owned());
    }
    match (protocol, host) {
        (Some(protocol), Some(host)) => Ok(VaultCredentialQuery { protocol, host, path, username }),
        (protocol, host) => Err(format!(
            "(git-credential input): expected a protocol and a host | received: protocol \
             {protocol:?} and host {host:?}"
        )),
    }
}

/// Reads what Git sent to `git-credential <operation>` from `input`: the query of a `get`,
/// and `None` for an operation that does nothing. Every operation reads, since Git writes to
/// all of them.
///
/// # Errors
/// As [`read_input`] and [`query`], or `input` did not open.
pub fn read_query(
    operation: &str,
    input: Result<impl Read, String>,
) -> Result<Option<VaultCredentialQuery>, String> {
    let input = read_input(&mut input?)?;
    (operation == "get").then(|| query(&input)).transpose()
}

/// The lines that hand `credential` to Git.
///
/// # Errors
/// A user name or password with a control character: a line end would add a line of its own.
pub fn answer(credential: &VaultCredential) -> Result<Zeroizing<String>, String> {
    let password = credential.password.expose();
    let username = credential.username.as_deref();
    for (name, value) in [("username", username), ("password", Some(password))] {
        if value.is_some_and(|value| value.chars().any(char::is_control)) {
            return Err(format!(
                "(git-credential {name}): expected a value without control characters | received: \
                 one with a control character, in the item with id {}",
                credential.item_id
            ));
        }
    }
    let username = username.map(|name| format!("username={name}\n")).unwrap_or_default();
    let mut lines = Zeroizing::new(String::with_capacity(
        username.len() + password.len() + "password=\n".len(),
    ));
    for part in [username.as_str(), "password=", password, "\n"] {
        lines.push_str(part);
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::SecretText;

    use super::*;

    #[test]
    fn input_is_read_to_its_empty_line_and_no_further() {
        let mut source: &[u8] = b"protocol=https\nhost=a.example\n\nrest";
        let input = read_input(&mut source).unwrap();
        assert_eq!(input.as_slice(), b"protocol=https\nhost=a.example\n");
        assert_eq!(source, b"rest");
        assert_eq!(read_input(&mut &b"host=a"[..]).unwrap().as_slice(), b"host=a");

        let long = vec![b'a'; MAX_INPUT + 1];
        let error = read_input(&mut long.as_slice()).unwrap_err();
        assert!(error.contains("more than 65536 bytes"), "received: {error}");
    }

    #[test]
    fn a_query_takes_what_it_needs_from_gits_lines() {
        let asked = query(
            b"capability[]=authtype\nprotocol=https\nhost=a.example:8443\npath=team/repo.git\n\
              username=ana\nwwwauth[]=Basic realm=\"x\"\nusername=eve=1\n",
        )
        .unwrap();
        assert_eq!(
            asked,
            VaultCredentialQuery {
                protocol: "https".into(),
                host: "a.example:8443".into(),
                path: Some("team/repo.git".into()),
                username: Some("eve=1".into()),
            }
        );
        for (input, expected) in [
            (&b"host=a.example\n"[..], "a protocol and a host"),
            (b"protocol=https\nhost=\n", "a protocol and a host"),
            (b"protocol\n", "a line without ="),
            (b"protocol=https\r\nhost=a\n", "a control character"),
            (b"protocol=\xff\n", "not UTF-8"),
        ] {
            let error = query(input).unwrap_err();
            assert!(error.contains(expected), "(expected {expected}) received: {error}");
        }
    }

    #[test]
    fn only_get_asks_and_every_operation_reads() {
        let lines = &b"protocol=https\nhost=a.example\npassword=old\n\n"[..];
        for operation in ["store", "erase", "capability"] {
            let mut source = lines;
            let asked = read_query(operation, Ok::<_, String>(&mut source)).unwrap();
            assert_eq!(asked, None, "({operation})");
            assert!(source.is_empty(), "({operation}): expected the input read");
        }
        let asked = read_query("get", Ok::<_, String>(lines)).unwrap().unwrap();
        assert_eq!(asked.host, "a.example");
    }

    #[test]
    fn a_credential_is_two_lines_and_never_one_more() {
        let credential = |username: Option<&str>, password: &str| VaultCredential {
            item: "GitHub".into(),
            item_id: "item-2".into(),
            username: username.map(str::to_owned),
            password: SecretText::new(password.into()),
        };
        let lines = answer(&credential(Some("ana"), "s3cret=")).unwrap();
        assert_eq!(lines.as_str(), "username=ana\npassword=s3cret=\n");
        assert_eq!(answer(&credential(None, "t")).unwrap().as_str(), "password=t\n");
        for (username, password) in [(Some("a\nhost=evil"), "p"), (None, "p\nquit=1")] {
            let error = answer(&credential(username, password)).unwrap_err();
            assert!(
                error.contains("control characters") && !error.contains("evil"),
                "received: {error}"
            );
        }
    }
}
