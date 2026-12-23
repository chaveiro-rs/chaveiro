// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro ssh add`: what is checked and worked out before the agent is asked, and the
//! write made here when no agent runs.

use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path};

use chaveiro_core::config::expand_home;
use chaveiro_core::config_edit::{NewFileEntry, add_file_entry, entry_name_for};
use chaveiro_core::engine::Protection;
use chaveiro_i18n::tr;
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_ssh::key::{FileKeySource, KeyError, KeySource as _, PublicKeyInfo};

use crate::cli::KeyFileToAdd;

/// As much of a file as is read to tell a public key from a private one.
const PUBLIC_KEY_PROBE_BYTES: u64 = 16 * 1024;

/// The `[keys.<name>]` entry `add` asks for, which [`prepare`] has filled in.
fn entry_of(add: &KeyFileToAdd) -> NewFileEntry<'_> {
    NewFileEntry {
        path: &add.file,
        allow_unencrypted: add.allow_unencrypted,
        gate: add.gate.as_deref(),
        retain: add.retain.as_deref(),
        origins: &add.origins,
    }
}

/// Checks the key file `add` names and returns `add` with its name filled in and its file
/// as the configuration writes it: under `home` with `~/`, anywhere else absolute, taken
/// from `current_dir` when it was relative.
///
/// # Errors
///
/// The message for a file that is missing, is a public key, is not a private key the agent
/// signs with, or has no passphrase while `--allow-unencrypted` was not given.
pub fn prepare(add: KeyFileToAdd, home: &Path, current_dir: &Path) -> Result<KeyFileToAdd, String> {
    let typed = current_dir.join(expand_home(&add.file, home));
    let file = std::path::absolute(&typed).map_err(|error| {
        format!("(key file): expected a path | received: {:?}: {error}", add.file)
    })?;
    if is_public_key_file(&file) {
        return Err(tr!(
            "(key file {file}): expected a private key file | received: a public key; name the \
             file beside it, without .pub",
            file = file.display()
        ));
    }
    let (source, _) = FileKeySource::open(&file, true).map_err(|error| match error {
        KeyError::SecurityKey => tr!(
            "{error}. Serve a security key with an entry that has source = \"security-key\"",
            error = error
        ),
        error => error.to_string(),
    })?;
    let unencrypted = source.protection() == Protection::Unprotected;
    if unencrypted && !add.allow_unencrypted {
        return Err(tr!(
            "(key file {file}): expected a key with a passphrase | received: none. Any program \
             that reads the file can use the key, and chaveiro has nothing to ask for before it \
             signs with a copy. Set one with `ssh-keygen -p -f`, or pass --allow-unencrypted to \
             serve it as it is",
            file = file.display()
        ));
    }
    let name = add.name.unwrap_or_else(|| {
        let stem = file.file_stem().unwrap_or_default().to_string_lossy();
        entry_name_for(&stem, |_| false)
    });
    Ok(KeyFileToAdd {
        file: as_configured(&file, home),
        name: Some(name),
        // Only a file without a passphrase needs the entry to say so.
        allow_unencrypted: unencrypted,
        ..add
    })
}

/// Whether `file` holds a public key line, which `ssh-keygen` writes beside the private key.
fn is_public_key_file(file: &Path) -> bool {
    let mut start = String::new();
    let read = File::open(file)
        .and_then(|file| file.take(PUBLIC_KEY_PROBE_BYTES).read_to_string(&mut start));
    read.is_ok()
        && start.lines().next().is_some_and(|line| PublicKeyInfo::from_openssh_line(line).is_ok())
}

/// `file` as the configuration names it: `~/…` with forward slashes under `home`.
fn as_configured(file: &Path, home: &Path) -> String {
    let same = |a: &Component<'_>, b: &Component<'_>| {
        // Windows file names are compared without case.
        if cfg!(windows) { a.as_os_str().eq_ignore_ascii_case(b.as_os_str()) } else { a == b }
    };
    let mut rest = file.components();
    let under_home =
        home.components().all(|part| rest.next().is_some_and(|other| same(&part, &other)));
    let parts: Vec<_> = rest.map(|part| part.as_os_str().to_string_lossy()).collect();
    if under_home && !parts.is_empty() && home.parent().is_some() {
        format!("~/{}", parts.join("/"))
    } else {
        file.display().to_string()
    }
}

/// The table `add` writes, as the configuration file holds it.
///
/// # Errors
///
/// A setting the configuration refuses, in the words the agent would use.
pub fn entry_text(add: &KeyFileToAdd) -> Result<String, String> {
    let name = add.name.as_deref().unwrap_or_default();
    add_file_entry("", name, &entry_of(add)).map_err(|error| error.to_string())
}

/// Writes the entry into `config_file`, for a computer where no agent runs: the agent
/// judges it when it starts, as it judges an edit made by hand.
///
/// # Errors
///
/// A configuration that cannot be read or written, has problems, or has an entry of the
/// name.
pub fn write_without_agent(add: &KeyFileToAdd, config_file: &Path) -> Result<(), String> {
    let file = ConfigFile::new(config_file);
    let failed = |error: std::io::Error| {
        format!(
            "({}): expected a configuration file that can be written | received: {error}",
            config_file.display()
        )
    };
    let text = file.read().map_err(failed)?.unwrap_or_default();
    let name = add.name.as_deref().unwrap_or_default();
    let written = add_file_entry(&text, name, &entry_of(add)).map_err(|error| error.to_string())?;
    file.replace(&written).map_err(failed)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use chaveiro_platform::scratch_directory::ScratchDirectory;

    use super::*;

    fn key_named(scratch: &Path, fixture: &str, name: &str) -> PathBuf {
        let from = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../chaveiro-ssh/tests/fixtures")
            .join(fixture);
        let to = scratch.join(name);
        fs::copy(from, &to).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&to, fs::Permissions::from_mode(0o600)).unwrap();
        }
        to
    }

    fn to_add(file: &str) -> KeyFileToAdd {
        KeyFileToAdd { file: file.to_owned(), ..KeyFileToAdd::default() }
    }

    #[test]
    fn a_key_under_home_is_named_after_its_file_and_written_with_a_tilde() {
        let home = ScratchDirectory::created("ssh-add-home");
        fs::create_dir(home.path().join(".ssh")).unwrap();
        key_named(&home.path().join(".ssh"), "id_ed25519", "work.key");

        let prepared = prepare(to_add("work.key"), home.path(), &home.path().join(".ssh")).unwrap();

        assert_eq!(prepared.file, "~/.ssh/work.key");
        assert_eq!(prepared.name.as_deref(), Some("work"));
        assert!(!prepared.allow_unencrypted);
        assert_eq!(entry_text(&prepared).unwrap(), "[keys.work]\npath = \"~/.ssh/work.key\"\n");
    }

    #[test]
    fn a_key_outside_home_keeps_its_absolute_path_and_the_name_given() {
        let scratch = ScratchDirectory::created("ssh-add-outside");
        let key = key_named(scratch.path(), "id_ed25519", "id_ed25519");
        let add = KeyFileToAdd { name: Some("ci".into()), ..to_add(key.to_str().unwrap()) };

        let prepared = prepare(add, &scratch.path().join("home"), scratch.path()).unwrap();

        assert_eq!(prepared.file, key.display().to_string());
        assert_eq!(prepared.name.as_deref(), Some("ci"));
    }

    #[test]
    fn files_that_cannot_be_served_are_refused_with_the_reason() {
        let scratch = ScratchDirectory::created("ssh-add-refused");
        key_named(scratch.path(), "id_ed25519.pub", "work.pub");
        key_named(scratch.path(), "id_ed25519_plain", "plain");
        key_named(scratch.path(), "id_ed25519_sk", "fido");
        fs::write(scratch.path().join("notes"), "not a key\n").unwrap();
        // Readable by its owner only, so that the refusal is about what it holds.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let notes = scratch.path().join("notes");
            fs::set_permissions(notes, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cases = [
            ("work.pub", "received: a public key"),
            ("plain", "--allow-unencrypted"),
            ("fido", "security-key"),
            ("notes", "expected an OpenSSH private key"),
            ("missing", "expected a readable file"),
        ];
        for (file, expected) in cases {
            let refused = prepare(to_add(file), scratch.path(), scratch.path()).unwrap_err();
            assert!(
                refused.contains(expected),
                "(ssh add {file}): expected {expected:?} | received: {refused}"
            );
        }
    }

    #[test]
    fn an_unencrypted_key_that_is_allowed_says_so_in_its_entry() {
        let scratch = ScratchDirectory::created("ssh-add-plain");
        key_named(scratch.path(), "id_ed25519_plain", "plain");
        let add = KeyFileToAdd { allow_unencrypted: true, ..to_add("plain") };

        let prepared = prepare(add, scratch.path(), scratch.path()).unwrap();

        let text = entry_text(&prepared).unwrap();
        assert!(text.contains("allow_unencrypted = true"), "received: {text}");
    }

    #[test]
    fn without_an_agent_the_entry_is_written_with_its_folder_and_a_taken_name_is_refused() {
        let scratch = ScratchDirectory::created("ssh-add-offline");
        key_named(scratch.path(), "id_ed25519", "id_ed25519");
        let prepared = prepare(to_add("id_ed25519"), scratch.path(), scratch.path()).unwrap();
        let config = scratch.path().join("config").join("chaveiro").join("config.toml");

        write_without_agent(&prepared, &config).unwrap();
        let written = fs::read_to_string(&config).unwrap();
        assert_eq!(written, "[keys.id_ed25519]\npath = \"~/id_ed25519\"\n");

        let refused = write_without_agent(&prepared, &config).unwrap_err();
        assert!(refused.contains("an entry of that name"), "received: {refused}");
        assert_eq!(fs::read_to_string(&config).unwrap(), written);
    }
}
