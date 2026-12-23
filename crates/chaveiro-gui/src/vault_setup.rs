// SPDX-License-Identifier: GPL-3.0-or-later

//! The form that sets up the first vault, on the screen of an agent that has none: what
//! its fields ask the agent for.
//!
//! The window writes nothing. A new database is made by the agent, which takes its master
//! password in its own dialog, and the agent then asks before it adds the vault to its
//! configuration.

use std::path::Path;

use chaveiro_core::config::expand_home;
use chaveiro_i18n::tr;
use chaveiro_proto::NewVaultSource;

/// What the form sets up, in the order of its choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupKind {
    /// An account on a server that speaks the Bitwarden client API.
    Server,
    /// A KeePass file that exists.
    ExistingDatabase,
    /// A KeePass database to make.
    NewDatabase,
}

impl SetupKind {
    /// The kind at `index` of the form's choice; the first for one out of range.
    #[must_use]
    pub const fn at(index: usize) -> Self {
        match index {
            1 => Self::ExistingDatabase,
            2 => Self::NewDatabase,
            _ => Self::Server,
        }
    }
}

/// A database to make before the vault is set up, by the absolute paths the agent takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDatabase {
    /// The database.
    pub path: String,
    /// Its key file, if it takes one.
    pub key_file: Option<String>,
}

/// What submitting the form asks the agent for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlan {
    /// The database to make first.
    pub create: Option<NewDatabase>,
    /// The vault to add, with its paths as typed: `~/` stays in the configuration.
    pub source: NewVaultSource,
}

/// What the fields ask for: `location` is the server's address or the database's path,
/// `extra` the account's email or the key file, either of which may be empty. `home` is
/// what `~` stands for.
///
/// # Errors
///
/// What the user has to change, in words.
pub fn plan(
    kind: SetupKind,
    location: &str,
    extra: &str,
    home: Option<&Path>,
) -> Result<SetupPlan, String> {
    let location = location.trim();
    let extra = Some(extra.trim().to_owned()).filter(|extra| !extra.is_empty());
    if location.is_empty() {
        return Err(match kind {
            SetupKind::Server => tr!("Type the server's address first.").to_owned(),
            _ => tr!("Type the database's path first.").to_owned(),
        });
    }
    if kind == SetupKind::Server {
        let source = NewVaultSource::Bitwarden { server: location.to_owned(), email: extra };
        return Ok(SetupPlan { create: None, source });
    }
    let create = if kind == SetupKind::NewDatabase {
        // The agent makes the file from its own directory, so it takes no relative path.
        Some(NewDatabase {
            path: absolute(location, home)?,
            key_file: extra.as_deref().map(|file| absolute(file, home)).transpose()?,
        })
    } else {
        None
    };
    let source = NewVaultSource::Keepass { path: location.to_owned(), key_file: extra };
    Ok(SetupPlan { create, source })
}

/// `path` with `~` as `home`, refused unless it is then absolute.
fn absolute(path: &str, home: Option<&Path>) -> Result<String, String> {
    let expanded = home.map_or_else(|| path.into(), |home| expand_home(path, home));
    expanded.to_str().filter(|_| expanded.is_absolute()).map(str::to_owned).ok_or_else(|| {
        tr!("Type a full path, or one that starts with ~/, not {path}.", path = path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> &'static Path {
        Path::new(if cfg!(windows) { r"C:\Users\ana" } else { "/home/ana" })
    }

    #[test]
    fn a_new_database_is_made_at_the_full_path_and_written_as_typed() {
        let planned = plan(SetupKind::NewDatabase, " ~/vault.kdbx ", " ", Some(home())).unwrap();
        let path = home().join("vault.kdbx").to_string_lossy().into_owned();
        assert_eq!(planned.create, Some(NewDatabase { path, key_file: None }), "(create)");
        assert_eq!(
            planned.source,
            NewVaultSource::Keepass { path: "~/vault.kdbx".to_owned(), key_file: None },
            "(written)"
        );
        let refused = plan(SetupKind::NewDatabase, "vault.kdbx", "", Some(home())).unwrap_err();
        assert!(refused.contains("vault.kdbx"), "(relative path): received: {refused}");
    }

    #[test]
    fn a_server_and_an_existing_database_make_nothing() {
        let planned = plan(SetupKind::Server, "https://v.example", "a@b.c", None).unwrap();
        assert_eq!(
            planned,
            SetupPlan {
                create: None,
                source: NewVaultSource::Bitwarden {
                    server: "https://v.example".to_owned(),
                    email: Some("a@b.c".to_owned()),
                },
            }
        );
        let planned = plan(SetupKind::ExistingDatabase, "~/a.kdbx", "~/a.keyx", None).unwrap();
        assert_eq!(planned.create, None, "(existing database): expected nothing made");
        for kind in [SetupKind::Server, SetupKind::ExistingDatabase] {
            assert!(plan(kind, "  ", "", None).is_err(), "({kind:?}, empty): expected refused");
        }
        assert_eq!(SetupKind::at(2), SetupKind::NewDatabase);
        assert_eq!(SetupKind::at(9), SetupKind::Server);
    }
}
