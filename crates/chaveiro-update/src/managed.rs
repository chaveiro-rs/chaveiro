// SPDX-License-Identifier: GPL-3.0-or-later

//! Installs that a package manager owns although they carry an install receipt.
//!
//! The Homebrew cask installs the `Chaveiro.app` of the release's disk image, and that
//! bundle has to carry the receipt of the macOS app (it is written before the bundle is
//! signed, and a signed bundle is not touched afterwards). So the receipt cannot tell the
//! cask's install from a copy somebody dragged to `/Applications`. Homebrew itself can: it
//! moves the app into the applications directory and leaves a link to it in
//! `<prefix>/Caskroom/chaveiro/<version>/Chaveiro.app`. An app that such a link leads to is
//! brew's to update (`brew upgrade`), not ours to replace behind its back.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

/// The token of the cask, which names its directory in the Caskroom.
const CASK_TOKEN: &str = "chaveiro";

/// The command that updates the cask.
pub const BREW_UPGRADE: &str = "brew upgrade --cask chaveiro-rs/tap/chaveiro";

/// How many versions and entries of the cask's directory are looked at: a Caskroom entry is a
/// handful of names, and a directory someone filled is not read to the end.
const MOST_ENTRIES: usize = 64;

/// The Caskroom directories to look in: the one Homebrew names (`HOMEBREW_CASKROOM`), the one
/// under its prefix (`HOMEBREW_PREFIX`), and the two prefixes Homebrew uses on macOS, which
/// are what a program started outside a terminal (no brew environment) has.
#[must_use]
pub fn caskrooms(variable: &dyn Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut add = |path: PathBuf| {
        if path.is_absolute() && !found.contains(&path) {
            found.push(path);
        }
    };
    if let Some(caskroom) = variable("HOMEBREW_CASKROOM") {
        add(PathBuf::from(caskroom));
    }
    if let Some(prefix) = variable("HOMEBREW_PREFIX") {
        add(PathBuf::from(prefix).join("Caskroom"));
    }
    add(PathBuf::from("/opt/homebrew/Caskroom"));
    add(PathBuf::from("/usr/local/Caskroom"));
    found
}

/// The macOS app bundle `executable` is in (`Chaveiro.app/Contents/MacOS/<program>`).
fn bundle_of(executable: &Path) -> Option<&Path> {
    executable
        .ancestors()
        .skip(1)
        .find(|ancestor| ancestor.extension().is_some_and(|extension| extension == "app"))
}

/// The entry of the Homebrew cask `chaveiro` that leads to the app `executable` runs from,
/// when there is one in any of `caskrooms`.
///
/// The comparison is of the real paths, so a link and the app it points to are the same app,
/// and an app of the same name somewhere else (a copy in `~/Applications` of somebody who
/// also installed the cask) is not.
#[must_use]
pub fn homebrew_cask_entry(executable: &Path, caskrooms: &[PathBuf]) -> Option<PathBuf> {
    let bundle = fs::canonicalize(bundle_of(executable)?).ok()?;
    let program = fs::canonicalize(executable).ok()?;
    for caskroom in caskrooms {
        let Ok(versions) = fs::read_dir(caskroom.join(CASK_TOKEN)) else { continue };
        // The second mark of the cask: the command it links in `<prefix>/bin` (its `binary`
        // stanza) leads to this program, for a brew that stages a copy and not a link.
        if let Some(link) = caskroom.parent().map(|prefix| prefix.join("bin").join(CASK_TOKEN))
            && fs::symlink_metadata(&link).is_ok_and(|metadata| metadata.is_symlink())
            && fs::canonicalize(&link).is_ok_and(|real| real == program)
        {
            return Some(link);
        }
        for version in versions.flatten().take(MOST_ENTRIES) {
            let Ok(entries) = fs::read_dir(version.path()) else { continue };
            for entry in entries.flatten().take(MOST_ENTRIES) {
                let path = entry.path();
                if path.extension().is_some_and(|extension| extension == "app")
                    && fs::canonicalize(&path).is_ok_and(|real| real == bundle)
                {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// The refusal for `command` when the install belongs to Homebrew, or `None`.
#[must_use]
pub fn homebrew_refusal(command: &str, executable: &Path, caskrooms: &[PathBuf]) -> Option<String> {
    let entry = homebrew_cask_entry(executable, caskrooms)?;
    Some(format!(
        "({command}): expected an install that chaveiro manages | received: one that Homebrew \
         installed ({}); run `{BREW_UPGRADE}`",
        entry.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{BrewCaskInstall, TempState};

    #[test]
    fn the_app_a_cask_link_leads_to_is_brews() {
        let temp = TempState::new("managed-cask");
        let machine = BrewCaskInstall::in_directory(temp.path(), None);
        let entry =
            homebrew_cask_entry(&machine.executable, std::slice::from_ref(&machine.caskroom));
        assert_eq!(
            entry,
            Some(machine.caskroom.join("chaveiro").join("0.1.0").join("Chaveiro.app")),
            "(cask entry): expected the staged name that leads to this app"
        );
        let refusal = homebrew_refusal(
            "update apply",
            &machine.executable,
            std::slice::from_ref(&machine.caskroom),
        )
        .unwrap();
        assert!(
            refusal.starts_with("(update apply): expected an install that chaveiro manages")
                && refusal.ends_with("run `brew upgrade --cask chaveiro-rs/tap/chaveiro`"),
            "(refusal): expected the way out named | received: {refusal}"
        );
    }

    #[test]
    fn a_copy_that_no_cask_link_leads_to_is_not_brews() {
        let temp = TempState::new("managed-copy");
        let machine = BrewCaskInstall::in_directory(temp.path(), None);
        // The same app, copied by hand somewhere else: nothing in the Caskroom leads to it.
        let copy = machine.app.parent().unwrap().join("copy").join("Chaveiro.app");
        fs::create_dir_all(copy.join("Contents").join("MacOS")).unwrap();
        let executable = copy.join("Contents").join("MacOS").join("chaveiro");
        fs::write(&executable, b"program").unwrap();
        assert_eq!(
            homebrew_cask_entry(&executable, std::slice::from_ref(&machine.caskroom)),
            None,
            "(copy next to brew's app): expected it left to its owner"
        );
    }

    // A file link needs no privilege on Unix only.
    #[cfg(unix)]
    #[test]
    fn the_command_the_cask_links_into_the_prefix_marks_it_too() {
        let temp = TempState::new("managed-binary");
        let machine = BrewCaskInstall::in_directory(temp.path(), None);
        // A brew that stages a copy in the Caskroom and not a link to the app.
        let staged = machine.caskroom.join("chaveiro").join("0.1.0").join("Chaveiro.app");
        fs::remove_file(&staged).unwrap();
        fs::create_dir(&staged).unwrap();
        assert_eq!(
            homebrew_cask_entry(&machine.executable, std::slice::from_ref(&machine.caskroom)),
            None
        );
        let bin = temp.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&machine.executable, bin.join("chaveiro")).unwrap();
        assert_eq!(
            homebrew_cask_entry(&machine.executable, std::slice::from_ref(&machine.caskroom)),
            Some(bin.join("chaveiro")),
            "(binary link): expected the cask's linked command to mark the install"
        );
    }

    #[test]
    fn no_caskroom_or_no_app_bundle_means_not_brews() {
        let temp = TempState::new("managed-none");
        let machine = BrewCaskInstall::in_directory(temp.path(), None);
        let absent = machine.caskroom.with_file_name("nowhere");
        assert_eq!(homebrew_cask_entry(&machine.executable, &[absent]), None);
        // An install that is not an app bundle (a Linux or Windows archive) is never a cask.
        let archive = TempState::new("managed-archive");
        let program = archive.path().join("chaveiro");
        fs::write(&program, b"program").unwrap();
        assert_eq!(homebrew_cask_entry(&program, std::slice::from_ref(&machine.caskroom)), None);
    }

    // The paths are Unix paths: a Windows path is not absolute without a drive.
    #[cfg(unix)]
    #[test]
    fn the_caskrooms_come_from_the_environment_and_the_two_prefixes() {
        let from = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| OsString::from(value))
            }
        };
        let none = from(&[]);
        assert_eq!(
            caskrooms(&none),
            [PathBuf::from("/opt/homebrew/Caskroom"), PathBuf::from("/usr/local/Caskroom")]
        );
        let set = from(&[
            ("HOMEBREW_CASKROOM", "/Users/ana/brew/Caskroom"),
            ("HOMEBREW_PREFIX", "/opt/homebrew"),
        ]);
        let found = caskrooms(&set);
        assert_eq!(found[0], PathBuf::from("/Users/ana/brew/Caskroom"));
        assert_eq!(found.len(), 3, "(caskrooms): expected no duplicate of /opt/homebrew/Caskroom");
        // A relative value is not a place to look.
        let relative = from(&[("HOMEBREW_CASKROOM", "Caskroom")]);
        assert_eq!(caskrooms(&relative).len(), 2);
    }
}
