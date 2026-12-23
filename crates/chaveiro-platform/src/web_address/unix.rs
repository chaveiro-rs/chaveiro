// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop portal or `xdg-open` on Linux and the BSDs, `open` on macOS.

use std::path::Path;
use std::process::{Command, Stdio};

use super::WebAddress;

#[cfg(target_vendor = "apple")]
pub(super) fn open(address: &WebAddress) -> Result<(), String> {
    run(Path::new("/usr/bin/open"), address)
}

#[cfg(not(target_vendor = "apple"))]
pub(super) fn open(address: &WebAddress) -> Result<(), String> {
    // The portal opens the browser outside whatever confines this process. A desktop
    // without one has `xdg-open`.
    portal(address).or_else(|_| {
        let program = system_program("xdg-open", &SYSTEM_FOLDERS).ok_or_else(|| {
            format!(
                "(xdg-open): expected it in one of {} | received: none",
                SYSTEM_FOLDERS.join(", ")
            )
        })?;
        run(&program, address)
    })
}

#[cfg(not(target_vendor = "apple"))]
fn portal(address: &WebAddress) -> zbus::Result<()> {
    let options = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
    zbus::blocking::Connection::session()?.call_method(
        Some("org.freedesktop.portal.Desktop"),
        "/org/freedesktop/portal/desktop",
        Some("org.freedesktop.portal.OpenURI"),
        "OpenURI",
        // No parent window.
        &("", address.as_str(), options),
    )?;
    Ok(())
}

/// Where a system keeps the programs it installed, none of them a folder the user writes:
/// `/usr/bin` and `/bin` everywhere, `/usr/local/bin` for what an administrator added, then
/// the system profile of NixOS and of Guix System, which keep nothing in the first two.
/// The window the agent starts has no `PATH`, on purpose: it names programs to run.
#[cfg(not(target_vendor = "apple"))]
const SYSTEM_FOLDERS: [&str; 5] = [
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
    "/run/current-system/sw/bin",
    "/run/current-system/profile/bin",
];

/// `name` in the first of `folders` that holds it.
#[cfg(not(target_vendor = "apple"))]
fn system_program(name: &str, folders: &[&str]) -> Option<std::path::PathBuf> {
    folders.iter().map(|folder| Path::new(folder).join(name)).find(|program| program.is_file())
}

/// Runs `program` with the address as its one argument and waits for it to hand it over.
fn run(program: &Path, address: &WebAddress) -> Result<(), String> {
    let name = program.display();
    let mut command = Command::new(program);
    command.arg(address.as_str()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // `xdg-open` is a script that finds the browser and its own tools by `PATH`.
    #[cfg(not(target_vendor = "apple"))]
    if std::env::var_os("PATH").is_none() {
        command.env("PATH", SYSTEM_FOLDERS.join(":"));
    }
    let status = command.status().map_err(|error| format!("{name}: {error}"))?;
    status.success().then_some(()).ok_or_else(|| format!("{name}: {status}"))
}

#[cfg(all(test, not(target_vendor = "apple")))]
mod tests {
    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    /// Regression: without a `PATH` only `/bin` and `/usr/bin` were searched, so a system
    /// that keeps `xdg-open` elsewhere could not open an address.
    #[test]
    fn a_program_is_found_in_the_system_folders_and_nowhere_else() {
        assert!(
            SYSTEM_FOLDERS.contains(&"/run/current-system/sw/bin")
                && SYSTEM_FOLDERS.iter().all(|folder| folder.starts_with('/')),
            "(system folders): expected NixOS's, all absolute | received: {SYSTEM_FOLDERS:?}"
        );
        let scratch = ScratchDirectory::created("web-address-programs");
        let [first, second] = ["first", "second"].map(|name| scratch.path().join(name));
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(second.join("xdg-open-is-a-folder")).unwrap();
        std::fs::write(second.join("xdg-open"), "").unwrap();
        let folders = [first.to_str().unwrap(), second.to_str().unwrap()];

        assert_eq!(system_program("xdg-open", &folders), Some(second.join("xdg-open")));
        std::fs::write(first.join("xdg-open"), "").unwrap();
        assert_eq!(system_program("xdg-open", &folders), Some(first.join("xdg-open")));
        assert_eq!(system_program("xdg-open-is-a-folder", &folders), None);
    }
}
