// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop portal or `xdg-open` on Linux and the BSDs, `open` on macOS.

use std::process::{Command, Stdio};

use super::WebAddress;

#[cfg(target_vendor = "apple")]
pub(super) fn open(address: &WebAddress) -> Result<(), String> {
    run("/usr/bin/open", address)
}

#[cfg(not(target_vendor = "apple"))]
pub(super) fn open(address: &WebAddress) -> Result<(), String> {
    // The portal opens the browser outside whatever confines this process. A desktop
    // without one has `xdg-open`.
    portal(address).or_else(|_| run("xdg-open", address))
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

/// Runs `program` with the address as its one argument and waits for it to hand it over.
fn run(program: &str, address: &WebAddress) -> Result<(), String> {
    let status = Command::new(program)
        .arg(address.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("{program}: {error}"))?;
    status.success().then_some(()).ok_or_else(|| format!("{program}: {status}"))
}
