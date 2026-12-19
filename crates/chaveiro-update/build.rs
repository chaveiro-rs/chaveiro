// SPDX-License-Identifier: GPL-3.0-or-later

//! Records the target triple the crate is built for, which cargo only gives build scripts.
//! It names this program's assets in the update manifest.

fn main() {
    // `TARGET` is always set for a build script; a missing one would only leave the name
    // empty, which no manifest has an asset for.
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=CHAVEIRO_UPDATE_TARGET={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
