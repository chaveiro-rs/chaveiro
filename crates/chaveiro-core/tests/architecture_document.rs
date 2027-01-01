// SPDX-License-Identifier: GPL-3.0-or-later

//! `docs/architecture.md` lists every crate of the workspace with the licence its manifest
//! has.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The licence of a crate as the document writes it, from the text of its manifest.
fn licence_of(manifest: &str) -> &str {
    let own = manifest.lines().find_map(|line| line.strip_prefix("license = "));
    own.map_or("GPL", |value| value.trim_matches('"'))
}

/// The licence each row of the crate table gives, by crate.
fn documented_crates(document: &str) -> BTreeMap<&str, &str> {
    let (_, section) = document.split_once("\n## Crates\n").unwrap();
    section
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.strip_prefix("| `")?.split_once("` | ")?;
            Some((name, rest.split(" | ").next()?))
        })
        .collect()
}

#[test]
fn the_documentation_lists_every_crate_with_its_licence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let document = fs::read_to_string(root.join("docs/architecture.md")).unwrap();
    // The members of the workspace are `crates/*`.
    let manifests: BTreeMap<String, String> = fs::read_dir(root.join("crates"))
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let manifest = fs::read_to_string(entry.path().join("Cargo.toml")).ok()?;
            Some((entry.file_name().into_string().unwrap(), manifest))
        })
        .collect();
    let documented = documented_crates(&document);
    for (name, manifest) in &manifests {
        assert_eq!(
            documented.get(name.as_str()).copied(),
            Some(licence_of(manifest)),
            "(docs/architecture.md, Crates, {name}): expected a row with the licence on the right | received: the left"
        );
    }
    let gone: Vec<_> = documented.keys().filter(|name| !manifests.contains_key(**name)).collect();
    assert!(
        gone.is_empty(),
        "(docs/architecture.md, Crates): expected no other row | received: {gone:?}"
    );
}

#[test]
fn a_manifest_without_a_licence_of_its_own_has_the_one_of_the_workspace() {
    assert_eq!(licence_of("name = \"a\"\nlicense.workspace = true\n"), "GPL");
    assert_eq!(licence_of("license = \"MIT OR Apache-2.0\"\n"), "MIT OR Apache-2.0");
}
