// SPDX-License-Identifier: GPL-3.0-or-later

//! Pins how the daemon words a refusal to take an answer.
//!
//! The client and the dialog word a refusal in their own language from the `Rejection` it
//! stands for. A sentence the daemon writes as a literal is not one: it reaches the user in
//! English, and rewording a sentence that is a `Rejection` would drop it to that fallback
//! without a word. So the daemon says a fixed sentence only through a `Rejection`
//! (`Said::from`, or `.english()`), and builds its own text only from a count or a
//! device's words, with `format!`.
//!
//! This test scans the daemon's sources for the two doors a literal could come through
//! (`Said::words` and `PinCheck::Rejected`). The tests of the quick unlock lines
//! (`chaveiro-agent`) and of the PIN checks (`chaveiro-ssh`) pin the sentences built there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

/// The calls that take a sentence to show the user when an answer is not taken.
const SENTENCE_DOORS: [&str; 2] = ["Said::words(\"", "PinCheck::Rejected(\""];

/// The crates that decide what an answer is worth, and so say why one is refused.
const SPEAKING_CRATES: [&str; 2] = ["crates/chaveiro-ssh/src", "crates/chaveiro-agent/src"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn rust_files(directory: &Path, into: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| {
            panic!("({}): expected a readable directory | received: {error}", directory.display())
        })
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, into);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            into.push(path);
        }
    }
}

/// Whether `path` holds only test code, which may say whatever it likes.
fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name == "test_support.rs"
        || path.components().any(|part| part.as_os_str() == "tests")
}

/// The lines of `source` that hand a literal sentence to a door, before its test module.
fn literal_sentences(source: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    for (number, line) in source.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        if SENTENCE_DOORS.iter().any(|door| line.contains(door)) {
            found.push((number + 1, line.trim()));
        }
    }
    found
}

#[test]
fn the_daemon_says_no_fixed_refusal_that_is_not_a_rejection() {
    let root = workspace_root();
    let mut problems = Vec::new();
    for crate_source in SPEAKING_CRATES {
        let mut files = Vec::new();
        rust_files(&root.join(crate_source), &mut files);
        assert!(!files.is_empty(), "({crate_source}): expected sources to scan | received: none");
        for file in files.iter().filter(|file| !is_test_file(file)) {
            let source = std::fs::read_to_string(file).unwrap();
            for (line, text) in literal_sentences(&source) {
                problems.push(format!(
                    "({}:{line}): expected a Rejection of chaveiro-prompt-proto for a fixed sentence | received: {text}",
                    file.strip_prefix(&root).unwrap_or(file).display()
                ));
            }
        }
    }
    assert!(problems.is_empty(), "the daemon says its own words:\n{}", problems.join("\n"));
}

#[test]
fn a_literal_sentence_is_found_and_a_named_one_is_not() {
    let source = "fn a() {\n    Said::words(\"Type the PIN.\");\n}\nfn b() {\n    Said::words(line);\n    PinCheck::Rejected(format!(\"Tries left: {n}.\"));\n    // Said::words(\"in a comment\")\n}\n#[cfg(test)]\nmod tests {\n    fn c() { Said::words(\"in a test\"); }\n}\n";
    assert_eq!(
        literal_sentences(source),
        [(2, "Said::words(\"Type the PIN.\");")],
        "(literal sentences of the sample): expected only the literal before the tests"
    );
    assert_eq!(
        literal_sentences("fn d() { PinCheck::Rejected(\"Wrong.\".into()) }"),
        [(1, "fn d() { PinCheck::Rejected(\"Wrong.\".into()) }")],
        "(literal sentences of the PIN sample): expected the literal found"
    );
}
