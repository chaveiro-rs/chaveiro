// SPDX-License-Identifier: GPL-3.0-or-later

//! Keeps the catalogs in `locales/` in step with the text marked in the sources.
//!
//! The templates (`locales/<program>.pot`) are extracted from the sources, and a template
//! that differs from what the sources say fails this test. Each translation
//! (`locales/<language>/LC_MESSAGES/<program>.po`) must cover every message of its
//! template, hold none the sources dropped, and keep the placeholders and the line ends of
//! the English text.
//!
//! After changing text, regenerate the templates and add the new messages, untranslated, to
//! each language with
//!
//! ```text
//! CHAVEIRO_UPDATE_CATALOGS=1 cargo test -p chaveiro-i18n --test catalogs
//! ```
//!
//! then translate the empty entries; the test then names what is still missing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod extract;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use chaveiro_i18n::{Language, placeholders, po};
use extract::{Found, Syntax, scan};

const UPDATE_VARIABLE: &str = "CHAVEIRO_UPDATE_CATALOGS";

/// A program with text to translate, and where its text is.
struct Domain {
    name: &'static str,
    /// Directories under the workspace root, scanned for `.rs` and `.slint` files. The
    /// workspace's shared `ui/` is in the roots of both windowed programs, and each
    /// directory of `shared/` in those of the programs that include its files by path.
    roots: &'static [&'static str],
}

const DOMAINS: [Domain; 3] = [
    Domain {
        name: "chaveiro-prompt",
        roots: &[
            "crates/chaveiro-prompt/src",
            "crates/chaveiro-prompt/ui",
            "shared/dialog-and-cli",
            "shared/dialog-and-window",
            "ui",
        ],
    },
    Domain {
        name: "chaveiro-gui",
        roots: &[
            "crates/chaveiro-gui/src",
            "crates/chaveiro-gui/ui",
            "shared/dialog-and-window",
            "shared/window-and-cli",
            "ui",
        ],
    },
    Domain {
        name: "chaveiro",
        roots: &["crates/chaveiro/src", "shared/dialog-and-cli", "shared/window-and-cli"],
    },
];

/// One message of a program, with the files that use it.
struct Message {
    context: Option<String>,
    id: String,
    plural_id: Option<String>,
    references: Vec<String>,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn source_files(directory: &Path, into: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .map_err(|error| {
            format!("({}): expected a readable directory | received: {error}", directory.display())
        })?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            source_files(&path, into)?;
        } else if matches!(path.extension().and_then(|e| e.to_str()), Some("rs" | "slint")) {
            into.push(path);
        }
    }
    Ok(())
}

/// The messages of `domain`, in the order of their first use.
fn extract_messages(domain: &Domain) -> Result<Vec<Message>, Vec<String>> {
    let root = workspace_root();
    let mut files = Vec::new();
    let mut problems = Vec::new();
    for directory in domain.roots {
        if let Err(problem) = source_files(&root.join(directory), &mut files) {
            problems.push(problem);
        }
    }
    let mut messages: Vec<Message> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .filter(|part| part != "..")
            .collect::<Vec<_>>()
            .join("/");
        let syntax = if file.extension().is_some_and(|e| e == "slint") {
            Syntax::Slint
        } else {
            Syntax::Rust
        };
        let source = match std::fs::read_to_string(&file) {
            Ok(source) => source,
            Err(error) => {
                problems.push(format!("({relative}): expected readable text | received: {error}"));
                continue;
            }
        };
        let found = match scan(&source, syntax) {
            Ok(found) => found,
            Err(error) => {
                problems.push(format!("({relative}) {error}"));
                continue;
            }
        };
        for call in found {
            if let Some(problem) = check_arguments(&relative, &call) {
                problems.push(problem);
            }
            let key = po::message_key(call.context.as_deref(), &call.id);
            match positions.get(&key) {
                Some(&position) => {
                    let Some(message) = messages.get_mut(position) else { continue };
                    if message.plural_id != call.plural_id {
                        problems.push(format!(
                            "({relative}:{}): expected the plural of {:?} to be {:?} as elsewhere | \
                             received: {:?}",
                            call.line, call.id, message.plural_id, call.plural_id
                        ));
                    }
                    if !message.references.contains(&relative) {
                        message.references.push(relative.clone());
                    }
                }
                None => {
                    positions.insert(key, messages.len());
                    messages.push(Message {
                        context: call.context,
                        id: call.id,
                        plural_id: call.plural_id,
                        references: vec![relative.clone()],
                    });
                }
            }
        }
    }
    if problems.is_empty() { Ok(messages) } else { Err(problems) }
}

/// A Rust call must pass exactly the arguments its message names.
fn check_arguments(file: &str, call: &Found) -> Option<String> {
    let given = call.argument_names.as_ref()?;
    let mut wanted = placeholders(&call.id);
    if let Some(plural) = &call.plural_id {
        wanted.extend(placeholders(plural));
        wanted.sort();
        wanted.dedup();
    }
    let mut given = given.clone();
    given.sort();
    (wanted != given).then(|| {
        format!(
            "({file}:{}): expected the arguments {wanted:?} named by {:?} | received: {given:?}",
            call.line, call.id
        )
    })
}

fn header(out: &mut String, domain: &str, language: Option<Language>) {
    out.push_str("msgid \"\"\nmsgstr \"\"\n");
    let _ = writeln!(out, "\"Project-Id-Version: {domain}\\n\"");
    if let Some(language) = language {
        let _ = writeln!(out, "\"Language: {}\\n\"", language.tag());
    }
    out.push_str("\"MIME-Version: 1.0\\n\"\n");
    out.push_str("\"Content-Type: text/plain; charset=UTF-8\\n\"\n");
    out.push_str("\"Content-Transfer-Encoding: 8bit\\n\"\n");
    if let Some(language) = language {
        let _ = writeln!(out, "\"Plural-Forms: {}\\n\"", language.plural_forms());
    }
}

fn entry(out: &mut String, message: &Message, strings: Option<&[String]>, references: bool) {
    out.push('\n');
    if references {
        let _ = writeln!(out, "#: {}", message.references.join(" "));
    }
    if let Some(context) = &message.context {
        let _ = writeln!(out, "msgctxt {}", po::quote(context));
    }
    let _ = writeln!(out, "msgid {}", po::quote(&message.id));
    let empty = String::new();
    let string = |index: usize| strings.and_then(|all| all.get(index)).unwrap_or(&empty);
    match &message.plural_id {
        Some(plural) => {
            let _ = writeln!(out, "msgid_plural {}", po::quote(plural));
            for index in 0..2 {
                let _ = writeln!(out, "msgstr[{index}] {}", po::quote(string(index)));
            }
        }
        None => {
            let _ = writeln!(out, "msgstr {}", po::quote(string(0)));
        }
    }
}

fn render_template(domain: &Domain, messages: &[Message]) -> String {
    let mut out = format!(
        "# Source text of {name}. Generated from the sources: do not edit. After changing text,\n\
         # run `{UPDATE_VARIABLE}=1 cargo test -p chaveiro-i18n --test catalogs`.\n",
        name = domain.name
    );
    header(&mut out, domain.name, None);
    for message in messages {
        entry(&mut out, message, None, true);
    }
    out
}

/// `existing` brought up to date with `messages`: its translations kept, new messages
/// empty, dropped messages gone.
fn render_translation(
    domain: &Domain,
    language: Language,
    messages: &[Message],
    existing: Option<&po::Catalog>,
) -> String {
    let mut out = String::new();
    match existing.filter(|catalog| !catalog.header_comments.is_empty()) {
        Some(catalog) => {
            for line in &catalog.header_comments {
                let _ = writeln!(out, "# {line}");
            }
        }
        None => {
            let _ = writeln!(out, "# Translation of {} into {}.", domain.name, language.tag());
        }
    }
    header(&mut out, domain.name, Some(language));
    let known: HashMap<String, &po::Entry> = existing
        .map(|catalog| {
            catalog
                .entries
                .iter()
                .map(|e| (po::message_key(e.context.as_deref(), &e.id), e))
                .collect()
        })
        .unwrap_or_default();
    for message in messages {
        let key = po::message_key(message.context.as_deref(), &message.id);
        let strings = known.get(&key).filter(|e| !e.fuzzy).map(|e| e.strings.as_slice());
        entry(&mut out, message, strings, false);
    }
    out
}

fn normalized(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn first_difference(expected: &str, received: &str) -> String {
    let mut expected_lines = expected.lines();
    let mut received_lines = received.lines();
    for number in 1.. {
        match (expected_lines.next(), received_lines.next()) {
            (None, None) => return "no line differs".to_owned(),
            (a, b) if a == b => {}
            (a, b) => {
                return format!(
                    "line {number} reads {:?}, the sources give {:?}",
                    b.unwrap_or("<end of file>"),
                    a.unwrap_or("<end of file>")
                );
            }
        }
    }
    unreachable!("a range from 1 does not end")
}

fn catalog_path(language: Language, domain: &Domain) -> PathBuf {
    workspace_root()
        .join("locales")
        .join(language.tag())
        .join("LC_MESSAGES")
        .join(format!("{}.po", domain.name))
}

/// What is wrong with the translation of `messages` in `text`, as one line each.
fn check_translation(
    label: &str,
    language: Language,
    messages: &[Message],
    text: &str,
) -> Vec<String> {
    let catalog = match po::parse(text) {
        Ok(catalog) => catalog,
        Err(error) => {
            return vec![format!("({label}): expected a readable catalog | received: {error}")];
        }
    };
    let mut problems = Vec::new();
    if catalog.header_value("Plural-Forms") != Some(language.plural_forms()) {
        problems.push(format!(
            "({label}): expected the header Plural-Forms: {} | received: {:?}",
            language.plural_forms(),
            catalog.header_value("Plural-Forms")
        ));
    }
    let by_key: HashMap<String, &po::Entry> =
        catalog.entries.iter().map(|e| (po::message_key(e.context.as_deref(), &e.id), e)).collect();
    for message in messages {
        let key = po::message_key(message.context.as_deref(), &message.id);
        let Some(translation) = by_key.get(&key) else {
            problems.push(format!(
                "({label}): expected a translation of {:?} | received: none",
                message.id
            ));
            continue;
        };
        if translation.fuzzy {
            problems.push(format!(
                "({label}): expected {:?} to be confirmed | received: flagged fuzzy",
                message.id
            ));
        }
        if !translation.is_translated() {
            problems.push(format!(
                "({label}): expected a translation of {:?} | received: an empty one",
                message.id
            ));
            continue;
        }
        let forms_wanted = if message.plural_id.is_some() { 2 } else { 1 };
        if translation.strings.len() != forms_wanted {
            problems.push(format!(
                "({label}): expected {forms_wanted} forms for {:?} | received: {}",
                message.id,
                translation.strings.len()
            ));
            continue;
        }
        let mut wanted = placeholders(&message.id);
        if let Some(plural) = &message.plural_id {
            wanted.extend(placeholders(plural));
            wanted.sort();
            wanted.dedup();
        }
        for string in &translation.strings {
            if placeholders(string) != wanted {
                problems.push(format!(
                    "({label}): expected the placeholders {wanted:?} of {:?} in {string:?} | received: {:?}",
                    message.id,
                    placeholders(string)
                ));
            }
            if string.starts_with('\n') != message.id.starts_with('\n')
                || string.ends_with('\n') != message.id.ends_with('\n')
            {
                problems.push(format!(
                    "({label}): expected {string:?} to start and end its lines as {:?} does | received: a different line end",
                    message.id
                ));
            }
        }
    }
    let known: std::collections::HashSet<String> =
        messages.iter().map(|m| po::message_key(m.context.as_deref(), &m.id)).collect();
    for translation in &catalog.entries {
        if !known.contains(&po::message_key(translation.context.as_deref(), &translation.id)) {
            problems.push(format!(
                "({label}): expected no message the sources dropped | received: {:?}",
                translation.id
            ));
        }
    }
    problems
}

fn sample_messages() -> Vec<Message> {
    vec![
        Message {
            context: None,
            id: "Deny".into(),
            plural_id: None,
            references: vec!["a.rs".into()],
        },
        Message {
            context: None,
            id: "{count} day".into(),
            plural_id: Some("{count} days".into()),
            references: vec!["a.rs".into()],
        },
    ]
}

const SAMPLE_TRANSLATION: &str = "# Note kept.\nmsgid \"\"\nmsgstr \"\"\n\
    \"Plural-Forms: nplurals=2; plural=(n > 1);\\n\"\n\n\
    msgid \"Deny\"\nmsgstr \"Negar\"\n\n\
    msgid \"{count} day\"\nmsgid_plural \"{count} days\"\n\
    msgstr[0] \"{count} dia\"\nmsgstr[1] \"{count} dias\"\n";

#[test]
fn a_complete_translation_has_no_problem() {
    let problems = check_translation(
        "sample",
        Language::BrazilianPortuguese,
        &sample_messages(),
        SAMPLE_TRANSLATION,
    );

    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn a_translation_names_what_is_missing_dropped_or_broken() {
    let text = SAMPLE_TRANSLATION
        .replace("msgstr \"Negar\"", "msgstr \"\"")
        .replace("{count} dias\"\n", "{total} dias\"\n")
        .replace("n > 1", "n != 1")
        + "\nmsgid \"Gone\"\nmsgstr \"Ido\"\n";

    let problems =
        check_translation("sample", Language::BrazilianPortuguese, &sample_messages(), &text);

    let joined = problems.join("\n");
    assert!(joined.contains("expected the header Plural-Forms"), "{joined}");
    assert!(
        joined.contains("expected a translation of \"Deny\" | received: an empty one"),
        "{joined}"
    );
    assert!(joined.contains("expected the placeholders [\"count\"]"), "{joined}");
    assert!(
        joined.contains("expected no message the sources dropped | received: \"Gone\""),
        "{joined}"
    );
}

#[test]
fn a_call_must_pass_the_arguments_its_message_names() {
    let call = |id: &str, names: &[&str]| Found {
        context: None,
        id: id.into(),
        plural_id: None,
        line: 7,
        argument_names: Some(names.iter().map(|n| (*n).to_owned()).collect()),
    };

    assert_eq!(check_arguments("a.rs", &call("{a} {b}", &["b", "a"])), None);
    let problem = check_arguments("a.rs", &call("{a}", &["b"])).unwrap();
    assert!(problem.starts_with("(a.rs:7): expected the arguments [\"a\"]"), "{problem}");
}

#[test]
fn updating_keeps_translations_and_leaves_new_messages_empty() {
    let domain = &DOMAINS[0];
    let existing = po::parse(SAMPLE_TRANSLATION).unwrap();
    let mut messages = sample_messages();
    messages.push(Message {
        context: None,
        id: "Allow".into(),
        plural_id: None,
        references: vec![],
    });

    let text =
        render_translation(domain, Language::BrazilianPortuguese, &messages, Some(&existing));

    assert!(text.starts_with("# Note kept.\n"), "{text}");
    assert!(text.contains("msgid \"Deny\"\nmsgstr \"Negar\"\n"), "{text}");
    assert!(text.contains("msgid \"Allow\"\nmsgstr \"\"\n"), "{text}");
    let problems = check_translation("sample", Language::BrazilianPortuguese, &messages, &text);
    assert_eq!(problems.len(), 1, "{problems:?}");
}

#[test]
fn the_first_difference_names_its_line() {
    let note = first_difference("a\nb\nc", "a\nx\nc");

    assert_eq!(note, "line 2 reads \"x\", the sources give \"b\"");
}

#[test]
fn the_catalogs_follow_the_text_in_the_sources() {
    let updating = std::env::var_os(UPDATE_VARIABLE).is_some();
    let root = workspace_root();
    let mut problems = Vec::new();
    for domain in &DOMAINS {
        let messages = match extract_messages(domain) {
            Ok(messages) => messages,
            Err(found) => {
                problems.extend(found);
                continue;
            }
        };

        let template_path = root.join("locales").join(format!("{}.pot", domain.name));
        let template = render_template(domain, &messages);
        if updating {
            std::fs::write(&template_path, &template)
                .expect("(locales): expected the template to be writable");
        } else {
            match std::fs::read_to_string(&template_path) {
                Ok(on_disk) if normalized(&on_disk) == template => {}
                Ok(on_disk) => problems.push(format!(
                    "(locales/{}.pot): expected the template extracted from the sources | received: a stale file \
                     ({}); run {UPDATE_VARIABLE}=1 cargo test -p chaveiro-i18n --test catalogs",
                    domain.name,
                    first_difference(&template, &normalized(&on_disk))
                )),
                Err(error) => problems.push(format!(
                    "(locales/{}.pot): expected the template | received: {error}; run \
                     {UPDATE_VARIABLE}=1 cargo test -p chaveiro-i18n --test catalogs",
                    domain.name
                )),
            }
        }

        for language in Language::ALL.into_iter().filter(|l| *l != Language::English) {
            let path = catalog_path(language, domain);
            let label = format!("locales/{}/LC_MESSAGES/{}.po", language.tag(), domain.name);
            let existing = std::fs::read_to_string(&path).ok().map(|text| normalized(&text));
            if updating {
                let parsed = existing.as_deref().and_then(|text| po::parse(text).ok());
                let text = render_translation(domain, language, &messages, parsed.as_ref());
                std::fs::create_dir_all(
                    path.parent().expect("(locales): expected a parent directory"),
                )
                .expect("(locales): expected the language directory to be creatable");
                std::fs::write(&path, &text)
                    .expect("(locales): expected the catalog to be writable");
                continue;
            }
            match existing {
                Some(text) => problems.extend(check_translation(&label, language, &messages, &text)),
                None => problems.push(format!(
                    "({label}): expected the catalog | received: no file; run {UPDATE_VARIABLE}=1 cargo test -p chaveiro-i18n --test catalogs"
                )),
            }
        }
    }
    assert!(
        problems.is_empty(),
        "the catalogs are out of step with the sources:\n{}",
        problems.join("\n")
    );
}
