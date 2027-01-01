// SPDX-License-Identifier: GPL-3.0-or-later

//! Checks on the window's own words that no render test sees.

use std::fs;
use std::path::{Path, PathBuf};

/// What UTF-8 text turns into when something reads it as Windows-1252 and writes it back:
/// `·` becomes `Â·`, `↓` becomes `â†“`, `—` becomes `â€”`. Plus the replacement character
/// a lossy conversion leaves.
const MOJIBAKE_MARKERS: [&str; 4] = ["Â", "â€", "â†", "\u{FFFD}"];

/// Every `.slint` file under `dir`, at any depth, sorted.
fn slint_files_under(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let unreadable = |error: std::io::Error| {
        format!("(ui dir): expected a readable directory at {} | received: {error}", dir.display())
    };
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(unreadable)? {
        let path = entry.map_err(unreadable)?.path();
        if path.is_dir() {
            files.extend(slint_files_under(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "slint") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// The 1-based line numbers of `text` holding a mojibake marker, with the marker found.
fn mojibake_lines(text: &str) -> Vec<(usize, &'static str)> {
    text.lines()
        .enumerate()
        .flat_map(|(index, line)| {
            MOJIBAKE_MARKERS
                .into_iter()
                .filter(move |marker| line.contains(marker))
                .map(move |marker| (index + 1, marker))
        })
        .collect()
}

#[test]
fn slint_files_under_finds_the_windows_and_names_a_missing_dir() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let files = slint_files_under(&ui).unwrap_or_else(|error| panic!("{error}"));
    assert!(
        !files.is_empty()
            && files.iter().all(|path| path.extension().is_some_and(|e| e == "slint")),
        "(slint files under {}): expected only .slint files, at least one | received: {files:?}",
        ui.display()
    );
    let missing = ui.join("no-such-dir");
    match slint_files_under(&missing) {
        Err(error) => assert!(
            error.contains("no-such-dir"),
            "(missing ui dir): expected an error naming it | received: {error}"
        ),
        Ok(found) => panic!("(missing ui dir): expected an error | received: {found:?}"),
    }
}

#[test]
fn mojibake_lines_finds_cp1252_round_trips_and_passes_clean_text() {
    let mangled = "// work Â· ED25519\ntext: \"â†“ \" + hint;\nfine: \"↓ · —\";";
    assert_eq!(
        mojibake_lines(mangled),
        vec![(1, "Â"), (2, "â†")],
        "(mojibake lines of a mangled sample): expected lines 1 and 2"
    );
    assert!(mojibake_lines("↓ · — é ç ã").is_empty(), "(clean UTF-8): expected no markers");
}

/// Every window's source, the approval dialog's and the shared theme included, still holds
/// the characters it was written with (issue 67: an edit through a Windows-1252 shell
/// turned the dialog's `↓` into `â†“` on screen).
#[test]
fn no_slint_file_holds_mojibake() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // Both windows' own `ui` dirs, and the repository's, which both import the theme from.
    let ui_dirs = [
        crates.join("chaveiro-gui").join("ui"),
        crates.join("chaveiro-prompt").join("ui"),
        crates.join("..").join("ui"),
    ];
    let mut files = Vec::new();
    for dir in &ui_dirs {
        files.extend(slint_files_under(dir).unwrap_or_else(|error| panic!("{error}")));
    }
    for expected in ["prompt.slint", "theme.slint"] {
        assert!(
            files.iter().any(|path| path.ends_with(expected)),
            "(slint files): expected {expected} among them | received: {files:?}"
        );
    }
    let mut offenders = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).unwrap_or_else(|error| {
            panic!("(slint file): expected UTF-8 text at {} | received: {error}", path.display())
        });
        for (line, marker) in mojibake_lines(&text) {
            offenders.push(format!("{}:{line}: {marker:?}", path.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "(slint source): expected UTF-8 text as written | received: mojibake at {offenders:?}"
    );
}

/// The configuration names a key as a `[keys.<name>]` table; `[[keys]]` (an array of
/// tables) is not read at all, so copy that suggests it sends a first-run user astray.
#[test]
fn no_screen_suggests_the_keys_array_form_the_configuration_does_not_read() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&ui).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|extension| extension == "slint") {
            let text = fs::read_to_string(&path).unwrap();
            if text.contains("[[keys]]") {
                offenders.push(path.display().to_string());
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "(window copy): expected keys named as [keys.<name>] tables | received: [[keys]] in {offenders:?}"
    );
}

/// A screen reader tells which choice is in effect only from a control that says both that
/// it can be checked and whether it is. No render shows that, so this reads the sources.
#[test]
fn a_choice_says_that_it_can_be_checked_and_whether_it_is() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    for (file, component) in [
        ("policy.slint", "Segment"),
        ("policy.slint", "EditorCheck"),
        ("activity.slint", "FilterChoice"),
    ] {
        let source = fs::read_to_string(ui.join(file)).unwrap();
        let (_, after) = source
            .split_once(&format!("component {component} "))
            .unwrap_or_else(|| panic!("({file}): expected the component {component}"));
        // A component of the file ends at the first brace that closes at the margin.
        let body = after.split("\n}").next().unwrap_or_default();
        for property in ["accessible-checkable:", "accessible-checked:"] {
            assert!(body.contains(property), "({file}, {component}): expected {property} | none");
        }
    }
}

// The words of every screen stay inside `@tr(...)`, so a catalog can translate them. The
// render tests run in English and cannot tell a translated string from a bare one; these
// read the `.slint` sources instead.

/// Properties that hold words a person reads or a screen reader speaks.
const WORD_PROPERTIES: [&str; 10] = [
    "text",
    "label",
    "placeholder-text",
    "accessible-label",
    "accessible-description",
    "title",
    "note",
    "spoken",
    "heading",
    "explanation",
];

/// Literals that are not words to translate: an example address in a placeholder.
const UNTRANSLATED_ON_PURPOSE: [&str; 4] = [
    "https://example.com",
    // The program's own name, which no language translates.
    "chaveiro",
    // The unit of a countdown, the same in every language.
    " s",
    // The shortcut a search box names after its translated placeholder.
    "   Ctrl+F",
];

/// The string literals of `expression` that carry letters but sit outside an `@tr(...)`.
///
/// A literal is translated when `@tr(` precedes it directly, or when it is the plural form
/// (after `|`) or the text (after `=>`) of a call with a context. Text inside `\{...}`
/// interpolation is code, not words.
fn bare_words_in(expression: &str) -> Vec<String> {
    let mut chars = expression.chars();
    // What came before the literal being read, quotes of earlier literals included.
    let mut before = String::new();
    let mut bare = Vec::new();
    while let Some(character) = chars.next() {
        if character != '"' {
            before.push(character);
            continue;
        }
        let mut words = String::new();
        while let Some(inside) = chars.next() {
            match inside {
                '"' => break,
                '\\' => match chars.next() {
                    Some('{') => {
                        // Interpolated code: skip to its closing brace.
                        let mut depth = 1;
                        for code in chars.by_ref() {
                            match code {
                                '{' => depth += 1,
                                '}' => depth -= 1,
                                _ => {}
                            }
                            if depth == 0 {
                                break;
                            }
                        }
                    }
                    Some(escaped) => words.push(escaped),
                    None => break,
                },
                other => words.push(other),
            }
        }
        let preceding = before.trim_end();
        let translated =
            preceding.ends_with("@tr(") || preceding.ends_with('|') || preceding.ends_with("=>");
        let has_words = words.chars().any(char::is_alphabetic);
        if !translated && has_words && !UNTRANSLATED_ON_PURPOSE.contains(&words.as_str()) {
            bare.push(words);
        }
        before.push_str("\"\"");
    }
    bare
}

/// Each `(line, property, bare literal)` of a `.slint` source: the statements that set a word
/// property, joined across the lines they span.
fn bare_words_of_source(source: &str) -> Vec<(usize, String, String)> {
    let mut found = Vec::new();
    let mut statement: Option<(usize, &str, String)> = None;
    for (number, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        // A comment may quote words, and holds no property.
        if trimmed.starts_with("//") {
            continue;
        }
        if statement.is_none() {
            let property = WORD_PROPERTIES.iter().find(|name| {
                trimmed.strip_prefix(**name).is_some_and(|rest| rest.starts_with(':'))
            });
            if let Some(name) = property {
                statement = Some((number + 1, name, String::new()));
            }
        }
        if let Some((start, name, expression)) = statement.as_mut() {
            expression.push_str(trimmed);
            expression.push(' ');
            // A property ends with `;`; a field of a struct declaration (`label: string,`)
            // with a `,` outside any call.
            let ends_field = trimmed.ends_with(',')
                && expression.matches('(').count() == expression.matches(')').count();
            if trimmed.ends_with(';') || ends_field {
                for literal in bare_words_in(expression) {
                    found.push((*start, (*name).to_owned(), literal));
                }
                statement = None;
            }
        }
    }
    found
}

#[test]
fn a_bare_word_is_found_and_a_translated_or_computed_one_is_not() {
    let source = [
        "label: \"Save\";",
        "text: @tr(\"Save\");",
        "text: ok ? @tr(\"a\") : \"b\";",
        "title: @tr(\"{n} key\" | \"{n} keys\" % count);",
        "accessible-label: \"Row \\{index + 1}\";",
        "text: App.name;",
        "placeholder-text: \"https://example.com\";",
        "text: line.loosens ? @tr(\"▲ {}\", line.text) : \"▼ \" + line.text;",
        "spoken: root.waiting",
        "    ? \"Waiting\"",
        "    : @tr(\"Unlock {}\", root.name);",
    ]
    .join("\n");
    let found: Vec<(usize, String)> = bare_words_of_source(&source)
        .into_iter()
        .map(|(line, _, literal)| (line, literal))
        .collect();
    assert_eq!(
        found,
        vec![
            (1, "Save".to_owned()),
            (3, "b".to_owned()),
            (5, "Row ".to_owned()),
            (9, "Waiting".to_owned()),
        ],
        "(bare_words_of_source): expected exactly the untranslated words, by the line their \
         statement starts on | received: {found:?}"
    );
}

#[test]
fn a_comment_and_a_struct_field_hold_no_bare_word() {
    let source = [
        "// the card offers \"Edit policy\"",
        "struct FieldRow {",
        "    label: string,",
        "    value: string,",
        "}",
        "// note: \"Quoted\";",
        "text: \"Real\";",
    ]
    .join("\n");
    let found: Vec<(usize, String)> = bare_words_of_source(&source)
        .into_iter()
        .map(|(line, _, literal)| (line, literal))
        .collect();
    assert_eq!(
        found,
        vec![(7, "Real".to_owned())],
        "(bare_words_of_source): expected only the word of the last line | received: {found:?}"
    );
}

#[test]
fn every_word_of_every_screen_is_marked_for_translation() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut problems = Vec::new();
    for path in slint_files_under(&ui).unwrap_or_else(|error| panic!("{error}")) {
        let source = fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("(read {}): expected a readable .slint file | received: {error}", path.display())
        });
        for (line, property, literal) in bare_words_of_source(&source) {
            problems.push(format!("{}:{line} `{property}` holds {literal:?}", path.display()));
        }
    }
    assert!(
        problems.is_empty(),
        "(ui words): expected every word inside @tr(...) | received: {problems:#?}"
    );
}
