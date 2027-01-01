// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::{Language, with_language};

use super::*;
use crate::cli::item_options::{
    CARD_OPTIONS, COMMON_ITEM_OPTIONS, EDIT_ONLY_OPTIONS, IDENTITY_FIELDS, IDENTITY_OPTIONS,
    LOGIN_OPTIONS, RULE_OPTIONS,
};
use crate::cli::ssh_key_options::SSH_KEY_OPTIONS;

#[test]
fn usage_mentions_every_option_and_form_of_a_command() {
    // The commands themselves are checked against their table, in `command_table`.
    for word in [
        "--for <time>",
        "vault login --api-key",
        "--yes",
        "--into <folder|item>",
        "--keep <field=side>",
        "--top-level",
        "--trash",
        "--in-notes",
        "ssh new <name> --source tpm",
        "ssh new <name> --source secure-enclave",
        "browser setup --apply",
        "browser setup --undo",
        "--source <source>",
        "--access <access>",
        "--accept-kdf-change",
        "--api-key",
        "stop --force",
        "--force",
        "--ansi-code-page",
        "--key-file <file>",
        "--no-key-file",
        "--keep-password",
        "--kdf-defaults",
        "--json",
        "--public",
        "--lines",
        "--channel <stable | beta>",
        "--version",
        "--help",
    ]
    .into_iter()
    .chain(COMMON_ITEM_OPTIONS)
    .chain(LOGIN_OPTIONS)
    .chain(CARD_OPTIONS)
    .chain(IDENTITY_OPTIONS)
    .chain(IDENTITY_FIELDS)
    .chain(EDIT_ONLY_OPTIONS)
    .chain(RULE_OPTIONS)
    .chain(SSH_KEY_OPTIONS)
    {
        // The names of commands and options are not translated.
        for language in Language::ALL {
            let text = with_language(language, usage);
            assert!(text.contains(word), "usage in {} lacks {word}", language.tag());
        }
    }
}

/// The column where every description in the Commands and Options blocks starts.
const DESCRIPTION_COLUMN: usize = 22;

/// The lines of `text` in the block that starts with `heading` and ends at a blank line.
fn usage_block<'a>(text: &'a str, heading: &str) -> Vec<&'a str> {
    text.lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| !line.is_empty())
        .collect()
}

/// What is wrong with the layout of `lines`, one message per bad line.
///
/// A line is a name (indented 2, or 6 for an option without a short form) or a
/// continuation of the description above (indented to [`DESCRIPTION_COLUMN`]). A
/// name's description starts at that column, after two spaces at least; a name too
/// long for that leaves its description to the next line.
fn usage_layout_problems(lines: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    // Whether the line above leaves a description to come on the next line.
    let mut description_due = false;
    for (index, line) in lines.iter().enumerate() {
        let indent = line.len() - line.trim_start().len();
        if indent == DESCRIPTION_COLUMN {
            if index == 0 {
                problems
                    .push(format!("({line:?}): expected a name first | received: a continuation"));
            }
            description_due = false;
            continue;
        }
        if indent != 2 && indent != 6 {
            problems.push(format!(
                "({line:?}): expected indent 2 or 6 for a name, {DESCRIPTION_COLUMN} for a \
                 continuation | received: {indent}"
            ));
            // Most likely a continuation set off by a few spaces: it is reported, and the
            // name above does not get a second report.
            description_due = false;
            continue;
        }
        if description_due && index > 0 && !lines[index - 1].trim_end().ends_with(',') {
            problems.push(format!(
                "({:?}): expected its description on the next line | received: none",
                lines[index - 1]
            ));
        }
        // The description starts after the first gap of two spaces or more.
        match line[indent..].find("  ") {
            Some(gap) => {
                let column = line.len() - line[indent + gap..].trim_start().len();
                if column != DESCRIPTION_COLUMN {
                    problems.push(format!(
                        "({line:?}): expected the description at column \
                         {DESCRIPTION_COLUMN} | received: column {column}"
                    ));
                }
                description_due = false;
            }
            None => {
                let name_end = line.len();
                if name_end + 2 <= DESCRIPTION_COLUMN {
                    problems.push(format!(
                        "({line:?}): expected the description on the same line, at column \
                         {DESCRIPTION_COLUMN}, as the name fits | received: none"
                    ));
                }
                description_due = true;
            }
        }
    }
    if description_due {
        problems.push(format!(
            "({:?}): expected a description on the next line | received: the end of the block",
            lines.last().copied().unwrap_or_default()
        ));
    }
    problems
}

#[test]
fn usage_descriptions_line_up_at_one_column() {
    for language in Language::ALL {
        let (text, headings) =
            with_language(language, || (usage(), [tr!("Commands:"), tr!("Options:")]));
        for heading in headings {
            let lines = usage_block(&text, heading);
            assert!(
                lines.len() > 10,
                "({} {heading}): expected a block of lines | received: {lines:?}",
                language.tag()
            );
            let problems = usage_layout_problems(&lines);
            assert!(
                problems.is_empty(),
                "({} {heading}) layout:\n{}",
                language.tag(),
                problems.join("\n")
            );
        }
    }
}

#[test]
fn the_english_usage_keeps_its_layout() {
    let text = with_language(Language::English, usage);

    assert!(text.starts_with(
        "chaveiro: talk to the chaveiro agent\n\nUsage: chaveiro <command> [options]\n\nCommands:\n  status              How the agent is doing: endpoints, keys, problems\n"
    ), "{text}");
    // A name that leaves no room for the description puts it on the next line.
    assert!(text.contains(
        "  vault list [<search>]\n                      The items of the vault, without their secrets; with --trash,\n                      the items in the trash. With --in-notes, the search reads notes\n                      and text fields too, and asks as vault get does\n"
    ), "{text}");
    assert!(
        text.ends_with(
            "  -V, --version       Print the version\n  -h, --help          Print this help\n"
        ),
        "{text}"
    );
}

#[test]
fn the_usage_in_portuguese_is_translated_and_keeps_the_names() {
    let english = with_language(Language::English, usage);
    let portuguese = with_language(Language::BrazilianPortuguese, usage);

    assert_ne!(english, portuguese);
    assert!(portuguese.contains("\nComandos:\n"), "{portuguese}");
    assert!(portuguese.contains("\nOpções:\n"), "{portuguese}");
    // The command and option names stay as the user types them.
    assert!(portuguese.contains("  ssh unlock <key>    "), "{portuguese}");
    assert!(portuguese.contains("      --json          "), "{portuguese}");
    // No English description is left behind: each description line has a translation.
    assert!(!portuguese.contains("Print this help"), "{portuguese}");
    assert!(!portuguese.contains("How the agent is doing"), "{portuguese}");
}

#[test]
fn a_list_of_commands_wraps_at_the_width_of_a_description() {
    let long = "x".repeat(60);
    assert_eq!(wrapped_list(&["log", "gui", &long, "stop"]), format!("log, gui,\n{long},\nstop"));
}

#[test]
fn a_description_of_the_usage_lays_out_in_the_column_whatever_its_words() {
    let mut out = String::new();
    push_usage_entry(&mut out, "  go", "one\ntwo");
    push_usage_entry(&mut out, "  a name too long for the column", "three");

    assert_eq!(
        out,
        "  go                  one\n                      two\n  a name too long for the column\n                      three\n"
    );
}

#[test]
fn usage_layout_check_names_each_misplaced_description() {
    let problems = usage_layout_problems(&[
        "  log              The latest entries",
        "  -V, --version      Print the version",
        "  vault list [<search>]",
        "                      The items",
        "  short",
        "                    off by two",
    ]);
    assert_eq!(
        problems,
        [
            "(\"  log              The latest entries\"): expected the description at column \
             22 | received: column 19",
            "(\"  -V, --version      Print the version\"): expected the description at column \
             22 | received: column 21",
            "(\"  short\"): expected the description on the same line, at column 22, as the \
             name fits | received: none",
            "(\"                    off by two\"): expected indent 2 or 6 for a name, 22 for \
             a continuation | received: 20",
        ]
    );
}
