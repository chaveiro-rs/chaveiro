// SPDX-License-Identifier: GPL-3.0-or-later

//! The language of the command: `[agent] language` of the configuration file when it
//! names one, else `CHAVEIRO_LANGUAGE`, else the system's, else English.
//!
//! The command has to know its language before it parses its arguments, so that
//! `--help`, `--version` and a usage error already come out in it, and it cannot ask the
//! agent: the agent may not run. So it reads the one setting it needs from the file
//! itself, and never fails because of it: a file that is missing, unreadable or not valid
//! means no choice, and the command goes on with the environment's. The agent is the one
//! that reports a broken configuration, when it reads it.

use std::path::Path;

use chaveiro_i18n::Language;
use chaveiro_platform::paths::Paths;
use serde::Deserialize;

/// The part of the configuration this module reads. Unknown keys are not an error here:
/// a typo in another table must not take the language away from the reader.
#[derive(Deserialize)]
struct LanguageSetting {
    agent: Option<AgentLanguageSetting>,
}

#[derive(Deserialize)]
struct AgentLanguageSetting {
    language: Option<String>,
}

/// The language `config_text` names in `[agent] language`. `None` when it names none, names
/// one without a catalog, or is not a TOML document of the expected shape.
#[must_use]
pub fn language_in_config(config_text: &str) -> Option<Language> {
    let setting: LanguageSetting = toml::from_str(config_text).ok()?;
    Language::from_tag(&setting.agent?.language?)
}

/// The language the file `config_file` names; `None` for a file that cannot be read.
#[must_use]
pub fn language_in_config_file(config_file: &Path) -> Option<Language> {
    language_in_config(&std::fs::read_to_string(config_file).ok()?)
}

/// The language named in the configuration file of `paths`, the one the agent reads by
/// default.
#[must_use]
pub fn configured_language(paths: &Paths) -> Option<Language> {
    language_in_config_file(&paths.config_file())
}

/// Picks the language of this process and makes it the one the text comes in. Call it
/// first thing in `main`. An agent started with `--config` somewhere else has its own
/// file, which the command does not know.
pub fn select_process_language() -> Language {
    let explicit =
        Paths::from_process_environment().ok().and_then(|paths| configured_language(&paths));
    chaveiro_i18n::use_detected_language(explicit)
}

#[cfg(test)]
mod tests {
    use chaveiro_platform::scratch_directory::ScratchDirectory;

    use super::*;

    #[test]
    fn the_agent_table_names_the_language_in_any_spelling_of_its_tag() {
        for (written, expected) in [
            ("pt-BR", Language::BrazilianPortuguese),
            ("pt_BR", Language::BrazilianPortuguese),
            ("en", Language::English),
        ] {
            let config = format!("[agent]\nlanguage = \"{written}\"\n");
            assert_eq!(
                language_in_config(&config),
                Some(expected),
                "(language = {written:?}): expected {expected:?}"
            );
        }
    }

    #[test]
    fn a_configuration_that_names_no_usable_language_gives_none() {
        for config in [
            "",
            "[agent]\nprompt_timeout = \"30s\"\n",
            "[agent]\nlanguage = \"fr\"\n",
            "[agent]\nlanguage = 3\n",
            "agent = 3\n",
            "[agent\nlanguage = \"pt-BR\"\n",
        ] {
            assert_eq!(language_in_config(config), None, "(config {config:?}): expected none");
        }
    }

    #[test]
    fn a_problem_elsewhere_in_the_file_does_not_hide_the_language() {
        let config =
            "[agent]\nlanguage = \"pt-BR\"\nfuture_setting = true\n\n[keys.infra]\ngate = 7\n";

        assert_eq!(language_in_config(config), Some(Language::BrazilianPortuguese));
    }

    #[test]
    fn a_file_gives_its_language_and_a_missing_one_gives_none() {
        let directory = ScratchDirectory::created("language-file");
        let present = directory.path().join("config.toml");
        std::fs::write(&present, "[agent]\nlanguage = \"pt-BR\"\n")
            .expect("(config file): expected it written");

        assert_eq!(language_in_config_file(&present), Some(Language::BrazilianPortuguese));
        assert_eq!(language_in_config_file(&directory.path().join("absent.toml")), None);
        // A directory in place of the file is unreadable, not an error.
        assert_eq!(language_in_config_file(directory.path()), None);
    }

    #[test]
    fn the_language_comes_from_the_configuration_file_of_the_paths_in_use() {
        let directory = ScratchDirectory::created("language-paths");
        let paths = Paths::sandboxed(directory.path(), "language-paths")
            .expect("(scratch paths): expected an absolute directory");
        assert_eq!(configured_language(&paths), None, "(no file yet): expected none");

        std::fs::create_dir_all(paths.config_file().parent().expect("(config file): a parent"))
            .expect("(config directory): expected it created");
        std::fs::write(paths.config_file(), "[agent]\nlanguage = \"pt-BR\"\n")
            .expect("(config file): expected it written");

        assert_eq!(configured_language(&paths), Some(Language::BrazilianPortuguese));
    }
}
