// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro-agent --check`: what the daemon would make of its configuration, without
//! starting it.
//!
//! It reads the file and opens the key files the way [`crate::daemon::Daemon::start`]
//! does, so what it reports is what a start would refuse or skip. It binds nothing and
//! talks to no running agent, and it never contacts the vault: that needs the account's
//! password, and a server that is down is no fault of the file.

use std::fmt::Write as _;
use std::path::Path;

use chaveiro_core::config::{Config, VaultSource, expand_home};
use chaveiro_core::display_text::without_disguises;
use chaveiro_core::policy::RelockEvent;
use chaveiro_core::timestamp::utc_time_words;
use chaveiro_platform::machine_settings::read_machine_settings;
use chaveiro_ssh::agent::KeyEntry;
use chaveiro_ssh::certificate::{CertificateReading, Validity};

use crate::daemon::{StartError, read_configuration_silently, require_config_file};
use crate::helpers::{InstallWarning, SystemInstallAccess, install_warnings};
use crate::keys::{LoadedKeys, load_file_keys};
use crate::machine_notes::{
    AF_ALG_BACKEND, NoteContext, everything_locks_on_suspend, machine_lines, machine_notes,
};
use crate::unix_now;
use crate::vault::keepass::KeePassAccount;

/// What a start would make of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It would serve everything the file asks for.
    Passed,
    /// It would start, without the keys or the vault the report names.
    Problems,
    /// It would refuse the file, and not start.
    Refused,
}

/// What `--check` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// What to print.
    pub text: String,
    /// What a start would do.
    pub verdict: Verdict,
}

impl Report {
    fn refused(error: &StartError) -> Self {
        Self { text: format!("{error}\n"), verdict: Verdict::Refused }
    }
}

/// How many keys, in words.
fn keys_in_words(count: usize) -> String {
    match count {
        0 => "no keys".to_owned(),
        1 => "1 key".to_owned(),
        count => format!("{count} keys"),
    }
}

/// The configuration a check read and the keys it loaded, for the reports after the verdict:
/// loading them again would ask the devices twice. The defaults for a file with a verdict of
/// its own: one that is missing, or that does not read.
#[derive(Debug, Default)]
pub struct Checked {
    config: Config,
    loaded: LoadedKeys,
}

/// Checks `config_file`. `home` replaces a leading `~` in the key paths. `explicit` is
/// true when the file came from `--config`, which must name a file that exists.
#[must_use]
pub fn check_configuration(
    config_file: &Path,
    home: &Path,
    state_dir: &Path,
    explicit: bool,
) -> (Report, Checked) {
    if explicit && let Err(error) = require_config_file(config_file) {
        return (Report::refused(&error), Checked::default());
    }
    match read_configuration_silently(config_file) {
        // The error names the file, and for a file that does not parse every problem.
        Err(error) => (Report::refused(&error), Checked::default()),
        Ok((_, None)) => {
            let report = Report {
                text: format!(
                    "No configuration at {}: the agent would start with no keys from files. \
                 Create the file, with a [keys.<name>] table per key, to serve some.\n",
                    config_file.display()
                ),
                verdict: Verdict::Passed,
            };
            (report, Checked::default())
        }
        Ok((config, Some(_))) => {
            let loaded = load_file_keys(&config, home, state_dir);
            let checked = Checked { config, loaded };
            (verdict(config_file, home, &checked), checked)
        }
    }
}

/// What a start would make of `checked`, read from `config_file`.
fn verdict(config_file: &Path, home: &Path, checked: &Checked) -> Report {
    let path = config_file.display();
    let Checked { config, loaded } = checked;
    let mut report = if loaded.problems.is_empty() {
        format!(
            "The configuration {path} is valid: {} would be served.\n",
            keys_in_words(loaded.entries.len())
        )
    } else {
        let mut report = format!(
            "The configuration {path} is valid, but {} did not load; {} would be served:\n",
            keys_in_words(loaded.problems.len()),
            keys_in_words(loaded.entries.len()),
        );
        for problem in &loaded.problems {
            let _ = writeln!(report, "  {}  {}", problem.name, problem.message);
        }
        report
    };
    let certificates = certificate_lines(&loaded.entries, unix_now());
    if !certificates.is_empty() {
        // Not part of the verdict: a key whose certificate cannot be offered is served
        // without it, which is what the agent does at any time.
        report.push_str("Certificates:\n");
        for line in certificates {
            let _ = writeln!(report, "  {line}");
        }
    }
    let mut vault_passed = true;
    for vault in &config.vaults {
        // A check reaches no server and asks for no password.
        let untouched = match &vault.source {
            VaultSource::Bitwarden { .. } => "contacted",
            VaultSource::KeePass { path, accept_weak_kdf, .. } => {
                // The header of a database says without a key whether it would open.
                let database = expand_home(path, home);
                match KeePassAccount::describe_file(&database, *accept_weak_kdf) {
                    Ok(description) => {
                        let _ = writeln!(report, "The database {path} is {description}.");
                    }
                    Err(problem) => {
                        vault_passed = false;
                        let _ = writeln!(report, "The database {path} would not open: {problem}");
                    }
                }
                "opened"
            }
        };
        let _ = writeln!(
            report,
            "The vault {} was not {untouched}: its keys are not checked.",
            vault.source.label()
        );
    }
    let verdict = if loaded.problems.is_empty() && vault_passed {
        Verdict::Passed
    } else {
        Verdict::Problems
    };
    Report { text: report, verdict }
}

/// What `--check` adds about where the programs the agent starts live: the lines under
/// `Install:` for a directory or a program that the user's own programs can write, and
/// nothing when there is none. It is not part of the verdict: the agent runs from such an
/// install, and the warning is there to be read. The configuration names the prompter, which
/// may be the user's own program.
#[must_use]
pub fn install_report(checked: &Checked, home: &Path) -> String {
    let programs = crate::daemon::helper_programs(&checked.config, home);
    install_lines(&install_warnings(&SystemInstallAccess, &programs))
}

/// What `--check` says about the memory the agent would keep unlocked secrets in: the
/// backend that would seal them, or why they would only be pinned. Found by a real seal
/// and open, as the agent's start does. Not part of the verdict: the agent runs without a
/// backend, and says so in its status.
#[must_use]
pub fn sealing_report() -> String {
    sealing_line(chaveiro_platform::sealing::detect_memory_sealer().map(|sealer| sealer.backend()))
}

fn sealing_line(detected: Result<&str, String>) -> String {
    match detected {
        Ok(backend) => format!("Memory: unlocked secrets would be sealed under {backend}.\n"),
        Err(reason) => {
            format!("Memory: unlocked secrets would only be pinned, not sealed: {reason}\n")
        }
    }
}

/// The machine settings the protections depend on, read now, as a block after the verdict
/// and not part of it (see [`crate::machine_notes`]). Whether hibernation is noted follows
/// the vault and the key files that were `checked`; a key of the vault is not known before an
/// unlock, so the vault's own `relock_on` decides for it. The credential store is not
/// chosen here: choosing it may move entries into the keyring, and a check changes nothing.
/// Nor is whether a suspend waits for the lock: that is the running agent's inhibitor, which
/// `chaveiro status` reports. The disk is read under `stored_dirs`, the state and cache
/// directories.
#[must_use]
pub fn machine_report(checked: &Checked, stored_dirs: &[&Path]) -> String {
    let Checked { config, loaded } = checked;
    // Every vault has to lock on a suspend for everything to.
    let vault_locks_on_suspend = (!config.vaults.is_empty())
        .then(|| config.vaults.iter().all(|vault| vault.relock_on.contains(&RelockEvent::Suspend)));
    let context = NoteContext {
        everything_locks_on_suspend: everything_locks_on_suspend(
            vault_locks_on_suspend,
            loaded.entries.iter().map(|entry| (entry.kind, &entry.policy.relock_on)),
        ),
        credential_files: None,
        suspend_wait: None,
        // The backend the agent would register, found as `sealing_report` does.
        sealed_in_kernel: chaveiro_platform::sealing::detect_memory_sealer()
            .is_ok_and(|sealer| sealer.backend() == AF_ALG_BACKEND),
    };
    machine_lines(&machine_notes(&read_machine_settings(stored_dirs), &context))
}

/// The `Install:` block for `warnings`, empty for none.
fn install_lines(warnings: &[InstallWarning]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let mut report = "Install:\n".to_owned();
    for warning in warnings {
        let _ = writeln!(report, "  {}  {}", warning.subject, warning.message);
    }
    report
}

/// One line for each key that has a certificate or a certificate file that cannot be used,
/// saying whether the agent would offer it at `now` (Unix time). The key id is the
/// authority's text, so it is cleaned before it reaches a terminal.
fn certificate_lines(entries: &[KeyEntry], now: u64) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            let reading = entry.certificate.as_ref()?.current();
            let what = match reading {
                CertificateReading::Absent => return None,
                CertificateReading::Unusable(reason) => format!("not offered: {reason}"),
                CertificateReading::Found(certificate) => {
                    let shown = format!(
                        "{:?}, serial {}",
                        without_disguises(&certificate.key_id),
                        certificate.serial
                    );
                    match certificate.validity_at(now) {
                        Validity::Valid { until: Some(until) } => {
                            format!("offered until {} ({shown})", utc_time_words(until))
                        }
                        Validity::Valid { until: None } => {
                            format!("offered, with no end date ({shown})")
                        }
                        Validity::NotYetValid { from } => {
                            format!(
                                "not offered: not valid before {} ({shown})",
                                utc_time_words(from)
                            )
                        }
                        Validity::Expired { at } => {
                            format!("not offered: expired {} ({shown})", utc_time_words(at))
                        }
                    }
                }
            };
            Some(format!("{}  {what}", entry.name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::test_support::{ScratchDirectory, copy_key_fixture};

    /// A home directory with the key fixtures named, and a configuration file beside them.
    struct Scratch(ScratchDirectory);

    impl Scratch {
        fn new(label: &str, fixtures: &[&str]) -> Self {
            let directory = ScratchDirectory::created(&format!("agent-check-{label}"));
            for name in fixtures {
                copy_key_fixture(name, directory.path());
            }
            Self(directory)
        }

        fn path(&self) -> &Path {
            self.0.path()
        }

        fn config(&self, text: &str) -> PathBuf {
            let file = self.path().join("config.toml");
            fs::write(&file, text).unwrap();
            file
        }

        fn check(&self, file: &Path, explicit: bool) -> Report {
            check_configuration(file, self.path(), self.path(), explicit).0
        }

        /// What the reports after the verdict on `file` are made from.
        fn checked(&self, file: &Path) -> Checked {
            check_configuration(file, self.path(), self.path(), true).1
        }
    }

    #[test]
    fn the_memory_line_names_the_backend_or_why_secrets_are_only_pinned() {
        assert_eq!(
            sealing_line(Ok("CryptProtectMemory")),
            "Memory: unlocked secrets would be sealed under CryptProtectMemory.\n"
        );
        assert_eq!(
            sealing_line(Err("none on plan9 yet".to_owned())),
            "Memory: unlocked secrets would only be pinned, not sealed: none on plan9 yet\n"
        );
        // This system's own answer is one of the two.
        assert!(sealing_report().starts_with("Memory: unlocked secrets would "));
    }

    #[test]
    fn a_good_configuration_passes_and_counts_its_keys() {
        let scratch = Scratch::new("good", &["id_ed25519", "id_rsa"]);
        let file = scratch
            .config("[keys.work]\npath = \"~/id_ed25519\"\n\n[keys.legacy]\npath = \"~/id_rsa\"\n");

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Passed, "received: {}", report.text);
        assert_eq!(
            report.text,
            format!("The configuration {} is valid: 2 keys would be served.\n", file.display())
        );
    }

    #[test]
    fn a_configuration_that_does_not_parse_fails_with_every_problem_named() {
        let scratch = Scratch::new("invalid", &[]);
        let file = scratch.config(
            "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\nretain = \"soon\"\n",
        );

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Refused, "received: {}", report.text);
        assert!(
            report.text.starts_with(&format!("the configuration {} has problems:", file.display())),
            "received: {}",
            report.text
        );
        assert!(report.text.contains("keys.work.gate"), "received: {}", report.text);
        assert!(report.text.contains("keys.work.retain"), "received: {}", report.text);
    }

    #[test]
    fn a_key_that_does_not_load_fails_the_check_and_the_others_are_counted() {
        let scratch = Scratch::new("partial", &["id_ed25519"]);
        let file = scratch.config(
            "[keys.gone]\npath = \"~/no-such-key\"\n\n[keys.work]\npath = \"~/id_ed25519\"\n",
        );

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Problems, "received: {}", report.text);
        let expected_start = format!(
            "The configuration {} is valid, but 1 key did not load; 1 key would be served:\n",
            file.display()
        );
        assert!(report.text.starts_with(&expected_start), "received: {}", report.text);
        assert!(report.text.contains("\n  gone  "), "received: {}", report.text);
        assert!(!report.text.contains("  work  "), "received: {}", report.text);
    }

    #[test]
    fn a_missing_default_file_passes_but_says_no_keys_would_be_served() {
        let scratch = Scratch::new("absent", &[]);
        let file = scratch.path().join("config.toml");

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Passed, "received: {}", report.text);
        assert!(
            report.text.starts_with(&format!("No configuration at {}", file.display())),
            "received: {}",
            report.text
        );
    }

    #[test]
    fn a_missing_file_named_with_config_fails() {
        let scratch = Scratch::new("typo", &[]);
        let file = scratch.path().join("confg.toml");

        let report = scratch.check(&file, true);

        assert_eq!(report.verdict, Verdict::Refused, "received: {}", report.text);
        assert_eq!(
            report.text,
            format!(
                "(--config {}): expected a file that exists | received: no such file\n",
                file.display()
            )
        );
    }

    #[test]
    fn the_vault_is_named_as_not_contacted() {
        let scratch = Scratch::new("vault", &[]);
        let file = scratch.config("[vault]\nserver = \"https://vault.example.com\"\n");

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Passed, "received: {}", report.text);
        assert!(
            report.text.ends_with(
                "The vault https://vault.example.com was not contacted: its keys are not checked.\n"
            ),
            "received: {}",
            report.text
        );
    }

    #[test]
    fn a_keepass_database_is_described_by_its_header_and_never_opened() {
        let scratch = Scratch::new("keepass-vault", &[]);
        let file = scratch.config("[vault]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../chaveiro-kdbx/tests/fixtures/kdbx4-argon2d-aes.kdbx");
        fs::copy(fixture, scratch.path().join("work.kdbx")).unwrap();

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Passed, "received: {}", report.text);
        assert!(
            report.text.ends_with(
                "The database ~/work.kdbx is KDBX 4.0 with Argon2d with 2 iterations, 2 MiB and \
                 parallelism 2, weaker than recommended.\n\
                 The vault ~/work.kdbx was not opened: its keys are not checked.\n"
            ),
            "received: {}",
            report.text
        );
    }

    #[test]
    fn a_keepass_database_that_would_not_open_fails_the_check() {
        let scratch = Scratch::new("keepass-vault-missing", &[]);
        let file = scratch.config("[vault]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n");

        let missing = scratch.check(&file, false);
        assert_eq!(missing.verdict, Verdict::Problems, "received: {}", missing.text);
        assert!(
            missing.text.contains("The database ~/work.kdbx would not open: (database "),
            "received: {}",
            missing.text
        );

        fs::write(scratch.path().join("work.kdbx"), b"not a database").unwrap();
        let other = scratch.check(&file, false);
        assert_eq!(other.verdict, Verdict::Problems, "received: {}", other.text);
        assert!(other.text.contains("would not open: "), "received: {}", other.text);
    }

    /// The wire encoding of the public half of the key file `name` in the scratch folder.
    fn key_blob(scratch: &Scratch, name: &str) -> Vec<u8> {
        let config = format!("[keys.k]\npath = \"~/{name}\"\n").parse().unwrap();
        load_file_keys(&config, scratch.path(), scratch.path()).entries[0].public.blob.clone()
    }

    #[test]
    fn a_certificate_beside_a_key_is_listed_as_offered_with_its_end() {
        use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};

        let scratch = Scratch::new("cert-offered", &["id_ed25519"]);
        let file = scratch.config("[keys.work]\npath = \"~/id_ed25519\"\n");
        let spec = CertificateSpec {
            key_id: "alice\u{1b}[2Jlaptop".into(),
            serial: 12,
            valid_before: 4_107_542_400,
            ..CertificateSpec::default()
        };
        fs::write(
            scratch.path().join("id_ed25519-cert.pub"),
            certificate_line_for_blob(&key_blob(&scratch, "id_ed25519"), &spec),
        )
        .unwrap();

        let report = scratch.check(&file, false);

        assert_eq!(report.verdict, Verdict::Passed, "received: {}", report.text);
        assert!(
            report.text.contains(
                "Certificates:\n  work  offered until 2100-03-01 00:00:00 UTC (\"alice[2Jlaptop\", serial 12)\n"
            ),
            "(report): expected the certificate with the escape character removed | received: {:?}",
            report.text
        );
    }

    #[test]
    fn a_certificate_that_cannot_be_offered_is_reported_and_does_not_fail_the_check() {
        use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};

        let scratch = Scratch::new("cert-not-offered", &["id_ed25519", "id_rsa", "id_ecdsa_p256"]);
        let file = scratch.config(
            "[keys.expired]\npath = \"~/id_ed25519\"\n\n\
             [keys.future]\npath = \"~/id_rsa\"\n\n\
             [keys.missing]\npath = \"~/id_ecdsa_p256\"\ncertificate = \"~/gone-cert.pub\"\n",
        );
        let expired = CertificateSpec { valid_before: 2_000, ..CertificateSpec::default() };
        let future = CertificateSpec { valid_after: 4_107_542_400, ..CertificateSpec::default() };
        fs::write(
            scratch.path().join("id_ed25519-cert.pub"),
            certificate_line_for_blob(&key_blob(&scratch, "id_ed25519"), &expired),
        )
        .unwrap();
        fs::write(
            scratch.path().join("id_rsa-cert.pub"),
            certificate_line_for_blob(&key_blob(&scratch, "id_rsa"), &future),
        )
        .unwrap();

        let report = scratch.check(&file, false);

        assert_eq!(
            report.verdict,
            Verdict::Passed,
            "(verdict): a bad certificate keeps the key | received: {}",
            report.text
        );
        for expected in [
            "  expired  not offered: expired 1970-01-01 00:33:20 UTC (\"alice@example.com\", serial 7)\n",
            "  future  not offered: not valid before 2100-03-01 00:00:00 UTC (\"alice@example.com\", serial 7)\n",
            "  missing  not offered: (certificate file ",
        ] {
            assert!(
                report.text.contains(expected),
                "(report): expected {expected:?} | received: {:?}",
                report.text
            );
        }
        assert!(
            report.text.starts_with(&format!(
                "The configuration {} is valid: 3 keys would be served.\n",
                file.display()
            )),
            "(report): expected the keys counted as before | received: {:?}",
            report.text
        );
    }

    #[test]
    fn a_configuration_without_certificates_says_nothing_about_them() {
        let scratch = Scratch::new("cert-none", &["id_ed25519"]);
        let file = scratch.config("[keys.work]\npath = \"~/id_ed25519\"\n");

        let report = scratch.check(&file, false);

        assert!(!report.text.contains("Certificates"), "received: {}", report.text);
    }

    #[test]
    fn an_install_nobody_can_write_adds_nothing_and_a_writable_one_is_listed() {
        assert_eq!(install_lines(&[]), "");
        let lines = install_lines(&[
            InstallWarning {
                explanation: chaveiro_proto::Explanation::verbatim("unused"),
                subject: "install directory".to_owned(),
                message: "/opt/chaveiro can be written by your programs".to_owned(),
            },
            InstallWarning {
                explanation: chaveiro_proto::Explanation::verbatim("unused"),
                subject: "chaveiro-gui".to_owned(),
                message: "/opt/chaveiro/chaveiro-gui can be written by your programs".to_owned(),
            },
        ]);
        assert_eq!(
            lines,
            "Install:\n  install directory  /opt/chaveiro can be written by your programs\n  \
             chaveiro-gui  /opt/chaveiro/chaveiro-gui can be written by your programs\n"
        );
    }

    #[test]
    fn the_install_of_a_prompter_the_configuration_names_is_checked() {
        let scratch = Scratch::new("install", &[]);
        // A prompter in a directory this process can write: the scratch directory.
        let prompter = scratch.path().join("my-prompter");
        fs::write(&prompter, b"program").unwrap();
        let file = scratch.config(&format!(
            "[agent]\nprompter = \"{}\"\n",
            prompter.display().to_string().replace('\\', "/")
        ));

        let report = install_report(&scratch.checked(&file), scratch.path());

        assert!(
            report.starts_with("Install:\n  install directory  "),
            "(prompter in a writable directory): expected the install warning | received: {report}"
        );
        assert!(
            report.contains("so one of them can replace my-prompter;"),
            "(prompter in a writable directory): expected its name among the replaceable programs | {report}"
        );
        // The verdict about the configuration itself is not touched by the install.
        assert_eq!(scratch.check(&file, true).verdict, Verdict::Passed);
    }

    /// The block reads this machine, so its rows vary; what holds everywhere is that it is
    /// a block of notes, and that hibernation follows `relock_on`.
    #[test]
    fn the_machine_notes_name_hibernation_only_while_the_vault_stays_open_through_a_suspend() {
        let scratch = Scratch::new("machine", &[]);
        let state_dir = scratch.path().join("state");
        let stays_open =
            scratch.config("[vault]\nserver = \"https://vault.example.com\"\nrelock_on = []\n");
        let report = machine_report(&scratch.checked(&stays_open), &[&state_dir]);
        if cfg!(any(target_os = "linux", windows, target_os = "macos")) {
            assert!(
                report.starts_with("Machine (notes, not part of the check):\n  disk-encryption  "),
                "(machine block): expected the heading and the disk first | received: {report}"
            );
        }
        if cfg!(windows) {
            assert!(
                report.contains("\n  hibernation  "),
                "(vault that stays open through a suspend): expected hibernation noted | {report}"
            );
            let locks = scratch.config(
                "[vault]\nserver = \"https://vault.example.com\"\nrelock_on = [\"suspend\"]\n",
            );
            let report = machine_report(&scratch.checked(&locks), &[&state_dir]);
            assert!(
                !report.contains("hibernation"),
                "(vault that locks on suspend): expected no hibernation note | {report}"
            );
        }
        assert!(!report.contains("credential-store"), "(check): expected no store chosen");
    }

    #[test]
    fn counts_are_worded_for_zero_one_and_many() {
        assert_eq!(keys_in_words(0), "no keys");
        assert_eq!(keys_in_words(1), "1 key");
        assert_eq!(keys_in_words(3), "3 keys");
    }
}
