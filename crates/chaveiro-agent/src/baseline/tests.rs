// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chaveiro_core::config::{Config, UpdateChannel, UpdateInstall};
use chaveiro_core::policy::{Gate, KeyPolicy};
use chaveiro_core::policy_change::policy_changes;
use chaveiro_platform::display::DisplayEnvironment;
use chaveiro_proto::{ErrorCode, ProblemKind, Request, Response, SshKeyPolicy};
use chaveiro_ssh::key::FileKeySource;

use super::*;
use crate::daemon::tests::{Sandbox, VAULT_SECTION};
use crate::daemon::{Daemon, Replacements};
use crate::helpers::tests::CollectedAudit;
use crate::keys::load_file_keys;
use crate::test_support::{
    DialogAnswer, PASSPHRASE, ScratchDirectory, ScriptedDialog, ask, copy_key_fixture, gate_of,
    scripted_prompter, start, start_with_account, stop, wait_until,
};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};

// ---------------------------------------------------------------------------------------
// The baseline on its own, over a file kept in memory.
// ---------------------------------------------------------------------------------------

/// The baseline file, kept in memory: what a test reads back is what the baseline wrote.
#[derive(Default)]
struct MemoryBaselineFile {
    text: Mutex<Option<String>>,
    writes: AtomicUsize,
}

impl MemoryBaselineFile {
    fn holding(text: &str) -> Arc<Self> {
        let file = Self::default();
        *file.text.lock().unwrap() = Some(text.to_owned());
        Arc::new(file)
    }

    fn text(&self) -> Option<String> {
        self.text.lock().unwrap().clone()
    }
}

impl BaselineFile for Arc<MemoryBaselineFile> {
    fn read(&self) -> io::Result<Option<String>> {
        Ok(self.text())
    }

    fn replace(&self, text: &str) -> io::Result<()> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        *self.text.lock().unwrap() = Some(text.to_owned());
        Ok(())
    }
}

/// A key file directory: the encrypted fixture key, readable by its owner only.
fn key_directory(label: &str) -> ScratchDirectory {
    let directory = ScratchDirectory::created(label);
    copy_key_fixture("id_ed25519", directory.path());
    directory
}

fn config_of(text: &str) -> Config {
    text.parse().unwrap_or_else(|errors| panic!("(test configuration {text:?}): {errors}"))
}

fn work_key(gate: &str) -> String {
    format!("[keys.work]\npath = \"~/id_ed25519\"\ngate = \"{gate}\"\n")
}

fn entries_of(directory: &ScratchDirectory, config: &Config) -> Vec<KeyEntry> {
    let loaded = load_file_keys(config, directory.path(), directory.path());
    assert!(loaded.problems.is_empty(), "(test keys): expected none | received: {loaded:?}");
    loaded.entries
}

fn mac_key(id: &str, byte: u8) -> MacKey {
    MacKey { id: id.to_owned(), account: None, bytes: Zeroizing::new([byte; 32]) }
}

fn baseline_over(
    file: &Arc<MemoryBaselineFile>,
    audit: &Arc<CollectedAudit>,
    config: &Config,
    can_authenticate: bool,
) -> ConfigBaseline {
    ConfigBaseline::start(
        Box::new(Arc::clone(file)),
        Arc::clone(audit) as Arc<dyn AuditSink>,
        config,
        can_authenticate,
    )
}

/// A baseline that recorded `config_text` with the key `work` under `signer`, as the file
/// the next start finds.
fn recorded(
    directory: &ScratchDirectory,
    config_text: &str,
    signer: MacKey,
) -> Arc<MemoryBaselineFile> {
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let config = config_of(config_text);
    let baseline = baseline_over(&file, &audit, &config, true);
    baseline.begin(&config, &entries_of(directory, &config), false, BTreeSet::new(), None);
    assert_eq!(baseline.offer(signer), Offer::Recorded, "(recording): expected the key to sign");
    file
}

/// #208: a record of one `[vault]` serializes as it did before a file could name several
/// vaults, so the MAC of a baseline written then holds; one of several vaults keeps each by
/// name, and reads back as written.
#[test]
fn a_baseline_keeps_each_vault_by_name_and_one_vault_as_it_did() {
    let single = config_of("[vault]\nserver = \"https://v\"\ncli_gate = \"master\"\n");
    let text = serde_json::to_string(&Approved::of(&single, &[])).unwrap();
    assert!(
        text.contains(r#""vault":{"cli_gate":"master""#) && !text.contains("vaults"),
        "(one [vault]): expected the record of before | received: {text}"
    );

    let several = config_of(
        "[vaults.default]\nserver = \"https://v\"\n\
         [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\ncli_gate = \"none\"\n",
    );
    let approved = Approved::of(&several, &[]);
    let read: Approved = serde_json::from_str(&serde_json::to_string(&approved).unwrap()).unwrap();
    assert_eq!(read, approved, "(several vaults): expected the record read back as written");
    let settings = read.settings().unwrap();
    assert_eq!(settings.vaults.keys().map(String::as_str).collect::<Vec<_>>(), ["default", "work"]);
    assert_eq!(settings.vaults["work"].cli_gate, Gate::None);
}

/// #208: a vault the baseline does not know loosens it, whatever its settings; dropping
/// one does not.
#[test]
fn a_vault_the_baseline_does_not_know_loosens_it() {
    let approved = Approved::of(&config_of("[vault]\nserver = \"https://v\"\n"), &[]);
    let added = config_of(
        "[vaults.default]\nserver = \"https://v\"\n\
         [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\ncli_gate = \"master\"\n",
    );
    assert!(approved.is_loosened_by(&added, &[]), "(a vault added): expected a loosening");
    let renamed = config_of("[vaults.default]\nserver = \"https://v\"\n");
    assert!(
        !approved.is_loosened_by(&renamed, &[]),
        "([vault] as [vaults.default]): expected none"
    );
    let both = Approved::of(&added, &[]);
    assert!(!both.is_loosened_by(&renamed, &[]), "(a vault dropped): expected no loosening");
}

/// #208: a baseline of a file without a vault knows no vault, so a `[vault]` or a
/// `[vaults.default]` added to it is a vault added, as a reload counts it. Recording the
/// defaults as the vault called `default` made it one the baseline knew.
#[test]
fn a_baseline_of_keys_alone_counts_a_default_vault_added_to_the_file() {
    let directory = key_directory("baseline-keys-alone");
    let keys = config_of(&work_key("confirm"));
    let approved = Approved::of(&keys, &entries_of(&directory, &keys));
    for added in ["[vault]\nserver = \"https://v\"\n", "[vaults.default]\nserver = \"https://v\"\n"]
    {
        let config = config_of(&format!("{}{added}", work_key("confirm")));
        assert!(
            approved.is_loosened_by(&config, &entries_of(&directory, &config)),
            "({added:?} added to keys alone): expected a loosening"
        );
    }
    let text = serde_json::to_string(&approved).unwrap();
    assert!(!text.contains("\"vault\""), "(keys alone): expected no vault | received: {text}");
    let read: Approved = serde_json::from_str(&text).unwrap();
    assert_eq!(read, approved, "(keys alone): expected the record read back as written");
}

/// #208: the baseline records what each vault reads, so a name it knows pointed at another
/// database is a vault it does not know. A record from before the source was recorded
/// serializes as it did, so its MAC holds, and matches any source.
#[test]
fn a_known_vault_name_pointed_at_another_source_loosens_the_baseline() {
    let work = |path: &str| {
        config_of(&format!(
            "[vaults.default]\nserver = \"https://v\"\n\
             [vaults.work]\nkind = \"keepass\"\npath = \"{path}\"\ncli_gate = \"master\"\n"
        ))
    };
    let approved = Approved::of(&work("~/work.kdbx"), &[]);
    let text = serde_json::to_string(&approved).unwrap();
    assert!(
        text.contains(r#""source":"keepass ~/work.kdbx""#),
        "(record): expected the source of work | received: {text}"
    );
    assert!(!approved.is_loosened_by(&work("~/work.kdbx"), &[]), "(same source): expected none");
    assert!(
        approved.is_loosened_by(&work("~/other.kdbx"), &[]),
        "(work on another database): expected a loosening"
    );

    let before_sources = r#"{"cli_gate":"master","lock_after":"15m","relock_on":[],"clipboard_clear":"30s","quick_unlock_max_age":"14d","quick_unlock_after_restart":false}"#;
    let vault: ApprovedVault = serde_json::from_str(before_sources).unwrap();
    assert_eq!(vault.source, None, "(record without a source): expected none");
    assert_eq!(
        serde_json::to_string(&vault).unwrap(),
        before_sources,
        "(record without a source): expected the same serialization"
    );
}

/// #301: a source is approved when the baseline names the vault with it; the dialogs say
/// what it reads now and, for a known vault, what the baseline names.
#[test]
fn a_source_is_unapproved_unless_the_baseline_names_the_vault_with_it() {
    let approved_text = "[vaults.default]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n\
                         [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n";
    let approved = config_of(approved_text);
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let baseline = baseline_over(&file, &audit, &approved, true);
    baseline.adopt(&approved, &[]);
    let source_of = |text: &str, name: &str| config_of(text).vault(name).unwrap().source.clone();

    assert_eq!(baseline.unapproved_source("default", &source_of(approved_text, "default")), None);
    assert_eq!(baseline.unapproved_source("work", &source_of(approved_text, "work")), None);
    assert_eq!(
        baseline.unapproved_source(
            "default",
            &source_of(
                "[vault]\nserver = \"https://evil\"\nemail = \"ana@example.com\"\n",
                "default"
            )
        ),
        Some(proto::UnapprovedVaultSource {
            source: "evil (ana@example.com)".into(),
            approved: Some("v (ana@example.com)".into()),
            identity: "bitwarden https://evil ana@example.com".into(),
            audit_words: Some(("evil (ana@example.com)".into(), "v (ana@example.com)".into())),
            unverified: false
        }),
        "(changed server): expected both"
    );
    assert_eq!(
        baseline.unapproved_source(
            "work",
            &source_of("[vaults.work]\nkind = \"keepass\"\npath = \"~/other.kdbx\"\n", "work")
        ),
        Some(proto::UnapprovedVaultSource {
            source: "~/other.kdbx".into(),
            approved: Some("~/work.kdbx".into()),
            identity: "keepass ~/other.kdbx".into(),
            audit_words: Some(("~/other.kdbx".into(), "~/work.kdbx".into())),
            unverified: false
        }),
        "(changed path): expected both"
    );
    assert_eq!(
        baseline.unapproved_source(
            "extra",
            &source_of("[vaults.extra]\nserver = \"https://v\"\n", "extra")
        ),
        Some(proto::UnapprovedVaultSource {
            source: "v".into(),
            approved: None,
            identity: "bitwarden https://v ".into(),
            audit_words: None,
            unverified: false
        }),
        "(a vault the baseline does not name): expected it new"
    );
}

/// Review of #339, P1-a: a source whose cut words read as the approved one's are cut is
/// shown whole on both lines, whatever the cut rules keep.
#[test]
fn a_source_that_reads_as_the_approved_one_when_cut_is_shown_whole() {
    let account = |email: &str| {
        format!("[vault]\nserver = \"https://vault.example.com\"\nemail = \"{email}\"\n")
    };
    let (ours, theirs) = (
        format!("ana.{}x{}@example.com", "a".repeat(20), "b".repeat(20)),
        format!("ana.{}y{}@example.com", "a".repeat(20), "b".repeat(20)),
    );
    let approved = config_of(&account(&ours));
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let baseline = baseline_over(&file, &audit, &approved, true);
    baseline.adopt(&approved, &[]);
    let changed = config_of(&account(&theirs));
    let source = &changed.vault("default").unwrap().source;
    assert_eq!(
        source.words(Fit::Cut),
        approved.vault("default").unwrap().source.words(Fit::Cut),
        "(setup): expected both to read alike when cut"
    );
    let notice = baseline.unapproved_source("default", source).expect("(changed account)");
    assert_eq!(notice.source, format!("vault.example.com ({theirs})"));
    assert_eq!(notice.approved.as_deref(), Some(format!("vault.example.com ({ours})").as_str()));
    assert_eq!(
        notice.audit_words,
        Some((notice.source.clone(), notice.approved.clone().unwrap_or_default())),
        "(audit words): expected whole"
    );
}

/// Second review of #339, P2-b: for pairs of different identities, of every kind of
/// difference the words may hide or make look alike, the two lines a warning shows never
/// read alike.
#[test]
fn two_different_sources_never_read_alike() {
    let long_email =
        |middle: char| format!("ana.{}{middle}{}@example.com", "a".repeat(20), "b".repeat(20));
    let long_host = |middle: char| {
        format!(
            "https://vault.example.com.{}{middle}{}.attacker.net",
            "a".repeat(30),
            "b".repeat(30)
        )
    };
    let pairs = [
        ("keepass ~/vault.kdbx".to_owned(), "keepass ~/vault\u{200b}.kdbx".to_owned()),
        ("keepass ~/vault.kdbx".to_owned(), "keepass ~/v\u{430}ult.kdbx".to_owned()),
        ("keepass ~/vault.kdbx".to_owned(), "keepass ~/vault.kdbx\u{202e}".to_owned()),
        ("keepass ~/\\u{200b}.kdbx".to_owned(), "keepass ~/\u{200b}.kdbx".to_owned()),
        ("keepass C:\\a\\v.kdbx".to_owned(), "keepass C:/a/v.kdbx".to_owned()),
        (
            "bitwarden https://vault.example.com ana@example.com".to_owned(),
            "bitwarden https://vault.example.com ana\u{200b}@example.com".to_owned(),
        ),
        (
            "bitwarden https://vault.example.com ana@example.com".to_owned(),
            "bitwarden https://vault.example.com \u{430}na@example.com".to_owned(),
        ),
        (
            "bitwarden https://vault.example.com/moc ana@x".to_owned(),
            "bitwarden https://vault.example.com/\u{202e}moc ana@x".to_owned(),
        ),
        (
            "bitwarden https://vault.example.com ana@x".to_owned(),
            "bitwarden https://vault.example.com:443 ana@x".to_owned(),
        ),
        (
            "bitwarden https://vault.example.com ana@x".to_owned(),
            "bitwarden https://Vault.example.com/ ana@x".to_owned(),
        ),
        (
            "bitwarden https://b\u{fc}cher.example ana@x".to_owned(),
            "bitwarden https://xn--bcher-kva.example ana@x".to_owned(),
        ),
        (
            "bitwarden https://vault.example.com.co.uk ana@x".to_owned(),
            "bitwarden https://vault.example.com.co.uk. ana@x".to_owned(),
        ),
        (
            format!("bitwarden https://vault.example.com {}", long_email('x')),
            format!("bitwarden https://vault.example.com {}", long_email('y')),
        ),
        (
            format!("bitwarden {} ana@x", long_host('x')),
            format!("bitwarden {} ana@x", long_host('y')),
        ),
        ("keepass https://v (ana@x)".to_owned(), "bitwarden https://v ana@x".to_owned()),
    ];
    for (first, second) in &pairs {
        let (shown_first, shown_second) = source_words::shown_apart(
            (first, |fit| source_words(first, fit)),
            (second, |fit| source_words(second, fit)),
        );
        assert!(
            !source_words::might_read_alike(&shown_first, &shown_second),
            "({first:?} / {second:?}): expected two lines that read apart | received: \
             {shown_first:?} / {shown_second:?}"
        );
    }
}

/// Second review of #339, P2-b: a path or an email apart only in a hidden character or a
/// look-alike letter reads alike even whole, so the warning spells both out.
#[test]
fn a_source_apart_only_in_a_hidden_or_look_alike_character_is_spelled_out() {
    let account = |email: &str| {
        format!("[vault]\nserver = \"https://vault.example.com\"\nemail = \"{email}\"\n")
    };
    let database =
        |path: &str| format!("[vaults.default]\nkind = \"keepass\"\npath = \"{path}\"\n");
    let cases = [
        (database("~/vault.kdbx"), database("~/vault\u{200b}.kdbx"), "~/vault\\u{200b}.kdbx"),
        (database("~/vault.kdbx"), database("~/v\u{430}ult.kdbx"), "~/v\\u{430}ult.kdbx"),
        (
            account("ana@example.com"),
            account("ana\u{200b}@example.com"),
            "https://vault.example.com (ana\\u{200b}@example.com)",
        ),
        (
            account("ana@example.com"),
            account("\u{430}na@example.com"),
            "https://vault.example.com (\\u{430}na@example.com)",
        ),
    ];
    for (approved_text, changed_text, spelled) in cases {
        let approved = config_of(&approved_text);
        let file = Arc::new(MemoryBaselineFile::default());
        let audit = Arc::new(CollectedAudit::default());
        let baseline = baseline_over(&file, &audit, &approved, true);
        baseline.adopt(&approved, &[]);
        let changed = config_of(&changed_text);
        let source = &changed.vault("default").unwrap().source;
        let notice = baseline.unapproved_source("default", source).expect("(changed source)");
        assert_eq!(notice.source, spelled, "(changed {changed_text:?}): reads now");
        assert_ne!(
            Some(&notice.source),
            notice.approved.as_ref(),
            "(changed {changed_text:?}): expected the lines apart"
        );
        let (reads, names) = notice.audit_words.clone().expect("(audit words)");
        assert_ne!(reads, names, "(changed {changed_text:?}): expected the audit words apart");
    }
}

/// #301: what the file says at a start without a baseline is recorded at the first unlock,
/// but nobody approved its sources in this run; a reload does. A baseline whose MAC fails
/// vouches for none.
#[test]
fn a_source_counts_as_approved_only_once_someone_approved_it() {
    let text = "[vault]\nserver = \"https://v\"\n";
    let config = config_of(text);
    let source = config.vault("default").unwrap().source.clone();
    let new = Some(proto::UnapprovedVaultSource {
        source: "v".into(),
        approved: None,
        identity: "bitwarden https://v ".into(),
        audit_words: None,
        unverified: false,
    });

    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let first_run = baseline_over(&file, &audit, &config, true);
    assert_eq!(first_run.unapproved_source("default", &source), new, "(no baseline)");
    first_run.begin(&config, &[], true, BTreeSet::new(), None);
    assert_eq!(first_run.offer(mac_key("vault:https://v", 3)), Offer::Recorded);
    assert_eq!(first_run.unapproved_source("default", &source), new, "(recorded in this run)");
    first_run.adopt(&config, &[]);
    assert_eq!(first_run.unapproved_source("default", &source), None, "(after a reload)");

    let next = baseline_over(&file, &audit, &config, true);
    let checking = Some(("default".to_owned(), "vault:https://v".to_owned()));
    next.begin(&config, &[], true, ["vault:https://v".to_owned()].into(), checking);
    assert!(next.unlock_checks_the_floor("default", &source), "(the next start's unlock)");
    assert_eq!(next.offer(mac_key("vault:https://v", 9)), Offer::Tampered);
    assert_eq!(next.unapproved_source("default", &source), new, "(failed MAC): expected unvouched");
    assert!(!next.unlock_checks_the_floor("default", &source), "(failed MAC): nothing to check");
}

/// #301: with no baseline, a device with no trace of an earlier run is a first run and
/// does not warn; one with a trace does, as the baseline went missing. A baseline that is
/// there gets no such excuse.
#[test]
fn only_a_device_used_before_warns_when_the_baseline_is_missing() {
    let config = config_of("[vault]\nserver = \"https://v\"\n");
    let source = config.vault("default").unwrap().source.clone();
    let new = Some(proto::UnapprovedVaultSource {
        source: "v".into(),
        approved: None,
        identity: "bitwarden https://v ".into(),
        audit_words: None,
        unverified: false,
    });
    let audit = Arc::new(CollectedAudit::default());

    let fresh = baseline_over(&Arc::new(MemoryBaselineFile::default()), &audit, &config, true);
    fresh.begin(&config, &[], false, BTreeSet::new(), None);
    assert!(fresh.is_first_run(), "(no baseline, no trace): expected a first run");
    assert_eq!(fresh.unapproved_source("default", &source), None, "(first run)");

    let file = Arc::new(MemoryBaselineFile::default());
    let used = baseline_over(&file, &audit, &config, true);
    used.begin(&config, &[], true, BTreeSet::new(), None);
    assert!(!used.is_first_run(), "(no baseline, a trace): expected no first run");
    assert_eq!(used.unapproved_source("default", &source), new, "(baseline gone missing)");
    used.adopt(&config, &[]);
    assert_eq!(used.offer(mac_key("vault:https://v", 3)), Offer::Recorded);

    // The next start has a baseline: no first run, trace or not.
    let other = config_of("[vault]\nserver = \"https://evil\"\n");
    let next = baseline_over(&file, &audit, &other, true);
    next.begin(&other, &[], false, BTreeSet::new(), None);
    assert!(!next.is_first_run(), "(a baseline): expected no first run");
    let evil = other.vault("default").unwrap().source.clone();
    assert!(
        next.unapproved_source("default", &evil).is_some(),
        "(a baseline naming another server): expected a warning"
    );
}

/// A device used before whose baseline is not there takes no prompter from the file, and the
/// baseline its next unlock records names none either: the start after that would trust it.
/// A file that names nothing to check a baseline with gets no exception, or removing the
/// vault and the passphrases from it would be the way to get its own program to ask.
#[test]
fn without_a_baseline_only_a_first_run_takes_the_prompter_of_the_file() {
    const BUNDLED: &str = "the dialog in use is the bundled chaveiro-prompt";
    let config = config_of("[agent]\nprompter = \"~/dialog\"\n");
    let audit = Arc::new(CollectedAudit::default());
    let key = || mac_key("vault:https://v", 3);
    let start = |can_authenticate, used_before| {
        let file = Arc::new(MemoryBaselineFile::default());
        let baseline = baseline_over(&file, &audit, &config, can_authenticate);
        baseline.begin(&config, &[], used_before, BTreeSet::new(), None);
        let says_bundled = baseline.report().detail.contains(BUNDLED);
        (baseline.prompter_trusted(), says_bundled, file, baseline)
    };
    let mut received = Vec::new();
    for (can_authenticate, used_before) in
        [(true, false), (true, true), (false, false), (false, true)]
    {
        let (trusted, says_bundled, file, baseline) = start(can_authenticate, used_before);
        // The unlock that records the baseline, and the start after it.
        let trusted_next = can_authenticate.then(|| {
            assert_eq!(baseline.offer(key()), Offer::Recorded, "(first unlock)");
            let detail = baseline.report().detail;
            assert_eq!(
                detail.contains(BUNDLED) && detail.contains("`chaveiro reload` asks about"),
                used_before,
                "(status after the first unlock, used before: {used_before}): received: {detail}"
            );
            let next = baseline_over(&file, &audit, &config, true);
            assert_eq!(next.offer(key()), Offer::Verified, "(next start)");
            next.prompter_trusted()
        });
        received.push((can_authenticate, used_before, trusted, says_bundled, trusted_next));
    }
    assert_eq!(
        received,
        [
            (true, false, true, false, Some(true)),
            (true, true, false, true, Some(false)),
            (false, false, true, false, None),
            (false, true, false, true, None),
        ],
        "(can authenticate, used before | prompter trusted, said to be bundled, trusted next)"
    );
}

#[test]
fn a_source_reads_as_its_server_and_account_or_its_database() {
    assert_eq!(
        source_words("bitwarden https://v ana@example.com", Fit::Cut),
        "v (ana@example.com)"
    );
    assert_eq!(source_words("bitwarden https://v ", Fit::Cut), "v");
    assert_eq!(source_words("keepass ~/my vault.kdbx", Fit::Cut), "~/my vault.kdbx");
    assert_eq!(
        source_words("other thing", Fit::Cut),
        "other thing",
        "(unknown kind): expected as it is"
    );
}

/// #323: a baseline's words for a source are the configuration's, so the dialog's
/// "Approved" line and its "Reads now" line are shown the same way.
#[test]
fn a_recorded_source_reads_as_the_configured_one_does() {
    let config = config_of(
        "[vault]\nserver = \"https://V\u{430}ult.Example.com:443/\"\nemail = \"ana@example.com\"\n",
    );
    let source = &config.vault("default").unwrap().source;
    assert_eq!(source_words(&source.identity(), Fit::Cut), source.words(Fit::Cut));
    assert_eq!(source.words(Fit::Cut), "xn--vult-53d.example.com (ana@example.com)");
    let long = format!("/home/ana/{}/vault.kdbx", "folder/".repeat(20));
    assert_eq!(
        source_words(&format!("keepass {long}"), Fit::Cut),
        source_words::database_words(&long, Fit::Cut)
    );
}

#[test]
fn what_one_run_records_the_next_start_verifies_with_the_same_key() {
    let directory = key_directory("baseline-roundtrip");
    let config_text = work_key("confirm");
    let file = recorded(&directory, &config_text, mac_key("key-file:SHA256:work", 7));
    let audit = Arc::new(CollectedAudit::default());

    let next = baseline_over(&file, &audit, &config_of(&config_text), true);
    let waiting = next.report();
    assert!(!waiting.verified, "(before any unlock): expected unverified | received: {waiting:?}");
    assert!(
        waiting.detail.contains("waiting for the first unlock of the key file SHA256:work"),
        "(before any unlock): expected what it waits for | received: {}",
        waiting.detail
    );
    assert_eq!(next.offer(mac_key("key-file:SHA256:work", 7)), Offer::Verified);
    let verified = next.report();
    assert!(verified.verified, "(after the unlock): expected verified | received: {verified:?}");
    assert_eq!(audit.events(), Vec::new(), "(audit): expected nothing for a baseline that matches");
}

#[test]
fn an_older_baseline_put_back_authenticates_and_the_status_does_not_call_it_the_newest() {
    let directory = key_directory("baseline-replay");
    let key = || mac_key("key-file:SHA256:work", 7);
    // A baseline from when the key asked for nothing, kept by a program of the user's.
    let old = recorded(&directory, &work_key("none"), key());
    let old_text = old.text().unwrap();
    // The user tightened the key since; the program puts the old baseline back, with the
    // old file, and restarts the agent.
    let restored = MemoryBaselineFile::holding(&old_text);
    let baseline = baseline_over(
        &restored,
        &Arc::new(CollectedAudit::default()),
        &config_of(&work_key("none")),
        true,
    );

    assert_eq!(baseline.offer(key()), Offer::Verified, "(replayed baseline): known to verify");

    let report = baseline.report();
    assert!(
        report.detail.contains("the last baseline this device kept"),
        "(status): expected the claim limited to what the device kept | received: {}",
        report.detail
    );
}

#[test]
fn a_new_vault_key_under_the_same_id_seals_the_baseline_again() {
    let directory = key_directory("baseline-rekeyed-vault");
    let config_text = work_key("confirm");
    let vault = "vault:~/work.kdbx";
    let file = Arc::new(MemoryBaselineFile::default());
    let config = config_of(&config_text);
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);
    baseline.begin(&config, &entries_of(&directory, &config), false, BTreeSet::new(), None);
    assert_eq!(baseline.offer(mac_key(vault, 7)), Offer::Recorded, "(old master key)");

    // The master key changed: the same vault derives another key.
    assert_eq!(baseline.offer(mac_key(vault, 8)), Offer::Recorded, "(new master key)");

    let audit = Arc::new(CollectedAudit::default());
    let next = baseline_over(&file, &audit, &config, true);
    assert_eq!(next.offer(mac_key(vault, 8)), Offer::Verified, "(restart, new key)");
    assert!(
        audit.events().is_empty(),
        "(audit): expected no refusal | received: {:?}",
        audit.events()
    );
}

/// Regression: declining a looser file made the baseline count as not trusted, so a master key
/// change in the same run left it sealed by the old key, and the next start called it altered.
#[test]
fn a_new_vault_key_after_a_declined_file_seals_the_baseline_again() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");
    next.refused("the file loosens work".to_owned());

    assert_eq!(
        next.offer(account_key("ana@example.com", 8)),
        Offer::Recorded,
        "(new master key after a declined file)"
    );

    let later = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(
        later.offer(account_key("ana@example.com", 8)),
        Offer::Verified,
        "(restart, new key): expected the baseline sealed by it"
    );
}

/// The key `byte` makes for the vault called `default`, as the account `email` on the
/// server of [`DEFAULT_KEY_ID`] derives it: the id is the server alone, whoever the account.
fn account_key(email: &str, byte: u8) -> MacKey {
    mac_key(DEFAULT_KEY_ID, byte).with_account(Some(format!("bitwarden https://v {email}")))
}

const ANA_VAULT: &str = "[vaults.default]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n";

/// #375: the id of a vault's key names the server and not the account, so a key under the
/// same id may come from another account of that server. Only an account the baseline
/// names, or the user approved, takes the baseline over.
#[test]
fn a_new_key_from_an_account_nobody_approved_does_not_seal_the_baseline_again() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");
    let sealed_by_ana = file.text();

    // The email changed in the file and the vault logged in as another account of the
    // same server: its key lands under the same id.
    assert_eq!(
        next.offer(account_key("mallory@example.com", 9)),
        Offer::Nothing,
        "(another account, same id): expected the baseline left as it is"
    );
    assert_eq!(file.text(), sealed_by_ana, "(baseline file): expected it unchanged");
    let later = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(
        later.offer(account_key("ana@example.com", 7)),
        Offer::Verified,
        "(next start): expected the baseline still sealed by the account it names"
    );
    // The key stays out of what later writes sign with, too.
    assert!(next.is_the_verifying_key(&[7; 32]), "(verifier): expected the key that verified");
    next.adopt(&config_of(ANA_VAULT), &[]);
    let after_reload = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(
        after_reload.offer(account_key("ana@example.com", 7)),
        Offer::Verified,
        "(after a write): expected it sealed by the account the baseline names"
    );
}

#[test]
fn a_new_key_from_the_account_the_baseline_names_seals_it_again() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");

    // A master key change of the same account.
    assert_eq!(next.offer(account_key("ana@example.com", 8)), Offer::Recorded, "(rekey)");
    let later = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(later.offer(account_key("ana@example.com", 8)), Offer::Verified, "(next start)");
}

#[test]
fn a_new_key_from_an_account_the_user_approved_seals_the_baseline_again() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let changed = ANA_VAULT.replace("ana@", "ana.new@");
    let next = next_start_checking_the_default_vault(&file, &changed);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");
    let source = config_of(&changed).vault("default").unwrap().source.clone();

    assert_eq!(next.offer(account_key("ana.new@example.com", 9)), Offer::Nothing, "(unapproved)");
    // The dialog that warned about the changed email was approved.
    next.approve_source("default", &source.identity());
    assert_eq!(next.offer(account_key("ana.new@example.com", 9)), Offer::Recorded, "(approved)");
    let later = next_start_checking_the_default_vault(&file, &changed);
    assert_eq!(later.offer(account_key("ana.new@example.com", 9)), Offer::Verified, "(next start)");
}

/// Review of #378: a foreign key is dropped whatever the standing, or it would sign the
/// next write: here a reload the user approved after the file was refused.
#[test]
fn a_foreign_key_is_never_held_to_sign_a_later_write() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");
    next.refused("the file loosens work".to_owned());

    assert_eq!(next.offer(account_key("mallory@example.com", 9)), Offer::Nothing, "(refused)");
    next.adopt(&config_of(ANA_VAULT), &[]);
    let later = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(
        later.offer(account_key("ana@example.com", 7)),
        Offer::Verified,
        "(after the approved reload): expected the baseline sealed by the account it names"
    );
}

/// Review of #378: a master key change of an account nothing in this run names (a device
/// with no baseline before, nothing approved) is still a rekey of the same account.
#[test]
fn a_master_key_change_of_the_account_the_held_key_came_from_seals_it_again() {
    let config = config_of(ANA_VAULT);
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    // A device used before whose baseline went missing: not a first run, nothing approved.
    let baseline = baseline_over(&file, &audit, &config, true);
    baseline.begin(&config, &[], true, BTreeSet::new(), None);
    assert_eq!(baseline.offer(account_key("ana@example.com", 7)), Offer::Recorded, "(first key)");

    assert_eq!(
        baseline.offer(account_key("mallory@example.com", 9)),
        Offer::Nothing,
        "(another account): expected it dropped"
    );
    assert_eq!(
        baseline.offer(account_key("ana@example.com", 8)),
        Offer::Recorded,
        "(same account, new master key)"
    );
    let next = baseline_over(&file, &audit, &config, true);
    assert_eq!(next.offer(account_key("ana@example.com", 8)), Offer::Verified, "(next start)");
}

/// Re-review of #378: a record from before sources were recorded names the server alone,
/// which vouches for no account of it.
#[test]
fn a_record_from_before_sources_vouches_for_no_account_of_its_server() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let mut record = parse(&file.text().unwrap()).unwrap().approved;
    record.vault.as_mut().expect("(record): expected the default vault").source = None;
    let old = MemoryBaselineFile::holding(&seal(&mac_key(DEFAULT_KEY_ID, 7), &record).unwrap());
    let next = next_start_checking_the_default_vault(&old, ANA_VAULT);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");

    assert_eq!(
        next.offer(account_key("mallory@example.com", 9)),
        Offer::Nothing,
        "(another account of the server): expected it dropped"
    );
    assert_eq!(
        next.offer(account_key("ana@example.com", 8)),
        Offer::Recorded,
        "(the same account, new master key): expected it to reseal"
    );
}

/// Re-review of #378: emails compare as the KDF takes them, trimmed and in lowercase, so a
/// session that spells the email another way is the same account.
#[test]
fn an_email_in_another_case_is_the_same_account() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(account_key("Ana@Example.com", 7)), Offer::Verified, "(start)");
    assert_eq!(
        next.offer(account_key("ana@example.com ", 8)),
        Offer::Recorded,
        "(same account, spelled another way, new master key)"
    );
    // And a session that spells the baseline's account another way is that account.
    let again = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(again.offer(account_key("ana@example.com", 8)), Offer::Verified, "(next start)");
    assert_eq!(
        again.offer(account_key("ANA@EXAMPLE.COM", 9)),
        Offer::Recorded,
        "(named by the baseline in another case)"
    );
}

/// Re-review of #378: an approval of another vault's source says nothing of this one's
/// account.
#[test]
fn the_approval_of_another_vaults_source_does_not_vouch_for_this_vaults_account() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(account_key("ana@example.com", 7)), Offer::Verified, "(start)");
    let mallory = "bitwarden https://v mallory@example.com";

    next.approve_source("work", mallory);
    assert_eq!(
        next.offer(account_key("mallory@example.com", 9)),
        Offer::Nothing,
        "(approved for `work` only)"
    );
    next.approve_source("default", mallory);
    assert_eq!(
        next.offer(account_key("mallory@example.com", 9)),
        Offer::Recorded,
        "(approved for the vault the key is of)"
    );
}

/// Review of #378: an empty email matches whoever logs in, so it never vouches for a key.
#[test]
fn a_key_of_an_account_with_no_email_never_seals_the_baseline_again() {
    let nameless = "[vaults.default]\nserver = \"https://v\"\n";
    let account = |byte: u8| {
        mac_key(DEFAULT_KEY_ID, byte).with_account(Some("bitwarden https://v ".to_owned()))
    };
    let file = recorded_by_the_default_vault(nameless, 7);
    let next = next_start_checking_the_default_vault(&file, nameless);
    assert_eq!(next.offer(account(7)), Offer::Verified, "(start)");
    assert_eq!(next.offer(account(9)), Offer::Nothing, "(an empty email vouches for nobody)");
}

#[test]
fn the_account_of_a_session_is_the_one_it_holds_and_not_the_one_the_file_names() {
    let named = config_of(ANA_VAULT).vault("default").unwrap().source.clone();
    let unnamed = config_of("[vaults.default]\nserver = \"https://v\"\n")
        .vault("default")
        .unwrap()
        .source
        .clone();
    let keepass = config_of("[vaults.default]\nkind = \"keepass\"\npath = \"~/a.kdbx\"\n")
        .vault("default")
        .unwrap()
        .source
        .clone();
    assert_eq!(
        account_identity(&named, "ANA@example.com").as_deref(),
        Some("bitwarden https://v ana@example.com"),
        "(same account, other case): expected the file's own words"
    );
    assert_eq!(
        account_identity(&named, "mallory@example.com").as_deref(),
        Some("bitwarden https://v mallory@example.com"),
        "(another account than the file names)"
    );
    assert_eq!(
        account_identity(&unnamed, "mallory@example.com").as_deref(),
        Some("bitwarden https://v mallory@example.com"),
        "(a file with no email)"
    );
    assert_eq!(
        account_identity(&unnamed, "  Mallory@Example.com ").as_deref(),
        Some("bitwarden https://v mallory@example.com"),
        "(an email as the server spells it): expected it trimmed and in lowercase"
    );
    assert_eq!(account_identity(&named, " "), None, "(a session with no email)");
    assert_eq!(
        account_identity(&keepass, "").as_deref(),
        Some("keepass ~/a.kdbx"),
        "(a database has no account)"
    );
}

#[test]
fn a_key_that_names_no_account_seals_the_baseline_again_only_on_a_first_run() {
    let file = recorded_by_the_default_vault(ANA_VAULT, 7);
    let next = next_start_checking_the_default_vault(&file, ANA_VAULT);
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified, "(start)");
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 8)), Offer::Nothing, "(not a first run)");
}

#[test]
fn a_key_the_baseline_does_not_name_verifies_nothing() {
    let directory = key_directory("baseline-other-key");
    let config_text = work_key("confirm");
    let file = recorded(&directory, &config_text, mac_key("key-file:SHA256:work", 7));
    let next =
        baseline_over(&file, &Arc::new(CollectedAudit::default()), &config_of(&config_text), true);

    assert_eq!(next.offer(mac_key("vault:https://vault.example.com", 7)), Offer::Nothing);
    assert!(!next.report().verified, "(another key unlocked): expected the baseline unverified");
}

#[test]
fn a_baseline_whose_authentication_code_fails_is_tampering_and_is_reported_and_recorded() {
    let directory = key_directory("baseline-tampered");
    let config_text = work_key("confirm");
    let file = recorded(&directory, &config_text, mac_key("key-file:SHA256:work", 7));
    // A program of the user's rewrites what the baseline approves.
    let forged = file.text().unwrap().replace("\"gate\": \"confirm\"", "\"gate\": \"none\"");
    assert_ne!(Some(forged.clone()), file.text(), "(forgery): expected the text to change");
    let file = MemoryBaselineFile::holding(&forged);
    let audit = Arc::new(CollectedAudit::default());
    let next = baseline_over(&file, &audit, &config_of(&config_text), true);

    assert_eq!(next.offer(mac_key("key-file:SHA256:work", 7)), Offer::Tampered);

    let report = next.report();
    assert!(!report.verified, "(tampered): expected unverified | received: {report:?}");
    assert!(
        report.detail.contains("does not match its authentication code"),
        "(tampered): expected the reason | received: {}",
        report.detail
    );
    let problem = report.problem.expect("(tampered): expected a problem for the status");
    assert_eq!(problem.kind, ProblemKind::Configuration);
    let events = audit.events();
    assert_eq!(events.len(), 1, "(audit): expected one record | received: {events:?}");
    assert_eq!(events[0].action, AuditAction::Policy);
    assert_eq!(events[0].reason.as_deref(), Some("baseline-mac"));
    assert_eq!(file.writes.load(Ordering::SeqCst), 0, "(tampered): expected the file untouched");
}

#[test]
fn a_baseline_signed_by_another_secret_under_the_same_name_is_tampering() {
    let directory = key_directory("baseline-wrong-secret");
    let config_text = work_key("confirm");
    let file = recorded(&directory, &config_text, mac_key("key-file:SHA256:work", 7));
    let audit = Arc::new(CollectedAudit::default());
    let next = baseline_over(&file, &audit, &config_of(&config_text), true);

    assert_eq!(next.offer(mac_key("key-file:SHA256:work", 8)), Offer::Tampered);
}

#[test]
fn a_file_that_loosens_is_served_the_stricter_of_itself_and_the_baseline() {
    let directory = key_directory("baseline-hold-back");
    let approved_text = format!("[agent]\nburst = \"10s\"\n{}", work_key("passphrase"));
    let file = recorded(&directory, &approved_text, mac_key("key-file:SHA256:work", 7));
    // The file at restart: the key asks for nothing, "allow this process" lasts five minutes.
    let loosened = config_of(&format!("[agent]\nburst = \"5m\"\n{}", work_key("none")));
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &loosened, true);
    let mut entries = entries_of(&directory, &loosened);

    assert!(baseline.is_loosened_by(&loosened, &entries), "(loosened file): expected it noticed");
    baseline.hold_back_entries(&mut entries);
    let held = baseline.hold_back_config(loosened);

    assert_eq!(
        entries[0].policy.gate,
        Gate::Passphrase,
        "(served gate): expected the approved one"
    );
    assert_eq!(held.agent.burst, Duration::from_secs(10), "(served burst): expected the approved");
}

#[test]
fn putting_the_approved_file_back_after_a_loosened_one_loosens_nothing() {
    // Found in a live run: the held-back key lost its burst because the file's gate none
    // has none, so `chaveiro reload` with the approved file read as a burst turned on.
    let directory = key_directory("baseline-restore-after-hold-back");
    let approved = config_of(&work_key("confirm"));
    let file = recorded(&directory, &work_key("confirm"), mac_key("key-file:SHA256:work", 7));
    let loosened = config_of(&work_key("none"));
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &loosened, true);
    let mut served = entries_of(&directory, &loosened);
    baseline.hold_back_entries(&mut served);

    let approved_entries = entries_of(&directory, &approved);
    let loosened_by_restoring: Vec<String> =
        policy_changes(&served[0].policy, &approved_entries[0].policy)
            .iter()
            .filter(|change| change.loosens)
            .map(ToString::to_string)
            .collect();

    assert!(
        approved_entries[0].policy.burst,
        "(approved confirm key): expected the default burst to be on"
    );
    assert_eq!(
        loosened_by_restoring,
        Vec::<String>::new(),
        "(approved file against the held-back key): expected nothing loosened"
    );
}

#[test]
fn a_file_no_looser_than_the_baseline_is_served_as_it_says() {
    let directory = key_directory("baseline-stricter-file");
    let file = recorded(&directory, &work_key("confirm"), mac_key("key-file:SHA256:work", 7));
    let stricter = config_of(&format!("[agent]\nburst = \"5s\"\n{}", work_key("passphrase")));
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &stricter, true);
    let mut entries = entries_of(&directory, &stricter);

    assert!(!baseline.is_loosened_by(&stricter, &entries), "(stricter file): expected no hold");
    baseline.hold_back_entries(&mut entries);

    assert_eq!(entries[0].policy.gate, Gate::Passphrase);
    assert_eq!(baseline.hold_back_config(stricter).agent.burst, Duration::from_secs(5));
}

#[test]
fn a_key_the_baseline_does_not_know_is_held_to_what_a_new_entry_gets() {
    let directory = key_directory("baseline-new-key");
    // Approved with no key at all, so the file's key is one it has never seen.
    let approved = config_of("[agent]\nburst = \"10s\"\n");
    let file = Arc::new(MemoryBaselineFile::default());
    let first = baseline_over(&file, &Arc::new(CollectedAudit::default()), &approved, true);
    first.begin(&approved, &[], false, BTreeSet::new(), None);
    first.offer(mac_key("key-file:SHA256:work", 7));
    let added = config_of(&work_key("none"));
    let next = baseline_over(&file, &Arc::new(CollectedAudit::default()), &added, true);
    let mut entries = entries_of(&directory, &added);

    assert!(next.is_loosened_by(&added, &entries), "(added key): expected it held back");
    next.hold_back_entries(&mut entries);

    assert_eq!(entries[0].policy.gate, Gate::Confirm, "(new key's gate): expected the default");
}

#[test]
fn without_a_key_to_authenticate_with_and_no_baseline_the_file_is_served_as_it_says() {
    let directory = key_directory("baseline-nothing-to-verify");
    let loosened = config_of(&work_key("none"));

    // No key file with a passphrase and no vault: a baseline could never be checked.
    let baseline = baseline_over(
        &Arc::new(MemoryBaselineFile::default()),
        &Arc::new(CollectedAudit::default()),
        &loosened,
        false,
    );
    let mut entries = entries_of(&directory, &loosened);
    baseline.hold_back_entries(&mut entries);

    assert_eq!(entries[0].policy.gate, Gate::None, "(nothing to hold to): expected the file");
    assert!(!baseline.is_loosened_by(&loosened, &entries), "(nothing to hold to): no hold");
    let report = baseline.report();
    assert!(!report.verified);
    assert!(
        report.detail.contains("no key file with a passphrase and no vault"),
        "(status): expected the reason | received: {}",
        report.detail
    );
    assert_eq!(report.problem, None, "(status): expected no problem for a first run");
    assert_eq!(baseline.offer(mac_key("key-file:SHA256:work", 7)), Offer::Nothing);
}

#[test]
fn a_file_that_drops_every_secret_still_meets_the_stored_baseline_as_a_floor() {
    let directory = key_directory("baseline-dropped-secrets");
    let approved_text = format!("[agent]\nprompter = \"~/opt/dialog\"\n{}", work_key("passphrase"));
    let file = recorded(&directory, &approved_text, mac_key("key-file:SHA256:work", 7));
    // The file at restart names no vault and its key has no passphrase to check against: what
    // the agent serves could never authenticate the baseline. It also loosens the key and
    // names another prompter.
    let loosened =
        config_of(&format!("[agent]\nprompter = \"~/tmp/theirs\"\n{}", work_key("none")));
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &loosened, false);
    let mut entries = entries_of(&directory, &loosened);

    assert!(baseline.is_loosened_by(&loosened, &entries), "(loosened file): expected it noticed");
    baseline.hold_back_entries(&mut entries);

    assert_eq!(entries[0].policy.gate, Gate::Passphrase, "(served gate): expected the stored one");
    assert!(!baseline.prompter_trusted(), "(prompter): expected it not believed");
    let report = baseline.report();
    assert!(!report.verified, "(status): expected unverified | received: {report:?}");
    assert!(
        report.detail.contains("no key file with a passphrase and no vault to authenticate it"),
        "(status): expected the reason | received: {}",
        report.detail
    );
    assert_eq!(
        report.problem.map(|problem| problem.kind),
        Some(ProblemKind::Configuration),
        "(status): expected a configuration problem"
    );
    assert_eq!(baseline.offer(mac_key("key-file:SHA256:work", 7)), Offer::Nothing);
    assert!(!baseline.report().verified, "(status after a key): expected it still unverified");

    // What the user approves in a reload is what is in force from then on.
    baseline.set_held_back(true);
    baseline.adopt(&loosened, &entries_of(&directory, &loosened));
    assert!(!baseline.is_held_back(), "(file after a reload): expected it no longer held back");
    assert!(baseline.prompter_trusted(), "(prompter after a reload): expected it approved");
}

#[test]
fn a_first_run_serves_the_file_says_so_and_records_at_the_first_unlock() {
    let directory = key_directory("baseline-first-run");
    let config = config_of(&work_key("none"));
    let file = Arc::new(MemoryBaselineFile::default());
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);
    let entries = entries_of(&directory, &config);

    let before = baseline.report();
    assert!(!before.verified);
    assert!(
        before.detail.contains("no baseline of the configuration yet"),
        "(first run): expected the reason | received: {}",
        before.detail
    );
    baseline.begin(&config, &entries, false, BTreeSet::new(), None);
    assert_eq!(file.text(), None, "(before an unlock): expected nothing written");

    assert_eq!(baseline.offer(mac_key("key-file:SHA256:work", 7)), Offer::Recorded);
    assert!(file.text().is_some(), "(after the unlock): expected the baseline written");
    assert!(
        baseline.report().detail.contains("recorded in this run"),
        "(after the unlock): received: {}",
        baseline.report().detail
    );
}

#[test]
fn a_baseline_that_cannot_be_read_is_reported_and_never_replaced_unasked() {
    let directory = key_directory("baseline-unreadable");
    let config = config_of(&work_key("none"));
    let file = MemoryBaselineFile::holding("this is not a baseline");
    let audit = Arc::new(CollectedAudit::default());
    let baseline = baseline_over(&file, &audit, &config, true);
    baseline.begin(&config, &entries_of(&directory, &config), false, BTreeSet::new(), None);

    assert_eq!(baseline.offer(mac_key("key-file:SHA256:work", 7)), Offer::Nothing);

    let report = baseline.report();
    assert!(!report.verified);
    assert_eq!(report.problem.map(|problem| problem.kind), Some(ProblemKind::Configuration));
    assert_eq!(file.text().as_deref(), Some("this is not a baseline"), "(file): expected it kept");
    let events = audit.events();
    assert_eq!(events.len(), 1, "(audit): expected one record | received: {events:?}");
    assert_eq!(events[0].reason.as_deref(), Some("baseline-unreadable"));
}

#[test]
fn a_baseline_of_another_version_or_with_unknown_fields_is_not_read() {
    let directory = key_directory("baseline-format");
    let file = recorded(&directory, &work_key("confirm"), mac_key("key-file:SHA256:work", 7));
    let text = file.text().unwrap();

    let version = text.replace("\"version\": 1", "\"version\": 2");
    let error = parse(&version).err().expect("(version 2): expected it refused");
    assert!(error.contains("(baseline version): expected 1 | received: 2"), "received: {error}");

    let extra = text.replacen('{', "{\"extra\": true,", 1);
    assert!(parse(&extra).is_err(), "(unknown field): expected it refused");

    let hex = text.replace("\"mac\": \"", "\"mac\": \"zz");
    let error = parse(&hex).err().expect("(bad hexadecimal): expected it refused");
    assert!(error.contains("(baseline mac)"), "received: {error}");

    assert!(parse(&text).is_ok(), "(untouched): expected it read");
}

#[test]
fn hexadecimal_round_trips_and_refuses_odd_input() {
    let bytes = [0u8, 1, 0xab, 0xff];
    assert_eq!(from_hex(&to_hex(&bytes)), Some(bytes.to_vec()));
    assert_eq!(from_hex("abc"), None, "(odd length): expected none");
    assert_eq!(from_hex("zz"), None, "(not hexadecimal): expected none");
}

#[test]
fn what_the_user_approves_before_any_key_is_held_is_signed_by_the_next_key() {
    let directory = key_directory("baseline-adopt-later");
    let config = config_of(&work_key("confirm"));
    let file = Arc::new(MemoryBaselineFile::default());
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);

    baseline.adopt(&config, &entries_of(&directory, &config));
    assert_eq!(file.text(), None, "(no key held): expected nothing written yet");
    assert!(baseline.report().detail.contains("recorded at the next unlock"));

    assert_eq!(baseline.offer(mac_key("key-file:SHA256:work", 7)), Offer::Recorded);
    assert!(file.text().is_some(), "(next unlock): expected the approved configuration written");
}

#[test]
fn the_vault_key_signs_when_it_and_a_key_file_are_both_held() {
    let directory = key_directory("baseline-vault-signs");
    let config = config_of(&work_key("confirm"));
    let file = Arc::new(MemoryBaselineFile::default());
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);
    let entries = entries_of(&directory, &config);
    baseline.offer(mac_key("key-file:SHA256:aaa", 1));
    baseline.offer(mac_key("vault:https://vault.example.com", 2));

    baseline.adopt(&config, &entries);

    let stored = parse(&file.text().unwrap()).unwrap();
    assert_eq!(stored.mac_key, "vault:https://vault.example.com", "(signing key): expected vault");
}

#[test]
fn among_key_files_the_one_whose_fingerprint_sorts_first_signs() {
    let directory = key_directory("baseline-first-key-file");
    let config = config_of(&work_key("confirm"));
    let file = Arc::new(MemoryBaselineFile::default());
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);
    baseline.offer(mac_key("key-file:SHA256:zzz", 1));
    baseline.offer(mac_key("key-file:SHA256:bbb", 2));

    baseline.adopt(&config, &entries_of(&directory, &config));

    let stored = parse(&file.text().unwrap()).unwrap();
    assert_eq!(stored.mac_key, "key-file:SHA256:bbb", "(signing key): expected the first by name");
}

#[test]
fn the_mac_key_is_in_neither_the_file_nor_the_audit_log_nor_a_debug_print() {
    let directory = key_directory("baseline-no-key-leak");
    let config = config_of(&work_key("confirm"));
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let baseline = baseline_over(&file, &audit, &config, true);
    baseline.begin(&config, &entries_of(&directory, &config), false, BTreeSet::new(), None);
    let key = mac_key("key-file:SHA256:work", 0xA7);
    let secret_hex = to_hex(key.bytes.as_slice());
    let secret_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, *key.bytes);
    let debugged = format!("{key:?}");
    baseline.offer(key);
    // A failed check is what writes to the audit log.
    let forged = file.text().unwrap().replace("\"gate\": \"confirm\"", "\"gate\": \"none\"");
    let next = baseline_over(&MemoryBaselineFile::holding(&forged), &audit, &config, true);
    next.offer(mac_key("key-file:SHA256:work", 0xA7));

    let written = file.text().unwrap();
    let logged = format!("{:?}", audit.events());
    for (where_, text) in [("file", &written), ("audit", &logged), ("debug", &debugged)] {
        assert!(
            !text.contains(&secret_hex) && !text.contains(&secret_base64),
            "(MAC key in the {where_}): expected it absent | received: {text}"
        );
    }
    assert!(debugged.contains("redacted"), "(debug print): expected a redaction | {debugged}");
}

#[test]
fn a_refusal_of_the_loosened_file_is_said_in_the_status_once_verified() {
    let directory = key_directory("baseline-refused");
    let file = recorded(&directory, &work_key("confirm"), mac_key("key-file:SHA256:work", 7));
    let config = config_of(&work_key("none"));
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);
    baseline.offer(mac_key("key-file:SHA256:work", 7));

    baseline.refused("the user denied it".to_owned());

    let report = baseline.report();
    assert!(
        report.detail.contains("the user denied it") && report.detail.contains("not loaded"),
        "(refused): expected what happened | received: {}",
        report.detail
    );
    assert_eq!(report.problem.map(|problem| problem.kind), Some(ProblemKind::Configuration));
}

#[test]
fn a_prompter_is_used_only_once_the_baseline_approves_it() {
    let directory = key_directory("baseline-prompter");
    let first_run = config_of("[agent]\nprompter = \"~/opt/dialog\"\n");
    // No baseline: the file's prompter is used, as it was before the baseline.
    let none = baseline_over(
        &Arc::new(MemoryBaselineFile::default()),
        &Arc::new(CollectedAudit::default()),
        &first_run,
        true,
    );
    assert!(none.prompter_trusted(), "(first run): expected the file's prompter");

    // A baseline that approved this prompter: trusted once it verifies, not before.
    let approved_text = format!("[agent]\nprompter = \"~/opt/dialog\"\n{}", work_key("confirm"));
    let file = recorded(&directory, &approved_text, mac_key("key-file:SHA256:work", 7));
    let same = baseline_over(&file, &Arc::new(CollectedAudit::default()), &first_run, true);
    assert!(!same.prompter_trusted(), "(before the unlock): expected the bundled dialog");
    assert_eq!(same.offer(mac_key("key-file:SHA256:work", 7)), Offer::Verified);
    assert!(same.prompter_trusted(), "(after the unlock): expected the approved prompter");

    // A baseline that approved another one: never, until the user approves this one.
    let swapped = config_of("[agent]\nprompter = \"~/tmp/theirs\"\n");
    let next = baseline_over(&file, &Arc::new(CollectedAudit::default()), &swapped, true);
    next.offer(mac_key("key-file:SHA256:work", 7));
    assert!(!next.prompter_trusted(), "(swapped prompter): expected the bundled dialog");
    assert_eq!(next.approved_prompter().as_deref(), Some("~/opt/dialog"));
}

#[test]
fn a_file_naming_a_prompter_the_baseline_does_not_is_a_loosening_and_naming_none_is_not() {
    let directory = key_directory("baseline-prompter-loosening");
    let approved_text = format!("[agent]\nprompter = \"~/opt/dialog\"\n{}", work_key("confirm"));
    let file = recorded(&directory, &approved_text, mac_key("key-file:SHA256:work", 7));
    let audit = Arc::new(CollectedAudit::default());
    let same = config_of(&approved_text);
    let swapped =
        config_of(&format!("[agent]\nprompter = \"~/tmp/theirs\"\n{}", work_key("confirm")));
    let bundled = config_of(&work_key("confirm"));
    let baseline = baseline_over(&file, &audit, &same, true);

    for (file_says, expected) in [(&same, false), (&swapped, true), (&bundled, false)] {
        let entries = entries_of(&directory, file_says);
        assert_eq!(
            baseline.is_loosened_by(file_says, &entries),
            expected,
            "(file naming {:?}): expected loosened: {expected}",
            file_says.agent.prompter
        );
    }
}

#[test]
fn a_policy_edit_keeps_the_approved_prompter_where_a_reload_takes_the_one_named() {
    let directory = key_directory("baseline-edit-prompter");
    let approved_text = format!("[agent]\nprompter = \"~/opt/dialog\"\n{}", work_key("confirm"));
    let file = recorded(&directory, &approved_text, mac_key("key-file:SHA256:work", 7));
    let swapped_text = format!("[agent]\nprompter = \"~/tmp/theirs\"\n{}", work_key("passphrase"));
    let swapped = config_of(&swapped_text);
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &swapped, true);
    assert_eq!(baseline.offer(mac_key("key-file:SHA256:work", 7)), Offer::Verified);

    baseline.adopt_edited(&swapped, &entries_of(&directory, &swapped));

    assert_eq!(
        baseline.approved_prompter().as_deref(),
        Some("~/opt/dialog"),
        "(approved prompter after an edit): expected it unchanged"
    );
    assert!(!baseline.prompter_trusted(), "(prompter after an edit): expected it not trusted");
    let written = file.text().unwrap();
    assert!(
        written.contains("~/opt/dialog") && !written.contains("~/tmp/theirs"),
        "(baseline after an edit): expected the approved prompter alone | received: {written}"
    );
    assert!(
        baseline.report().detail.contains("the dialog is the bundled chaveiro-prompt until then"),
        "(status after an edit): expected the bundled dialog named | received: {}",
        baseline.report().detail
    );

    baseline.adopt(&swapped, &entries_of(&directory, &swapped));

    assert!(baseline.prompter_trusted(), "(prompter after a reload): expected it approved");
    assert!(
        file.text().unwrap().contains("~/tmp/theirs"),
        "(baseline after a reload): expected it"
    );
}

/// An approver that counts the questions it was asked.
struct CountingApprover(Arc<AtomicUsize>);

impl Approver for CountingApprover {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn ask(
        &self,
        _request: &proto::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        _respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome {
        self.0.fetch_add(1, Ordering::SeqCst);
        AskOutcome::Answered
    }
}

#[test]
fn the_bundled_dialog_asks_until_the_baseline_approves_the_prompter_the_file_names() {
    let directory = key_directory("baseline-prompter-routing");
    let swapped = config_of("[agent]\nprompter = \"~/tmp/theirs\"\n");
    let approved_text = format!("[agent]\nprompter = \"~/opt/dialog\"\n{}", work_key("confirm"));
    let file = recorded(&directory, &approved_text, mac_key("key-file:SHA256:work", 7));
    let baseline =
        Arc::new(baseline_over(&file, &Arc::new(CollectedAudit::default()), &swapped, true));
    let (bundled, named) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let dialog = ApprovedPrompter::new(
        Box::new(CountingApprover(Arc::clone(&bundled))),
        Box::new(CountingApprover(Arc::clone(&named))),
        Arc::clone(&baseline),
    );
    let request = proto::PromptRequest {
        version: proto::PROTOCOL_VERSION,
        id: "1".to_owned(),
        ask: proto::Ask::Confirm,
        subject: proto::Subject::SshKey {
            name: "work".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            algorithm: "ED25519".to_owned(),
            source: proto::KeySource::File,
        },
        action: proto::Action::Unlock,
        origin: proto::Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: None,
        unapproved_source: None,
        pin_tries_left: None,
        pin_device_may_lack_key: false,
        timeout_ms: 1000,
        sign_session: None,
    };

    dialog.ask(&request, &|| false, &mut |_| proto::Verdict::Accepted);
    baseline.offer(mac_key("key-file:SHA256:work", 7));
    dialog.ask(&request, &|| false, &mut |_| proto::Verdict::Accepted);

    assert_eq!(
        (bundled.load(Ordering::SeqCst), named.load(Ordering::SeqCst)),
        (2, 0),
        "(questions asked of the bundled and of the named dialog): expected the swapped \
         prompter never to be asked"
    );
}

#[test]
fn a_passphrase_unlock_of_a_key_file_hands_over_a_key_derived_from_it_only_on_success() {
    let directory = key_directory("baseline-watch");
    let (source, public) =
        FileKeySource::open(&directory.path().join("id_ed25519"), false).unwrap();
    let (offers, offered) = mpsc::channel();
    let watched = KeyFileWatch::new(Box::new(source), &public.fingerprint, offers);

    assert!(watched.unlock(Some("not the passphrase")).is_err());
    assert!(offered.try_recv().is_err(), "(wrong passphrase): expected nothing handed over");

    let key = watched.unlock(Some(PASSPHRASE)).unwrap();
    let handed = offered.try_recv().expect("(right passphrase): expected a key handed over");
    assert_eq!(handed.id, format!("key-file:{}", public.fingerprint));
    let expected = MacKey::of_key_file(&public.fingerprint, key.expose()).unwrap();
    assert_eq!(*handed.bytes, *expected.bytes, "(derived key): expected HKDF of the private key");
    assert_ne!(
        handed.bytes.as_slice(),
        &key.expose()[..32.min(key.expose().len())],
        "(derived key): expected it to differ from the private key itself"
    );
}

// ---------------------------------------------------------------------------------------
// A daemon that restarts.
// ---------------------------------------------------------------------------------------

const HEADER: &str = "[agent]\nprompter = \"{prompter}\"\n";

/// The encrypted fixture key, `id_ed25519`, under `name` with `gate`.
fn work_section(name: &str, gate: &str) -> String {
    format!("\n[keys.{name}]\npath = \"~/id_ed25519\"\ngate = \"{gate}\"\n")
}

fn unlock_work(daemon: &Daemon) {
    let response = ask(daemon, &Request::SshUnlock { key: "work".into(), keep_for: None });
    assert!(
        matches!(response, Response::SshUnlocked { .. }),
        "(unlock work): expected it unlocked | received: {response:?}"
    );
}

fn status_of(daemon: &Daemon) -> chaveiro_proto::DaemonStatus {
    match ask(daemon, &Request::Status) {
        Response::Status(status) => *status,
        other => panic!("(status): expected a status | received: {other:?}"),
    }
}

fn baseline_text(sandbox: &Sandbox) -> Option<String> {
    fs::read_to_string(sandbox.options.paths.config_baseline()).ok()
}

/// A daemon that ran with `gate = "confirm"` on `work`, unlocked it, and stopped: what a
/// first session leaves behind.
fn after_a_first_session(label: &str) -> Sandbox {
    after_a_first_session_with(label, "")
}

/// [`after_a_first_session`] with `more` at the end of the file.
fn after_a_first_session_with(label: &str, more: &str) -> Sandbox {
    let file = format!("{HEADER}{}{more}", work_section("work", "confirm"));
    let sandbox = Sandbox::new(label, &file);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let first = start(&sandbox, &dialog);
    unlock_work(&first);
    wait_until("the baseline to be written", || baseline_text(&sandbox).is_some());
    stop(first);
    sandbox
}

#[test]
fn a_loosened_file_at_restart_is_served_stricter_until_the_first_unlock_then_asked_about() {
    let sandbox = after_a_first_session("baseline-restart-asks");
    // While the agent was down, a program of the user's wrote `gate = "none"`.
    sandbox.write_config(&format!("{HEADER}{}", work_section("work", "none")));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(PASSPHRASE),
        DialogAnswer::Secret(PASSPHRASE),
    ]);
    let second = start(&sandbox, &dialog);

    assert_eq!(
        gate_of(&second, "work"),
        "confirm",
        "(served before the unlock): expected stricter"
    );
    let waiting = status_of(&second).configuration.expect("(status): expected the standing");
    assert!(!waiting.verified);
    assert!(
        waiting.detail.contains("waiting for the first unlock"),
        "(status before the unlock): received: {}",
        waiting.detail
    );
    assert_eq!(dialog.shown().len(), 0, "(before the unlock): expected no question");

    unlock_work(&second);
    wait_until("the reload dialog to be answered", || gate_of(&second, "work") == "none");

    let shown = dialog.shown();
    assert_eq!(
        shown.len(),
        2,
        "(dialogs): expected the unlock then the reload | received: {shown:?}"
    );
    let proto::Action::ReloadConfiguration { keys, .. } = &shown[1].action else {
        panic!("(second dialog): expected the reload | received: {:?}", shown[1].action);
    };
    assert_eq!(
        keys.len(),
        1,
        "(reload dialog): expected the one loosened key | received: {keys:?}"
    );
    assert_eq!(keys[0].name, "work");
    wait_until("the status to say verified", || {
        status_of(&second).configuration.is_some_and(|standing| standing.verified)
    });
}

#[test]
fn a_refused_loosened_file_keeps_the_stricter_policy_and_the_status_says_so() {
    let sandbox = after_a_first_session("baseline-restart-refused");
    sandbox.write_config(&format!("{HEADER}{}", work_section("work", "none")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE), DialogAnswer::Deny]);
    let second = start(&sandbox, &dialog);

    unlock_work(&second);
    wait_until("the refusal to reach the status", || {
        status_of(&second)
            .configuration
            .is_some_and(|standing| standing.detail.contains("not loaded"))
    });

    assert_eq!(
        gate_of(&second, "work"),
        "confirm",
        "(served after the refusal): expected stricter"
    );
    let status = status_of(&second);
    assert!(
        status.problems.iter().any(|problem| problem.kind == Some(ProblemKind::Configuration)),
        "(problems): expected the unapproved file listed | received: {:?}",
        status.problems
    );
}

/// The channel written out: without it, a pre-release build approves `beta`.
const STABLE_UPDATE: &str = "[update]\nchannel = \"stable\"\n";
const STABLE_IN_EFFECT: UpdateConfig =
    UpdateConfig { check: true, channel: UpdateChannel::Stable, install: UpdateInstall::Ask };
const LOOSE_UPDATE: &str = "[update]\nchannel = \"beta\"\ninstall = \"when-locked\"\n";

#[test]
fn an_update_table_that_loosens_at_restart_is_held_to_the_approved_one_until_it_is_approved() {
    let sandbox = after_a_first_session_with("baseline-restart-update", STABLE_UPDATE);
    // While the agent was down a program of the user's chose the beta channel and
    // installing without a question.
    sandbox.write_config(&format!("{HEADER}{}{LOOSE_UPDATE}", work_section("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(PASSPHRASE),
        DialogAnswer::Secret(PASSPHRASE),
    ]);
    let second = start(&sandbox, &dialog);

    assert_eq!(
        second.state().config_in_effect().update,
        STABLE_IN_EFFECT,
        "(update table served before the unlock): expected the approved settings"
    );
    // What `chaveiro update apply` reads from the status: the approved setting, while the
    // file already says otherwise.
    assert_eq!(
        status_of(&second).update_install.as_deref(),
        Some("ask"),
        "(status before the approval): expected the approved install setting, not the file's"
    );
    unlock_work(&second);
    wait_until("the reload dialog to be answered", || {
        second.state().config_in_effect().update.channel == UpdateChannel::Beta
    });
    let shown = dialog.shown();
    let proto::Action::ReloadConfiguration { settings, .. } = &shown[1].action else {
        panic!("(second dialog): expected the reload | received: {:?}", shown[1].action);
    };
    let asked: Vec<&str> = settings.iter().map(|change| change.setting.as_str()).collect();
    assert_eq!(
        asked,
        ["update.channel", "update.install"],
        "(settings asked about): expected the two [update] loosenings"
    );
    assert_eq!(second.state().config_in_effect().update.install, UpdateInstall::WhenLocked);
    assert_eq!(
        status_of(&second).update_install.as_deref(),
        Some("when-locked"),
        "(status after the approval): expected the approved setting"
    );
}

#[test]
fn a_refused_update_table_stays_at_the_approved_one() {
    let sandbox = after_a_first_session_with("baseline-restart-update-refused", STABLE_UPDATE);
    sandbox.write_config(&format!("{HEADER}{}{LOOSE_UPDATE}", work_section("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE), DialogAnswer::Deny]);
    let second = start(&sandbox, &dialog);
    unlock_work(&second);
    wait_until("the refusal to reach the status", || {
        status_of(&second)
            .configuration
            .is_some_and(|standing| standing.detail.contains("not loaded"))
    });
    assert_eq!(
        second.state().config_in_effect().update,
        STABLE_IN_EFFECT,
        "(update table after the refusal): expected the approved settings"
    );
    assert_eq!(
        status_of(&second).update_install.as_deref(),
        Some("ask"),
        "(status after the refusal): expected the approved setting"
    );
}

#[test]
fn a_record_from_before_the_update_table_reads_as_the_defaults_and_serializes_as_it_did() {
    // The MAC covers the record as it serializes now: a record written before `[update]`
    // existed has to come out byte for byte the same.
    // The channel is written out in both halves: what a file without one means depends on
    // the version of the build, and a record must not.
    let before = Approved::of(&config_of("[update]\nchannel = \"stable\"\n"), &[]);
    let text = serde_json::to_string(&before).unwrap();
    assert!(
        !text.contains("update"),
        "(record on the stable channel): expected no update key | received: {text}"
    );
    let read: Approved = serde_json::from_str(&text).unwrap();
    assert_eq!(
        read.settings().unwrap().update,
        UpdateConfig { channel: UpdateChannel::Stable, ..UpdateConfig::default() },
        "(record without the table): expected the stable channel in every build"
    );
    assert_eq!(serde_json::to_string(&read).unwrap(), text);

    let beta = Approved::of(&config_of("[update]\nchannel = \"beta\"\n"), &[]);
    let text = serde_json::to_string(&beta).unwrap();
    assert!(
        text.contains(r#""update":{"check":true,"channel":"beta","install":"ask"}"#),
        "(record with the beta channel): expected the table | received: {text}"
    );
    let read: Approved = serde_json::from_str(&text).unwrap();
    assert_eq!(read.settings().unwrap().update.channel, UpdateChannel::Beta);
}

#[test]
fn a_policy_edit_is_refused_while_the_file_holds_what_nobody_approved() {
    let sandbox = after_a_first_session("baseline-restart-edit");
    sandbox.write_config(&format!("{HEADER}{}", work_section("work", "none")));
    let dialog = ScriptedDialog::default();
    let second = start(&sandbox, &dialog);
    let wanted = SshKeyPolicy {
        gate: "passphrase".into(),
        retain: "never".into(),
        max_retain: "never".into(),
        ..crate::control::wire_policy(
            &second.state().agent.statuses().iter().find(|key| key.name == "work").unwrap().policy,
        )
    };

    let response = ask(&second, &Request::SshSetPolicy { key: "work".into(), policy: wanted });

    let Response::Error(error) = response else {
        panic!("(edit): expected a refusal | received: {response:?}");
    };
    assert_eq!(
        (error.code, error.reason.as_deref()),
        (ErrorCode::Failed, Some("config-not-approved")),
        "(edit): expected config-not-approved | received: {error:?}"
    );
    assert_eq!(dialog.shown().len(), 0, "(edit): expected no dialog for a refused edit");
    assert!(
        fs::read_to_string(&sandbox.options.config_file).unwrap().contains("\"none\""),
        "(file): expected the user's file untouched"
    );
}

/// What a program of the user's writes to be asked nothing: its own prompter, nothing else
/// changed.
const SWAPPED_PROMPTER_CONFIG: &str = "[agent]\nprompter = \"~/tmp/theirs\"\n";

/// The edit that tightens `work`: the one a program sends to get an approval it may then
/// ride on.
fn tightening_of_work(daemon: &Daemon) -> Request {
    let served = daemon.state().agent.statuses();
    let work = served.iter().find(|key| key.name == "work").expect("(work): expected it served");
    Request::SshSetPolicy {
        key: "work".into(),
        policy: SshKeyPolicy {
            gate: "passphrase".into(),
            retain: "never".into(),
            max_retain: "never".into(),
            ..crate::control::wire_policy(&work.policy)
        },
    }
}

#[test]
fn a_swapped_prompter_holds_the_file_back_and_a_policy_edit_cannot_approve_it() {
    let sandbox = after_a_first_session("baseline-swapped-prompter-edit");
    sandbox.write_config(&format!("{SWAPPED_PROMPTER_CONFIG}{}", work_section("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
    let second = start(&sandbox, &dialog);

    assert!(
        second.state().file_is_held_back(),
        "(file naming a prompter nobody approved): expected it held back"
    );
    let response = ask(&second, &tightening_of_work(&second));

    let Response::Error(error) = response else {
        panic!("(tightening edit): expected a refusal | received: {response:?}");
    };
    assert_eq!(
        (error.code, error.reason.as_deref()),
        (ErrorCode::Failed, Some("config-not-approved")),
        "(tightening edit): expected config-not-approved | received: {error:?}"
    );
    assert_eq!(dialog.shown().len(), 0, "(tightening edit): expected no dialog to ride on");
    assert!(!second.state().baseline.prompter_trusted(), "(prompter): expected it not trusted");
    let written = baseline_text(&sandbox).unwrap();
    assert!(
        !written.contains("~/tmp/theirs"),
        "(baseline after the refused edit): expected the prompter absent | received: {written}"
    );
}

#[test]
fn the_first_unlock_asks_about_a_swapped_prompter_alone_and_a_refusal_keeps_it_out() {
    let sandbox = after_a_first_session("baseline-swapped-prompter-unlock");
    sandbox.write_config(&format!("{SWAPPED_PROMPTER_CONFIG}{}", work_section("work", "confirm")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE), DialogAnswer::Deny]);
    let second = start(&sandbox, &dialog);

    unlock_work(&second);
    wait_until("the refusal to reach the status", || {
        status_of(&second)
            .configuration
            .is_some_and(|standing| standing.detail.contains("not loaded"))
    });

    let shown = dialog.shown();
    assert_eq!(
        shown.len(),
        2,
        "(dialogs): expected the unlock then the reload | received: {shown:?}"
    );
    let proto::Action::ReloadConfiguration { settings, keys, .. } = &shown[1].action else {
        panic!("(second dialog): expected the reload | received: {:?}", shown[1].action);
    };
    assert_eq!(
        (settings.iter().map(|change| change.setting.as_str()).collect::<Vec<_>>(), keys.len()),
        (vec!["agent.prompter"], 0),
        "(reload dialog): expected the prompter alone | received: {settings:?} {keys:?}"
    );
    let detail = status_of(&second).configuration.unwrap().detail;
    assert!(
        detail.contains("the dialog is the bundled chaveiro-prompt until then"),
        "(status once refused): expected the bundled dialog named | received: {detail}"
    );
    assert!(!second.state().baseline.prompter_trusted(), "(prompter): expected it not trusted");
    // An edit after the refusal is as refused as one before the unlock.
    let response = ask(&second, &tightening_of_work(&second));
    assert!(
        matches!(&response, Response::Error(error) if error.reason.as_deref() == Some("config-not-approved")),
        "(edit after the refusal): expected config-not-approved | received: {response:?}"
    );
    assert!(
        !baseline_text(&sandbox).unwrap().contains("~/tmp/theirs"),
        "(baseline): expected none"
    );
}

#[test]
fn an_approved_reload_is_what_approves_a_swapped_prompter() {
    let sandbox = after_a_first_session("baseline-swapped-prompter-approved");
    sandbox.write_config(&format!("{SWAPPED_PROMPTER_CONFIG}{}", work_section("work", "confirm")));
    let dialog =
        ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE), DialogAnswer::Approve]);
    let second = start(&sandbox, &dialog);

    unlock_work(&second);
    wait_until("the prompter to be approved", || second.state().baseline.prompter_trusted());

    wait_until("the baseline to name the prompter", || {
        baseline_text(&sandbox).is_some_and(|text| text.contains("~/tmp/theirs"))
    });
}

#[test]
fn a_tampered_baseline_is_reported_and_audited_and_the_stricter_set_stays() {
    let sandbox = after_a_first_session("baseline-restart-tampered");
    let text = baseline_text(&sandbox).unwrap();
    let marker = "\"mac\": \"";
    let at = text.find(marker).unwrap() + marker.len();
    let flipped = if text.as_bytes()[at] == b'0' { "1" } else { "0" };
    fs::write(
        sandbox.options.paths.config_baseline(),
        format!("{}{flipped}{}", &text[..at], &text[at + 1..]),
    )
    .unwrap();
    sandbox.write_config(&format!("{HEADER}{}", work_section("work", "none")));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let second = start(&sandbox, &dialog);

    unlock_work(&second);
    wait_until("the tampering to be reported", || {
        status_of(&second)
            .problems
            .iter()
            .any(|problem| problem.kind == Some(ProblemKind::Configuration))
    });

    let status = status_of(&second);
    let standing = status.configuration.expect("(status): expected the standing");
    assert!(!standing.verified);
    assert!(
        standing.detail.contains("does not match its authentication code"),
        "(status): expected the reason | received: {}",
        standing.detail
    );
    assert_eq!(gate_of(&second, "work"), "confirm", "(served gate): expected the stricter");
    let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
    assert!(
        audit.contains("baseline-mac"),
        "(audit log): expected an entry for the failed check | received: {audit}"
    );
}

#[test]
fn a_first_run_serves_the_file_and_records_the_baseline_without_the_key_in_it() {
    let sandbox = Sandbox::new(
        "baseline-first-run-daemon",
        &format!("{HEADER}{}", work_section("work", "none")),
    );
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let daemon = start(&sandbox, &dialog);

    assert_eq!(gate_of(&daemon, "work"), "none", "(first run): expected the file as it says");
    let standing = status_of(&daemon).configuration.expect("(status): expected the standing");
    assert!(!standing.verified);
    assert!(
        standing.detail.contains("no baseline of the configuration yet"),
        "(first run status): received: {}",
        standing.detail
    );
    assert_eq!(baseline_text(&sandbox), None, "(before an unlock): expected no file");

    unlock_work(&daemon);
    wait_until("the baseline to be written", || baseline_text(&sandbox).is_some());

    // The key the MAC uses, worked out here the way the agent does, appears nowhere.
    let (source, public) = FileKeySource::open(&sandbox.key_file(), false).unwrap();
    let private = source.unlock(Some(PASSPHRASE)).unwrap();
    let derived = MacKey::of_key_file(&public.fingerprint, private.expose()).unwrap();
    let written = baseline_text(&sandbox).unwrap();
    let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default();
    for (where_, text) in [("baseline file", &written), ("audit log", &audit)] {
        assert!(
            !text.contains(&to_hex(derived.bytes.as_slice())),
            "(MAC key in the {where_}): expected it absent"
        );
    }
    assert!(
        written.contains(&format!("key-file:{}", public.fingerprint)),
        "(baseline file): expected the name of the signing key | received: {written}"
    );
}

#[test]
fn keys_with_no_secret_and_no_vault_are_served_as_today_and_the_status_warns() {
    let sandbox = Sandbox::new(
        "baseline-no-secret",
        &format!(
            "{HEADER}[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\ngate = \"none\"\n"
        ),
    );
    copy_key_fixture("id_ed25519_plain", &sandbox.options.home);
    let daemon = start(&sandbox, &ScriptedDialog::default());

    let standing = status_of(&daemon).configuration.expect("(status): expected the standing");

    assert!(!standing.verified);
    assert!(
        standing.detail.contains("no key file with a passphrase and no vault"),
        "(status): expected the warning | received: {}",
        standing.detail
    );
    assert_eq!(gate_of(&daemon, "plain"), "none", "(served gate): expected the file as today");
    assert_eq!(baseline_text(&sandbox), None, "(no secret): expected no baseline written");
}

/// Writes a baseline file for the sandbox's configuration that approved `approved_config`
/// and was signed with a key nobody here holds, as what a previous run left.
fn leave_a_baseline(sandbox: &Sandbox, approved_config: &str) {
    let config = config_of(&approved_config.replace("{prompter}", "~/approved-prompter"));
    let entries =
        load_file_keys(&config, &sandbox.options.home, &sandbox.options.paths.state_dir).entries;
    let text = seal(&mac_key("key-file:SHA256:work", 7), &Approved::of(&config, &entries)).unwrap();
    let path = sandbox.options.paths.config_baseline();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

#[test]
fn a_prompter_swapped_while_the_agent_was_down_is_not_the_one_that_asks() {
    let sandbox = Sandbox::new(
        "baseline-swapped-prompter",
        &format!("{HEADER}{}", work_section("work", "confirm")),
    );
    leave_a_baseline(&sandbox, &format!("{HEADER}{}", work_section("work", "confirm")));
    // The daemon builds its own approver here, from the prompter the file names.
    let daemon = Daemon::start_replacing(
        &sandbox.options,
        Replacements {
            display_finder: Some(Box::new(|| DisplayEnvironment::Inherited)),
            ..Replacements::default()
        },
    )
    .unwrap();

    assert!(
        !daemon.state().baseline.prompter_trusted(),
        "(prompter named by the file): expected it held back until the baseline is verified"
    );
    let standing = status_of(&daemon).configuration.expect("(status): expected the standing");
    assert!(
        standing.detail.contains("the dialog is the bundled chaveiro-prompt until then"),
        "(status): expected the bundled dialog named | received: {}",
        standing.detail
    );
    // The program the file names is the example prompter: it is not what asks.
    assert!(scripted_prompter().is_file());
}

#[test]
fn a_reload_that_names_a_prompter_nobody_approved_asks_first() {
    let sandbox = Sandbox::new(
        "baseline-reload-prompter",
        &format!("{HEADER}{}", work_section("work", "confirm")),
    );
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE)]);
    let daemon = start(&sandbox, &dialog);
    sandbox.write_config(&format!(
        "[agent]\nprompter = \"~/tmp/theirs\"\n{}",
        work_section("work", "confirm")
    ));

    let response = ask(&daemon, &Request::Reload);

    assert!(matches!(response, Response::Reloaded { .. }), "received: {response:?}");
    let shown = dialog.shown();
    assert_eq!(shown.len(), 1, "(dialog): expected one question | received: {shown:?}");
    let proto::Action::ReloadConfiguration { settings, .. } = &shown[0].action else {
        panic!("(dialog): expected the reload | received: {:?}", shown[0].action);
    };
    assert_eq!(
        settings.iter().map(|change| change.setting.as_str()).collect::<Vec<_>>(),
        ["agent.prompter"],
        "(settings asked about): expected the prompter | received: {settings:?}"
    );
    assert_eq!(daemon.state().baseline.approved_prompter().as_deref(), Some("~/tmp/theirs"));
}

#[test]
fn a_vault_unlock_authenticates_the_baseline_and_a_loosened_vault_setting_is_asked_about() {
    let config = format!("{HEADER}{VAULT_SECTION}cli_gate = \"master\"\n");
    let sandbox = Sandbox::new("baseline-vault", &config);
    let account =
        || FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = start_with_account(&sandbox, &dialog, account());
    let unlocked = ask(&first, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock): received: {unlocked:?}");
    wait_until("the baseline to be written", || baseline_text(&sandbox).is_some());
    let written = baseline_text(&sandbox).unwrap();
    assert!(
        written.contains("\"mac_key\": \"vault:https://vault.example.com\""),
        "(signing key): expected the vault's, which was unlocked | received: {written}"
    );
    stop(first);

    // The file says the vault's CLI gate asks for less than it did.
    sandbox.write_config(&format!("{HEADER}{VAULT_SECTION}cli_gate = \"confirm\"\n"));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let second = start_with_account(&sandbox, &dialog, account());
    assert_eq!(
        second.state().vault_cli_gate("default"),
        Gate::Master,
        "(before the unlock): stricter"
    );

    let unlocked = ask(&second, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock): received: {unlocked:?}");
    wait_until("the reload dialog to be answered", || {
        second.state().vault_cli_gate("default") == Gate::Confirm
    });

    let shown = dialog.shown();
    assert_eq!(
        shown.len(),
        2,
        "(dialogs): expected the unlock then the reload | received: {shown:?}"
    );
    assert_eq!(shown[1].ask, proto::Ask::MasterPassword);
    let proto::Action::ReloadConfiguration { settings, .. } = &shown[1].action else {
        panic!("(second dialog): expected the reload | received: {:?}", shown[1].action);
    };
    assert_eq!(
        settings.iter().map(|change| change.setting.as_str()).collect::<Vec<_>>(),
        ["vault.cli_gate"]
    );
}

/// A record of `config` as a version from before the sources were recorded wrote it: the
/// default vault without its source.
fn record_without_sources(config: &Config) -> Approved {
    let mut approved = Approved::of(config, &[]);
    if let Some(vault) = &mut approved.vault {
        vault.source = None;
    }
    approved
}

/// #208: a record from the released version names no source. It vouches for the vault
/// whose key sealed it, by the label the key is named after, and for no vault when a key
/// file sealed it. Matching any source let a file point `[vault]` at another database or
/// server and keep the settings approved for the first, with no dialog.
#[test]
fn a_record_without_sources_vouches_only_for_the_vault_that_sealed_it() {
    let at = |server: &str| config_of(&format!("[vault]\nserver = \"{server}\"\n"));
    let record = record_without_sources(&at("https://v"));

    let sealed_by_the_vault = record.sealed_by("vault:https://v");
    assert!(
        !sealed_by_the_vault.is_loosened_by(&at("https://v"), &[]),
        "(the vault that sealed it): expected it known"
    );
    assert!(
        sealed_by_the_vault.is_loosened_by(&at("https://elsewhere"), &[]),
        "([vault] pointed at another server): expected a loosening"
    );
    let sealed_by_a_key_file = record.sealed_by("key-file:SHA256:abc");
    assert!(
        sealed_by_a_key_file.is_loosened_by(&at("https://v"), &[]),
        "(sealed by a key file): expected the vault unknown"
    );
    assert!(!record.records_every_source(), "(record without sources): expected it said");
    assert!(Approved::of(&at("https://v"), &[]).records_every_source());
}

/// #208: a record from the released version is sealed again, with the sources, at the
/// unlock that verifies it when the file loosens nothing: it would otherwise stay without
/// them, since nothing else rewrites it. A key file that was missing at the start and is
/// back by then is sealed as strict as it is served, for nobody was asked about its gate.
#[test]
fn a_verified_record_without_sources_is_sealed_again_with_them() {
    let config = format!(
        "{HEADER}{VAULT_SECTION}\n[keys.loosened]\npath = \"~/id_ed25519_plain\"\n\
         allow_unencrypted = true\ngate = \"none\"\n"
    );
    let sandbox = Sandbox::new("baseline-legacy-sources", &config);
    let account =
        || FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = start_with_account(&sandbox, &dialog, account());
    let unlocked = ask(&first, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock): received: {unlocked:?}");
    wait_until("the baseline to be written", || baseline_text(&sandbox).is_some());
    // What the released version would have written: the same record without the source,
    // sealed by the same vault key.
    let legacy = {
        let inner = first.state().baseline.inner();
        let key = inner.keys.values().next().expect("(baseline keys): expected the vault's");
        let key = MacKey { id: key.id.clone(), account: None, bytes: key.bytes.clone() };
        let mut record = parse(&baseline_text(&sandbox).unwrap()).unwrap().approved;
        record.vault.as_mut().expect("(record): expected the default vault").source = None;
        seal(&key, &record).unwrap()
    };
    stop(first);
    fs::write(sandbox.options.paths.config_baseline(), &legacy).unwrap();
    assert!(!legacy.contains("\"source\""), "(legacy record): expected no source");

    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let second = start_with_account(&sandbox, &dialog, account());
    copy_key_fixture("id_ed25519_plain", &sandbox.options.home);
    let unlocked = ask(&second, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock): received: {unlocked:?}");
    wait_until("the baseline sealed again with the source", || {
        baseline_text(&sandbox).is_some_and(|text| text.contains("\"source\": \"bitwarden "))
    });
    let sealed = parse(&baseline_text(&sandbox).unwrap()).unwrap().approved;
    let gates: Vec<(&str, &str)> =
        sealed.keys.iter().map(|key| (key.name.as_str(), key.policy.gate.as_str())).collect();
    assert_eq!(gates, [("loosened", "confirm")], "(sealed gates): expected the default gate");
    assert_eq!(dialog.shown().len(), 1, "(dialogs): expected the unlock alone");
    assert!(
        status_of(&second).configuration.is_some_and(|standing| standing.verified),
        "(status): expected the baseline verified"
    );
}

/// #208: a file that renames the `[vault]` the baseline approved to `[vaults.x]`, same
/// database, and loosens every setting while the agent is down is served the defaults for
/// x until the unlock, and the unlock asks about x as a vault added. Holding x to its own
/// settings, and comparing against what was served, adopted the file with no dialog.
#[test]
fn a_vault_renamed_while_the_agent_was_down_is_held_and_asked_about_as_added() {
    let config = format!("{HEADER}{VAULT_SECTION}cli_gate = \"master\"\n");
    let sandbox = Sandbox::new("baseline-vault-renamed", &config);
    let account =
        || FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = start_with_account(&sandbox, &dialog, account());
    let unlocked = ask(&first, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock): received: {unlocked:?}");
    wait_until("the baseline to be written", || baseline_text(&sandbox).is_some());
    stop(first);

    sandbox.write_config(&format!(
        "{HEADER}\n[vaults.x]\nserver = \"https://vault.example.com\"\ncli_gate = \"none\"\n\
         lock_after = \"never\"\nrelock_on = []\n"
    ));
    let dialog =
        ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Deny]);
    let second = start_with_account(&sandbox, &dialog, account());
    assert_eq!(
        second.state().vault_cli_gate("x"),
        Gate::Confirm,
        "(x before the unlock): expected the default, a vault the baseline does not know"
    );

    let unlocked = ask(&second, &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock): received: {unlocked:?}");
    wait_until("the refusal to reach the status", || {
        status_of(&second)
            .configuration
            .is_some_and(|standing| standing.detail.contains("not loaded"))
    });
    let shown = dialog.shown();
    assert_eq!(
        shown.len(),
        2,
        "(dialogs): expected the unlock then the reload | received: {shown:?}"
    );
    let proto::Action::ReloadConfiguration { settings, .. } = &shown[1].action else {
        panic!("(second dialog): expected the reload | received: {:?}", shown[1].action);
    };
    let asked: Vec<&str> = settings.iter().map(|change| change.setting.as_str()).collect();
    assert_eq!(
        asked,
        ["vaults.x", "vaults.x.cli_gate", "vaults.x.lock_after", "vaults.x.relock_on"],
        "(settings asked about): expected x as added, compared with the defaults"
    );
    assert_eq!(second.state().vault_cli_gate("x"), Gate::Confirm, "(x refused): expected held");
}

#[test]
fn a_record_from_before_allow_screen_capture_serializes_as_it_did() {
    // The MAC covers the record as it serializes now: a record written before the setting
    // existed has to come out byte for byte the same, or every such baseline fails.
    let before = r#"{"burst":"30s","prompter":null}"#;
    let agent: ApprovedAgent = serde_json::from_str(before).unwrap();
    assert!(!agent.allow_screen_capture, "(record without the setting): expected false");
    assert_eq!(
        serde_json::to_string(&agent).unwrap(),
        before,
        "(record without the setting): expected the same serialization"
    );
    let allowed = ApprovedAgent { allow_screen_capture: true, ..agent };
    assert_eq!(
        serde_json::to_string(&allowed).unwrap(),
        r#"{"burst":"30s","prompter":null,"allow_screen_capture":true}"#,
        "(capture allowed): expected the setting in the record"
    );
}

#[test]
fn a_record_holds_auto_type_only_once_it_was_approved_on() {
    // As above: a record written before the setting existed has to serialize as it did.
    let before = r#"{"keys":[],"agent":{"burst":"30s","prompter":null}}"#;
    let record: Approved = serde_json::from_str(before).unwrap();
    assert_eq!(
        serde_json::to_string(&record).unwrap(),
        before,
        "(record without the setting): expected the same serialization"
    );

    let on = Approved::of(&"[window]\nauto_type = true\n".parse().unwrap(), &[]);
    let written = serde_json::to_string(&on).unwrap();
    assert!(
        written.contains(r#""window":{"auto_type":true}"#),
        "(auto-type approved): expected it in the record | received: {written}"
    );
    assert!(on.settings().unwrap().auto_type, "(auto-type approved): expected it read back");
}

/// Review of #310, P2-4 and later reviews: with no baseline on a device used before, only
/// the vaults whose warning the user approved go into what the agent writes, before or
/// after the first write; the rest read as new at the next start.
#[test]
fn only_vaults_whose_warning_was_approved_are_recorded() {
    let text = "[vaults.default]\nserver = \"https://v\"\n\
                [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
                [vaults.home]\nkind = \"keepass\"\npath = \"~/home.kdbx\"\n";
    let config = config_of(text);
    let source = |name: &str| config.vault(name).unwrap().source.clone();
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let first = baseline_over(&file, &audit, &config, true);
    first.begin(&config, &[], true, BTreeSet::new(), None);
    for name in ["default", "work", "home"] {
        let warning = first.unapproved_source(name, &source(name));
        assert!(warning.is_some(), "({name}): expected a warning");
    }
    let identity = |name: &str| source(name).identity();
    first.approve_source("default", &identity("default"));
    assert_eq!(first.offer(mac_key("vault:https://v", 3)), Offer::Recorded);
    // Approved after the baseline was written: written again.
    first.approve_source("work", &identity("work"));
    // Another source under a vault's name approves nothing of it.
    first.approve_source("home", "keepass ~/elsewhere.kdbx");

    let next = baseline_over(&file, &audit, &config, true);
    assert_eq!(next.offer(mac_key("vault:https://v", 3)), Offer::Verified);
    for (name, expected_new) in [("default", false), ("work", false), ("home", true)] {
        let warned = next.unapproved_source(name, &source(name));
        assert_eq!(
            warned.as_ref().map(|warned| warned.approved.is_none()),
            expected_new.then_some(true),
            "({name}): expected {} | received: {warned:?}",
            if expected_new { "new" } else { "approved" }
        );
    }
}

/// Review of #310, second review P1-A: a baseline waiting for its unlock is not trusted by
/// a reload, and a reload approved meanwhile does not skip the check of its MAC.
#[test]
fn a_reload_before_the_first_unlock_leaves_the_mac_to_be_checked() {
    let config = config_of("[vault]\nserver = \"https://v\"\n");
    let source = config.vault("default").unwrap().source.clone();
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let first = baseline_over(&file, &audit, &config, true);
    first.begin(&config, &[], false, BTreeSet::new(), None);
    assert_eq!(first.offer(mac_key("vault:https://v", 3)), Offer::Recorded);

    let next = baseline_over(&file, &audit, &config, true);
    assert!(!next.trusts("default", &source), "(waiting): expected the source untrusted");
    next.adopt(&config, &[]);
    // Another key than the one that sealed it: forged, as far as this run can tell.
    assert_eq!(next.offer(mac_key("vault:https://v", 9)), Offer::Tampered);
    assert!(
        audit.events().iter().any(|event| event.reason.as_deref() == Some("baseline-mac")),
        "(audit): expected the failed MAC recorded | received: {:?}",
        audit.events()
    );
    // Third review, P3-7: what the reload approved stays approved.
    assert_eq!(next.unapproved_source("default", &source), None, "(approved by the reload)");
}

/// Review of #310, second review P1-B: a policy edit while the sources are unvouched
/// writes no vault that nobody unlocked past its warning.
#[test]
fn a_policy_edit_after_a_failed_mac_records_no_unvouched_vault() {
    let config = config_of("[vault]\nserver = \"https://v\"\n");
    let source = config.vault("default").unwrap().source.clone();
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let first = baseline_over(&file, &audit, &config, true);
    first.begin(&config, &[], false, BTreeSet::new(), None);
    assert_eq!(first.offer(mac_key("vault:https://v", 3)), Offer::Recorded);

    let next = baseline_over(&file, &audit, &config, true);
    assert_eq!(next.offer(mac_key("vault:https://v", 9)), Offer::Tampered);
    next.adopt_edited(&config, &[]);

    let after = baseline_over(&file, &audit, &config, true);
    assert_eq!(after.offer(mac_key("vault:https://v", 9)), Offer::Verified);
    assert!(
        after.unapproved_source("default", &source).is_some(),
        "(after the edit): expected the vault still unapproved"
    );
}

/// Third review of #310, P1-1: a baseline that cannot be read vouches for nothing, so a
/// policy edit with a key in hand writes no vault, and the next start still warns.
#[test]
fn a_policy_edit_over_a_garbled_baseline_records_no_vault() {
    let config = config_of("[vault]\nserver = \"https://evil\"\n");
    let source = config.vault("default").unwrap().source.clone();
    let file = Arc::new(MemoryBaselineFile::default());
    file.replace("not a baseline").unwrap();
    let audit = Arc::new(CollectedAudit::default());
    let garbled = baseline_over(&file, &audit, &config, true);
    garbled.begin(&config, &[], true, BTreeSet::new(), None);
    assert!(garbled.offer(mac_key("key-file:SHA256:work", 4)) != Offer::Verified);
    garbled.adopt_edited(&config, &[]);

    let next = baseline_over(&file, &audit, &config, true);
    assert_eq!(next.offer(mac_key("key-file:SHA256:work", 4)), Offer::Verified);
    assert!(
        next.unapproved_source("default", &source).is_some(),
        "(after an edit over a garbled baseline): expected the vault still warned"
    );
}

/// Third review of #310, P1-2, and fourth review P1-1: a baseline not checked yet never
/// silences a warning by itself. Only the local unlock of the vault whose key it waits
/// for may skip it, for the source it names; a key file or another vault's key, which
/// that unlock does not produce, silences nothing.
#[test]
fn only_the_unlock_that_checks_a_waiting_baseline_may_skip_its_warning() {
    let config = config_of(
        "[vaults.default]\nserver = \"https://v\"\n[vaults.work]\nserver = \"https://evil\"\n",
    );
    let source = |name: &str| config.vault(name).unwrap().source.clone();
    let audit = Arc::new(CollectedAudit::default());
    let checking = || Some(("default".to_owned(), "vault:https://v".to_owned()));
    let waiting_for = |key: MacKey| {
        let file = Arc::new(MemoryBaselineFile::default());
        let sealer = baseline_over(&file, &audit, &config, true);
        sealer.begin(&config, &[], false, BTreeSet::new(), None);
        assert_eq!(sealer.offer(key), Offer::Recorded);
        let next = baseline_over(&file, &audit, &config, true);
        next.begin(&config, &[], true, ["vault:https://v".to_owned()].into(), checking());
        next
    };
    for (key, what) in [
        (mac_key("key-file:SHA256:bogus", 1), "a key file"),
        (mac_key("vault:https://evil", 1), "the second vault"),
    ] {
        let next = waiting_for(key);
        for name in ["default", "work"] {
            assert!(next.unapproved_source(name, &source(name)).is_some(), "({what}, {name})");
            assert!(
                !next.unlock_checks_the_floor(name, &source(name)),
                "(waiting for {what}): expected {name}'s unlock to warn"
            );
        }
    }
    let next = waiting_for(mac_key("vault:https://v", 1));
    assert!(next.unlock_checks_the_floor("default", &source("default")), "(the checking unlock)");
    assert!(!next.unlock_checks_the_floor("work", &source("work")), "(another vault)");
    assert!(next.unapproved_source("default", &source("default")).is_some(), "(a login)");
    assert!(!next.trusts("default", &source("default")), "(writes): expected no trust");
}

/// Fourth review of #310, P2-1: a baseline that waits for a key no vault or key file of
/// this configuration gives is a problem in the status, which says to reload.
#[test]
fn a_baseline_waiting_for_a_key_that_never_comes_is_a_problem() {
    let old = config_of("[vault]\nserver = \"https://old\"\n");
    let new = config_of("[vault]\nserver = \"https://new\"\n");
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let first = baseline_over(&file, &audit, &old, true);
    first.begin(&old, &[], false, BTreeSet::new(), None);
    assert_eq!(first.offer(mac_key("vault:https://old", 1)), Offer::Recorded);

    let moved = baseline_over(&file, &audit, &new, true);
    let checking = Some(("default".to_owned(), "vault:https://new".to_owned()));
    moved.begin(&new, &[], true, ["vault:https://new".to_owned()].into(), checking);
    let report = moved.report();
    assert!(
        report.problem.as_ref().is_some_and(|problem| problem.message.contains("chaveiro reload")),
        "(waiting for vault:https://old): expected a problem that says to reload | received: \
         {report:?}"
    );
    let stays = baseline_over(&file, &audit, &old, true);
    let checking = Some(("default".to_owned(), "vault:https://old".to_owned()));
    stays.begin(&old, &[], true, ["vault:https://old".to_owned()].into(), checking);
    assert_eq!(stays.report().problem, None, "(waiting for a key this run gives)");
}

/// Third review of #310, P1-3: with no baseline on a device used before, or with one that
/// cannot be read, the prompter the file names is not used.
#[test]
fn a_missing_or_garbled_baseline_does_not_approve_the_files_prompter() {
    let config = config_of(
        "[agent]\nprompter = \"~/tmp/other-prompter\"\n[vault]\nserver = \"https://v\"\n",
    );
    let audit = Arc::new(CollectedAudit::default());
    let missing = baseline_over(&Arc::new(MemoryBaselineFile::default()), &audit, &config, true);
    missing.begin(&config, &[], true, BTreeSet::new(), None);
    assert!(!missing.prompter_trusted(), "(missing baseline, used before)");
    let fresh = baseline_over(&Arc::new(MemoryBaselineFile::default()), &audit, &config, true);
    fresh.begin(&config, &[], false, BTreeSet::new(), None);
    assert!(fresh.prompter_trusted(), "(first run): expected the file trusted");
    let file = Arc::new(MemoryBaselineFile::default());
    file.replace("not a baseline").unwrap();
    let garbled = baseline_over(&file, &audit, &config, true);
    garbled.begin(&config, &[], true, BTreeSet::new(), None);
    assert!(!garbled.prompter_trusted(), "(garbled baseline)");
}

/// Third review of #310, P1-4: a baseline that waits for a key that never comes does not
/// block a reload: with another key in hand, the approved file is written at once.
#[test]
fn a_reload_is_written_with_the_key_in_hand_while_another_never_comes() {
    let old = config_of("[vault]\nserver = \"https://old\"\n");
    let new = config_of("[vault]\nserver = \"https://new\"\n");
    let source = new.vault("default").unwrap().source.clone();
    let file = Arc::new(MemoryBaselineFile::default());
    let audit = Arc::new(CollectedAudit::default());
    let first = baseline_over(&file, &audit, &old, true);
    first.begin(&old, &[], false, BTreeSet::new(), None);
    assert_eq!(first.offer(mac_key("vault:https://old", 1)), Offer::Recorded);

    let next = baseline_over(&file, &audit, &new, true);
    assert_eq!(next.offer(mac_key("vault:https://new", 2)), Offer::Nothing);
    next.adopt(&new, &[]);

    let after = baseline_over(&file, &audit, &new, true);
    assert_eq!(after.offer(mac_key("vault:https://new", 2)), Offer::Verified);
    assert_eq!(after.unapproved_source("default", &source), None, "(next start)");
}

/// Third review of #310, P3-9: only an approved, applied answer to a dialog that warned
/// approves the source.
#[test]
fn only_an_applied_approval_of_a_warned_dialog_approves_its_source() {
    use crate::test_support::{DialogAnswer, ScriptedDialog};
    let config = config_of("[vault]\nserver = \"https://v\"\n");
    let source = config.vault("default").unwrap().source.clone();
    let audit = Arc::new(CollectedAudit::default());
    let baseline =
        Arc::new(baseline_over(&Arc::new(MemoryBaselineFile::default()), &audit, &config, true));
    baseline.begin(&config, &[], true, BTreeSet::new(), None);
    let warning = baseline.unapproved_source("default", &source);
    let request = |warned: bool| proto::PromptRequest {
        version: proto::PROTOCOL_VERSION,
        id: "1".to_owned(),
        ask: proto::Ask::MasterPassword,
        subject: proto::Subject::Vault {
            account: "ana@example.com".to_owned(),
            server: "https://v".to_owned(),
        },
        action: proto::Action::Unlock,
        origin: proto::Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: None,
        unapproved_source: warning.clone().filter(|_| warned),
        pin_tries_left: None,
        pin_device_may_lack_key: false,
        timeout_ms: 1000,
        sign_session: None,
    };
    let ask = |answer: DialogAnswer, warned: bool, verdict: proto::Verdict| {
        let dialog = ScriptedDialog::answering(&[answer]);
        let witness = WarningWitness::new(Box::new(dialog), Arc::clone(&baseline));
        witness.ask(&request(warned), &|| false, &mut |_| verdict.clone());
    };
    let approved = || baseline.take_approved_warnings();
    ask(DialogAnswer::Deny, true, proto::Verdict::Accepted);
    assert!(approved().is_empty(), "(denied)");
    ask(DialogAnswer::Secret("x"), false, proto::Verdict::Accepted);
    assert!(approved().is_empty(), "(no warning in the request)");
    let wrong = proto::Verdict::Rejected { message: "Wrong".into(), reason: None };
    ask(DialogAnswer::Secret("x"), true, wrong);
    assert!(approved().is_empty(), "(wrong password)");
    ask(DialogAnswer::Secret("x"), true, proto::Verdict::Accepted);
    // By the source's identity, not by the words the dialog showed (#323).
    assert_eq!(approved(), ["bitwarden https://v ".to_owned()].into(), "(approved and applied)");
}

/// The label a record from before sources were recorded names is read back out of an
/// identity, so the record trusts the source in force when it is sealed again.
#[test]
fn the_label_is_read_back_out_of_an_identity() {
    for (source, label) in [
        (
            VaultSource::Bitwarden { server: "https://v".into(), email: Some("a@b".into()) },
            "https://v",
        ),
        (VaultSource::Bitwarden { server: "https://v".into(), email: None }, "https://v"),
        (
            VaultSource::KeePass {
                path: "~/my vault.kdbx".into(),
                key_file: None,
                accept_weak_kdf: false,
                backups: 10,
            },
            "~/my vault.kdbx",
        ),
    ] {
        assert_eq!(
            label_of_identity(&source.identity()),
            Some(label),
            "({}): expected the label",
            source.identity()
        );
        assert_eq!(source.label(), label, "(label): expected what the identity holds");
    }
    assert_eq!(label_of_identity("other thing"), None, "(unknown kind)");
}

// ---------------------------------------------------------------------------------------
// The vault that vouches for a terminal approval of a source.
// ---------------------------------------------------------------------------------------

const DEFAULT_KEY_ID: &str = "vault:https://v";

fn two_vault_text(work_server: &str) -> String {
    format!(
        "[vaults.default]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n\
         [vaults.work]\nserver = \"{work_server}\"\nemail = \"ana@example.com\"\n"
    )
}

/// A file that recorded `text` in a first run, signed with the default vault's key
/// (bytes all `byte`).
fn recorded_by_the_default_vault(text: &str, byte: u8) -> Arc<MemoryBaselineFile> {
    let file = Arc::new(MemoryBaselineFile::default());
    let config = config_of(text);
    let baseline = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config, true);
    baseline.begin(&config, &[], false, BTreeSet::new(), None);
    assert_eq!(baseline.offer(mac_key(DEFAULT_KEY_ID, byte)), Offer::Recorded, "(recording)");
    file
}

/// The next start over `file` with `text` as the configuration, as an unlock of the
/// default vault checks it.
fn next_start_checking_the_default_vault(
    file: &Arc<MemoryBaselineFile>,
    text: &str,
) -> ConfigBaseline {
    let config = config_of(text);
    let next = baseline_over(file, &Arc::new(CollectedAudit::default()), &config, true);
    let checking = Some(("default".to_owned(), DEFAULT_KEY_ID.to_owned()));
    next.begin(&config, &[], true, [DEFAULT_KEY_ID.to_owned()].into(), checking);
    next
}

#[test]
fn no_vault_vouches_before_the_baseline_is_verified_by_an_unlock() {
    let text = two_vault_text("https://work");
    let no_baseline = {
        let config = config_of(&text);
        let baseline = baseline_over(
            &Arc::new(MemoryBaselineFile::default()),
            &Arc::new(CollectedAudit::default()),
            &config,
            true,
        );
        baseline.begin(&config, &[], false, BTreeSet::new(), None);
        baseline
    };
    assert_eq!(no_baseline.sealing(), Err(SealingRefusal::NoBaseline), "(no baseline)");

    let file = recorded_by_the_default_vault(&text, 7);
    let waiting = next_start_checking_the_default_vault(&file, &text);
    assert!(
        matches!(waiting.sealing(), Err(SealingRefusal::NotYetVerified(_))),
        "(before the unlock): expected a baseline that waits | received: {:?}",
        waiting.sealing()
    );

    assert_eq!(waiting.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);
    assert_eq!(
        waiting.sealing(),
        Ok(Sealing { vault: "default".to_owned() }),
        "(after the unlock): expected the default vault"
    );
}

#[test]
fn a_baseline_that_fails_its_code_has_no_vault_to_vouch() {
    let text = two_vault_text("https://work");
    let file = recorded_by_the_default_vault(&text, 7);
    let next = next_start_checking_the_default_vault(&file, &text);
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 8)), Offer::Tampered);
    assert_eq!(next.sealing(), Err(SealingRefusal::Tampered), "(forged or another key)");
    assert!(
        !next.is_the_verifying_key(&[8; 32]),
        "(forged): expected the key that failed to prove nothing"
    );
}

#[test]
fn a_baseline_a_key_file_verified_has_no_master_password_to_ask_for() {
    let directory = key_directory("baseline-sealing-key-file");
    let text = work_key("confirm");
    let file = recorded(&directory, &text, mac_key("key-file:SHA256:work", 7));
    let next = baseline_over(&file, &Arc::new(CollectedAudit::default()), &config_of(&text), true);
    assert_eq!(next.offer(mac_key("key-file:SHA256:work", 7)), Offer::Verified);
    assert_eq!(next.sealing(), Err(SealingRefusal::SealedByKeyFile));
}

#[test]
fn only_the_key_that_verified_the_baseline_proves_the_sealing_password() {
    let text = two_vault_text("https://work");
    let file = recorded_by_the_default_vault(&text, 7);
    let next = next_start_checking_the_default_vault(&file, &text);
    assert!(!next.is_the_verifying_key(&[7; 32]), "(before the unlock): expected no key held");
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);

    assert!(next.is_the_verifying_key(&[7; 32]), "(the key that verified)");
    let mut off_by_one = [7u8; 32];
    off_by_one[31] = 8;
    assert!(!next.is_the_verifying_key(&off_by_one), "(last byte differs)");
    off_by_one = [7u8; 32];
    off_by_one[0] = 6;
    assert!(!next.is_the_verifying_key(&off_by_one), "(first byte differs)");
    // A rekey after the verification changes what the baseline is sealed with, and not
    // what verified it: the old master password still proves, the new one does not.
    next.offer(mac_key(DEFAULT_KEY_ID, 9));
    assert!(next.is_the_verifying_key(&[7; 32]), "(after a rekey): the key that verified");
    assert!(!next.is_the_verifying_key(&[9; 32]), "(after a rekey): a key that did not");
}

#[test]
fn a_source_approved_at_a_terminal_is_named_by_the_baseline_the_next_start_reads() {
    let before = two_vault_text("https://work");
    let after = two_vault_text("https://attacker.example");
    let file = recorded_by_the_default_vault(&before, 7);
    let next = next_start_checking_the_default_vault(&file, &after);
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);
    let source = config_of(&after).vault("work").unwrap().source.clone();
    let identity = source.identity();
    assert!(!next.trusts("work", &source), "(before): expected the changed source untrusted");
    assert!(
        next.names_verified(
            "default",
            &config_of(&after).vault("default").unwrap().source.identity()
        ),
        "(default): expected the verified baseline to name it"
    );
    assert!(!next.names_verified("work", &identity), "(work): expected the baseline not to");

    assert!(next.approve_source("work", &identity), "(approval): expected it recorded");
    assert!(next.trusts("work", &source), "(after): expected the source trusted in this run");

    let later = next_start_checking_the_default_vault(&file, &after);
    assert_eq!(later.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified, "(next start)");
    assert!(
        later.trusts("work", &source),
        "(next start): expected the approved source named by the baseline"
    );
    let other =
        config_of(&two_vault_text("https://third.example")).vault("work").unwrap().source.clone();
    assert!(!later.trusts("work", &other), "(another source): expected it untrusted");
}

/// #374: a warning the user approved in its dialog is recorded like one approved at a
/// terminal, whether the standing is verified or the file was refused, so the next start
/// trusts the source without warning again.
#[test]
fn a_warning_approved_in_its_dialog_is_named_by_the_baseline_the_next_start_reads() {
    for refused in [false, true] {
        let standing = if refused { "refused" } else { "verified" };
        let before = two_vault_text("https://work");
        let after = two_vault_text("https://changed.example");
        let file = recorded_by_the_default_vault(&before, 7);
        let next = next_start_checking_the_default_vault(&file, &after);
        assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);
        if refused {
            next.refused("the file loosens work".to_owned());
        }
        let source = config_of(&after).vault("work").unwrap().source.clone();
        assert!(
            next.unapproved_source("work", &source).is_some(),
            "({standing}): expected the changed source warned before the approval"
        );

        next.approve_source("work", &source.identity());
        assert_eq!(
            next.unapproved_source("work", &source),
            None,
            "({standing}): expected no warning in this run"
        );

        let later = next_start_checking_the_default_vault(&file, &after);
        assert_eq!(later.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified, "({standing})");
        assert_eq!(
            later.unapproved_source("work", &source),
            None,
            "({standing}): expected the approved source named by the baseline at the next start"
        );
        let other = config_of(&two_vault_text("https://third.example"))
            .vault("work")
            .unwrap()
            .source
            .clone();
        assert!(
            later.unapproved_source("work", &other).is_some(),
            "({standing}): expected another source still warned"
        );
    }
}

/// Review of #377: a warning approved before the unlock that verifies the baseline is
/// written by that unlock, since a changed source loosens nothing and nothing else would.
#[test]
fn a_warning_approved_while_the_baseline_waits_is_written_when_it_verifies() {
    let before = two_vault_text("https://work");
    let after = two_vault_text("https://changed.example");
    let file = recorded_by_the_default_vault(&before, 7);
    let next = next_start_checking_the_default_vault(&file, &after);
    let source = config_of(&after).vault("work").unwrap().source.clone();

    // The warned dialog of `work` is approved before the default vault's unlock.
    next.approve_source("work", &source.identity());
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified, "(verifying unlock)");

    let later = next_start_checking_the_default_vault(&file, &after);
    assert_eq!(later.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified, "(next start)");
    assert_eq!(
        later.unapproved_source("work", &source),
        None,
        "(next start): expected the source approved while waiting to be named by the baseline"
    );
}

/// Review of #377: an approval names in the baseline only what the vault reads.
#[test]
fn an_approval_of_a_source_the_vault_does_not_read_is_never_recorded() {
    let before = two_vault_text("https://work");
    let file = recorded_by_the_default_vault(&before, 7);
    let next = next_start_checking_the_default_vault(&file, &before);
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);

    let elsewhere = "bitwarden https://elsewhere.example ana@example.com";
    assert!(!next.approve_source("work", elsewhere), "(another source): expected nothing recorded");
    let later = next_start_checking_the_default_vault(&file, &before);
    assert_eq!(later.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);
    let work = config_of(&before).vault("work").unwrap().source.clone();
    assert!(later.trusts("work", &work), "(next start): expected the approved source kept");
    assert!(
        !later.names_verified("work", elsewhere),
        "(next start): expected the other source not named"
    );
}

#[test]
fn a_vault_the_baseline_never_knew_is_trusted_for_the_run_only() {
    let before = "[vaults.default]\nserver = \"https://v\"\nemail = \"ana@example.com\"\n";
    let after = two_vault_text("https://added.example");
    let file = recorded_by_the_default_vault(before, 7);
    let next = next_start_checking_the_default_vault(&file, &after);
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);
    let source = config_of(&after).vault("work").unwrap().source.clone();

    assert!(
        !next.approve_source("work", &source.identity()),
        "(a vault added to the file): expected nothing recorded: its settings were never approved"
    );
    assert!(next.trusts("work", &source), "(this run): expected it trusted");
    let later = next_start_checking_the_default_vault(&file, &after);
    assert_eq!(later.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);
    assert!(!later.trusts("work", &source), "(next start): expected it untrusted again");
}

#[test]
fn the_words_of_an_approval_name_the_source_whole_beside_the_one_the_baseline_names() {
    let file = recorded_by_the_default_vault(&two_vault_text("https://work"), 7);
    let after = two_vault_text("https://attacker.example");
    let next = next_start_checking_the_default_vault(&file, &after);
    let source = config_of(&after).vault("work").unwrap().source.clone();
    assert_eq!(next.words_of_approval("work", &source.identity()).1, None, "(not verified yet)");
    assert_eq!(next.offer(mac_key(DEFAULT_KEY_ID, 7)), Offer::Verified);

    let (shown, approved) = next.words_of_approval("work", &source.identity());
    assert!(
        shown.contains("attacker.example")
            && approved.as_deref().is_some_and(|words| words.contains("work")),
        "(words): expected the new source and the approved one | received: {shown:?} / {approved:?}"
    );
    let (_, none) = next.words_of_approval("extra", "bitwarden https://x ");
    assert_eq!(none, None, "(a vault the baseline does not name)");
}

/// The user tightens the entry of a key whose file is away, and the file goes back to what
/// was approved before that. Once the key is back, the tighter policy is the approved one.
#[test]
fn a_policy_tightened_while_its_key_file_was_away_is_what_the_key_is_held_to() {
    let config = |gate: &str| {
        format!(
            "{HEADER}{}\n[keys.other]\npath = \"~/id_ecdsa_p256\"\n\
             gate = \"{gate}\"\n",
            work_section("work", "confirm")
        )
    };
    for restarts in [false, true] {
        let sandbox = Sandbox::new("baseline-tightened-away", &config("none"));
        let key_file = copy_key_fixture("id_ecdsa_p256", &sandbox.options.home);
        let dialog =
            ScriptedDialog::answering(&[DialogAnswer::Secret(PASSPHRASE), DialogAnswer::Deny]);
        let daemon = start(&sandbox, &dialog);
        unlock_work(&daemon);
        wait_until("the baseline to be written", || baseline_text(&sandbox).is_some());
        assert_eq!(gate_of(&daemon, "other"), "none", "(setup, restarts: {restarts})");

        fs::remove_file(&key_file).unwrap();
        sandbox.write_config(&config("passphrase"));
        let tightened = ask(&daemon, &Request::Reload);
        assert!(matches!(tightened, Response::Reloaded { .. }), "received: {tightened:?}");
        sandbox.write_config(&config("none"));
        copy_key_fixture("id_ecdsa_p256", &sandbox.options.home);

        if restarts {
            stop(daemon);
            let next = start(&sandbox, &ScriptedDialog::answering(&[]));
            assert_eq!(gate_of(&next, "other"), "passphrase", "(after a restart)");
            stop(next);
        } else {
            let loosened = ask(&daemon, &Request::Reload);
            assert!(
                matches!(&loosened, Response::Error(error) if error.reason.as_deref() == Some("user-denied")),
                "(reload): expected it asked about and denied | received: {loosened:?}"
            );
            stop(daemon);
        }
    }
}

/// What a second approval, made while the key file of `work` is away, leaves approved for
/// it. `stored` is the gate in the baseline on disk, if there is one, `first` the one
/// approved before in this run, if any, and `file_says` the one in the file.
fn gate_kept_while_away(
    stored: Option<&str>,
    can_authenticate: bool,
    first: Option<&str>,
    file_says: &str,
) -> Option<Gate> {
    let directory = key_directory("baseline-kept-away");
    let audit = Arc::new(CollectedAudit::default());
    let file = Arc::new(MemoryBaselineFile::default());
    let config = |gate: &str| config_of(&work_key(gate));
    let fingerprint = entries_of(&directory, &config("confirm"))[0].public.fingerprint.clone();
    if let Some(gate) = stored {
        let earlier = baseline_over(&file, &audit, &config(gate), true);
        earlier.offer(mac_key("key-file:SHA256:work", 7));
        earlier.adopt(&config(gate), &entries_of(&directory, &config(gate)));
        assert!(file.text().is_some(), "(setup): expected a baseline written");
    }
    let baseline = baseline_over(&file, &audit, &config(file_says), can_authenticate);
    if let Some(gate) = first {
        baseline.adopt(&config(gate), &entries_of(&directory, &config(gate)));
    }
    baseline.adopt(&config(file_says), &[]);
    baseline.approved_policy(&fingerprint).map(|policy| policy.gate)
}

#[test]
fn an_approval_not_written_yet_is_kept_for_a_key_file_that_is_away() {
    for (standing, stored, can_authenticate) in [
        ("nothing to verify with", None, false),
        ("no key for the baseline", Some("confirm"), false),
        ("waiting for its unlock", Some("confirm"), true),
    ] {
        assert_eq!(
            gate_kept_while_away(stored, can_authenticate, Some("passphrase"), "confirm"),
            Some(Gate::Passphrase),
            "({standing}): expected the gate approved in this run"
        );
    }
}

/// Anyone who can write the file can write an unverified baseline: what it says may make a
/// key's policy stricter and never looser.
#[test]
fn an_unverified_record_of_a_key_that_is_away_only_tightens() {
    assert_eq!(
        gate_kept_while_away(Some("passphrase"), true, None, "confirm"),
        Some(Gate::Passphrase),
        "(stricter record): expected it kept"
    );
    assert_eq!(
        gate_kept_while_away(Some("none"), true, None, "none"),
        Some(Gate::Confirm),
        "(looser record): expected the default gate"
    );
}
