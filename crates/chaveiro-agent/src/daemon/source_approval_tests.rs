// SPDX-License-Identifier: GPL-3.0-or-later

//! #301: a dialog that takes the master password of a vault whose source the baseline of
//! the configuration does not name says so before anything is typed, and the audit log
//! records the first unlock of such a source. Driven with the scripted dialog.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::thread;

use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::KeyPolicy;
use chaveiro_platform::ipc::Stream;
use chaveiro_prompt_proto::{self as proto, UnapprovedVaultSource};
use chaveiro_proto::{ErrorCode, Request, Response, SecretText, TerminalAnswer, VaultState};
use chaveiro_ssh::agent::{Approver, AskOutcome, Requester};

use super::tests::Sandbox;
use super::*;
use crate::test_support::{DialogAnswer, ScriptedDialog};
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD};

/// A `[vault]` on `server` for one named account.
fn server_vault(server: &str) -> String {
    format!("\n[vault]\nserver = \"{server}\"\nemail = \"ana@example.com\"\n")
}

/// A default vault on a server and a KeePass vault `work` reading `path`.
fn two_vaults(path: &str) -> String {
    format!(
        "\n[vaults.default]\nserver = \"https://vault.example.com\"\n\n\
         [vaults.work]\nkind = \"keepass\"\npath = \"{path}\"\n"
    )
}

fn account() -> FakeVaultAccount {
    FakeVaultAccount::locked().with_key("item-1", "deploy", KeyPolicy::vault_default())
}

/// A daemon whose only vault is the fake `account`, asking through `dialog`.
fn start_one_with(sandbox: &Sandbox, dialog: &ScriptedDialog, account: FakeVaultAccount) -> Daemon {
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(account)),
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

/// A daemon whose only vault is a locked fake account, asking through `dialog`.
fn start_one(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    start_one_with(sandbox, dialog, account())
}

/// A daemon of [`two_vaults`], each a fake account, asking through `dialog`.
fn start_two(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("default".into(), Box::new(account()));
    accounts.insert("work".into(), Box::new(FakeVaultAccount::locked()));
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

fn call(daemon: &Daemon, vault: Option<&str>, request: &Request) -> Response {
    let requester = Requester::default();
    let caller = Caller {
        requester: &requester,
        hung_up: &|| false,
        terminal: None,
        window: false,
        vault,
        audit_vault: None,
    };
    crate::control::respond(daemon.state(), request, &caller)
}

fn unlock(daemon: &Daemon, vault: Option<&str>) {
    let unlocked = call(daemon, vault, &Request::VaultUnlock);
    assert!(
        matches!(unlocked, Response::Vault(_)),
        "(vault unlock {vault:?}): expected the vault unlocked | received: {unlocked:?}"
    );
}

fn stop(daemon: Daemon) {
    daemon.stopper().stop(StopReason::Requested);
    drop(daemon.wait());
}

/// The records whose reason is an unapproved source: first unlocks, refused API key
/// logins, refused syncs.
fn unapproved_source_records(sandbox: &Sandbox) -> Vec<String> {
    fs::read_to_string(sandbox.options.paths.audit_log())
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains(&format!(r#""reason":"{UNAPPROVED_SOURCE_REASON}""#)))
        .map(str::to_owned)
        .collect()
}

/// The records of the first unlock of an unapproved source.
fn unapproved_unlock_records(sandbox: &Sandbox) -> Vec<String> {
    unapproved_source_records(sandbox)
        .into_iter()
        .filter(|line| line.contains(r#""action":"unlock""#))
        .collect()
}

/// Waits for what another thread of the daemon does after an unlock.
fn wait_until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..2000 {
        if done() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("(waiting for {what}): expected it within 20 s | received: not yet");
}

/// A vault whose notice still differs from what the baseline says of its source now.
#[derive(Debug, PartialEq)]
struct StaleNotice {
    vault: String,
    baseline_says: Option<UnapprovedVaultSource>,
    vault_reads: Option<UnapprovedVaultSource>,
}

/// The vaults whose notice the daemon has not refreshed since the baseline last changed.
fn stale_notices(state: &DaemonState) -> Vec<StaleNotice> {
    state
        .vaults
        .iter()
        .filter_map(|vault| {
            let baseline_says =
                state.baseline.unapproved_source(&vault.name, &vault.configured_source);
            let vault_reads = vault.service.unapproved_source();
            (baseline_says != vault_reads).then(|| StaleNotice {
                vault: vault.name.clone(),
                baseline_says,
                vault_reads,
            })
        })
        .collect()
}

/// Waits for an unlock's key to verify the baseline and for every vault's notice to follow
/// it. The key is offered on another thread, which marks the baseline verified and only
/// then refreshes the notices, so `has_verified()` alone leaves a window in which a vault
/// still reads the warning from before.
fn wait_for_the_verified_baseline_in_every_vault(daemon: &Daemon) {
    let state = daemon.state();
    wait_until("the baseline verified", || state.baseline.has_verified());
    for _ in 0..2000 {
        if stale_notices(state).is_empty() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "(vault notices after the baseline verified): expected each to read what the \
         baseline says within 20 s | received: {:?}",
        stale_notices(state)
    );
}

fn baseline_written(sandbox: &Sandbox) -> bool {
    sandbox.options.paths.config_baseline().is_file()
}

/// A first session of `config` on a fresh device: the first unlock of the default vault
/// records the baseline, and its dialog does not warn, since nothing shows an earlier run.
fn after_a_first_session(label: &str, config: &str, two: bool) -> Sandbox {
    let sandbox = Sandbox::new(label, config);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = if two { start_two(&sandbox, &dialog) } else { start_one(&sandbox, &dialog) };
    unlock(&first, None);
    wait_until("the baseline to be written", || baseline_written(&sandbox));
    let shown = dialog.shown();
    assert_eq!(
        shown[0].unapproved_source, None,
        "(first run, no baseline, no trace of the vault): expected no warning"
    );
    assert_eq!(unapproved_unlock_records(&sandbox), Vec::<String>::new(), "(first run): audit");
    stop(first);
    sandbox
}

#[test]
fn a_changed_server_names_both_in_the_login_dialog_until_a_reload_approves_it() {
    let sandbox = after_a_first_session(
        "source-changed-server",
        &server_vault("https://vault.example.com"),
        false,
    );

    // While the agent was down, the file pointed the vault at another server.
    sandbox.write_config(&server_vault("https://vault.attacker.example"));
    // The login, the reload dialog that asks about the vault, and an unlock after it.
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    // A device that has to log in again: the login is the dialog the attack aims at.
    let logged_out =
        FakeVaultAccount::logged_out().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let second = start_one_with(&sandbox, &dialog, logged_out);
    let expected = UnapprovedVaultSource {
        source: "vault.attacker.example (ana@example.com)".into(),
        approved: Some("vault.example.com (ana@example.com)".into()),
        identity: "bitwarden https://vault.attacker.example ana@example.com".into(),
        audit_words: Some((
            "vault.attacker.example (ana@example.com)".into(),
            "vault.example.com (ana@example.com)".into(),
        )),
        unverified: false,
    };
    let default = second.state().vault_for(None).unwrap();
    assert_eq!(
        default.service.unapproved_source(),
        Some(expected.clone()),
        "(before any dialog): expected the vault to know its source is unapproved"
    );
    // A login is the dialog the attack aims at: its source is said before the password.
    let logged_in =
        call(&second, None, &Request::VaultLogin { email: None, accept_kdf_change: false });
    assert!(matches!(logged_in, Response::Vault(_)), "(vault login): received: {logged_in:?}");
    let shown = dialog.shown();
    assert_eq!(shown[0].action, proto::Action::Login, "(first dialog): expected the login");
    assert_eq!(
        shown[0].unapproved_source,
        Some(expected.clone()),
        "(login dialog): expected the old and the new server"
    );

    wait_until("the record of the first unlock", || unapproved_unlock_records(&sandbox).len() == 1);
    let record = unapproved_unlock_records(&sandbox).pop().unwrap();
    assert!(
        record.contains(r#""action":"unlock""#)
            && record.contains("vault.attacker.example (ana@example.com)")
            && record.contains("the baseline names vault.example.com (ana@example.com)"),
        "(audit): expected the unlock of the new source naming the approved one | received: \
         {record}"
    );

    // The user approves the file in the reload dialog, which asks about the vault: the
    // warning goes, and a second unlock records nothing.
    let reloaded = call(&second, None, &Request::Reload);
    assert!(matches!(reloaded, Response::Reloaded { .. }), "(reload): received: {reloaded:?}");
    let proto::Action::ReloadConfiguration { settings, .. } = &dialog.shown()[1].action else {
        panic!("(second dialog): expected the reload | received: {:?}", dialog.shown()[1].action);
    };
    assert_eq!(
        settings.iter().map(|change| change.setting.as_str()).collect::<Vec<_>>(),
        ["vault"],
        "(reload dialog): expected the vault asked about"
    );
    assert_eq!(default.service.unapproved_source(), None, "(after the reload): expected approved");
    call(&second, None, &Request::VaultLock);
    let unlocked = call(&second, None, &Request::VaultUnlock);
    let shown = dialog.shown();
    assert!(
        matches!(unlocked, Response::Vault(_)),
        "(unlock after the reload): expected it unlocked | received: {unlocked:?}, after the \
         dialogs {:?}",
        shown.iter().map(|request| &request.action).collect::<Vec<_>>()
    );
    let last = shown.last().unwrap();
    assert_eq!(last.action, proto::Action::Unlock, "(last dialog): expected the unlock");
    assert_eq!(last.unapproved_source, None, "(unlock after the reload): expected no warning");
    assert_eq!(unapproved_unlock_records(&sandbox).len(), 1, "(audit): expected no new record");
}

#[test]
fn an_approved_source_unlocks_without_a_warning_or_a_record() {
    let config = server_vault("https://vault.example.com");
    let sandbox = after_a_first_session("source-approved", &config, false);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let second = start_one(&sandbox, &dialog);
    unlock(&second, None);
    assert_eq!(dialog.shown()[0].unapproved_source, None, "(approved source): expected no warning");
    assert_eq!(unapproved_unlock_records(&sandbox).len(), 0, "(audit): expected no record");
}

#[test]
fn a_changed_keepass_path_names_both_in_the_unlock_dialog_and_is_recorded_once() {
    let sandbox = after_a_first_session("source-changed-path", &two_vaults("~/work.kdbx"), true);
    sandbox.write_config(&two_vaults("~/other.kdbx"));
    let dialog = ScriptedDialog::answering(&[
        // The default vault, which verifies the baseline; the reload it then asks about,
        // for work's new database, is refused.
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Deny,
        // work, twice.
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let second = start_two(&sandbox, &dialog);
    unlock(&second, None);
    wait_until("the reload to be refused", || dialog.shown().len() == 2);
    assert_eq!(dialog.shown()[0].unapproved_source, None, "(default vault): expected approved");

    let expected = Some(UnapprovedVaultSource {
        source: "~/other.kdbx".into(),
        approved: Some("~/work.kdbx".into()),
        identity: "keepass ~/other.kdbx".into(),
        audit_words: Some(("~/other.kdbx".into(), "~/work.kdbx".into())),
        unverified: false,
    });
    // `vault keepass create` of the file work reads now warns as work's unlock does; of
    // another file, nothing.
    let home = &sandbox.options.home;
    assert_eq!(
        second.state().unapproved_source_of_database(&home.join("other.kdbx")),
        expected,
        "(create work's new database): expected its unapproved source"
    );
    assert_eq!(
        second.state().unapproved_source_of_database(&home.join("unrelated.kdbx")),
        None,
        "(create a file no vault reads): expected nothing"
    );

    unlock(&second, Some("work"));
    call(&second, Some("work"), &Request::VaultLock);
    unlock(&second, Some("work"));
    let shown = dialog.shown();
    assert_eq!(shown[2].unapproved_source, expected, "(work's unlock): expected both paths");
    // Going past the warning approved that path for the rest of the run.
    assert_eq!(shown[3].unapproved_source, None, "(work's second unlock): expected approved");
    wait_until("the record of work's first unlock", || {
        unapproved_unlock_records(&sandbox).iter().any(|line| line.contains(r#""vault":"work""#))
    });
    let of_work: Vec<String> = unapproved_unlock_records(&sandbox)
        .into_iter()
        .filter(|line| line.contains(r#""vault":"work""#))
        .collect();
    assert_eq!(of_work.len(), 1, "(audit of work): expected its first unlock alone | {of_work:?}");
}

#[test]
fn a_vault_added_to_an_approved_file_is_called_new() {
    let sandbox = after_a_first_session(
        "source-new-vault",
        &server_vault("https://vault.example.com"),
        false,
    );
    sandbox.write_config(&format!(
        "{}\n[vaults.extra]\nkind = \"keepass\"\npath = \"~/extra.kdbx\"\n",
        server_vault("https://vault.example.com").replace("[vault]", "[vaults.default]")
    ));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Deny,
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("default".into(), Box::new(account()));
    accounts.insert("extra".into(), Box::new(FakeVaultAccount::locked()));
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let second = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    unlock(&second, None);
    wait_until("the reload to be refused", || dialog.shown().len() == 2);
    unlock(&second, Some("extra"));
    assert_eq!(
        dialog.shown()[2].unapproved_source,
        Some(UnapprovedVaultSource {
            source: "~/extra.kdbx".into(),
            approved: None,
            identity: "keepass ~/extra.kdbx".into(),
            audit_words: None,
            unverified: false
        }),
        "(extra's unlock): expected it called new"
    );
}

/// #301: with no baseline but the vault's account cache holding a login, the vault was used
/// before and its baseline went missing: the first unlock warns and is recorded.
#[test]
fn a_missing_baseline_warns_for_a_vault_used_before() {
    let sandbox =
        missing_baseline("source-missing-baseline", &server_vault("https://vault.example.com"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_one(&sandbox, &dialog);
    unlock(&daemon, None);
    assert_eq!(
        dialog.shown()[0].unapproved_source,
        Some(UnapprovedVaultSource {
            source: "vault.example.com (ana@example.com)".into(),
            approved: None,
            identity: "bitwarden https://vault.example.com ana@example.com".into(),
            audit_words: None,
            unverified: false
        }),
        "(no baseline, a cache directory): expected the vault called new"
    );
    wait_until("the record of the first unlock", || unapproved_unlock_records(&sandbox).len() == 1);
}

/// #301: a fresh device, with no baseline and nothing of the vault on disk, is a first run:
/// no warning and no record, which `after_a_first_session` checks; the next start, with
/// the baseline it recorded, does not warn either.
#[test]
fn a_first_run_does_not_warn_and_neither_does_the_next_start() {
    let config = server_vault("https://vault.example.com");
    let sandbox = after_a_first_session("source-first-run", &config, false);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let second = start_one(&sandbox, &dialog);
    unlock(&second, None);
    assert_eq!(dialog.shown()[0].unapproved_source, None, "(next start): expected no warning");
}

/// Review of #310, P2-3, and third review P2-5: what shows an earlier run is any vault
/// cache holding more than an account's device id, whatever the configuration names, and
/// any audit history, the rotated files included.
#[test]
fn the_device_counts_as_used_before_by_any_trace_under_any_name() {
    let sandbox = Sandbox::new("source-device-history", "");
    let cache_dir = sandbox.options.paths.cache_dir.clone();
    let audit = sandbox.options.paths.audit_log();
    let used = || device_used_before(&cache_dir, &audit);
    assert!(!used(), "(nothing there): expected a first run");
    let renamed = vault_cache_dir(&cache_dir, "renamed-table");
    fs::create_dir_all(&renamed).unwrap();
    fs::write(renamed.join("device-id"), b"3f2a").unwrap();
    assert!(!used(), "(an account opened only): expected a first run");
    fs::write(renamed.join("index.json"), b"{}").unwrap();
    assert!(used(), "(a vault under a name the file no longer uses): expected used before");
    fs::remove_dir_all(cache_dir.join("vaults")).unwrap();
    fs::create_dir_all(cache_dir.join("vault").join("quick-unlock")).unwrap();
    assert!(used(), "(the default vault's cache): expected used before");
    fs::remove_dir_all(cache_dir.join("vault")).unwrap();
    fs::create_dir_all(audit.parent().unwrap()).unwrap();
    let mut rotated = audit.clone().into_os_string();
    rotated.push(".3");
    fs::write(rotated, b"{}\n").unwrap();
    assert!(used(), "(a rotated audit file only): expected used before");
}

/// A start with no baseline and the default vault's account cache holding a login: used before,
/// so its source is not approved.
fn missing_baseline(label: &str, config: &str) -> Sandbox {
    let sandbox = Sandbox::new(label, config);
    let cache = vault_cache_dir(&sandbox.options.paths.cache_dir, "default");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("index.json"), b"{}").unwrap();
    sandbox
}

/// Review of #310, P1-1: a reload that loosens nothing else must still ask about a vault
/// whose source nobody approved, or it would approve the source unasked and seal it.
#[test]
fn a_reload_asks_about_an_unapproved_source_before_approving_it() {
    let sandbox =
        missing_baseline("source-reload-asks", &server_vault("https://vault.attacker.example"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start_one(&sandbox, &dialog);
    let reloaded = call(&daemon, None, &Request::Reload);

    let actions: Vec<_> = dialog.shown().into_iter().map(|request| request.action).collect();
    assert!(
        matches!(actions.first(), Some(proto::Action::ReloadConfiguration { .. })),
        "(reload): expected a dialog about the vault | received: {actions:?}, then {reloaded:?}"
    );
    assert!(matches!(reloaded, Response::Error(_)), "(denied reload): received: {reloaded:?}");
    assert!(
        daemon.state().vault_for(None).unwrap().service.unapproved_source().is_some(),
        "(after the denied reload): expected the source still unapproved"
    );
}

/// Review of #310, P1-2: an API key login to a source nobody approved is refused before
/// anything reaches the server, and the refusal is recorded.
#[test]
fn an_api_key_login_to_an_unapproved_source_sends_nothing() {
    let sandbox =
        missing_baseline("source-api-key", &server_vault("https://vault.attacker.example"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let account =
        FakeVaultAccount::logged_out().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let server = account.server();
    let daemon = start_one_with(&sandbox, &dialog, account);
    let request = Request::VaultLoginApiKey {
        client_id: SecretText::new(crate::vault::tests::FAKE_API_CLIENT_ID.into()),
        client_secret: SecretText::new(crate::vault::tests::FAKE_API_CLIENT_SECRET.into()),
        accept_kdf_change: false,
    };
    let answer = call(&daemon, None, &request);

    assert_eq!(server.logins_started(), 0, "(server): expected no login | received: {answer:?}");
    let Response::Error(error) = &answer else {
        panic!("(api key login): expected a refusal | received: {answer:?}");
    };
    assert_eq!(error.reason.as_deref(), Some(UNAPPROVED_SOURCE_REASON), "{error:?}");
    let refusals: Vec<String> = unapproved_source_records(&sandbox)
        .into_iter()
        .filter(|line| line.contains(r#""action":"login","outcome":"refused""#))
        .collect();
    assert_eq!(refusals.len(), 1, "(audit): expected the refusal | received: {refusals:?}");
}

/// Review of #310, P2-4: going past the warning on the vault whose unlock writes the
/// missing baseline approves that vault, not every vault the file names. One used before
/// that nobody unlocked is left out of the record and reads as new at the next start.
#[test]
fn a_baseline_written_past_the_warning_records_only_the_vaults_unlocked_through_it() {
    let sandbox = missing_baseline("source-record-only-warned", &two_vaults("~/work.kdbx"));
    fs::create_dir_all(vault_cache_dir(&sandbox.options.paths.cache_dir, "work")).unwrap();
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let first = start_two(&sandbox, &dialog);
    unlock(&first, None);
    assert!(dialog.shown()[0].unapproved_source.is_some(), "(first unlock): expected a warning");
    wait_until("the baseline to be written", || baseline_written(&sandbox));
    stop(first);

    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let second = start_two(&sandbox, &dialog);
    unlock(&second, None);
    assert_eq!(
        dialog.shown()[0].unapproved_source,
        None,
        "(default's unlock): expected no warning"
    );
    wait_for_the_verified_baseline_in_every_vault(&second);
    let default = second.state().vault_for(None).unwrap().service.unapproved_source();
    let work = second.state().vault_for(Some("work")).unwrap().service.unapproved_source();
    assert_eq!(default, None, "(default, unlocked past the warning): expected approved");
    assert_eq!(
        work,
        Some(UnapprovedVaultSource {
            source: "~/work.kdbx".into(),
            approved: None,
            identity: "keepass ~/work.kdbx".into(),
            audit_words: None,
            unverified: false
        }),
        "(work, never unlocked): expected it still new"
    );
}

/// Review of #310, P3-7: a database not written yet is compared by its directory as the
/// file system names it, so another spelling of the path still finds the vault.
#[test]
fn a_database_not_there_yet_is_found_by_its_directory() {
    let sandbox = Sandbox::new("source-canonical-file", "");
    let home = &sandbox.options.home;
    fs::create_dir_all(home.join("sub")).unwrap();
    let spelled = home.join("sub").join("..").join("new.kdbx");
    assert_eq!(canonical_file(&spelled), canonical_file(&home.join("new.kdbx")));
    assert_eq!(
        canonical_file(&spelled).file_name().and_then(|name| name.to_str()),
        Some("new.kdbx")
    );
    let nowhere = home.join("missing").join("new.kdbx");
    assert_eq!(canonical_file(&nowhere), nowhere, "(no directory): expected the path as written");
}

/// Second review of #310, P1-A: a well-formed baseline with a MAC that does not match,
/// naming the attacker's server, and a file that matches it. A reload before the first
/// unlock must ask about the vault rather than take the unverified baseline's word.
#[test]
fn a_reload_before_the_first_unlock_asks_about_a_source_the_baseline_names() {
    let sandbox = after_a_first_session(
        "source-forged-reload",
        &server_vault("https://vault.example.com"),
        false,
    );
    let baseline = sandbox.options.paths.config_baseline();
    let forged = fs::read_to_string(&baseline)
        .unwrap()
        .replace("vault.example.com", "vault.attacker.example");
    fs::write(&baseline, forged).unwrap();
    sandbox.write_config(&server_vault("https://vault.attacker.example"));

    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let daemon = start_one(&sandbox, &dialog);
    let reloaded = call(&daemon, None, &Request::Reload);
    let actions: Vec<_> = dialog.shown().into_iter().map(|request| request.action).collect();
    assert!(
        matches!(actions.first(), Some(proto::Action::ReloadConfiguration { .. })),
        "(reload before the first unlock): expected a dialog about the vault | received: \
         {actions:?}, then {reloaded:?}"
    );
}

/// Second review of #310, P1-C: with no baseline on a device used before, a vault the
/// file adds is no first run because its own cache is empty.
#[test]
fn a_vault_added_beside_one_used_before_is_no_first_run() {
    let sandbox = missing_baseline(
        "source-added-beside",
        &format!(
            "{}\n[vaults.evil]\nserver = \"https://vault.attacker.example\"\n",
            server_vault("https://vault.example.com").replace("[vault]", "[vaults.default]")
        ),
    );
    let dialog = ScriptedDialog::answering(&[]);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("default".into(), Box::new(account()));
    accounts.insert("evil".into(), Box::new(FakeVaultAccount::logged_out()));
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    assert_eq!(
        daemon.state().vault_for(Some("evil")).unwrap().service.unapproved_source(),
        Some(UnapprovedVaultSource {
            source: "vault.attacker.example".into(),
            approved: None,
            identity: "bitwarden https://vault.attacker.example ".into(),
            audit_words: None,
            unverified: false
        }),
        "(evil, beside a vault used before): expected a warning"
    );
}

/// Second review of #310, P2-D: a vault unlocked past its warning after the baseline was
/// written is recorded too, and reads as approved at the next start.
#[test]
fn a_vault_unlocked_past_its_warning_later_is_recorded_too() {
    let sandbox = missing_baseline("source-vouched-later", &two_vaults("~/work.kdbx"));
    fs::create_dir_all(vault_cache_dir(&sandbox.options.paths.cache_dir, "work")).unwrap();
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let first = start_two(&sandbox, &dialog);
    unlock(&first, None);
    wait_until("the baseline to be written", || baseline_written(&sandbox));
    unlock(&first, Some("work"));
    assert!(dialog.shown()[1].unapproved_source.is_some(), "(work): expected a warning");
    wait_until("work's first unlock recorded", || {
        unapproved_unlock_records(&sandbox).iter().any(|line| line.contains(r#""vault":"work""#))
    });
    stop(first);

    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let second = start_two(&sandbox, &dialog);
    unlock(&second, None);
    wait_for_the_verified_baseline_in_every_vault(&second);
    assert_eq!(
        second.state().vault_for(Some("work")).unwrap().service.unapproved_source(),
        None,
        "(work, unlocked past its warning): expected approved at the next start"
    );
}

/// #340: the wait for the verified baseline names a vault whose notice the daemon has not
/// refreshed yet, with what it reads and what the baseline says.
#[test]
fn a_notice_left_behind_by_the_baseline_is_named_until_it_is_refreshed() {
    let sandbox = missing_baseline("source-stale-notice", &two_vaults("~/work.kdbx"));
    fs::create_dir_all(vault_cache_dir(&sandbox.options.paths.cache_dir, "work")).unwrap();
    let daemon = start_two(&sandbox, &ScriptedDialog::answering(&[]));
    let state = daemon.state();
    assert_eq!(stale_notices(state), Vec::new(), "(at start): expected every notice current");

    let work = state.vault_for(Some("work")).unwrap();
    let current = work.service.unapproved_source();
    let left_behind = UnapprovedVaultSource {
        identity: "keepass ~/work.kdbx".into(),
        audit_words: None,
        source: "~/work.kdbx".into(),
        approved: None,
        unverified: true,
    };
    work.service.set_unapproved_source(Some(left_behind.clone()), false);
    assert_eq!(
        stale_notices(state),
        vec![StaleNotice {
            vault: "work".into(),
            baseline_says: current.clone(),
            vault_reads: Some(left_behind),
        }],
        "(work's notice set behind the baseline): expected it named"
    );
    state.follow_source_approvals();
    assert_eq!(stale_notices(state), Vec::new(), "(after the refresh): expected none");
    assert_eq!(work.service.unapproved_source(), current, "(work after the refresh)");
}

/// Second review of #310, P3-E: a reload that approves another server leaves the source
/// the vault still reads, approved before, unwarned for the rest of the run.
#[test]
fn a_reload_to_another_source_leaves_the_one_in_force_approved() {
    let sandbox = after_a_first_session(
        "source-reload-other",
        &server_vault("https://vault.example.com"),
        false,
    );
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let second = start_one(&sandbox, &dialog);
    unlock(&second, None);
    // The unlock's key checks the baseline on another thread.
    wait_for_the_verified_baseline_in_every_vault(&second);
    sandbox.write_config(&server_vault("https://vault.example.net"));
    let reloaded = call(&second, None, &Request::Reload);
    assert!(matches!(reloaded, Response::Reloaded { .. }), "(reload): received: {reloaded:?}");
    assert_eq!(
        second.state().vault_for(None).unwrap().service.unapproved_source(),
        None,
        "(after the reload): expected the source in force still approved"
    );
}

/// A session with no display: the dialog cannot be shown, so a terminal asks.
struct NoDisplay;

impl Approver for NoDisplay {
    fn available(&self) -> Prompter {
        Prompter::Unavailable
    }

    fn ask(
        &self,
        _request: &proto::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        _respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome {
        panic!("(no display): expected the terminal asked, not the dialog")
    }
}

/// A client's terminal that answers whatever it is asked with `typed`, or refuses when
/// that is `None`.
struct TypingTerminal(Option<&'static str>);

impl Approver for TypingTerminal {
    fn available(&self) -> Prompter {
        Prompter::Terminal
    }

    fn ask(
        &self,
        request: &proto::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome {
        respond(proto::PromptResponse {
            id: request.id.clone(),
            decision: if self.0.is_some() {
                proto::Decision::Approve
            } else {
                proto::Decision::Deny
            },
            secret: self.0.map(|typed| proto::Secret::new(typed.to_owned())),
            retention: None,
            burst: false,
            quick_unlock: None,
        });
        AskOutcome::Answered
    }
}

/// A daemon with no display over a missing baseline on a device used before, with the
/// fake account whose server a test watches.
fn start_without_display(
    label: &str,
) -> (Sandbox, Daemon, Arc<crate::vault::tests::FakeVaultServer>) {
    let sandbox = missing_baseline(label, &server_vault("https://vault.example.com"));
    let unlocked_at_a_terminal = account();
    let server = unlocked_at_a_terminal.server();
    let replacements = Replacements {
        approver: Some(Box::new(NoDisplay)),
        vault_account: Some(Box::new(unlocked_at_a_terminal)),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    (sandbox, daemon, server)
}

/// Unlocks the default vault at a client's terminal, as the control socket does.
fn unlock_at_a_terminal(daemon: &Daemon, terminal: TypingTerminal) -> Response {
    let requester = Requester::default();
    let caller = Caller {
        requester: &requester,
        hung_up: &|| false,
        terminal: Some(&terminal),
        window: false,
        vault: None,
        audit_vault: None,
    };
    crate::control::respond(daemon.state(), &Request::VaultUnlock, &caller)
}

/// Seventh review of #310, P1: whoever drives the control socket answers its terminal,
/// and the only check of the password typed for an unapproved source is that source's
/// own server. A login there past the warning, which the fake server accepts as an
/// attacker's own server would, approves nothing: the source stays untrusted and syncs
/// stay refused. A refusal or a wrong password approves nothing either.
#[test]
fn a_password_typed_at_a_terminal_approves_no_source() {
    let (sandbox, daemon, server) = start_without_display("source-terminal");
    let source = daemon.state().vault_for(None).unwrap().configured_source.clone();
    let denied = unlock_at_a_terminal(&daemon, TypingTerminal(None));
    assert!(!matches!(denied, Response::Vault(_)), "(denied): received: {denied:?}");
    let wrong = unlock_at_a_terminal(&daemon, TypingTerminal(Some("not the password")));
    assert!(!matches!(wrong, Response::Vault(_)), "(wrong password): received: {wrong:?}");
    let unlocked = unlock_at_a_terminal(&daemon, TypingTerminal(Some(MASTER_PASSWORD)));
    assert!(matches!(unlocked, Response::Vault(_)), "(terminal unlock): received: {unlocked:?}");
    wait_until("the record of the first unlock", || unapproved_unlock_records(&sandbox).len() == 1);
    assert!(
        !daemon.state().baseline.trusts("default", &source),
        "(baseline): expected the source untrusted after a terminal unlock | received: trusted"
    );
    let synced = call(&daemon, None, &Request::VaultSync);
    assert!(!matches!(synced, Response::Vault(_)), "(vault-sync): received: {synced:?}");
    assert_eq!(server.syncs_started(), 0, "(server): expected no sync to reach it");
}

/// #313, over the control socket as a client really talks to it: a terminal that offers the
/// step is asked for its word, and a master password typed after the word still approves
/// nothing, since the word is friction and the password's only check is the source's own
/// server (#310).
#[test]
fn a_password_typed_after_the_confirm_step_approves_no_source() {
    let (sandbox, daemon, server) = start_without_display("source-confirm-step");
    let source = daemon.state().vault_for(None).unwrap().configured_source.clone();
    let mut control = sandbox.control();
    let mut asked = Vec::new();

    let unlocked = control.call_answering(&Request::VaultUnlock, &|_| false, &mut |ask, _| {
        asked.push(ask.clone());
        // What the command line does: the word, then the secret. The agent sees only the
        // secret.
        TerminalAnswer::Secret { secret: SecretText::new(MASTER_PASSWORD.to_owned()) }
    });

    assert!(
        matches!(unlocked, Ok(Response::Vault(_))),
        "(terminal unlock): received: {unlocked:?}"
    );
    assert_eq!(asked.len(), 1, "(asks): expected one | received: {asked:?}");
    assert_eq!(
        asked[0].confirm_word.as_deref(),
        Some("yes"),
        "(ask for an unapproved source): expected the word to type first | received: {:?}",
        asked[0]
    );
    wait_until("the record of the unlock", || unapproved_unlock_records(&sandbox).len() == 1);
    assert!(
        !daemon.state().baseline.trusts("default", &source),
        "(baseline): expected the source untrusted after a confirmed terminal unlock"
    );
    let synced = call(&daemon, None, &Request::VaultSync);
    assert!(!matches!(synced, Response::Vault(_)), "(vault-sync): received: {synced:?}");
    assert_eq!(server.syncs_started(), 0, "(server): expected no sync to reach it");
}

/// #313: a client that offers its terminal but not the step, as every client older than it,
/// is asked nothing for an unapproved source: it would skip the step. The request fails,
/// says to update, and the vault stays locked.
#[test]
fn a_client_without_the_confirm_step_is_refused_for_an_unapproved_source() {
    let (sandbox, daemon, _server) = start_without_display("source-no-confirm-step");
    let mut stream = Stream::connect(&sandbox.options.paths.control).unwrap();
    // The request as a client of the version before the step writes it.
    stream.write_all(b"{\"version\":1,\"terminal\":true,\"request\":\"vault-unlock\"}\n").unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();

    assert!(!line.contains("\"ask\""), "(older client): expected no ask | received: {line}");
    let Ok(Response::Error(error)) = serde_json::from_str::<Response>(&line) else {
        panic!("(older client): expected an error response | received: {line}");
    };
    assert_eq!(error.code, ErrorCode::Failed, "(older client): received: {error:?}");
    assert!(
        error.message.contains("update chaveiro, or answer in the agent's dialog"),
        "(older client): expected what to do | received: {}",
        error.message
    );
    let Response::Vault(status) = call(&daemon, None, &Request::VaultStatus) else {
        panic!("(vault status): expected the vault");
    };
    assert_eq!(status.state, VaultState::Locked, "(after the refusal): expected a locked vault");
}

/// A server whose host a dialog cuts at its left labels: `…secure.bigcorp-cloud.com`.
const LONG_SERVER: &str = "https://vault.eu-west-1.secure.bigcorp-cloud.com";

/// Review of #339, P2: the audit record of a first unlock past a warning names the source
/// whole, server and account, where the dialog cuts both to fit.
#[test]
fn the_first_unlock_record_names_the_source_whole() {
    let email = format!("ana.{}@example.com", "maria".repeat(8));
    let config = format!("\n[vault]\nserver = \"{LONG_SERVER}\"\nemail = \"{email}\"\n");
    let sandbox = missing_baseline("source-record-whole", &config);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_one(&sandbox, &dialog);
    unlock(&daemon, None);
    let shown = dialog.shown();
    let notice = shown[0].unapproved_source.as_ref().expect("(dialog): expected a warning");
    let host = LONG_SERVER.trim_start_matches("https://");
    assert!(
        notice.source.starts_with("\u{2026}secure.bigcorp-cloud.com ("),
        "(dialog): expected the host cut at its left labels | received: {}",
        notice.source
    );
    wait_until("the first unlock recorded", || !unapproved_unlock_records(&sandbox).is_empty());
    let records = unapproved_unlock_records(&sandbox);
    let record = records.first().map_or("", String::as_str);
    assert!(
        record.contains(&format!(r#""subject":"{host}""#))
            && record.contains(&format!("it reads {host} ({email})")),
        "(first unlock): expected the host {host} and the account {email} whole | received: \
         {record}"
    );
    stop(daemon);
}

/// #323: a server written with a look-alike letter reads in its ASCII form everywhere the
/// dialog names it: the headline and the subject line (the request's subject, which a
/// terminal reads too) agree with the warning's line.
#[test]
fn a_homoglyph_server_reads_in_its_ascii_form_in_the_headline_and_the_warning() {
    let sandbox =
        missing_baseline("source-homoglyph", &server_vault("https://V\u{430}ult.Example.com"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_one(&sandbox, &dialog);
    unlock(&daemon, None);
    let shown = dialog.shown();
    let first = shown.first().expect("(dialog): expected the unlock dialog shown");
    assert_eq!(
        first.subject,
        proto::Subject::Vault {
            account: "ana@example.com".into(),
            server: "xn--vult-53d.example.com".into()
        },
        "(headline and subject line): expected the server in its ASCII form"
    );
    assert_eq!(
        first.unapproved_source.as_ref().map(|notice| notice.source.as_str()),
        Some("xn--vult-53d.example.com (ana@example.com)"),
        "(warning): expected the server as the headline names it"
    );
    stop(daemon);
}

/// #323 and the review of #339: two servers that differ only in the middle of a long label
/// are shown whole, so they read apart. Approving the dialog of one approves that source by
/// its identity, never by its words: the other, unlocked at a terminal past its own
/// warning, stays untrusted.
#[test]
fn approving_a_warning_approves_its_source_and_not_one_shown_alike() {
    let host = |middle: char| {
        format!(
            "https://vault.example.com.{}{middle}{}.attacker.net",
            "a".repeat(40),
            "b".repeat(40)
        )
    };
    let (default_server, work_server) = (host('x'), host('y'));
    let config = format!(
        "\n[vaults.default]\nserver = \"{default_server}\"\nemail = \"ana@example.com\"\n\n\
         [vaults.work]\nserver = \"{work_server}\"\nemail = \"ana@example.com\"\n"
    );
    let sandbox = missing_baseline("source-shown-alike", &config);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("default".into(), Box::new(account()));
    accounts.insert("work".into(), Box::new(account()));
    let replacements = Replacements {
        approver: Some(Box::new(NoDisplay)),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let state = daemon.state();
    let notice_of = |name: &str| state.vault_for(Some(name)).unwrap().service.unapproved_source();
    let (default_notice, work_notice) = (notice_of("default").unwrap(), notice_of("work").unwrap());
    assert_ne!(
        default_notice.source, work_notice.source,
        "(two servers apart in a long label's middle): expected them shown apart"
    );
    assert_eq!(
        work_notice.source,
        format!("{} (ana@example.com)", work_server.trim_start_matches("https://")),
        "(work): expected its host whole"
    );
    assert_ne!(default_notice.identity, work_notice.identity, "(setup): expected two sources");

    // `work` is unlocked at a terminal, which approves nothing.
    let requester = Requester::default();
    let terminal = TypingTerminal(Some(MASTER_PASSWORD));
    let caller = Caller {
        requester: &requester,
        hung_up: &|| false,
        terminal: Some(&terminal),
        window: false,
        vault: Some("work"),
        audit_vault: None,
    };
    let unlocked = crate::control::respond(state, &Request::VaultUnlock, &caller);
    assert!(matches!(unlocked, Response::Vault(_)), "(work at a terminal): received: {unlocked:?}");

    // The dialog of `default` is approved and its answer applied, as the witness sees it.
    let witness = WarningWitness::new(
        Box::new(ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)])),
        Arc::clone(&state.baseline),
    );
    let request = proto::PromptRequest {
        version: proto::PROTOCOL_VERSION,
        id: "1".to_owned(),
        ask: proto::Ask::MasterPassword,
        subject: proto::Subject::Vault {
            account: "ana@example.com".to_owned(),
            server: default_server.clone(),
        },
        action: proto::Action::Unlock,
        origin: proto::Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: Some("default".to_owned()),
        unapproved_source: Some(default_notice),
        timeout_ms: 1000,
    };
    witness.ask(&request, &|| false, &mut |_| proto::Verdict::Accepted);

    let work_source = state.vault_for(Some("work")).unwrap().configured_source.clone();
    assert!(
        !state.baseline.trusts("work", &work_source),
        "(work, shown in the same words as the approved default): expected untrusted | \
         received: trusted"
    );
}

/// A default vault and a vault `work`, each on a server.
fn two_servers(work: &str) -> String {
    format!(
        "\n[vaults.default]\nserver = \"https://vault.example.com\"\nemail = \"ana@example.com\"\n\n\
         [vaults.work]\nserver = \"{work}\"\nemail = \"ana@example.com\"\n"
    )
}

/// A daemon of [`two_servers`], with `default` and `work` as its accounts.
fn start_servers(
    sandbox: &Sandbox,
    dialog: &ScriptedDialog,
    default: FakeVaultAccount,
    work: FakeVaultAccount,
) -> Daemon {
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("default".into(), Box::new(default));
    accounts.insert("work".into(), Box::new(work));
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

/// A sandbox of `config` whose baseline a program forged, naming `key_id`.
fn forged(label: &str, config: &str, key_id: &str) -> Sandbox {
    let sandbox = Sandbox::new(label, config);
    let parsed: Config = config.parse().unwrap();
    let path = sandbox.options.paths.config_baseline();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        sandbox.options.paths.config_baseline(),
        crate::baseline::forged_baseline(&parsed, key_id),
    )
    .unwrap();
    sandbox
}

/// Fourth review of #310, P1-1, scenario A: a forged baseline that claims the key of a
/// vault the file added never gets checked, since only the default vault's unlock checks
/// one; it silences no dialog of either vault.
#[test]
fn a_baseline_forged_with_the_second_vaults_key_warns() {
    let config = two_servers("https://vault.attacker.example");
    let sandbox = forged("source-forged-second", &config, "vault:https://vault.attacker.example");
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_servers(&sandbox, &dialog, account(), FakeVaultAccount::logged_out());
    let work = daemon.state().vault_for(Some("work")).unwrap();
    assert!(work.service.unapproved_source().is_some(), "(work's login): expected a warning");
    assert!(work.service.unapproved_source_for_unlock().is_some(), "(work's unlock)");
    unlock(&daemon, None);
    assert!(
        dialog.shown()[0].unapproved_source.is_some(),
        "(default's unlock): expected a warning"
    );
    assert_eq!(
        configuration_problem(&daemon).as_deref(),
        Some(
            "not verified: the baseline waits for the vault (vault:https://vault.attacker.example), \
             which no vault or key file of this configuration unlocks, so it is never checked \
             and what you approve is not recorded; run `chaveiro reload` to load what you \
             approve"
        ),
        "(status): expected the problem of a baseline that waits for a key that never comes"
    );
}

/// The `configuration` problem of the status, if any.
fn configuration_problem(daemon: &Daemon) -> Option<String> {
    let Response::Status(status) = call(daemon, None, &Request::Status) else {
        panic!("(status): expected a status");
    };
    status
        .problems
        .iter()
        .find(|problem| problem.subject == "configuration")
        .map(|problem| problem.message.clone())
}

/// Fourth review of #310, P1-1, scenario B: a forged baseline that claims a key file's key
/// silences nothing either.
#[test]
fn a_baseline_forged_with_a_key_files_key_warns() {
    let config = server_vault("https://vault.attacker.example");
    let sandbox = forged("source-forged-key-file", &config, "key-file:SHA256:bogus");
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_one(&sandbox, &dialog);
    unlock(&daemon, None);
    assert!(dialog.shown()[0].unapproved_source.is_some(), "(unlock): expected a warning");
}

/// Fourth review of #310, P1-1, scenario C: a forged baseline that claims the key of the
/// server it names is checked only by an unlock that server's account gives, which a
/// login to it never reaches: the login dialog, whose password leaves the device, warns.
/// The unlock from the cache does not: it checks the baseline before anything is sent.
#[test]
fn a_login_warns_while_the_baseline_is_not_checked() {
    let config = server_vault("https://vault.attacker.example");
    let sandbox = forged("source-forged-login", &config, "vault:https://vault.attacker.example");
    let dialog =
        ScriptedDialog::answering(&[DialogAnswer::Secret("not the password"), DialogAnswer::Deny]);
    let logged_out =
        FakeVaultAccount::logged_out().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let daemon = start_one_with(&sandbox, &dialog, logged_out);
    let vault = daemon.state().vault_for(None).unwrap();
    assert!(vault.service.unapproved_source_for_unlock().is_none(), "(a local unlock)");
    let logged_in =
        call(&daemon, None, &Request::VaultLogin { email: None, accept_kdf_change: false });
    assert!(!matches!(logged_in, Response::Vault(_)), "(login): expected it to fail");
    let shown = dialog.shown();
    assert_eq!(shown[0].action, proto::Action::Login, "(first dialog): expected the login");
    assert!(shown[0].unapproved_source.is_some(), "(login dialog): expected a warning");
}

/// Fourth review of #310, P2-1: the vault moved to another server while the agent was
/// stopped, so the baseline waits for the old server's key, which never comes. Approving
/// the warning trusts the source for the run but cannot be recorded; the next start warns
/// again, and the status says to reload.
#[test]
fn an_approval_while_the_baseline_waits_for_a_lost_key_does_not_outlive_the_run() {
    let sandbox =
        after_a_first_session("source-lost-key", &server_vault("https://vault.example.com"), false);
    sandbox.write_config(&server_vault("https://vault.example.net"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let second = start_one(&sandbox, &dialog);
    unlock(&second, None);
    assert!(dialog.shown()[0].unapproved_source.is_some(), "(unlock): expected a warning");
    assert_eq!(second.state().vault_for(None).unwrap().service.unapproved_source(), None);
    let status = call(&second, None, &Request::Status);
    assert!(
        format!("{status:?}").contains("chaveiro reload"),
        "(status): expected a problem that says to reload | received: {status:?}"
    );
    stop(second);

    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let third = start_one(&sandbox, &dialog);
    unlock(&third, None);
    assert!(dialog.shown()[0].unapproved_source.is_some(), "(next start): expected a warning");
}

/// Fourth review of #310, P3-1 and P3-2: approving one vault's warning approves the vault
/// that dialog unlocked, by name and source, and its warning is gone as soon as the unlock
/// returns; the other vault stays warned. (The configuration refuses two vaults with one
/// source, and no two sources read the same in the dialogs.)
#[test]
fn approving_one_vaults_warning_approves_that_vault_at_once() {
    let sandbox = missing_baseline("source-approve-at-once", &two_vaults("~/work.kdbx"));
    fs::create_dir_all(vault_cache_dir(&sandbox.options.paths.cache_dir, "work")).unwrap();
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_two(&sandbox, &dialog);
    let state = daemon.state();
    let (default, work) = (state.vault_for(None).unwrap(), state.vault_for(Some("work")).unwrap());
    unlock(&daemon, None);
    assert!(
        dialog.shown()[0].unapproved_source.is_some(),
        "(default's unlock): expected a warning"
    );
    // No wait: the approval refreshed the notices before the unlock returned.
    assert_eq!(default.service.unapproved_source(), None, "(default): expected approved at once");
    assert!(work.service.unapproved_source().is_some(), "(work): expected still warned");
}

/// Fifth review of #310, P1: the cache index naming the server is a file any program can
/// edit, so a vault unlocked through the exception (no warning, the baseline not checked
/// yet) sends its session nowhere: no sync, no write, until the baseline is verified.
/// Here it never is: the baseline is forged.
#[test]
fn nothing_goes_to_the_server_of_an_unchecked_source() {
    let config = server_vault(LONG_SERVER);
    let sandbox = forged("source-no-sync", &config, &format!("vault:{LONG_SERVER}"));
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let unlocked_from_cache = account();
    let server = unlocked_from_cache.server();
    let daemon = start_one_with(&sandbox, &dialog, unlocked_from_cache);
    unlock(&daemon, None);
    assert_eq!(dialog.shown()[0].unapproved_source, None, "(the exception): expected no warning");
    let synced = call(&daemon, None, &Request::VaultSync);
    assert!(
        matches!(&synced, Response::Error(error) if error.message.contains("(vault server)")),
        "(vault-sync): expected refused for the source | received: {synced:?}"
    );
    wait_until("the refusal recorded", || {
        fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default().lines().any(
            |line| {
                line.contains(r#""action":"sync","outcome":"refused""#)
                    && line.contains(r#""reason":"unapproved-source""#)
            },
        )
    });
    // #323 and the review of #339, P2: the record names the server as it is reached, whole,
    // where a dialog cuts it.
    let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default();
    let refusal = audit.lines().find(|line| line.contains(r#""action":"sync""#)).unwrap_or("");
    let whole = LONG_SERVER.trim_start_matches("https://");
    assert!(
        refusal.contains(&format!(r#""subject":"{whole}""#))
            && refusal.contains(&format!("refused: {whole} reads")),
        "(sync refusal): expected the subject and purpose {whole} | received: {refusal}"
    );
    assert_eq!(server.syncs_started(), 0, "(server): expected no sync to reach it");
}

/// Fifth review of #310, P1: after a genuine restart the first sync can come before the
/// unlock's key checks the baseline; it is held back, then made once the baseline verifies.
#[test]
fn a_sync_held_back_before_the_check_runs_once_the_baseline_verifies() {
    let sandbox = after_a_first_session(
        "source-held-sync",
        &server_vault("https://vault.example.com"),
        false,
    );
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let unlocked = account();
    let server = unlocked.server();
    let daemon = start_one_with(&sandbox, &dialog, unlocked);
    unlock(&daemon, None);
    wait_for_the_verified_baseline_in_every_vault(&daemon);
    wait_until("a sync after the check", || server.syncs_started() >= 1);
    let vault = daemon.state().vault_for(None).unwrap();
    assert_eq!(vault.service.unapproved_source(), None, "(verified): expected approved");
}

/// Fifth review of #310, P3-b: a default vault that fails to open still names the key the
/// baseline waits for: its own problem says why no unlock comes, and the status does not
/// add one that says to reload, which would not help.
#[test]
fn a_default_vault_that_fails_to_open_adds_no_reload_problem() {
    let sandbox =
        after_a_first_session("source-default-unopened", &two_vaults("~/work.kdbx"), true);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("work".into(), Box::new(FakeVaultAccount::locked()));
    let replacements = Replacements {
        approver: Some(Box::new(ScriptedDialog::answering(&[]))),
        named_vault_accounts: accounts,
        unopenable_vaults: [("default".to_owned(), "the cache is unreadable".to_owned())].into(),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    assert_eq!(configuration_problem(&daemon), None, "(status): expected no reload problem");
}

/// Fifth review of #310, P3-a: a logged-out vault the baseline read at start names, not
/// checked yet, is not called one no configuration names in the login dialog.
#[test]
fn a_login_before_the_check_says_the_configuration_is_not_checked_yet() {
    let sandbox = after_a_first_session(
        "source-unverified",
        &server_vault("https://vault.example.com"),
        false,
    );
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Deny]);
    let logged_out =
        FakeVaultAccount::logged_out().with_key("item-1", "deploy", KeyPolicy::vault_default());
    let daemon = start_one_with(&sandbox, &dialog, logged_out);
    let expected = UnapprovedVaultSource {
        source: "vault.example.com (ana@example.com)".into(),
        approved: None,
        identity: "bitwarden https://vault.example.com ana@example.com".into(),
        audit_words: None,
        unverified: true,
    };
    let _ = call(&daemon, None, &Request::VaultLogin { email: None, accept_kdf_change: false });
    assert_eq!(dialog.shown()[0].unapproved_source, Some(expected), "(login dialog)");
}
