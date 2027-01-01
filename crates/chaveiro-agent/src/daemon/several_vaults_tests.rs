// SPDX-License-Identifier: GPL-3.0-or-later

//! #208: a daemon with several vaults keeps one state for each. An unlock, a lock, a
//! wrong password, a timer or a session event of one vault leaves the others as they are.

use std::collections::{BTreeMap, BTreeSet};
use std::thread;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_proto::{Request, Response};
use chaveiro_ssh::agent::Requester;

use super::tests::{Sandbox, config_with_key, listed_keys, sign_a_file_with};
use super::*;
use crate::test_support::{
    DialogAnswer, ScriptedDialog, audit_lines, client_caller, start_with, wait_until,
};
use crate::vault::VaultSshKey;
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, fixture};

/// Two vaults: `home` on a server, locking on a screen lock, and `work` in a database
/// that nothing but a lock request closes.
const TWO_VAULTS: &str = "
[vaults.home]
server = \"https://vault.example.com\"
lock_after = \"never\"
relock_on = [\"screen-lock\"]

[vaults.work]
kind = \"keepass\"
path = \"~/work.kdbx\"
lock_after = \"never\"
relock_on = []
";

/// A locked account holding one SSH key, `name`, from the key fixture `fixture_name`.
fn account_with(name: &str, fixture_name: &str) -> FakeVaultAccount {
    // Its own key turns its events off, so only the vault's table decides.
    let policy = KeyPolicy { relock_on: BTreeSet::new(), ..KeyPolicy::vault_default() };
    let key = VaultSshKey {
        id: format!("item-{name}"),
        name: name.to_owned(),
        public_key: Some(fixture(&format!("{fixture_name}.pub"))),
        policy: Some(policy),
    };
    FakeVaultAccount::locked().with_item(key, &fixture(fixture_name))
}

/// A daemon of `config` whose vault `home` holds the key `deploy` and `work` the key
/// `build`, asking through `dialog`.
fn start_two(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("home".into(), Box::new(account_with("deploy", "id_ed25519_plain")));
    accounts.insert("work".into(), Box::new(account_with("build", "id_ed25519_plain_second")));
    let replacements = Replacements { named_vault_accounts: accounts, ..Replacements::default() };
    start_with(sandbox, dialog, replacements)
}

/// Answers `request` for the vault called `vault`, or the default one.
fn call(daemon: &Daemon, vault: Option<&str>, request: &Request) -> Response {
    let requester = Requester::default();
    let caller = Caller { vault, ..client_caller(&requester) };
    crate::control::respond(daemon.state(), request, &caller)
}

fn named<'a>(daemon: &'a Daemon, name: &str) -> &'a OpenVault {
    daemon.state().vault_for(Some(name)).unwrap()
}

#[test]
fn each_vault_of_the_file_is_opened_with_its_keys_in_the_order_of_the_file() {
    let sandbox = Sandbox::new("vaults-open", &format!("{}{TWO_VAULTS}", config_with_key("file")));
    let daemon = start_two(&sandbox, &ScriptedDialog::default());
    let names: Vec<&str> =
        daemon.state().vaults().iter().map(|vault| vault.name.as_str()).collect();
    assert_eq!(names, ["home", "work"], "(vaults): expected the order of the file");
    let served: Vec<String> = daemon.agent().statuses().into_iter().map(|key| key.name).collect();
    assert_eq!(served, ["file", "deploy", "build"], "(served keys): expected each vault's");
    let home = named(&daemon, "home");
    let work = named(&daemon, "work");
    let fingerprint_of = |name: &str| {
        let statuses = daemon.agent().statuses();
        statuses.iter().find(|key| key.name == name).unwrap().public.fingerprint.clone()
    };
    assert!(home.holds_key(&fingerprint_of("deploy")) && !home.holds_key(&fingerprint_of("build")));
    assert!(work.holds_key(&fingerprint_of("build")) && !work.holds_key(&fingerprint_of("deploy")));
    // Several vaults and none called `default`: a request that names none is refused.
    let error = daemon.state().vault_for(None).err().unwrap();
    assert_eq!(
        error.message,
        "(vault): expected the name of the vault, one of \"home\" | \"work\" | received: none; \
         the file names several and none is called \"default\"; call the one a request \
         without a name is for [vaults.default]"
    );
    let error = daemon.state().vault_for(Some("office")).err().unwrap();
    assert!(
        error.message.starts_with(
            "(vault \"office\"): expected one of \"home\" | \"work\" | received: \"office\""
        ),
        "(unknown vault): received: {}",
        error.message
    );
}

#[test]
fn an_unlock_a_wrong_password_and_a_lock_change_only_the_vault_they_name() {
    let sandbox = Sandbox::new("vaults-apart", &format!("{}{TWO_VAULTS}", config_with_key("file")));
    let dialog = ScriptedDialog::answering(&[
        // `work`: a wrong password, then the dialog is closed.
        DialogAnswer::Secret("not the password"),
        DialogAnswer::Deny,
        // `home`: the password.
        DialogAnswer::Secret(MASTER_PASSWORD),
        // `work`: the password.
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let daemon = start_two(&sandbox, &dialog);
    let (home, work) = (named(&daemon, "home"), named(&daemon, "work"));

    let refused = call(&daemon, Some("work"), &Request::VaultUnlock);
    assert!(matches!(refused, Response::Error(_)), "(wrong password): received: {refused:?}");
    assert!(!home.service.state().is_unlocked() && !work.service.state().is_unlocked());

    let unlocked = call(&daemon, Some("home"), &Request::VaultUnlock);
    assert!(
        matches!(&unlocked, Response::Vault(status) if status.server == "https://vault.example.com"),
        "(vault unlock home): expected the status of home | received: {unlocked:?}"
    );
    assert!(home.service.state().is_unlocked(), "(home): expected unlocked");
    assert!(!work.service.state().is_unlocked(), "(work): expected still locked");
    // Each dialog named its own vault.
    let servers: Vec<String> = dialog
        .shown()
        .iter()
        .map(|shown| match &shown.subject {
            chaveiro_prompt_proto::Subject::Vault { server, .. } => server.clone(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(servers, ["~/work.kdbx", "vault.example.com"]);
    let named: Vec<Option<String>> = dialog.shown().into_iter().map(|shown| shown.vault).collect();
    assert_eq!(
        named,
        [Some("work".to_owned()), Some("home".to_owned())],
        "(dialogs beside two vaults): expected each to name the vault it unlocks"
    );

    let unlocked = call(&daemon, Some("work"), &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock work): received: {unlocked:?}");
    let locked = call(&daemon, Some("home"), &Request::VaultLock);
    assert!(matches!(locked, Response::Vault(_)), "(vault lock home): received: {locked:?}");
    assert!(!home.service.state().is_unlocked(), "(home): expected locked");
    assert!(work.service.state().is_unlocked(), "(work): expected still unlocked");

    // The records of a named vault say which one.
    let audit = audit_lines(&sandbox);
    let unlock_of = |vault: &str| {
        audit.iter().any(|line| {
            line.contains(r#""action":"unlock""#)
                && line.contains(r#""outcome":"allowed""#)
                && line.contains(&format!(r#""vault":"{vault}""#))
        })
    };
    assert!(unlock_of("home") && unlock_of("work"), "(audit): expected both unlocks | {audit:?}");
    // The dialog closed after the wrong password: work's unlock is denied, not home's.
    let denied: Vec<&String> =
        audit.iter().filter(|line| line.contains(r#""outcome":"denied""#)).collect();
    assert!(
        denied.len() == 1 && denied[0].contains(r#""vault":"work""#),
        "(audit): expected one denied unlock, of work | received: {denied:?}"
    );

    // A lock request that names no vault locks every one.
    call(&daemon, Some("home"), &Request::VaultUnlock);
    let all = call(&daemon, None, &Request::VaultLock);
    assert!(matches!(all, Response::Vault(_)), "(vault lock): received: {all:?}");
    assert!(!home.service.state().is_unlocked() && !work.service.state().is_unlocked());
}

/// #208 part 4: a client hears which vault changed, so a window reads again that one's
/// items and leaves the other's alone.
#[test]
fn the_event_of_a_vault_change_names_the_vault() {
    let sandbox = Sandbox::new("vaults-events", TWO_VAULTS);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_two(&sandbox, &dialog);
    let subscription = daemon.state().events.subscribe(None).unwrap();

    let unlocked = call(&daemon, Some("work"), &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock work): received: {unlocked:?}");
    let expected = Event::Vault {
        change: chaveiro_proto::VaultChange::Unlocked,
        vault: Some("work".to_owned()),
    };
    let heard = std::cell::RefCell::new(Vec::new());
    wait_until("the unlock event of work", || {
        heard.borrow_mut().extend(subscription.queued());
        heard.borrow().contains(&expected)
    });
    // The sync after the unlock may follow with events of its own: every one names work.
    let heard = heard.into_inner();
    let named: Vec<Option<&str>> = heard
        .iter()
        .filter_map(|event| match event {
            Event::Vault { vault, .. } => Some(vault.as_deref()),
            _ => None,
        })
        .collect();
    assert!(
        named.iter().all(|vault| *vault == Some("work")),
        "(unlock of work): expected every vault event to name work | received: {heard:?}"
    );
}

#[test]
fn a_session_event_locks_only_the_vaults_whose_table_names_it() {
    let sandbox = Sandbox::new("vaults-session", TWO_VAULTS);
    let daemon = start_two(&sandbox, &ScriptedDialog::default());
    let (home, work) = (named(&daemon, "home"), named(&daemon, "work"));
    home.service.prove_password(MASTER_PASSWORD).unwrap();
    work.service.prove_password(MASTER_PASSWORD).unwrap();
    // Until the list is rebuilt from the open vaults, the keys have the cautious policy
    // of a locked one, which locks on every event.
    wait_until("the key list rebuilt after the unlocks", || {
        daemon.agent().statuses().iter().all(|key| key.policy.relock_on.is_empty())
    });

    on_session_event(daemon.state(), SessionEvent::Locked);
    assert!(!home.service.state().is_unlocked(), "(screen lock): expected home locked");
    assert!(work.service.state().is_unlocked(), "(screen lock): expected work still open");
    let audit = audit_lines(&sandbox);
    let last = audit.last().map(String::as_str).unwrap_or_default();
    assert!(
        last.contains(r#""reason":"screen-lock""#) && last.contains(r#""vault":"home""#),
        "(audit): expected the screen lock of home | received: {last}"
    );
}

#[test]
fn a_vault_s_timer_follows_its_own_table() {
    let config = TWO_VAULTS.replacen("lock_after = \"never\"", "lock_after = \"1s\"", 1);
    let sandbox = Sandbox::new("vaults-idle", &config);
    let daemon = start_two(&sandbox, &ScriptedDialog::default());
    assert_eq!(daemon.state().vault_lock_after("home"), Some(Duration::from_secs(1)));
    assert_eq!(daemon.state().vault_lock_after("work"), None);
    let (home, work) = (named(&daemon, "home"), named(&daemon, "work"));
    home.service.prove_password(MASTER_PASSWORD).unwrap();
    work.service.prove_password(MASTER_PASSWORD).unwrap();
    wait_until("home locked when its time is up", || !home.service.state().is_unlocked());
    assert!(work.service.state().is_unlocked(), "(work, lock_after never): expected open");
}

#[test]
fn the_default_vault_keeps_the_cache_directory_of_a_vault_table() {
    let cache = Path::new("cache");
    assert_eq!(vault_cache_dir(cache, "default"), cache.join("vault"));
    assert_eq!(vault_cache_dir(cache, "work"), cache.join("vaults").join("work"));
}

#[test]
fn a_vault_table_reads_as_the_default_vault_and_its_records_name_none() {
    let config = "\n[vault]\nserver = \"https://vault.example.com\"\n";
    let sandbox = Sandbox::new("vaults-single", config);
    let account = account_with("deploy", "id_ed25519_plain");
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(account)),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let default = daemon.state().vault_for(None).unwrap();
    assert_eq!((default.name.as_str(), default.named_table), ("default", false));
    assert!(matches!(call(&daemon, None, &Request::VaultUnlock), Response::Vault(_)));
    let named: Vec<Option<String>> = dialog.shown().into_iter().map(|shown| shown.vault).collect();
    assert_eq!(named, [None], "(dialog of the only vault): expected no vault name, as before");
    let audit = audit_lines(&sandbox);
    assert!(
        audit.iter().any(|line| line.contains(r#""action":"unlock""#)),
        "(audit): expected the unlock | received: {audit:?}"
    );
    assert!(
        audit.iter().all(|line| !line.contains(r#""vault":"#)),
        "(audit of a [vault] table): expected no vault name | received: {audit:?}"
    );
}

/// #208: the vaults are opened at start; a file that points one elsewhere, drops one or
/// adds one is reported under that vault's table until a restart.
#[test]
fn a_vault_changed_in_the_file_is_reported_under_its_table() {
    let sandbox = Sandbox::new("vaults-fixed", TWO_VAULTS);
    let daemon = start_two(&sandbox, &ScriptedDialog::default());
    let problems_of = |text: &str| -> Vec<(String, String)> {
        let config: Config = text.parse().unwrap();
        daemon
            .state()
            .fixed_at_start_problems(&config)
            .into_iter()
            .map(|problem| (problem.name, problem.message))
            .collect()
    };
    assert_eq!(problems_of(TWO_VAULTS), [], "(the file as at start): expected nothing");
    let moved = TWO_VAULTS.replace("~/work.kdbx", "~/other.kdbx");
    assert_eq!(
        problems_of(&moved),
        [(
            "vaults.work.path".to_owned(),
            "changed to ~/other.kdbx; the daemon keeps ~/work.kdbx until it is restarted"
                .to_owned()
        )]
    );
    let added = format!("{TWO_VAULTS}\n[vaults.extra]\nserver = \"https://extra.example.com\"\n");
    assert_eq!(
        problems_of(&added),
        [(
            "vaults.extra.server".to_owned(),
            "changed to https://extra.example.com; the daemon keeps no vault until it is \
             restarted"
                .to_owned()
        )]
    );
    let dropped = "[vaults.home]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
                   relock_on = [\"screen-lock\"]\n";
    assert_eq!(
        problems_of(dropped),
        [(
            "vaults.work.path".to_owned(),
            "changed to no vault; the daemon keeps ~/work.kdbx until it is restarted".to_owned()
        )]
    );
}

/// The other settings of a database are read at start too: a reload that changed one and
/// said nothing left the user with the refusal they had just followed.
#[test]
fn a_keepass_setting_changed_in_the_file_is_reported_until_a_restart() {
    let sandbox = Sandbox::new("vaults-keepass-settings", TWO_VAULTS);
    let daemon = start_two(&sandbox, &ScriptedDialog::default());
    let reported = |work: &str| -> Vec<(String, String)> {
        let text = TWO_VAULTS.replace("path = \"~/work.kdbx\"\n", work);
        daemon
            .state()
            .fixed_at_start_problems(&text.parse().unwrap())
            .into_iter()
            .map(|problem| (problem.name, problem.message))
            .collect()
    };
    let waits = |setting: &str| {
        let message = "changed; the daemon keeps the value it started with until it is restarted";
        (format!("vaults.work.{setting}"), message.to_owned())
    };
    assert_eq!(
        reported(
            "path = \"~/work.kdbx\"\nkey_file = \"~/work.keyx\"\naccept_weak_kdf = true\n\
             backups = 3\n"
        ),
        [waits("key_file"), waits("accept_weak_kdf"), waits("backups")]
    );
    // The defaults written out change nothing.
    assert_eq!(reported("path = \"~/work.kdbx\"\naccept_weak_kdf = false\nbackups = 10\n"), []);
    // Another database is the one change to report: its settings are its own.
    let moved: Vec<String> = reported("path = \"~/other.kdbx\"\naccept_weak_kdf = true\n")
        .into_iter()
        .map(|(setting, _)| setting)
        .collect();
    assert_eq!(moved, ["vaults.work.path"]);
}

/// #208: a vault the file drops is named by the table and the setting it had at start:
/// `vault.server` for a `[vault]` table, whatever tables the file has now. Naming the
/// table from the file as it is now said `vaults.default.server`.
#[test]
fn a_vault_dropped_from_the_file_is_reported_under_the_table_it_had() {
    let sandbox =
        Sandbox::new("vaults-dropped-table", "[vault]\nserver = \"https://vault.example.com\"\n");
    let replacements = Replacements {
        vault_account: Some(Box::new(FakeVaultAccount::locked())),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let config: Config =
        "[vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n".parse().unwrap();
    let names: Vec<String> = daemon
        .state()
        .fixed_at_start_problems(&config)
        .into_iter()
        .map(|problem| problem.name)
        .collect();
    assert_eq!(
        names,
        ["vaults.work.path", "vault.server"],
        "(problems): expected work as added and the [vault] dropped under its own table"
    );
}

/// #208: with `[vaults.default]` and `[vaults.work]`, a default vault that did not open is
/// refused by its name. Looking only at the vaults that opened sent requests without a
/// name, writes included, to `work`, and had `work`'s key seal the baseline.
#[test]
fn a_default_vault_that_did_not_open_is_refused_and_never_stood_in_for() {
    let config = "
[vaults.default]
server = \"https://vault.example.com\"

[vaults.work]
kind = \"keepass\"
path = \"~/work.kdbx\"
lock_after = \"never\"
";
    let sandbox = Sandbox::new("vaults-default-failed", config);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("work".into(), Box::new(account_with("build", "id_ed25519_plain_second")));
    let replacements = Replacements {
        approver: Some(Box::new(ScriptedDialog::answering(&[DialogAnswer::Secret(
            MASTER_PASSWORD,
        )]))),
        named_vault_accounts: accounts,
        unopenable_vaults: BTreeMap::from([(
            "default".to_owned(),
            "the cache directory could not be created".to_owned(),
        )]),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let names: Vec<&str> =
        daemon.state().vaults().iter().map(|vault| vault.name.as_str()).collect();
    assert_eq!(names, ["work"], "(vaults opened): expected work alone");

    let refused = call(&daemon, None, &Request::VaultUnlock);
    let Response::Error(error) = &refused else {
        panic!(
            "(unlock without a name): expected a refusal naming default | received: {refused:?}"
        );
    };
    assert_eq!(error.code, ErrorCode::NoVault);
    assert!(
        error.message.starts_with(
            "(vault \"default\"): expected a vault the agent opened at start | received: it \
             did not open: "
        ) && error.message.contains("the cache directory could not be created"),
        "(unlock without a name): received: {}",
        error.message
    );
    assert!(!named(&daemon, "work").service.state().is_unlocked(), "(work): expected locked");

    let unlocked = call(&daemon, Some("work"), &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(unlock work): received: {unlocked:?}");
    assert!(
        daemon.state().default_or_first_vault().is_none(),
        "(vault that seals the baseline): expected none while default is not open"
    );
    assert!(
        daemon.state().vault_key_for_baseline().is_none(),
        "(baseline key): expected none from work"
    );
}

/// #208: `home` locks on a suspend and `work` does not. Not everything locks, so the
/// hibernation note stays, and a suspend has `home` to lock, so the note on whether it
/// waits for the lock is given. Asking "every vault" for both left that note out.
#[test]
fn a_suspend_waits_for_the_lock_of_one_vault_that_locks_on_it() {
    let config = TWO_VAULTS.replace("relock_on = [\"screen-lock\"]", "relock_on = [\"suspend\"]");
    let sandbox = Sandbox::new("vaults-suspend-note", &config);
    // No keys: a served key's own `relock_on` would lock its vault on a suspend too.
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("home".into(), Box::new(FakeVaultAccount::locked()));
    accounts.insert("work".into(), Box::new(FakeVaultAccount::locked()));
    let replacements = Replacements { named_vault_accounts: accounts, ..Replacements::default() };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let served = daemon.state().served_keys();
    let context = crate::control::note_context_of(daemon.state(), &served);
    assert!(
        !context.everything_locks_on_suspend,
        "(everything locks on suspend): expected false, work does not | received: true"
    );
    assert!(
        context.suspend_wait.is_some(),
        "(suspend wait): expected the note, home locks on suspend | received: none"
    );
}

/// #208: `home` and `work` hold one key, and only `[keys.build]`, which names `work`,
/// tightens it. The key is served from `work` with that entry's gate, and its lock and
/// its count are `work`'s. Serving it from `home`, the first vault, dropped the gate.
#[test]
fn a_key_two_vaults_hold_is_served_from_the_vault_its_entry_names() {
    let config = format!(
        "{TWO_VAULTS}\n[keys.build]\nsource = \"vault\"\nvault = \"work\"\n\
         item_id = \"item-build\"\ngate = \"master\"\n"
    );
    let sandbox = Sandbox::new("vaults-shared-key", &config);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("home".into(), Box::new(account_with("deploy", "id_ed25519_plain")));
    accounts.insert("work".into(), Box::new(account_with("build", "id_ed25519_plain")));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let replacements = Replacements {
        approver: Some(Box::new(dialog)),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();

    let served: Vec<(String, String)> = daemon
        .agent()
        .statuses()
        .into_iter()
        .map(|key| (key.name, key.policy.gate.to_string()))
        .collect();
    assert_eq!(
        served,
        [("build".to_owned(), "master".to_owned())],
        "(served keys): expected the key once, under work's entry and its gate"
    );
    let fingerprint = daemon.agent().statuses()[0].public.fingerprint.clone();
    let home = named(&daemon, "home");
    let work = named(&daemon, "work");
    assert!(
        std::ptr::eq(daemon.state().vault_of_key(&fingerprint).unwrap(), work),
        "(vault of the key): expected work"
    );
    let count = |vault| commands::status_of(daemon.state(), vault).ssh_keys;
    assert_eq!((count(home), count(work)), (0, 1), "(keys counted): expected work's alone");

    for vault in ["home", "work"] {
        let unlocked = call(&daemon, Some(vault), &Request::VaultUnlock);
        assert!(matches!(unlocked, Response::Vault(_)), "(unlock {vault}): received: {unlocked:?}");
    }
    let locked = call(&daemon, None, &Request::SshLock { key: Some("build".into()) });
    assert!(matches!(locked, Response::SshLocked { .. }), "(ssh lock build): received: {locked:?}");
    assert!(home.service.state().is_unlocked(), "(home after ssh lock build): expected unlocked");
    assert!(!work.service.state().is_unlocked(), "(work after ssh lock build): expected locked");
}

/// #208: two vaults that name one database, `~/work.kdbx` and its absolute path, would
/// each lock and unlock apart from the other. The file cannot tell them apart without the
/// home folder; the agent opens the first and refuses the second.
#[test]
fn a_database_two_vaults_name_two_ways_opens_once() {
    // Longer than the 32 characters a sandbox keeps in its directory name, so the home below
    // can only come from the sandbox itself.
    let sandbox = Sandbox::new("vaults-one-database-named-two-ways", "");
    // The configuration names the sandbox's own home, which exists only after it is made.
    let config = format!(
        "[vaults.a]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
         [vaults.b]\nkind = \"keepass\"\npath = '{}'\n",
        sandbox.options.home.join("work.kdbx").display()
    );
    sandbox.write_config(&config);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("a".into(), Box::new(FakeVaultAccount::locked()));
    accounts.insert("b".into(), Box::new(FakeVaultAccount::locked()));
    let replacements = Replacements { named_vault_accounts: accounts, ..Replacements::default() };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let names: Vec<&str> =
        daemon.state().vaults().iter().map(|vault| vault.name.as_str()).collect();
    assert_eq!(names, ["a"], "(vaults opened): expected the first alone");
    let error = daemon.state().vault_for(Some("b")).err().unwrap();
    assert!(
        error.message.contains("expected a database no other vault opens"),
        "(vault b): expected refused as a's database | received: {}",
        error.message
    );
}

/// #208: two vaults on one server, `home` holding ana's account. Logging `work` in as
/// ana would share the account's session and its Windows Hello key, which is named
/// after the account: replacing it breaks home's quick unlock and `forget` deletes it.
#[test]
fn a_login_to_an_account_another_vault_holds_is_refused() {
    let config = "
[vaults.home]
server = \"https://vault.example.com\"

[vaults.work]
server = \"https://vault.example.com\"
";
    let sandbox = Sandbox::new("vaults-one-account", config);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("home".into(), Box::new(FakeVaultAccount::locked()));
    accounts.insert("work".into(), Box::new(FakeVaultAccount::logged_out()));
    let replacements = Replacements {
        approver: Some(Box::new(ScriptedDialog::answering(&[DialogAnswer::Secret(
            MASTER_PASSWORD,
        )]))),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let login =
        Request::VaultLogin { email: Some("ANA@example.com".into()), accept_kdf_change: false };
    let refused = call(&daemon, Some("work"), &login);
    let Response::Error(error) = &refused else {
        panic!("(work login as ana): expected a refusal | received: {refused:?}");
    };
    assert!(
        error.message.starts_with("(vault login): expected an account no other vault holds"),
        "(work login as ana): received: {}",
        error.message
    );
    assert!(
        matches!(
            named(&daemon, "work").service.state(),
            crate::vault::VaultState::LoggedOut { .. }
        ),
        "(work): expected still logged out"
    );
}

/// A command without the name acts on the default vault, which is not the one refused.
#[test]
fn a_refusal_of_a_locked_vault_names_it_in_the_command() {
    for (table, vault, command) in [
        ("vaults.work", Some("work"), "`chaveiro vault unlock --vault work`"),
        ("vault", None, "`chaveiro vault unlock`"),
    ] {
        let config = format!("[{table}]\nserver = \"https://vault.example.com\"\n");
        let sandbox = Sandbox::new(&format!("vaults-locked-hint-{table}"), &config);
        let name = vault.unwrap_or("default").to_owned();
        let replacements = Replacements {
            named_vault_accounts: BTreeMap::from([(
                name,
                Box::new(FakeVaultAccount::locked()) as Box<dyn VaultAccount>,
            )]),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        for request in [Request::VaultSync, Request::VaultTrash { item: "GitHub".into() }] {
            let Response::Error(error) = call(&daemon, vault, &request) else {
                panic!("({table}, {}): expected a refusal", request.name());
            };
            assert!(
                error.message.ends_with(&format!("locked; {command} first")),
                "({table}, {}): expected {command} | received: {}",
                request.name(),
                error.message
            );
        }
    }
}

/// The other commands a refusal suggests. Emptying the trash of the default vault, for a
/// delete refused in another one, would lose what is in it for good.
#[test]
fn what_a_refusal_suggests_is_for_the_vault_it_is_about() {
    let sandbox = Sandbox::new("vaults-hints", &format!("{}{TWO_VAULTS}", config_with_key("file")));
    let accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::from([
        ("home".into(), Box::new(account_with("deploy", "id_ed25519_plain")) as Box<_>),
        (
            "work".into(),
            Box::new(account_with("build", "id_ed25519_plain_second").already_unlocked()) as Box<_>,
        ),
    ]);
    let replacements = Replacements { named_vault_accounts: accounts, ..Replacements::default() };
    let daemon = start_with(&sandbox, &ScriptedDialog::default(), replacements);
    for (vault, request, command) in [
        (None, Request::SshUnlock { key: "deploy".into(), keep_for: None }, "unlock --vault home"),
        (None, Request::SshUnlock { key: "build".into(), keep_for: None }, "unlock --vault work"),
        (Some("work"), Request::VaultTrash { item: "gone".into() }, "list --vault work"),
        (Some("work"), Request::VaultDelete { item: "gone".into() }, "trash empty --vault work"),
    ] {
        let Response::Error(error) = call(&daemon, vault, &request) else {
            panic!("({}): expected a refusal", request.name());
        };
        assert!(
            error.message.contains(&format!("`chaveiro vault {command}`")),
            "({}): expected `chaveiro vault {command}` | received: {}",
            request.name(),
            error.message
        );
    }
}

/// #208: two logins to ana's account, `home` and `work` on one server, at once. The
/// second starts while the first one's dialog is open, so it checks before the first
/// holds the account. Checked apart from the login, both passed and both vaults held the
/// account and its one Windows Hello key; one login at a time refuses the second.
#[test]
fn two_logins_at_once_to_one_account_let_one_vault_hold_it() {
    let config = "
[vaults.home]
server = \"https://vault.example.com\"

[vaults.work]
server = \"https://vault.example.com\"
";
    let sandbox = Sandbox::new("vaults-logins-at-once", config);
    let mut accounts: BTreeMap<String, Box<dyn VaultAccount>> = BTreeMap::new();
    accounts.insert("home".into(), Box::new(FakeVaultAccount::logged_out()));
    accounts.insert("work".into(), Box::new(FakeVaultAccount::logged_out()));
    let dialog = ScriptedDialog::answering(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let (opened, first_dialog_open) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    dialog.while_open(move || {
        opened.send(()).unwrap();
        // Held open until the second login has had its look at the accounts.
        released.recv().unwrap();
    });
    let replacements = Replacements {
        approver: Some(Box::new(dialog)),
        named_vault_accounts: accounts,
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let state = daemon.state();
    let login_to = |vault: &str| {
        let requester = Requester::default();
        let caller = Caller { vault: Some(vault), ..client_caller(&requester) };
        let login =
            Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: false };
        crate::control::respond(state, &login, &caller)
    };
    let (first, second) = thread::scope(|scope| {
        let first = scope.spawn(|| login_to("home"));
        first_dialog_open.recv_timeout(Duration::from_secs(20)).unwrap();
        let second = scope.spawn(|| login_to("work"));
        // Long enough for the second login to get past any check made before the first
        // ends; it waits for the dialog after that.
        thread::sleep(Duration::from_millis(300));
        release.send(()).unwrap();
        (first.join().unwrap(), second.join().unwrap())
    });
    assert!(matches!(first, Response::Vault(_)), "(home login): received: {first:?}");
    let Response::Error(error) = &second else {
        panic!("(work login, at once): expected a refusal | received: {second:?}");
    };
    assert!(
        error.message.starts_with("(vault login): expected an account no other vault holds"),
        "(work login, at once): received: {}",
        error.message
    );
    assert!(
        matches!(
            named(&daemon, "work").service.state(),
            crate::vault::VaultState::LoggedOut { .. }
        ),
        "(work): expected still logged out"
    );
}

/// #208: `chaveiro status` lists every vault in the order of the file, with its name, its
/// state, its timer and the events that lock it, and keeps `vault` for the first one when
/// none is called `default`.
#[test]
fn the_status_has_a_row_for_each_vault_with_its_own_state_timer_and_events() {
    let config = TWO_VAULTS.replacen("lock_after = \"never\"", "lock_after = \"15m\"", 1);
    let sandbox = Sandbox::new("vaults-status", &config);
    let daemon =
        start_two(&sandbox, &ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]));
    let unlocked = call(&daemon, Some("work"), &Request::VaultUnlock);
    assert!(matches!(unlocked, Response::Vault(_)), "(vault unlock work): received: {unlocked:?}");

    let Response::Status(status) = call(&daemon, None, &Request::Status) else {
        panic!("(status): expected a status");
    };
    let rows: Vec<(&str, chaveiro_proto::VaultState, &str)> = status
        .vaults
        .iter()
        .map(|row| (row.name.as_str(), row.status.state, row.lock_after.as_str()))
        .collect();
    assert_eq!(
        rows,
        [
            ("home", chaveiro_proto::VaultState::Locked, "15m"),
            ("work", chaveiro_proto::VaultState::Unlocked, "never"),
        ],
        "(status rows): expected home locked and work unlocked, each with its own timer"
    );
    // Home's table locks on a screen lock; its key, whose policy is read at the unlock,
    // adds the defaults meanwhile. Work's table and unlocked key name no event.
    let (home, work) = (&status.vaults[0], &status.vaults[1]);
    assert!(
        home.relock_on.first().map(String::as_str) == Some("screen-lock"),
        "(home relock_on): expected screen-lock first | received: {:?}",
        home.relock_on
    );
    assert_eq!(work.relock_on, Vec::<String>::new(), "(work relock_on): expected none");
    assert_eq!(
        status.vault.as_ref().map(|vault| vault.server.as_str()),
        Some("https://vault.example.com"),
        "(status vault): expected the first vault, as before the rows"
    );
    assert_eq!(status.vault.as_ref(), Some(&status.vaults[0].status));
}

/// #208: the dialog of a vault key whose vault is locked names that vault, among several.
#[test]
fn the_signature_dialog_of_a_vault_key_names_its_vault() {
    let sandbox = Sandbox::new("vaults-sign-named", TWO_VAULTS);
    let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start_two(&sandbox, &dialog);
    let keys = listed_keys(&sandbox.request(&[11]));
    let (blob, _) = keys
        .iter()
        .find(|(_, name)| name == "build")
        .unwrap_or_else(|| panic!("(key list): expected work's key build | received: {keys:?}"));
    let reply = sign_a_file_with(&sandbox, blob);
    assert_eq!(reply[0], 14, "(sign with build): expected SIGN_RESPONSE 14 | received: {reply:?}");
    let named: Vec<Option<String>> = dialog.shown().into_iter().map(|shown| shown.vault).collect();
    assert_eq!(named, [Some("work".to_owned())], "(signature dialog): expected work named");
    drop(daemon);
}
