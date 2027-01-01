// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chaveiro_proto::{Request, Response};
use chaveiro_ssh::agent::Requester;
use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer as _;

use super::*;
use crate::control::respond;
use crate::daemon::tests::{Sandbox, VAULT_SECTION, config_with_key};
use crate::daemon::{Daemon, Replacements, StopReason};
use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller, expect_error};
use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, MASTER_PASSWORD, login_item};

const PAGE: &str = "https://github.example.com/login?token=secret-in-the-address";
const SITE: &str = "https://github.example.com";

/// A browser profile with its key, on a connection of its own.
struct FakeBrowser {
    key: SigningKey,
    session: BrowserSession,
}

impl FakeBrowser {
    /// `seed` picks the key: the same one on two connections is the same profile.
    fn connected(seed: u8) -> Self {
        Self { key: SigningKey::from_slice(&[seed; 32]).unwrap(), session: Default::default() }
    }

    fn call(&self, daemon: &Daemon, request: &Request) -> Response {
        let requester = Requester::default();
        let caller = Caller { browser: Some(&self.session), ..client_caller(&requester) };
        respond(daemon.state(), request, &caller)
    }

    /// Asks for the challenge and signs it.
    fn proof(&self, daemon: &Daemon) -> BrowserProof {
        let Response::BrowserChallenge { challenge } =
            self.call(daemon, &Request::BrowserChallenge)
        else {
            panic!("(browser challenge): expected one");
        };
        let mut signed = b"chaveiro browser extension v1\0".to_vec();
        signed.extend(BASE64.decode(challenge).unwrap());
        let signature: Signature = self.key.sign(&signed);
        BrowserProof {
            public_key: BASE64.encode(self.key.verifying_key().to_sec1_point(false).as_bytes()),
            signature: BASE64.encode(signature.to_bytes()),
        }
    }

    fn pair(&self, daemon: &Daemon, profile: &str) -> Response {
        let proof = self.proof(daemon);
        self.call(daemon, &Request::BrowserPair { proof, profile: profile.into() })
    }

    fn logins(&self, daemon: &Daemon, page: &str) -> Response {
        let proof = self.proof(daemon);
        self.call(daemon, &Request::BrowserLogins { proof, page: page.into() })
    }

    fn fill_request(&self, daemon: &Daemon, page: &str, item: &str) -> Request {
        let proof = self.proof(daemon);
        Request::BrowserFill { proof, page: page.into(), item: item.into() }
    }

    fn fill(&self, daemon: &Daemon, page: &str, item: &str) -> Response {
        self.call(daemon, &self.fill_request(daemon, page, item))
    }
}

/// GitHub (`item-2`) and Mail (`item-4`), a GitHub login that asks for the master password
/// (`item-5`) and one its organization hides (`item-6`).
fn account() -> FakeVaultAccount {
    let password = [(SecretField::Password, "hunter2")];
    let on_github = |id: &str, name: &str| {
        let mut item = login_item(id, name);
        item.uris = vec![SITE.to_owned()];
        item
    };
    let mut mail = login_item("item-4", "Mail");
    mail.uris = vec!["https://mail.example.net".to_owned()];
    let mut guarded = on_github("item-5", "Guarded");
    guarded.reprompt = true;
    let mut hidden = on_github("item-6", "Hidden");
    hidden.password_hidden = true;
    FakeVaultAccount::locked()
        .with_item_of(login_item("item-2", "GitHub"), &password)
        .with_item_of(mail, &password)
        .with_item_of(guarded, &password)
        .with_item_of(hidden, &password)
}

fn start(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(account())),
        ..Replacements::default()
    };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

fn sandbox(name: &str) -> Sandbox {
    Sandbox::new(name, &format!("{}{VAULT_SECTION}", config_with_key("work")))
}

/// The answers that unlock the vault and pair a browser, then `rest`.
fn paired_then(rest: &[DialogAnswer]) -> ScriptedDialog {
    let mut answers = vec![DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Approve];
    answers.extend_from_slice(rest);
    ScriptedDialog::answering(&answers)
}

/// A browser called Firefox, paired with the vault of `daemon`.
fn paired(daemon: &Daemon) -> FakeBrowser {
    let browser = FakeBrowser::connected(7);
    let response = browser.pair(daemon, "Firefox");
    assert!(matches!(response, Response::BrowserPaired(_)), "(pairing) received: {response:?}");
    browser
}

fn password_of(response: Response) -> String {
    match response {
        Response::VaultCredential(credential) => credential.password.expose().to_owned(),
        other => panic!("(browser fill): expected a password | received: {other:?}"),
    }
}

fn plain(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    respond(daemon.state(), request, &client_caller(&requester))
}

fn last_audit_line(sandbox: &Sandbox) -> String {
    let log = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default();
    log.lines().last().unwrap_or_default().to_owned()
}

#[test]
fn a_paired_browser_lists_the_logins_of_the_page_and_fills_the_one_picked() {
    let sandbox = sandbox("browser-fill");
    let dialog = paired_then(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    assert!(
        matches!(
            &dialog.shown()[1].action,
            prompt::Action::PairBrowser { profile, fingerprint }
                if profile == "Firefox" && fingerprint.starts_with("SHA256:")
        ),
        "received: {:?}",
        dialog.shown()[1].action
    );

    let Response::BrowserLogins { logins } = browser.logins(&daemon, PAGE) else {
        panic!("(browser logins): expected a list");
    };
    let names: Vec<&str> = logins.iter().map(|login| login.name.as_str()).collect();
    assert_eq!(names, ["GitHub", "Guarded"], "(logins of the page)");
    assert_eq!(logins[0].username.as_deref(), Some("ana"));

    let Response::VaultCredential(credential) = browser.fill(&daemon, PAGE, "item-2") else {
        panic!("(browser fill): expected the login");
    };
    assert_eq!(
        (credential.username.as_deref(), credential.password.expose()),
        (Some("ana"), "hunter2")
    );
    assert_eq!(
        dialog.shown()[2].action,
        prompt::Action::FillInBrowser {
            site: SITE.into(),
            profile: "Firefox".into(),
            until_locked: true
        }
    );
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains(r#""action":"reveal""#)
            && line.contains(&format!("password on {SITE} in Firefox"))
            && line.contains(r#""approval":"confirm""#),
        "received: {line}"
    );
    let log = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
    assert!(
        !log.contains("hunter2") && !log.contains("secret-in-the-address"),
        "(audit log): expected no password and no page address | received: {log}"
    );
}

#[test]
fn a_fill_is_allowed_again_for_that_login_site_and_profile_until_the_vault_locks() {
    let sandbox = sandbox("browser-again");
    let dialog = paired_then(&[
        DialogAnswer::Approve,
        DialogAnswer::Deny,
        DialogAnswer::Approve,
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Deny,
    ]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    password_of(browser.fill(&daemon, PAGE, "item-2"));
    // Another page of the site, on another connection of the same profile.
    let again = FakeBrowser::connected(7);
    password_of(again.fill(&daemon, &format!("{SITE}/settings"), "item-2"));
    assert_eq!(dialog.shown().len(), 3, "(second fill): expected no dialog");
    assert!(last_audit_line(&sandbox).contains(r#""approval":"until-locked""#));

    // Another host of the same domain is another site.
    let elsewhere = browser.fill(&daemon, "https://gist.example.com/", "item-2");
    expect_error(&elsewhere, ErrorCode::NotApproved, "user-denied");
    // Another profile asks for itself: here, to be paired.
    let other = FakeBrowser::connected(8);
    assert!(matches!(other.pair(&daemon, "Edge"), Response::BrowserPaired(_)));

    plain(&daemon, &Request::VaultLock);
    let after = browser.fill(&daemon, PAGE, "item-2");
    expect_error(&after, ErrorCode::NotApproved, "user-denied");
    assert_eq!(dialog.shown().len(), 7, "(after a lock): expected the password and the question");
}

#[test]
fn a_browser_that_is_not_paired_gets_no_dialog_and_no_login() {
    let sandbox = sandbox("browser-stranger");
    let dialog = paired_then(&[]);
    let daemon = start(&sandbox, &dialog);
    let stranger = FakeBrowser::connected(9);
    // Locked, then unlocked.
    let locked = stranger.fill(&daemon, PAGE, "item-2");
    expect_error(&locked, ErrorCode::NotAllowed, BROWSER_NOT_PAIRED_REASON);
    assert_eq!(dialog.shown().len(), 0, "(stranger, locked vault): expected no dialog");
    paired(&daemon);
    for response in [stranger.fill(&daemon, PAGE, "item-2"), stranger.logins(&daemon, PAGE)] {
        expect_error(&response, ErrorCode::NotAllowed, BROWSER_NOT_PAIRED_REASON);
    }
    assert_eq!(dialog.shown().len(), 2, "(stranger): expected no dialog of its own");
}

#[test]
fn a_proof_is_worth_nothing_without_the_key_or_on_another_connection() {
    let sandbox = sandbox("browser-proof");
    let daemon = start(&sandbox, &paired_then(&[]));
    let browser = paired(&daemon);
    let seen = browser.proof(&daemon);
    let list = |proof: BrowserProof| Request::BrowserLogins { proof, page: PAGE.into() };

    let other_connection = FakeBrowser::connected(7);
    let unasked = other_connection.call(&daemon, &list(seen.clone()));
    expect_error(&unasked, ErrorCode::NotAllowed, "no-challenge");
    other_connection.proof(&daemon);
    let replayed = other_connection.call(&daemon, &list(seen.clone()));
    expect_error(&replayed, ErrorCode::NotAllowed, "bad-proof");

    let other_key = FakeBrowser::connected(9).proof(&daemon);
    for (what, proof) in [
        (
            "another key's signature",
            BrowserProof { signature: other_key.signature, ..seen.clone() },
        ),
        ("not Base64", BrowserProof { signature: "?".into(), ..seen.clone() }),
        ("no key", BrowserProof { public_key: String::new(), ..seen }),
    ] {
        let response = browser.call(&daemon, &list(proof));
        assert!(
            matches!(&response, Response::Error(error) if error.reason.as_deref() == Some("bad-proof")),
            "({what}): expected bad-proof | received: {response:?}"
        );
    }
}

#[test]
fn an_item_of_another_site_is_refused_as_one_that_is_not_there() {
    let sandbox = sandbox("browser-other-site");
    let dialog = paired_then(&[]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    let refusals: Vec<Response> = [
        (PAGE, "no-such-item"),
        ("https://github.example.com.evil.test/", "item-2"),
        ("http://github.example.com/", "item-2"),
    ]
    .into_iter()
    .map(|(page, item)| browser.fill(&daemon, page, item))
    .collect();
    for refusal in &refusals {
        expect_error(refusal, ErrorCode::Failed, NO_LOGIN_REASON);
    }
    assert!(last_audit_line(&sandbox).contains(r#""outcome":"refused""#));
    let settings = browser.fill(&daemon, "about:blank", "item-2");
    expect_error(&settings, ErrorCode::Failed, "not-a-web-page");
    let secret = browser.fill(&daemon, "data:text/plain,a-sign-in-token", "item-2");
    expect_error(&secret, ErrorCode::Failed, "not-a-web-page");
    let record = last_audit_line(&sandbox);
    for part in [r#""outcome":"refused""#, r#""reason":"not-a-web-page""#, "SHA256:"] {
        assert!(record.contains(part), "(record): expected {part} | received: {record}");
    }
    assert!(!record.contains("a-sign-in-token"), "(record): expected no address | {record}");
    let hidden = browser.fill(&daemon, PAGE, "item-6");
    expect_error(&hidden, ErrorCode::Failed, "password-hidden");
    assert_eq!(dialog.shown().len(), 2, "(refused fills): expected no dialog");
}

#[test]
fn an_item_with_the_reprompt_asks_for_the_password_every_time() {
    let sandbox = sandbox("browser-reprompt");
    let dialog = paired_then(&[
        DialogAnswer::Secret(MASTER_PASSWORD),
        DialogAnswer::Secret(MASTER_PASSWORD),
    ]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    for _ in 0..2 {
        password_of(browser.fill(&daemon, PAGE, "item-5"));
    }
    let asked: Vec<_> = dialog.shown().iter().skip(2).map(|shown| shown.ask).collect();
    assert_eq!(asked, [prompt::Ask::MasterPassword; 2]);
}

#[test]
fn cli_gate_none_still_asks_about_the_first_fill() {
    let config = format!("{}{VAULT_SECTION}cli_gate = \"none\"\n", config_with_key("work"));
    let sandbox = Sandbox::new("browser-gate-none", &config);
    let dialog = paired_then(&[DialogAnswer::Deny]);
    let daemon = start(&sandbox, &dialog);
    let denied = paired(&daemon).fill(&daemon, PAGE, "item-2");
    expect_error(&denied, ErrorCode::NotApproved, "user-denied");
}

#[test]
fn a_revoked_browser_stops_and_the_others_go_on() {
    let sandbox = sandbox("browser-revoke");
    let dialog = paired_then(&[DialogAnswer::Approve, DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    let firefox = paired(&daemon);
    let edge = FakeBrowser::connected(8);
    edge.pair(&daemon, "Edge");
    password_of(firefox.fill(&daemon, PAGE, "item-2"));

    let revoked = plain(&daemon, &Request::BrowserRevoke { profile: "firefox".into() });
    assert!(
        matches!(&revoked, Response::BrowserRevoked(profile) if profile.name == "Firefox"),
        "received: {revoked:?}"
    );
    let after = firefox.fill(&daemon, PAGE, "item-2");
    expect_error(&after, ErrorCode::NotAllowed, BROWSER_NOT_PAIRED_REASON);
    assert!(matches!(edge.logins(&daemon, PAGE), Response::BrowserLogins { .. }));
    let unknown = plain(&daemon, &Request::BrowserRevoke { profile: "Firefox".into() });
    expect_error(&unknown, ErrorCode::Failed, "unknown-browser");
}

#[test]
fn a_browser_revoked_while_the_dialog_is_open_gets_nothing() {
    let sandbox = sandbox("browser-revoked-meanwhile");
    let dialog = paired_then(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    let mut control = sandbox.control();
    dialog.while_open(move || {
        control.call(&Request::BrowserRevoke { profile: "Firefox".into() }).unwrap();
    });
    let response = browser.fill(&daemon, PAGE, "item-2");
    expect_error(&response, ErrorCode::NotAllowed, BROWSER_NOT_PAIRED_REASON);
}

#[test]
fn a_browser_that_goes_away_while_the_dialog_is_open_gets_nothing() {
    let sandbox = sandbox("browser-gone");
    let dialog = paired_then(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    let request = browser.fill_request(&daemon, PAGE, "item-2");
    let gone = Arc::new(AtomicBool::new(false));
    dialog.while_open({
        let gone = Arc::clone(&gone);
        move || gone.store(true, Ordering::SeqCst)
    });
    let hung_up = || gone.load(Ordering::SeqCst);
    let requester = Requester::default();
    let caller =
        Caller { browser: Some(&browser.session), hung_up: &hung_up, ..client_caller(&requester) };
    let response = respond(daemon.state(), &request, &caller);
    expect_error(&response, ErrorCode::NotApproved, "cancelled");
    assert_eq!(dialog.shown().len(), 3, "(client gone): expected the dialog it left");
    // Nothing was allowed: the next fill asks, and this time it is answered.
    password_of(browser.fill(&daemon, PAGE, "item-2"));
    assert_eq!(dialog.shown().len(), 4);
}

/// The account of a daemon started by hand, to change what its sync brings.
fn start_with_server(sandbox: &Sandbox, dialog: &ScriptedDialog) -> (Daemon, Arc<FakeVaultServer>) {
    let account = account();
    let server = account.server();
    let replacements = Replacements {
        approver: Some(Box::new(dialog.clone())),
        vault_account: Some(Box::new(account)),
        ..Replacements::default()
    };
    (Daemon::start_replacing(&sandbox.options, replacements).unwrap(), server)
}

/// Regression: a sync that landed while the dialog was open counted for nothing.
#[test]
fn an_item_a_sync_changed_while_the_dialog_was_open_is_checked_again() {
    let github = || login_item("item-2", "GitHub");
    let mut moved = github();
    moved.uris = vec!["https://elsewhere.example.net".to_owned()];
    let mut hidden = github();
    hidden.password_hidden = true;
    for (what, changed, reason) in
        [("moved", moved, NO_LOGIN_REASON), ("hidden", hidden, "password-hidden")]
    {
        let sandbox = sandbox(&format!("browser-sync-{what}"));
        let dialog = paired_then(&[DialogAnswer::Approve]);
        let (daemon, server) = start_with_server(&sandbox, &dialog);
        let browser = paired(&daemon);
        dialog.while_open(move || server.sync_brings(changed));
        expect_error(&browser.fill(&daemon, PAGE, "item-2"), ErrorCode::Failed, reason);
    }

    // It asks for the master password now, and has another user name.
    let mut guarded = github();
    guarded.reprompt = true;
    guarded.username = Some("new-name".to_owned());
    let sandbox = sandbox("browser-sync-reprompt");
    let dialog = paired_then(&[DialogAnswer::Approve, DialogAnswer::Secret(MASTER_PASSWORD)]);
    let (daemon, server) = start_with_server(&sandbox, &dialog);
    let browser = paired(&daemon);
    dialog.while_open(move || server.sync_brings(guarded));
    let Response::VaultCredential(credential) = browser.fill(&daemon, PAGE, "item-2") else {
        panic!("(re-prompt turned on meanwhile): expected the login after the password");
    };
    assert_eq!(credential.username.as_deref(), Some("new-name"));
    let asked: Vec<_> = dialog.shown().iter().skip(2).map(|shown| shown.ask).collect();
    assert_eq!(asked, [prompt::Ask::Confirm, prompt::Ask::MasterPassword]);
}

/// Regression: a refusal before the item was found left no record.
#[test]
fn every_refused_fill_is_recorded_with_the_site_and_the_browser() {
    let sandbox = sandbox("browser-audit");
    let daemon = start(&sandbox, &paired_then(&[]));
    paired(&daemon);
    let stranger = FakeBrowser::connected(9);
    stranger.fill(&daemon, PAGE, "item-2");
    let line = last_audit_line(&sandbox);
    for part in [r#""outcome":"refused""#, BROWSER_NOT_PAIRED_REASON, SITE, "in SHA256:", "item-2"]
    {
        assert!(line.contains(part), "({part}): expected it in the record | received: {line}");
    }
    let forged = BrowserProof { signature: String::new(), ..stranger.proof(&daemon) };
    let item = "x".repeat(10_000);
    stranger.call(&daemon, &Request::BrowserFill { proof: forged, page: PAGE.into(), item });
    let line = last_audit_line(&sandbox);
    assert!(line.contains("bad-proof") && line.len() < 1_000, "received: {line}");
}

/// Regression: a file that is not JSON could not be paired over.
#[test]
fn pairing_again_replaces_a_damaged_file_and_never_one_of_a_newer_agent() {
    let sandbox = sandbox("browser-damaged");
    let path = sandbox.options.paths.browser_pairings();
    let dialog = paired_then(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    fs::write(&path, "x").unwrap();
    let damaged = browser.logins(&daemon, PAGE);
    expect_error(&damaged, ErrorCode::Failed, "browser-pairings-changed");
    paired(&daemon);
    assert!(matches!(browser.logins(&daemon, PAGE), Response::BrowserLogins { .. }));

    let newer = r#"{"version":2,"browsers":[]}"#;
    fs::write(&path, newer).unwrap();
    let refused = browser.pair(&daemon, "Firefox");
    expect_error(&refused, ErrorCode::Failed, "browser-pairings-unusable");
    assert_eq!(fs::read_to_string(&path).unwrap(), newer);
}

#[test]
fn pairings_outlive_a_restart_and_a_list_something_else_wrote_pairs_nobody() {
    let sandbox = sandbox("browser-restart");
    let path = sandbox.options.paths.browser_pairings();
    let daemon = start(&sandbox, &paired_then(&[]));
    paired(&daemon);
    let Response::BrowserProfiles { profiles, verified: true } =
        plain(&daemon, &Request::BrowserProfiles)
    else {
        panic!("(browser profiles, unlocked): expected a verified list");
    };
    assert_eq!(profiles.len(), 1);
    daemon.stopper().stop(StopReason::Requested);
    drop(daemon.wait());

    let unlocking = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)]);
    let daemon = start(&sandbox, &unlocking);
    let locked = plain(&daemon, &Request::BrowserProfiles);
    assert_eq!(locked, Response::BrowserProfiles { profiles, verified: false });
    plain(&daemon, &Request::VaultUnlock);
    let browser = FakeBrowser::connected(7);
    assert!(matches!(browser.logins(&daemon, PAGE), Response::BrowserLogins { .. }));

    // A program swaps in a key of its own.
    let intruder = FakeBrowser::connected(9);
    let written = fs::read_to_string(&path).unwrap();
    let forged =
        written.replace(&browser.proof(&daemon).public_key, &intruder.proof(&daemon).public_key);
    assert_ne!(written, forged, "(pairings file): expected it to hold the public key");
    fs::write(&path, forged).unwrap();
    for client in [&intruder, &browser] {
        let response = client.logins(&daemon, PAGE);
        expect_error(&response, ErrorCode::Failed, "browser-pairings-changed");
    }
}

#[test]
fn a_pairing_needs_a_name_that_reads_and_is_free() {
    let sandbox = sandbox("browser-names");
    let dialog = paired_then(&[DialogAnswer::Approve]);
    let daemon = start(&sandbox, &dialog);
    let browser = paired(&daemon);
    let other = FakeBrowser::connected(8);
    let long = "x".repeat(MAX_BROWSER_PROFILE_CHARS + 1);
    for name in ["", "  ", "Fire\u{202e}fox", "Fire\nfox", &long] {
        expect_error(&other.pair(&daemon, name), ErrorCode::Failed, "bad-browser-name");
    }
    expect_error(&other.pair(&daemon, "FIREFOX"), ErrorCode::Failed, "browser-name-taken");
    assert_eq!(dialog.shown().len(), 2, "(refused names): expected no dialog");

    // The same key again takes the new name.
    let renamed = browser.pair(&daemon, "Firefox (Work)");
    assert!(matches!(renamed, Response::BrowserPaired(_)), "received: {renamed:?}");
    let Response::BrowserProfiles { profiles, .. } = plain(&daemon, &Request::BrowserProfiles)
    else {
        panic!("(browser profiles): expected a list");
    };
    let names: Vec<&str> = profiles.iter().map(|profile| profile.name.as_str()).collect();
    assert_eq!(names, ["Firefox (Work)"]);
}

#[test]
fn only_the_first_regular_expressions_of_an_item_are_tried() {
    let page = PageAddress::parse(PAGE).unwrap();
    let mut item = login_item("item-2", "GitHub");
    item.stored_secrets = vec![SecretField::Password];
    let after = |others: usize| {
        let mut uris = vec!["^nothing".to_owned(); others];
        uris.push(r"^https://github\.example\.com/".to_owned());
        uris
    };
    for (others, expected) in [(MAX_PATTERNS_PER_ITEM - 1, true), (MAX_PATTERNS_PER_ITEM, false)] {
        item.uris = after(others);
        item.uri_matches = vec![Some(UriMatch::RegularExpression); others + 1];
        assert_eq!(belongs_to(&item, &page), expected, "(after {others} others)");
    }
    // Any other setting is looked at wherever it stands.
    item.uris.push(SITE.to_owned());
    assert!(belongs_to(&item, &page));
}

#[test]
fn a_denied_pairing_pairs_nobody() {
    let sandbox = sandbox("browser-pair-denied");
    let answers = [DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Deny];
    let daemon = start(&sandbox, &ScriptedDialog::answering(&answers));
    let browser = FakeBrowser::connected(7);
    expect_error(&browser.pair(&daemon, "Firefox"), ErrorCode::NotApproved, "user-denied");
    assert!(!sandbox.options.paths.browser_pairings().exists());
    let line = last_audit_line(&sandbox);
    assert!(
        line.contains(r#""action":"policy""#) && line.contains(r#""outcome":"denied""#),
        "received: {line}"
    );
}
