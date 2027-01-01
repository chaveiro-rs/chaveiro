// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{CallError, ControlError, ErrorCode, SecretText, TerminalAsk, TerminalSecret};

use super::*;
use crate::cli::{Command, QuickUnlockAction};
use crate::run::test_support::{
    Said, ScriptedDaemon, converse, converse_in_terminal, database, in_json, passphrase_ask,
    status_with_dialog,
};
use crate::test_support::sample_vault;

#[test]
fn a_vault_unlock_in_the_terminal_announces_no_dialog() {
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let ask = TerminalAsk { ask: TerminalSecret::MasterPassword, ..passphrase_ask() };
    let script = [
        Said::Response(locked),
        Said::Response(status_with_dialog(false)),
        Said::Ask(ask.clone()),
        Said::Response(unlocked),
    ];
    let (result, _, notices, asked) =
        converse_in_terminal(&Command::VaultUnlock, &script, "open sesame");
    assert_eq!(result.unwrap(), "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n");
    assert!(notices.is_empty(), "received: {notices:?}");
    assert_eq!(asked, [ask]);
}

#[test]
fn browser_list_asks_for_the_profiles_and_revoke_names_one() {
    let firefox = chaveiro_proto::BrowserProfile {
        name: "Firefox".into(),
        fingerprint: "SHA256:abc".into(),
        paired_at: 1_790_000_000,
    };
    let listed = || Response::BrowserProfiles { profiles: vec![firefox.clone()], verified: true };
    let (result, sent, _) = converse(&Command::BrowserList, &[listed()]);
    assert!(result.unwrap().contains("Firefox"), "(browser list): expected the profile");
    assert_eq!(sent, "{\"version\":1,\"request\":\"browser-profiles\"}\n");
    let (result, _, _) = converse(in_json(&Command::BrowserList), &[listed()]);
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({
            "profiles": [
                {"name": "Firefox", "fingerprint": "SHA256:abc", "paired_at": 1_790_000_000}
            ],
            "verified": true
        })
    );

    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let revoke = Command::BrowserRevoke { profile: "firefox".into() };
    let (result, sent, notices) = converse(&revoke, &[locked, Response::BrowserRevoked(firefox)]);
    assert!(result.unwrap().starts_with("Revoked Firefox."));
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"browser-revoke\",\"profile\":\"firefox\"}\n"),
        "(browser revoke) received: {sent}"
    );
    assert_eq!(notices, [unlock_notice()]);
}

/// A key reader that hands out a fixed key and counts how often it was asked.
struct FixedApiKeyReader {
    reads: usize,
}

impl FixedApiKeyReader {
    const CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";
    const CLIENT_SECRET: &str = "readerSecret0123456789";

    fn read(&mut self) -> Result<ApiKeyInput, String> {
        self.reads += 1;
        Ok(ApiKeyInput {
            client_id: SecretText::new(Self::CLIENT_ID.to_owned()),
            client_secret: SecretText::new(Self::CLIENT_SECRET.to_owned()),
        })
    }
}

/// Runs `vault login --api-key` against `responses`, with no terminal offered.
/// Returns the result, what the daemon was sent, the notices and the key reads.
fn converse_api_key_login(
    responses: &[Response],
) -> (Result<String, Failure>, String, Vec<String>, usize) {
    let mut client = ScriptedDaemon::answering_each(responses);
    let mut reader = FixedApiKeyReader { reads: 0 };
    let mut notices = Vec::new();
    let result = login_with_api_key(
        &mut client,
        false,
        &mut || reader.read(),
        &mut |text| notices.push(text.to_owned()),
        None,
    )
    .map(|text| String::clone(&text));
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices, reader.reads)
}

fn quick_unlock_held(enabled: bool, unavailable: Option<&str>) -> VaultQuickUnlock {
    VaultQuickUnlock {
        enabled,
        unusable: None,
        unavailable: unavailable.map(str::to_owned),
        expires_in_seconds: enabled.then_some(13 * 86_400),
        needs_password_first: false,
        max_age_seconds: 14 * 86_400,
        login_password: false,
        key_login_password: None,
        warning: vec!["Your Windows PIN also unlocks the vault.".into()],
    }
}

/// Runs `vault quick-unlock enable` against `responses`, answering the terminal's
/// question with `yes`. Returns also the lines sent and how often it was asked.
fn converse_quick_unlock_enable(
    responses: &[Response],
    yes: bool,
) -> (Result<String, Failure>, String, Vec<String>, usize) {
    // The command asks for the vault's status first, to refuse a source without quick
    // unlock before it asks the user anything.
    let mut script = vec![Response::Vault(sample_vault(VaultState::Unlocked))];
    script.extend_from_slice(responses);
    let mut client = ScriptedDaemon::answering_each(&script);
    let (mut notices, mut asked) = (Vec::new(), 0);
    let result = enable_quick_unlock(
        &mut client,
        &mut |_| {
            asked += 1;
            Ok(yes)
        },
        &mut |text| notices.push(text.to_owned()),
    )
    .map(|text| String::clone(&text));
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices, asked)
}

#[test]
fn turning_quick_unlock_on_asks_here_first_then_the_dialog() {
    let (result, sent, notices, asked) = converse_quick_unlock_enable(
        &[
            Response::VaultQuickUnlock(quick_unlock_held(false, None)),
            Response::VaultQuickUnlock(quick_unlock_held(true, None)),
        ],
        true,
    );
    assert_eq!(asked, 1);
    assert_eq!(notices, [quick_unlock_notice()]);
    assert!(
        sent.contains("vault-quick-unlock-status") && sent.contains("vault-quick-unlock-enable")
    );
    assert_eq!(
        result.unwrap(),
        format!(
            "Quick unlock is on: the vault unlocks with {}. It turns off in 13d; turn it on \
             again with the master password.\n",
            chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
        )
    );
}

#[test]
fn a_no_here_or_no_windows_hello_sends_nothing_more() {
    let (result, sent, _, _) = converse_quick_unlock_enable(
        &[Response::VaultQuickUnlock(quick_unlock_held(false, None))],
        false,
    );
    assert!(matches!(result, Err(Failure::QuickUnlockNotAsked(_))), "received: {result:?}");
    assert!(!sent.contains("vault-quick-unlock-enable"), "(said no): expected no enable sent");

    let (result, sent, _, asked) = converse_quick_unlock_enable(
        &[Response::VaultQuickUnlock(quick_unlock_held(
            false,
            Some("not supported on this system yet"),
        ))],
        true,
    );
    let message = result.unwrap_err().to_string();
    assert_eq!(
        message,
        format!(
            "(quick unlock): expected {} ready to use | received: not supported on this system \
             yet",
            chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
        )
    );
    assert_eq!(asked, 0, "(unavailable): expected no question");
    assert!(!sent.contains("vault-quick-unlock-enable"));
}

#[test]
fn quick_unlock_status_and_disable_render_what_the_agent_holds() {
    let status = Command::VaultQuickUnlock(QuickUnlockAction::Status);
    let (result, _, _) =
        converse(&status, &[Response::VaultQuickUnlock(quick_unlock_held(true, None))]);
    let text = result.unwrap();
    assert!(
        text.contains("state     on")
            && text.contains("expires   in 13d; then it is off until turned on"),
        "received: {text}"
    );
    let (result, sent, _) = converse(
        &Command::VaultQuickUnlock(QuickUnlockAction::Disable),
        &[Response::VaultQuickUnlock(quick_unlock_held(false, None))],
    );
    assert!(sent.contains("vault-quick-unlock-disable"));
    assert_eq!(
        result.unwrap(),
        format!(
            "Quick unlock is off and its {} key is deleted.\n",
            chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
        )
    );
}

#[test]
fn quick_unlock_status_shows_the_login_password_only_where_it_is_a_choice() {
    let status = Command::VaultQuickUnlock(QuickUnlockAction::Status);
    let shown = |login_password: bool, key_login_password: Option<bool>| {
        let held = VaultQuickUnlock {
            login_password,
            key_login_password,
            ..quick_unlock_held(true, None)
        };
        converse(&status, &[Response::VaultQuickUnlock(held)]).0.unwrap()
    };
    let plain = shown(false, None);
    assert!(
        !plain.contains("login password"),
        "(a system with no such choice): expected no row | received: {plain}"
    );
    let fingerprints = shown(false, Some(false));
    assert!(
        fingerprints.contains("login password  off: fingerprints only"),
        "(touch id, default): expected the row saying off | received: {fingerprints}"
    );
    let both = shown(true, Some(true));
    assert!(
        both.contains("login password  on: the Mac's login password also unlocks the vault"),
        "(touch id, on): expected the row saying on | received: {both}"
    );
    let stale = shown(true, Some(false));
    assert!(
        stale.contains("set to on, but the key held is off; turn quick unlock on again"),
        "(setting changed, key not): expected the hint | received: {stale}"
    );
    let looser = shown(false, Some(true));
    assert!(
        looser.contains("set to off, but the key held is on; turn quick unlock on again"),
        "(setting turned off, key still takes it): expected the hint | received: {looser}"
    );
}

#[test]
fn an_api_key_login_reads_the_key_only_when_a_login_is_due() {
    let held = Response::Vault(sample_vault(VaultState::Unlocked));
    let (result, sent, notices, reads) = converse_api_key_login(&[held]);
    assert_eq!(reads, 0, "(key reads): expected none while the session holds");
    assert!(result.unwrap().starts_with("Already logged in"));
    assert!(notices.is_empty());
    assert_eq!(sent.lines().count(), 1, "sent: {sent}");

    let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
    let logged_in = Response::Vault(sample_vault(VaultState::Unlocked));
    let (result, sent, notices, reads) = converse_api_key_login(&[logged_out, logged_in]);
    assert_eq!(reads, 1);
    assert!(result.is_ok(), "{result:?}");
    // Without a terminal the dialog asks, and the user is told where to look.
    assert_eq!(notices, [api_key_login_notice()]);
    let request = sent.lines().nth(1).unwrap();
    assert!(request.contains("\"vault-login-api-key\""), "sent: {request}");
    assert!(request.contains(FixedApiKeyReader::CLIENT_SECRET), "the key goes to the agent");
}

#[test]
fn an_api_key_login_against_an_older_agent_says_to_restart_it_and_a_bad_read_stops_it() {
    let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
    let unknown = Response::Error(ControlError::new(
        ErrorCode::UnknownRequest,
        "(control request): expected one of status | stop | received: \"vault-login-api-key\"",
    ));
    let (result, _, _, _) = converse_api_key_login(&[logged_out.clone(), unknown]);
    let message = result.unwrap_err().to_string();
    assert!(message.ends_with("then start `chaveiro-agent` again."), "{message}");
    assert!(!message.contains(FixedApiKeyReader::CLIENT_SECRET));

    let mut client = ScriptedDaemon::answering(&logged_out);
    let failed = login_with_api_key(
        &mut client,
        false,
        &mut || Err("(client_id): expected it typed | received: end of input".to_owned()),
        &mut |_| {},
        None,
    )
    .unwrap_err();
    assert_eq!(failed.to_string(), "(client_id): expected it typed | received: end of input");
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert!(!sent.contains("vault-login-api-key"), "(sent): expected no login | received: {sent}");
}

const NOT_LOGGED_IN_TO: &str = "(vault ~/work.kdbx): expected a vault with an account on a \
     server to log in | received: a KeePass database file";

#[test]
fn a_database_has_no_login_and_the_api_key_is_never_read_for_it() {
    for state in [VaultState::LoggedOut, VaultState::Locked] {
        let login = Command::VaultLogin { email: None, accept_kdf_change: false };
        let (result, sent, _) = converse(&login, &[database(state)]);
        assert_eq!(result.unwrap_err().to_string(), NOT_LOGGED_IN_TO, "({state:?})");
        assert_eq!(sent.lines().count(), 1, "(login to a database): received: {sent}");

        let (result, sent, notices, reads) = converse_api_key_login(&[database(state)]);
        assert_eq!(result.unwrap_err().to_string(), NOT_LOGGED_IN_TO, "({state:?})");
        assert_eq!(reads, 0, "(API key for a database): expected no read");
        assert!(notices.is_empty());
        assert_eq!(sent.lines().count(), 1, "(API key login to a database): {sent}");
    }
}

#[test]
fn a_database_that_cannot_be_read_is_unavailable_and_unlock_says_why_without_asking() {
    let (result, sent, notices) =
        converse(&Command::VaultUnlock, &[database(VaultState::LoggedOut)]);
    let failure = result.unwrap_err();
    assert!(matches!(failure, Failure::VaultNotReady(_)), "received: {failure:?}");
    assert_eq!(
        failure.to_string(),
        "(vault ~/work.kdbx): expected the database to be readable | received: the file \
         does not exist"
    );
    assert!(notices.is_empty(), "(unlock): expected no dialog notice | received: {notices:?}");
    assert_eq!(sent.lines().count(), 1, "(unlock): expected only the status | {sent}");

    let (result, _, _) = converse(&Command::VaultStatus, &[database(VaultState::LoggedOut)]);
    let text = result.unwrap();
    assert!(
        text.contains("state     unavailable")
            && text.contains("why       the file does not exist"),
        "(vault status of a missing file): expected unavailable and why | received: {text}"
    );
}

#[test]
fn a_database_without_quick_unlock_is_refused_before_the_question_at_the_terminal() {
    let mut client = ScriptedDaemon::answering(&database(VaultState::Unlocked));
    let mut asked = 0;
    let result = enable_quick_unlock(
        &mut client,
        &mut |_| {
            asked += 1;
            Ok(true)
        },
        &mut |_| {},
    );
    let failure = result.unwrap_err();
    assert!(matches!(failure, Failure::NotForThisVault(_)), "received: {failure:?}");
    assert_eq!(
        failure.to_string(),
        "(vault ~/work.kdbx): expected a vault that seals its key under a system credential \
         to turn quick unlock on | received: a KeePass database file"
    );
    assert_eq!(asked, 0, "(quick unlock on a database): expected no question");
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    assert!(!sent.contains("vault-quick-unlock"), "(sent): expected only the status: {sent}");
}

#[test]
fn the_daemons_refusal_of_a_sync_or_a_logout_reaches_the_user_unmangled() {
    let message = "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync | \
                   received: a KeePass database file";
    let refused = Response::Error(
        ControlError::new(ErrorCode::NotAllowed, message).with_reason("unsupported-by-vault"),
    );
    for command in [Command::VaultSync, Command::VaultLogout] {
        let (result, _, _) = converse(&command, std::slice::from_ref(&refused));
        let failure = result.unwrap_err();
        assert!(matches!(failure, Failure::Call(CallError::Refused(_))), "{failure:?}");
        assert_eq!(failure.to_string(), message, "({command:?})");
    }
}

#[test]
fn vault_unlock_tells_the_user_where_to_type_and_then_what_happened() {
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, notices) =
        converse(&Command::VaultUnlock, &[locked.clone(), unlocked.clone()]);
    assert_eq!(result.unwrap(), "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n");
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-unlock\"}\n"
    );
    assert_eq!(notices, [unlock_notice()]);

    // An unlocked vault opens no dialog: nothing more is asked of the daemon.
    let (result, sent, notices) = converse(&Command::VaultUnlock, &[unlocked]);
    assert_eq!(result.unwrap(), "The vault is already unlocked.\n");
    assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");
    assert!(notices.is_empty(), "received: {notices:?}");

    // A refusal after the dialog is the failure.
    let refused = Response::Error(ControlError::new(
        ErrorCode::NotApproved,
        "(vault unlock): expected the master password in the dialog | received: the dialog was denied",
    ));
    let (result, _, notices) = converse(&Command::VaultUnlock, &[locked, refused]);
    assert!(result.unwrap_err().to_string().ends_with("the dialog was denied"));
    assert_eq!(notices, [unlock_notice()]);

    // No account: the dialog would not open, so nothing announces one.
    let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
    let no_account = Response::Error(ControlError::new(ErrorCode::VaultLoggedOut, "logged out"));
    let (result, _, notices) = converse(&Command::VaultUnlock, &[logged_out, no_account]);
    assert_eq!(result.unwrap_err().to_string(), "logged out");
    assert!(notices.is_empty(), "received: {notices:?}");
}

#[test]
fn vault_login_asks_the_agent_only_when_a_login_is_due() {
    let login = |email: Option<&str>| Command::VaultLogin {
        email: email.map(str::to_owned),
        accept_kdf_change: false,
    };
    let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, notices) =
        converse(&login(Some("ana@example.com")), &[logged_out, unlocked.clone()]);
    assert_eq!(
        result.unwrap(),
        "Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.\n"
    );
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-login\",\"email\":\"ana@example.com\"}\n"
    );
    assert_eq!(notices, [login_notice()]);

    // A good session, named in other letters or not named at all: nothing to do.
    for email in [None, Some("ANA@example.com ")] {
        let (result, sent, notices) = converse(&login(email), std::slice::from_ref(&locked));
        assert!(result.unwrap().starts_with("Already logged in as ana@example.com."));
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    // The server wants a new login although the device holds the account.
    let stale =
        Response::Vault(VaultStatus { login_required: true, ..sample_vault(VaultState::Unlocked) });
    let (result, sent, notices) = converse(&login(None), &[stale, unlocked.clone()]);
    assert!(result.unwrap().starts_with("Logged in as ana@example.com"));
    assert!(sent.ends_with("{\"version\":1,\"request\":\"vault-login\"}\n"), "received: {sent}");
    assert_eq!(notices, [login_notice()]);

    // Another account: the agent is asked, and says a logout comes first. No dialog
    // opens for that, so nothing announces one.
    let other = Response::Error(ControlError::new(ErrorCode::Failed, "log out first"));
    let (result, _, notices) = converse(&login(Some("bob@example.com")), &[unlocked, other]);
    assert_eq!(result.unwrap_err().to_string(), "log out first");
    assert!(notices.is_empty(), "received: {notices:?}");
}

#[test]
fn a_login_refused_for_single_sign_on_names_the_command() {
    let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
    let refused = Response::Error(
        ControlError::new(ErrorCode::Failed, "(vault login): SSO sign-in is required")
            .with_reason(chaveiro_proto::sso_required_reason(Some("acme"))),
    );
    let login = Command::VaultLogin { email: None, accept_kdf_change: false };
    let (result, _, _) = converse(&login, &[logged_out, refused]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "(vault login): SSO sign-in is required\nThis account signs in with single sign-on. \
         Run `chaveiro vault login --sso acme`."
    );
}

#[test]
fn a_login_refused_for_its_key_derivation_says_how_to_accept_it() {
    let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
    let refused = Response::Error(ControlError::new(
        ErrorCode::KdfChanged,
        "(server KDF): expected PBKDF2 600000 or stronger | received: PBKDF2 5000",
    ));
    let login = Command::VaultLogin { email: None, accept_kdf_change: false };
    let (result, _, _) = converse(&login, &[logged_out, refused]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "(server KDF): expected PBKDF2 600000 or stronger | received: PBKDF2 5000\n\
         Nothing was sent to the server. If your account uses these settings because you \
         set them in the web vault, run `chaveiro vault login --accept-kdf-change`; if you \
         did not, the server may not be the one you think it is."
    );
}

#[test]
fn vault_sync_says_what_is_at_hand_or_why_nothing_came() {
    let synced = [Response::Vault(sample_vault(VaultState::Unlocked))];
    let (result, sent, notices) = converse(&Command::VaultSync, &synced);
    assert_eq!(result.unwrap(), "Vault synced: 2 SSH keys at hand.\n");
    assert_eq!(sent, "{\"version\":1,\"request\":\"vault-sync\"}\n");
    assert!(notices.is_empty());

    let locked = [Response::Error(ControlError::new(
        ErrorCode::VaultLocked,
        "(vault https://vault.example.com): expected an unlocked vault to sync | received: \
         locked; `chaveiro vault unlock` first",
    ))];
    let (result, _, _) = converse(&Command::VaultSync, &locked);
    assert!(
        result.unwrap_err().to_string().ends_with("`chaveiro vault unlock` first"),
        "(locked vault): expected the daemon's words passed on"
    );
}

#[test]
fn vault_approve_names_each_vault_approved_and_whether_the_baseline_keeps_it() {
    let approved = |recorded| {
        Response::VaultSourceApproved(chaveiro_proto::VaultSourceApproved {
            approved: vec![chaveiro_proto::ApprovedVaultSource {
                vault: "work".into(),
                source: "vault.attacker.example (ana@example.com)".into(),
            }],
            recorded,
        })
    };

    let (result, sent, notices) = converse(&Command::VaultApproveSource, &[approved(true)]);
    assert_eq!(
        result.unwrap(),
        "Approved the vault work, which reads vault.attacker.example (ana@example.com).\n\
         The baseline of the configuration names them now.\n"
    );
    assert_eq!(sent, "{\"version\":1,\"request\":\"vault-approve-source\"}\n");
    assert!(notices.is_empty(), "(notices): expected none | received: {notices:?}");

    let (result, _, _) = converse(&Command::VaultApproveSource, &[approved(false)]);
    let text = result.unwrap();
    assert!(
        text.contains("Trusted until the agent stops") && text.contains("chaveiro reload"),
        "(not recorded): expected the limit and the way out | received: {text}"
    );
}

#[test]
fn vault_approve_passes_a_refusal_on_in_the_daemons_words() {
    let refused = [Response::Error(
        ControlError::new(
            ErrorCode::Failed,
            "(vault approve-source): expected a baseline of the configuration that an unlock \
             of this run verified | received: a baseline that waits for the first unlock of \
             the vault; unlock it first",
        )
        .with_reason("baseline-not-verified"),
    )];
    let (result, _, _) = converse(&Command::VaultApproveSource, &refused);
    let failure = result.unwrap_err();
    assert!(
        failure.to_string().ends_with("unlock it first"),
        "(refusal): expected the daemon's words | received: {failure}"
    );
}

#[test]
fn vault_approve_offers_the_terminal_because_the_password_is_typed_there() {
    assert!(Command::VaultApproveSource.row().may_ask_for_a_secret);
}

#[test]
fn vault_logout_says_what_left_the_device() {
    let logged_out = [Response::Vault(sample_vault(VaultState::LoggedOut))];
    let (result, sent, notices) = converse(&Command::VaultLogout, &logged_out);
    assert_eq!(
        result.unwrap(),
        "Logged out: the account's offline copy, session and API key are off this device.\n"
    );
    assert_eq!(sent, "{\"version\":1,\"request\":\"vault-logout\"}\n");
    assert!(notices.is_empty());
}

#[test]
fn vault_status_and_lock_print_the_vault() {
    let locked = [Response::Vault(sample_vault(VaultState::Locked))];
    let (result, sent, _) = converse(&Command::VaultStatus, &locked);
    assert!(result.unwrap().starts_with("vault https://vault.example.com\n"));
    assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");

    let (result, _, _) = converse(in_json(&Command::VaultStatus), &locked);
    let parsed: VaultStatus = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(parsed, sample_vault(VaultState::Locked));

    let (result, sent, notices) = converse(&Command::VaultLock, &locked);
    assert_eq!(result.unwrap(), "The vault is locked.\n");
    assert_eq!(sent, "{\"version\":1,\"request\":\"vault-lock\"}\n");
    assert!(notices.is_empty());
}
