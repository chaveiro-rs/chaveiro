// SPDX-License-Identifier: GPL-3.0-or-later

//! Single sign-on through a running daemon, with a fake browser and a fake server.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chaveiro_platform::web_address::{AddressOpener, WebAddress};
use chaveiro_proto::{
    CallError, ErrorCode, Request, Response, VaultLoginMethod, VaultState, VaultStatus,
};
use chaveiro_ssh::security_key::Authenticator;
use chaveiro_ssh::security_key::testing::ScriptedAuthenticator;
use chaveiro_vault::api::{SecurityKeyChallenge, ServerUrl};

use crate::daemon::tests::{Sandbox, VAULT_SECTION, config_with_key, scripted};
use crate::daemon::{Daemon, Replacements};
use crate::vault::CodeRequest;
use crate::vault::sso_callback::SsoBrowser;
use crate::vault::tests::{
    FAKE_ORGANIZATION_WITHOUT_SSO, FAKE_SSO_ADDRESS, FAKE_SSO_CODE, FAKE_SSO_STATE,
    FakeVaultAccount, LOGIN_CODE, MASTER_PASSWORD,
};

/// What the fake browser does with the address it is given.
#[derive(Clone, Copy)]
enum Visit {
    /// Signs in and comes back with the code.
    ComesBack,
    /// Comes back with the provider's refusal.
    Denied,
    /// The tab is closed: nothing comes back.
    Closed,
    /// No browser to open.
    Missing,
}

struct FakeBrowser {
    visit: Visit,
    opened: Arc<Mutex<Vec<String>>>,
}

impl AddressOpener for FakeBrowser {
    fn open(&self, address: &WebAddress) -> Result<(), String> {
        let address = address.as_str().to_owned();
        self.opened.lock().unwrap().push(address.clone());
        let query = match self.visit {
            Visit::ComesBack => format!("code={FAKE_SSO_CODE}&state={FAKE_SSO_STATE}"),
            Visit::Denied => format!("error=access_denied&state={FAKE_SSO_STATE}"),
            Visit::Closed => return Ok(()),
            Visit::Missing => return Err("xdg-open: not found".to_owned()),
        };
        let port = address.rsplit(':').next().unwrap().to_owned();
        // Returns only once the browser was answered, as an opener that runs the browser
        // itself does.
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(stream, "GET /?{query} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).map_err(|error| error.to_string())?;
        Ok(())
    }
}

struct Run {
    sandbox: Sandbox,
    opened: Arc<Mutex<Vec<String>>>,
    _daemon: Daemon,
}

fn start(name: &str, script: &str, account: FakeVaultAccount, visit: Visit) -> Run {
    start_with_device(name, script, account, visit, None)
}

/// [`start`] with `device` as the machine's security key.
fn start_with_device(
    name: &str,
    script: &str,
    account: FakeVaultAccount,
    visit: Visit,
    device: Option<Arc<ScriptedAuthenticator>>,
) -> Run {
    let sandbox = Sandbox::new(name, &format!("{}{VAULT_SECTION}", config_with_key("work")));
    let opened = Arc::new(Mutex::new(Vec::new()));
    let replacements = Replacements {
        approver: scripted(script),
        vault_account: Some(Box::new(account)),
        authenticator: device.map(|device| device as Arc<dyn Authenticator>),
        sso_browser: Some(SsoBrowser {
            opener: Arc::new(FakeBrowser { visit, opened: Arc::clone(&opened) }),
            ports: vec![0],
            time_limit: Duration::from_millis(1500),
        }),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    Run { sandbox, opened, _daemon: daemon }
}

impl Run {
    fn sign_in(&self, organization: Option<&str>) -> Result<Response, CallError> {
        self.sandbox.control().call(&Request::VaultLoginSso {
            organization: organization.map(str::to_owned),
            accept_kdf_change: false,
        })
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.sandbox.options.paths.audit_log()).unwrap_or_default()
    }
}

fn vault_of(response: Result<Response, CallError>) -> VaultStatus {
    match response {
        Ok(Response::Vault(vault)) => vault,
        other => panic!("expected the vault | received: {other:?}"),
    }
}

/// The message and reason of a refusal.
fn refusal(response: Result<Response, CallError>) -> (String, Option<String>) {
    match response {
        Err(CallError::Refused(error)) => {
            assert_eq!(error.code, ErrorCode::Failed, "received: {}", error.message);
            (error.message, error.reason)
        }
        other => panic!("expected a refusal | received: {other:?}"),
    }
}

fn assert_no_code(text: &str) {
    for secret in [FAKE_SSO_CODE, FAKE_SSO_STATE, MASTER_PASSWORD, LOGIN_CODE] {
        assert!(!text.contains(secret), "expected no {secret:?} | received: {text}");
    }
}

#[test]
fn a_single_sign_on_opens_the_browser_and_then_asks_the_master_password() {
    let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
    let run = start("sso-login", &script, FakeVaultAccount::logged_out(), Visit::ComesBack);

    let vault = vault_of(run.sign_in(None));

    assert_eq!(vault.state, VaultState::Unlocked);
    assert_eq!(vault.login_method, Some(VaultLoginMethod::Password));
    let opened = run.opened.lock().unwrap().clone();
    assert_eq!(opened.len(), 1, "received: {opened:?}");
    assert!(opened[0].starts_with(&format!("{FAKE_SSO_ADDRESS}?state=")), "received: {opened:?}");
    let audit = run.audit();
    assert!(audit.contains(r#""approval":"sso+master-password""#), "received: {audit}");
    assert_no_code(&audit);
}

#[test]
fn a_single_sign_on_asks_for_the_code_of_the_second_step() {
    let script = format!("secret:000000,secret:{LOGIN_CODE},secret:{MASTER_PASSWORD}");
    let account = FakeVaultAccount::logged_out().asking_for(CodeRequest::Authenticator);
    let run = start("sso-code", &script, account, Visit::ComesBack);

    assert_eq!(vault_of(run.sign_in(None)).state, VaultState::Unlocked);
    let audit = run.audit();
    assert!(audit.contains(r#""approval":"sso+master-password+code""#), "received: {audit}");
    assert_no_code(&audit);
}

#[test]
fn a_single_sign_on_takes_a_security_key_as_the_second_step() {
    let details = serde_json::json!({
        "rpId": "vault.example.com",
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": [{"type": "public-key", "id": "a2V5"}],
    });
    let server = ServerUrl::parse("https://vault.example.com").unwrap();
    let challenge = SecurityKeyChallenge::from_details(&details, &server).unwrap();
    let account =
        FakeVaultAccount::logged_out().asking_for(CodeRequest::SecurityKey(Box::new(challenge)));
    let device = Arc::new(ScriptedAuthenticator::ed25519());
    let script = format!("secret:{MASTER_PASSWORD};confirm=approve");
    let run = start_with_device(
        "sso-security-key",
        &script,
        account,
        Visit::ComesBack,
        Some(Arc::clone(&device)),
    );

    assert_eq!(vault_of(run.sign_in(None)).state, VaultState::Unlocked);
    let seen = device.seen();
    assert_eq!(seen.len(), 1, "(assertions): received: {seen:?}");
    assert_eq!(seen[0].application, "vault.example.com");
    let audit = run.audit();
    assert!(
        audit.contains(r#""approval":"sso+master-password+security-key""#),
        "received: {audit}"
    );
    assert_no_code(&audit);
}

#[test]
fn a_second_step_by_email_is_refused_without_a_dialog() {
    let account = FakeVaultAccount::logged_out().asking_for(CodeRequest::Email { address: None });
    let run = start("sso-email", "secret:unused", account, Visit::ComesBack);

    let (message, reason) = refusal(run.sign_in(None));
    assert_eq!(reason.as_deref(), Some("second-factor-unsupported"), "received: {message}");
}

#[test]
fn a_sign_in_that_does_not_come_back_with_a_code_fails_and_is_recorded() {
    for (name, visit, reason) in [
        ("sso-denied", Visit::Denied, "sso-refused"),
        ("sso-closed", Visit::Closed, "sso-not-completed"),
        ("sso-no-browser", Visit::Missing, "browser-unavailable"),
    ] {
        let run = start(name, "secret:unused", FakeVaultAccount::logged_out(), visit);

        let (message, received) = refusal(run.sign_in(None));

        assert_eq!(received.as_deref(), Some(reason), "({name}) received: {message}");
        let audit = run.audit();
        assert!(audit.contains(reason), "({name}) received: {audit}");
        assert_no_code(&format!("{message}{audit}"));
    }
}

#[test]
fn a_server_without_single_sign_on_opens_no_browser() {
    let account = FakeVaultAccount::logged_out();
    let run = start("sso-unavailable", "secret:unused", account, Visit::ComesBack);

    let (message, reason) = refusal(run.sign_in(Some(FAKE_ORGANIZATION_WITHOUT_SSO)));

    assert_eq!(reason.as_deref(), Some("unavailable"), "received: {message}");
    assert!(message.contains("no single sign-on"), "received: {message}");
    assert!(run.opened.lock().unwrap().is_empty());
}
