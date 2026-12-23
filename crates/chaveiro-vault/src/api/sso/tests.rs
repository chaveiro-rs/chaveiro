// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::api::scripted_server::{BASE, ScriptedServer};
use crate::api::{Device, DeviceType, ServerUrl, TwoFactorProvider};

const TOKEN: &str = "/identity/connect/token";
const REDIRECT: &str = "http://localhost:8065";

fn client(server: &ScriptedServer) -> ApiClient<&ScriptedServer> {
    ApiClient::new(
        server,
        ServerUrl::parse(BASE).unwrap(),
        Device {
            identifier: "0b9e5f6a-1c2d-4e3f-8a9b-0c1d2e3f4a5b".into(),
            name: "chaveiro test".into(),
            device_type: DeviceType::LinuxDesktop,
        },
    )
}

fn parameter(url: &str, name: &str) -> Option<String> {
    Url::parse(url).unwrap().query_pairs().find(|(key, _)| key == name).map(|(_, v)| v.into_owned())
}

#[test]
fn the_browser_address_carries_the_challenge_and_state_and_never_the_verifier() {
    let server = ScriptedServer::new();
    server.expect(
        Method::Get,
        "/identity/sso/prevalidate?domainHint=acme+corp",
        200,
        r#"{"token":"sso-token"}"#,
    );
    let attempt = SsoAttempt::generate().unwrap();
    let url = client(&server).sso_authorize_url(&attempt, Some("acme corp"), REDIRECT).unwrap();

    assert!(url.starts_with(&format!("{BASE}/identity/connect/authorize?")), "received: {url}");
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(attempt.verifier.as_bytes()));
    for (name, expected) in [
        ("client_id", "desktop"),
        ("redirect_uri", REDIRECT),
        ("response_type", "code"),
        ("scope", "api offline_access"),
        ("state", attempt.state()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("ssoToken", "sso-token"),
        ("domain_hint", "acme corp"),
    ] {
        assert_eq!(parameter(&url, name).as_deref(), Some(expected), "({name}) in {url}");
    }
    assert!(!url.contains(attempt.verifier.as_str()), "the verifier went into the address");
    server.assert_done();
}

#[test]
fn without_an_organization_no_hint_is_sent_and_two_attempts_differ() {
    let server = ScriptedServer::new();
    server.expect(Method::Get, "/identity/sso/prevalidate", 200, r#"{"token":"t"}"#);
    let attempt = SsoAttempt::generate().unwrap();
    let url = client(&server).sso_authorize_url(&attempt, None, REDIRECT).unwrap();
    assert_eq!(parameter(&url, "domain_hint"), None, "received: {url}");

    let other = SsoAttempt::generate().unwrap();
    assert_ne!(attempt.state(), other.state());
    assert_ne!(*attempt.verifier, *other.verifier);
    // RFC 7636 asks for 43 to 128 characters.
    assert_eq!(attempt.verifier.len(), 43);
}

#[test]
fn a_server_without_single_sign_on_says_so() {
    let server = ScriptedServer::new();
    server.expect(
        Method::Get,
        "/identity/sso/prevalidate",
        400,
        r#"{"message":"SSO sign-in is not available"}"#,
    );
    let attempt = SsoAttempt::generate().unwrap();
    let error = client(&server).sso_authorize_url(&attempt, None, REDIRECT).unwrap_err();
    assert!(error.to_string().contains("SSO sign-in is not available"), "received: {error}");
}

#[test]
fn the_code_grant_sends_the_verifier_and_then_the_second_factor() {
    let server = ScriptedServer::new();
    server.expect(Method::Post, TOKEN, 400, r#"{"TwoFactorProviders":["0"]}"#).expect(
        Method::Post,
        TOKEN,
        200,
        r#"{"access_token":"a","expires_in":60,"refresh_token":"r"}"#,
    );
    let client = client(&server);
    let attempt = SsoAttempt::generate().unwrap();

    let error = client.login_with_sso_code(&attempt, "the-code", REDIRECT, None).unwrap_err();
    assert!(matches!(error, ApiError::TwoFactorRequired { .. }), "received: {error}");
    let request = server.last_request();
    for (name, expected) in [
        ("grant_type", "authorization_code"),
        ("client_id", "desktop"),
        ("code", "the-code"),
        ("code_verifier", attempt.verifier.as_str()),
        ("redirect_uri", REDIRECT),
    ] {
        assert_eq!(request.form_field(name).as_deref(), Some(expected), "({name})");
    }
    assert_eq!(request.form_field("twoFactorToken"), None);

    let factor = SecondFactor::Code {
        provider: TwoFactorProvider::Authenticator,
        code: Zeroizing::new("123456".into()),
        remember: true,
    };
    client.login_with_sso_code(&attempt, "the-code", REDIRECT, Some(&factor)).unwrap();
    let request = server.last_request();
    assert_eq!(request.form_field("twoFactorToken").as_deref(), Some("123456"));
    // No remember token is kept for single sign-on.
    assert_eq!(request.form_field("twoFactorRemember").as_deref(), Some("0"));
    server.assert_done();
}
