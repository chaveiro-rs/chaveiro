// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::api::TransportError;
use crate::api::scripted_server::{BASE, ScriptedServer};

const TOKEN: &str = "/identity/connect/token";
const PASSWORD_HASH: &str = "8HT+qrqqhBaGEIHp9mwuv1ivoW9r6yaauAkOCYbe+SM=";
const API_CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";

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

const TOKENS_JSON: &str = r#"{"access_token":"access-1","expires_in":7200,"token_type":"Bearer","refresh_token":"refresh-1","scope":"api offline_access","Key":"2.x|y|z","Kdf":0}"#;

/// Asserts the error text does not leak `secrets`.
fn assert_no_secret(error: &ApiError, secrets: &[&str]) {
    let text = format!("{error} {error:?}");
    for secret in secrets {
        assert!(!text.contains(secret), "expected no {secret:?} in the error | received: {text}");
    }
}

#[test]
fn every_request_carries_the_version_device_type_and_user_agent() {
    let server = ScriptedServer::new();
    server.expect(Method::Get, "/api/config", 200, r#"{"version":"2026.6.0"}"#);
    client(&server).config().unwrap();
    let request = server.last_request();
    assert_eq!(request.header("Bitwarden-Client-Version"), Some("2026.11.0"));
    assert_eq!(request.header("Device-Type"), Some("8"));
    assert_eq!(request.header("User-Agent"), Some(concat!("chaveiro/", env!("CARGO_PKG_VERSION"))));
    assert_eq!(request.header("Bitwarden-Client-Name"), None);
    assert_eq!(request.header("Authorization"), None);
    assert_eq!(request.response_limit, RESPONSE_LIMIT);
}

#[test]
fn item_writes_send_json_with_the_token_and_read_the_answered_id() {
    let server = ScriptedServer::new();
    server
        .expect(Method::Post, "/api/ciphers", 200, r#"{"Id":"c-1","Object":"cipherDetails"}"#)
        .expect(Method::Put, "/api/ciphers/c-1/delete", 200, "")
        .expect(Method::Put, "/api/ciphers/c-1", 400, r#"{"message":"out of date"}"#);
    let client = client(&server);
    let body = Zeroizing::new(br#"{"type":1}"#.to_vec());
    assert_eq!(
        client.write_cipher("access-1", Method::Post, "/api/ciphers", body).unwrap().as_deref(),
        Some("c-1")
    );
    let request = server.last_request();
    assert_eq!(request.header("Authorization"), Some("Bearer access-1"));
    assert_eq!(request.header("Content-Type"), Some("application/json; charset=utf-8"));
    assert_eq!(request.body, r#"{"type":1}"#);
    let empty = Zeroizing::new(Vec::new());
    assert_eq!(
        client.write_cipher("access-1", Method::Put, "/api/ciphers/c-1/delete", empty).unwrap(),
        None
    );
    assert_eq!(
        server.last_request().header("Content-Type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(
        client
            .write_cipher("access-1", Method::Put, "/api/ciphers/c-1", Zeroizing::new(Vec::new()))
            .unwrap_err(),
        ApiError::Rejected { status: 400, message: "out of date".into() }
    );
    server.assert_done();
}

#[test]
fn an_item_write_reads_a_garbled_2xx_as_done_and_a_404_as_a_missing_item() {
    let server = ScriptedServer::new();
    server.expect(Method::Put, "/api/ciphers/c-1", 200, "<html>ok</html>").expect(
        Method::Put,
        "/api/ciphers/c-2",
        404,
        "",
    );
    let client = client(&server);
    let body = || Zeroizing::new(b"{}".to_vec());
    assert_eq!(client.write_cipher("a", Method::Put, "/api/ciphers/c-1", body()).unwrap(), None);
    assert_eq!(
        client.write_cipher("a", Method::Put, "/api/ciphers/c-2", body()).unwrap_err(),
        ApiError::Rejected { status: 404, message: "no such item".into() }
    );
    server.assert_done();
}

#[test]
fn device_types_have_their_wire_numbers() {
    assert_eq!(DeviceType::WindowsDesktop.id(), 6);
    assert_eq!(DeviceType::MacOsDesktop.id(), 7);
    assert_eq!(DeviceType::LinuxDesktop.id(), 8);
    let expected = if cfg!(windows) {
        DeviceType::WindowsDesktop
    } else if cfg!(target_os = "macos") {
        DeviceType::MacOsDesktop
    } else {
        DeviceType::LinuxDesktop
    };
    assert_eq!(DeviceType::current(), expected);
}

#[test]
fn prelogin_reads_the_settings_object_and_the_flat_fields() {
    let server = ScriptedServer::new();
    server
        .expect(
            Method::Post,
            "/identity/accounts/prelogin",
            200,
            r#"{"kdf":0,"kdfIterations":5000,"kdfSettings":{"kdfType":1,"iterations":3,"memory":64,"parallelism":4},"salt":null}"#,
        )
        .expect(
            Method::Post,
            "/identity/accounts/prelogin",
            200,
            r#"{"Kdf":0,"KdfIterations":600000,"KdfMemory":null,"KdfParallelism":null}"#,
        );
    let api = client(&server);
    let prelogin = api.prelogin("User@Example.com").unwrap();
    assert_eq!(
        prelogin,
        Prelogin {
            kdf: Kdf::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 },
            salt: None
        }
    );
    assert_eq!(server.last_request().json()["email"], "User@Example.com");
    assert_eq!(
        server.last_request().header("Content-Type"),
        Some("application/json; charset=utf-8")
    );
    let prelogin = api.prelogin("u@example.com").unwrap();
    assert_eq!(prelogin.kdf, Kdf::Pbkdf2 { iterations: 600_000 });
    server.assert_done();
}

#[test]
fn prelogin_refuses_settings_out_of_range() {
    let server = ScriptedServer::new();
    server
        .expect(Method::Post, "/identity/accounts/prelogin", 200, r#"{"kdf":0,"kdfIterations":10}"#)
        .expect(
            Method::Post,
            "/identity/accounts/prelogin",
            200,
            r#"{"kdf":0,"kdfIterations":2000001}"#,
        );
    let api = client(&server);
    assert_eq!(
        api.prelogin("u@example.com").unwrap_err(),
        ApiError::KdfBelowMinimum(crate::crypto::kdf::KdfShortfall {
            what: "PBKDF2 iterations",
            offered: 10,
            minimum: 5000
        })
    );
    assert_eq!(
        api.prelogin("u@example.com").unwrap_err().to_string(),
        "(prelogin response): expected valid KDF settings | received: (PBKDF2 iterations): expected 5000 to 2000000 | received: 2000001"
    );
}

#[test]
fn password_grant_sends_the_documented_form() {
    let server = ScriptedServer::new();
    server.expect(Method::Post, TOKEN, 200, TOKENS_JSON);
    let tokens = client(&server).login_with_password("u@example.com", PASSWORD_HASH, None).unwrap();
    assert_eq!(tokens.access_token.as_str(), "access-1");
    assert_eq!(tokens.expires_in, 7200);
    assert_eq!(tokens.refresh_token.as_deref().map(String::as_str), Some("refresh-1"));
    assert!(tokens.remember_token.is_none());
    assert!(!format!("{tokens:?}").contains("access-1"));

    let request = server.last_request();
    assert_eq!(
        request.header("Content-Type"),
        Some("application/x-www-form-urlencoded; charset=utf-8")
    );
    for (name, value) in [
        ("grant_type", "password"),
        ("username", "u@example.com"),
        ("password", PASSWORD_HASH),
        ("scope", "api offline_access"),
        ("client_id", "desktop"),
        ("deviceType", "8"),
        ("deviceIdentifier", "0b9e5f6a-1c2d-4e3f-8a9b-0c1d2e3f4a5b"),
        ("deviceName", "chaveiro test"),
    ] {
        assert_eq!(request.form_field(name).as_deref(), Some(value), "field {name}");
    }
    assert_eq!(request.form_field("twoFactorToken"), None);
}

#[test]
fn second_factors_go_in_their_form_fields() {
    let server = ScriptedServer::new();
    let remembered =
        r#"{"access_token":"a","expires_in":1,"refresh_token":"r","TwoFactorToken":"remember-me"}"#;
    server
        .expect(Method::Post, TOKEN, 200, remembered)
        .expect(Method::Post, TOKEN, 200, TOKENS_JSON)
        .expect(Method::Post, TOKEN, 200, TOKENS_JSON);
    let api = client(&server);

    let code = SecondFactor::Code {
        provider: TwoFactorProvider::Authenticator,
        code: Zeroizing::new("123456".into()),
        remember: true,
    };
    assert!(!format!("{code:?}").contains("123456"));
    let tokens = api.login_with_password("u@example.com", PASSWORD_HASH, Some(&code)).unwrap();
    assert_eq!(tokens.remember_token.as_deref().map(String::as_str), Some("remember-me"));
    let request = server.last_request();
    assert_eq!(request.form_field("twoFactorToken").as_deref(), Some("123456"));
    assert_eq!(request.form_field("twoFactorProvider").as_deref(), Some("0"));
    assert_eq!(request.form_field("twoFactorRemember").as_deref(), Some("1"));

    let remember = SecondFactor::RememberToken(Zeroizing::new("remember-me".into()));
    api.login_with_password("u@example.com", PASSWORD_HASH, Some(&remember)).unwrap();
    let request = server.last_request();
    assert_eq!(request.form_field("twoFactorToken").as_deref(), Some("remember-me"));
    assert_eq!(request.form_field("twoFactorProvider").as_deref(), Some("5"));

    let new_device = SecondFactor::NewDeviceCode(Zeroizing::new("987654".into()));
    api.login_with_password("u@example.com", PASSWORD_HASH, Some(&new_device)).unwrap();
    assert_eq!(server.last_request().form_field("newDeviceOtp").as_deref(), Some("987654"));
    server.assert_done();
    let calls: Vec<(Method, String)> =
        server.requests().into_iter().map(|request| (request.method, request.path)).collect();
    assert_eq!(calls, vec![(Method::Post, TOKEN.to_owned()); 3]);
}

#[test]
fn api_key_and_refresh_grants_send_their_forms() {
    let server = ScriptedServer::new();
    server.expect(Method::Post, TOKEN, 200, r#"{"access_token":"a","expires_in":3600}"#).expect(
        Method::Post,
        TOKEN,
        200,
        TOKENS_JSON,
    );
    let api = client(&server);

    let key = ApiKey::new(API_CLIENT_ID, "client-secret").unwrap();
    let tokens = api.login_with_api_key(&key).unwrap();
    assert!(tokens.refresh_token.is_none());
    let request = server.last_request();
    // The fields the official clients send with this grant.
    for (name, value) in [
        ("grant_type", "client_credentials"),
        ("client_id", API_CLIENT_ID),
        ("client_secret", "client-secret"),
        ("scope", "api"),
        ("deviceType", "8"),
        ("deviceIdentifier", "0b9e5f6a-1c2d-4e3f-8a9b-0c1d2e3f4a5b"),
        ("deviceName", "chaveiro test"),
    ] {
        assert_eq!(request.form_field(name).as_deref(), Some(value), "field {name}");
    }

    api.refresh("refresh-0").unwrap();
    let request = server.last_request();
    assert_eq!(request.form_field("grant_type").as_deref(), Some("refresh_token"));
    assert_eq!(request.form_field("refresh_token").as_deref(), Some("refresh-0"));
    assert_eq!(request.form_field("client_id").as_deref(), Some("desktop"));
}

/// One token error case: the grant to try, the scripted answer and the expected error.
fn token_error(status: u16, headers: &[(&str, &str)], body: &str, grant: &str) -> ApiError {
    let server = ScriptedServer::new();
    server.expect_with_headers(Method::Post, TOKEN, status, headers, body);
    let api = client(&server);
    let code = SecondFactor::Code {
        provider: TwoFactorProvider::Authenticator,
        code: Zeroizing::new("000000".into()),
        remember: false,
    };
    let error = match grant {
        "password" => api.login_with_password("u@example.com", PASSWORD_HASH, None),
        "password+code" => api.login_with_password("u@example.com", PASSWORD_HASH, Some(&code)),
        "api key" => api.login_with_api_key(&ApiKey::new(API_CLIENT_ID, "client-secret").unwrap()),
        _ => api.refresh("refresh-secret"),
    }
    .unwrap_err();
    assert_no_secret(&error, &[PASSWORD_HASH, "client-secret", "refresh-secret"]);
    error
}

#[test]
fn a_password_refused_for_single_sign_on_is_recognised_on_both_server_kinds() {
    let refusal = |message: &str, argument: Option<&str>| ApiError::SsoRequired {
        status: 400,
        message: message.to_owned(),
        argument: argument.map(str::to_owned),
    };
    let vaultwarden = r#"{"error":"","error_description":"","message":"SSO sign-in is required","ErrorModel":{"Message":"SSO sign-in is required","Object":"error"},"Object":"error"}"#;
    assert_eq!(
        token_error(400, &[], vaultwarden, "password"),
        refusal("SSO sign-in is required", None)
    );
    let official = |identifier: &str| {
        format!(
            r#"{{"error":"invalid_grant","error_description":"Sso authentication is required.","ErrorModel":{{"Message":"Sso authentication is required.","Object":"error"}}{identifier}}}"#
        )
    };
    for (identifier, argument) in [
        (r#","SsoOrganizationIdentifier":"acme-corp""#, "acme-corp"),
        ("", "<identifier>"),
        (r#","SsoOrganizationIdentifier":"a; rm -rf ~""#, "<identifier>"),
        (r#","SsoOrganizationIdentifier":"--api-key""#, "<identifier>"),
    ] {
        assert_eq!(
            token_error(400, &[], &official(identifier), "password"),
            refusal("Sso authentication is required.", Some(argument)),
            "(identifier): received: {identifier}"
        );
    }
}

#[test]
fn wrong_credentials_are_recognised_on_both_server_kinds() {
    let vaultwarden = r#"{"error":"","error_description":"","message":"Username or password is incorrect. Try again","ErrorModel":{"Message":"Username or password is incorrect. Try again","Object":"error"},"Object":"error"}"#;
    assert_eq!(token_error(400, &[], vaultwarden, "password"), ApiError::WrongCredentials);
    let official =
        r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#;
    assert_eq!(token_error(400, &[], official, "password"), ApiError::WrongCredentials);
    let api_key = r#"{"message":"Incorrect client_secret","error":"","error_description":""}"#;
    assert_eq!(token_error(400, &[], api_key, "api key"), ApiError::WrongCredentials);
    let official_api_key = r#"{"error":"invalid_client"}"#;
    assert_eq!(token_error(400, &[], official_api_key, "api key"), ApiError::WrongCredentials);
}

#[test]
fn two_factor_required_lists_providers_and_the_email_hint() {
    let body = r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"u***@example.com"}},"MasterPasswordPolicy":{"Object":"masterPasswordPolicy"}}"#;
    assert_eq!(
        token_error(400, &[], body, "password"),
        ApiError::TwoFactorRequired {
            providers: vec![TwoFactorProvider::Authenticator, TwoFactorProvider::Email],
            email_hint: Some("u***@example.com".into()),
            security_key: None,
        }
    );
    // Numeric ids, or only the details map, read the same.
    let numeric = r#"{"error":"invalid_grant","TwoFactorProviders":[7]}"#;
    assert_eq!(
        token_error(400, &[], numeric, "password"),
        ApiError::TwoFactorRequired {
            providers: vec![TwoFactorProvider::WebAuthn],
            email_hint: None,
            security_key: None
        }
    );
    let only_details = r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders2":{"3":{"Nfc":true}}}"#;
    assert_eq!(
        token_error(400, &[], only_details, "password"),
        ApiError::TwoFactorRequired {
            providers: vec![TwoFactorProvider::YubiKey],
            email_hint: None,
            security_key: None
        }
    );
}

#[test]
fn a_security_key_challenge_comes_with_the_request_for_a_second_factor() {
    // Vaultwarden's spelling, and the same with the server's PascalCase.
    let body = r#"{"error_description":"Two factor required.","TwoFactorProviders":["7"],"TwoFactorProviders2":{"7":{"rpId":"vault.example.com","challenge":"Y2hhbGxlbmdl","allowCredentials":[{"type":"public-key","id":"a2V5"}],"userVerification":"discouraged"}}}"#;
    let ApiError::TwoFactorRequired { providers, security_key, .. } =
        token_error(400, &[], body, "password")
    else {
        panic!("(token error): expected a second factor");
    };
    assert_eq!(providers, [TwoFactorProvider::WebAuthn]);
    let challenge = security_key.expect("(WebAuthn details): expected a challenge");
    assert_eq!(challenge.relying_party(), "vault.example.com");
    assert_eq!(challenge.credential_ids(), [b"key".to_vec()]);
}

#[test]
fn new_device_verification_and_bad_codes_are_their_own_errors() {
    let new_device =
        r#"{"error":"invalid_grant","error_description":"New device verification required"}"#;
    assert_eq!(
        token_error(400, &[], new_device, "password"),
        ApiError::NewDeviceVerificationRequired
    );
    let bad_code = r#"{"error":"","message":"Invalid TOTP code! Server time: 2026-12-07 12:00:00 UTC IP: 127.0.0.1"}"#;
    assert_eq!(token_error(400, &[], bad_code, "password+code"), ApiError::TwoFactorCodeRejected);
    let bad_recovery = r#"{"error":"","message":"Two-step token is invalid. Try again."}"#;
    assert_eq!(
        token_error(400, &[], bad_recovery, "password+code"),
        ApiError::TwoFactorCodeRejected
    );
}

#[test]
fn version_refusals_and_refresh_failures_are_recognised() {
    let version = r#"{"error":"invalid_client_version","error_description":"Your client is too old","ErrorModel":{"Message":"Your client is too old"}}"#;
    assert_eq!(
        token_error(400, &[], version, "password"),
        ApiError::ClientVersionRefused { message: "Your client is too old".into() }
    );
    assert_eq!(
        token_error(400, &[], r#"{"error":"invalid_grant"}"#, "refresh"),
        ApiError::LoginRequired
    );
    assert_eq!(token_error(401, &[], "", "refresh"), ApiError::LoginRequired);
}

#[test]
fn rate_limits_redirects_and_other_refusals() {
    assert_eq!(
        token_error(429, &[("Retry-After", "30")], "", "password"),
        ApiError::RateLimited { retry_after_seconds: Some(30) }
    );
    assert_eq!(
        token_error(302, &[("Location", "https://evil.example/steal")], "", "password").to_string(),
        "(server answer): expected a direct answer (redirects are not followed) | received: HTTP 302 to evil.example"
    );
    assert_eq!(
        token_error(301, &[("Location", "https://vault.test/elsewhere")], "", "password")
            .to_string(),
        "(server answer): expected a direct answer (redirects are not followed) | received: HTTP 301 to the same host"
    );
    let disabled = r#"{"error":"","message":"This user has been disabled"}"#;
    assert_eq!(
        token_error(400, &[], disabled, "password"),
        ApiError::Rejected { status: 400, message: "This user has been disabled".into() }
    );
    assert_eq!(
        token_error(502, &[], "<html>bad gateway</html>", "password"),
        ApiError::Rejected { status: 502, message: "no error message".into() }
    );
    assert_eq!(
        token_error(404, &[], "", "password").to_string(),
        "(server endpoint): expected an endpoint of a server that speaks the client API | received: HTTP 404"
    );
}

#[test]
fn a_token_response_without_a_token_is_incompatible() {
    let server = ScriptedServer::new();
    server.expect(Method::Post, TOKEN, 200, r#"{"token_type":"Bearer"}"#).expect(
        Method::Post,
        TOKEN,
        200,
        "not json",
    );
    let api = client(&server);
    assert_eq!(
        api.login_with_password("u@example.com", PASSWORD_HASH, None).unwrap_err().to_string(),
        "(token response): expected access_token, expires_in and optional refresh_token | received: an object without them"
    );
    assert!(matches!(
        api.login_with_password("u@example.com", PASSWORD_HASH, None),
        Err(ApiError::Incompatible { what: "token response", .. })
    ));
}

#[test]
fn transport_failures_become_api_errors() {
    let server = ScriptedServer::new();
    server
        .expect_failure(
            Method::Get,
            "/api/config",
            TransportError::Unreachable { detail: "connection refused".into() },
        )
        .expect_failure(
            Method::Get,
            "/api/config",
            TransportError::Tls { detail: "invalid peer certificate: UnknownIssuer".into() },
        )
        .expect_failure(Method::Get, "/api/config", TransportError::Timeout);
    let api = client(&server);
    assert_eq!(
        api.config().unwrap_err(),
        ApiError::Unreachable { detail: "connection refused".into() }
    );
    assert!(matches!(api.config(), Err(ApiError::Tls { .. })));
    assert_eq!(api.config().unwrap_err(), ApiError::Timeout);
}

#[test]
fn sync_sends_the_bearer_token_and_allows_large_bodies() {
    let server = ScriptedServer::new();
    server
        .expect(Method::Get, "/api/sync?excludeDomains=true", 200, r#"{"object":"sync"}"#)
        .expect(Method::Get, "/api/sync?excludeDomains=true", 401, "")
        .expect(Method::Get, "/api/sync?excludeDomains=true", 500, r#"{"message":"boom"}"#);
    let api = client(&server);
    assert_eq!(api.sync("access-1").unwrap().as_slice(), br#"{"object":"sync"}"#);
    let request = server.last_request();
    assert_eq!(request.header("Authorization"), Some("Bearer access-1"));
    // Regression: 64 MiB of tiny JSON values expanded past 1 GiB while parsed.
    assert_eq!(request.response_limit, 32 << 20, "expected a 32 MiB sync limit");
    let error = api.sync("access-2").unwrap_err();
    assert_eq!(error, ApiError::Unauthorized);
    assert_no_secret(&error, &["access-2"]);
    assert_eq!(
        api.sync("access-3").unwrap_err(),
        ApiError::Rejected { status: 500, message: "boom".into() }
    );
}

#[test]
fn revision_date_is_a_bare_integer() {
    let server = ScriptedServer::new();
    server.expect(Method::Get, "/api/accounts/revision-date", 200, "1765100000123").expect(
        Method::Get,
        "/api/accounts/revision-date",
        200,
        r#"{"date":1}"#,
    );
    let api = client(&server);
    assert_eq!(api.revision_date("a").unwrap(), 1_765_100_000_123);
    assert_eq!(server.last_request().header("Authorization"), Some("Bearer a"));
    assert_eq!(
        api.revision_date("a").unwrap_err().to_string(),
        "(revision date): expected milliseconds since the epoch as a bare integer | received: 10 bytes"
    );
}

#[test]
fn config_reads_version_and_server_name() {
    let server = ScriptedServer::new();
    server
        .expect(
            Method::Get,
            "/api/config",
            200,
            r#"{"version":"2026.6.0","gitHash":"abc123","server":{"name":"Vaultwarden","url":"https://github.com/dani-garcia/vaultwarden"},"object":"config"}"#,
        )
        .expect(Method::Get, "/api/config", 200, r#"{"object":"config"}"#);
    let api = client(&server);
    assert_eq!(
        api.config().unwrap(),
        ServerConfig {
            version: "2026.6.0".into(),
            git_hash: Some("abc123".into()),
            server_name: Some("Vaultwarden".into()),
        }
    );
    assert_eq!(
        api.config().unwrap_err().to_string(),
        "(server configuration): expected a version | received: none"
    );
}

#[test]
fn email_login_code_request_names_the_device() {
    let server = ScriptedServer::new();
    server.expect(Method::Post, "/api/two-factor/send-email-login", 200, "").expect(
        Method::Post,
        "/api/two-factor/send-email-login",
        400,
        r#"{"message":"Username or password is incorrect. Try again"}"#,
    );
    let api = client(&server);
    api.send_email_login_code("u@example.com", PASSWORD_HASH).unwrap();
    let body = server.last_request().json();
    assert_eq!(body["email"], "u@example.com");
    assert_eq!(body["masterPasswordHash"], PASSWORD_HASH);
    assert_eq!(body["deviceIdentifier"], "0b9e5f6a-1c2d-4e3f-8a9b-0c1d2e3f4a5b");
    let error = api.send_email_login_code("u@example.com", PASSWORD_HASH).unwrap_err();
    assert_eq!(
        error,
        ApiError::Rejected {
            status: 400,
            message: "Username or password is incorrect. Try again".into()
        }
    );
    assert_no_secret(&error, &[PASSWORD_HASH]);
}

#[test]
fn client_debug_names_server_and_device_only() {
    let server = ScriptedServer::new();
    let api = client(&server);
    let text = format!("{api:?}");
    assert!(text.starts_with("ApiClient { server: ServerUrl(https://vault.test)"), "{text}");
    assert_eq!(api.server().as_str(), BASE);
    assert_eq!(api.device().device_type, DeviceType::LinuxDesktop);
}
