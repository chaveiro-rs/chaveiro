// SPDX-License-Identifier: GPL-3.0-or-later

//! The calls a read-only client makes: prelogin, the token grants, the email code, sync,
//! the revision date and the server configuration.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::error::sanitize_message;
use super::transport::{HttpRequest, HttpResponse, HttpTransport, Method};
use super::wire::{form_body, json_body, parse_json, text_at};
use super::{ApiError, ApiKey, SecurityKeyChallenge, ServerUrl, TwoFactorProvider};
use crate::crypto::CryptoError;
use crate::crypto::kdf::Kdf;

/// The `Bitwarden-Client-Version` this client sends: the protocol level it implements.
/// Servers gate features on it; Vaultwarden hides SSH key items below 2024.12.0 and
/// refuses new-format accounts below 2026.10.2 for desktop device types.
pub const CLIENT_VERSION: &str = "2026.11.0";

/// `User-Agent` of every request.
pub const USER_AGENT: &str = concat!("chaveiro/", env!("CARGO_PKG_VERSION"));

/// Largest response body accepted from any call but sync.
pub const RESPONSE_LIMIT: usize = 1 << 20;

/// Largest sync response accepted. A sync carries every item, so it can be large.
///
/// The whole body is parsed into a `serde_json::Value` before items are read, and a body of
/// tiny values (`[0,0,…]`, `{}` lists) grows about 16 times in that form, more while its
/// vectors double. 32 MiB keeps that worst case near half a GiB; a real item takes 1 to 2
/// KiB on the wire, so the limit still fits about 16 000 items.
pub const SYNC_RESPONSE_LIMIT: usize = 32 << 20;

/// `client_id` of the password, single sign-on and refresh grants.
pub(super) const CLIENT_ID: &str = "desktop";

/// The device type sent with logins and in the `Device-Type` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    /// 6: Windows desktop.
    WindowsDesktop,
    /// 7: macOS desktop.
    MacOsDesktop,
    /// 8: Linux desktop.
    LinuxDesktop,
}

impl DeviceType {
    /// The type of the system this was built for; Linux for every Unix but macOS.
    #[must_use]
    pub fn current() -> Self {
        if cfg!(windows) {
            Self::WindowsDesktop
        } else if cfg!(target_os = "macos") {
            Self::MacOsDesktop
        } else {
            Self::LinuxDesktop
        }
    }

    /// The number on the wire.
    #[must_use]
    pub fn id(self) -> u8 {
        match self {
            Self::WindowsDesktop => 6,
            Self::MacOsDesktop => 7,
            Self::LinuxDesktop => 8,
        }
    }
}

/// How this installation identifies itself at login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// A random UUID generated once per installation. A new one registers a new device
    /// and can trigger new-device emails or verification.
    pub identifier: String,
    /// Shown in the account's device list.
    pub name: String,
    /// Sent as `deviceType` and `Device-Type`.
    pub device_type: DeviceType,
}

/// What prelogin returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prelogin {
    /// The account's KDF. Unknown emails get stable fake settings, so this never tells
    /// whether an account exists.
    pub kdf: Kdf,
    /// The salt, when the server sends one; otherwise the email is the salt.
    pub salt: Option<String>,
}

/// A second factor for the password grant.
pub enum SecondFactor {
    /// A code from `provider`. `remember` asks for a token that skips the second factor
    /// on this device next time.
    Code {
        /// Which method the code comes from.
        provider: TwoFactorProvider,
        /// The code.
        code: Zeroizing<String>,
        /// Ask for a remember token.
        remember: bool,
    },
    /// A remember token from an earlier login.
    RememberToken(Zeroizing<String>),
    /// The code the server emailed to verify a new device.
    NewDeviceCode(Zeroizing<String>),
}

impl fmt::Debug for SecondFactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code { provider, remember, .. } => f
                .debug_struct("Code")
                .field("provider", provider)
                .field("code", &"<redacted>")
                .field("remember", remember)
                .finish(),
            Self::RememberToken(_) => f.write_str("RememberToken(<redacted>)"),
            Self::NewDeviceCode(_) => f.write_str("NewDeviceCode(<redacted>)"),
        }
    }
}

/// The tokens a grant returned.
#[derive(Deserialize)]
pub struct Tokens {
    /// Bearer token for `/api` calls.
    pub access_token: Zeroizing<String>,
    /// Lifetime of the access token in seconds.
    #[serde(default)]
    pub expires_in: u64,
    /// Token for the refresh grant. The API key grant returns none.
    #[serde(default)]
    pub refresh_token: Option<Zeroizing<String>>,
    /// Remember-this-device token, when one was asked for and issued.
    #[serde(default, rename = "twoFactorToken")]
    pub remember_token: Option<Zeroizing<String>>,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("access_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "<redacted>"))
            .field("remember_token", &self.remember_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What `/api/config` says about the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// The client API version the server implements.
    pub version: String,
    /// The server's build, when it says.
    pub git_hash: Option<String>,
    /// The server's name, when it says (Vaultwarden says `Vaultwarden`).
    pub server_name: Option<String>,
}

/// Which token grant a response answers; errors read differently for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Grant {
    Password { with_second_factor: bool },
    Sso { with_second_factor: bool },
    ApiKey,
    Refresh,
}

/// The HTTP calls, over any [`HttpTransport`].
pub struct ApiClient<T> {
    transport: T,
    server: ServerUrl,
    device: Device,
}

impl<T> fmt::Debug for ApiClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("server", &self.server)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> ApiClient<T> {
    /// A client of `server` that identifies as `device`.
    pub fn new(transport: T, server: ServerUrl, device: Device) -> Self {
        Self { transport, server, device }
    }

    /// The server's base URL.
    #[must_use]
    pub fn server(&self) -> &ServerUrl {
        &self.server
    }

    /// The device this client logs in as.
    #[must_use]
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// `POST /identity/accounts/prelogin`: the KDF settings of `email`.
    ///
    /// # Errors
    /// [`ApiError::Incompatible`] when the settings are missing or out of range; transport
    /// and server errors otherwise.
    pub fn prelogin(&self, email: &str) -> Result<Prelogin, ApiError> {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
        }
        const WHAT: &str = "prelogin response";
        let body = json_body(&Body { email }, email.len() * 2 + 32);
        let response = self.exchange(Method::Post, "/identity/accounts/prelogin", body, None)?;
        let value = parse_json(WHAT, &self.ensure_success(response)?.body)?;

        // `kdfSettings` is the current shape; the flat fields are the older one.
        let settings = value.get("kdfSettings").filter(|settings| settings.is_object());
        let number = |nested: &str, flat: &str| {
            settings.and_then(|settings| settings.get(nested)).or_else(|| value.get(flat))
        };
        let as_u32 = |item: Option<&Value>| {
            item.and_then(Value::as_u64).and_then(|number| u32::try_from(number).ok())
        };
        let kdf_type = number("kdfType", "kdf")
            .and_then(Value::as_i64)
            .ok_or_else(|| ApiError::incompatible(WHAT, "a numeric kdfType", "none"))?;
        let iterations = as_u32(number("iterations", "kdfIterations"))
            .ok_or_else(|| ApiError::incompatible(WHAT, "a numeric iteration count", "none"))?;
        let invalid = |error: CryptoError| {
            ApiError::incompatible(WHAT, "valid KDF settings", error.to_string())
        };
        let kdf = Kdf::parse_wire(
            kdf_type,
            iterations,
            as_u32(number("memory", "kdfMemory")),
            as_u32(number("parallelism", "kdfParallelism")),
        )
        .map_err(invalid)?;
        // A cheap KDF makes the hash sent next cheap to brute-force, so it gets its own
        // error, which the account layer reports as a refused downgrade.
        if let Some(shortfall) = kdf.shortfall() {
            return Err(ApiError::KdfBelowMinimum(shortfall));
        }
        kdf.validate().map_err(invalid)?;
        let salt = text_at(&value, "/salt").map(str::to_owned);
        Ok(Prelogin { kdf, salt })
    }

    /// The `password` grant. `password_hash` is
    /// [`crate::crypto::kdf::MasterKey::server_password_hash`].
    ///
    /// # Errors
    /// [`ApiError::WrongCredentials`], [`ApiError::TwoFactorRequired`],
    /// [`ApiError::NewDeviceVerificationRequired`], [`ApiError::TwoFactorCodeRejected`],
    /// [`ApiError::ClientVersionRefused`], [`ApiError::RateLimited`], and transport errors.
    pub fn login_with_password(
        &self,
        email: &str,
        password_hash: &str,
        second_factor: Option<&SecondFactor>,
    ) -> Result<Tokens, ApiError> {
        let device_type = self.device.device_type.id().to_string();
        let mut fields: Vec<(&str, &str)> = vec![
            ("grant_type", "password"),
            ("username", email),
            ("password", password_hash),
            ("scope", "api offline_access"),
            ("client_id", CLIENT_ID),
            ("deviceType", &device_type),
            ("deviceIdentifier", &self.device.identifier),
            ("deviceName", &self.device.name),
        ];
        let provider_id;
        match second_factor {
            None => {}
            Some(SecondFactor::Code { provider, code, remember }) => {
                provider_id = provider.id().to_string();
                fields.push(("twoFactorToken", code.as_str()));
                fields.push(("twoFactorProvider", &provider_id));
                fields.push(("twoFactorRemember", if *remember { "1" } else { "0" }));
            }
            Some(SecondFactor::RememberToken(token)) => {
                fields.push(("twoFactorToken", token.as_str()));
                fields.push(("twoFactorProvider", "5"));
                fields.push(("twoFactorRemember", "0"));
            }
            Some(SecondFactor::NewDeviceCode(code)) => fields.push(("newDeviceOtp", code.as_str())),
        }
        self.token(&fields, Grant::Password { with_second_factor: second_factor.is_some() })
    }

    /// The `client_credentials` grant with a personal API key, as the official clients
    /// send it: scope `api` and the device fields. It skips the second factor; some
    /// servers return a refresh token with it, others do not.
    ///
    /// # Errors
    /// [`ApiError::WrongCredentials`] for a key the server does not know; otherwise as
    /// [`ApiClient::login_with_password`].
    pub fn login_with_api_key(&self, key: &ApiKey) -> Result<Tokens, ApiError> {
        let device_type = self.device.device_type.id().to_string();
        self.token(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", key.client_id()),
                ("client_secret", key.client_secret()),
                ("scope", "api"),
                ("deviceType", &device_type),
                ("deviceIdentifier", &self.device.identifier),
                ("deviceName", &self.device.name),
            ],
            Grant::ApiKey,
        )
    }

    /// The `refresh_token` grant.
    ///
    /// # Errors
    /// [`ApiError::LoginRequired`] when the refresh token is no longer accepted; transport
    /// errors otherwise.
    pub fn refresh(&self, refresh_token: &str) -> Result<Tokens, ApiError> {
        self.token(
            &[
                ("grant_type", "refresh_token"),
                ("client_id", CLIENT_ID),
                ("refresh_token", refresh_token),
            ],
            Grant::Refresh,
        )
    }

    /// `POST /api/two-factor/send-email-login`: asks the server to email a login code.
    ///
    /// # Errors
    /// [`ApiError::Rejected`] when the server refuses (wrong password, no email provider);
    /// transport errors otherwise.
    pub fn send_email_login_code(&self, email: &str, password_hash: &str) -> Result<(), ApiError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body<'a> {
            device_identifier: &'a str,
            email: &'a str,
            master_password_hash: &'a str,
        }
        let body = Body {
            device_identifier: &self.device.identifier,
            email,
            master_password_hash: password_hash,
        };
        let capacity = 2 * (self.device.identifier.len() + email.len() + password_hash.len()) + 96;
        let response = self.exchange(
            Method::Post,
            "/api/two-factor/send-email-login",
            json_body(&body, capacity),
            None,
        )?;
        self.ensure_success(response).map(drop)
    }

    /// `GET /api/sync?excludeDomains=true`: the whole vault, as received. The caller keeps
    /// the bytes for the cache; items stay encrypted under the account's keys.
    ///
    /// # Errors
    /// [`ApiError::Unauthorized`] when the access token is refused; transport errors.
    pub fn sync(&self, access_token: &str) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let response = self.exchange_with_limit(
            Method::Get,
            "/api/sync?excludeDomains=true",
            Zeroizing::new(Vec::new()),
            Some(access_token),
            SYNC_RESPONSE_LIMIT,
        )?;
        let mut response = self.ensure_success(response)?;
        Ok(std::mem::take(&mut response.body))
    }

    /// `GET /api/accounts/revision-date`: when the vault last changed, in milliseconds
    /// since the Unix epoch. Cheap to poll before deciding to sync.
    ///
    /// # Errors
    /// [`ApiError::Unauthorized`] when the access token is refused; transport errors.
    pub fn revision_date(&self, access_token: &str) -> Result<i64, ApiError> {
        let response = self.exchange(
            Method::Get,
            "/api/accounts/revision-date",
            Zeroizing::new(Vec::new()),
            Some(access_token),
        )?;
        let response = self.ensure_success(response)?;
        let text = std::str::from_utf8(&response.body).unwrap_or_default().trim();
        text.parse::<i64>().map_err(|_| {
            ApiError::incompatible(
                "revision date",
                "milliseconds since the epoch as a bare integer",
                format!("{} bytes", response.body.len()),
            )
        })
    }

    /// A write to an item: `POST /api/ciphers` (create), `PUT /api/ciphers/{id}` (update)
    /// or `PUT /api/ciphers/{id}/delete` (move to the trash); or to a folder: `POST
    /// /api/folders`, `PUT /api/folders/{id}` or `DELETE /api/folders/{id}`. `body` is the
    /// JSON request, empty for a delete. Returns the `id` of what the server answers with,
    /// when it answers with one.
    ///
    /// # Errors
    /// [`ApiError::Unauthorized`] when the access token is refused; [`ApiError::Rejected`]
    /// with the server's message for a refused write, status 404 for an item that is not
    /// there; transport errors.
    pub(crate) fn write_cipher(
        &self,
        access_token: &str,
        method: Method,
        path: &str,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<Option<String>, ApiError> {
        let response = self.exchange(method, path, body, Some(access_token))?;
        // On an item path a 404 means the item is gone (the official server's answer for
        // one deleted elsewhere), not that the server lacks the endpoint.
        if response.status == 404 {
            return Err(ApiError::Rejected { status: 404, message: "no such item".to_owned() });
        }
        let response = self.ensure_success(response)?;
        // The write is done once the server says 2xx; a body that does not parse only
        // means there is no id to read.
        Ok(parse_json("item write response", &response.body)
            .ok()
            .and_then(|value| text_at(&value, "/id").map(str::to_owned)))
    }

    /// `GET /api/ciphers/{id}/attachment/{attachment}`: where the sealed file is.
    ///
    /// # Errors
    /// [`ApiError::Unauthorized`] when the access token is refused; [`ApiError::Incompatible`]
    /// when the answer names no address; transport errors.
    pub(crate) fn attachment_url(
        &self,
        access_token: &str,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<String, ApiError> {
        const WHAT: &str = "attachment address";
        // Both come from the server's own sync and go into a path.
        let plain = |id: &str| id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !plain(item_id) || !plain(attachment_id) {
            return Err(ApiError::incompatible(WHAT, "ids of letters, digits and -", "another"));
        }
        let path = format!("/api/ciphers/{item_id}/attachment/{attachment_id}");
        let response =
            self.exchange(Method::Get, &path, Zeroizing::new(Vec::new()), Some(access_token))?;
        let value = parse_json(WHAT, &self.ensure_success(response)?.body)?;
        text_at(&value, "/url")
            .map(str::to_owned)
            .ok_or_else(|| ApiError::incompatible(WHAT, "a url", "none"))
    }

    /// Downloads the sealed file at `url`, which the server named, without the session's
    /// token: the address carries its own, and may be on another host. It has to be
    /// `https`, or be under the server's own URL.
    ///
    /// # Errors
    /// [`ApiError::Incompatible`] for another address or a failed download; transport
    /// errors, [`TransportError::BodyTooLarge`](super::TransportError::BodyTooLarge) past
    /// `limit`.
    pub(crate) fn download(&self, url: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        const WHAT: &str = "attachment download";
        if !url.starts_with("https://") && !url.starts_with(&self.server.join("/")) {
            return Err(ApiError::incompatible(
                WHAT,
                "an https address, or one of this server",
                "another kind of address",
            ));
        }
        let headers = vec![("User-Agent", Zeroizing::new(USER_AGENT.to_owned()))];
        let request = HttpRequest {
            method: Method::Get,
            url: url.to_owned(),
            headers,
            body: Zeroizing::new(Vec::new()),
            response_limit: limit,
        };
        let mut response = self.transport.send(request)?;
        if !(200..300).contains(&response.status) {
            return Err(ApiError::incompatible(
                WHAT,
                "a 2xx answer",
                format!("HTTP {}", response.status),
            ));
        }
        Ok(std::mem::take(&mut response.body))
    }

    /// `GET /api/config`: the server's version and name. Needs no login; a quick way to
    /// check that a URL points at a compatible server.
    ///
    /// # Errors
    /// [`ApiError::Incompatible`] when the answer has no version; transport errors.
    pub fn config(&self) -> Result<ServerConfig, ApiError> {
        const WHAT: &str = "server configuration";
        let response =
            self.exchange(Method::Get, "/api/config", Zeroizing::new(Vec::new()), None)?;
        let value = parse_json(WHAT, &self.ensure_success(response)?.body)?;
        let version = text_at(&value, "/version")
            .ok_or_else(|| ApiError::incompatible(WHAT, "a version", "none"))?;
        Ok(ServerConfig {
            version: sanitize_message(version),
            git_hash: text_at(&value, "/gitHash").map(sanitize_message),
            server_name: text_at(&value, "/server/name").map(sanitize_message),
        })
    }

    pub(super) fn token(&self, fields: &[(&str, &str)], grant: Grant) -> Result<Tokens, ApiError> {
        let response =
            self.exchange(Method::Post, "/identity/connect/token", form_body(fields), None)?;
        if response.status != 200 {
            return Err(self.token_error(&response, grant));
        }
        let value = parse_json("token response", &response.body)?;
        let tokens: Tokens = serde_json::from_value(value).map_err(|_| {
            ApiError::incompatible(
                "token response",
                "access_token, expires_in and optional refresh_token",
                "an object without them",
            )
        })?;
        if tokens.access_token.is_empty() {
            return Err(ApiError::incompatible(
                "token response",
                "a non-empty access_token",
                "an empty one",
            ));
        }
        Ok(tokens)
    }

    /// Reads a token endpoint failure. Servers differ: Vaultwarden reports a wrong
    /// password as a generic error with `error: ""` and the text in `message`, the official
    /// server as `invalid_grant` with `invalid_username_or_password`.
    fn token_error(&self, response: &HttpResponse, grant: Grant) -> ApiError {
        if let Some(error) = self.transport_level_error(response) {
            return error;
        }
        let Ok(value) = parse_json("token error", &response.body) else {
            if grant == Grant::Refresh && matches!(response.status, 400 | 401) {
                return ApiError::LoginRequired;
            }
            return status_error(response.status, None);
        };
        let error = text_at(&value, "/error").unwrap_or_default();
        let description = text_at(&value, "/error_description").unwrap_or_default();
        let message = text_at(&value, "/errorModel/message")
            .or_else(|| text_at(&value, "/message"))
            .unwrap_or_default();
        let says = |needle: &str| {
            [description, message].iter().any(|text| text.to_ascii_lowercase().contains(needle))
        };

        if value.get("twoFactorProviders").is_some_and(|providers| !providers.is_null())
            || description == "Two factor required."
        {
            return two_factor_required(&value, &self.server);
        }
        if says("new device verification required") {
            return ApiError::NewDeviceVerificationRequired;
        }
        if matches!(error, "version_header_missing" | "invalid_client_version") {
            let text = if description.is_empty() { message } else { description };
            return ApiError::ClientVersionRefused { message: sanitize_message(text) };
        }
        match grant {
            Grant::Refresh => {
                if error == "invalid_grant" || matches!(response.status, 400 | 401) {
                    return ApiError::LoginRequired;
                }
            }
            Grant::Password { with_second_factor } => {
                // Vaultwarden's words, then the official server's. Neither sends a code
                // of its own: the official one says `invalid_grant`, as for a password.
                let vaultwarden = says("sso sign-in is required");
                if vaultwarden || says("sso authentication is required") {
                    let text = if message.is_empty() { description } else { message };
                    return ApiError::SsoRequired {
                        status: response.status,
                        message: sanitize_message(text),
                        argument: (!vaultwarden).then(|| sso_identifier(&value)),
                    };
                }
                if description == "invalid_username_or_password"
                    || says("username or password is incorrect")
                {
                    return ApiError::WrongCredentials;
                }
                if with_second_factor && (says("two-step") || says("totp") || says("token")) {
                    return ApiError::TwoFactorCodeRejected;
                }
            }
            Grant::Sso { with_second_factor } => {
                if with_second_factor && (says("two-step") || says("totp")) {
                    return ApiError::TwoFactorCodeRejected;
                }
            }
            Grant::ApiKey => {
                if error == "invalid_client" || says("client_secret") || says("client_id") {
                    return ApiError::WrongCredentials;
                }
            }
        }
        let text = [message, description, error]
            .into_iter()
            .find(|text| !text.is_empty())
            .map(sanitize_message);
        status_error(response.status, text)
    }

    /// Redirects and rate limits, which read the same on every endpoint.
    fn transport_level_error(&self, response: &HttpResponse) -> Option<ApiError> {
        match response.status {
            300..=399 => {
                let location = response.header("location").unwrap_or("nowhere");
                let target = location
                    .split_once("://")
                    .map_or(location, |(_, rest)| rest.split('/').next().unwrap_or_default());
                let target =
                    if target == self.server.authority() { "the same host" } else { target };
                Some(ApiError::incompatible(
                    "server answer",
                    "a direct answer (redirects are not followed)",
                    format!("HTTP {} to {}", response.status, sanitize_message(target)),
                ))
            }
            429 => Some(ApiError::RateLimited {
                retry_after_seconds: response
                    .header("retry-after")
                    .and_then(|value| value.trim().parse().ok()),
            }),
            _ => None,
        }
    }

    pub(super) fn ensure_success(&self, response: HttpResponse) -> Result<HttpResponse, ApiError> {
        if (200..300).contains(&response.status) {
            return Ok(response);
        }
        if let Some(error) = self.transport_level_error(&response) {
            return Err(error);
        }
        if response.status == 401 {
            return Err(ApiError::Unauthorized);
        }
        let message = parse_json("error body", &response.body).ok().and_then(|value| {
            text_at(&value, "/errorModel/message")
                .or_else(|| text_at(&value, "/message"))
                .filter(|text| !text.is_empty())
                .map(sanitize_message)
        });
        Err(status_error(response.status, message))
    }

    pub(super) fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Zeroizing<Vec<u8>>,
        access_token: Option<&str>,
    ) -> Result<HttpResponse, ApiError> {
        self.exchange_with_limit(method, path, body, access_token, RESPONSE_LIMIT)
    }

    fn exchange_with_limit(
        &self,
        method: Method,
        path: &str,
        body: Zeroizing<Vec<u8>>,
        access_token: Option<&str>,
        response_limit: usize,
    ) -> Result<HttpResponse, ApiError> {
        let text = |value: &str| Zeroizing::new(value.to_owned());
        let mut headers = vec![
            ("Accept", text("application/json")),
            ("Bitwarden-Client-Version", text(CLIENT_VERSION)),
            ("Device-Type", text(&self.device.device_type.id().to_string())),
            ("User-Agent", text(USER_AGENT)),
        ];
        if method != Method::Get {
            let content_type = if path == "/identity/connect/token" {
                "application/x-www-form-urlencoded; charset=utf-8"
            } else {
                "application/json; charset=utf-8"
            };
            headers.push(("Content-Type", text(content_type)));
        }
        if let Some(token) = access_token {
            let mut value = Zeroizing::new(String::with_capacity(token.len() + 7));
            value.push_str("Bearer ");
            value.push_str(token);
            headers.push(("Authorization", value));
        }
        let request =
            HttpRequest { method, url: self.server.join(path), headers, body, response_limit };
        Ok(self.transport.send(request)?)
    }
}

/// The organization identifier the official server names, when it is safe to put in a
/// command the user copies; else a placeholder for them to fill in.
fn sso_identifier(value: &Value) -> String {
    text_at(value, "/ssoOrganizationIdentifier")
        .filter(|identifier| {
            (1..=100).contains(&identifier.len())
                && !identifier.starts_with('-')
                && identifier.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        })
        .unwrap_or("<identifier>")
        .to_owned()
}

/// `TwoFactorRequired` from a token error body: provider ids from `TwoFactorProviders`
/// (strings or numbers), else the keys of `TwoFactorProviders2`.
fn two_factor_required(value: &Value, server: &ServerUrl) -> ApiError {
    let id_of = |item: &Value| {
        item.as_u64()
            .or_else(|| item.as_str().and_then(|text| text.parse().ok()))
            .and_then(|id| u8::try_from(id).ok())
    };
    let mut providers: Vec<TwoFactorProvider> = value
        .get("twoFactorProviders")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(id_of).map(TwoFactorProvider::from_id).collect())
        .unwrap_or_default();
    let details = value.get("twoFactorProviders2").and_then(Value::as_object);
    if providers.is_empty() {
        providers = details
            .map(|map| {
                map.keys()
                    .filter_map(|key| key.parse().ok())
                    .map(TwoFactorProvider::from_id)
                    .collect()
            })
            .unwrap_or_default();
    }
    let email_hint = details
        .and_then(|map| map.get("1"))
        .and_then(|data| text_at(data, "/email"))
        .map(sanitize_message);
    let security_key = details
        .and_then(|map| map.get("7"))
        .and_then(|data| SecurityKeyChallenge::from_details(data, server))
        .map(Box::new);
    ApiError::TwoFactorRequired { providers, email_hint, security_key }
}

fn status_error(status: u16, message: Option<String>) -> ApiError {
    match (status, message) {
        (404, _) => ApiError::incompatible(
            "server endpoint",
            "an endpoint of a server that speaks the client API",
            "HTTP 404",
        ),
        (status, Some(message)) => ApiError::Rejected { status, message },
        (status, None) => ApiError::Rejected { status, message: "no error message".to_owned() },
    }
}

#[cfg(test)]
mod tests;
