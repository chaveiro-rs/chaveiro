// SPDX-License-Identifier: GPL-3.0-or-later

//! Single sign-on: the OAuth 2 authorization code grant with PKCE, as a native client
//! runs it.
//!
//! The server registers `http://localhost:<port>`, ports [`SSO_REDIRECT_PORTS`], as
//! redirect URIs of the client id chaveiro logs in with. Vaultwarden does not refuse any
//! other address: it sends the browser to the official app's own instead, so the URI has
//! to be exactly one of those.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::client::{CLIENT_ID, Grant, SecondFactor};
use super::wire::{parse_json, text_at};
use super::{ApiClient, ApiError, HttpTransport, Method, Tokens};

/// The ports of the loopback redirect URIs both servers register.
pub const SSO_REDIRECT_PORTS: [u16; 6] = [8065, 8066, 8067, 8068, 8069, 8070];

/// One sign-in's own secrets: the PKCE verifier, and the `state` its answer must carry.
pub struct SsoAttempt {
    verifier: Zeroizing<String>,
    state: String,
}

impl SsoAttempt {
    /// Fresh secrets from the system's generator.
    ///
    /// # Errors
    /// [`ApiError::Incompatible`] when the system gives no random bytes.
    pub fn generate() -> Result<Self, ApiError> {
        let random = || {
            let mut bytes = Zeroizing::new([0_u8; 32]);
            getrandom::fill(bytes.as_mut_slice()).map_err(|error| {
                ApiError::incompatible("random bytes", "32 from the system", error.to_string())
            })?;
            Ok::<_, ApiError>(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
        };
        Ok(Self { verifier: random()?, state: random()?.to_string() })
    }

    /// What the redirect back must carry as `state`.
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }
}

impl std::fmt::Debug for SsoAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsoAttempt").finish_non_exhaustive()
    }
}

impl<T: HttpTransport> ApiClient<T> {
    /// `GET /identity/sso/prevalidate`, then the address to open in the browser.
    /// `organization` is the organization's SSO identifier, which the official server
    /// requires and Vaultwarden ignores.
    ///
    /// # Errors
    /// [`ApiError::Rejected`] when the server offers no single sign-on, or not for that
    /// identifier; transport errors.
    pub fn sso_authorize_url(
        &self,
        attempt: &SsoAttempt,
        organization: Option<&str>,
        redirect_uri: &str,
    ) -> Result<String, ApiError> {
        const WHAT: &str = "single sign-on address";
        let mut path = "/identity/sso/prevalidate".to_owned();
        if let Some(organization) = organization {
            let query: String = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("domainHint", organization)
                .finish();
            path = format!("{path}?{query}");
        }
        let response = self.exchange(Method::Get, &path, Zeroizing::new(Vec::new()), None)?;
        let response = self.ensure_success(response)?;
        let value = parse_json("single sign-on prevalidation", &response.body)?;
        let token = text_at(&value, "/token").ok_or_else(|| {
            ApiError::incompatible("single sign-on prevalidation", "a token", "none")
        })?;

        let mut url = Url::parse(&self.server().join("/identity/connect/authorize"))
            .map_err(|error| ApiError::incompatible(WHAT, "a URL", error.to_string()))?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(attempt.verifier.as_bytes()));
        let mut query = url.query_pairs_mut();
        query
            .append_pair("client_id", CLIENT_ID)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "api offline_access")
            .append_pair("state", &attempt.state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("response_mode", "query")
            .append_pair("ssoToken", token);
        if let Some(organization) = organization {
            query.append_pair("domain_hint", organization);
        }
        drop(query);
        Ok(url.into())
    }

    /// The `authorization_code` grant: the code the browser brought back, with the
    /// verifier of the `attempt` that asked for it. A second factor goes with the same
    /// code, after [`ApiError::TwoFactorRequired`].
    ///
    /// # Errors
    /// [`ApiError::TwoFactorRequired`], [`ApiError::TwoFactorCodeRejected`],
    /// [`ApiError::Rejected`] with the server's message, and transport errors.
    pub fn login_with_sso_code(
        &self,
        attempt: &SsoAttempt,
        code: &str,
        redirect_uri: &str,
        second_factor: Option<&SecondFactor>,
    ) -> Result<Tokens, ApiError> {
        let device = self.device();
        let device_type = device.device_type.id().to_string();
        let mut fields: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT_ID),
            ("code", code),
            ("code_verifier", attempt.verifier.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "api offline_access"),
            ("deviceType", &device_type),
            ("deviceIdentifier", &device.identifier),
            ("deviceName", &device.name),
        ];
        let provider_id;
        if let Some(SecondFactor::Code { provider, code, .. }) = second_factor {
            provider_id = provider.id().to_string();
            fields.push(("twoFactorToken", code.as_str()));
            fields.push(("twoFactorProvider", &provider_id));
            fields.push(("twoFactorRemember", "0"));
        }
        self.token(&fields, Grant::Sso { with_second_factor: second_factor.is_some() })
    }
}

#[cfg(test)]
mod tests;
