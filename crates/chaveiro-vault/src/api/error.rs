// SPDX-License-Identifier: GPL-3.0-or-later

//! What can go wrong talking to the server.

use std::fmt;

use super::TransportError;
use crate::crypto::kdf::KdfShortfall;

/// A two-factor method the server offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TwoFactorProvider {
    /// 0: a TOTP authenticator app.
    Authenticator,
    /// 1: a code sent by email.
    Email,
    /// 2: Duo.
    Duo,
    /// 3: YubiKey OTP.
    YubiKey,
    /// 4: legacy U2F.
    U2f,
    /// 5: a remember-this-device token from an earlier login.
    Remember,
    /// 6: Duo for an organization.
    OrganizationDuo,
    /// 7: WebAuthn / FIDO2.
    WebAuthn,
    /// 8: the recovery code.
    RecoveryCode,
    /// A provider number this client does not know.
    Other(u8),
}

impl TwoFactorProvider {
    /// The provider number on the wire.
    #[must_use]
    pub fn id(self) -> u8 {
        match self {
            Self::Authenticator => 0,
            Self::Email => 1,
            Self::Duo => 2,
            Self::YubiKey => 3,
            Self::U2f => 4,
            Self::Remember => 5,
            Self::OrganizationDuo => 6,
            Self::WebAuthn => 7,
            Self::RecoveryCode => 8,
            Self::Other(id) => id,
        }
    }

    /// The provider with wire number `id`.
    #[must_use]
    pub fn from_id(id: u8) -> Self {
        match id {
            0 => Self::Authenticator,
            1 => Self::Email,
            2 => Self::Duo,
            3 => Self::YubiKey,
            4 => Self::U2f,
            5 => Self::Remember,
            6 => Self::OrganizationDuo,
            7 => Self::WebAuthn,
            8 => Self::RecoveryCode,
            other => Self::Other(other),
        }
    }
}

/// Why an API call failed.
///
/// No variant carries a password hash, a token or a key. Server messages are kept only as
/// short, control-character-free text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiError {
    /// The server URL is not acceptable.
    InvalidServerUrl {
        /// What a valid URL needs.
        reason: &'static str,
        /// The value given, cut to 200 characters.
        received: String,
    },
    /// The email and password, or the API key, were refused.
    WrongCredentials,
    /// The account needs a second factor; log in again with one of `providers`.
    TwoFactorRequired {
        /// The methods the server offers, in its order.
        providers: Vec<TwoFactorProvider>,
        /// For the email provider: the address the code goes to, partly hidden by the
        /// server (`j***@example.com`).
        email_hint: Option<String>,
        /// For the WebAuthn provider: what a security key is to sign.
        security_key: Option<Box<super::SecurityKeyChallenge>>,
    },
    /// The server wants the code it just emailed to confirm this new device. Log in again
    /// with [`super::SecondFactor::NewDeviceCode`]. The official server does this;
    /// Vaultwarden does not.
    NewDeviceVerificationRequired,
    /// A second-factor code was refused.
    TwoFactorCodeRejected,
    /// The server refused this client's version header.
    ClientVersionRefused {
        /// What the server said.
        message: String,
    },
    /// The access token was refused (HTTP 401). Refresh it, or log in again.
    Unauthorized,
    /// The refresh token or API key is no longer accepted: the session ended, the password
    /// changed or the device was removed. Log in again.
    LoginRequired,
    /// Too many requests (HTTP 429).
    RateLimited {
        /// Seconds the server asked to wait, from `Retry-After`.
        retry_after_seconds: Option<u64>,
    },
    /// The server could not be reached.
    Unreachable {
        /// What the network layer reported.
        detail: String,
    },
    /// The TLS handshake failed, typically on a certificate the system does not trust.
    Tls {
        /// What the TLS layer reported.
        detail: String,
    },
    /// The server did not answer in time.
    Timeout,
    /// The server refused the request with an error message.
    Rejected {
        /// HTTP status.
        status: u16,
        /// The server's message.
        message: String,
    },
    /// The account has to log in with single sign-on, so the password was refused.
    SsoRequired {
        /// HTTP status.
        status: u16,
        /// The server's message.
        message: String,
        /// What `vault login --sso` needs after it here: nothing, the organization's
        /// identifier, or `<identifier>` when the server needs one and named none.
        argument: Option<String>,
    },
    /// Prelogin offered KDF settings below the accepted minimum. Nothing was derived or
    /// sent: a cheap KDF would make the password hash sent next cheap to brute-force.
    KdfBelowMinimum(KdfShortfall),
    /// The answer does not look like a compatible server's.
    Incompatible {
        /// What was being read.
        what: &'static str,
        /// What a compatible server sends.
        expected: &'static str,
        /// What arrived instead, described, never quoted when it could be secret.
        received: String,
    },
}

impl ApiError {
    pub(crate) fn incompatible(
        what: &'static str,
        expected: &'static str,
        received: impl Into<String>,
    ) -> Self {
        Self::Incompatible { what, expected, received: received.into() }
    }
}

impl From<TransportError> for ApiError {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Unreachable { detail } => Self::Unreachable { detail },
            TransportError::Tls { detail } => Self::Tls { detail },
            TransportError::Timeout => Self::Timeout,
            TransportError::BodyTooLarge { limit } => Self::Incompatible {
                what: "response body",
                expected: "a body within the size limit",
                received: format!("more than {limit} bytes"),
            },
            TransportError::Protocol { detail } => Self::Incompatible {
                what: "HTTP exchange",
                expected: "a valid HTTP response",
                received: detail,
            },
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidServerUrl { reason, received } => {
                write!(f, "(server URL): expected {reason} | received: {received:?}")
            }
            Self::WrongCredentials => f.write_str(
                "(login): expected credentials the server accepts | received: a refusal \
                 (wrong email, password or API key)",
            ),
            Self::TwoFactorRequired { providers, email_hint, .. } => {
                let ids: Vec<String> =
                    providers.iter().map(|provider| provider.id().to_string()).collect();
                write!(
                    f,
                    "(login): expected a second factor | received: a request for one of providers [{}]",
                    ids.join(", ")
                )?;
                if let Some(hint) = email_hint {
                    write!(f, " (email code goes to {hint})")?;
                }
                Ok(())
            }
            Self::NewDeviceVerificationRequired => f.write_str(
                "(login): expected the code the server emailed for this new device \
                 | received: a login without it",
            ),
            Self::TwoFactorCodeRejected => {
                f.write_str("(second factor): expected a valid code | received: a refused code")
            }
            Self::ClientVersionRefused { message } => write!(
                f,
                "(Bitwarden-Client-Version header): expected a version the server accepts \
                 | received: {message}"
            ),
            Self::Unauthorized => f.write_str(
                "(access token): expected a token the server accepts | received: HTTP 401",
            ),
            Self::LoginRequired => f.write_str(
                "(session): expected a refresh token or API key the server accepts \
                 | received: a refusal; log in again",
            ),
            Self::RateLimited { retry_after_seconds } => {
                write!(f, "(request rate): expected fewer requests | received: HTTP 429")?;
                if let Some(seconds) = retry_after_seconds {
                    write!(f, ", retry after {seconds} s")?;
                }
                Ok(())
            }
            Self::Unreachable { detail } => {
                write!(f, "(server connection): expected a reachable server | received: {detail}")
            }
            Self::Tls { detail } => write!(
                f,
                "(TLS handshake): expected a certificate the system trusts | received: {detail}"
            ),
            Self::Timeout => {
                f.write_str("(server connection): expected an answer in time | received: a timeout")
            }
            Self::Rejected { status, message } | Self::SsoRequired { status, message, .. } => {
                write!(f, "(server): expected success | received: HTTP {status}: {message}")
            }
            Self::KdfBelowMinimum(shortfall) => write!(
                f,
                "{shortfall} in the prelogin KDF; refused before deriving or sending the password hash"
            ),
            Self::Incompatible { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
        }
    }
}

impl std::error::Error for ApiError {}

/// A server message cut to `MAX` characters with control characters replaced, safe to
/// show and to log.
pub(crate) fn sanitize_message(message: &str) -> String {
    const MAX: usize = 200;
    let mut clean: String = message
        .trim()
        .chars()
        .take(MAX)
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect();
    if message.trim().chars().count() > MAX {
        clean.push('…');
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_ids_round_trip() {
        for id in 0..=10u8 {
            assert_eq!(TwoFactorProvider::from_id(id).id(), id);
        }
        assert_eq!(TwoFactorProvider::from_id(1), TwoFactorProvider::Email);
        assert_eq!(TwoFactorProvider::from_id(42), TwoFactorProvider::Other(42));
    }

    #[test]
    fn messages_follow_the_what_expected_received_shape() {
        let cases = [
            (
                ApiError::TwoFactorRequired {
                    providers: vec![TwoFactorProvider::Authenticator, TwoFactorProvider::Email],
                    email_hint: Some("j***@example.com".into()),
                    security_key: None,
                },
                "(login): expected a second factor | received: a request for one of providers [0, 1] (email code goes to j***@example.com)",
            ),
            (
                ApiError::RateLimited { retry_after_seconds: Some(30) },
                "(request rate): expected fewer requests | received: HTTP 429, retry after 30 s",
            ),
            (
                ApiError::Rejected { status: 400, message: "Email not verified".into() },
                "(server): expected success | received: HTTP 400: Email not verified",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
        for error in [
            ApiError::WrongCredentials,
            ApiError::NewDeviceVerificationRequired,
            ApiError::TwoFactorCodeRejected,
            ApiError::Unauthorized,
            ApiError::LoginRequired,
            ApiError::Timeout,
        ] {
            let text = error.to_string();
            assert!(text.starts_with('(') && text.contains("): expected "), "{text}");
            assert!(text.contains(" | received: "), "{text}");
        }
    }

    #[test]
    fn transport_errors_map_to_their_api_kind() {
        assert_eq!(ApiError::from(TransportError::Timeout), ApiError::Timeout);
        assert_eq!(
            ApiError::from(TransportError::Tls { detail: "UnknownIssuer".into() }),
            ApiError::Tls { detail: "UnknownIssuer".into() }
        );
        assert_eq!(
            ApiError::from(TransportError::BodyTooLarge { limit: 8 }).to_string(),
            "(response body): expected a body within the size limit | received: more than 8 bytes"
        );
    }

    #[test]
    fn server_messages_are_cut_and_cleaned() {
        assert_eq!(sanitize_message("  bad\nthing\u{7}  "), "bad thing ");
        let long = "x".repeat(300);
        let clean = sanitize_message(&long);
        assert_eq!(clean.chars().count(), 201);
        assert!(clean.ends_with('…'));
    }
}
