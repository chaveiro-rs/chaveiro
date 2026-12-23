// SPDX-License-Identifier: GPL-3.0-or-later

//! The HTTP layer: the calls a read-only client makes to a server that speaks the
//! Bitwarden client API.
//!
//! - [`HttpTransport`] is the seam to the network: one request in, one response out.
//!   [`UreqTransport`] is the real one; tests script a fake.
//! - [`ApiClient`] makes the calls: prelogin, the password, single sign-on, API key and refresh
//!   grants, the email login code, sync, the revision date and the server configuration.
//! - [`ApiError`] tells apart what a caller has to react to differently: wrong
//!   credentials, a second factor or new-device code to ask for, a session to log in to
//!   again, a rate limit, an unreachable server, a TLS failure, and a server that does not
//!   look compatible.
//!
//! Every request carries `Bitwarden-Client-Version` ([`CLIENT_VERSION`]), `Device-Type`
//! and `User-Agent: chaveiro/<version>`.

mod api_key;
mod client;
mod error;
mod security_key;
mod server_url;
mod sso;
mod transport;
mod ureq_transport;
mod wire;

#[cfg(test)]
pub(crate) mod scripted_server;

pub use api_key::{ApiKey, ApiKeyError};
pub use client::{
    ApiClient, CLIENT_VERSION, Device, DeviceType, Prelogin, RESPONSE_LIMIT, SYNC_RESPONSE_LIMIT,
    SecondFactor, ServerConfig, Tokens, USER_AGENT,
};
pub use error::{ApiError, TwoFactorProvider};
pub use security_key::SecurityKeyChallenge;
pub use server_url::ServerUrl;
pub use sso::{SSO_REDIRECT_PORTS, SsoAttempt};
pub use transport::{HttpRequest, HttpResponse, HttpTransport, Method, TransportError};
pub use ureq_transport::UreqTransport;

pub(crate) use error::sanitize_message;
pub(crate) use wire::camel_case_keys;
