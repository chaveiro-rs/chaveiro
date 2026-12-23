// SPDX-License-Identifier: GPL-3.0-or-later

//! The seam between the API calls and the network: one request in, one response out.

use std::fmt;

use zeroize::Zeroizing;

/// The HTTP methods the client uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// The method name on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// One request. Header values and the body can hold a password hash or a token, so both
/// are wiped on drop and left out of `Debug`.
pub struct HttpRequest {
    /// Method.
    pub method: Method,
    /// Absolute URL.
    pub url: String,
    /// Header names and values.
    pub headers: Vec<(&'static str, Zeroizing<String>)>,
    /// Body bytes; empty for `GET`.
    pub body: Zeroizing<Vec<u8>>,
    /// Largest response body the caller accepts, in bytes.
    pub response_limit: usize,
}

impl HttpRequest {
    /// The value of header `name`, compared without regard to ASCII case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| *name).collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &names)
            .field("body", &format_args!("<{} bytes redacted>", self.body.len()))
            .field("response_limit", &self.response_limit)
            .finish()
    }
}

/// One response. The body can hold tokens, so it is wiped on drop and left out of `Debug`.
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Header names and values as received.
    pub headers: Vec<(String, String)>,
    /// Body bytes, at most the request's `response_limit`.
    pub body: Zeroizing<Vec<u8>>,
}

impl HttpResponse {
    /// The value of header `name`, compared without regard to ASCII case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body", &format_args!("<{} bytes redacted>", self.body.len()))
            .finish()
    }
}

/// Why no response arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
    /// Name resolution, connection or I/O failed.
    Unreachable {
        /// What the network layer reported.
        detail: String,
    },
    /// The TLS handshake failed, for example on an untrusted certificate.
    Tls {
        /// What the TLS layer reported.
        detail: String,
    },
    /// The connect or overall request timeout passed.
    Timeout,
    /// The response body was larger than the request allowed.
    BodyTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The peer did not speak HTTP as expected.
    Protocol {
        /// What went wrong.
        detail: String,
    },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable { detail } => {
                write!(f, "(server connection): expected a reachable server | received: {detail}")
            }
            Self::Tls { detail } => {
                write!(f, "(TLS handshake): expected a trusted certificate | received: {detail}")
            }
            Self::Timeout => {
                f.write_str("(server connection): expected an answer in time | received: a timeout")
            }
            Self::BodyTooLarge { limit } => write!(
                f,
                "(response body): expected at most {limit} bytes | received: a larger body"
            ),
            Self::Protocol { detail } => {
                write!(f, "(HTTP exchange): expected a valid HTTP response | received: {detail}")
            }
        }
    }
}

impl std::error::Error for TransportError {}

/// Sends one HTTP request. Implementations must not follow redirects, must enforce
/// `response_limit`, and must apply their own connect and overall timeouts.
///
/// The client is blocking and is shared between threads, hence `Send + Sync`.
pub trait HttpTransport: Send + Sync {
    /// Sends `request` and returns the response, whatever its status.
    ///
    /// # Errors
    /// [`TransportError`] when no complete response arrived.
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError>;
}

impl<T: HttpTransport + ?Sized> HttpTransport for &T {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        (**self).send(request)
    }
}

impl<T: HttpTransport + ?Sized> HttpTransport for std::sync::Arc<T> {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        (**self).send(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_hides_header_values_and_bodies() {
        let request = HttpRequest {
            method: Method::Post,
            url: "https://v.example/identity/connect/token".into(),
            headers: vec![("Authorization", Zeroizing::new("Bearer secret-token".into()))],
            body: Zeroizing::new(b"password=hash".to_vec()),
            response_limit: 10,
        };
        let text = format!("{request:?}");
        assert!(!text.contains("secret-token") && !text.contains("hash"), "{text}");
        assert!(text.contains("<13 bytes redacted>"), "{text}");
        assert_eq!(request.header("authorization"), Some("Bearer secret-token"));
        assert_eq!(Method::Get.as_str(), "GET");
        assert_eq!(Method::Put.as_str(), "PUT");

        let response = HttpResponse {
            status: 200,
            headers: vec![("Retry-After".into(), "5".into())],
            body: Zeroizing::new(b"{\"access_token\":\"t\"}".to_vec()),
        };
        let text = format!("{response:?}");
        assert!(!text.contains("access_token"), "{text}");
        assert_eq!(response.header("retry-after"), Some("5"));
        assert_eq!(response.header("missing"), None);
    }

    #[test]
    fn errors_name_the_stage_and_what_happened() {
        assert_eq!(
            TransportError::BodyTooLarge { limit: 5 }.to_string(),
            "(response body): expected at most 5 bytes | received: a larger body"
        );
        assert_eq!(
            TransportError::Timeout.to_string(),
            "(server connection): expected an answer in time | received: a timeout"
        );
        assert!(
            TransportError::Tls { detail: "UnknownIssuer".into() }
                .to_string()
                .ends_with("received: UnknownIssuer")
        );
    }
}
