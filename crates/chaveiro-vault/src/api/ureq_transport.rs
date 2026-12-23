// SPDX-License-Identifier: GPL-3.0-or-later

//! The real transport: blocking `ureq` over rustls with the `ring` provider, checking
//! certificates with the operating system's verifier.

use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Proxy};
use zeroize::Zeroizing;

use super::transport::{HttpRequest, HttpResponse, HttpTransport, Method, TransportError};

/// Blocking HTTPS through `ureq`.
///
/// - Certificates are checked by the platform verifier (the OS trust store and its policy),
///   so a self-hosted server with a private CA trusted by the system works.
/// - Redirects are never followed: a redirect comes back as a 3xx response, and the API
///   layer reports it. Requests carry a password hash or a bearer token, and neither may
///   travel to wherever a `Location` header points.
/// - Connecting has its own timeout, and the whole exchange including the body has
///   another.
/// - Proxies from the environment (`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY` and
///   `NO_PROXY`) are honoured for `https://` requests to hosts other than loopback
///   (`localhost`, `*.localhost`, 127.0.0.0/8, `::1`). Loopback servers and every
///   `http://` request are reached directly. `ureq` applies those variables to every
///   scheme with no loopback exemption, so a password hash for `http://localhost:…` would
///   otherwise travel in clear to the proxy.
/// - Secrets are wiped where this crate holds them: the request's header values and body,
///   and the response body it returns. `ureq`, `http` and rustls copy headers and bodies
///   into their own buffers (header maps, write buffers, TLS records) and do not wipe
///   them, so a password hash or token sent or received can stay in freed memory.
pub struct UreqTransport {
    /// Through the proxy from the environment, if any.
    agent: Agent,
    /// Never through a proxy, for loopback servers.
    direct: Agent,
}

impl UreqTransport {
    /// Time allowed to resolve, connect and finish the TLS handshake.
    pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
    /// Time allowed for a whole exchange, body included. A large sync over a slow link is
    /// the longest exchange.
    pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(180);

    /// A transport with the platform verifier, the timeouts above and the proxy from the
    /// environment.
    #[must_use]
    pub fn new() -> Self {
        Self::with_proxy(Proxy::try_from_env())
    }

    /// A transport that sends non-loopback requests through `proxy`.
    fn with_proxy(proxy: Option<Proxy>) -> Self {
        Self { agent: build_agent(proxy), direct: build_agent(None) }
    }
}

/// An agent with the platform verifier, no redirects, the timeouts and `proxy`.
fn build_agent(proxy: Option<Proxy>) -> Agent {
    // rustls deprecated its ring provider because ring has no post-quantum key exchange;
    // the provider that has one, aws-lc-rs, needs a C toolchain and NASM on Windows and is
    // kept out of the build. Classical X25519/ECDHE remains.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .proxy(proxy)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_connect(Some(UreqTransport::CONNECT_TIMEOUT))
        .timeout_global(Some(UreqTransport::REQUEST_TIMEOUT))
        // The API layer sets its own User-Agent on every request.
        .user_agent("")
        .build()
        .new_agent()
}

/// True when `url` must not go through a proxy: any `http://` URL, or a loopback host.
///
/// [`super::ServerUrl`] allows `http://` for loopback hosts only, but its loopback test is
/// not this one. Never proxying plain http keeps a hash from crossing a proxy in clear
/// even where the two disagree.
fn bypasses_proxy(url: &str) -> bool {
    url.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
        || is_loopback_url(url)
}

/// True when `url` names a loopback host: `localhost`, a name under `.localhost`, or a
/// loopback IPv4 or IPv6 address (including IPv4-mapped IPv6). A URL that does not parse
/// is not loopback; the request then fails in `ureq` as it would have.
fn is_loopback_url(url: &str) -> bool {
    let Ok(uri) = url.parse::<ureq::http::Uri>() else { return false };
    let Some(host) = uri.host() else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
    let lowered = host.to_ascii_lowercase();
    lowered == "localhost"
        || lowered.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|address| address.to_canonical().is_loopback())
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for UreqTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UreqTransport")
    }
}

impl HttpTransport for UreqTransport {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut builder =
            ureq::http::Request::builder().method(request.method.as_str()).uri(&request.url);
        for (name, value) in &request.headers {
            builder = builder.header(*name, value.as_str());
        }
        let agent = if bypasses_proxy(&request.url) { &self.direct } else { &self.agent };
        let response = match request.method {
            Method::Delete if !request.body.is_empty() => {
                // HTTP gives a DELETE body no meaning, so `ureq` has to be told to send the
                // one the bulk delete of the Bitwarden API takes.
                let mut forced = agent.delete(&request.url);
                for (name, value) in &request.headers {
                    forced = forced.header(*name, value.as_str());
                }
                Ok(forced.force_send_body().send(request.body.as_slice()))
            }
            Method::Get | Method::Delete => builder.body(()).map(|built| agent.run(built)),
            Method::Post | Method::Put => {
                builder.body(request.body.as_slice()).map(|built| agent.run(built))
            }
        };
        let mut response = response
            .map_err(|error| TransportError::Protocol { detail: error.to_string() })?
            .map_err(classify)?;

        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned())
            })
            .collect();
        let length_hint = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        let limit = request.response_limit;
        let reader = response
            .body_mut()
            .with_config()
            .limit(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
            .reader();
        let body = read_capped(reader, limit, length_hint)?;
        Ok(HttpResponse { status, headers, body })
    }
}

/// Reads at most `limit` bytes into a zeroizing buffer, failing on more. The buffer never
/// grows in place: when it fills, the contents move to a buffer twice the size and the old
/// one is wiped, so this function leaves no unwiped copy of a token in the body. The
/// buffers `ureq` and rustls read through hold their own copies, which are not wiped.
fn read_capped(
    mut reader: impl Read,
    limit: usize,
    length_hint: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    const FIRST_CAPACITY: usize = 16 * 1024;
    let initial = length_hint.unwrap_or(FIRST_CAPACITY).min(limit).saturating_add(1);
    let mut body = Zeroizing::new(Vec::with_capacity(initial));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let read = match reader.read(chunk.as_mut_slice()) {
            Ok(0) => return Ok(body),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(classify(ureq::Error::from(error))),
        };
        if body.len() + read > limit {
            return Err(TransportError::BodyTooLarge { limit });
        }
        if body.len() + read > body.capacity() {
            let mut larger =
                Zeroizing::new(Vec::with_capacity((body.capacity() * 2).max(body.len() + read)));
            larger.extend_from_slice(&body);
            body = larger;
        }
        body.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

/// Sorts a `ureq` error into the transport's categories.
fn classify(error: ureq::Error) -> TransportError {
    match error {
        ureq::Error::Timeout(_) => TransportError::Timeout,
        ureq::Error::Rustls(inner) => TransportError::Tls { detail: inner.to_string() },
        ureq::Error::Tls(detail) => TransportError::Tls { detail: detail.to_owned() },
        ureq::Error::BodyExceedsLimit(limit) => {
            TransportError::BodyTooLarge { limit: usize::try_from(limit).unwrap_or(usize::MAX) }
        }
        ureq::Error::Io(inner) => {
            // rustls reports handshake failures as I/O errors that wrap its own error.
            match inner.get_ref().and_then(|source| source.downcast_ref::<rustls::Error>()) {
                Some(tls) => TransportError::Tls { detail: tls.to_string() },
                None if inner.kind() == std::io::ErrorKind::TimedOut => TransportError::Timeout,
                None => TransportError::Unreachable { detail: inner.to_string() },
            }
        }
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            TransportError::Unreachable { detail: error.to_string() }
        }
        other => TransportError::Protocol { detail: other.to_string() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// A one-shot HTTP server on a loopback port that answers every connection with
    /// `response` and reports the request head it read.
    struct OneShotHttpServer {
        url: String,
        handle: std::thread::JoinHandle<String>,
    }

    impl OneShotHttpServer {
        fn start(response: &'static [u8]) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    head.push_str(&line);
                }
                stream.write_all(response).unwrap();
                head
            });
            Self { url, handle }
        }

        fn request_head(self) -> String {
            self.handle.join().unwrap()
        }
    }

    fn get(url: &str, limit: usize) -> HttpRequest {
        HttpRequest {
            method: Method::Get,
            url: url.to_owned(),
            headers: vec![("User-Agent", Zeroizing::new("chaveiro/test".into()))],
            body: Zeroizing::new(Vec::new()),
            response_limit: limit,
        }
    }

    #[test]
    fn reads_a_response_and_sends_the_given_headers() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: yes\r\nConnection: close\r\n\r\nhello",
        );
        let response = UreqTransport::new().send(get(&format!("{}/alive", server.url), 5)).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.as_slice(), b"hello");
        assert_eq!(response.header("x-test"), Some("yes"));
        let head = server.request_head();
        assert!(head.starts_with("GET /alive HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("chaveiro/test"), "{head}");
    }

    #[test]
    fn a_delete_sends_the_body_it_is_given() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let mut request = get(&format!("{}/api/ciphers", server.url), 5);
        request.method = Method::Delete;
        request.body = Zeroizing::new(b"{\"ids\":[]}".to_vec());

        let response = UreqTransport::new().send(request).unwrap();

        assert_eq!(response.status, 200);
        let head = server.request_head().to_ascii_lowercase();
        assert!(head.starts_with("delete /api/ciphers http/1.1\r\n"), "{head}");
        assert!(head.contains("content-length: 10\r\n"), "(body): expected 10 bytes | {head}");
    }

    #[test]
    fn redirects_come_back_unfollowed() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let response = UreqTransport::new().send(get(&server.url, 100)).unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(response.header("location"), Some("https://elsewhere.example/"));
        server.request_head();
    }

    #[test]
    fn bodies_over_the_limit_are_refused() {
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntoobig",
        );
        let error = UreqTransport::new().send(get(&server.url, 5)).unwrap_err();
        assert_eq!(error, TransportError::BodyTooLarge { limit: 5 });
        server.request_head();
    }

    #[test]
    fn a_closed_port_is_unreachable() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let error = UreqTransport::new().send(get(&format!("http://127.0.0.1:{port}/"), 5));
        assert!(
            matches!(error, Err(TransportError::Unreachable { .. })),
            "expected Unreachable | received: {error:?}"
        );
    }

    /// Regression: `ureq` sends every scheme through the environment's proxy, so a password
    /// hash for an `http://` loopback server went in clear to the proxy.
    #[test]
    fn loopback_servers_are_reached_without_the_proxy() {
        // Answers 502 if the request reaches it; nobody joins its thread, which waits for a
        // connection that should never come.
        let proxy = OneShotHttpServer::start(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let server = OneShotHttpServer::start(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        );
        let transport = UreqTransport::with_proxy(Some(Proxy::new(&proxy.url).unwrap()));
        let localhost_url = server.url.replace("127.0.0.1", "localhost");
        let result = transport.send(get(&format!("{localhost_url}/direct"), 5));
        assert!(
            matches!(&result, Ok(response) if response.status == 200 && response.body.as_slice() == b"hello"),
            "expected the loopback server's HTTP 200 | received: {result:?} (the proxy answers 502)"
        );
        assert!(server.request_head().starts_with("GET /direct HTTP/1.1\r\n"));
    }

    #[test]
    fn loopback_hosts_are_recognised() {
        for url in [
            "http://localhost:8000/",
            "https://LOCALHOST/",
            "http://vault.localhost/",
            "http://127.0.0.1/",
            "http://127.8.9.10:81/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost./",
        ] {
            assert!(is_loopback_url(url), "expected loopback | received: not loopback for {url}");
        }
        for url in [
            "https://vault.example.com/",
            "http://localhost.example.com/",
            "http://10.0.0.1/",
            "http://[::2]/",
            "not a url",
        ] {
            assert!(!is_loopback_url(url), "expected not loopback | received: loopback for {url}");
        }
    }

    /// Regression: `ServerUrl` let `http://127.0.0.01` through as loopback, but
    /// `is_loopback_url` did not, so that plain http request went to the proxy.
    #[test]
    fn plain_http_never_goes_through_the_proxy() {
        for url in [
            "http://127.0.0.01:8222/api",
            "http://127.000.000.001/",
            "HTTP://vault.example.com/",
            "http://10.0.0.1/",
            "https://localhost/",
        ] {
            assert!(bypasses_proxy(url), "expected a direct request | received: proxied for {url}");
        }
        for url in ["https://vault.example.com/", "https://127.0.0.01/", "not a url"] {
            assert!(
                !bypasses_proxy(url),
                "expected a proxied request | received: direct for {url}"
            );
        }
    }

    #[test]
    fn capped_reads_grow_by_moving_and_stop_at_the_limit() {
        let data = vec![7u8; 40_000];
        let body = read_capped(data.as_slice(), 40_000, None).unwrap();
        assert_eq!(body.len(), 40_000);
        assert_eq!(
            read_capped(data.as_slice(), 39_999, Some(10)).unwrap_err(),
            TransportError::BodyTooLarge { limit: 39_999 }
        );
        assert!(read_capped(&b""[..], 0, None).unwrap().is_empty());
    }
}
