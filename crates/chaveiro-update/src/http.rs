// SPDX-License-Identifier: GPL-3.0-or-later

//! The real source of an update: blocking HTTPS through `ureq` over rustls with the `ring`
//! provider, checking certificates with the operating system's verifier.
//!
//! Everything it receives is hostile. A response is read in chunks and stops at the limit
//! the caller gave, whatever the server says its length is; a `Content-Length` over the
//! limit is refused before a byte of the body is read. Redirects are followed by hand, so
//! that every hop is checked: GitHub serves release assets from a download host, but a hop
//! to a URL that is not `https` is refused, and so is the sixth hop.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Proxy};

use crate::source::{SourceError, UpdateSource};

/// Redirects followed for one request.
const MOST_REDIRECTS: usize = 5;
/// Time allowed to resolve, connect and finish the TLS handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Time allowed for a feed file, which is small.
const FEED_TIMEOUT: Duration = Duration::from_secs(30);
/// Time allowed for a release asset, which is tens of megabytes on a slow link.
const ASSET_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// What the read loop takes at a time.
const CHUNK: usize = 64 * 1024;

/// Blocking HTTPS through `ureq`, with the proxy from the environment (`HTTPS_PROXY` and
/// the like).
pub struct UreqSource {
    /// For the feed's small files.
    feed: Agent,
    /// For the asset, which takes longer.
    asset: Agent,
    /// Whether a URL must be `https`. Only this module's tests, which talk to a loopback
    /// server, turn it off.
    require_https: bool,
}

impl UreqSource {
    /// A source that follows `https` URLs only.
    #[must_use]
    pub fn new() -> Self {
        Self::with(Proxy::try_from_env(), true)
    }

    fn with(proxy: Option<Proxy>, require_https: bool) -> Self {
        Self {
            feed: build_agent(proxy.clone(), FEED_TIMEOUT),
            asset: build_agent(proxy, ASSET_TIMEOUT),
            require_https,
        }
    }

    /// Opens `url`, following redirects, and returns the response of a successful status.
    fn open(
        &self,
        url: &str,
        agent: &Agent,
    ) -> Result<ureq::http::Response<ureq::Body>, SourceError> {
        let mut current = url.to_owned();
        for _ in 0..=MOST_REDIRECTS {
            self.check_scheme(&current, url)?;
            let response = agent.get(&current).call().map_err(|error| SourceError::Network {
                url: url.to_owned(),
                detail: error.to_string(),
            })?;
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| SourceError::Network {
                        url: url.to_owned(),
                        detail: format!("a redirect (HTTP {status}) with no usable Location"),
                    })?;
                current = location.to_owned();
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(SourceError::Status { url: url.to_owned(), status });
            }
            return Ok(response);
        }
        Err(SourceError::Network {
            url: url.to_owned(),
            detail: format!("more than {MOST_REDIRECTS} redirects"),
        })
    }

    /// Refuses a URL that is not `https`. `asked` is the URL the caller gave, for the message.
    fn check_scheme(&self, current: &str, asked: &str) -> Result<(), SourceError> {
        let https = current.get(..8).is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
        if https || !self.require_https {
            return Ok(());
        }
        Err(SourceError::Network {
            url: asked.to_owned(),
            detail: format!(
                "a hop to {:?}, which is not an https URL",
                current.chars().take(120).collect::<String>()
            ),
        })
    }

    fn transfer(
        &self,
        agent: &Agent,
        url: &str,
        limit: u64,
        sink: &mut dyn Write,
    ) -> Result<u64, SourceError> {
        let mut response = self.open(url, agent)?;
        let announced = response
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        // A server that says it will send too much is not read from at all.
        if announced.is_some_and(|length| length > limit) {
            return Err(SourceError::TooLarge { url: url.to_owned(), limit });
        }
        let reader = response.body_mut().with_config().limit(limit.saturating_add(1)).reader();
        copy_capped(reader, limit, sink, url)
    }
}

impl Default for UreqSource {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for UreqSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UreqSource")
    }
}

impl UpdateSource for UreqSource {
    fn fetch(&self, url: &str, limit: usize) -> Result<Vec<u8>, SourceError> {
        let mut body = Vec::new();
        let limit = u64::try_from(limit).unwrap_or(u64::MAX);
        self.transfer(&self.feed, url, limit, &mut body)?;
        Ok(body)
    }

    fn download(&self, url: &str, limit: u64, sink: &mut dyn Write) -> Result<u64, SourceError> {
        self.transfer(&self.asset, url, limit, sink)
    }
}

/// An agent with the platform verifier, no automatic redirects, the timeouts and `proxy`.
fn build_agent(proxy: Option<Proxy>, total: Duration) -> Agent {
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
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(total))
        .user_agent(concat!("chaveiro-update/", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent()
}

/// Copies `reader` to `sink`, failing as soon as more than `limit` bytes have arrived. The
/// bytes before the failure are in the sink; the caller discards them.
fn copy_capped(
    mut reader: impl Read,
    limit: u64,
    sink: &mut dyn Write,
    url: &str,
) -> Result<u64, SourceError> {
    let mut chunk = vec![0u8; CHUNK];
    let mut total: u64 = 0;
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => return Ok(total),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(SourceError::Network {
                    url: url.to_owned(),
                    detail: error.to_string(),
                });
            }
        };
        total = total.saturating_add(read as u64);
        if total > limit {
            return Err(SourceError::TooLarge { url: url.to_owned(), limit });
        }
        sink.write_all(chunk.get(..read).unwrap_or_default()).map_err(|error| {
            SourceError::Sink { url: url.to_owned(), detail: error.to_string() }
        })?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    /// A loopback HTTP server that answers its connections in order, one response each, and
    /// reports the first line of each request.
    struct ScriptedHttpServer {
        base: String,
        handle: std::thread::JoinHandle<Vec<String>>,
    }

    impl ScriptedHttpServer {
        /// `responses` gets the server's base URL, for responses that point back at it.
        fn start(responses: impl FnOnce(&str) -> Vec<Vec<u8>>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let responses = responses(&base);
            let handle = std::thread::spawn(move || {
                let mut requests = Vec::new();
                for response in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut first = String::new();
                    reader.read_line(&mut first).unwrap();
                    requests.push(first.trim_end().to_owned());
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                    }
                    // The client may stop reading early (a refused length); that is not
                    // this server's failure.
                    let _ = stream.write_all(&response);
                }
                requests
            });
            Self { base, handle }
        }

        fn requests(self) -> Vec<String> {
            self.handle.join().unwrap()
        }
    }

    fn plain_http_source() -> UreqSource {
        // No proxy: a developer's HTTP_PROXY must not change what a loopback test sees.
        UreqSource::with(None, false)
    }

    fn ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn redirect(status: u16, location: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn a_body_within_the_limit_is_returned() {
        let server = ScriptedHttpServer::start(|_| vec![ok("hello")]);
        let body = plain_http_source().fetch(&format!("{}/stable.json", server.base), 5).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(server.requests(), ["GET /stable.json HTTP/1.1"]);
    }

    #[test]
    fn a_length_over_the_limit_is_refused_before_the_body_is_read() {
        let server = ScriptedHttpServer::start(|_| {
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\nabc"
                    .to_vec(),
            ]
        });
        let url = format!("{}/big", server.base);
        let error = plain_http_source().fetch(&url, 100).unwrap_err();
        assert_eq!(error, SourceError::TooLarge { url, limit: 100 });
        server.requests();
    }

    #[test]
    fn a_body_that_outgrows_its_announced_length_is_cut_at_the_limit() {
        // No Content-Length: the body runs until the connection closes.
        let server = ScriptedHttpServer::start(|_| {
            vec![b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789".to_vec()]
        });
        let url = format!("{}/stream", server.base);
        let mut sink = Vec::new();
        let error = plain_http_source().download(&url, 4, &mut sink).unwrap_err();
        assert_eq!(error, SourceError::TooLarge { url, limit: 4 });
        server.requests();
    }

    #[test]
    fn an_error_status_names_the_url_and_the_status() {
        let server = ScriptedHttpServer::start(|_| {
            vec![
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            ]
        });
        let url = format!("{}/beta.json", server.base);
        let error = plain_http_source().fetch(&url, 100).unwrap_err();
        assert_eq!(error, SourceError::Status { url, status: 404 });
        assert!(error.is_not_found());
        server.requests();
    }

    #[test]
    fn a_redirect_is_followed_to_the_next_hop() {
        let server = ScriptedHttpServer::start(|base| {
            vec![redirect(302, &format!("{base}/cdn/asset")), ok("payload")]
        });
        let mut sink = Vec::new();
        let url = format!("{}/releases/asset", server.base);
        let written = plain_http_source().download(&url, 100, &mut sink).unwrap();
        assert_eq!((written, sink.as_slice()), (7, &b"payload"[..]));
        assert_eq!(server.requests(), ["GET /releases/asset HTTP/1.1", "GET /cdn/asset HTTP/1.1"]);
    }

    #[test]
    fn a_redirect_loop_stops_after_the_most_hops() {
        let server = ScriptedHttpServer::start(|base| {
            (0..=MOST_REDIRECTS).map(|_| redirect(302, &format!("{base}/again"))).collect()
        });
        let url = format!("{}/start", server.base);
        let error = plain_http_source().fetch(&url, 100).unwrap_err();
        assert_eq!(
            error,
            SourceError::Network { url, detail: format!("more than {MOST_REDIRECTS} redirects") }
        );
        assert_eq!(server.requests().len(), MOST_REDIRECTS + 1);
    }

    #[test]
    fn a_redirect_without_a_location_is_refused() {
        let server = ScriptedHttpServer::start(|_| {
            vec![b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()]
        });
        let error = plain_http_source().fetch(&format!("{}/x", server.base), 100).unwrap_err();
        assert!(
            matches!(&error, SourceError::Network { detail, .. } if detail.contains("no usable Location")),
            "(redirect): expected a refusal naming the missing Location | received: {error}"
        );
        server.requests();
    }

    #[test]
    fn a_url_that_is_not_https_is_refused_before_any_connection() {
        let source = UreqSource::new();
        for url in [
            "http://example.com/stable.json",
            "ftp://example.com/x",
            "file:///etc/passwd",
            "//example.com/x",
            "",
        ] {
            let error = source.fetch(url, 10).unwrap_err();
            assert!(
                matches!(&error, SourceError::Network { detail, .. } if detail.contains("not an https URL")),
                "(url {url:?}): expected a refusal of the scheme | received: {error}"
            );
        }
    }

    #[test]
    fn a_failing_sink_is_reported_as_the_sink() {
        struct FullDisk;
        impl Write for FullDisk {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("no space left"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let server = ScriptedHttpServer::start(|_| vec![ok("hello")]);
        let url = format!("{}/file", server.base);
        let error = plain_http_source().download(&url, 100, &mut FullDisk).unwrap_err();
        assert_eq!(error, SourceError::Sink { url, detail: "no space left".into() });
        server.requests();
    }

    #[test]
    fn copy_capped_counts_every_chunk() {
        let data = vec![1u8; CHUNK * 2 + 5];
        let mut sink = Vec::new();
        assert_eq!(
            copy_capped(data.as_slice(), data.len() as u64, &mut sink, "u").unwrap(),
            data.len() as u64
        );
        assert_eq!(sink, data);
        let mut small = Vec::new();
        assert_eq!(
            copy_capped(data.as_slice(), data.len() as u64 - 1, &mut small, "u").unwrap_err(),
            SourceError::TooLarge { url: "u".into(), limit: data.len() as u64 - 1 }
        );
    }
}
