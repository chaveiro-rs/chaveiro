// SPDX-License-Identifier: GPL-3.0-or-later

//! Turning a host key into the names the user knows the host by.
//!
//! A sign request never carries a host name, only host keys. The names come from the
//! user's `known_hosts`: plain entries directly, `@cert-authority` entries through the
//! principals of a host certificate `ssh` would accept, and hashed entries by testing candidate names taken
//! from `~/.ssh/config` and from the policy's exact `forwarded:<host>` rules.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use chaveiro_core::policy::host_pattern_matches;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use ssh_key::known_hosts::{HostPatterns, KnownHosts as KnownHostsLines, Marker};

use crate::origin::HostKey;

/// Resolves host keys to names.
pub trait HostResolver: Send + Sync {
    /// The names `host` is known by, lowercase, as `name` or, on a port other than 22, as
    /// `[name]:port`. Empty when the key is unknown or revoked.
    fn names(&self, host: &HostKey) -> Vec<String>;
}

/// A resolver that knows no hosts. Requests then show fingerprints only.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHosts;

/// A shared resolver resolves like the resolver itself, so whoever configured it can
/// keep a handle to reconfigure it.
impl<T: HostResolver + ?Sized> HostResolver for Arc<T> {
    fn names(&self, host: &HostKey) -> Vec<String> {
        (**self).names(host)
    }
}

impl HostResolver for NoHosts {
    fn names(&self, _host: &HostKey) -> Vec<String> {
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// `name1,name2 key`.
    Plain { names: Vec<String>, key_blob: Vec<u8> },
    /// `|1|salt|hash key`.
    Hashed { salt: Vec<u8>, hash: [u8; 20], key_blob: Vec<u8> },
    /// `@cert-authority pattern key`.
    Authority { patterns: Vec<String>, key_blob: Vec<u8> },
    /// `@revoked ... key`.
    Revoked { key_blob: Vec<u8> },
}

/// The parsed contents of one or more `known_hosts` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownHosts {
    entries: Vec<Entry>,
}

impl KnownHosts {
    /// Parses `known_hosts` text. Lines that do not parse are skipped, as `ssh` does.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut known = Self::default();
        known.extend(text);
        known
    }

    /// Adds the entries of another file.
    pub fn extend(&mut self, text: &str) {
        for line in KnownHostsLines::new(text).flatten() {
            let Ok(key_blob) = line.public_key().to_bytes() else { continue };
            let entry = match (line.marker(), line.host_patterns()) {
                (Some(Marker::Revoked), _) => Entry::Revoked { key_blob },
                (Some(Marker::CertAuthority), HostPatterns::Patterns(patterns)) => {
                    Entry::Authority { patterns: patterns.clone(), key_blob }
                }
                // A hashed name cannot be matched against certificate principals.
                (Some(Marker::CertAuthority), HostPatterns::HashedName { .. }) => continue,
                (None, HostPatterns::Patterns(patterns)) => Entry::Plain {
                    names: patterns.iter().filter_map(|pattern| plain_name(pattern)).collect(),
                    key_blob,
                },
                (None, HostPatterns::HashedName { salt, hash }) => {
                    Entry::Hashed { salt: salt.clone(), hash: *hash, key_blob }
                }
            };
            self.entries.push(entry);
        }
    }

    /// The names `host` is known by. `candidates` are names to test against hashed
    /// entries, each either `name` or `[name]:port`.
    ///
    /// Entries other than an authority's are for a plain key, and so match the key of a
    /// certificate: `ssh` falls back to that key when no authority vouches for the
    /// certificate, and refuses a certificate when its key or its authority is revoked.
    #[must_use]
    pub fn names(&self, host: &HostKey, candidates: &[String]) -> Vec<String> {
        let authority_blob =
            host.certificate.as_ref().map(|certificate| &certificate.authority_blob);
        let revoked = self.entries.iter().any(|entry| {
            matches!(entry, Entry::Revoked { key_blob }
                if *key_blob == host.key_blob || Some(key_blob) == authority_blob)
        });
        if revoked {
            return Vec::new();
        }

        let mut names: Vec<String> = Vec::new();
        let mut add = |name: String| {
            if !names.contains(&name) {
                names.push(name);
            }
        };
        for entry in &self.entries {
            match entry {
                Entry::Plain { names: entry_names, key_blob } if *key_blob == host.key_blob => {
                    entry_names.iter().cloned().for_each(&mut add);
                }
                Entry::Hashed { salt, hash, key_blob } if *key_blob == host.key_blob => {
                    candidates
                        .iter()
                        .filter(|candidate| hashed_name_matches(salt, hash, candidate))
                        .filter_map(|candidate| plain_name(candidate))
                        .for_each(&mut add);
                }
                Entry::Authority { patterns, key_blob } if Some(key_blob) == authority_blob => {
                    // The authority vouches for the certificate; the certificate says which
                    // hosts it is for; the entry says which of those the user accepts.
                    let principals =
                        host.certificate.iter().flat_map(|certificate| &certificate.principals);
                    principals
                        .filter(|principal| patterns_match(patterns, principal))
                        .map(|principal| principal.to_ascii_lowercase())
                        .for_each(&mut add);
                }
                _ => {}
            }
        }
        names
    }
}

/// The host name of a `known_hosts` pattern, or `None` for a wildcard or negated pattern.
///
/// `[host]:port` is kept as written, because another port is another server with another
/// host key: a rule about `bastion` must not cover whatever listens on `[bastion]:2222`.
/// Only the default port is dropped, so `[host]:22` and `host` are one name.
fn plain_name(pattern: &str) -> Option<String> {
    if pattern.is_empty() || pattern.starts_with('!') || pattern.contains(['*', '?']) {
        return None;
    }
    let name = match pattern.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        // `[]:2222` names nothing.
        Some(("", _port)) => "",
        Some((name, "" | ":22")) => name,
        _ => pattern,
    };
    (!name.is_empty()).then(|| name.to_ascii_lowercase())
}

/// OpenSSH pattern-list semantics: at least one positive match and no negated match.
fn patterns_match(patterns: &[String], name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        match pattern.strip_prefix('!') {
            Some(negated) if host_pattern_matches(negated, name) => return false,
            Some(_) => {}
            None => matched |= host_pattern_matches(pattern, name),
        }
    }
    matched
}

fn hashed_name_matches(salt: &[u8], hash: &[u8; 20], candidate: &str) -> bool {
    // known_hosts hashing is HMAC-SHA1 by definition of the file format. It hides names
    // from someone reading the file; nothing here relies on SHA-1 for integrity.
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) else { return false };
    mac.update(candidate.as_bytes());
    mac.verify_slice(hash).is_ok()
}

/// Host names worth testing against hashed entries, read from an OpenSSH client
/// configuration: `Host` patterns without wildcards, `HostName` and `HostKeyAlias` values,
/// each also as `[name]:port` when the block sets a `Port`.
#[must_use]
pub fn config_candidates(config_text: &str) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    let mut block_names: Vec<String> = Vec::new();
    let mut block_port: Option<String> = None;
    let mut flush = |names: &mut Vec<String>, port: &mut Option<String>| {
        for name in names.drain(..) {
            if let Some(port) = port.as_deref().filter(|port| *port != "22") {
                candidates.push(format!("[{name}]:{port}"));
            }
            candidates.push(name);
        }
        *port = None;
    };

    for line in config_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `Keyword value` or `Keyword=value`, values optionally quoted.
        let (keyword, rest) =
            line.split_once(|c: char| c.is_whitespace() || c == '=').unwrap_or((line, ""));
        let values = rest
            .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
            .split_whitespace()
            .map(|value| value.trim_matches('"'));
        match keyword.to_ascii_lowercase().as_str() {
            "host" => {
                flush(&mut block_names, &mut block_port);
                block_names.extend(values.filter_map(plain_name));
            }
            "match" => flush(&mut block_names, &mut block_port),
            "hostname" | "hostkeyalias" => block_names.extend(values.filter_map(plain_name)),
            "port" => block_port = values.take(1).map(str::to_owned).next(),
            _ => {}
        }
    }
    flush(&mut block_names, &mut block_port);
    candidates.sort();
    candidates.dedup();
    candidates
}

/// A resolver backed by the user's files, reloaded when any of them changes.
#[derive(Debug)]
pub struct KnownHostsFiles {
    known_hosts_paths: Vec<PathBuf>,
    config_path: Option<PathBuf>,
    extra_candidates: Mutex<Vec<String>>,
    cache: Mutex<Option<Loaded>>,
}

#[derive(Debug)]
struct Loaded {
    stamps: Vec<Option<(SystemTime, u64)>>,
    known_hosts: KnownHosts,
    candidates: Vec<String>,
}

impl KnownHostsFiles {
    /// Largest file read. A `known_hosts` with tens of thousands of hosts fits.
    const MAX_FILE_SIZE: u64 = 16 * 1024 * 1024;

    /// Resolves against `known_hosts_paths`, using `config_path` (an OpenSSH client
    /// configuration) and `extra_candidates` as names to test against hashed entries.
    #[must_use]
    pub fn new(
        known_hosts_paths: Vec<PathBuf>,
        config_path: Option<PathBuf>,
        extra_candidates: Vec<String>,
    ) -> Self {
        Self {
            known_hosts_paths,
            config_path,
            extra_candidates: Mutex::new(extra_candidates),
            cache: Mutex::new(None),
        }
    }

    /// Replaces the extra candidates, after the configuration that named them changed.
    pub fn set_extra_candidates(&self, extra_candidates: Vec<String>) {
        *self.extra_candidates.lock().unwrap_or_else(PoisonError::into_inner) = extra_candidates;
        // What is cached was resolved with the old candidates.
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn stamps(&self) -> Vec<Option<(SystemTime, u64)>> {
        self.known_hosts_paths
            .iter()
            .chain(self.config_path.iter())
            .map(|path| {
                let metadata = fs::metadata(path).ok()?;
                Some((metadata.modified().ok()?, metadata.len()))
            })
            .collect()
    }

    fn load(&self, stamps: Vec<Option<(SystemTime, u64)>>) -> Loaded {
        let read = |path: &Path| -> Option<String> {
            let size = fs::metadata(path).ok()?.len();
            (size <= Self::MAX_FILE_SIZE).then(|| fs::read_to_string(path).ok()).flatten()
        };
        let mut known_hosts = KnownHosts::default();
        for text in self.known_hosts_paths.iter().filter_map(|path| read(path)) {
            known_hosts.extend(&text);
        }
        let mut candidates =
            self.extra_candidates.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(text) = self.config_path.as_deref().and_then(read) {
            candidates.extend(config_candidates(&text));
        }
        Loaded { stamps, known_hosts, candidates }
    }
}

impl HostResolver for KnownHostsFiles {
    fn names(&self, host: &HostKey) -> Vec<String> {
        let stamps = self.stamps();
        // A poisoned lock means a panic elsewhere; the cache is only an optimization, so
        // carry on with whatever it holds.
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let loaded = match cache.take() {
            Some(loaded) if loaded.stamps == stamps => loaded,
            _ => self.load(stamps),
        };
        let names = loaded.known_hosts.names(host, &loaded.candidates);
        *cache = Some(loaded);
        names
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ssh_key::PublicKey;

    use super::*;
    use crate::origin::HostCertificate;

    fn fixture_line(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(format!("{name}.pub"));
        let text = fs::read_to_string(path).unwrap();
        // "<algorithm> <base64>", without the comment.
        text.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
    }

    fn host(name: &str) -> HostKey {
        let public = PublicKey::from_openssh(&fixture_line(name)).unwrap();
        HostKey::parse(&public.to_bytes().unwrap(), 0).unwrap()
    }

    /// Builds a hashed known_hosts name the way `ssh-keygen -H` does.
    fn hashed(name: &str, salt: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        fn base64(bytes: &[u8]) -> String {
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let block = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
                let n = u32::from(block[0]) << 16 | u32::from(block[1]) << 8 | u32::from(block[2]);
                for index in 0..4 {
                    if index <= chunk.len() {
                        out.push(ALPHABET[(n >> (18 - 6 * index) & 63) as usize] as char);
                    } else {
                        out.push('=');
                    }
                }
            }
            out
        }
        let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
        mac.update(name.as_bytes());
        format!("|1|{}|{}", base64(salt), base64(&mac.finalize().into_bytes()))
    }

    #[test]
    fn plain_entries_resolve_to_every_listed_name() {
        let known = KnownHosts::parse(&format!(
            "# comment\nWeb1.Example.com,10.0.0.5,[web1.example.com]:2222 {}\nother.example.com {}\n",
            fixture_line("host_ed25519"),
            fixture_line("host_rsa"),
        ));
        assert_eq!(
            known.names(&host("host_ed25519"), &[]),
            ["web1.example.com", "10.0.0.5", "[web1.example.com]:2222"]
        );
        assert_eq!(known.names(&host("host_rsa"), &[]), ["other.example.com"]);
    }

    #[test]
    fn only_the_default_port_is_dropped_from_a_name() {
        assert_eq!(plain_name("[Hop.Example.com]:2223").as_deref(), Some("[hop.example.com]:2223"));
        assert_eq!(plain_name("[hop.example.com]:22").as_deref(), Some("hop.example.com"));
        assert_eq!(plain_name("[hop.example.com]").as_deref(), Some("hop.example.com"));
        assert_eq!(plain_name("[::1]:2222").as_deref(), Some("[::1]:2222"));
        assert_eq!(plain_name("::1").as_deref(), Some("::1"));
        for nameless in ["", "[]:2222", "!hop.example.com", "*.example.com", "hop?"] {
            assert_eq!(plain_name(nameless), None, "pattern {nameless:?}");
        }
    }

    #[test]
    fn unknown_key_and_wildcard_only_entries_resolve_to_nothing() {
        let known = KnownHosts::parse(&format!(
            "*.example.com,!bad.example.com {}\n",
            fixture_line("host_ed25519")
        ));
        assert!(known.names(&host("host_ed25519"), &[]).is_empty());
        assert!(known.names(&host("host_rsa"), &[]).is_empty());
    }

    #[test]
    fn names_from_several_lines_are_merged_without_duplicates() {
        let line = fixture_line("host_ed25519");
        let known = KnownHosts::parse(&format!(
            "a.example.com {line}\nb.example.com,a.example.com {line}\n"
        ));
        assert_eq!(known.names(&host("host_ed25519"), &[]), ["a.example.com", "b.example.com"]);
    }

    #[test]
    fn hashed_entries_resolve_only_through_candidates() {
        let known = KnownHosts::parse(&format!(
            "{} {}\n{} {}\n",
            hashed("hop.example.com", b"salt-one-salt-one-ab"),
            fixture_line("host_ed25519"),
            hashed("[hop.example.com]:2223", b"salt-two-salt-two-ab"),
            fixture_line("host_rsa"),
        ));
        let candidates = [
            "other.example.com".to_owned(),
            "hop.example.com".to_owned(),
            "[hop.example.com]:2223".to_owned(),
        ];
        assert!(known.names(&host("host_ed25519"), &[]).is_empty());
        assert_eq!(known.names(&host("host_ed25519"), &candidates), ["hop.example.com"]);
        // The bracketed candidate matches the non-default port entry and keeps its port.
        assert_eq!(known.names(&host("host_rsa"), &candidates), ["[hop.example.com]:2223"]);
    }

    #[test]
    fn hashed_entry_for_another_key_is_not_matched_by_name_alone() {
        let known = KnownHosts::parse(&format!(
            "{} {}\n",
            hashed("hop.example.com", b"salt-one-salt-one-ab"),
            fixture_line("host_ed25519"),
        ));
        assert!(known.names(&host("host_rsa"), &["hop.example.com".to_owned()]).is_empty());
    }

    #[test]
    fn revoked_key_resolves_to_nothing() {
        let line = fixture_line("host_ed25519");
        let known = KnownHosts::parse(&format!("web1.example.com {line}\n@revoked * {line}\n"));
        assert!(known.names(&host("host_ed25519"), &[]).is_empty());
    }

    #[test]
    fn certificate_resolves_to_principals_the_authority_line_accepts() {
        let authority =
            PublicKey::from_openssh(&fixture_line("host_rsa")).unwrap().to_bytes().unwrap();
        let certified = HostKey {
            certificate: Some(HostCertificate {
                authority_blob: authority,
                principals: vec![
                    "Web1.Example.com".into(),
                    "web1.internal".into(),
                    "bad.example.com".into(),
                ],
            }),
            ..host("host_ed25519")
        };
        let known = KnownHosts::parse(&format!(
            "@cert-authority *.example.com,!bad.example.com {}\n",
            fixture_line("host_rsa")
        ));
        assert_eq!(known.names(&certified, &[]), ["web1.example.com"]);
        // The same key without a certificate is not covered by the authority line.
        assert!(known.names(&host("host_ed25519"), &[]).is_empty());
    }

    /// Regression: these lines were compared with the whole certificate, which never equals a
    /// plain key, so a host with a certificate had no name and could not be revoked.
    #[test]
    fn lines_for_a_plain_key_match_a_host_that_presents_a_certificate() {
        let authority =
            PublicKey::from_openssh(&fixture_line("host_rsa")).unwrap().to_bytes().unwrap();
        let certified = HostKey {
            blob: b"the certificate".to_vec(),
            certificate: Some(HostCertificate {
                authority_blob: authority,
                principals: vec!["ca.example.com".to_owned()],
            }),
            ..host("host_ed25519")
        };
        let (key, authority) = (fixture_line("host_ed25519"), fixture_line("host_rsa"));
        let hashed = hashed("hop.example.com", b"salt-one-salt-one-ab");
        let cases: [(&str, String, &[&str]); 5] = [
            ("plain", format!("web1.example.com {key}\n"), &["web1.example.com"]),
            ("hashed", format!("{hashed} {key}\n"), &["hop.example.com"]),
            (
                "plain and authority",
                format!("web1.example.com {key}\n@cert-authority * {authority}\n"),
                &["web1.example.com", "ca.example.com"],
            ),
            ("key revoked", format!("@cert-authority * {authority}\n@revoked * {key}\n"), &[]),
            ("authority revoked", format!("web1.example.com {key}\n@revoked * {authority}\n"), &[]),
        ];
        for (case, text, expected) in cases {
            let received =
                KnownHosts::parse(&text).names(&certified, &["hop.example.com".to_owned()]);
            assert_eq!(received, expected, "({case})");
        }
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let known = KnownHosts::parse(&format!(
            "not a known_hosts line\nweb1.example.com ssh-ed25519 AAAA-not-base64\nweb2.example.com {}\n",
            fixture_line("host_ed25519")
        ));
        assert_eq!(known.names(&host("host_ed25519"), &[]), ["web2.example.com"]);
    }

    #[test]
    fn config_candidates_collect_hosts_hostnames_aliases_and_ports() {
        let candidates = config_candidates(
            "# global\nHost hop bastion-*\n    HostName hop.example.com\n    Port 2223\n\nHost=target\n  HostKeyAlias \"target-alias\"\n  hostname 10.0.0.9\nHost *\n  Port 22\nMatch host x\n  HostName ignored-by-match-reset\n",
        );
        assert_eq!(
            candidates,
            [
                "10.0.0.9",
                "[hop.example.com]:2223",
                "[hop]:2223",
                "hop",
                "hop.example.com",
                "ignored-by-match-reset",
                "target",
                "target-alias",
            ]
        );
    }

    #[test]
    fn file_resolver_reads_files_and_notices_changes() {
        let directory =
            std::env::temp_dir().join(format!("chaveiro-hosts-test-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let known_hosts_path = directory.join("known_hosts");
        let config_path = directory.join("config");
        fs::write(&config_path, "Host hop\n  HostName hop.example.com\n").unwrap();
        fs::write(
            &known_hosts_path,
            format!(
                "{} {}\n",
                hashed("hop.example.com", b"salt-one-salt-one-ab"),
                fixture_line("host_ed25519")
            ),
        )
        .unwrap();

        let resolver = KnownHostsFiles::new(
            vec![known_hosts_path.clone(), directory.join("missing")],
            Some(config_path),
            vec!["extra.example.com".into()],
        );
        assert_eq!(resolver.names(&host("host_ed25519")), ["hop.example.com"]);
        assert!(resolver.names(&host("host_rsa")).is_empty());

        // A longer file has a different size, so the change is seen even within one
        // timestamp tick.
        fs::write(
            &known_hosts_path,
            format!("extra.example.com,second.example.com {}\n", fixture_line("host_rsa")),
        )
        .unwrap();
        assert_eq!(resolver.names(&host("host_rsa")), ["extra.example.com", "second.example.com"]);
        assert!(resolver.names(&host("host_ed25519")).is_empty());

        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn new_extra_candidates_resolve_hashed_entries_through_a_shared_resolver() {
        let directory =
            std::env::temp_dir().join(format!("chaveiro-hosts-candidates-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let known_hosts_path = directory.join("known_hosts");
        fs::write(
            &known_hosts_path,
            format!(
                "{} {}\n",
                hashed("[bastion.example.com]:2222", b"salt-one-salt-one-ab"),
                fixture_line("host_ed25519")
            ),
        )
        .unwrap();

        let files = Arc::new(KnownHostsFiles::new(vec![known_hosts_path], None, Vec::new()));
        let shared: Box<dyn HostResolver> = Box::new(Arc::clone(&files));
        assert!(shared.names(&host("host_ed25519")).is_empty());

        // The files did not change; only the candidates did.
        files.set_extra_candidates(vec!["[bastion.example.com]:2222".into()]);
        assert_eq!(shared.names(&host("host_ed25519")), ["[bastion.example.com]:2222"]);

        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn no_hosts_resolver_knows_nothing() {
        assert!(NoHosts.names(&host("host_ed25519")).is_empty());
    }
}
