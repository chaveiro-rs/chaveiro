// SPDX-License-Identifier: GPL-3.0-or-later

//! Turning the configuration's key entries into the keys the agent serves.

use std::path::{Path, PathBuf};

use chaveiro_core::config::{Config, KeySource, expand_home};
use chaveiro_prompt_proto as proto;
use chaveiro_proto::ProblemKind;
use chaveiro_ssh::agent::KeyEntry;
use chaveiro_ssh::certificate::FileCertificate;
use chaveiro_ssh::key::{FileKeySource, KeyBacking};

/// Something the agent reports as a problem in its status: a configured key it cannot
/// serve, and why, or a notice about the vault or a setting a reload could not apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyProblem {
    /// What the problem is about. Clients count problems by this, not by `name`.
    pub kind: ProblemKind,
    /// The key's name in the configuration, or what the notice is about.
    pub name: String,
    /// What was expected and what was found.
    pub message: String,
}

impl KeyProblem {
    /// A key, named `name`, that is not served.
    pub fn key(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self { kind: ProblemKind::Key, name: name.into(), message: message.into() }
    }
}

/// The outcome of loading the configured keys.
#[derive(Debug, Default)]
pub struct LoadedKeys {
    /// The keys that loaded, in configuration order.
    pub entries: Vec<KeyEntry>,
    /// The keys that did not. One bad entry never keeps the others from being served.
    pub problems: Vec<KeyProblem>,
}

/// Opens every key file the configuration names. `home` replaces a leading `~`.
///
/// Vault keys are not loaded here: they appear when the vault is synced.
#[must_use]
pub fn load_file_keys(config: &Config, home: &Path) -> LoadedKeys {
    let mut loaded = LoadedKeys::default();
    for key in &config.keys {
        let KeySource::File { path, policy, allow_unencrypted, certificate } = &key.source else {
            continue;
        };
        let path = expand_home(path, home);
        let problem = |message: String| KeyProblem::key(key.name.clone(), message);
        match FileKeySource::open(&path, *allow_unencrypted) {
            Ok((source, public)) => {
                let earlier = loaded.entries.iter().find(|entry| entry.public.blob == public.blob);
                if let Some(earlier) = earlier {
                    // `ssh` names a key by its public half, so two entries for one key
                    // would make the second unreachable and its policy a surprise.
                    loaded.problems.push(problem(format!(
                        "(key file {}): expected a key no other entry uses | received: the key of \"{}\"",
                        path.display(),
                        earlier.name
                    )));
                    continue;
                }
                // The setting names the file; without it the OpenSSH convention does, and a
                // file that is not there is simply no certificate.
                let certificate_file = match certificate {
                    Some(named) => {
                        FileCertificate::named(expand_home(named, home), public.blob.clone())
                    }
                    None => FileCertificate::beside(&path, public.blob.clone()),
                };
                loaded.entries.push(KeyEntry {
                    name: key.name.clone(),
                    public,
                    policy: policy.clone(),
                    kind: proto::KeySource::File,
                    source: KeyBacking::PrivateKey(Box::new(source)),
                    certificate: Some(Box::new(certificate_file)),
                });
            }
            Err(error) => loaded.problems.push(problem(error.to_string())),
        }
    }
    loaded
}

/// Puts `entries` in the order `ssh` should be offered them: the keys the configuration
/// names, in the order of the file, then the others in the order they came.
///
/// Servers count every key offered against their attempt limit, so the order is the
/// user's to choose, whether a key lives in a file or in the vault.
#[must_use]
pub fn in_configured_order(config: &Config, mut entries: Vec<KeyEntry>) -> Vec<KeyEntry> {
    let position = |entry: &KeyEntry| {
        config.keys.iter().position(|key| key.name == entry.name).unwrap_or(usize::MAX)
    };
    // The sort is stable: keys without an entry keep their order among themselves.
    entries.sort_by_key(position);
    entries
}

/// The `known_hosts` files `ssh` reads by default: the user's two and the system's.
#[must_use]
pub fn known_hosts_paths(home: &Path) -> Vec<PathBuf> {
    let ssh_directory = home.join(".ssh");
    let mut paths = vec![ssh_directory.join("known_hosts"), ssh_directory.join("known_hosts2")];
    if cfg!(windows) {
        if let Some(program_data) = std::env::var_os("ProgramData") {
            paths.push(PathBuf::from(program_data).join("ssh").join("ssh_known_hosts"));
        }
    } else {
        paths.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    }
    paths
}

/// Host names the policies name exactly in `forwarded:<host>` rules. They are tried
/// against hashed `known_hosts` entries, which cannot be read back into names.
#[must_use]
pub fn forwarded_host_candidates(config: &Config) -> Vec<String> {
    let mut hosts: Vec<String> = config
        .keys
        .iter()
        .flat_map(|key| match &key.source {
            KeySource::File { policy, .. } => policy.origins.as_slice(),
            KeySource::Vault { tighten, .. } => tighten.origins.as_deref().unwrap_or_default(),
        })
        .filter_map(|rule| rule.exact_host().map(str::to_owned))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

#[cfg(test)]
mod tests {
    use std::fs;

    use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};
    use chaveiro_ssh::certificate::{CertificateReading, UserCertificate};

    use super::*;

    /// A directory with copies of the key fixtures of `chaveiro-ssh`, private to the user
    /// as the loader requires.
    struct KeyDirectory(PathBuf);

    impl KeyDirectory {
        fn new(label: &str, fixtures: &[&str]) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-agent-keys-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            let source =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
            for name in fixtures {
                let target = directory.join(name);
                fs::copy(source.join(name), &target).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            Self(directory)
        }
    }

    impl Drop for KeyDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config(text: &str) -> Config {
        text.parse().unwrap_or_else(|errors| {
            panic!("expected a valid test configuration | received: {errors}")
        })
    }

    #[test]
    fn keys_load_in_configuration_order_with_their_policies() {
        let keys = KeyDirectory::new("order", &["id_rsa", "id_ed25519"]);
        let config = config(
            "[keys.legacy]\npath = \"~/id_rsa\"\n\n[keys.work]\npath = \"~/id_ed25519\"\ngate = \"none\"\n",
        );
        let loaded = load_file_keys(&config, &keys.0);
        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["legacy", "work"]);
        assert_eq!(loaded.entries[0].public.algorithm, "RSA 2048");
        assert_eq!(loaded.entries[1].policy.gate, chaveiro_core::policy::Gate::None);
        assert_eq!(loaded.entries[1].kind, proto::KeySource::File);
    }

    #[test]
    fn a_key_that_does_not_load_is_reported_and_the_others_are_served() {
        let keys = KeyDirectory::new("problems", &["id_ed25519", "id_ed25519_plain"]);
        let config = config(
            "[keys.missing]\npath = \"~/no-such-key\"\n\n[keys.plain]\npath = \"~/id_ed25519_plain\"\n\n\
             [keys.work]\npath = \"~/id_ed25519\"\n",
        );
        let loaded = load_file_keys(&config, &keys.0);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].name, "work");
        let problems: Vec<&str> =
            loaded.problems.iter().map(|problem| problem.name.as_str()).collect();
        assert_eq!(problems, ["missing", "plain"]);
        assert!(
            loaded.problems.iter().all(|problem| problem.kind == ProblemKind::Key),
            "(kinds of file key problems): expected all key | received: {:?}",
            loaded.problems
        );
        assert!(
            loaded.problems[0].message.contains("expected a readable file"),
            "received: {}",
            loaded.problems[0].message
        );
        assert!(
            loaded.problems[1].message.contains("allow_unencrypted"),
            "received: {}",
            loaded.problems[1].message
        );
    }

    #[test]
    fn keys_are_offered_in_the_order_of_the_configuration_then_as_they_came() {
        let keys = KeyDirectory::new("offer-order", &["id_rsa", "id_ed25519"]);
        let files = config("[keys.b]\npath = \"~/id_rsa\"\n\n[keys.a]\npath = \"~/id_ed25519\"\n");
        let renamed = |name: &str, entry: KeyEntry| KeyEntry { name: name.to_owned(), ..entry };
        let mut loaded = load_file_keys(&files, &keys.0).entries;
        let (second, first) = (loaded.pop().unwrap(), loaded.pop().unwrap());
        // As they came: one the configuration does not name, then its last, then its first.
        let came = vec![renamed("unnamed", first), renamed("z", second)];
        let order = config("[keys.z]\npath = \"~/z\"\n\n[keys.y]\npath = \"~/y\"\n");

        let ordered = in_configured_order(&order, came);

        let names: Vec<&str> = ordered.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["z", "unnamed"]);
    }

    #[test]
    fn two_entries_for_the_same_key_keep_the_first() {
        let keys = KeyDirectory::new("duplicate", &["id_ed25519"]);
        let config = config(
            "[keys.first]\npath = \"~/id_ed25519\"\n\n[keys.second]\npath = \"~/id_ed25519\"\n",
        );
        let loaded = load_file_keys(&config, &keys.0);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].name, "first");
        assert_eq!(loaded.problems.len(), 1);
        assert_eq!(loaded.problems[0].name, "second");
        assert_eq!(loaded.problems[0].kind, ProblemKind::Key);
        assert!(
            loaded.problems[0].message.contains("the key of \"first\""),
            "received: {}",
            loaded.problems[0].message
        );
    }

    fn certificate_of(entry: &KeyEntry) -> CertificateReading {
        entry
            .certificate
            .as_ref()
            .unwrap_or_else(|| panic!("(entry {}): expected a certificate source", entry.name))
            .current()
    }

    fn found(reading: &CertificateReading) -> &UserCertificate {
        match reading {
            CertificateReading::Found(certificate) => certificate,
            other => panic!("(certificate reading): expected Found | received: {other:?}"),
        }
    }

    #[test]
    fn the_certificate_beside_a_key_file_is_served_with_it_and_no_file_means_none() {
        let keys = KeyDirectory::new("beside", &["id_ed25519", "id_ed25519_plain"]);
        let config = config(
            "[keys.work]\npath = \"~/id_ed25519\"\n\n[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n",
        );
        let work_blob = load_file_keys(&config, &keys.0).entries[0].public.blob.clone();
        let spec = CertificateSpec { key_id: "work cert".into(), ..CertificateSpec::default() };
        fs::write(keys.0.join("id_ed25519-cert.pub"), certificate_line_for_blob(&work_blob, &spec))
            .unwrap();

        let loaded = load_file_keys(&config, &keys.0);

        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        assert_eq!(found(&certificate_of(&loaded.entries[0])).key_id, "work cert");
        assert_eq!(
            certificate_of(&loaded.entries[1]),
            CertificateReading::Absent,
            "(key with no -cert.pub beside it)"
        );
    }

    #[test]
    fn the_certificate_setting_names_the_file_and_beats_the_convention() {
        let keys = KeyDirectory::new("named", &["id_ed25519"]);
        let config =
            config("[keys.work]\npath = \"~/id_ed25519\"\ncertificate = \"~/issued/work.pub\"\n");
        let blob = load_file_keys(&config, &keys.0).entries[0].public.blob.clone();
        fs::create_dir_all(keys.0.join("issued")).unwrap();
        let named = CertificateSpec { key_id: "named".into(), ..CertificateSpec::default() };
        let beside = CertificateSpec { key_id: "beside".into(), ..CertificateSpec::default() };
        fs::write(keys.0.join("issued/work.pub"), certificate_line_for_blob(&blob, &named))
            .unwrap();
        fs::write(keys.0.join("id_ed25519-cert.pub"), certificate_line_for_blob(&blob, &beside))
            .unwrap();

        let loaded = load_file_keys(&config, &keys.0);

        assert_eq!(
            found(&certificate_of(&loaded.entries[0])).key_id,
            "named",
            "(certificate setting against the file beside the key)"
        );
    }

    #[test]
    fn a_named_certificate_that_is_missing_is_reported_and_the_key_is_still_served() {
        let keys = KeyDirectory::new("named-missing", &["id_ed25519"]);
        let config =
            config("[keys.work]\npath = \"~/id_ed25519\"\ncertificate = \"~/gone-cert.pub\"\n");

        let loaded = load_file_keys(&config, &keys.0);

        assert!(loaded.problems.is_empty(), "(problems): a bad certificate is not a key problem");
        assert_eq!(loaded.entries.len(), 1, "(entries): expected the plain key served");
        let reading = certificate_of(&loaded.entries[0]);
        assert!(
            matches!(&reading, CertificateReading::Unusable(reason) if reason.contains("gone-cert.pub")),
            "(missing named certificate): expected Unusable naming the file | received: {reading:?}"
        );
    }

    #[test]
    fn a_certificate_of_another_key_beside_a_key_file_is_unusable_and_not_offered() {
        let keys = KeyDirectory::new("other", &["id_ed25519", "id_ed25519_plain"]);
        let config = config("[keys.work]\npath = \"~/id_ed25519\"\n");
        let other_blob = {
            let other = self::config(
                "[keys.other]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n",
            );
            load_file_keys(&other, &keys.0).entries[0].public.blob.clone()
        };
        fs::write(
            keys.0.join("id_ed25519-cert.pub"),
            certificate_line_for_blob(&other_blob, &CertificateSpec::default()),
        )
        .unwrap();

        let loaded = load_file_keys(&config, &keys.0);

        let reading = certificate_of(&loaded.entries[0]);
        assert!(
            matches!(&reading, CertificateReading::Unusable(reason) if reason.contains("one for the key SHA256:")),
            "(certificate of another key): expected Unusable | received: {reading:?}"
        );
    }

    #[test]
    fn known_hosts_paths_cover_the_user_and_the_system() {
        let paths = known_hosts_paths(Path::new("/home/ana"));
        assert_eq!(paths[0], Path::new("/home/ana").join(".ssh").join("known_hosts"));
        assert_eq!(paths[1], Path::new("/home/ana").join(".ssh").join("known_hosts2"));
        assert!(paths.len() >= 2);
        if !cfg!(windows) {
            assert_eq!(paths[2], Path::new("/etc/ssh/ssh_known_hosts"));
        }
    }

    #[test]
    fn exact_forwarded_hosts_become_candidates_and_patterns_do_not() {
        let config = config(
            "[keys.a]\npath = \"~/a\"\norigins = [\"local\", \"forwarded:hop.example.com\", \"forwarded:*.internal\"]\n\n\
             [keys.b]\npath = \"~/b\"\norigins = [\"forwarded:hop.example.com\", \"forwarded:bastion\", \"forwarded:SHA256:abc\"]\n",
        );
        assert_eq!(forwarded_host_candidates(&config), ["bastion", "hop.example.com"]);
    }
}
