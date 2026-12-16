// SPDX-License-Identifier: GPL-3.0-or-later

//! Turning the configuration's key entries into the keys the agent serves.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chaveiro_core::config::{Config, KeySource, expand_home};
use chaveiro_core::policy::KeyPolicy;
use chaveiro_platform::enclave_key::{EnclaveFailure, EnclaveKeys};
use chaveiro_platform::tpm::{TpmFailure, TpmKeyStore};
use chaveiro_prompt_proto as proto;
use chaveiro_proto::ProblemKind;
use chaveiro_ssh::agent::KeyEntry;
use chaveiro_ssh::certificate::FileCertificate;
use chaveiro_ssh::enclave::{EnclaveKeySource, decode_blob, platform_enclave};
use chaveiro_ssh::key::{FileKeySource, KeyBacking, PublicKeyInfo};
use chaveiro_ssh::security_key::{
    Authenticator, SecurityKeyFile, SecurityKeySource, platform_authenticator,
};
use chaveiro_ssh::tpm::{TpmKeySource, platform_tpm};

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

/// Opens every key file the configuration names, security key files included. `home`
/// replaces a leading `~`; `state_dir` is where the TPM's key files are kept.
///
/// Vault keys are not loaded here: they appear when the vault is synced.
#[must_use]
pub fn load_file_keys(config: &Config, home: &Path, state_dir: &Path) -> LoadedKeys {
    load_keys_with(config, home, &platform_authenticator, state_dir)
}

/// The authenticator the security keys of a configuration are served through, or why this
/// system has none. Asked at the first security key entry only, so that a configuration
/// without one never loads what an authenticator needs.
type AuthenticatorFor<'a> = &'a dyn Fn() -> Result<Arc<dyn Authenticator>, String>;

/// The TPM the TPM keys of a configuration are served from, or why this machine has none.
/// Asked at the first TPM key entry only, like the authenticator.
type TpmFor<'a> = &'a dyn Fn() -> Result<Arc<dyn TpmKeyStore>, TpmFailure>;

/// The Secure Enclave the Secure Enclave keys of a configuration are served from, or why this
/// Mac has none. Asked at the first Secure Enclave key entry only, like the TPM.
type EnclaveFor<'a> = &'a dyn Fn() -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure>;

/// [`load_file_keys`] with the authenticator for security keys given, which tests fake.
pub(crate) fn load_keys_with(
    config: &Config,
    home: &Path,
    authenticator: AuthenticatorFor<'_>,
    state_dir: &Path,
) -> LoadedKeys {
    load_keys_with_devices(
        config,
        home,
        authenticator,
        &|| platform_tpm(state_dir),
        &platform_enclave,
    )
}

/// [`load_keys_with`] with the TPM and the Secure Enclave given too.
pub(crate) fn load_keys_with_devices(
    config: &Config,
    home: &Path,
    authenticator: AuthenticatorFor<'_>,
    tpm: TpmFor<'_>,
    enclave: EnclaveFor<'_>,
) -> LoadedKeys {
    let mut loaded = LoadedKeys::default();
    for key in &config.keys {
        let opened = match &key.source {
            KeySource::File { path, policy, allow_unencrypted, certificate } => open_key_file(
                key.name.clone(),
                home,
                path,
                policy,
                *allow_unencrypted,
                certificate.as_deref(),
            ),
            KeySource::SecurityKey { path, policy } => {
                open_security_key(key.name.clone(), home, path, policy, authenticator)
            }
            KeySource::Tpm { key_name, public_key, policy } => {
                open_tpm_key(key.name.clone(), key_name, public_key, policy, tpm)
            }
            KeySource::SecureEnclave { blob, public_key, policy } => {
                open_enclave_key(key.name.clone(), blob, public_key, policy, enclave)
            }
            KeySource::Vault { .. } => continue,
        };
        match opened {
            Ok((entry, path)) => {
                // `ssh` names a key by its public half, so two entries for one key would
                // make the second unreachable and its policy a surprise.
                let earlier =
                    loaded.entries.iter().find(|earlier| earlier.public.blob == entry.public.blob);
                if let Some(earlier) = earlier {
                    loaded.problems.push(KeyProblem::key(
                        key.name.clone(),
                        format!(
                            "(key file {}): expected a key no other entry uses | received: the key of \"{}\"",
                            path.display(),
                            earlier.name
                        ),
                    ));
                    continue;
                }
                loaded.entries.push(entry);
            }
            Err(message) => loaded.problems.push(KeyProblem::key(key.name.clone(), message)),
        }
    }
    loaded
}

/// The entry of a key file, and its expanded path; or why it does not load.
fn open_key_file(
    name: String,
    home: &Path,
    path: &str,
    policy: &KeyPolicy,
    allow_unencrypted: bool,
    certificate: Option<&str>,
) -> Result<(KeyEntry, PathBuf), String> {
    let path = expand_home(path, home);
    let (source, public) =
        FileKeySource::open(&path, allow_unencrypted).map_err(|error| error.to_string())?;
    // The setting names the file; without it the OpenSSH convention does, and a file that
    // is not there is simply no certificate.
    let certificate_file = match certificate {
        Some(named) => FileCertificate::named(expand_home(named, home), public.blob.clone()),
        None => FileCertificate::beside(&path, public.blob.clone()),
    };
    let entry = KeyEntry {
        name,
        public,
        policy: policy.clone(),
        kind: proto::KeySource::File,
        source: KeyBacking::PrivateKey(Box::new(source)),
        certificate: Some(Box::new(certificate_file)),
    };
    Ok((entry, path))
}

/// The entry of a security key file, and its expanded path; or why it does not load.
///
/// The file is read before the authenticator is asked for: a passphrase, or a key of
/// another kind, is the user's to fix on any system.
fn open_security_key(
    name: String,
    home: &Path,
    path: &str,
    policy: &KeyPolicy,
    authenticator: AuthenticatorFor<'_>,
) -> Result<(KeyEntry, PathBuf), String> {
    let path = expand_home(path, home);
    let listed = SecurityKeyFile::read(&path).map_err(|error| error.to_string())?;
    let (source, public) = SecurityKeySource::listing(&path, listed, authenticator()?);
    let entry = KeyEntry {
        name,
        public,
        policy: policy.clone(),
        kind: proto::KeySource::SecurityKey,
        source: KeyBacking::Device(Box::new(source)),
        // A certificate for a security key (`sk-…-cert-v01@openssh.com`) is not served
        // yet.
        certificate: None,
    };
    Ok((entry, path))
}

/// The entry of a TPM key, and the name that stands where a path does in the report of a
/// duplicate; or why it does not load.
///
/// The provider is asked at load, not only at the first signature: a machine without a TPM,
/// a key that is gone, one that is not the listed key and one the provider would export are
/// reported as the key's problem instead of listed and failing each login.
fn open_tpm_key(
    name: String,
    key_name: &str,
    public_key: &str,
    policy: &KeyPolicy,
    tpm: TpmFor<'_>,
) -> Result<(KeyEntry, PathBuf), String> {
    let public = PublicKeyInfo::from_openssh_line(public_key).map_err(|error| {
        format!("(keys.{name}.public_key): expected an ecdsa-sha2-nistp256 public key | received: {error}")
    })?;
    if public.algorithm != "ECDSA P-256" {
        return Err(format!(
            "(keys.{name}.public_key): expected an ecdsa-sha2-nistp256 public key | received: {}",
            public.algorithm
        ));
    }
    let store = tpm().map_err(|failure| failure.to_string())?;
    let source = TpmKeySource::listing(store, key_name, public.clone());
    source.check_provider_key().map_err(|error| error.to_string())?;
    let entry = KeyEntry {
        name,
        public,
        policy: policy.clone(),
        kind: proto::KeySource::Tpm,
        source: KeyBacking::Device(Box::new(source)),
        // A TPM key has no certificate: the provider does not hold one, and the entry has
        // no field for a file.
        certificate: None,
    };
    Ok((entry, PathBuf::from(key_name)))
}

/// Opens the Secure Enclave key an entry names.
///
/// The enclave is asked at load, without a prompt: a Mac without one, a blob it does not take
/// and a blob of another key than the listed one are reported as the key's problem instead
/// of listed and failing each login.
fn open_enclave_key(
    name: String,
    blob: &str,
    public_key: &str,
    policy: &KeyPolicy,
    enclave: EnclaveFor<'_>,
) -> Result<(KeyEntry, PathBuf), String> {
    let public = PublicKeyInfo::from_openssh_line(public_key).map_err(|error| {
        format!("(keys.{name}.public_key): expected an ecdsa-sha2-nistp256 public key | received: {error}")
    })?;
    if public.algorithm != "ECDSA P-256" {
        return Err(format!(
            "(keys.{name}.public_key): expected an ecdsa-sha2-nistp256 public key | received: {}",
            public.algorithm
        ));
    }
    let wrapped = decode_blob(blob).map_err(|reason| format!("(keys.{name}.blob): {reason}"))?;
    let keys = enclave().map_err(|failure| failure.reason().to_owned())?;
    let source = EnclaveKeySource::listing(keys, &name, wrapped, public.clone());
    source.check_blob().map_err(|error| error.to_string())?;
    let entry = KeyEntry {
        name: name.clone(),
        public,
        policy: policy.clone(),
        kind: proto::KeySource::SecureEnclave,
        source: KeyBacking::Device(Box::new(source)),
        // The enclave holds no certificate and the entry has no field for a file.
        certificate: None,
    };
    Ok((entry, PathBuf::from(name)))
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
            KeySource::File { policy, .. }
            | KeySource::SecurityKey { policy, .. }
            | KeySource::Tpm { policy, .. }
            | KeySource::SecureEnclave { policy, .. } => policy.origins.as_slice(),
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

    use chaveiro_platform::enclave_key::EnclaveAccess;
    use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};
    use chaveiro_ssh::certificate::{CertificateReading, UserCertificate};
    use chaveiro_ssh::enclave::create_enclave_key;
    use chaveiro_ssh::enclave::testing::FakeEnclaveKeys;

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
        let loaded = load_file_keys(&config, &keys.0, &keys.0);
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
        let loaded = load_file_keys(&config, &keys.0, &keys.0);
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
        let mut loaded = load_file_keys(&files, &keys.0, &keys.0).entries;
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
        let loaded = load_file_keys(&config, &keys.0, &keys.0);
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

    /// An authenticator whose device is never there. Loading a key does not sign, so the
    /// tests of the loader need no more of one.
    struct AbsentDeviceAuthenticator;

    impl Authenticator for AbsentDeviceAuthenticator {
        fn get_assertion(
            &self,
            _request: &chaveiro_ssh::security_key::AssertionRequest<'_>,
            _cancelled: &dyn Fn() -> bool,
        ) -> Result<
            chaveiro_ssh::security_key::Assertion,
            chaveiro_ssh::security_key::AuthenticatorError,
        > {
            Err(chaveiro_ssh::security_key::AuthenticatorError::NoDevice)
        }
    }

    fn absent_device() -> Result<Arc<dyn Authenticator>, String> {
        Ok(Arc::new(AbsentDeviceAuthenticator))
    }

    fn no_authenticator() -> Result<Arc<dyn Authenticator>, String> {
        Err("(security key): expected an authenticator for this system | received: none on test"
            .to_owned())
    }

    #[test]
    fn a_security_key_loads_beside_a_key_file_as_a_key_the_device_signs_with() {
        let keys = KeyDirectory::new("sk-load", &["id_ed25519_sk", "id_rsa"]);
        let config = config(
            "[keys.legacy]\npath = \"~/id_rsa\"\n\n[keys.fido]\nsource = \"security-key\"\n\
             path = \"~/id_ed25519_sk\"\ngate = \"none\"\n",
        );

        let loaded = load_keys_with(&config, &keys.0, &absent_device, &keys.0);

        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["legacy", "fido"]);
        let fido = &loaded.entries[1];
        assert_eq!(fido.kind, proto::KeySource::SecurityKey);
        assert_eq!(fido.policy.gate, chaveiro_core::policy::Gate::None);
        assert_eq!(
            fido.source.protection(),
            chaveiro_core::engine::Protection::Device,
            "(security key): expected a device to hold the key"
        );
        assert!(fido.public.algorithm.contains("SK"), "received: {}", fido.public.algorithm);
        assert!(
            fido.certificate.is_none(),
            "(security key certificate): expected none, since none is served yet"
        );
    }

    #[test]
    fn a_system_without_an_authenticator_says_so_for_each_security_key_and_serves_the_rest() {
        let keys = KeyDirectory::new("sk-none", &["id_ed25519_sk", "id_ed25519_plain"]);
        let config = config(
            "[keys.fido]\nsource = \"security-key\"\npath = \"~/id_ed25519_sk\"\n\n\
             [keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n",
        );

        let loaded = load_keys_with(&config, &keys.0, &no_authenticator, &keys.0);

        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["plain"], "(served keys): expected the key file only");
        assert_eq!(loaded.problems.len(), 1);
        assert_eq!(loaded.problems[0].name, "fido");
        assert_eq!(loaded.problems[0].kind, ProblemKind::Key);
        assert!(
            loaded.problems[0].message.contains("expected an authenticator for this system"),
            "received: {}",
            loaded.problems[0].message
        );
    }

    #[test]
    fn a_configuration_without_a_security_key_never_asks_for_an_authenticator() {
        let keys = KeyDirectory::new("sk-lazy", &["id_ed25519_plain"]);
        let config =
            config("[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n");
        let asked = std::cell::Cell::new(false);
        let asking = || {
            asked.set(true);
            no_authenticator()
        };

        let loaded = load_keys_with(&config, &keys.0, &asking, &keys.0);

        assert_eq!(loaded.entries.len(), 1);
        assert!(!asked.get(), "(authenticator): expected it not asked for | received: asked");
    }

    #[test]
    fn a_security_key_entry_for_another_kind_of_file_is_refused_with_what_it_found() {
        let keys = KeyDirectory::new("sk-wrong-file", &["id_ed25519_plain"]);
        let config =
            config("[keys.fido]\nsource = \"security-key\"\npath = \"~/id_ed25519_plain\"\n");

        // The file is read before the authenticator is asked for, so the user hears about
        // the file whatever the system.
        for authenticator in [absent_device as fn() -> _, no_authenticator] {
            let loaded = load_keys_with(&config, &keys.0, &authenticator, &keys.0);
            assert!(loaded.entries.is_empty());
            assert_eq!(loaded.problems.len(), 1);
            assert!(
                loaded.problems[0].message.contains("expected a FIDO security key file"),
                "received: {}",
                loaded.problems[0].message
            );
        }
    }

    #[test]
    fn two_entries_for_one_security_key_keep_the_first() {
        let keys = KeyDirectory::new("sk-duplicate", &["id_ed25519_sk"]);
        let config = config(
            "[keys.first]\nsource = \"security-key\"\npath = \"~/id_ed25519_sk\"\n\n\
             [keys.second]\nsource = \"security-key\"\npath = \"~/id_ed25519_sk\"\n",
        );

        let loaded = load_keys_with(&config, &keys.0, &absent_device, &keys.0);

        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.problems.len(), 1);
        assert!(
            loaded.problems[0].message.contains("the key of \"first\""),
            "received: {}",
            loaded.problems[0].message
        );
    }

    const TPM_KEY_NAME: &str = "chaveiro-ssh-tester-laptop";

    /// A fake TPM holding key `TPM_KEY_NAME`, and the configuration that serves it.
    fn tpm_with_a_key() -> (Arc<chaveiro_ssh::tpm::testing::FakeTpmKeyStore>, Config) {
        let store = Arc::new(chaveiro_ssh::tpm::testing::FakeTpmKeyStore::new());
        let created = chaveiro_ssh::tpm::create_tpm_key(store.as_ref(), TPM_KEY_NAME, None)
            .expect("(fake TPM): expected the key made");
        let line = created.public.authorized_keys_line("laptop").unwrap();
        let config = config(&format!(
            "[keys.laptop]\nsource = \"tpm\"\nkey_name = \"{TPM_KEY_NAME}\"\n\
             public_key = \"{line}\"\ngate = \"none\"\n"
        ));
        (store, config)
    }

    /// The TPM the loader is handed: `store`, or the reason there is none.
    fn tpm_of(
        store: &Arc<chaveiro_ssh::tpm::testing::FakeTpmKeyStore>,
    ) -> impl Fn() -> Result<Arc<dyn TpmKeyStore>, TpmFailure> {
        let store = Arc::clone(store);
        move || {
            let store: Arc<dyn TpmKeyStore> = store.clone();
            Ok(store)
        }
    }

    /// The loader's answer for a Mac with no Secure Enclave, for the tests that serve none.
    fn no_enclave() -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
        Err(EnclaveFailure::NoEnclave(
            "(Secure Enclave key): expected a Mac with a Secure Enclave | received: none on test"
                .to_owned(),
        ))
    }

    /// The Secure Enclave the loader is handed: `keys`.
    fn enclave_of(
        keys: &Arc<FakeEnclaveKeys>,
    ) -> impl Fn() -> Result<Arc<dyn EnclaveKeys>, EnclaveFailure> {
        let keys = Arc::clone(keys);
        move || {
            let keys: Arc<dyn EnclaveKeys> = keys.clone();
            Ok(keys)
        }
    }

    /// A fake enclave holding one key, and the configuration that serves it as `mac`.
    fn enclave_with_a_key() -> (Arc<FakeEnclaveKeys>, Config) {
        let keys = Arc::new(FakeEnclaveKeys::new());
        let created = create_enclave_key(keys.as_ref(), EnclaveAccess::UserPresence)
            .expect("(fake Secure Enclave): expected the key made");
        let line = created.public.authorized_keys_line("mac").unwrap();
        let config = config(&format!(
            "[keys.mac]\nsource = \"secure-enclave\"\nblob = \"{}\"\n\
             public_key = \"{line}\"\ngate = \"none\"\n",
            created.blob
        ));
        (keys, config)
    }

    #[test]
    fn a_secure_enclave_key_loads_as_a_key_the_enclave_signs_with() {
        let keys = KeyDirectory::new("enclave-load", &[]);
        let (enclave, config) = enclave_with_a_key();

        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &|| Err(TpmFailure::NoTpm("none on test".to_owned())),
            &enclave_of(&enclave),
        );

        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        assert_eq!(loaded.entries.len(), 1);
        let entry = &loaded.entries[0];
        assert_eq!(entry.name, "mac");
        assert_eq!(entry.kind, proto::KeySource::SecureEnclave);
        assert_eq!(entry.public.algorithm, "ECDSA P-256");
        assert!(
            matches!(entry.source, KeyBacking::Device(_)),
            "(Secure Enclave key): expected a device that signs"
        );
        assert!(entry.certificate.is_none(), "(Secure Enclave key): expected no certificate");
    }

    #[test]
    fn a_mac_without_an_enclave_reports_why_for_each_enclave_key_and_serves_the_rest() {
        let keys = KeyDirectory::new("enclave-none", &["id_ed25519_plain"]);
        let (_, enclave_config) = enclave_with_a_key();
        let mut config = enclave_config;
        config.keys.extend(
            self::config("[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n")
                .keys,
        );

        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &|| Err(TpmFailure::NoTpm("none on test".to_owned())),
            &no_enclave,
        );

        assert_eq!(loaded.entries.len(), 1, "(the key file): expected it served");
        assert_eq!(loaded.problems.len(), 1, "received: {:?}", loaded.problems);
        assert_eq!(loaded.problems[0].name, "mac");
        assert!(
            loaded.problems[0].message.contains("expected a Mac with a Secure Enclave"),
            "received: {}",
            loaded.problems[0].message
        );
    }

    #[test]
    fn a_blob_this_enclave_does_not_take_or_of_another_key_is_a_problem_not_a_key() {
        let keys = KeyDirectory::new("enclave-bad", &[]);
        let (enclave, config) = enclave_with_a_key();
        let load = |config: &Config, enclave: &Arc<FakeEnclaveKeys>| {
            load_keys_with_devices(
                config,
                &keys.0,
                &no_authenticator,
                &|| Err(TpmFailure::NoTpm("none on test".to_owned())),
                &enclave_of(enclave),
            )
        };

        enclave.reject_every_blob();
        let loaded = load(&config, &enclave);
        assert!(loaded.entries.is_empty(), "(rejected blob): expected no key served");
        assert!(
            loaded.problems[0].message.contains("made on another Mac"),
            "(rejected blob): received: {}",
            loaded.problems[0].message
        );

        // The entry lists the first key beside the blob of a second one.
        let (enclave, config) = enclave_with_a_key();
        let other = create_enclave_key(enclave.as_ref(), EnclaveAccess::UserPresence).unwrap();
        let KeySource::SecureEnclave { public_key, policy, .. } = &config.keys[0].source else {
            panic!("expected a Secure Enclave entry | received: {:?}", config.keys[0].source);
        };
        let mixed = Config {
            keys: vec![chaveiro_core::config::KeyConfig {
                name: "mac".into(),
                source: KeySource::SecureEnclave {
                    blob: other.blob,
                    public_key: public_key.clone(),
                    policy: policy.clone(),
                },
            }],
            ..Config::default()
        };
        let loaded = load(&mixed, &enclave);
        assert!(loaded.entries.is_empty(), "(blob of another key): expected no key served");
        assert!(
            loaded.problems[0].message.contains("expected the key that was listed"),
            "(blob of another key): received: {}",
            loaded.problems[0].message
        );
    }

    #[test]
    fn a_secure_enclave_entry_with_the_public_key_of_another_algorithm_is_refused_before_the_enclave_is_asked()
     {
        let (_, config) = enclave_with_a_key();
        let KeySource::SecureEnclave { blob, policy, .. } = &config.keys[0].source else {
            panic!("expected a Secure Enclave entry | received: {:?}", config.keys[0].source);
        };
        let asked = std::cell::Cell::new(false);
        let asking = || {
            asked.set(true);
            no_enclave()
        };
        let ed25519 =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let error = open_enclave_key("mac".into(), blob, ed25519, policy, &asking).unwrap_err();
        assert!(
            error.starts_with("(keys.mac.public_key): expected an ecdsa-sha2-nistp256 public key"),
            "received: {error}"
        );
        assert!(!asked.get(), "(Secure Enclave): expected it not asked for | received: asked");
    }

    #[test]
    fn a_configuration_without_a_secure_enclave_key_never_asks_for_an_enclave() {
        let keys = KeyDirectory::new("enclave-lazy", &["id_ed25519_plain"]);
        let config =
            config("[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n");
        let asked = std::cell::Cell::new(false);
        let asking = || {
            asked.set(true);
            no_enclave()
        };

        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &|| Err(TpmFailure::NoTpm("none on test".to_owned())),
            &asking,
        );

        assert_eq!(loaded.entries.len(), 1);
        assert!(!asked.get(), "(Secure Enclave): expected it not asked for | received: asked");
    }

    #[test]
    fn a_tpm_key_loads_as_a_key_the_tpm_signs_with() {
        let keys = KeyDirectory::new("tpm-load", &[]);
        let (store, config) = tpm_with_a_key();

        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &tpm_of(&store),
            &no_enclave,
        );

        assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
        assert_eq!(loaded.entries.len(), 1);
        let entry = &loaded.entries[0];
        assert_eq!(entry.name, "laptop");
        assert_eq!(entry.kind, proto::KeySource::Tpm);
        assert_eq!(entry.public.algorithm, "ECDSA P-256");
        assert_eq!(entry.policy.gate, chaveiro_core::policy::Gate::None);
        assert_eq!(
            entry.source.protection(),
            chaveiro_core::engine::Protection::Device,
            "(TPM key): expected a device to hold the key"
        );
        assert!(entry.certificate.is_none(), "(TPM key certificate): expected none");
    }

    #[test]
    fn a_machine_without_a_tpm_reports_why_for_each_tpm_key_and_serves_the_rest() {
        let keys = KeyDirectory::new("tpm-none", &["id_ed25519_plain"]);
        let (_, tpm_config) = tpm_with_a_key();
        let mut config = tpm_config;
        config.keys.extend(
            self::config("[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n")
                .keys,
        );
        let store = Arc::new(chaveiro_ssh::tpm::testing::FakeTpmKeyStore::without_tpm(
            "(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: the provider \
             does not open (HRESULT 0x80090030)",
        ));

        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &tpm_of(&store),
            &no_enclave,
        );

        let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["plain"], "(served keys): expected the key file only");
        assert_eq!(loaded.problems.len(), 1);
        assert_eq!(loaded.problems[0].name, "laptop");
        assert_eq!(loaded.problems[0].kind, ProblemKind::Key);
        assert!(
            loaded.problems[0].message.contains("expected a TPM 2.0")
                && loaded.problems[0].message.contains("HRESULT 0x80090030"),
            "received: {}",
            loaded.problems[0].message
        );
    }

    #[test]
    fn a_tpm_key_the_provider_lacks_or_would_export_or_replaced_is_a_problem_not_a_key() {
        let keys = KeyDirectory::new("tpm-bad", &[]);

        let (store, config) = tpm_with_a_key();
        let _ = store.delete_key(TPM_KEY_NAME);
        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &tpm_of(&store),
            &no_enclave,
        );
        assert!(loaded.entries.is_empty(), "(missing key): expected no key served");
        assert_eq!(loaded.problems.len(), 1, "(missing key): {:?}", loaded.problems);
        assert!(
            loaded.problems[0].message.contains(TPM_KEY_NAME),
            "(missing key): expected the key named | received: {}",
            loaded.problems[0].message
        );

        let (store, config) = tpm_with_a_key();
        store.change_the_key_named(TPM_KEY_NAME, |_, export_policy| {
            *export_policy = chaveiro_ssh::tpm::testing::EXPORTABLE;
        });
        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &tpm_of(&store),
            &no_enclave,
        );
        assert!(loaded.entries.is_empty(), "(exportable key): expected no key served");
        assert!(
            loaded.problems[0].message.contains("export"),
            "(exportable key): expected the export policy named | received: {}",
            loaded.problems[0].message
        );

        let (store, config) = tpm_with_a_key();
        store.replace_the_key_named(TPM_KEY_NAME);
        let loaded = load_keys_with_devices(
            &config,
            &keys.0,
            &no_authenticator,
            &tpm_of(&store),
            &no_enclave,
        );
        assert!(loaded.entries.is_empty(), "(replaced key): expected no key served");
        assert_eq!(loaded.problems.len(), 1, "(replaced key): {:?}", loaded.problems);
    }

    #[test]
    fn a_tpm_entry_with_the_public_key_of_another_algorithm_is_refused_before_the_tpm_is_asked() {
        let (store, _) = tpm_with_a_key();
        let asked = std::cell::Cell::new(false);
        let asking = || {
            asked.set(true);
            let store: Arc<dyn TpmKeyStore> = store.clone();
            Ok(store)
        };
        // Parses as a line, and is Ed25519: the configuration's own check refuses other
        // algorithms before here, so the loader's is the second wall.
        let entry = open_tpm_key(
            "laptop".into(),
            TPM_KEY_NAME,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
            &KeyPolicy::vault_default(),
            &asking,
        );

        let Err(message) = entry else { panic!("expected a refusal | received: a key") };
        assert!(
            message.contains("expected an ecdsa-sha2-nistp256 public key"),
            "received: {message}"
        );
        assert!(!asked.get(), "(TPM): expected it not asked for | received: asked");
    }

    #[test]
    fn a_configuration_without_a_tpm_key_never_asks_for_a_tpm() {
        let keys = KeyDirectory::new("tpm-lazy", &["id_ed25519_plain"]);
        let config =
            config("[keys.plain]\npath = \"~/id_ed25519_plain\"\nallow_unencrypted = true\n");
        let asked = std::cell::Cell::new(false);
        let asking = || {
            asked.set(true);
            Err(TpmFailure::NoTpm("none on test".to_owned()))
        };

        let loaded =
            load_keys_with_devices(&config, &keys.0, &no_authenticator, &asking, &no_enclave);

        assert_eq!(loaded.entries.len(), 1);
        assert!(!asked.get(), "(TPM): expected it not asked for | received: asked");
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
        let work_blob = load_file_keys(&config, &keys.0, &keys.0).entries[0].public.blob.clone();
        let spec = CertificateSpec { key_id: "work cert".into(), ..CertificateSpec::default() };
        fs::write(keys.0.join("id_ed25519-cert.pub"), certificate_line_for_blob(&work_blob, &spec))
            .unwrap();

        let loaded = load_file_keys(&config, &keys.0, &keys.0);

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
        let blob = load_file_keys(&config, &keys.0, &keys.0).entries[0].public.blob.clone();
        fs::create_dir_all(keys.0.join("issued")).unwrap();
        let named = CertificateSpec { key_id: "named".into(), ..CertificateSpec::default() };
        let beside = CertificateSpec { key_id: "beside".into(), ..CertificateSpec::default() };
        fs::write(keys.0.join("issued/work.pub"), certificate_line_for_blob(&blob, &named))
            .unwrap();
        fs::write(keys.0.join("id_ed25519-cert.pub"), certificate_line_for_blob(&blob, &beside))
            .unwrap();

        let loaded = load_file_keys(&config, &keys.0, &keys.0);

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

        let loaded = load_file_keys(&config, &keys.0, &keys.0);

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
            load_file_keys(&other, &keys.0, &keys.0).entries[0].public.blob.clone()
        };
        fs::write(
            keys.0.join("id_ed25519-cert.pub"),
            certificate_line_for_blob(&other_blob, &CertificateSpec::default()),
        )
        .unwrap();

        let loaded = load_file_keys(&config, &keys.0, &keys.0);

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
