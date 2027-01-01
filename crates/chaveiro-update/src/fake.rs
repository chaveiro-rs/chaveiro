// SPDX-License-Identifier: GPL-3.0-or-later

//! Fakes and fixtures for the tests of the updater and of the crates that use it: a source
//! that serves what a test hands it and records what was asked ([`ScriptedFeed`]), signing
//! keys that exist only in the test ([`TestKey`]), a manifest builder, and a state
//! directory that removes itself ([`TempState`]).
//!
//! No test reaches the real feed: the source is always this fake, or a loopback server in
//! `http`'s own tests.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chaveiro_core::config::UpdateInstall;
use sha2::{Digest, Sha256};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use crate::apply::{
    AgentControl, AgentState, ConfigurationCheck, Confirm, InstallDone, InstallFailure, Installer,
    Question, ReadyPackage,
};
use crate::manifest::{AssetKind, SignedManifest};
use crate::signers::{NAMESPACE, TrustedSigners};
use crate::source::{SourceError, UpdateSource};
use crate::stage::Verified;
use crate::store::UpdateStore;

/// An Ed25519 key made from a seed, which signs like `ssh-keygen -Y sign` does.
pub struct TestKey {
    private: PrivateKey,
}

impl TestKey {
    /// The key whose seed is 32 bytes of `seed`. Two seeds make two keys.
    #[must_use]
    pub fn from_seed(seed: u8) -> Self {
        let keypair = Ed25519Keypair::from_seed(&[seed; 32]);
        Self { private: PrivateKey::from(keypair) }
    }

    /// The armored signature of `message` in `namespace`.
    ///
    /// # Panics
    ///
    /// When the library cannot sign, which only an empty namespace causes.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn sign(&self, namespace: &str, message: &[u8]) -> String {
        self.private
            .sign(namespace, HashAlg::Sha512, message)
            .expect("(test signature): expected a signature | received: the library refused")
            .to_pem(LineEnding::LF)
            .expect("(test signature): expected PEM | received: the library refused")
    }

    /// `message` signed in the update namespace.
    #[must_use]
    pub fn sign_manifest(&self, message: &str) -> SignedManifest {
        SignedManifest {
            bytes: message.as_bytes().to_vec(),
            signature: self.sign(NAMESPACE, message.as_bytes()),
        }
    }

    /// `ssh-ed25519 AAAA...`, as `ssh-keygen` writes a public key without its comment.
    ///
    /// # Panics
    ///
    /// Never for a key this type made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn public_openssh(&self) -> String {
        self.private.public_key().to_openssh().expect("(test key): expected an OpenSSH line")
    }

    /// A line of an `allowed_signers` file that trusts this key for updates.
    #[must_use]
    pub fn allowed_signers_line(&self, principal: &str) -> String {
        format!("{principal} namespaces=\"{NAMESPACE}\" {}", self.public_openssh())
    }

    /// The signers that trust this key alone, as `chaveiro-sign`.
    ///
    /// # Panics
    ///
    /// Never for a key this type made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn trusted(&self) -> TrustedSigners {
        TrustedSigners::parse(&self.allowed_signers_line("chaveiro-sign"))
            .expect("(test signers): expected the line to parse")
    }

    /// The `SHA256:...` fingerprint of the public key.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.private.public_key().fingerprint(HashAlg::Sha256).to_string()
    }
}

/// A file of `tests/fixtures`: the manifest, signature, assets and signers that the
/// repository's own `sign-release.sh` made with throwaway keys.
///
/// # Panics
///
/// When the file is missing.
#[cfg(test)]
#[must_use]
#[allow(clippy::expect_used)]
pub fn fixture_text(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("(fixture {}): expected it to exist | received: {error}", path.display())
    })
}

/// The hexadecimal SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// One asset line of a test manifest: the target, the kind (`tar.gz`, `zip`, `msi`,
/// `app.tar.gz`), the SHA-256 and the size it states.
pub struct AssetSpec {
    /// The target triple.
    pub target: &'static str,
    /// The kind name.
    pub kind: &'static str,
    /// The stated SHA-256.
    pub sha256: String,
    /// The stated size.
    pub size: u64,
}

impl AssetSpec {
    /// An asset that states the hash and size of `bytes`.
    #[must_use]
    pub fn of(target: &'static str, kind: &'static str, bytes: &[u8]) -> Self {
        Self { target, kind, sha256: sha256_hex(bytes), size: bytes.len() as u64 }
    }
}

/// The `expires` of the manifests the tests make unless one says otherwise: long after any
/// time a test uses, so only a test about expiry meets it.
pub const FAR_FUTURE_EXPIRES: &str = "2099-12-31T00:00:00Z";

/// The text of a schema 1 manifest, as the generator writes it, valid until
/// [`FAR_FUTURE_EXPIRES`].
#[must_use]
pub fn manifest_json(
    version: &str,
    channel: &str,
    published_at: &str,
    assets: &[AssetSpec],
) -> String {
    manifest_json_expiring(version, channel, published_at, Some(FAR_FUTURE_EXPIRES), assets)
}

/// The same with the `expires` a test chooses; `None` leaves the field out, as a manifest
/// that predates it would.
#[must_use]
pub fn manifest_json_expiring(
    version: &str,
    channel: &str,
    published_at: &str,
    expires: Option<&str>,
    assets: &[AssetSpec],
) -> String {
    let mut targets: BTreeMap<&str, Vec<serde_json::Value>> = BTreeMap::new();
    for asset in assets {
        let extension = if asset.kind == "app.tar.gz" { "tar.gz" } else { asset.kind };
        targets.entry(asset.target).or_default().push(serde_json::json!({
            "kind": asset.kind,
            "url": format!(
                "https://github.com/chaveiro-rs/chaveiro/releases/download/v{version}/chaveiro-{version}-{}.{extension}",
                asset.target
            ),
            "sha256": asset.sha256,
            "size": asset.size,
        }));
    }
    let mut manifest = serde_json::json!({
        "schema": 1,
        "version": version,
        "channel": channel,
        "published_at": published_at,
        "targets": targets,
    });
    if let (Some(expires), Some(object)) = (expires, manifest.as_object_mut()) {
        object.insert("expires".to_owned(), serde_json::json!(expires));
    }
    serde_json::to_string_pretty(&manifest).unwrap_or_default() + "\n"
}

/// The same as [`manifest_json`], for a release that only installs over `minimum_installed`
/// or a later version.
#[must_use]
pub fn manifest_json_requiring(
    version: &str,
    channel: &str,
    published_at: &str,
    minimum_installed: &str,
    assets: &[AssetSpec],
) -> String {
    let text = manifest_json(version, channel, published_at, assets);
    let mut manifest: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    if let Some(object) = manifest.as_object_mut() {
        object.insert("minimum_installed".to_owned(), serde_json::json!(minimum_installed));
    }
    serde_json::to_string_pretty(&manifest).unwrap_or_default() + "\n"
}

/// A manifest of `version` on `channel` with one Linux archive, published on 2026-02-01.
#[must_use]
pub fn manifest_text(version: &str, channel: &str) -> String {
    manifest_json(
        version,
        channel,
        "2026-02-01T12:00:00Z",
        &[AssetSpec {
            target: "x86_64-unknown-linux-gnu",
            kind: "tar.gz",
            sha256: "a".repeat(64),
            size: 32,
        }],
    )
}

/// A manifest that lists the Linux archive twice.
#[must_use]
pub fn manifest_with_asset_twice() -> String {
    let asset = || AssetSpec {
        target: "x86_64-unknown-linux-gnu",
        kind: "tar.gz",
        sha256: "a".repeat(64),
        size: 32,
    };
    manifest_json("0.2.0", "stable", "2026-02-01T12:00:00Z", &[asset(), asset()])
}

/// The URL of a feed file under `base`.
#[must_use]
pub fn feed_url(base: &str, file: &str) -> String {
    format!("{base}/{file}")
}

/// A source that answers from a table and records every URL asked for. A URL the table does
/// not have is a 404, as a channel with no release is.
pub struct ScriptedFeed {
    answers: Mutex<BTreeMap<String, Result<Vec<u8>, SourceError>>>,
    asked: Mutex<Vec<String>>,
}

impl ScriptedFeed {
    /// A feed that has nothing.
    #[must_use]
    pub fn empty() -> Self {
        Self { answers: Mutex::new(BTreeMap::new()), asked: Mutex::new(Vec::new()) }
    }

    /// Serves `bytes` at `url`.
    #[must_use]
    pub fn serving(self, url: &str, bytes: &[u8]) -> Self {
        self.lock_answers().insert(url.to_owned(), Ok(bytes.to_vec()));
        self
    }

    /// Serves a signed manifest as `<base>/<channel>.json` and `.json.sig`.
    #[must_use]
    pub fn serving_channel(self, base: &str, channel: &str, signed: &SignedManifest) -> Self {
        self.serving(&feed_url(base, &format!("{channel}.json")), &signed.bytes)
            .serving(&feed_url(base, &format!("{channel}.json.sig")), signed.signature.as_bytes())
    }

    /// Fails `url` with `error`.
    #[must_use]
    pub fn failing(self, url: &str, error: SourceError) -> Self {
        self.lock_answers().insert(url.to_owned(), Err(error));
        self
    }

    /// Every URL asked for, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.lock_asked().clone()
    }

    #[allow(clippy::expect_used)]
    fn lock_answers(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<String, Result<Vec<u8>, SourceError>>> {
        self.answers.lock().expect("(ScriptedFeed): expected an unpoisoned table")
    }

    #[allow(clippy::expect_used)]
    fn lock_asked(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.asked.lock().expect("(ScriptedFeed): expected an unpoisoned log")
    }

    fn answer(&self, url: &str, limit: u64) -> Result<Vec<u8>, SourceError> {
        self.lock_asked().push(url.to_owned());
        match self.lock_answers().get(url) {
            None => Err(SourceError::Status { url: url.to_owned(), status: 404 }),
            Some(Err(error)) => Err(error.clone()),
            Some(Ok(bytes)) if bytes.len() as u64 > limit => {
                Err(SourceError::TooLarge { url: url.to_owned(), limit })
            }
            Some(Ok(bytes)) => Ok(bytes.clone()),
        }
    }
}

impl UpdateSource for ScriptedFeed {
    fn fetch(&self, url: &str, limit: usize) -> Result<Vec<u8>, SourceError> {
        self.answer(url, limit as u64)
    }

    fn download(&self, url: &str, limit: u64, sink: &mut dyn Write) -> Result<u64, SourceError> {
        let bytes = self.answer(url, limit)?;
        sink.write_all(&bytes).map_err(|error| SourceError::Sink {
            url: url.to_owned(),
            detail: error.to_string(),
        })?;
        Ok(bytes.len() as u64)
    }
}

/// What a [`ScriptedAgent`] does when asked, and what it was asked.
struct AgentScript {
    state: AgentState,
    state_after_start: AgentState,
    stop_leaves_it_running: bool,
    stop_error: Option<String>,
    start_error: Option<String>,
    approved_install: Option<UpdateInstall>,
    stops_made: u32,
    later_stop_error: Option<String>,
    cannot_start: Option<String>,
    configuration: ConfigurationCheck,
    state_after_check: Option<AgentState>,
    file: Result<Option<PathBuf>, String>,
    file_after_start: Option<PathBuf>,
    calls: Vec<String>,
}

/// An agent that does what a test scripted and keeps the calls made on it, in order, as
/// `state`, `stop`, `start` and `check <program>`, the last two with the `--config <file>`
/// they were given. It stands in for the real one, which no test touches.
#[derive(Clone)]
pub struct ScriptedAgent {
    script: Arc<Mutex<AgentScript>>,
}

impl ScriptedAgent {
    fn with_state(state: AgentState) -> Self {
        Self {
            script: Arc::new(Mutex::new(AgentScript {
                state,
                state_after_start: AgentState::Running { unlocked_keys: 0, unlocked_vaults: 0 },
                stop_leaves_it_running: false,
                stop_error: None,
                start_error: None,
                approved_install: None,
                stops_made: 0,
                later_stop_error: None,
                cannot_start: None,
                configuration: ConfigurationCheck::Loads,
                state_after_check: None,
                file: Ok(None),
                file_after_start: None,
                calls: Vec::new(),
            })),
        }
    }

    /// An agent that answers with `state`.
    #[must_use]
    pub fn running(state: AgentState) -> Self {
        Self::with_state(state)
    }

    /// No agent.
    #[must_use]
    pub fn not_running() -> Self {
        Self::with_state(AgentState::NotRunning)
    }

    /// After a start it answers with `state` instead of "locked".
    #[must_use]
    pub fn starting_as(self, state: AgentState) -> Self {
        self.edit(|script| script.state_after_start = state);
        self
    }

    /// A stop that succeeds and leaves the agent where it was.
    #[must_use]
    pub fn stop_leaves_it_running(self) -> Self {
        self.edit(|script| script.stop_leaves_it_running = true);
        self
    }

    /// A stop that fails with `reason`.
    #[must_use]
    pub fn stop_fails(self, reason: &str) -> Self {
        self.edit(|script| script.stop_error = Some(reason.to_owned()));
        self
    }

    /// The first stop works and every later one fails with `reason`.
    pub fn fail_stops_after_the_first(&self, reason: &str) {
        self.edit(|script| script.later_stop_error = Some(reason.to_owned()));
    }

    /// The agent starts by itself, as a service manager starts one that was killed, without
    /// a call of the update to start it.
    pub fn comes_back_by_itself(&self) {
        self.edit(|script| script.state = script.state_after_start);
    }

    /// An agent whose `[update] install` in effect is `install`.
    #[must_use]
    pub fn approving(self, install: UpdateInstall) -> Self {
        self.edit(|script| script.approved_install = Some(install));
        self
    }

    /// An agent this process may not start again, for `reason`.
    #[must_use]
    pub fn cannot_start(self, reason: &str) -> Self {
        self.edit(|script| script.cannot_start = Some(reason.to_owned()));
        self
    }

    /// The new agent answers `answer` when it is asked about the configuration, and not that
    /// it loads it.
    #[must_use]
    pub fn checking_as(self, answer: ConfigurationCheck) -> Self {
        self.edit(|script| script.configuration = answer);
        self
    }

    /// An agent that runs with the configuration `file`, and not with the default one.
    #[must_use]
    pub fn with_file(self, file: &str) -> Self {
        self.edit(|script| script.file = Ok(Some(file.into())));
        self
    }

    /// Whatever file it is started with, it runs with `file` after that, as a service whose
    /// environment names another one does.
    #[must_use]
    pub fn starting_with_file(self, file: &str) -> Self {
        self.edit(|script| script.file_after_start = Some(file.into()));
        self
    }

    /// An agent whose file cannot be named to another one, for `reason`.
    #[must_use]
    pub fn with_unnameable_file(self, reason: &str) -> Self {
        self.edit(|script| script.file = Err(reason.to_owned()));
        self
    }

    /// The user unlocks this agent, which then is in `state`, while the new one is asked about
    /// the configuration.
    #[must_use]
    pub fn unlocked_during_the_check(self, state: AgentState) -> Self {
        self.edit(|script| script.state_after_check = Some(state));
        self
    }

    /// A start that fails with `reason`.
    #[must_use]
    pub fn start_fails(self, reason: &str) -> Self {
        self.edit(|script| script.start_error = Some(reason.to_owned()));
        self
    }

    /// The calls made so far, oldest first.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.edit(|script| script.calls.clone())
    }

    #[allow(clippy::expect_used)]
    fn edit<T>(&self, change: impl FnOnce(&mut AgentScript) -> T) -> T {
        change(&mut self.script.lock().expect("(ScriptedAgent): expected an unpoisoned script"))
    }
}

/// `call`, with the `--config` it was given.
fn with_option(call: &str, configuration: Option<&Path>) -> String {
    match configuration {
        Some(file) => format!("{call} --config {}", file.display()),
        None => call.to_owned(),
    }
}

impl AgentControl for ScriptedAgent {
    fn state(&self) -> AgentState {
        self.edit(|script| {
            script.calls.push("state".to_owned());
            script.state
        })
    }

    fn stop(&self) -> Result<(), String> {
        self.edit(|script| {
            script.calls.push("stop".to_owned());
            script.stops_made += 1;
            if let Some(reason) = &script.stop_error {
                return Err(reason.clone());
            }
            if script.stops_made > 1
                && let Some(reason) = &script.later_stop_error
            {
                return Err(reason.clone());
            }
            if !script.stop_leaves_it_running {
                script.state = AgentState::NotRunning;
            }
            Ok(())
        })
    }

    fn approved_install(&self) -> Option<UpdateInstall> {
        self.edit(|script| script.approved_install)
    }

    fn can_start(&self) -> Result<(), String> {
        self.edit(|script| {
            script.calls.push("can_start".to_owned());
            script.cannot_start.clone().map_or(Ok(()), Err)
        })
    }

    fn configuration(&self) -> Result<Option<PathBuf>, String> {
        self.edit(|script| script.file.clone())
    }

    fn check_configuration(
        &self,
        agent_program: &Path,
        configuration: Option<&Path>,
    ) -> ConfigurationCheck {
        self.edit(|script| {
            let call = with_option(&format!("check {}", agent_program.display()), configuration);
            script.calls.push(call);
            if let Some(state) = script.state_after_check {
                script.state = state;
            }
            script.configuration.clone()
        })
    }

    fn start(&self, configuration: Option<&Path>) -> Result<(), String> {
        self.edit(|script| {
            script.calls.push(with_option("start", configuration));
            if let Some(reason) = &script.start_error {
                return Err(reason.clone());
            }
            script.state = script.state_after_start;
            if let Some(file) = &script.file_after_start {
                script.file = Ok(Some(file.clone()));
            }
            Ok(())
        })
    }
}

/// An installer that replaces nothing: it records what it was asked to install, and what the
/// agent was doing at that moment when it watches one.
pub struct RecordingInstaller {
    installed: Mutex<Vec<String>>,
    seen: Mutex<Vec<AgentState>>,
    error: Option<String>,
    refuses: Option<String>,
    watched: Option<ScriptedAgent>,
    breaks_the_install: bool,
    unpacks_an_agent: bool,
    restart_required: bool,
    brings_back: Option<ScriptedAgent>,
    swap: Option<Vec<u8>>,
    bytes_given: Mutex<Vec<Option<Vec<u8>>>>,
}

impl RecordingInstaller {
    /// One whose installs succeed.
    #[must_use]
    pub fn working() -> Self {
        Self {
            installed: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
            error: None,
            refuses: None,
            watched: None,
            breaks_the_install: false,
            unpacks_an_agent: false,
            restart_required: false,
            brings_back: None,
            swap: None,
            bytes_given: Mutex::new(Vec::new()),
        }
    }

    /// One whose installs fail with `reason`.
    #[must_use]
    pub fn failing(reason: &str) -> Self {
        Self { error: Some(reason.to_owned()), ..Self::working() }
    }

    /// One whose installs fail with `reason` and leave the install neither old nor new.
    #[must_use]
    pub fn breaking(reason: &str) -> Self {
        Self { error: Some(reason.to_owned()), breaks_the_install: true, ..Self::working() }
    }

    /// One whose package has an agent that can run before the install, at
    /// `/unpacked/chaveiro-agent`, where there is none.
    #[must_use]
    pub fn unpacking_an_agent(self) -> Self {
        Self { unpacks_an_agent: true, ..self }
    }

    /// One that, while it installs, has `agent` start by itself, as systemd does for an
    /// agent that was killed.
    #[must_use]
    pub fn bringing_the_agent_back(self, agent: &ScriptedAgent) -> Self {
        Self { brings_back: Some(agent.clone()), ..self }
    }

    /// One whose installs work and ask for the machine to be restarted, as Windows Installer
    /// does with exit code 3010.
    #[must_use]
    pub fn requiring_a_restart(self) -> Self {
        Self { restart_required: true, ..self }
    }

    /// One that supports no package kind, for `reason`.
    #[must_use]
    pub fn refusing_every_kind(self, reason: &str) -> Self {
        Self { refuses: Some(reason.to_owned()), ..self }
    }

    /// One that looks at `agent` each time it installs.
    #[must_use]
    pub fn watching(self, agent: &ScriptedAgent) -> Self {
        Self { watched: Some(agent.clone()), ..self }
    }

    /// One that, as it is asked to install, puts `other` in the place of the staged file (as
    /// a program of the user's could between the check and the install), then records the
    /// bytes it was given.
    #[must_use]
    pub fn swapping_the_download_for(self, other: &[u8]) -> Self {
        Self { swap: Some(other.to_vec()), ..self }
    }

    /// The archive bytes each install was given, `None` for one that was given no bytes.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn archives_given(&self) -> Vec<Option<Vec<u8>>> {
        self.bytes_given.lock().expect("(RecordingInstaller): expected an unpoisoned log").clone()
    }

    /// `<version> over <program>` for each install made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn installed(&self) -> Vec<String> {
        self.installed.lock().expect("(RecordingInstaller): expected an unpoisoned log").clone()
    }

    /// What the watched agent was doing at each install.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn agent_states_seen(&self) -> Vec<AgentState> {
        self.seen.lock().expect("(RecordingInstaller): expected an unpoisoned log").clone()
    }
}

impl Installer for RecordingInstaller {
    fn supports(&self, _kind: AssetKind) -> Result<(), String> {
        self.refuses.clone().map_or(Ok(()), Err)
    }

    fn prepare<'a>(
        &'a self,
        verified: &'a Verified,
        executable: &'a Path,
    ) -> Result<Box<dyn ReadyPackage + 'a>, InstallFailure> {
        Ok(Box::new(RecordedPackage { installer: self, verified, executable }))
    }
}

/// What a [`RecordingInstaller`] made ready.
struct RecordedPackage<'a> {
    installer: &'a RecordingInstaller,
    verified: &'a Verified,
    executable: &'a Path,
}

impl ReadyPackage for RecordedPackage<'_> {
    fn agent_program(&self) -> Option<PathBuf> {
        self.installer.unpacks_an_agent.then(|| PathBuf::from("/unpacked/chaveiro-agent"))
    }

    fn install(self: Box<Self>) -> Result<InstallDone, InstallFailure> {
        self.installer.record_install(self.verified, self.executable)
    }
}

impl RecordingInstaller {
    #[allow(clippy::expect_used)]
    fn record_install(
        &self,
        verified: &Verified,
        executable: &Path,
    ) -> Result<InstallDone, InstallFailure> {
        let staged = verified.staged();
        if let Some(agent) = &self.brings_back {
            agent.comes_back_by_itself();
        }
        if let Some(other) = &self.swap {
            let aside = staged.path.with_extension("swapped");
            std::fs::write(&aside, other)
                .and_then(|()| std::fs::rename(&aside, &staged.path))
                .map_err(|error| format!("(RecordingInstaller): the swap failed: {error}"))?;
        }
        self.bytes_given
            .lock()
            .expect("(RecordingInstaller): expected an unpoisoned log")
            .push(verified.bytes().map(<[u8]>::to_vec));
        if let Some(agent) = &self.watched {
            self.seen
                .lock()
                .expect("(RecordingInstaller): expected an unpoisoned log")
                .push(agent.state());
        }
        if let Some(reason) = &self.error {
            return Err(if self.breaks_the_install {
                InstallFailure::broken(reason.clone())
            } else {
                InstallFailure::intact(reason.clone())
            });
        }
        self.installed
            .lock()
            .expect("(RecordingInstaller): expected an unpoisoned log")
            .push(format!("{} over {}", staged.version, executable.display()));
        Ok(InstallDone { restart_required: self.restart_required })
    }
}

/// A person who answers every question the same way, and keeps the questions.
pub struct FixedAnswer {
    answer: Result<bool, String>,
    asked: Mutex<Vec<Question>>,
}

impl FixedAnswer {
    /// Says yes.
    #[must_use]
    pub fn yes() -> Self {
        Self { answer: Ok(true), asked: Mutex::new(Vec::new()) }
    }

    /// Says no.
    #[must_use]
    pub fn no() -> Self {
        Self { answer: Ok(false), asked: Mutex::new(Vec::new()) }
    }

    /// Is not there: the question fails with `reason`.
    #[must_use]
    pub fn cannot_ask(reason: &str) -> Self {
        Self { answer: Err(reason.to_owned()), asked: Mutex::new(Vec::new()) }
    }

    /// The questions asked so far.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn asked(&self) -> Vec<Question> {
        self.asked.lock().expect("(FixedAnswer): expected an unpoisoned log").clone()
    }
}

impl Confirm for FixedAnswer {
    #[allow(clippy::expect_used)]
    fn confirm(&self, question: &Question) -> Result<bool, String> {
        self.asked
            .lock()
            .expect("(FixedAnswer): expected an unpoisoned log")
            .push(question.clone());
        self.answer.clone()
    }
}

/// A state directory in the system's temporary directory, removed when dropped.
pub struct TempState {
    path: PathBuf,
}

impl TempState {
    /// A new, empty directory. `name` says which test it is for.
    ///
    /// # Panics
    ///
    /// When the directory cannot be made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "chaveiro-update-test-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("(TempState): expected the directory to be made");
        Self { path }
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The updater's store in it.
    #[must_use]
    pub fn store(&self) -> UpdateStore {
        UpdateStore::new(&self.path)
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scripted_feed_answers_and_records() {
        let feed = ScriptedFeed::empty().serving("https://feed/a", b"abc").failing(
            "https://feed/b",
            SourceError::Status { url: "https://feed/b".into(), status: 500 },
        );
        assert_eq!(feed.fetch("https://feed/a", 3).unwrap(), b"abc");
        assert!(matches!(feed.fetch("https://feed/a", 2), Err(SourceError::TooLarge { .. })));
        assert!(matches!(
            feed.fetch("https://feed/b", 9),
            Err(SourceError::Status { status: 500, .. })
        ));
        assert!(feed.fetch("https://feed/missing", 9).unwrap_err().is_not_found());
        let mut sink = Vec::new();
        assert_eq!(feed.download("https://feed/a", 10, &mut sink).unwrap(), 3);
        assert_eq!(sink, b"abc");
        assert_eq!(
            feed.requests(),
            [
                "https://feed/a",
                "https://feed/a",
                "https://feed/b",
                "https://feed/missing",
                "https://feed/a"
            ]
        );
    }

    #[test]
    fn a_temporary_state_removes_itself() {
        let path = {
            let temp = TempState::new("fake-drop");
            std::fs::write(temp.path().join("x"), b"x").unwrap();
            temp.path().to_path_buf()
        };
        assert!(
            !path.exists(),
            "(TempState): expected {} removed | received: it exists",
            path.display()
        );
    }

    #[test]
    fn test_keys_differ_by_seed_and_sign_what_openssh_verifies() {
        assert_ne!(TestKey::from_seed(1).public_openssh(), TestKey::from_seed(2).public_openssh());
        let key = TestKey::from_seed(3);
        assert!(key.sign(NAMESPACE, b"x").starts_with("-----BEGIN SSH SIGNATURE-----"));
        assert!(key.fingerprint().starts_with("SHA256:"));
    }

    #[test]
    fn the_manifest_builder_states_the_hash_and_size_of_the_asset() {
        let text = manifest_json(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            &[AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"abc")],
        );
        assert!(text.contains(&sha256_hex(b"abc")), "{text}");
        assert!(text.contains("\"size\": 3"), "{text}");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

/// An install of the Homebrew cask, as brew leaves it: the app in an applications directory
/// and, in the Caskroom, a staged name that leads to it. Made under `root`, which a test owns.
#[derive(Debug, Clone)]
pub struct BrewCaskInstall {
    /// The Caskroom brew would have made; the cask's staged app is under `chaveiro/0.1.0`.
    pub caskroom: PathBuf,
    /// The app, `Chaveiro.app`.
    pub app: PathBuf,
    /// The program in the app that a `chaveiro` command runs.
    pub executable: PathBuf,
}

impl BrewCaskInstall {
    /// The app with its program, and with `receipt` as its install receipt when it is given
    /// (the app of the disk image carries one), and the Caskroom's link to it.
    ///
    /// # Panics
    ///
    /// When a file or link cannot be made.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn in_directory(root: &Path, receipt: Option<&str>) -> Self {
        let app = root.join("Applications").join("Chaveiro.app");
        let programs = app.join("Contents").join("MacOS");
        let resources = app.join("Contents").join("Resources");
        std::fs::create_dir_all(&programs).expect("(BrewCaskInstall): expected the app's programs");
        std::fs::create_dir_all(&resources).expect("(BrewCaskInstall): expected the resources");
        let executable = programs.join("chaveiro");
        std::fs::write(&executable, b"program").expect("(BrewCaskInstall): expected a program");
        if let Some(receipt) = receipt {
            std::fs::write(resources.join("install-receipt.json"), receipt)
                .expect("(BrewCaskInstall): expected the receipt");
        }
        let caskroom = root.join("Caskroom");
        let staged = caskroom.join("chaveiro").join("0.1.0");
        std::fs::create_dir_all(&staged).expect("(BrewCaskInstall): expected the staged directory");
        link_directory(&app, &staged.join("Chaveiro.app"));
        Self { caskroom, app, executable }
    }
}

#[cfg(unix)]
#[allow(clippy::expect_used)]
fn link_directory(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("(BrewCaskInstall): expected a link");
}

/// A junction, which Windows makes without a privilege; paths are compared by their real
/// location, so a junction and its target are the same app.
#[cfg(windows)]
#[allow(clippy::expect_used)]
fn link_directory(target: &Path, link: &Path) {
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .expect("(BrewCaskInstall): expected cmd to start");
    assert!(made.status.success(), "(mklink /J): expected a junction | received: {made:?}");
}
