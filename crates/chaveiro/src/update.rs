// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro update check` and `chaveiro update stage`: looking for a newer release and
//! downloading it, without an agent.
//!
//! This is the only program that downloads. The agent holds unlocked keys and has no
//! network code for updates: it runs `chaveiro update check` once a day and shows what that
//! left on disk. Everything that crosses the network is checked in `chaveiro-update` against
//! the signed manifest before it is believed.

use std::path::Path;
use std::time::SystemTime;

use chaveiro_core::config::{Config, UpdateConfig};
use chaveiro_i18n::tr;
use chaveiro_platform::paths::Paths;
use chaveiro_update::check::{CheckOutcome, Updater};
use chaveiro_update::managed::{BREW_UPGRADE, homebrew_refusal};
use chaveiro_update::manifest::{AssetKind, Manifest};
use chaveiro_update::receipt::{read_receipt, receipt_path};
use chaveiro_update::signers::TrustedSigners;
use chaveiro_update::source::UpdateSource;
use chaveiro_update::stage::{Staged, stage_asset};
use chaveiro_update::store::{UpdateLock, UpdateStore};
use chaveiro_update::version::Version;
use serde_json::json;

use crate::cli::UpdateAction;

/// What a run needs from the outside: where things are, who may sign, and where bytes come
/// from. The tests give it a named fake source and a temporary directory.
pub struct UpdateRun<'a> {
    /// The `[update]` table.
    pub settings: UpdateConfig,
    /// The configuration file, which the "check is off" text names.
    pub config_file: &'a Path,
    /// The agent's state directory, where the updater keeps its files.
    pub state_dir: &'a Path,
    /// The running `chaveiro`, which tells where the install receipt is.
    pub executable: &'a Path,
    /// The keys an update may be signed by.
    pub signers: &'a TrustedSigners,
    /// Where the feed and the assets are fetched from.
    pub source: &'a dyn UpdateSource,
    /// The version of this program.
    pub installed: &'a str,
    /// The target triple of this program.
    pub target: &'a str,
    /// The time of the run.
    pub now: SystemTime,
    /// The Caskroom directories of Homebrew to look in ([`chaveiro_update::managed`]).
    pub caskrooms: &'a [std::path::PathBuf],
}

/// The `[update]` table of the configuration file at `config_file`; the defaults when there
/// is no file.
///
/// # Errors
///
/// The file cannot be read, or is not a valid configuration.
pub fn load_settings(config_file: &Path) -> Result<UpdateConfig, String> {
    let text = match std::fs::read_to_string(config_file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(format!(
                "({}): expected a readable configuration file | received: {error}",
                config_file.display()
            ));
        }
    };
    text.parse::<Config>().map(|config| config.update).map_err(|errors| {
        format!("({}): expected a valid configuration | received:\n{errors}", config_file.display())
    })
}

/// Carries out `chaveiro update <action>` with the real feed, the keys built into this
/// program and the state directory of `paths`; returns the text to print.
///
/// # Errors
///
/// A message naming what failed.
pub fn execute(action: UpdateAction, json: bool, paths: &Paths) -> Result<String, String> {
    if let UpdateAction::Apply { yes } = action {
        return crate::update_apply::execute(yes, json, paths);
    }
    let config_file = paths.config_file();
    let settings = settings_for(action, || load_settings(&config_file))?;
    let executable = crate::autostart::running_executable()
        .map_err(|error| format!("(current executable): expected its path | received: {error}"))?;
    let signers = TrustedSigners::embedded();
    let caskrooms = chaveiro_update::managed::caskrooms(&|name| std::env::var_os(name));
    let source = chaveiro_update::http::UreqSource::new();
    run(
        action,
        json,
        &UpdateRun {
            settings,
            config_file: &config_file,
            state_dir: &paths.state_dir,
            executable: &executable,
            signers: &signers,
            source: &source,
            installed: chaveiro_update::INSTALLED_VERSION,
            target: chaveiro_update::TARGET,
            now: SystemTime::now(),
            caskrooms: &caskrooms,
        },
    )
}

/// The `[update]` settings a run uses.
///
/// `chaveiro update check --channel <channel>` is how the agent asks for its daily check: the
/// agent has its own idea of the file (`--config`) and of which of its settings were
/// approved, and a child that read the default file instead could look in another channel
/// or find the check off. So the flag stands for the whole table, with the check on and the
/// channel as given, and `load` is not called.
///
/// # Errors
///
/// What `load` says, when it is called.
pub fn settings_for(
    action: UpdateAction,
    load: impl FnOnce() -> Result<UpdateConfig, String>,
) -> Result<UpdateConfig, String> {
    match action {
        UpdateAction::Check { channel: Some(channel) } => {
            Ok(UpdateConfig { check: true, channel, ..UpdateConfig::default() })
        }
        UpdateAction::Check { channel: None }
        | UpdateAction::Stage
        | UpdateAction::Apply { .. } => load(),
    }
}

/// Carries out `chaveiro update <action>` against `context`.
///
/// # Errors
///
/// A message naming what failed: a feed that cannot be read, a manifest that does not
/// verify or is older than one seen, a download that does not match, an install with no
/// receipt.
pub fn run(action: UpdateAction, json: bool, context: &UpdateRun<'_>) -> Result<String, String> {
    if !context.settings.check {
        return Ok(disabled(json, context));
    }
    let installed: Version = context.installed.parse()?;
    // Looked at before any request: an install this program does not own is not updated, and
    // asking the feed would only suggest otherwise.
    let receipt = match action {
        UpdateAction::Check { .. } => None,
        UpdateAction::Stage => {
            let path = receipt_path(context.executable);
            match read_receipt(&path, context.target).map_err(|error| error.to_string())? {
                Some(receipt) => {
                    // The cask's app carries the receipt too, and brew owns it: nothing
                    // is staged for it.
                    if let Some(refusal) =
                        homebrew_refusal("update stage", context.executable, context.caskrooms)
                    {
                        return Err(refusal);
                    }
                    // `update apply` would refuse the download, so it is not made.
                    if receipt.kind == AssetKind::Zip {
                        return Err(zip_refusal());
                    }
                    Some(receipt)
                }
                None => return Err(missing_receipt(&path)),
            }
        }
        // Installing needs the agent and the terminal, which only `update_apply` has.
        UpdateAction::Apply { .. } => {
            return Err(
                "(update apply): expected it to run through update_apply | received: update::run"
                    .to_owned(),
            );
        }
    };
    let store = UpdateStore::new(context.state_dir);
    // Held until this function returns: another `chaveiro update` at the same time could
    // lower what was seen, or write the same download as this one.
    let _lock = take_lock(&store)?;
    let updater =
        Updater::new(context.settings, installed.clone(), context.signers, context.source, &store);
    let outcome = updater.check(context.now).map_err(|error| error.to_string())?;
    let available = match outcome {
        // Settled above, but the updater decides from the same setting.
        CheckOutcome::Disabled => return Ok(disabled(json, context)),
        CheckOutcome::UpToDate { latest, expiry } => {
            let channel = context.settings.channel.as_str();
            let mut fields =
                vec![("latest", json!(latest.to_string())), ("expires", json!(expiry.text))];
            if expiry.soon {
                fields.push(("expires_soon", json!(true)));
            }
            return Ok(render(json, "up-to-date", context, fields, || {
                let text = tr!(
                    "chaveiro {installed} is up to date. The newest release on the {channel} channel is {latest}.\n",
                    installed = installed,
                    channel = channel,
                    latest = latest,
                );
                text + &expiry_warning(expiry.soon, &expiry.text)
            }));
        }
        // A beta install also looks at stable; either way the answer names the channel the
        // install follows.
        CheckOutcome::NoRelease { .. } => {
            let channel = context.settings.channel.as_str();
            return Ok(render(json, "no-release", context, Vec::new(), || {
                tr!(
                    "No release is published on the {channel} channel yet; chaveiro {installed} is the newest there is.\n",
                    channel = channel,
                    installed = installed,
                )
            }));
        }
        CheckOutcome::Available(available) => available,
    };
    let version = available.manifest.version.to_string();
    let mut fields = vec![
        ("latest", json!(version)),
        ("published_at", json!(available.manifest.published_at_text)),
        ("expires", json!(available.expiry.text)),
        ("signer", json!(available.signer)),
    ];
    if available.expiry.soon {
        fields.push(("expires_soon", json!(true)));
    }
    let warning = expiry_warning(available.expiry.soon, &available.expiry.text);
    // A release that does not update from this install says which one to install first: the
    // feed holds only the newest release of a channel, so the step is named, not served.
    let first = available.manifest.install_first(&installed).cloned();
    if let Some(first) = &first {
        fields.push(("install_first", json!(first.to_string())));
        fields.push(("install_first_url", json!(Manifest::release_page(first))));
    }
    let Some(receipt) = receipt else {
        let route = UpdateRoute::of(context.executable, context.target, context.caskrooms);
        fields.push(("route", json!(route.as_str())));
        return Ok(render(json, "available", context, fields, || {
            let text = tr!(
                "chaveiro {latest} is available; {installed} is installed.\nPublished {published}, signed by {signer}.\n",
                latest = version,
                installed = installed,
                published = available.manifest.published_at_text,
                signer = available.signer,
            );
            let next = match &first {
                Some(first) => tr!(
                    "It cannot be installed over {installed}: install {first} first, from {page}, then update from there.\n",
                    installed = installed,
                    first = first,
                    page = Manifest::release_page(first),
                ),
                None => route.next_step(&Manifest::release_page(&available.manifest.version)),
            };
            text + &next + &warning
        }));
    };
    if let Some(first) = first {
        return Err(format!(
            "(update stage): expected chaveiro {first} or newer to update to {version} | \
             received: {installed}; install {first} first, from {page}, then run `chaveiro \
             update stage` again",
            page = Manifest::release_page(&first),
        ));
    }
    let staged = stage_asset(
        context.source,
        context.signers,
        &store,
        &available.signed,
        context.target,
        receipt.kind,
        &installed,
    )
    .map_err(|error| error.to_string())?;
    fields.push(("kind", json!(staged.kind.as_str())));
    fields.push(("path", json!(staged.path.display().to_string())));
    fields.push(("size", json!(staged.size)));
    fields.push(("sha256", json!(staged.sha256)));
    Ok(render(json, "staged", context, fields, || staged_text(&staged) + &warning))
}

/// How an install gets a newer release, which depends on what put it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateRoute {
    /// `chaveiro update stage`, then `chaveiro update apply`.
    Stage,
    /// The unpacked Windows archive, which nothing replaces in place.
    Zip,
    /// The Homebrew cask, which brew upgrades.
    Homebrew,
    /// No receipt: a Linux package, a build from source or copied programs.
    AsInstalled,
}

impl UpdateRoute {
    /// The route of the install that `executable` belongs to.
    fn of(executable: &Path, target: &str, caskrooms: &[std::path::PathBuf]) -> Self {
        if homebrew_refusal("update stage", executable, caskrooms).is_some() {
            return Self::Homebrew;
        }
        match read_receipt(&receipt_path(executable), target) {
            Ok(Some(receipt)) if receipt.kind == AssetKind::Zip => Self::Zip,
            Ok(None) => Self::AsInstalled,
            // A damaged receipt fails no check for a release; `update stage` reports it.
            Ok(Some(_)) | Err(_) => Self::Stage,
        }
    }

    /// The name `--json` gives it.
    fn as_str(self) -> &'static str {
        match self {
            Self::Stage => "stage",
            Self::Zip => "zip",
            Self::Homebrew => "homebrew",
            Self::AsInstalled => "as-installed",
        }
    }

    /// What the user does next to get the release whose page is `page`.
    fn next_step(self, page: &str) -> String {
        match self {
            Self::Stage => tr!(
                "Run `chaveiro update stage` to download it and check it against the signed manifest.\n"
            )
            .to_owned(),
            Self::Zip => tr!(
                "This install came from the zip, which is not replaced in place. Install the MSI or unpack the new zip, from {page}\n",
                page = page,
            ),
            Self::Homebrew => tr!(
                "This install belongs to Homebrew: run `{command}`.\n",
                command = BREW_UPGRADE,
            ),
            Self::AsInstalled => tr!(
                "Update it the way it was installed: with the package manager, with the new package from {page} or with a build from source.\n",
                page = page,
            ),
        }
    }
}

/// The refusal of `update stage` for an install from the Windows zip.
fn zip_refusal() -> String {
    "(update stage): expected an install that `chaveiro update apply` can replace | received: a \
     zip install, and Windows keeps running programs locked; install the MSI, or unpack the new \
     zip yourself (`chaveiro update check` names the page)"
        .to_owned()
}

/// The line that tells a person the feed is close to the end of its signature, or nothing.
/// The install cannot fix it: only the maintainer signing the feed again does, so the line
/// says what will happen and nothing the reader could do about it.
fn expiry_warning(soon: bool, expires_text: &str) -> String {
    if !soon {
        return String::new();
    }
    tr!(
        "Warning: the signed update feed is valid until {expires}. After that, no update is offered until the maintainer signs it again.\n",
        expires = expires_text,
    )
}

/// The lock of the update files, or the message saying another run holds it.
///
/// # Errors
///
/// Another `chaveiro update` is running, or the lock file cannot be used.
pub fn take_lock(store: &UpdateStore) -> Result<UpdateLock, String> {
    match store.try_lock().map_err(|error| error.to_string())? {
        Some(lock) => Ok(lock),
        None => Err(format!(
            "({}): expected no other `chaveiro update` to be running | received: one is; \
             run this again when it has finished",
            store.lock_file().display()
        )),
    }
}

/// The refusal for an install without a receipt: it was not made by one of our packages, so
/// it is not ours to modify.
pub(crate) fn missing_receipt(path: &Path) -> String {
    format!(
        "({}): expected an install receipt, which the packages of chaveiro carry | received: \
         none; this install was not made by one of them, so update it the way it was \
         installed (the package manager, or a build from source)",
        path.display()
    )
}

/// The answer when `[update] check = false`: no request was made.
fn disabled(json: bool, context: &UpdateRun<'_>) -> String {
    render(json, "disabled", context, Vec::new(), || {
        tr!(
            "Update checks are off ([update] check = false in {file}). Nothing was requested.\n",
            file = context.config_file.display(),
        )
    })
}

fn staged_text(staged: &Staged) -> String {
    tr!(
        "chaveiro {version} is downloaded and checked: {size} bytes, SHA-256 {sha256}.\nIt is in {path} and is not installed.\nRun `chaveiro update apply` to install it.\n",
        version = staged.version,
        size = staged.size,
        sha256 = staged.sha256,
        path = staged.path.display(),
    )
}

/// The answer: one JSON object with the `state` and the `fields`, or the `text` for a
/// person.
fn render(
    json: bool,
    state: &str,
    context: &UpdateRun<'_>,
    fields: Vec<(&str, serde_json::Value)>,
    text: impl FnOnce() -> String,
) -> String {
    if !json {
        return text();
    }
    let mut object = serde_json::Map::new();
    object.insert("state".into(), json!(state));
    object.insert("installed".into(), json!(context.installed));
    object.insert("channel".into(), json!(context.settings.channel.as_str()));
    for (name, value) in fields {
        object.insert(name.into(), value);
    }
    format!("{}\n", serde_json::Value::Object(object))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chaveiro_core::config::UpdateChannel;
    use chaveiro_update::fake::{
        AssetSpec, BrewCaskInstall, ScriptedFeed, TempState, TestKey, manifest_json,
        manifest_json_expiring, manifest_json_requiring,
    };
    use chaveiro_update::manifest::SignedManifest;
    use chaveiro_update::source::SourceError;

    const BASE: &str = chaveiro_update::check::FEED_BASE;
    const TARGET: &str = "x86_64-unknown-linux-gnu";
    const ARCHIVE: &[u8] = b"the archive of 0.2.0";

    fn url() -> String {
        format!(
            "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.2.0/chaveiro-0.2.0-{TARGET}.tar.gz"
        )
    }

    fn release(key: &TestKey) -> SignedManifest {
        key.sign_manifest(&manifest_json(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            &[AssetSpec::of(TARGET, "tar.gz", ARCHIVE)],
        ))
    }

    /// 0.2.0 whose signature runs out `seconds` after the time `Machine::run` reports.
    fn release_expiring(key: &TestKey, seconds: i64) -> (SignedManifest, String) {
        let at = SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(1_780_000_000_u64.saturating_add_signed(seconds));
        let stamp = chaveiro_core::timestamp::rfc3339_utc(at);
        let expires = format!("{}Z", stamp.split('.').next().unwrap());
        let signed = key.sign_manifest(&manifest_json_expiring(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            Some(&expires),
            &[AssetSpec::of(TARGET, "tar.gz", ARCHIVE)],
        ));
        (signed, expires)
    }

    /// A state directory and an install directory, with a receipt in the install when asked.
    struct Machine {
        state: TempState,
        install: TempState,
    }

    impl Machine {
        fn new(name: &str, receipt: Option<&str>) -> Self {
            let machine = Self {
                state: TempState::new(&format!("{name}-state")),
                install: TempState::new(&format!("{name}-install")),
            };
            if let Some(receipt) = receipt {
                std::fs::write(machine.install.path().join("install-receipt.json"), receipt)
                    .unwrap();
            }
            machine
        }

        fn run(
            &self,
            action: UpdateAction,
            json: bool,
            settings: UpdateConfig,
            key: &TestKey,
            source: &dyn UpdateSource,
        ) -> Result<String, String> {
            let executable = self.install.path().join("chaveiro");
            run(
                action,
                json,
                &UpdateRun {
                    settings,
                    config_file: Path::new("/home/ana/.config/chaveiro/config.toml"),
                    state_dir: self.state.path(),
                    executable: &executable,
                    signers: &key.trusted(),
                    source,
                    installed: "0.1.0",
                    target: TARGET,
                    now: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_780_000_000),
                    caskrooms: &[],
                },
            )
        }
    }

    const TAR_GZ_RECEIPT: &str =
        r#"{"schema":1,"kind":"tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#;

    #[test]
    fn check_reports_a_newer_release_and_downloads_nothing() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-check", Some(TAR_GZ_RECEIPT));
        let text = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap();
        assert!(
            text.starts_with("chaveiro 0.2.0 is available; 0.1.0 is installed.\nPublished 2026-02-01T12:00:00Z, signed by chaveiro-sign."),
            "(update check): expected the release named | received: {text}"
        );
        assert!(
            feed.requests().iter().all(|request| !request.ends_with(".tar.gz")),
            "{:?}",
            feed.requests()
        );
    }

    /// 0.2.0 that only installs over `minimum` or later; 0.1.0 is what the machines run.
    fn release_after(key: &TestKey, minimum: &str) -> SignedManifest {
        key.sign_manifest(&manifest_json_requiring(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            minimum,
            &[AssetSpec::of(TARGET, "tar.gz", ARCHIVE)],
        ))
    }

    #[test]
    fn check_says_which_release_to_install_first_and_stage_refuses_to_skip_it() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty()
            .serving_channel(BASE, "stable", &release_after(&key, "0.1.5"))
            .serving(&url(), ARCHIVE);
        let page = "https://github.com/chaveiro-rs/chaveiro/releases/tag/v0.1.5";

        let machine = Machine::new("cli-step-check", Some(TAR_GZ_RECEIPT));
        let text = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap();
        assert!(
            text.contains(&format!(
                "It cannot be installed over 0.1.0: install 0.1.5 first, from {page}, then update from there.\n"
            )) && !text.contains("Run `chaveiro update stage`"),
            "(update check on a release that needs 0.1.5): expected the step named | received: {text}"
        );
        let json_text = machine
            .run(UpdateAction::Check { channel: None }, true, UpdateConfig::default(), &key, &feed)
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["state"], "available", "(json): {json_text}");
        assert_eq!(value["install_first"], "0.1.5", "(json): {json_text}");
        assert_eq!(value["install_first_url"], page, "(json): {json_text}");

        let machine = Machine::new("cli-step-stage", Some(TAR_GZ_RECEIPT));
        let error = machine
            .run(UpdateAction::Stage, false, UpdateConfig::default(), &key, &feed)
            .unwrap_err();
        assert_eq!(
            error,
            format!(
                "(update stage): expected chaveiro 0.1.5 or newer to update to 0.2.0 | received: 0.1.0; install 0.1.5 first, from {page}, then run `chaveiro update stage` again"
            )
        );
        assert!(
            feed.requests().iter().all(|request| !request.ends_with(".tar.gz")),
            "(stage that skips a step): expected no download | {:?}",
            feed.requests()
        );
        let staged = UpdateStore::new(machine.state.path()).staged_directory();
        assert!(!staged.exists(), "(stage that skips a step): expected nothing staged");
    }

    #[test]
    fn a_release_that_needs_the_installed_version_or_older_is_staged_as_usual() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty()
            .serving_channel(BASE, "stable", &release_after(&key, "0.1.0"))
            .serving(&url(), ARCHIVE);
        let machine = Machine::new("cli-step-met", Some(TAR_GZ_RECEIPT));
        let check = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap();
        assert!(
            check.contains("Run `chaveiro update stage`") && !check.contains("install 0.1.0 first"),
            "(update check, minimum met): expected the usual next step | received: {check}"
        );
        let staged =
            machine.run(UpdateAction::Stage, true, UpdateConfig::default(), &key, &feed).unwrap();
        let value: serde_json::Value = serde_json::from_str(&staged).unwrap();
        assert_eq!(value["state"], "staged", "(stage, minimum met): {staged}");
    }

    #[test]
    fn stage_refuses_a_homebrew_cask_install_and_check_still_reports_the_release() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-brew", None);
        let temp = TempState::new("cli-brew-cask");
        let app_receipt = r#"{"schema":1,"kind":"app.tar.gz","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#;
        let cask = BrewCaskInstall::in_directory(temp.path(), Some(app_receipt));
        let run_as = |action| {
            run(
                action,
                false,
                &UpdateRun {
                    settings: UpdateConfig::default(),
                    config_file: Path::new("/home/ana/.config/chaveiro/config.toml"),
                    state_dir: machine.state.path(),
                    executable: &cask.executable,
                    signers: &key.trusted(),
                    source: &feed,
                    installed: "0.1.0",
                    target: TARGET,
                    now: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_780_000_000),
                    caskrooms: std::slice::from_ref(&cask.caskroom),
                },
            )
        };
        let error = run_as(UpdateAction::Stage).unwrap_err();
        assert!(
            error.starts_with("(update stage): expected an install that chaveiro manages")
                && error.ends_with("run `brew upgrade --cask chaveiro-rs/tap/chaveiro`"),
            "(stage on a cask install): expected the refusal naming brew upgrade | received: {error}"
        );
        assert!(
            feed.requests().iter().all(|request| !request.ends_with(".tar.gz")),
            "(stage on a cask install): expected nothing downloaded | {:?}",
            feed.requests()
        );
        // A check changes nothing and tells the user there is a release to get with brew.
        let text = run_as(UpdateAction::Check { channel: None }).unwrap();
        assert!(text.contains("chaveiro 0.2.0 is available"), "(check): {text}");
        assert!(
            text.contains("run `brew upgrade --cask chaveiro-rs/tap/chaveiro`")
                && !text.contains("update stage"),
            "(check on a cask install): expected brew upgrade as the next step | received: {text}"
        );
    }

    /// #478: a check named `update stage` on installs that stage or apply then refused.
    #[test]
    fn a_check_names_the_step_that_updates_this_install() {
        const PAGE: &str = "https://github.com/chaveiro-rs/chaveiro/releases/tag/v0.2.0";
        let zip_receipt =
            r#"{"schema":1,"kind":"zip","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#;
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        for (name, receipt, route, step) in [
            ("tar", Some(TAR_GZ_RECEIPT), "stage", "Run `chaveiro update stage`".to_owned()),
            (
                "zip",
                Some(zip_receipt),
                "zip",
                format!("Install the MSI or unpack the new zip, from {PAGE}"),
            ),
            ("none", None, "as-installed", format!("with the new package from {PAGE}")),
            // `update stage` says what is wrong with it; the check still reports the release.
            ("damaged", Some("{"), "stage", "Run `chaveiro update stage`".to_owned()),
        ] {
            let machine = Machine::new(&format!("cli-route-{name}"), receipt);
            let check = |json| {
                let action = UpdateAction::Check { channel: None };
                machine.run(action, json, UpdateConfig::default(), &key, &feed).unwrap()
            };
            let text = check(false);
            assert!(
                text.contains(&step) && (route == "stage" || !text.contains("update stage")),
                "(check, receipt {name}): expected {step:?} as the next step | received: {text}"
            );
            let value: serde_json::Value = serde_json::from_str(&check(true)).unwrap();
            assert_eq!(value["route"], route, "(check --json, receipt {name}): {value}");
        }
    }

    #[test]
    fn stage_refuses_a_zip_install_before_any_request() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new(
            "cli-stage-zip",
            Some(
                r#"{"schema":1,"kind":"zip","version":"0.1.0","target":"x86_64-unknown-linux-gnu"}"#,
            ),
        );
        let error = machine
            .run(UpdateAction::Stage, false, UpdateConfig::default(), &key, &feed)
            .unwrap_err();
        assert!(
            error.starts_with(
                "(update stage): expected an install that `chaveiro update apply` can replace"
            ) && error.contains("install the MSI"),
            "(stage on a zip install): expected the MSI named | received: {error}"
        );
        assert_eq!(
            feed.requests(),
            Vec::<String>::new(),
            "(stage on a zip install): expected no request"
        );
    }

    #[test]
    fn a_feed_with_no_file_for_the_channel_is_no_release_and_exit_zero() {
        let key = TestKey::from_seed(1);
        let machine = Machine::new("cli-no-release", Some(TAR_GZ_RECEIPT));
        let text = machine
            .run(
                UpdateAction::Check { channel: None },
                false,
                UpdateConfig { channel: UpdateChannel::Stable, ..UpdateConfig::default() },
                &key,
                &ScriptedFeed::empty(),
            )
            .unwrap();
        assert_eq!(
            text,
            "No release is published on the stable channel yet; chaveiro 0.1.0 is the newest there is.\n"
        );
        let json = machine
            .run(
                UpdateAction::Check { channel: None },
                true,
                UpdateConfig { channel: UpdateChannel::Beta, ..UpdateConfig::default() },
                &key,
                &ScriptedFeed::empty(),
            )
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["state"], "no-release", "(json): {json}");
        assert_eq!(value["channel"], "beta", "(json): {json}");
    }

    #[test]
    fn a_manifest_with_no_signature_file_is_still_an_error() {
        let key = TestKey::from_seed(1);
        let signed = release(&key);
        let feed = ScriptedFeed::empty().serving(&format!("{BASE}/stable.json"), &signed.bytes);
        let machine = Machine::new("cli-no-sig", Some(TAR_GZ_RECEIPT));
        let error = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap_err();
        assert!(
            error.contains("stable.json.sig"),
            "(missing .sig): expected the file named | {error}"
        );
    }

    #[test]
    fn a_second_run_while_one_holds_the_lock_is_refused_before_any_request() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-lock", Some(TAR_GZ_RECEIPT));
        let held = UpdateStore::new(machine.state.path()).try_lock().unwrap().unwrap();
        for action in [UpdateAction::Check { channel: None }, UpdateAction::Stage] {
            let error =
                machine.run(action, false, UpdateConfig::default(), &key, &feed).unwrap_err();
            assert!(
                error.contains("expected no other `chaveiro update` to be running")
                    && error.contains("lock"),
                "(update {action:?} while another runs): expected the lock named | received: {error}"
            );
        }
        assert_eq!(feed.requests(), Vec::<String>::new(), "(locked out): expected no request");
        drop(held);
        machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap();
    }

    #[test]
    fn the_channel_of_the_agent_replaces_the_configuration_file_and_nothing_else_does() {
        let unread = || -> Result<UpdateConfig, String> {
            Err("(config.toml): expected it not to be read".to_owned())
        };
        for channel in [UpdateChannel::Stable, UpdateChannel::Beta] {
            assert_eq!(
                settings_for(UpdateAction::Check { channel: Some(channel) }, unread),
                Ok(UpdateConfig { check: true, channel, ..UpdateConfig::default() }),
                "(update check --channel {}): expected the check on in that channel",
                channel.as_str()
            );
        }
        let in_the_file = UpdateConfig { channel: UpdateChannel::Beta, ..UpdateConfig::default() };
        for action in [UpdateAction::Check { channel: None }, UpdateAction::Stage] {
            assert_eq!(settings_for(action, || Ok(in_the_file)), Ok(in_the_file));
        }
    }

    #[test]
    fn check_in_json_is_one_object() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-check-json", None);
        let text = machine
            .run(
                UpdateAction::Check { channel: None },
                true,
                UpdateConfig { channel: UpdateChannel::Stable, ..UpdateConfig::default() },
                &key,
                &feed,
            )
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            json!({
                "state": "available",
                "installed": "0.1.0",
                "channel": "stable",
                "latest": "0.2.0",
                "published_at": "2026-02-01T12:00:00Z",
                "expires": "2099-12-31T00:00:00Z",
                "signer": "chaveiro-sign",
                "route": "as-installed",
            })
        );
        assert!(text.ends_with('\n') && text.matches('\n').count() == 1, "{text:?}");
    }

    #[test]
    fn check_says_up_to_date_for_a_release_that_is_not_newer() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-uptodate", None);
        let settings = UpdateConfig { channel: UpdateChannel::Stable, ..UpdateConfig::default() };
        let context_run = |installed: &'static str| {
            let executable = machine.install.path().join("chaveiro");
            run(
                UpdateAction::Check { channel: None },
                false,
                &UpdateRun {
                    settings,
                    config_file: Path::new("config.toml"),
                    state_dir: machine.state.path(),
                    executable: &executable,
                    signers: &key.trusted(),
                    source: &feed,
                    installed,
                    target: TARGET,
                    now: SystemTime::UNIX_EPOCH,
                    caskrooms: &[],
                },
            )
            .unwrap()
        };
        assert_eq!(
            context_run("0.2.0"),
            "chaveiro 0.2.0 is up to date. The newest release on the stable channel is 0.2.0.\n"
        );
        assert!(context_run("0.3.0").contains("is up to date"));
    }

    #[test]
    fn with_check_off_neither_command_makes_a_request() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-off", Some(TAR_GZ_RECEIPT));
        let off = UpdateConfig { check: false, ..UpdateConfig::default() };
        for action in [UpdateAction::Check { channel: None }, UpdateAction::Stage] {
            let text = machine.run(action, false, off, &key, &feed).unwrap();
            assert_eq!(
                text,
                "Update checks are off ([update] check = false in /home/ana/.config/chaveiro/config.toml). Nothing was requested.\n"
            );
        }
        let json_text =
            machine.run(UpdateAction::Check { channel: None }, true, off, &key, &feed).unwrap();
        assert!(json_text.contains("\"state\":\"disabled\""), "{json_text}");
        assert_eq!(feed.requests(), Vec::<String>::new(), "(check = false): expected no request");
    }

    #[test]
    fn stage_downloads_the_asset_the_receipt_names_and_says_it_is_not_installed() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty()
            .serving_channel(BASE, "stable", &release(&key))
            .serving(&url(), ARCHIVE);
        let machine = Machine::new("cli-stage", Some(TAR_GZ_RECEIPT));
        let text =
            machine.run(UpdateAction::Stage, false, UpdateConfig::default(), &key, &feed).unwrap();
        assert!(
            text.starts_with("chaveiro 0.2.0 is downloaded and checked: 20 bytes, SHA-256 "),
            "(update stage): expected the download described | received: {text}"
        );
        assert!(text.contains("is not installed."), "{text}");
        let staged = UpdateStore::new(machine.state.path()).staged_directory();
        assert_eq!(
            std::fs::read(staged.join(format!("chaveiro-0.2.0-{TARGET}.tar.gz"))).unwrap(),
            ARCHIVE
        );

        let json_text =
            machine.run(UpdateAction::Stage, true, UpdateConfig::default(), &key, &feed).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["state"], "staged");
        assert_eq!(value["kind"], "tar.gz");
        assert_eq!(value["size"], 20);
    }

    #[test]
    fn check_and_stage_refuse_an_expired_manifest_and_download_nothing() {
        let key = TestKey::from_seed(1);
        let (expired, expires) = release_expiring(&key, -3600);
        let feed = ScriptedFeed::empty()
            .serving_channel(BASE, "stable", &expired)
            .serving(&url(), ARCHIVE);
        for action in [UpdateAction::Check { channel: None }, UpdateAction::Stage] {
            let machine = Machine::new("cli-expired", Some(TAR_GZ_RECEIPT));
            let error =
                machine.run(action, false, UpdateConfig::default(), &key, &feed).unwrap_err();
            assert!(
                error.starts_with("(update manifest): expected one valid until after 2026-05-28T")
                    && error.contains(&format!("| received: expired at {expires};")),
                "(update {action:?} on an expired manifest): expected the plain refusal | received: {error}"
            );
            let staged = UpdateStore::new(machine.state.path()).staged_directory();
            assert!(!staged.exists(), "(update {action:?}): expected nothing staged");
        }
        assert!(
            feed.requests().iter().all(|request| !request.ends_with(".tar.gz")),
            "(expired manifest): expected no download | {:?}",
            feed.requests()
        );
    }

    #[test]
    fn a_manifest_close_to_its_expiry_is_offered_with_a_warning() {
        let key = TestKey::from_seed(1);
        let (closing, expires) = release_expiring(&key, 3 * 24 * 60 * 60);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &closing);
        let machine = Machine::new("cli-closing", None);
        let text = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap();
        assert!(
            text.starts_with("chaveiro 0.2.0 is available")
                && text.ends_with(&format!(
                    "Warning: the signed update feed is valid until {expires}. After that, no update is offered until the maintainer signs it again.\n"
                )),
            "(check near the expiry): expected the warning last | received: {text}"
        );
        let json_text = machine
            .run(UpdateAction::Check { channel: None }, true, UpdateConfig::default(), &key, &feed)
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(value["expires"], expires, "(json): {json_text}");
        assert_eq!(value["expires_soon"], true, "(json): {json_text}");

        // A release the install already has is still reported with the warning.
        let up_to_date = Machine::new("cli-closing-uptodate", None);
        let settings = UpdateConfig::default();
        let executable = up_to_date.install.path().join("chaveiro");
        let text = run(
            UpdateAction::Check { channel: None },
            false,
            &UpdateRun {
                settings,
                config_file: Path::new("config.toml"),
                state_dir: up_to_date.state.path(),
                executable: &executable,
                signers: &key.trusted(),
                source: &feed,
                installed: "0.2.0",
                target: TARGET,
                now: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_780_000_000),
                caskrooms: &[],
            },
        )
        .unwrap();
        assert!(
            text.contains("is up to date") && text.contains("Warning: the signed update feed"),
            "{text}"
        );
    }

    #[test]
    fn a_manifest_with_time_to_spare_carries_no_warning() {
        let key = TestKey::from_seed(1);
        let (fresh, _) = release_expiring(&key, 30 * 24 * 60 * 60);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &fresh);
        let machine = Machine::new("cli-fresh", None);
        let text = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &feed)
            .unwrap();
        assert!(
            !text.contains("Warning"),
            "(check with 30 days left): expected no warning | {text}"
        );
        let json_text = machine
            .run(UpdateAction::Check { channel: None }, true, UpdateConfig::default(), &key, &feed)
            .unwrap();
        assert!(!json_text.contains("expires_soon"), "{json_text}");
    }

    #[test]
    fn stage_without_a_receipt_asks_nothing_of_the_feed_and_says_what_to_do() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &release(&key));
        let machine = Machine::new("cli-no-receipt", None);
        let error = machine
            .run(UpdateAction::Stage, false, UpdateConfig::default(), &key, &feed)
            .unwrap_err();
        assert!(
            error.contains("expected an install receipt")
                && error.contains("received: none")
                && error.contains("the package manager"),
            "(update stage): expected the missing receipt explained | received: {error}"
        );
        assert_eq!(feed.requests(), Vec::<String>::new());
    }

    #[test]
    fn a_feed_failure_is_reported_with_the_url() {
        let key = TestKey::from_seed(1);
        let down = ScriptedFeed::empty().failing(
            &format!("{BASE}/stable.json"),
            SourceError::Network { url: format!("{BASE}/stable.json"), detail: "timed out".into() },
        );
        let machine = Machine::new("cli-down", None);
        let error = machine
            .run(UpdateAction::Check { channel: None }, false, UpdateConfig::default(), &key, &down)
            .unwrap_err();
        assert_eq!(
            error,
            format!("({BASE}/stable.json): expected a response | received: timed out")
        );
    }

    #[test]
    fn settings_come_from_the_update_table_and_default_without_a_file() {
        let directory = TempState::new("cli-settings");
        let file = directory.path().join("config.toml");
        assert_eq!(load_settings(&file).unwrap(), UpdateConfig::default());
        std::fs::write(&file, "[update]\ncheck = false\nchannel = \"beta\"\n").unwrap();
        let settings = load_settings(&file).unwrap();
        assert!(!settings.check);
        assert_eq!(settings.channel, UpdateChannel::Beta);
        std::fs::write(&file, "[update]\nchannel = \"nightly\"\n").unwrap();
        let error = load_settings(&file).unwrap_err();
        assert!(
            error.contains("expected a valid configuration")
                && error.contains("(update.channel): expected \"stable\" or \"beta\""),
            "{error}"
        );
    }
}
