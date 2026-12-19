// SPDX-License-Identifier: GPL-3.0-or-later

//! Looking at the feed: is there a release newer than this one, and can it be trusted.
//!
//! One check fetches `<channel>.json` and its `.sig` from the feed, verifies the signature
//! before reading the manifest, and then refuses
//!
//! * a manifest of another channel than the file it came from,
//! * a manifest older than, or for a lower version than, the newest one this machine has
//!   seen on that channel (the feed serving an old, validly signed manifest again is how an
//!   update is rolled back to a release with a known flaw),
//! * a manifest whose `expires` has passed (the feed serving the same signed manifest for
//!   ever is how a newer release, a security fix say, is hidden: the maintainer signs the
//!   feed again before it expires, and a feed that is not signed again offers nothing), and
//! * a release that is not newer than the installed one, which is "up to date" and never
//!   offered.
//!
//! The time an expiry is compared with is never earlier than the newest `published_at` this
//! machine has seen signed, so a clock that runs behind does not bring an expired manifest
//! back to life, whichever channel showed the later time.
//!
//! The `beta` channel also looks at `stable`, because a stable release that follows the last
//! beta of its series is the update a beta user wants, and `beta.json` never serves it.
//!
//! With `[update] check = false` nothing is requested and nothing is written.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chaveiro_core::config::UpdateConfig;
use chaveiro_core::timestamp::rfc3339_utc;

use crate::Channel;
use crate::manifest::{LONGEST_MANIFEST, Manifest, ManifestProblem, SignedManifest};
use crate::signers::{LONGEST_SIGNATURE, SignatureProblem, TrustedSigners};
use crate::source::{SourceError, UpdateSource};
use crate::store::{Seen, StoreError, UpdateStore};
use crate::version::Version;

/// The feed, which GitHub Pages serves from the repository.
pub const FEED_BASE: &str = "https://chaveiro-rs.github.io/chaveiro/updates";

/// How close to its expiry a manifest is mentioned to the user. The maintainer is told three
/// weeks ahead (`check-update-feed.yml`), so a week is when the signing has been late.
pub const EXPIRY_WARNING: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Whether a manifest that expires at `expires` is close enough to it, at `now`, to be
/// mentioned. One that has expired is not "close": it is refused before this is asked.
#[must_use]
pub fn expires_soon(expires: SystemTime, now: SystemTime) -> bool {
    expires.duration_since(now).is_ok_and(|left| !left.is_zero() && left <= EXPIRY_WARNING)
}

/// When the signatures a check relied on run out: the earliest of the manifests it read, so
/// a beta install that reads two feeds hears about whichever ends first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expiry {
    /// The time.
    pub at: SystemTime,
    /// The same, as signed.
    pub text: String,
    /// Whether it is close ([`expires_soon`]) against the clock the check used, which is
    /// never earlier than a time this machine has seen signed.
    pub soon: bool,
}

/// A release that is newer than the installed one and verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Available {
    /// The manifest, read after its signature verified.
    pub manifest: Manifest,
    /// The manifest and signature as fetched, which a later step verifies again.
    pub signed: SignedManifest,
    /// The principal of the signers file whose key signed it.
    pub signer: String,
    /// When the manifests this answer rests on run out.
    pub expiry: Expiry,
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// `[update] check = false`: nothing was requested.
    Disabled,
    /// The newest verified release is the installed one, or older.
    UpToDate {
        /// The newest release the feed has.
        latest: Version,
        /// When the manifests this answer rests on run out.
        expiry: Expiry,
    },
    /// A newer release.
    Available(Box<Available>),
    /// The feed has no file for any channel this install follows: nothing is published
    /// there yet. Not an error, and not worth a warning every day.
    NoRelease {
        /// The channels that were asked, the install's own first.
        channels: Vec<Channel>,
    },
}

/// Why a check failed.
#[derive(Debug)]
pub enum CheckError {
    /// The updater's own files could not be read or written.
    Store(StoreError),
    /// The state file holds a value that cannot be read back.
    DamagedState(String),
    /// A feed file could not be fetched.
    Feed(SourceError),
    /// A feed file did not verify or is not a manifest.
    Manifest {
        /// The channel it was fetched for.
        channel: Channel,
        /// What was wrong.
        problem: ManifestProblem,
    },
    /// The manifest says it is on another channel than the file it was served as.
    WrongChannel {
        /// The channel of the file.
        feed: Channel,
        /// The channel the manifest says.
        manifest: Channel,
    },
    /// The manifest's `expires` has passed.
    Expired {
        /// The channel it was served for.
        channel: Channel,
        /// The `expires` text, as signed.
        expires: String,
        /// The time it was compared with.
        now: String,
        /// What this machine's own clock reads, when it is earlier than `now` because a
        /// later time has been seen signed.
        clock: Option<String>,
    },
    /// The manifest is older than the newest one seen on the channel.
    Rollback {
        /// The channel.
        channel: Channel,
        /// What the manifest offers, "{version} published {time}".
        offered: String,
        /// What was seen before.
        seen: String,
    },
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::DamagedState(detail) => f.write_str(detail),
            Self::Feed(error) => error.fmt(f),
            Self::Manifest { channel, problem } => {
                write!(f, "(update feed {}): {problem}", channel.as_str())
            }
            Self::WrongChannel { feed, manifest } => write!(
                f,
                "(update feed {}): expected a manifest of that channel | received: one of {}",
                feed.as_str(),
                manifest.as_str()
            ),
            Self::Expired { channel, expires, now, clock } => {
                write!(
                    f,
                    "(update manifest): expected one valid until after {now} | received: expired \
                     at {expires}; the {} feed has not been signed again, so nothing is offered \
                     from it until the maintainer does",
                    channel.as_str()
                )?;
                match clock {
                    Some(clock) => write!(
                        f,
                        " (this machine's clock reads {clock}, earlier than a time it has already \
                         seen signed, which is used instead)"
                    ),
                    None => Ok(()),
                }
            }
            Self::Rollback { channel, offered, seen } => write!(
                f,
                "(update feed {}): expected a manifest at least as new as the last one seen, \
                 {seen} | received: {offered}; a signed manifest the feed served before is not \
                 offered again",
                channel.as_str()
            ),
        }
    }
}

impl std::error::Error for CheckError {}

impl From<StoreError> for CheckError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// A check against a feed.
pub struct Updater<'a> {
    settings: UpdateConfig,
    installed: Version,
    signers: &'a TrustedSigners,
    source: &'a dyn UpdateSource,
    store: &'a UpdateStore,
    feed_base: String,
}

/// A verified manifest of one channel.
struct Verified {
    channel: Channel,
    manifest: Manifest,
    signed: SignedManifest,
    signer: String,
    /// The clock its expiry was held against.
    clock: SystemTime,
}

impl<'a> Updater<'a> {
    /// An updater for the program of version `installed`, reading [`FEED_BASE`].
    #[must_use]
    pub fn new(
        settings: UpdateConfig,
        installed: Version,
        signers: &'a TrustedSigners,
        source: &'a dyn UpdateSource,
        store: &'a UpdateStore,
    ) -> Self {
        Self { settings, installed, signers, source, store, feed_base: FEED_BASE.to_owned() }
    }

    /// The same, reading another feed (the tests').
    #[must_use]
    pub fn with_feed_base(mut self, feed_base: &str) -> Self {
        feed_base.trim_end_matches('/').clone_into(&mut self.feed_base);
        self
    }

    /// Looks at the feed at `now`.
    ///
    /// The attempt is written to the state before the first request, so a feed that is down
    /// is asked again the next day and not on every start.
    ///
    /// # Errors
    ///
    /// [`CheckError`]: a damaged state file, a feed file that cannot be fetched, a manifest
    /// that does not verify or is older than one seen. A feed with no file for the channel
    /// is [`CheckOutcome::NoRelease`], not an error; a missing signature beside a manifest
    /// that is there, and any other HTTP error, are.
    pub fn check(&self, now: SystemTime) -> Result<CheckOutcome, CheckError> {
        if !self.settings.check {
            return Ok(CheckOutcome::Disabled);
        }
        let mut state = self.store.load_state()?;
        let attempt = now.duration_since(UNIX_EPOCH).ok().map(|since| since.as_secs());
        state.last_attempt = attempt;
        self.store.save_state(&state)?;

        let channels: &[Channel] = match self.settings.channel {
            Channel::Stable => &[Channel::Stable],
            Channel::Beta => &[Channel::Beta, Channel::Stable],
        };
        // A time that was signed cannot be in the future of the real one, so what this machine
        // has seen published is a floor under its clock: with the clock set back, a manifest
        // that has expired does not become valid again.
        let clock = state
            .seen
            .values()
            .filter_map(|seen| seen.parsed().ok().map(|(_, published_at)| published_at))
            .fold(now, SystemTime::max);
        let mut found: Vec<Verified> = Vec::new();
        for &channel in channels {
            let seen = state.seen_on(channel).cloned();
            if let Some(verified) = self.fetch_channel(channel, seen.as_ref(), now, clock)? {
                found.push(verified);
            }
        }
        let best_index = (0..found.len()).max_by(|&one, &other| {
            let version =
                |index: usize| found.get(index).map(|verified| &verified.manifest.version);
            version(one).cmp(&version(other))
        });
        // The answer rests on every manifest read, so it ends when the first of them does.
        let earliest = found.iter().min_by_key(|verified| verified.manifest.expires);
        let (Some(best_index), Some(earliest)) = (best_index, earliest) else {
            return Ok(CheckOutcome::NoRelease { channels: channels.to_vec() });
        };
        let expiry = Expiry {
            at: earliest.manifest.expires,
            text: earliest.manifest.expires_text.clone(),
            soon: expires_soon(earliest.manifest.expires, earliest.clock),
        };

        // What was seen is recorded only now that every file has verified, and the manifest
        // the user may be offered is kept for the agent's status and for `update apply`.
        let best = found.swap_remove(best_index);
        self.store.save_latest(&best.signed)?;
        // The state is read again: another program may have raised what was seen while the
        // requests ran, and `remember` only ever raises it.
        let mut state = self.store.load_state()?;
        state.last_attempt = attempt;
        for verified in found.iter().chain(std::iter::once(&best)) {
            state.remember(
                verified.channel,
                Seen {
                    version: verified.manifest.version.to_string(),
                    published_at: verified.manifest.published_at_text.clone(),
                },
            );
        }
        self.store.save_state(&state)?;

        if best.manifest.version > self.installed {
            Ok(CheckOutcome::Available(Box::new(Available {
                manifest: best.manifest,
                signed: best.signed,
                signer: best.signer,
                expiry,
            })))
        } else {
            Ok(CheckOutcome::UpToDate { latest: best.manifest.version, expiry })
        }
    }

    /// The manifest of `channel`, verified, or `None` when the feed has no file for it.
    fn fetch_channel(
        &self,
        channel: Channel,
        seen: Option<&Seen>,
        now: SystemTime,
        clock: SystemTime,
    ) -> Result<Option<Verified>, CheckError> {
        let manifest_url = format!("{}/{}.json", self.feed_base, channel.as_str());
        let bytes = match self.source.fetch(&manifest_url, LONGEST_MANIFEST) {
            Ok(bytes) => bytes,
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(CheckError::Feed(error)),
        };
        // A manifest served with no signature is refused, not read.
        let signature_bytes = self
            .source
            .fetch(&format!("{manifest_url}.sig"), LONGEST_SIGNATURE)
            .map_err(CheckError::Feed)?;
        let signature = String::from_utf8(signature_bytes).map_err(|_| CheckError::Manifest {
            channel,
            problem: ManifestProblem::Signature(SignatureProblem::Unreadable(
                "bytes that are not text".to_owned(),
            )),
        })?;
        let signed = SignedManifest { bytes, signature };
        let (manifest, signer) = signed
            .open(self.signers)
            .map_err(|problem| CheckError::Manifest { channel, problem })?;
        let signer = signer.to_owned();
        if manifest.channel != channel {
            return Err(CheckError::WrongChannel { feed: channel, manifest: manifest.channel });
        }
        // The manifest's own publication time is signed too, so it floors the clock as well.
        let clock = clock.max(manifest.published_at);
        if manifest.expired_at(clock) {
            return Err(CheckError::Expired {
                channel,
                expires: manifest.expires_text.clone(),
                now: format_seconds(clock),
                clock: (clock > now).then(|| format_seconds(now)),
            });
        }
        if let Some(seen) = seen {
            self.refuse_rollback(channel, &manifest, seen)?;
        }
        Ok(Some(Verified { channel, manifest, signed, signer, clock }))
    }

    /// Refuses a manifest of a lower version, or published before the one last seen.
    fn refuse_rollback(
        &self,
        channel: Channel,
        manifest: &Manifest,
        seen: &Seen,
    ) -> Result<(), CheckError> {
        // `load_state` refuses an entry that cannot be read, so this holds for any state it
        // returned; a state made another way is refused all the same.
        let (seen_version, seen_time) = seen.parsed().map_err(|problem| {
            CheckError::DamagedState(format!(
                "({}): {problem}; delete the file to forget what was seen",
                self.store.state_file().display()
            ))
        })?;
        if manifest.version < seen_version || manifest.published_at < seen_time {
            return Err(CheckError::Rollback {
                channel,
                offered: format!("{} published {}", manifest.version, manifest.published_at_text),
                seen: format!("{} published {}", seen.version, seen.published_at),
            });
        }
        Ok(())
    }
}

/// `2026-01-31T12:00:00Z`: a time to the second, as the manifest writes its own.
fn format_seconds(time: SystemTime) -> String {
    let text = rfc3339_utc(time);
    format!("{}Z", text.split('.').next().unwrap_or(&text))
}

/// How long after one check begins the agent starts the next.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Whether the daily check is due at `now`, given when the last one began.
///
/// A last attempt in the future (the clock was set back) counts as due: waiting for it would
/// switch the check off for as long as the clock was moved.
#[must_use]
pub fn check_is_due(last_attempt: Option<SystemTime>, now: SystemTime) -> bool {
    match last_attempt {
        None => true,
        Some(last) => match now.duration_since(last) {
            Ok(elapsed) => elapsed >= CHECK_INTERVAL,
            Err(_) => true,
        },
    }
}

/// The version of the newest release a check kept, when it is newer than `installed`.
///
/// The manifest is verified again with `signers`, so a file someone else wrote to the state
/// directory is not reported. Any file that cannot be read or does not verify is "nothing":
/// this only decides whether `chaveiro status` mentions an update, and the agent that calls it
/// never downloads or installs anything.
#[must_use]
pub fn stored_update(
    store: &UpdateStore,
    signers: &TrustedSigners,
    installed: &Version,
) -> Option<Version> {
    let signed = store.load_latest().ok().flatten()?;
    let (manifest, _) = signed.open(signers).ok()?;
    (manifest.version > *installed).then_some(manifest.version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{
        AssetSpec, FAR_FUTURE_EXPIRES, ScriptedFeed, TempState, TestKey, manifest_json,
        manifest_json_expiring,
    };

    const BASE: &str = "https://feed.example/updates";
    const NOW: u64 = 1_780_000_000;
    const DAY: u64 = 24 * 60 * 60;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }

    /// The signed time `seconds` after the test's `now` (before it, when negative).
    fn from_now(seconds: i64) -> String {
        format_seconds(UNIX_EPOCH + Duration::from_secs(NOW.saturating_add_signed(seconds)))
    }

    /// 0.2.0 on stable, published 2026-02-01, that expires at `expires` (`None`: no field).
    fn stable_expiring(key: &TestKey, expires: Option<&str>) -> SignedManifest {
        key.sign_manifest(&manifest_json_expiring(
            "0.2.0",
            "stable",
            "2026-02-01T12:00:00Z",
            expires,
            &[AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"archive")],
        ))
    }

    fn settings(channel: Channel) -> UpdateConfig {
        UpdateConfig { channel, ..UpdateConfig::default() }
    }

    fn release(key: &TestKey, version: &str, channel: &str, published_at: &str) -> SignedManifest {
        key.sign_manifest(&manifest_json(
            version,
            channel,
            published_at,
            &[AssetSpec::of("x86_64-unknown-linux-gnu", "tar.gz", b"archive")],
        ))
    }

    fn stable(key: &TestKey, version: &str, published_at: &str) -> SignedManifest {
        release(key, version, "stable", published_at)
    }

    fn run(
        settings: UpdateConfig,
        installed: &str,
        key: &TestKey,
        feed: &ScriptedFeed,
        state: &TempState,
    ) -> Result<CheckOutcome, CheckError> {
        let store = state.store();
        Updater::new(settings, installed.parse().unwrap(), &key.trusted(), feed, &store)
            .with_feed_base(BASE)
            .check(now())
    }

    fn available(outcome: Result<CheckOutcome, CheckError>) -> Box<Available> {
        match outcome {
            Ok(CheckOutcome::Available(available)) => available,
            other => panic!("(check): expected an available release | received: {other:?}"),
        }
    }

    #[test]
    fn a_newer_signed_release_is_available_and_remembered() {
        let key = TestKey::from_seed(1);
        let signed = stable(&key, "0.2.0", "2026-02-01T12:00:00Z");
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &signed);
        let state = TempState::new("check-available");

        let found = available(run(settings(Channel::Stable), "0.1.0", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.2.0");
        assert_eq!(found.signer, "chaveiro-sign");
        assert_eq!(found.signed, signed);
        assert_eq!(
            feed.requests(),
            [format!("{BASE}/stable.json"), format!("{BASE}/stable.json.sig")]
        );

        let store = state.store();
        let remembered = store.load_state().unwrap();
        assert_eq!(remembered.last_attempt, Some(NOW));
        assert_eq!(
            remembered.seen_on(Channel::Stable),
            Some(&Seen { version: "0.2.0".into(), published_at: "2026-02-01T12:00:00Z".into() })
        );
        assert_eq!(store.load_latest().unwrap(), Some(signed));
    }

    #[test]
    fn a_release_that_is_not_newer_than_the_installed_one_is_up_to_date() {
        let key = TestKey::from_seed(1);
        let signed = stable(&key, "0.2.0", "2026-02-01T12:00:00Z");
        for installed in ["0.2.0", "0.2.1", "1.0.0", "0.3.0-beta.1"] {
            let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &signed);
            let state = TempState::new("check-uptodate");
            let outcome = run(settings(Channel::Stable), installed, &key, &feed, &state).unwrap();
            assert_eq!(
                outcome,
                CheckOutcome::UpToDate {
                    latest: "0.2.0".parse().unwrap(),
                    expiry: Expiry {
                        at: crate::manifest::read_timestamp(FAR_FUTURE_EXPIRES).unwrap(),
                        text: FAR_FUTURE_EXPIRES.to_owned(),
                        soon: false,
                    },
                },
                "(installed {installed}): expected 0.2.0 refused as not newer"
            );
        }
    }

    #[test]
    fn an_expired_manifest_is_refused_with_the_time_it_expired_and_is_not_remembered() {
        let key = TestKey::from_seed(1);
        // A second ago, and this very second: a manifest is expired from the instant it names.
        for (seconds, reason) in
            [(-1, "a second ago"), (0, "this second"), (-90 * DAY as i64, "long ago")]
        {
            let expires = from_now(seconds);
            let feed = ScriptedFeed::empty().serving_channel(
                BASE,
                "stable",
                &stable_expiring(&key, Some(&expires)),
            );
            let state = TempState::new("check-expired");
            let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "(update manifest): expected one valid until after {} | received: expired at \
                     {expires}; the stable feed has not been signed again, so nothing is offered \
                     from it until the maintainer does",
                    from_now(0)
                ),
                "({reason}): expected the expiry refused"
            );
            assert!(matches!(error, CheckError::Expired { channel: Channel::Stable, .. }));
            assert_eq!(
                state.store().load_state().unwrap().seen.len(),
                0,
                "({reason}): nothing seen"
            );
            assert_eq!(state.store().load_latest().unwrap(), None, "({reason}): nothing kept");
        }
    }

    #[test]
    fn a_manifest_just_inside_its_window_is_offered_and_the_answer_says_when_it_ends() {
        let key = TestKey::from_seed(1);
        let expires = from_now(1);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable_expiring(&key, Some(&expires)),
        );
        let state = TempState::new("check-last-second");
        let found = available(run(settings(Channel::Stable), "0.1.0", &key, &feed, &state));
        assert_eq!(found.manifest.expires_text, expires);
        assert_eq!(found.expiry.text, expires);
        assert!(found.expiry.soon, "(one second left): expected the expiry close");

        let up_to_date = run(settings(Channel::Stable), "0.2.0", &key, &feed, &state).unwrap();
        assert!(
            matches!(&up_to_date, CheckOutcome::UpToDate { expiry, .. } if expiry.text == expires && expiry.soon),
            "(up to date): expected the expiry in the answer | received: {up_to_date:?}"
        );
    }

    #[test]
    fn a_manifest_without_an_expiry_is_refused_because_nothing_would_end_it() {
        let key = TestKey::from_seed(1);
        let feed =
            ScriptedFeed::empty().serving_channel(BASE, "stable", &stable_expiring(&key, None));
        let state = TempState::new("check-no-expiry");
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(
            matches!(
                &error,
                CheckError::Manifest { problem: ManifestProblem::Malformed(message), .. }
                    if message.starts_with("(manifest expires): expected a UTC time")
                        && message.ends_with("received: none")
            ),
            "(manifest without expires): expected a refusal naming the field | received: {error}"
        );
        assert_eq!(state.store().load_latest().unwrap(), None);
    }

    #[test]
    fn a_manifest_that_expires_before_it_was_published_is_refused() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable_expiring(&key, Some("2026-01-31T12:00:00Z")),
        );
        let state = TempState::new("check-expires-before-published");
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(
            error.to_string().contains(
                "(manifest expires): expected a time after published_at, 2026-02-01T12:00:00Z | received: 2026-01-31T12:00:00Z"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_clock_set_back_does_not_revive_a_manifest_the_machine_has_seen_pass() {
        let key = TestKey::from_seed(1);
        let state = TempState::new("check-clock-behind");
        // The beta feed was read when it was later than this machine's clock now says.
        let store = state.store();
        let mut remembered = store.load_state().unwrap();
        remembered.remember(
            Channel::Beta,
            Seen { version: "0.3.0-beta.1".into(), published_at: from_now(10 * DAY as i64) },
        );
        store.save_state(&remembered).unwrap();

        // The stable manifest expires after the clock's `now` but before that signed time.
        let expires = from_now(5 * DAY as i64);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable_expiring(&key, Some(&expires)),
        );
        let error = run(settings(Channel::Beta), "0.1.0", &key, &feed, &state).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains(&format!(
                "expected one valid until after {} |",
                from_now(10 * DAY as i64)
            )) && message.contains(&format!("expired at {expires}"))
                && message.contains(&format!("this machine's clock reads {}", from_now(0))),
            "(clock behind a signed time): expected the later time compared and the clock named | received: {message}"
        );

        // Without that sighting the same manifest is fine at this clock.
        let fresh = TempState::new("check-clock-fine");
        available(run(settings(Channel::Beta), "0.1.0", &key, &feed, &fresh));
    }

    #[test]
    fn a_beta_user_is_refused_when_the_stable_feed_has_expired_even_though_beta_is_fresh() {
        let key = TestKey::from_seed(1);
        let fresh_beta = release(&key, "0.3.0-beta.1", "beta", "2026-03-01T12:00:00Z");
        let feed =
            ScriptedFeed::empty().serving_channel(BASE, "beta", &fresh_beta).serving_channel(
                BASE,
                "stable",
                &stable_expiring(&key, Some(&from_now(-(DAY as i64)))),
            );
        let state = TempState::new("check-beta-stable-expired");
        let error = run(settings(Channel::Beta), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(
            matches!(error, CheckError::Expired { channel: Channel::Stable, .. }),
            "(expired stable feed for a beta install): expected the refusal naming stable | received: {error}"
        );
        assert_eq!(state.store().load_state().unwrap().seen.len(), 0, "nothing is remembered");
    }

    #[test]
    fn a_beta_user_hears_of_the_stable_expiry_that_is_close_though_the_beta_one_is_far() {
        let key = TestKey::from_seed(1);
        let fresh_beta = release(&key, "0.3.0-beta.1", "beta", "2026-03-01T12:00:00Z");
        let closing = from_now(2 * DAY as i64);
        let feed = ScriptedFeed::empty()
            .serving_channel(BASE, "beta", &fresh_beta)
            .serving_channel(BASE, "stable", &stable_expiring(&key, Some(&closing)));
        let state = TempState::new("check-earliest-expiry");
        let found = available(run(settings(Channel::Beta), "0.1.0", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.3.0-beta.1");
        assert_eq!(
            (found.expiry.text.as_str(), found.expiry.soon),
            (closing.as_str(), true),
            "(expiry of a beta check): expected the earlier, stable one, close | received: {:?}",
            found.expiry
        );
        let up_to_date = run(settings(Channel::Beta), "0.3.0-beta.1", &key, &feed, &state).unwrap();
        assert!(
            matches!(&up_to_date, CheckOutcome::UpToDate { expiry, .. } if expiry.text == closing && expiry.soon),
            "(up to date on beta): expected the earlier expiry, close | received: {up_to_date:?}"
        );
    }

    #[test]
    fn the_expiry_is_judged_against_the_clock_a_signed_time_has_raised() {
        let key = TestKey::from_seed(1);
        let state = TempState::new("check-soon-floored");
        let store = state.store();
        let mut remembered = store.load_state().unwrap();
        remembered.remember(
            Channel::Beta,
            Seen { version: "0.3.0-beta.1".into(), published_at: from_now(10 * DAY as i64) },
        );
        store.save_state(&remembered).unwrap();
        // Twelve days away by this machine's clock, two by the floored one.
        let expires = from_now(12 * DAY as i64);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable_expiring(&key, Some(&expires)),
        );
        let found = available(run(settings(Channel::Stable), "0.1.0", &key, &feed, &state));
        assert!(
            found.expiry.soon,
            "(floored clock): expected the expiry close | received: {:?}",
            found.expiry
        );
    }

    #[test]
    fn a_manifest_is_close_to_its_expiry_one_week_before_it() {
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        let week = EXPIRY_WARNING.as_secs();
        for (expires, close, reason) in [
            (NOW + week, true, "exactly a week left"),
            (NOW + week + 1, false, "a second more than a week left"),
            (NOW + 1, true, "a second left"),
            (NOW, false, "expired this second, which is refused before it is warned about"),
            (NOW - 1, false, "expired"),
        ] {
            assert_eq!(
                expires_soon(at(expires), at(NOW)),
                close,
                "({reason}): expected close = {close}"
            );
        }
    }

    #[test]
    fn a_release_after_the_installed_beta_of_its_series_is_newer() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.2.0", "2026-02-01T12:00:00Z"),
        );
        let state = TempState::new("check-beta-to-release");
        let found = available(run(settings(Channel::Stable), "0.2.0-beta.3", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.2.0");
    }

    #[test]
    fn with_check_off_nothing_is_requested_or_written() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.2.0", "2026-02-01T12:00:00Z"),
        );
        let state = TempState::new("check-off");
        let off = UpdateConfig { check: false, ..UpdateConfig::default() };
        assert_eq!(run(off, "0.1.0", &key, &feed, &state).unwrap(), CheckOutcome::Disabled);
        assert_eq!(feed.requests(), Vec::<String>::new(), "(check = false): expected no request");
        assert_eq!(
            std::fs::read_dir(state.path()).unwrap().count(),
            0,
            "(check = false): expected nothing written to the state directory"
        );
    }

    #[test]
    fn a_manifest_without_a_signature_is_refused() {
        let key = TestKey::from_seed(1);
        let signed = stable(&key, "0.2.0", "2026-02-01T12:00:00Z");
        let feed = ScriptedFeed::empty().serving(&format!("{BASE}/stable.json"), &signed.bytes);
        let state = TempState::new("check-unsigned");
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(
            matches!(&error, CheckError::Feed(source) if source.is_not_found()),
            "(unsigned manifest): expected the missing .sig refused | received: {error}"
        );
        assert_eq!(state.store().load_state().unwrap().seen.len(), 0);
        assert_eq!(state.store().load_latest().unwrap(), None);
    }

    #[test]
    fn a_manifest_the_signature_does_not_cover_is_refused_and_not_remembered() {
        let key = TestKey::from_seed(1);
        let good = stable(&key, "0.2.0", "2026-02-01T12:00:00Z");
        let other = stable(&key, "0.9.0", "2026-02-01T12:00:00Z");
        // A signature for another manifest, and one by a key that is not trusted, and one
        // in another namespace.
        let stranger = TestKey::from_seed(2);
        for (name, served) in [
            (
                "a signature of another manifest",
                SignedManifest { bytes: good.bytes.clone(), signature: other.signature },
            ),
            (
                "a signature by an unknown key",
                stranger.sign_manifest(&String::from_utf8(good.bytes.clone()).unwrap()),
            ),
            (
                "a signature in another namespace",
                SignedManifest {
                    bytes: good.bytes.clone(),
                    signature: key.sign("git", &good.bytes),
                },
            ),
        ] {
            let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &served);
            let state = TempState::new("check-forged");
            let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
            assert!(
                matches!(
                    &error,
                    CheckError::Manifest { problem: ManifestProblem::Signature(_), .. }
                ),
                "({name}): expected the signature refused | received: {error}"
            );
            assert_eq!(state.store().load_state().unwrap().seen.len(), 0, "({name}): nothing seen");
            assert_eq!(state.store().load_latest().unwrap(), None, "({name}): nothing kept");
        }
    }

    #[test]
    fn a_manifest_of_another_channel_than_its_file_is_refused() {
        let key = TestKey::from_seed(1);
        let beta = release(&key, "0.3.0-beta.1", "beta", "2026-03-01T12:00:00Z");
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &beta);
        let state = TempState::new("check-wrong-channel");
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(update feed stable): expected a manifest of that channel | received: one of beta"
        );
    }

    #[test]
    fn a_manifest_older_than_the_last_one_seen_is_refused() {
        let key = TestKey::from_seed(1);
        let state = TempState::new("check-rollback");
        let first = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.3.0", "2026-03-01T12:00:00Z"),
        );
        available(run(settings(Channel::Stable), "0.1.0", &key, &first, &state));

        for (version, published_at, reason) in [
            ("0.2.0", "2026-03-01T12:00:00Z", "a lower version"),
            ("0.3.0", "2026-02-28T12:00:00Z", "the same version published earlier"),
            ("0.4.0", "2026-02-01T12:00:00Z", "a higher version published earlier"),
        ] {
            let feed = ScriptedFeed::empty().serving_channel(
                BASE,
                "stable",
                &stable(&key, version, published_at),
            );
            let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
            assert!(
                matches!(error, CheckError::Rollback { channel: Channel::Stable, .. }),
                "({reason}): expected a rollback refusal | received: {error}"
            );
        }
        // The refusals left what was seen as it was.
        assert_eq!(
            state.store().load_state().unwrap().seen_on(Channel::Stable).unwrap().version,
            "0.3.0"
        );

        // The same manifest again, and a newer one, are fine.
        let same = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.3.0", "2026-03-01T12:00:00Z"),
        );
        available(run(settings(Channel::Stable), "0.1.0", &key, &same, &state));
        let newer = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.3.1", "2026-03-02T12:00:00Z"),
        );
        available(run(settings(Channel::Stable), "0.1.0", &key, &newer, &state));
        assert_eq!(
            state.store().load_state().unwrap().seen_on(Channel::Stable).unwrap().version,
            "0.3.1"
        );
    }

    #[test]
    fn the_rollback_message_names_both_manifests() {
        let key = TestKey::from_seed(1);
        let state = TempState::new("check-rollback-message");
        let first = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.3.0", "2026-03-01T12:00:00Z"),
        );
        available(run(settings(Channel::Stable), "0.1.0", &key, &first, &state));
        let old = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.2.0", "2026-02-01T12:00:00Z"),
        );
        let error = run(settings(Channel::Stable), "0.1.0", &key, &old, &state).unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(update feed stable): expected a manifest at least as new as the last one seen, \
                 0.3.0 published 2026-03-01T12:00:00Z | received: 0.2.0 published 2026-02-01T12:00:00Z"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_damaged_state_or_an_unreadable_seen_stops_the_check_before_any_request() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty().serving_channel(
            BASE,
            "stable",
            &stable(&key, "0.2.0", "2026-02-01T12:00:00Z"),
        );
        let state = TempState::new("check-damaged");
        std::fs::write(state.path().join("update-state.json"), b"{ nope").unwrap();
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(matches!(error, CheckError::Store(_)), "{error}");
        assert_eq!(feed.requests(), Vec::<String>::new());

        // A state whose recorded version cannot be read is as bad: it is refused when it is
        // read, so it stops the check as the unreadable file does.
        std::fs::write(
            state.path().join("update-state.json"),
            br#"{"seen":{"stable":{"version":"x","published_at":"2026-02-01T12:00:00Z"}}}"#,
        )
        .unwrap();
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(
            matches!(&error, CheckError::Store(_))
                && error.to_string().contains("seen.version")
                && error.to_string().contains("update-state.json"),
            "(unreadable seen.version): expected a stop naming the field and the file | \
             received: {error}"
        );
        assert_eq!(feed.requests(), Vec::<String>::new(), "(unreadable seen.version): no request");
    }

    /// A feed that runs `during_first_request` once, before it answers the first request, as
    /// another process would while this one waits for the network.
    struct RacedFeed<'a> {
        inner: ScriptedFeed,
        during_first_request: std::sync::Mutex<Option<Box<dyn FnOnce() + 'a>>>,
    }

    impl UpdateSource for RacedFeed<'_> {
        fn fetch(&self, url: &str, limit: usize) -> Result<Vec<u8>, SourceError> {
            if let Some(race) = self.during_first_request.lock().unwrap().take() {
                race();
            }
            self.inner.fetch(url, limit)
        }

        fn download(
            &self,
            url: &str,
            limit: u64,
            sink: &mut dyn std::io::Write,
        ) -> Result<u64, SourceError> {
            self.inner.download(url, limit, sink)
        }
    }

    #[test]
    fn a_check_that_started_earlier_does_not_lower_what_another_one_saw() {
        let key = TestKey::from_seed(1);
        let state = TempState::new("check-race");
        // This check fetches 0.2.0 while another process records having seen 0.3.0.
        let raced = RacedFeed {
            inner: ScriptedFeed::empty().serving_channel(
                BASE,
                "stable",
                &stable(&key, "0.2.0", "2026-02-01T12:00:00Z"),
            ),
            during_first_request: std::sync::Mutex::new(Some(Box::new(|| {
                let store = state.store();
                let mut other = store.load_state().unwrap();
                other.remember(
                    Channel::Stable,
                    Seen { version: "0.3.0".into(), published_at: "2026-03-01T12:00:00Z".into() },
                );
                store.save_state(&other).unwrap();
            }))),
        };
        let store = state.store();
        // The 0.2.0 manifest is older than what the other process saw by the time this one
        // finishes, and the state keeps the higher floor.
        let outcome = Updater::new(
            settings(Channel::Stable),
            "0.1.0".parse().unwrap(),
            &key.trusted(),
            &raced,
            &store,
        )
        .with_feed_base(BASE)
        .check(now());
        assert!(outcome.is_ok(), "(check): expected it to finish | received: {outcome:?}");
        assert_eq!(
            store.load_state().unwrap().seen_on(Channel::Stable),
            Some(&Seen { version: "0.3.0".into(), published_at: "2026-03-01T12:00:00Z".into() }),
            "(seen.stable after a race): expected the higher 0.3.0 kept | received: {:?}",
            store.load_state().unwrap().seen
        );
    }

    #[test]
    fn the_attempt_is_recorded_even_when_the_feed_is_down() {
        let key = TestKey::from_seed(1);
        let down = ScriptedFeed::empty().failing(
            &format!("{BASE}/stable.json"),
            SourceError::Network { url: format!("{BASE}/stable.json"), detail: "timed out".into() },
        );
        let state = TempState::new("check-down");
        let error = run(settings(Channel::Stable), "0.1.0", &key, &down, &state).unwrap_err();
        assert!(matches!(error, CheckError::Feed(SourceError::Network { .. })), "{error}");
        assert_eq!(state.store().load_state().unwrap().last_attempt, Some(NOW));
    }

    #[test]
    fn a_channel_with_no_release_is_an_outcome_and_not_an_error() {
        let key = TestKey::from_seed(1);
        let state = TempState::new("check-none");
        let none = run(settings(Channel::Stable), "0.1.0", &key, &ScriptedFeed::empty(), &state);
        assert_eq!(
            none.unwrap(),
            CheckOutcome::NoRelease { channels: vec![Channel::Stable] },
            "(no stable file): expected no release, not an error"
        );
        let beta = run(settings(Channel::Beta), "0.1.0", &key, &ScriptedFeed::empty(), &state);
        assert_eq!(
            beta.unwrap(),
            CheckOutcome::NoRelease { channels: vec![Channel::Beta, Channel::Stable] }
        );
        // The attempt counts, so the check is not repeated at every start.
        assert_eq!(state.store().load_state().unwrap().last_attempt, Some(NOW));
    }

    #[test]
    fn any_other_http_error_on_the_manifest_is_still_an_error() {
        let key = TestKey::from_seed(1);
        for status in [403, 500, 503] {
            let url = format!("{BASE}/stable.json");
            let feed = ScriptedFeed::empty()
                .failing(&url, SourceError::Status { url: url.clone(), status });
            let state = TempState::new("check-http-error");
            let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
            assert!(
                matches!(&error, CheckError::Feed(SourceError::Status { status: got, .. }) if *got == status),
                "(HTTP {status} on the manifest): expected the feed error | received: {error}"
            );
        }
    }

    #[test]
    fn a_stable_user_never_asks_for_the_beta_feed() {
        let key = TestKey::from_seed(1);
        let feed = ScriptedFeed::empty()
            .serving_channel(BASE, "stable", &stable(&key, "0.2.0", "2026-02-01T12:00:00Z"))
            .serving_channel(
                BASE,
                "beta",
                &release(&key, "0.3.0-beta.1", "beta", "2026-03-01T12:00:00Z"),
            );
        let state = TempState::new("check-stable-only");
        let found = available(run(settings(Channel::Stable), "0.1.0", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.2.0");
        assert!(feed.requests().iter().all(|url| !url.contains("beta")), "{:?}", feed.requests());
    }

    #[test]
    fn a_beta_user_gets_the_newest_of_both_feeds() {
        let key = TestKey::from_seed(1);
        let beta = release(&key, "0.3.0-beta.1", "beta", "2026-03-01T12:00:00Z");
        let older_stable = stable(&key, "0.2.0", "2026-02-01T12:00:00Z");
        let newer_stable = stable(&key, "0.3.0", "2026-03-15T12:00:00Z");

        let feed = ScriptedFeed::empty().serving_channel(BASE, "beta", &beta).serving_channel(
            BASE,
            "stable",
            &older_stable,
        );
        let state = TempState::new("check-beta-picks-beta");
        let found = available(run(settings(Channel::Beta), "0.1.0", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.3.0-beta.1");
        assert_eq!(state.store().load_latest().unwrap(), Some(beta.clone()));

        // The stable release that follows the beta is the update, though beta.json still
        // serves the beta.
        let feed = ScriptedFeed::empty().serving_channel(BASE, "beta", &beta).serving_channel(
            BASE,
            "stable",
            &newer_stable,
        );
        let state = TempState::new("check-beta-picks-stable");
        let found = available(run(settings(Channel::Beta), "0.3.0-beta.1", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.3.0");
        let remembered = state.store().load_state().unwrap();
        assert!(
            remembered.seen_on(Channel::Beta).is_some()
                && remembered.seen_on(Channel::Stable).is_some()
        );

        // With no beta published, the stable feed is enough.
        let feed = ScriptedFeed::empty().serving_channel(BASE, "stable", &older_stable);
        let state = TempState::new("check-beta-without-beta");
        let found = available(run(settings(Channel::Beta), "0.1.0", &key, &feed, &state));
        assert_eq!(found.manifest.version.as_str(), "0.2.0");
    }

    #[test]
    fn a_beta_user_is_offered_the_newest_of_beta_and_stable_whichever_ordering_they_have() {
        let key = TestKey::from_seed(1);
        // (beta head, stable head, installed, what the answer names, whether it is an update)
        for (beta, stable_head, installed, named, update) in [
            ("0.4.0-beta.1", "0.3.0", "0.2.0", "0.4.0-beta.1", true),
            ("0.3.0-beta.2", "0.3.0", "0.2.0", "0.3.0", true),
            ("0.3.0-beta.2", "0.3.0", "0.3.0-beta.2", "0.3.0", true),
            ("0.3.0-beta.2", "0.3.0", "0.3.0", "0.3.0", false),
            ("0.4.0-beta.1", "0.3.0", "0.4.0-beta.1", "0.4.0-beta.1", false),
            ("0.4.0-beta.1", "0.3.0", "0.4.0", "0.4.0-beta.1", false),
        ] {
            let feed = ScriptedFeed::empty()
                .serving_channel(BASE, "beta", &release(&key, beta, "beta", "2026-03-01T12:00:00Z"))
                .serving_channel(
                    BASE,
                    "stable",
                    &stable(&key, stable_head, "2026-03-02T12:00:00Z"),
                );
            let state = TempState::new("check-beta-orderings");
            let outcome = run(settings(Channel::Beta), installed, &key, &feed, &state).unwrap();
            let (got, is_update) = match outcome {
                CheckOutcome::Available(found) => (found.manifest.version.to_string(), true),
                CheckOutcome::UpToDate { latest, .. } => (latest.to_string(), false),
                other => panic!(
                    "(beta {beta}, stable {stable_head}, installed {installed}): expected an answer | received: {other:?}"
                ),
            };
            assert_eq!(
                (got.as_str(), is_update),
                (named, update),
                "(beta {beta}, stable {stable_head}, installed {installed}): expected {named} as update = {update}"
            );
        }
    }

    #[test]
    fn a_feed_file_over_the_bound_is_refused() {
        let key = TestKey::from_seed(1);
        let huge = vec![b' '; LONGEST_MANIFEST + 1];
        let feed = ScriptedFeed::empty().serving(&format!("{BASE}/stable.json"), &huge);
        let state = TempState::new("check-huge");
        let error = run(settings(Channel::Stable), "0.1.0", &key, &feed, &state).unwrap_err();
        assert!(matches!(error, CheckError::Feed(SourceError::TooLarge { .. })), "{error}");
    }

    #[test]
    fn the_daily_check_is_due_after_a_day_and_when_the_clock_went_back() {
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        let day = CHECK_INTERVAL.as_secs();
        for (last, now, due, reason) in [
            (None, NOW, true, "never attempted"),
            (Some(NOW), NOW, false, "attempted just now"),
            (Some(NOW - day + 1), NOW, false, "attempted a second short of a day ago"),
            (Some(NOW - day), NOW, true, "attempted exactly a day ago"),
            (Some(NOW + 3600), NOW, true, "attempted in the future"),
        ] {
            assert_eq!(
                check_is_due(last.map(at), at(now)),
                due,
                "({reason}): expected due = {due}"
            );
        }
    }

    #[test]
    fn a_kept_release_is_reported_only_when_newer_and_signed_by_a_trusted_key() {
        let key = TestKey::from_seed(1);
        let signers = key.trusted();
        let installed: Version = "0.1.0".parse().unwrap();
        let state = TempState::new("check-stored-update");
        let store = state.store();
        assert_eq!(stored_update(&store, &signers, &installed), None, "(nothing kept)");

        store.save_latest(&stable(&key, "0.2.0", "2026-02-01T12:00:00Z")).unwrap();
        assert_eq!(
            stored_update(&store, &signers, &installed).map(|version| version.to_string()),
            Some("0.2.0".to_owned()),
            "(newer release kept): expected its version"
        );
        let current: Version = "0.2.0".parse().unwrap();
        assert_eq!(stored_update(&store, &signers, &current), None, "(same version)");

        // A file written by another program, signed by a key that is not trusted.
        let stranger = TestKey::from_seed(2);
        store.save_latest(&stable(&stranger, "9.9.9", "2026-02-01T12:00:00Z")).unwrap();
        assert_eq!(
            stored_update(&store, &signers, &installed),
            None,
            "(release signed by an unknown key): expected it not reported"
        );
    }
}
