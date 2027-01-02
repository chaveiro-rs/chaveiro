// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent: every sign request on a [`Connection`] is classified, put to the policy
//! engine, prompted for if needed, signed and written to the audit trail, in one place.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chaveiro_core::audit::{
    AuditAction, AuditCertificate, AuditEvent, AuditOutcome, AuditProcess, AuditSink,
};
use chaveiro_core::burst::{BurstGrants, Lineage, ProcessIdentity};
use chaveiro_core::engine::{
    Ask, AskPlan, Decision, Material, Prompter, Protection, UseRequest, decide,
};
use chaveiro_core::policy::{Gate, KeyPolicy, Origin, RelockEvent, Retention};
use chaveiro_core::refusal_pause::{PausedRetry, RefusalPauses};
use chaveiro_core::seal::{SealError, SealedValue, SealingSession};
use chaveiro_core::secret::{SecretBytes, scrub_call_stack};
use chaveiro_core::sign_session::{
    SessionAnchor, SessionInForce, SessionScope, SignSessions, session_anchor,
};
use chaveiro_core::wsl_hello::directory_shown_safely;
use chaveiro_prompt_proto as proto;
use chaveiro_ssh_parse::{
    Identity, Request, Response, SESSION_BIND_EXTENSION, SignData, SignFlags,
    is_certificate_algorithm, key_blob_algorithm,
};
use zeroize::Zeroize;

use crate::certificate::{
    CertificateError, CertificateReading, CertificateSource, UserCertificate, Validity,
};
use crate::device::{DeviceError, SigningSource};
use crate::hosts::HostResolver;
use crate::key::{
    KeyBacking, KeySource, PublicKeyInfo, QuickUnlockOffer, QuickUnlockRefusal, UnlockError,
};
use crate::origin::{Classified, HostKey, Purpose, Route, SessionBinds, Transport, Violation};
use crate::sign::{SignError, is_rsa_key_blob, sign};

use pin_dialog::{PinDialog, PinRefusal};
use question::answer_required;

mod pin_dialog;
mod question;
mod unlock;

pub use question::{Judgement, Question, QuestionOutcome, Said};
pub use unlock::{KeyUnlockRefusal, KeyUnlocked};

/// Wrong secrets tolerated in one dialog before the request is denied.
const MAX_SECRET_ATTEMPTS: u32 = 3;

/// A source of monotonic time, so tests can move it.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Instant;

    /// Seconds since the Unix epoch, to compare with the dates a certificate holds. A
    /// clock set before 1970 reads as 0.
    fn unix_now(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
    }
}

/// The real clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// How a prompt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskOutcome {
    /// The user answered and the last verdict was [`proto::Verdict::Accepted`].
    Answered,
    /// Nobody answered before the timeout.
    TimedOut,
    /// The prompt was withdrawn: the requester went away, or the agent returned
    /// [`proto::Verdict::Cancelled`].
    Cancelled,
    /// The prompter could not run or broke the contract.
    Failed(String),
}

/// Asks the user. The daemon implements this by running the prompter process; tests
/// script it.
pub trait Approver: Send + Sync {
    /// Which kind of prompter can reach the user right now.
    fn available(&self) -> Prompter;

    /// Shows `request` and passes each answer to `respond`, repeating while it returns
    /// [`proto::Verdict::Rejected`]. `cancelled` is polled while waiting; when it returns
    /// true the prompt is withdrawn.
    fn ask(
        &self,
        request: &proto::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome;

    /// The optional parts of a request this prompter reads. None unless it says otherwise.
    fn supports(&self) -> PrompterSupports {
        PrompterSupports::default()
    }
}

/// Which optional parts of a [`proto::PromptRequest`] a prompter reads. A prompter that
/// does not know a field, or a value of one, refuses the whole request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrompterSupports {
    /// Runs the system check of a [`proto::QuickUnlock`] (Windows Hello).
    pub quick_unlock_check: bool,
    /// Shows [`proto::PromptRequest::quick_unlock_notice`], the line above the password
    /// field that says why quick unlock is not there. A prompter that runs either kind of
    /// check shows it.
    pub quick_unlock_notice: bool,
    /// Shows the button of a check the daemon runs itself
    /// ([`proto::QuickUnlockMode::UnlockInDaemon`], Touch ID), and answers
    /// [`proto::QuickUnlockAnswer::Pressed`] when it is pressed.
    pub daemon_quick_unlock: bool,
    /// Reads [`proto::PromptRequest::vault`].
    pub vault_names: bool,
    /// Offers [`proto::PromptRequest::sign_session`].
    pub sign_session: bool,
}

/// Wipes what a request's work so far left on the stack below the caller, before the request
/// waits for the user or for another dialog: that wait can last minutes, a lock can come in
/// it, and the loop that serves the request wipes only once it is over.
fn scrub_before_waiting() {
    #[cfg(test)]
    tests::count_scrub();
    scrub_call_stack();
}

/// Shows `request` through `approver`, without the optional fields it does not read. A
/// quick unlock check is left out before this: offering one takes the check's turn.
///
/// The stack is wiped before the dialog opens and after each answer is judged, since the
/// dialog then goes on: it may ask again, or be closing.
fn ask_prompter(
    approver: &dyn Approver,
    mut request: proto::PromptRequest,
    cancelled: &dyn Fn() -> bool,
    respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
) -> AskOutcome {
    let supports = approver.supports();
    if !supports.quick_unlock_notice {
        request.quick_unlock_notice = None;
    }
    if !supports.vault_names {
        request.vault = None;
    }
    if !supports.sign_session {
        request.sign_session = None;
    }
    scrub_before_waiting();
    approver.ask(&request, cancelled, &mut |response| {
        let verdict = respond(response);
        scrub_before_waiting();
        verdict
    })
}

/// Settings of the agent as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentSettings {
    /// How long a prompt waits for an answer.
    pub prompt_timeout: Duration,
    /// How long "allow this process" lasts.
    pub burst: Duration,
}

/// One key the agent serves.
pub struct KeyEntry {
    /// The name from the configuration, shown to `ssh-add -l`, the prompt and the audit.
    pub name: String,
    /// The public half.
    pub public: PublicKeyInfo,
    /// The effective policy.
    pub policy: KeyPolicy,
    /// Whether the key is a file or a vault item.
    pub kind: proto::KeySource,
    /// Where the private half is: a source that gives it to the agent, or a device that
    /// keeps it and signs.
    pub source: KeyBacking,
    /// Where the key's SSH user certificate comes from, for a key that may have one. The
    /// agent asks it each time identities are requested.
    pub certificate: Option<Box<dyn CertificateSource>>,
}

impl fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEntry")
            .field("name", &self.name)
            .field("fingerprint", &self.public.fingerprint)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The process on the other end of a connection, as far as the transport could tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requester {
    /// The process, for the prompt and the audit.
    pub process: Option<proto::Process>,
    /// Its place in the process tree, for burst grants.
    pub lineage: Option<Lineage>,
    /// True when the process is an `ssh` client, which may be relaying for a remote host.
    pub is_ssh_client: bool,
    /// The WSL distribution the process runs in, when it came through the WSL relay and
    /// the relay named one.
    pub distribution: Option<String>,
    /// Where the process says it works, for the dialog of a signature. Read only when such a
    /// dialog opens, so a login never pays for it.
    pub working_directory: Option<WorkingDirectory>,
    /// Set when the process is not shown to share the agent's namespaces: it runs in a
    /// container, or its namespaces could not be read. It then is a `container` request
    /// whatever else the route says.
    pub container: Option<ContainerPeer>,
}

/// What is known of a requester that is not in the agent's namespaces.
///
/// Both parts are empty for a process whose namespaces could not be read: it exited, `hidepid`
/// hides it, or it is not dumpable. Nothing then shows it to be on the host, so it is treated
/// as in a container rather than as local.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerPeer {
    /// The container its cgroup names, as its runtime does: `docker 3f2a9c1d4e5b`.
    pub name: Option<String>,
    /// The first of its namespaces that is not the agent's, as the kernel names it:
    /// `user:[4026532456]`.
    pub namespace: Option<String>,
}

impl ContainerPeer {
    /// What follows `container:` in the audit log: the container, else the namespace, else
    /// `unreadable`. The container's runtime and ID are joined by `-`, as systemd names the
    /// scope they run in, so the label stays one word.
    fn audit_detail(&self) -> String {
        match (&self.name, &self.namespace) {
            (Some(name), _) => name.replace(' ', "-"),
            (None, Some(namespace)) => namespace.clone(),
            (None, None) => "unreadable".to_owned(),
        }
    }
}

/// Where a [`WorkingDirectory`] gets its text. An implementation reads from the operating
/// system, or holds what a client claimed.
pub trait DirectorySource: Send + Sync + fmt::Debug {
    /// The directory now, or `None` when it cannot be read.
    fn read(&self) -> Option<String>;
}

/// The directory a requester works in, behind a source that is asked at most once per
/// dialog. Whatever the source returns is a hint for the user: the requester chooses it, so
/// nothing decides on it.
#[derive(Clone)]
pub struct WorkingDirectory(Arc<dyn DirectorySource>);

impl WorkingDirectory {
    /// A directory read from `source` each time a dialog needs it.
    #[must_use]
    pub fn from_source(source: impl DirectorySource + 'static) -> Self {
        Self(Arc::new(source))
    }

    /// A directory a client already named, such as the one in a WSL hello.
    #[must_use]
    pub fn claimed(directory: String) -> Self {
        Self::from_source(ClaimedDirectory(directory))
    }

    /// The directory, cleaned for display and cut to a length a dialog can carry, or `None`
    /// when it cannot be read or nothing is left of it.
    #[must_use]
    pub fn read(&self) -> Option<String> {
        self.0.read().map(|text| directory_shown_safely(&text)).filter(|text| !text.is_empty())
    }
}

impl fmt::Debug for WorkingDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WorkingDirectory").field(&self.0).finish()
    }
}

/// Two are equal when they are the same source, as a requester cloned from another is.
impl PartialEq for WorkingDirectory {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for WorkingDirectory {}

/// A directory that was named, not read.
#[derive(Debug)]
struct ClaimedDirectory(String);

impl DirectorySource for ClaimedDirectory {
    fn read(&self) -> Option<String> {
        Some(self.0.clone())
    }
}

/// The process of `requester` as the dialog shows it. For a signature that stays on this
/// computer, or comes from WSL, it carries the working directory: read now and only now, so
/// that no other kind of request pays for it. A forwarded signature is carried by an `ssh`
/// here whose directory says nothing about the host that asked.
fn process_for_prompt(
    requester: &Requester,
    action: &proto::Action,
    origin: &proto::Origin,
) -> Option<proto::Process> {
    let mut process = requester.process.clone()?;
    let is_signature = matches!(action, proto::Action::SshSignature { .. });
    let is_on_this_computer = matches!(origin, proto::Origin::Local | proto::Origin::Wsl { .. });
    if is_signature && is_on_this_computer {
        process.working_directory =
            requester.working_directory.as_ref().and_then(WorkingDirectory::read);
    }
    Some(process)
}

/// Whether a key is usable without typing its secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// The secret has to be typed before the next use.
    Locked,
    /// Decrypted in memory. `remaining` is `None` when nothing but a lock, a session event
    /// or the end of the session ends it.
    Unlocked {
        /// Time until the key locks itself.
        remaining: Option<Duration>,
    },
    /// Kept by a device that signs when asked: there is nothing to unlock or lock.
    OnDevice,
}

/// A key and its current state, for the CLI and the GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStatus {
    /// The configured name.
    pub name: String,
    /// The public half.
    pub public: PublicKeyInfo,
    /// File or vault.
    pub kind: proto::KeySource,
    /// Locked or unlocked.
    pub state: KeyState,
    /// What protects the key at rest, and so what an unlock would ask for.
    pub protection: Protection,
    /// The effective policy.
    pub policy: KeyPolicy,
    /// The key's certificate, when it has one or one that cannot be used was found.
    pub certificate: Option<CertificateStatus>,
}

/// What a key's certificate source holds, and whether the agent offers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateStatus {
    /// A certificate for the key. It is offered when `validity` is
    /// [`Validity::Valid`], and reported when it is not.
    Found {
        /// The certificate.
        certificate: Arc<UserCertificate>,
        /// Where the validity window stands now.
        validity: Validity,
    },
    /// A certificate was configured or found beside the key, and cannot be used: a file
    /// that does not parse, a host certificate, one for another key. The text says what was
    /// expected and what was found.
    Unusable {
        /// Why.
        reason: String,
    },
}

/// A sign request that got no signature. The client only ever sees a failure; the reason
/// goes to the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Stable identifier of the reason, as written to the audit log.
    pub reason: String,
}

/// A private key the agent keeps between signatures, sealed in memory under a session of
/// its own: each signature opens it, signs and wipes the opened copy, and ending the
/// retention ends the session.
///
/// Only a key file's key is ever retained: a key behind the master password is at hand
/// while its vault is unlocked, and the vault keeps its own keys sealed.
struct Retained {
    sealed: SealedValue,
    /// Held for its lifetime: dropping it is what makes `sealed` stop opening.
    _session: SealingSession,
    expires_at: Option<Instant>,
}

impl Retained {
    /// Seals `material` under a new session.
    fn seal(material: &SecretBytes, expires_at: Option<Instant>) -> Result<Self, SealError> {
        let session = SealingSession::start()?;
        let sealed = session.seal(material.expose())?;
        Ok(Self { sealed, _session: session, expires_at })
    }

    /// Whether the retention has not run out at `now`.
    fn is_live(&self, now: Instant) -> bool {
        self.expires_at.is_none_or(|expires_at| expires_at > now)
    }

    /// How long the retention lasts from `now`; `None` for the session.
    fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires_at.map(|expires_at| expires_at.saturating_duration_since(now))
    }

    /// The same key, kept no longer than `ceiling` counted from `now`.
    ///
    /// The key was unlocked under an older policy, and when that happened is not
    /// recorded. Counting the new ceiling from now may keep it a little longer than a
    /// fresh unlock would have, and never past what the new policy allows from here on.
    fn ending_within(mut self, ceiling: Retention, now: Instant) -> Self {
        if let Retention::For(duration) = ceiling
            // A ceiling too large to add to the clock is as good as none.
            && let Some(latest) = now.checked_add(duration)
        {
            self.expires_at = Some(self.expires_at.map_or(latest, |current| current.min(latest)));
        }
        self
    }
}

struct Slot {
    entry: Arc<KeyEntry>,
    retained: Option<Retained>,
}

/// The key a burst grant is for, under the policy it was approved under. Any change to that
/// policy, by a reload or a sync, ends the grant.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BurstKey {
    fingerprint: String,
    policy: KeyPolicy,
}

impl BurstKey {
    fn of(entry: &KeyEntry, policy: &KeyPolicy) -> Self {
        Self { fingerprint: entry.public.fingerprint.clone(), policy: policy.clone() }
    }
}

#[derive(Default)]
struct State {
    slots: Vec<Slot>,
    // Grants are keyed by fingerprint and policy, so they survive a configuration reload
    // that keeps both.
    grants: BurstGrants<BurstKey>,
    // Longer grants for file signatures, keyed by fingerprint as `grants`.
    sessions: SignSessions<String>,
    // Requests the user refused a moment ago, held back without a dialog for a while.
    refusals: RefusalPauses<DialogAbout>,
    // How many locks reached each key so far, by fingerprint, whether or not it was unlocked.
    // Work that a lock has to end notes the count as it starts: see `Agent::locked_since`. It
    // stays when a reload drops the key, and goes up when one brings it back.
    locks: HashMap<String, u64>,
}

/// What a dialog asked about, as far as a pause after a refusal tells requests apart.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DialogAbout {
    /// A signature with the key of this fingerprint. Another key is another request, so
    /// `ssh` trying its next key after a refusal still gets its dialog.
    Signature { fingerprint: String },
    /// A question about `subject`. Only the kind of action counts: a policy edit that
    /// asks for other changes is still the same request to the user.
    Question { subject: proto::Subject, action: std::mem::Discriminant<proto::Action> },
}

impl DialogAbout {
    fn signature(entry: &KeyEntry) -> Self {
        Self::Signature { fingerprint: entry.public.fingerprint.clone() }
    }

    fn question(subject: &proto::Subject, action: &proto::Action) -> Self {
        Self::Question { subject: subject.clone(), action: std::mem::discriminant(action) }
    }
}

/// The audit reason of a request refused without a dialog because the user refused the
/// same one from the same process a moment before.
pub const RECENTLY_DENIED: &str = "recently-denied";

/// The audit reason of a request that a lock of its key ended: see [`Agent::locked_since`].
const LOCKED_MEANWHILE: &str = "locked-meanwhile";

/// The audit reason of a dialog the user refused.
const USER_DENIED: &str = "user-denied";

impl State {
    /// Ends the burst grants and signing sessions of the key of `fingerprint`.
    fn revoke_grants(&mut self, fingerprint: &String) {
        self.grants.revoke_where(|key| key.fingerprint == *fingerprint);
        self.sessions.revoke(fingerprint);
    }

    /// How many locks reached the key of `entry` so far.
    fn locks_of(&self, entry: &KeyEntry) -> u64 {
        self.locks.get(&entry.public.fingerprint).copied().unwrap_or(0)
    }

    fn slot_mut(&mut self, entry: &Arc<KeyEntry>) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|slot| Arc::ptr_eq(&slot.entry, entry))
    }
}

/// What a sweep of expired keys did.
struct Sweep {
    /// When the next retained key runs out.
    next_expiry: Option<Instant>,
    /// The keys it wiped.
    expired: Vec<LockedKey>,
}

/// A key a lock or a sweep wiped, as its audit record names it.
struct LockedKey {
    name: String,
    fingerprint: String,
}

impl LockedKey {
    fn of(entry: &KeyEntry) -> Self {
        Self { name: entry.name.clone(), fingerprint: entry.public.fingerprint.clone() }
    }
}

/// The reason of a lock the user asked for: `chaveiro ssh lock`, or the window's Lock.
pub const LOCKED_BY_USER: &str = "user";
/// The reason of a lock because a key's time to stay unlocked ran out.
pub const LOCKED_BY_EXPIRY: &str = "expired";
/// The reason of the lock of every key when the agent stops.
pub const LOCKED_BY_STOP: &str = "agent-stopped";

/// A lock record with `reason`, before the agent names the keys.
#[must_use]
pub fn lock_event(reason: &str) -> AuditEvent {
    AuditEvent {
        reason: Some(reason.to_owned()),
        ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
    }
}

/// Told that the keys changed. See [`Agent::watch_keys`].
pub type KeysWatcher = Arc<dyn Fn() + Send + Sync>;

/// How long a step of a signature took, for the daemon's debug log: what sealing keys in
/// memory costs. See [`Agent::watch_timings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignTiming<'a> {
    /// Opening the sealed copy of a retained key.
    OpenedRetained {
        /// The key's name.
        key: &'a str,
        /// Wall-clock time of the open.
        took: Duration,
    },
    /// Parsing the private key and signing, after the key was at hand.
    Signed {
        /// The key's name.
        key: &'a str,
        /// Wall-clock time of the parse and the signature.
        took: Duration,
    },
}

/// Told how long each step of a signature took. See [`Agent::watch_timings`].
pub type TimingWatcher = Arc<dyn Fn(SignTiming<'_>) + Send + Sync>;

/// The SSH agent.
pub struct Agent {
    state: Mutex<State>,
    // Held while a dialog is open, so there is one dialog at a time and a request that
    // waited decides again with what the previous dialog changed.
    prompt_turn: Mutex<()>,
    // Signalled, with `state` locked, whenever a key is retained.
    retention_changed: Condvar,
    // Called, with `state` unlocked, after a key was unlocked or locked or the key set
    // changed. See [`Agent::watch_keys`].
    keys_watcher: Mutex<Option<KeysWatcher>>,
    // Called, with `state` unlocked, after each step of a signature that sealing affects.
    timing_watcher: Mutex<Option<TimingWatcher>>,
    approver: Box<dyn Approver>,
    audit: Box<dyn AuditSink>,
    resolver: Box<dyn HostResolver>,
    clock: Box<dyn Clock>,
    settings: Mutex<AgentSettings>,
    next_request_id: AtomicU64,
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").field("settings", &self.settings()).finish_non_exhaustive()
    }
}

/// What a connection contributes to a sign request.
struct Context<'a> {
    transport: Transport,
    requester: &'a Requester,
    binds: &'a SessionBinds,
}

/// A request after classification, with everything the prompt and the audit show.
struct Described {
    /// The origin the engine checks and burst grants are scoped to.
    origin: Origin,
    /// Every origin that has to be allowed: each forwarding hop, and `wsl` when the path
    /// starts there.
    required_origins: Vec<Origin>,
    /// The origin as the audit log writes it: the origin's label, with the distribution
    /// for a request from WSL (`wsl:Ubuntu`).
    audit_origin: String,
    prompt_origin: proto::Origin,
    action: proto::Action,
    purpose_label: String,
    host_label: Option<String>,
}

impl Described {
    /// Whether `policy` allows every hop of a forwarded path, not only the last one: a key
    /// that trusts one bastion does not thereby trust whatever that bastion forwards.
    fn is_allowed_by(&self, policy: &KeyPolicy) -> bool {
        self.required_origins.iter().all(|origin| policy.allows_origin(origin))
    }
}

/// What signs a request once it may be signed: the decrypted private key, or the device
/// that keeps it.
enum KeyAtHand<'entry> {
    /// The private key in OpenSSH binary encoding.
    Material(SecretBytes),
    /// The key's device, asked for the signature.
    Device(&'entry dyn SigningSource),
}

impl<'entry> KeyAtHand<'entry> {
    /// The key of `entry` as the agent can have it without a secret: the device of a
    /// device key, or what the source gives for `secret`.
    fn unlock(entry: &'entry KeyEntry, secret: Option<&str>) -> Result<Self, UnlockError> {
        match &entry.source {
            KeyBacking::PrivateKey(source) => source.unlock(secret).map(Self::Material),
            KeyBacking::Device(device) => Ok(Self::Device(&**device)),
        }
    }
}

struct Approved<'entry> {
    /// The key a secret or a quick unlock opened. `None` after a click, which opens nothing:
    /// the key is opened once everything else about the request is settled.
    key: Option<KeyAtHand<'entry>>,
    /// [`State::locks_of`] the key as the work that a later lock ends began: the check of the
    /// secret, or the question for a click.
    locks_seen: u64,
    /// The retention to apply, when the approval unlocked the key.
    retain: Option<Retention>,
    /// How long the requesting process is allowed without another dialog, when the user
    /// chose that. It is the duration the dialog showed, which a longer one set while it was
    /// open does not change.
    burst: Option<Duration>,
    /// The process the signing session the user chose is anchored on.
    session: Option<SessionAnchor>,
    /// True when a quick unlock (Windows Hello) opened the key and the user typed no
    /// secret: the audit log names that approval instead of the secret.
    by_quick_unlock: bool,
}

/// A lock of the key came after the approval of its use began, and wins over it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LockedMeanwhile;

impl Approved<'_> {
    /// Cuts what the approval allows beyond this signature down to what `policy` allows:
    /// no retention past its ceiling, and no burst when it forbids one.
    fn limit_to(&mut self, policy: &KeyPolicy) {
        // A gate that asks for the secret every time keeps nothing, whatever the ceiling.
        let ceiling =
            if policy.gate.retypes_secret() { Retention::Never } else { policy.max_retain };
        self.retain = self.retain.map(|retain| retain.min(ceiling));
        if policy.gate != Gate::Confirm || policy.sign_session.is_zero() {
            self.session = None;
        }
        if !policy.burst {
            self.burst = None;
        }
    }
}

/// The policy to decide with: the one the key's source vouches for now, or else the one
/// the key was listed with. See [`crate::key::KeySource::policy_now`].
fn policy_in_effect(entry: &KeyEntry) -> Cow<'_, KeyPolicy> {
    entry.source.policy_now().map_or(Cow::Borrowed(&entry.policy), Cow::Owned)
}

/// What follows a key's name in the comment of its certificate in `ssh-add -l`, so the two
/// identities of one key can be told apart.
const CERTIFICATE_COMMENT_MARKER: &str = " [cert]";

/// The certificate of `entry` that can be offered at `unix_now`: one for this key, a user
/// certificate, inside its validity window. Anything else is no certificate, and the plain
/// key is served all the same: a bad certificate never takes the key away.
fn offered_certificate(entry: &KeyEntry, unix_now: u64) -> Option<Arc<UserCertificate>> {
    match entry.certificate.as_ref()?.current() {
        CertificateReading::Found(certificate) if certificate.validity_at(unix_now).is_valid() => {
            Some(certificate)
        }
        _ => None,
    }
}

/// What `entry`'s certificate source holds at `unix_now`, for the status.
fn certificate_status(entry: &KeyEntry, unix_now: u64) -> Option<CertificateStatus> {
    match entry.certificate.as_ref()?.current() {
        CertificateReading::Absent => None,
        CertificateReading::Found(certificate) => {
            let validity = certificate.validity_at(unix_now);
            Some(CertificateStatus::Found { certificate, validity })
        }
        CertificateReading::Unusable(reason) => Some(CertificateStatus::Unusable { reason }),
    }
}

impl KeyEntry {
    /// The policy the agent would decide with if it served this entry now: what
    /// [`Agent::statuses`] reports for a served key.
    #[must_use]
    pub fn policy_in_effect(&self) -> KeyPolicy {
        policy_in_effect(self).into_owned()
    }
}

impl Agent {
    /// Creates an agent with no keys.
    #[must_use]
    pub fn new(
        settings: AgentSettings,
        approver: Box<dyn Approver>,
        audit: Box<dyn AuditSink>,
        resolver: Box<dyn HostResolver>,
        clock: Box<dyn Clock>,
    ) -> Self {
        Self {
            state: Mutex::new(State::default()),
            prompt_turn: Mutex::new(()),
            retention_changed: Condvar::new(),
            keys_watcher: Mutex::new(None),
            timing_watcher: Mutex::new(None),
            approver,
            audit,
            resolver,
            clock,
            settings: Mutex::new(settings),
            next_request_id: AtomicU64::new(1),
        }
    }

    /// The settings in effect.
    #[must_use]
    pub fn settings(&self) -> AgentSettings {
        *self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Who can ask the user right now.
    #[must_use]
    pub fn prompter(&self) -> Prompter {
        self.approver.available()
    }

    /// Who would ask a request's question that wants a typed secret: the dialog when it
    /// can open, else `terminal`, the terminal the requesting client offered.
    #[must_use]
    pub fn prompter_with(&self, terminal: Option<&dyn Approver>) -> Prompter {
        self.approver_for(true, terminal).map_or(Prompter::Unavailable, |(_, prompter)| prompter)
    }

    /// Whether a question asked now would open a dialog that runs the system check of a
    /// quick unlock: the graphical prompter is there and runs it.
    #[must_use]
    pub fn dialog_runs_quick_unlock(&self) -> bool {
        self.approver.available() == Prompter::Graphical
            && self.approver.supports().quick_unlock_check
    }

    /// The approver for a question, and which kind it is. The dialog wins whenever it can
    /// open. The terminal is a fallback for a typed secret only: its client is a program
    /// like any other, and only a secret proves the user is there.
    fn approver_for<'a>(
        &'a self,
        needs_secret: bool,
        terminal: Option<&'a dyn Approver>,
    ) -> Option<(&'a dyn Approver, Prompter)> {
        match self.approver.available() {
            Prompter::Unavailable => terminal
                .filter(|terminal| needs_secret && terminal.available() == Prompter::Terminal)
                .map(|terminal| (terminal, Prompter::Terminal)),
            available => Some((&*self.approver, available)),
        }
    }

    /// Replaces the settings, after a configuration load. A dialog that is already open
    /// keeps the timeout it was opened with. A shorter burst also ends the grants in force
    /// that much sooner, and holds for one chosen in a dialog that is open.
    pub fn set_settings(&self, settings: AgentSettings) {
        *self.settings.lock().unwrap_or_else(PoisonError::into_inner) = settings;
        // After the settings: a grant made from here on reads the new ones.
        self.state().grants.end_within(settings.burst, self.clock.now());
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A panic while the lock was held leaves plain data behind, nothing half-updated
        // that would be unsafe to keep using.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Calls `watcher` after each change that [`Agent::statuses`] would show: a key
    /// unlocked, locked or run out, and a new key set. It replaces the watcher before it.
    ///
    /// It runs on the thread that made the change, which may be serving a signature, so
    /// it should return at once. It may call the agent: no lock of the agent is held.
    pub fn watch_keys(&self, watcher: KeysWatcher) {
        *self.keys_watcher.lock().unwrap_or_else(PoisonError::into_inner) = Some(watcher);
    }

    /// Calls `watcher` with the time each step of a signature took: the open of a sealed
    /// retained key, and the signature. It replaces the watcher before it, and runs on the
    /// signing thread, so it should return at once.
    pub fn watch_timings(&self, watcher: TimingWatcher) {
        *self.timing_watcher.lock().unwrap_or_else(PoisonError::into_inner) = Some(watcher);
    }

    /// Waits for the dialog in front of this one, if any, and takes the turn.
    fn wait_for_turn(&self) -> MutexGuard<'_, ()> {
        scrub_before_waiting();
        self.prompt_turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the timing watcher about one step. The caller holds no lock of the agent.
    fn timed(&self, timing: SignTiming<'_>) {
        let watcher = self.timing_watcher.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(watcher) = watcher {
            watcher(timing);
        }
    }

    /// Tells the watcher that the keys changed. The caller holds no lock of the agent.
    fn keys_changed(&self) {
        let watcher = self.keys_watcher.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(watcher) = watcher {
            watcher();
        }
    }

    /// Replaces the key set, after a configuration load or a vault sync. A key that is in
    /// both sets, by fingerprint and kind, stays unlocked, for no longer than its new
    /// policy allows counted from now.
    pub fn replace_keys(&self, entries: Vec<KeyEntry>) {
        let now = self.clock.now();
        // Read before the state is locked, as `policy_in_effect` asks the key's source.
        let served: Vec<BurstKey> =
            entries.iter().map(|entry| BurstKey::of(entry, &policy_in_effect(entry))).collect();
        let mut state = self.state();
        let mut previous = std::mem::take(&mut state.slots);
        // A policy that changed, whichever way, ends the key's bursts and signing sessions, and
        // so does a key that is gone. A burst is held against the policy it was approved under,
        // not the one its key was listed with: the unlock of a vault replaces the second, and
        // the burst chosen in that dialog stays.
        state.grants.revoke_where(|grant| !served.contains(grant));
        for slot in &previous {
            let kept = entries.iter().any(|entry| {
                entry.public.fingerprint == slot.entry.public.fingerprint
                    && entry.policy == slot.entry.policy
            });
            if !kept {
                state.sessions.revoke(&slot.entry.public.fingerprint);
            }
        }
        for entry in &entries {
            let fingerprint = &entry.public.fingerprint;
            if !previous.iter().any(|slot| slot.entry.public.fingerprint == *fingerprint) {
                // No lock reached the key while it was gone, so its return counts as one.
                *state.locks.entry(fingerprint.clone()).or_default() += 1;
            }
        }
        state.slots = entries
            .into_iter()
            .map(|entry| {
                let retained = previous
                    .iter_mut()
                    .find(|slot| {
                        slot.entry.public.blob == entry.public.blob && slot.entry.kind == entry.kind
                    })
                    // A tighter policy may forbid what was retained under the old one.
                    .filter(|_| {
                        entry.policy.max_retain > Retention::Never
                            && !entry.policy.gate.retypes_secret()
                    })
                    .and_then(|slot| slot.retained.take())
                    .map(|retained| retained.ending_within(entry.policy.max_retain, now));
                Slot { entry: Arc::new(entry), retained }
            })
            .collect();
        // A deadline may have moved closer; whoever sleeps until the next one looks again.
        self.retention_changed.notify_all();
        drop(state);
        self.keys_changed();
    }

    /// The keys and their states.
    #[must_use]
    pub fn statuses(&self) -> Vec<KeyStatus> {
        let now = self.clock.now();
        let unix_now = self.clock.unix_now();
        let slots: Vec<(Arc<KeyEntry>, KeyState)> = self
            .state()
            .slots
            .iter()
            .map(|slot| {
                let state = match &slot.retained {
                    Some(retained) if retained.is_live(now) => {
                        KeyState::Unlocked { remaining: retained.remaining(now) }
                    }
                    _ if matches!(slot.entry.source, KeyBacking::Device(_)) => KeyState::OnDevice,
                    _ if slot.entry.source.is_ready() => KeyState::Unlocked { remaining: None },
                    _ => KeyState::Locked,
                };
                (Arc::clone(&slot.entry), state)
            })
            .collect();
        // Outside the lock: a certificate source may stat or read a file.
        slots
            .into_iter()
            .map(|(entry, state)| KeyStatus {
                name: entry.name.clone(),
                public: entry.public.clone(),
                kind: entry.kind,
                state,
                protection: entry.source.protection(),
                policy: policy_in_effect(&entry).into_owned(),
                certificate: certificate_status(&entry, unix_now),
            })
            .collect()
    }

    /// The signing sessions in force, with each key under its configured name.
    #[must_use]
    pub fn sign_sessions(&self) -> Vec<SessionInForce<String>> {
        let entries: Vec<Arc<KeyEntry>> =
            self.state().slots.iter().map(|slot| Arc::clone(&slot.entry)).collect();
        let served: Vec<(&KeyEntry, KeyPolicy)> =
            entries.iter().map(|entry| (&**entry, policy_in_effect(entry).into_owned())).collect();
        let now = self.clock.now();
        let unix_now = self.clock.unix_now();
        let in_force = self.state().sessions.in_force(now, unix_now, |fingerprint, approved| {
            served.iter().any(|(entry, policy)| {
                entry.public.fingerprint == *fingerprint && policy == approved
            })
        });
        in_force
            .into_iter()
            .filter_map(|mut session| {
                let (entry, _) = served
                    .iter()
                    .find(|(entry, _)| entry.public.fingerprint == session.scope.key)?;
                session.scope.key = entry.name.clone();
                Some(session)
            })
            .collect()
    }

    /// Checks `secret` against what protects the key with `fingerprint` at rest, without
    /// keeping anything: the key decrypted to prove it is wiped at once, and the key's
    /// state is unchanged.
    ///
    /// The key is found by fingerprint, not by name: a reload while a dialog is open can
    /// give the name to another key, and the proof has to be for the key that was shown.
    ///
    /// # Errors
    ///
    /// [`UnlockError::WrongSecret`] for a wrong secret; [`UnlockError::Unavailable`] when no
    /// key has that fingerprint or its source cannot be read.
    pub fn check_key_secret(&self, fingerprint: &str, secret: &str) -> Result<(), UnlockError> {
        let entry =
            self.entry_where(|entry| entry.public.fingerprint == fingerprint).ok_or_else(|| {
                UnlockError::Unavailable(format!(
                    "(key): expected the fingerprint of a served key | received: {fingerprint:?}"
                ))
            })?;
        match entry.source.private_key_source() {
            Some(source) => source.unlock(Some(secret)).map(drop),
            None => Err(UnlockError::Unavailable(format!(
                "(key {}): expected a key with a secret to check | received: a key its device keeps",
                entry.name
            ))),
        }
    }

    /// The first served key `matches` picks.
    fn entry_where(&self, matches: impl Fn(&KeyEntry) -> bool) -> Option<Arc<KeyEntry>> {
        let state = self.state();
        state.slots.iter().find(|slot| matches(&slot.entry)).map(|slot| Arc::clone(&slot.entry))
    }

    /// Locks one key by name, or every key, because the user asked. Returns how many were
    /// unlocked. See [`Agent::lock_recording`].
    pub fn lock(&self, name: Option<&str>) -> usize {
        self.lock_recording(name, lock_event(LOCKED_BY_USER))
    }

    /// Locks one key by name, or every key, and records `record` once if that locked
    /// anything: the caller says why and for whom (reason, origin, process), and the
    /// agent fills in which keys. Returns how many were unlocked.
    pub fn lock_recording(&self, name: Option<&str>, record: AuditEvent) -> usize {
        let locked = self.lock_where(|entry| name.is_none_or(|name| entry.name == name));
        self.record_lock(&locked, record);
        locked.len()
    }

    /// Locks every key whose policy lists `event`. Returns how many were unlocked.
    pub fn relock(&self, event: RelockEvent) -> usize {
        let locked = self.lock_where(|entry| entry.policy.relock_on.contains(&event));
        self.record_lock(&locked, lock_event(&event.to_string()));
        locked.len()
    }

    /// Records one lock that locked `locked`, nothing when it locked nothing. One key is
    /// named, with its fingerprint; several leave the subject empty, which reads as "the
    /// keys", so that locking everything stays one record whatever the number.
    fn record_lock(&self, locked: &[LockedKey], record: AuditEvent) {
        let event = match locked {
            [] => return,
            [key] => AuditEvent {
                subject: Some(key.name.clone()),
                subject_id: Some(key.fingerprint.clone()),
                ..record
            },
            _ => AuditEvent { subject: None, subject_id: None, ..record },
        };
        self.audit.record(event);
    }

    /// Locks the keys `matches` picks, and returns those that were unlocked. It counts for the
    /// others too: a request that is waiting, or checking a secret, ends with it.
    fn lock_where(&self, matches: impl Fn(&KeyEntry) -> bool) -> Vec<LockedKey> {
        let mut state = self.state();
        let mut locked = Vec::new();
        let mut revoked = Vec::new();
        for slot in state.slots.iter_mut().filter(|slot| matches(&slot.entry)) {
            if slot.retained.take().is_some() {
                locked.push(LockedKey::of(&slot.entry));
            }
            revoked.push(slot.entry.public.fingerprint.clone());
        }
        for fingerprint in revoked {
            state.revoke_grants(&fingerprint);
            *state.locks.entry(fingerprint).or_default() += 1;
        }
        drop(state);
        if !locked.is_empty() {
            self.keys_changed();
        }
        locked
    }

    /// Wipes keys whose retention ran out and returns when the next one will, so the
    /// caller's timer can sleep exactly that long. Retention is also checked at every use;
    /// the sweep exists so an expired key does not sit in memory until then.
    pub fn sweep(&self) -> Option<Instant> {
        let swept = Self::sweep_locked(&mut self.state(), self.clock.now());
        self.after_sweep(&swept);
        swept.next_expiry
    }

    /// Records and announces what a sweep wiped, with `state` unlocked.
    fn after_sweep(&self, swept: &Sweep) {
        if swept.expired.is_empty() {
            return;
        }
        self.record_lock(&swept.expired, lock_event(LOCKED_BY_EXPIRY));
        self.keys_changed();
    }

    /// Wipes expired keys, then sleeps until the next one expires, a key is retained, or
    /// `longest_wait` has passed, whichever comes first.
    ///
    /// A thread that calls this in a loop wipes every key within moments of its expiry
    /// and otherwise stays asleep: with nothing retained it wakes once per `longest_wait`.
    pub fn sweep_and_wait(&self, longest_wait: Duration) {
        let now = self.clock.now();
        let mut state = self.state();
        let swept = Self::sweep_locked(&mut state, now);
        if !swept.expired.is_empty() {
            // Told without the lock, since the watcher may call the agent. The caller's
            // loop comes back for the wait.
            drop(state);
            self.after_sweep(&swept);
            return;
        }
        let wait = swept
            .next_expiry
            .map_or(longest_wait, |next| next.saturating_duration_since(now).min(longest_wait));
        // The lock is released only inside the wait, so a retention applied after the
        // sweep above cannot slip by unnoticed.
        drop(
            self.retention_changed
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    fn sweep_locked(state: &mut State, now: Instant) -> Sweep {
        let mut swept = Sweep { next_expiry: None, expired: Vec::new() };
        for slot in &mut state.slots {
            match slot.retained.as_ref().and_then(|retained| retained.expires_at) {
                Some(expires_at) if expires_at <= now => {
                    slot.retained = None;
                    swept.expired.push(LockedKey::of(&slot.entry));
                }
                Some(expires_at) => {
                    swept.next_expiry =
                        Some(swept.next_expiry.map_or(expires_at, |next| next.min(expires_at)));
                }
                None => {}
            }
        }
        swept
    }

    /// The identities to list, in configuration order: each key, then the certificate that
    /// can be offered with it, if there is one. A certificate that has expired, has not
    /// started or cannot be used is left out, and the key is listed all the same.
    ///
    /// A certificate source is asked here, so a certificate file that was renewed is the one
    /// listed. Asking costs one `stat` per key with a certificate file.
    #[must_use]
    pub fn identities(&self) -> Vec<(Vec<u8>, String)> {
        let entries: Vec<Arc<KeyEntry>> =
            self.state().slots.iter().map(|slot| Arc::clone(&slot.entry)).collect();
        let unix_now = self.clock.unix_now();
        let mut identities = Vec::with_capacity(entries.len());
        for entry in entries {
            identities.push((entry.public.blob.clone(), entry.name.clone()));
            if let Some(certificate) = offered_certificate(&entry, unix_now) {
                identities.push((
                    certificate.blob.clone(),
                    format!("{}{CERTIFICATE_COMMENT_MARKER}", entry.name),
                ));
            }
        }
        identities
    }

    /// Opens the per-connection state for a client that just connected.
    #[must_use]
    pub fn connect(&self, transport: Transport, requester: Requester) -> Connection<'_> {
        Connection { agent: self, transport, requester, binds: SessionBinds::default() }
    }

    fn sign(
        &self,
        context: &Context<'_>,
        key_blob: &[u8],
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, Refusal> {
        let process = context.requester.process.as_ref().map(audit_process);
        let mut event =
            AuditEvent { process, ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused) };

        let algorithm = key_blob_algorithm(key_blob).ok();
        // A certificate stands for the key it certifies: the signature is made with that key
        // and checked against that key's policy. The certificate adds no permission, so it
        // changes nothing below but what the dialog and the audit record say.
        //
        // Clients differ in how they name it. Some ask to sign with the certificate's blob.
        // OpenSSH asks to sign with the plain key and puts the certificate in the data it
        // signs, which is where the login names the key the server will check. In both the
        // data decides, so the certificate is read from whichever of the two carries it.
        let sign_data = SignData::classify(data);
        let certificate_blob = match &sign_data {
            _ if algorithm.is_some_and(is_certificate_algorithm) => Some(key_blob),
            SignData::UserAuth(login)
                if key_blob_algorithm(login.key_blob).is_ok_and(is_certificate_algorithm) =>
            {
                Some(login.key_blob)
            }
            _ => None,
        };
        let certificate = match certificate_blob.map(UserCertificate::from_blob) {
            None => None,
            Some(Ok(certificate)) => Some(certificate),
            // A host certificate is not something a login signs with.
            Some(Err(CertificateError::NotUserCertificate)) => {
                return Err(self.refuse(event, AuditOutcome::Refused, "unsupported-key-type"));
            }
            Some(Err(_)) => return Err(self.refuse(event, AuditOutcome::Refused, "unknown-key")),
        };
        let listed_blob =
            certificate.as_ref().map_or(key_blob, |certificate| &certificate.key_blob);
        // A request for one key whose data names the certificate of another would sign
        // with the second key's policy under the first key's name.
        if certificate_blob.is_some()
            && certificate_blob != Some(key_blob)
            && listed_blob != key_blob
        {
            return Err(self.refuse(event, AuditOutcome::Refused, Violation::KeyMismatch.as_str()));
        }
        let Some(entry) = self.entry_where(|entry| entry.public.blob == listed_blob) else {
            return Err(self.refuse(event, AuditOutcome::Refused, "unknown-key"));
        };
        event.subject = Some(entry.name.clone());
        event.subject_id = Some(entry.public.fingerprint.clone());
        // The certificate is whatever the client put in the request or the data. It is the
        // one chaveiro serves when it is the one the key's source holds; any other is the
        // client's own (`CertificateFile` of `ssh`), which is not refused, since the
        // signature is the key's either way, but is not shown as chaveiro's.
        let configured = certificate.as_ref().is_none_or(|presented| {
            matches!(
                entry.certificate.as_ref().map(|source| source.current()),
                Some(CertificateReading::Found(served)) if served.blob == presented.blob
            )
        });
        if let Some(certificate) = &certificate {
            event.certificate = Some(AuditCertificate {
                key_id: certificate.key_id.clone(),
                serial: certificate.serial,
                authority: certificate.authority.clone(),
                configured,
            });
            // Never offered outside its window, and not signed for outside it either: the
            // server would refuse the login, and the dialog would ask about one that cannot
            // work.
            let reason = match certificate.validity_at(self.clock.unix_now()) {
                Validity::Valid { .. } => None,
                Validity::NotYetValid { .. } => Some("certificate-not-yet-valid"),
                Validity::Expired { .. } => Some("certificate-expired"),
            };
            if let Some(reason) = reason {
                return Err(self.refuse(event, AuditOutcome::Refused, reason));
            }
        }

        // The key's own encoding says whether it is RSA: a certificate's names the
        // certificate algorithm, and the signature is the plain key's.
        if is_rsa_key_blob(listed_blob) && !flags.rsa_sha2_256() && !flags.rsa_sha2_512() {
            return Err(self.refuse(event, AuditOutcome::Refused, "sha1-refused"));
        }

        // The key the data names is the one the request names, or the certificate that
        // holds it: `classify` compares the two.
        let classified = match context.binds.classify(
            context.transport,
            certificate_blob.unwrap_or(key_blob),
            &sign_data,
            context.requester.is_ssh_client,
            self.clock.unix_now(),
        ) {
            Ok(classified) => classified,
            Err(violation) => {
                return Err(self.refuse(event, AuditOutcome::Refused, violation.as_str()));
            }
        };
        let described = self.describe(
            &classified,
            context.requester.distribution.as_deref(),
            context.requester.container.as_ref(),
            certificate.as_ref().map(|certificate| (certificate, configured)),
        );
        event.purpose = Some(described.purpose_label.clone());
        event.host.clone_from(&described.host_label);
        event.origin = Some(described.audit_origin.clone());

        let allows_every_hop = |policy: &KeyPolicy| described.is_allowed_by(policy);

        let lineage = context.requester.lineage.as_ref();
        let process = lineage.map(|lineage| &lineage.process);
        let mut turn: Option<MutexGuard<'_, ()>> = None;
        // Set when a key that looked at hand did not open: its secret is then asked for.
        let mut secret_owed = false;
        loop {
            // Looked up again on every round: a reload while this request waited in line may
            // have given the key another policy, or dropped it.
            let Some(entry) = self.entry_where(|entry| entry.public.blob == listed_blob) else {
                return Err(self.refuse(event, AuditOutcome::Refused, "unknown-key"));
            };
            event.subject = Some(entry.name.clone());
            // Before anything says that the key is at hand: a lock from here on counts.
            let locks_seen = self.state().locks_of(&entry);
            let about = DialogAbout::signature(&entry);
            // A dialog in front of this one may also have unlocked the vault, and with it the
            // policy this key really carries.
            let mut policy = policy_in_effect(&entry);
            if !allows_every_hop(&policy) {
                // A locked vault's key may yet allow this path; ask for the unlock under
                // the origins its local entry names, and judge by the real policy after.
                match unlock_offered_under(&entry, &policy) {
                    Some(provisional) if allows_every_hop(&provisional) => {
                        policy = Cow::Owned(provisional);
                    }
                    _ => {
                        return Err(self.refuse(
                            event,
                            AuditOutcome::Refused,
                            "origin-not-allowed",
                        ));
                    }
                }
            }
            let now = self.clock.now();
            let at_hand = !secret_owed && self.is_at_hand(&entry);
            let session_granted = self.session_covers(&entry, &described, lineage, &policy, now);
            let burst_granted = session_granted
                || self.burst_covers(&entry, &described.origin, lineage, &policy, now);
            let decision = decide(&UseRequest {
                policy: &policy,
                origin: &described.origin,
                protection: entry.source.protection(),
                material: if at_hand { Material::Ready } else { Material::Locked },
                burst_granted,
                prompter: self.approver.available(),
            });
            match decision {
                Decision::Deny(reason) => {
                    return Err(self.refuse(event, AuditOutcome::Refused, reason.as_str()));
                }
                Decision::Proceed => {
                    // A device may still ask for its PIN, so its key observes a pause too, and
                    // before the device is spoken to.
                    if matches!(entry.source, KeyBacking::Device(_))
                        && let Some(retry) = self.paused_retry(&about, process)
                    {
                        return Err(self.refuse_paused(event, retry));
                    }
                    let key = match self.open_key(&entry) {
                        Ok(key) => key,
                        // It locked since, or will not open: decide again, as for a locked key.
                        Err(UnlockError::SecretRequired) if !secret_owed => {
                            secret_owed = true;
                            continue;
                        }
                        Err(error) => {
                            let reason = unlock_reason(&error);
                            return Err(self.refuse(event, AuditOutcome::Failed, reason));
                        }
                    };
                    let approval = match policy.gate {
                        Gate::None => "none",
                        _ if session_granted => "sign-session",
                        _ if burst_granted => "burst",
                        _ => "none",
                    };
                    let pins = PinDialog {
                        agent: self,
                        approver: &*self.approver,
                        entry: &entry,
                        described: &described,
                        requester: context.requester,
                        // The dialog turn may be held from an earlier round.
                        holds_turn: turn.is_some(),
                        locks_seen,
                        refusal: OnceLock::new(),
                    };
                    return self.finish(event, &key, data, flags, approval, cancelled, &pins);
                }
                Decision::Ask(_) if turn.is_none() => {
                    // Refused a moment ago: no dialog, and no wait in line for one.
                    if let Some(retry) = self.paused_retry(&about, process) {
                        return Err(self.refuse_paused(event, retry));
                    }
                    // Wait for the dialog in front of this one, then decide again: its
                    // answer may have unlocked the key or granted a burst.
                    turn = Some(self.wait_for_turn());
                    // The client may have given up while it waited in line. Its dialog
                    // would ask about a request nobody is waiting for.
                    if cancelled() {
                        return Err(self.refuse(event, AuditOutcome::Denied, "cancelled"));
                    }
                    // The dialog in front may have been this process's, refused.
                    if let Some(retry) = self.paused_retry(&about, process) {
                        return Err(self.refuse_paused(event, retry));
                    }
                }
                Decision::Ask(plan) => {
                    let mut approved = match self.prompt(
                        &*self.approver,
                        &entry,
                        &described,
                        context.requester,
                        &plan,
                        at_hand,
                        locks_seen,
                        cancelled,
                    ) {
                        Ok(approved) => approved,
                        Err((outcome, reason)) => {
                            if reason == USER_DENIED {
                                self.pause_after_denial(about, process);
                            }
                            return Err(self.refuse(event, outcome, reason));
                        }
                    };
                    // The secret typed into this dialog may have unlocked more than the
                    // key: the policy it was asked under was the cautious one of a locked
                    // vault. What the user approved still has to pass the real one. The
                    // gate is settled: the strongest secret was just typed for this very
                    // request, or a quick unlock opened the key and the dialog asked for
                    // the secret too where the gate wants it. Origins, the prompt mode and
                    // the limits are not settled. A reload while the dialog was open counts the
                    // same way, so the key is looked up again.
                    let Some(served) = self.entry_where(|entry| entry.public.blob == listed_blob)
                    else {
                        return Err(self.refuse(event, AuditOutcome::Refused, "unknown-key"));
                    };
                    // Before the policy: that of a vault that locked is the cautious one again,
                    // which would be named as the reason.
                    if self.locked_since(&served, approved.locks_seen) {
                        return Err(self.refuse(event, AuditOutcome::Refused, LOCKED_MEANWHILE));
                    }
                    let revealed = policy_in_effect(&served);
                    if *revealed != *policy {
                        if !allows_every_hop(&revealed) {
                            return Err(self.refuse(
                                event,
                                AuditOutcome::Refused,
                                "origin-not-allowed",
                            ));
                        }
                        let again = decide(&UseRequest {
                            policy: &revealed,
                            origin: &described.origin,
                            protection: served.source.protection(),
                            material: Material::Ready,
                            burst_granted: false,
                            prompter: self.approver.available(),
                        });
                        if let Decision::Deny(reason) = again {
                            return Err(self.refuse(event, AuditOutcome::Refused, reason.as_str()));
                        }
                        approved.limit_to(&revealed);
                    }
                    // A click and a quick unlock were judged by the policy the dialog read. A
                    // sync since may have tightened the gate to one that wants the secret
                    // typed, which neither proves.
                    if (approved.by_quick_unlock || plan.ask == Ask::Confirm)
                        && self.secret_still_owed(&served, &described, context.requester, &revealed)
                    {
                        return Err(self.refuse(event, AuditOutcome::Refused, GATE_TIGHTENED));
                    }
                    let key = match approved.key.take() {
                        Some(key) => key,
                        None => match self.open_key(&served) {
                            Ok(key) => key,
                            // Its time to stay unlocked ran out during the dialog, or it will
                            // not open: the secret is asked for next, in this request's turn.
                            Err(UnlockError::SecretRequired) if !secret_owed => {
                                secret_owed = true;
                                continue;
                            }
                            Err(error) => {
                                let reason = unlock_reason(&error);
                                return Err(self.refuse(event, AuditOutcome::Failed, reason));
                            }
                        },
                    };
                    // Retention and burst count from the answer, not from when the dialog
                    // opened: time spent typing is not time the key was usable.
                    let applied = self.apply(
                        &served,
                        &key,
                        &described.origin,
                        session_namespace(&described),
                        lineage,
                        &approved,
                        &revealed,
                        self.clock.now(),
                    );
                    if applied.is_err() {
                        return Err(self.refuse(event, AuditOutcome::Refused, LOCKED_MEANWHILE));
                    }
                    drop(turn);
                    let approval = match plan.ask {
                        _ if approved.by_quick_unlock => "quick-unlock",
                        Ask::Confirm => "confirm",
                        Ask::Passphrase => "passphrase",
                        Ask::MasterPassword => "master-password",
                    };
                    let pins = PinDialog {
                        agent: self,
                        approver: &*self.approver,
                        entry: &served,
                        described: &described,
                        requester: context.requester,
                        holds_turn: false,
                        locks_seen: approved.locks_seen,
                        refusal: OnceLock::new(),
                    };
                    return self.finish(event, &key, data, flags, approval, cancelled, &pins);
                }
            }
        }
    }

    fn refuse(&self, mut event: AuditEvent, outcome: AuditOutcome, reason: &str) -> Refusal {
        event.outcome = outcome;
        event.reason = Some(reason.to_owned());
        self.audit.record(event);
        Refusal { reason: reason.to_owned() }
    }

    /// Refuses a request held back by a pause: recorded for the first retry of the pause,
    /// returned silently for the rest, so a loop does not flood the audit log.
    fn refuse_paused(&self, event: AuditEvent, retry: PausedRetry) -> Refusal {
        match retry {
            PausedRetry::First => self.refuse(event, AuditOutcome::Refused, RECENTLY_DENIED),
            PausedRetry::Later => Refusal { reason: RECENTLY_DENIED.to_owned() },
        }
    }

    /// Which retry this is, when `process` was refused a dialog about `about` a moment
    /// ago. `None` when it may be asked.
    fn paused_retry(
        &self,
        about: &DialogAbout,
        process: Option<&ProcessIdentity>,
    ) -> Option<PausedRetry> {
        let process = process?;
        let now = self.clock.now();
        self.state().refusals.check(about, process, now)
    }

    /// Holds back dialogs about `about` for `process` after the user refused one. Only a
    /// refusal counts: a timeout means nobody was there, and a withdrawn request or a
    /// wrong secret is not the user saying no. A device that reports
    /// [`DeviceError::Refused`] is taken at its word.
    fn pause_after_denial(&self, about: DialogAbout, process: Option<&ProcessIdentity>) {
        if let Some(process) = process {
            let now = self.clock.now();
            self.state().refusals.pause(about, *process, now);
        }
    }

    /// Why the key of `entry`, approved for the request `described`, may not sign it any more:
    /// a reload since then dropped the key or the origin. `None` when it may.
    fn refused_since_reload(
        &self,
        entry: &KeyEntry,
        described: &Described,
    ) -> Option<&'static str> {
        let Some(served) = self.entry_where(|served| served.public.blob == entry.public.blob)
        else {
            return Some("unknown-key");
        };
        (!described.is_allowed_by(&policy_in_effect(&served))).then_some("origin-not-allowed")
    }

    /// Signs with `key`. A device that wants the user's PIN asks for it through `pins`.
    #[expect(clippy::too_many_arguments, reason = "one signature needs all of it")]
    fn finish(
        &self,
        mut event: AuditEvent,
        key: &KeyAtHand<'_>,
        data: &[u8],
        flags: SignFlags,
        approval: &str,
        cancelled: &dyn Fn() -> bool,
        pins: &PinDialog<'_>,
    ) -> Result<Vec<u8>, Refusal> {
        event.approval = Some(approval.to_owned());
        let started = Instant::now();
        let signed = match key {
            // A dialog can take long, and a quick unlock's system prompt runs inside the
            // daemon without watching the client: the client may have gone before the
            // answer. Nobody is there to receive a signature, and the record must not say
            // a key signed for a request that was withdrawn.
            KeyAtHand::Material(_) if cancelled() => Err((AuditOutcome::Denied, "cancelled", None)),
            KeyAtHand::Material(material) => {
                sign(material, data, flags).map_err(|error| match error {
                    SignError::Sha1Refused => (AuditOutcome::Failed, "sha1-refused", None),
                    SignError::CorruptKey(_) => (AuditOutcome::Failed, "corrupt-key", None),
                    SignError::Failed(_) => (AuditOutcome::Failed, "sign-failed", None),
                })
            }
            KeyAtHand::Device(device) => {
                // The agent holds no secret of the key, but a lock takes back what let it sign.
                let locked = || self.locked_since(pins.entry, pins.locks_seen);
                let signed = device.sign_asking(data, flags, &|| cancelled() || locked(), pins);
                // Nor may a signature leave that a lock or a reload forbade while the device
                // waited for a PIN or a touch.
                let refused_since = match pins.refusal.get() {
                    Some(PinRefusal::Reloaded(reason)) => Some(*reason),
                    None if locked() => Some(LOCKED_MEANWHILE),
                    _ if signed.is_ok() => self.refused_since_reload(pins.entry, pins.described),
                    _ => None,
                };
                // A device can take its time: the client may have gone while it waited
                // for a touch. Nobody is there to receive the signature, and the record
                // must not say a key signed for a request that was withdrawn.
                if cancelled() {
                    Err((AuditOutcome::Denied, "cancelled", None))
                } else if let Some(PinRefusal::Paused(retry)) = pins.refusal.get() {
                    return Err(self.refuse_paused(event, *retry));
                } else if let Some(reason) = refused_since {
                    Err((AuditOutcome::Refused, reason, None))
                } else {
                    signed.map_err(|error: DeviceError| {
                        let detail = Some(error.to_string());
                        // The PIN dialog has started the pause already.
                        if pins.refusal.get().is_some() {
                            return (AuditOutcome::Denied, USER_DENIED, detail);
                        }
                        // The system's own prompt (Windows' for a security key, Touch ID) is
                        // refused there, and only the device's answer tells.
                        if matches!(error, DeviceError::Refused(_)) {
                            let lineage = pins.requester.lineage.as_ref();
                            self.pause_after_denial(
                                DialogAbout::signature(pins.entry),
                                lineage.map(|lineage| &lineage.process),
                            );
                        }
                        let outcome = if error.is_refusal() {
                            AuditOutcome::Refused
                        } else {
                            AuditOutcome::Failed
                        };
                        (outcome, error.audit_reason(), detail)
                    })
                }
            }
        };
        let name = event.subject.as_deref().unwrap_or_default();
        self.timed(SignTiming::Signed { key: name, took: started.elapsed() });
        match signed {
            Ok(signature) => {
                event.outcome = AuditOutcome::Allowed;
                self.audit.record(event);
                Ok(signature)
            }
            Err((outcome, reason, detail)) => {
                event.detail = detail;
                Err(self.refuse(event, outcome, reason))
            }
        }
    }

    /// Whether the key of `entry` could sign without asking for a secret: a device key always
    /// can, and another while it is retained or its source is unlocked. Nothing is opened, so
    /// that a request which then waits for the user, or is refused, never had the key.
    fn is_at_hand(&self, entry: &Arc<KeyEntry>) -> bool {
        matches!(entry.source, KeyBacking::Device(_))
            || self.retained_remaining(entry).is_some()
            || entry.source.is_ready()
    }

    /// Whether a lock reached the key of `entry` after [`State::locks_of`] said `seen`, when it
    /// was at hand. A vault that locked by itself, which locks no key of the agent, counts
    /// for its keys while it stays locked.
    fn locked_since(&self, entry: &KeyEntry, seen: u64) -> bool {
        self.state().locks_of(entry) != seen
            || (entry.source.protection() == Protection::MasterPassword && !entry.source.is_ready())
    }

    /// The key of `entry`, opened for one signature that was allowed: its device, its
    /// retained copy, or what its source gives without a secret.
    ///
    /// # Errors
    ///
    /// [`UnlockError::SecretRequired`] when it is not at hand, or no longer.
    fn open_key<'entry>(
        &self,
        entry: &'entry Arc<KeyEntry>,
    ) -> Result<KeyAtHand<'entry>, UnlockError> {
        let ready = self
            .open_retained(entry)
            .or_else(|| entry.source.private_key_source().and_then(KeySource::ready));
        match ready {
            Some(material) => Ok(KeyAtHand::Material(material)),
            None => KeyAtHand::unlock(entry, None),
        }
    }

    /// Opens the sealed copy of a retained key whose time has not run out.
    fn open_retained(&self, entry: &Arc<KeyEntry>) -> Option<SecretBytes> {
        let now = self.clock.now();
        let mut state = self.state();
        let slot = state.slot_mut(entry)?;
        let retained = slot.retained.as_ref().filter(|retained| retained.is_live(now))?;
        let started = Instant::now();
        if let Ok(material) = retained.sealed.unseal() {
            let took = started.elapsed();
            drop(state);
            self.timed(SignTiming::OpenedRetained { key: &entry.name, took });
            return Some(material);
        }
        // The sealing backend failed: the key is no longer retained, and the source is asked.
        slot.retained = None;
        drop(state);
        self.keys_changed();
        None
    }

    /// `distribution` is the WSL distribution the requester named, if any. `container` is
    /// set for a requester outside the agent's namespaces. `certificate` is the one a login
    /// presents, shown in its dialog, and whether it is the one served for the key.
    fn describe(
        &self,
        classified: &Classified,
        distribution: Option<&str>,
        container: Option<&ContainerPeer>,
        certificate: Option<(&UserCertificate, bool)>,
    ) -> Described {
        let label = |host: &HostKey, names: &[String]| {
            names.first().cloned().unwrap_or_else(|| host.fingerprint.clone())
        };
        let forwarded_origin = |host: &HostKey| {
            let names = self.resolver.names(host);
            (
                Origin::Forwarded {
                    host_key_fingerprint: host.fingerprint.clone(),
                    host_names: names.clone(),
                },
                names,
            )
        };

        let (mut origin, mut required_origins, mut prompt_origin) = match &classified.route {
            Route::Direct(Transport::Local) => {
                (Origin::Local, vec![Origin::Local], proto::Origin::Local)
            }
            Route::Direct(Transport::Wsl) => (
                Origin::Wsl,
                vec![Origin::Wsl],
                proto::Origin::Wsl { distribution: distribution.map(ToOwned::to_owned) },
            ),
            Route::Unknown => (Origin::Unknown, vec![Origin::Unknown], proto::Origin::Unknown),
            Route::Forwarded { transport, hops } => {
                let mut required: Vec<Origin> = Vec::new();
                if *transport == Transport::Wsl {
                    required.push(Origin::Wsl);
                }
                let mut labels: Vec<String> = Vec::new();
                let mut last: Option<(Origin, proto::Origin)> = None;
                for (index, hop) in hops.iter().enumerate() {
                    let (hop_origin, names) = forwarded_origin(hop);
                    required.push(hop_origin.clone());
                    if index + 1 == hops.len() {
                        last = Some((
                            hop_origin,
                            proto::Origin::Forwarded {
                                host: names.first().cloned(),
                                host_key_fingerprint: hop.fingerprint.clone(),
                                through: std::mem::take(&mut labels),
                            },
                        ));
                    } else {
                        labels.push(label(hop, &names));
                    }
                }
                // A forwarded route always has a hop; an empty one is treated as unknown.
                let (origin, prompt_origin) =
                    last.unwrap_or((Origin::Unknown, proto::Origin::Unknown));
                (origin, required, prompt_origin)
            }
        };
        // A requester outside the agent's namespaces is in a container whatever its binds
        // say: they say which host a login goes to, not where the process runs. A key has to
        // allow `container` for it, and `local` does not stand in. Through forwarding, the
        // container carries the request of a host, which stays the origin shown: both the
        // hops and the container have to be allowed, as with a request relayed from WSL.
        if let Some(peer) = container {
            required_origins.retain(|required| *required != Origin::Local);
            required_origins.insert(0, Origin::Container);
            if !matches!(classified.route, Route::Forwarded { .. }) {
                origin = Origin::Container;
                prompt_origin = proto::Origin::Container {
                    container: peer.name.clone(),
                    namespace: peer.namespace.clone(),
                };
            }
        }

        let (action, purpose_label, host_label) = match &classified.purpose {
            Purpose::Login { user, host, .. } => {
                let names = host.as_ref().map(|host| self.resolver.names(host)).unwrap_or_default();
                (
                    proto::Action::SshLogin {
                        user: user.clone(),
                        host: names.first().cloned(),
                        host_key_fingerprint: host.as_ref().map(|host| host.fingerprint.clone()),
                        certificate: certificate.map(|(certificate, configured)| {
                            proto::LoginCertificate {
                                key_id: certificate.key_id.clone(),
                                principals: certificate.principals.clone(),
                                valid_before: (certificate.valid_before != u64::MAX)
                                    .then_some(certificate.valid_before),
                                client_presented: !configured,
                            }
                        }),
                    },
                    format!("login {user}"),
                    host.as_ref().map(|host| label(host, &names)),
                )
            }
            Purpose::Signature { namespace } => (
                proto::Action::SshSignature { namespace: namespace.clone() },
                format!("signature {namespace}"),
                None,
            ),
            Purpose::Unrecognized => {
                (proto::Action::SshUnrecognized, "unrecognized".to_owned(), None)
            }
        };
        let audit_origin = match (&origin, distribution, container) {
            (Origin::Wsl, Some(distribution), _) => format!("wsl:{distribution}"),
            (Origin::Container, _, Some(peer)) => format!("container:{}", peer.audit_detail()),
            _ => origin.label(),
        };
        Described {
            origin,
            required_origins,
            audit_origin,
            prompt_origin,
            action,
            purpose_label,
            host_label,
        }
    }

    /// Runs one dialog through `approver`. On approval returns what the user chose, and the
    /// key when the answer opened it.
    ///
    /// `at_hand` says that the key needs no secret, and `locks_seen` is [`State::locks_of`] it
    /// from before that was found. A lock since then withdraws a dialog that asks for a click,
    /// which approves the use of a key at hand. One that asks for a secret stays: what is typed
    /// after the lock unlocks again. A lock while a secret is checked wins over it.
    #[expect(clippy::too_many_arguments, reason = "one dialog needs all of it")]
    fn prompt<'entry>(
        &self,
        approver: &dyn Approver,
        entry: &'entry Arc<KeyEntry>,
        described: &Described,
        requester: &Requester,
        plan: &AskPlan,
        at_hand: bool,
        locks_seen: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Approved<'entry>, (AuditOutcome, &'static str)> {
        let id = self.next_request_id.fetch_add(1, Ordering::Relaxed).to_string();
        let settings = self.settings();
        let offered_burst =
            (plan.offer_burst && requester.lineage.is_some()).then_some(settings.burst);
        // A signing session is for the file signatures of one program, never a login.
        let offered_session = plan.offer_sign_session.and_then(|duration| {
            session_namespace(described)?;
            Some((duration, session_anchor(requester.lineage.as_ref()?)?))
        });
        // A dialog that unlocks the key's source may offer a system check beside the field,
        // when the prompter runs it. Taken without waiting: this request holds the dialog
        // turn, and an unlock from the control channel takes the check's turn before it.
        // Not for a request whose path the agent could not tell, whatever the key allows,
        // and not for a key whose listed gate already wants the secret typed: the check
        // could unlock, but never approve.
        let dialog_unlocks = plan.ask != Ask::Confirm && !at_hand;
        let supports = approver.supports();
        let offered_session = offered_session
            .filter(|_| supports.sign_session && approver.available() == Prompter::Graphical);
        let QuickUnlockOffer { check, notice } = if dialog_unlocks
            && approver.available() == Prompter::Graphical
            && (supports.quick_unlock_check || supports.daemon_quick_unlock)
            && !matches!(described.origin, Origin::Unknown)
            && !policy_in_effect(entry).gate.retypes_secret()
        {
            entry.source.quick_unlock(&|| true)
        } else {
            QuickUnlockOffer::default()
        };
        // The source picks the kind of check its system runs. A prompter that cannot show
        // that kind gets none, and no notice: it would refuse the whole request. Dropping
        // the offer gives the quick unlock turn back.
        let (check, notice) =
            if check.as_ref().is_some_and(|(check, _)| !approver_takes_check(approver, check.mode))
            {
                (None, None)
            } else {
                (check, notice)
            };
        let (quick_unlock, mut started) = match check {
            Some((check, started)) => (Some(check), Some(started)),
            None => (None, None),
        };
        let check_offered = started.is_some();
        // The unlock record of a check, as the source completes it.
        let unlock_record = AuditEvent {
            origin: Some(described.audit_origin.clone()),
            process: requester.process.as_ref().map(audit_process),
            ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
        };
        let ask = match plan.ask {
            Ask::Confirm => proto::Ask::Confirm,
            Ask::Passphrase => proto::Ask::Passphrase,
            Ask::MasterPassword => proto::Ask::MasterPassword,
        };
        let request = proto::PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: id.clone(),
            ask,
            subject: subject_of(entry),
            action: described.action.clone(),
            origin: described.prompt_origin.clone(),
            process: process_for_prompt(requester, &described.action, &described.prompt_origin),
            retention: plan.retention.as_ref().map(|offer| proto::RetentionChoices {
                choices: offer.choices.iter().map(ToString::to_string).collect(),
                default: offer.default.to_string(),
            }),
            burst_seconds: offered_burst
                .map(|burst| u32::try_from(burst.as_secs()).unwrap_or(u32::MAX)),
            sign_session: offered_session.as_ref().map(|(duration, anchor)| {
                proto::SignSessionOffer {
                    seconds: u32::try_from(duration.as_secs()).unwrap_or(u32::MAX),
                    program: anchor.program.clone(),
                }
            }),
            code_source: None,
            quick_unlock,
            quick_unlock_notice: notice,
            vault: entry.source.vault_name(),
            // Only a dialog that takes the source's secret warns about where it goes.
            unapproved_source: entry.source.unapproved_source().filter(|_| dialog_unlocks),
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: u64::try_from(settings.prompt_timeout.as_millis()).unwrap_or(u64::MAX),
        };

        let chosen_session = |response: &proto::PromptResponse| {
            offered_session
                .as_ref()
                .filter(|_| response.sign_session)
                .map(|(_, anchor)| anchor.clone())
        };
        let locked_before_the_click =
            || plan.ask == Ask::Confirm && self.locked_since(entry, locks_seen);
        let withdrawn = || cancelled() || locked_before_the_click();
        let mut approved: Option<Approved> = None;
        let mut stopped: Option<(AuditOutcome, &'static str)> = None;
        let mut wrong_attempts = 0;
        let outcome = ask_prompter(approver, request, &withdrawn, &mut |response| {
            if response.id != id {
                stopped = Some((AuditOutcome::Failed, "prompter-protocol"));
                return proto::Verdict::Cancelled;
            }
            if response.decision == proto::Decision::Deny {
                // A refusal can arrive after an approval of the same dialog: one made while
                // a check of the daemon's was up (Touch ID's sheet) is read once it ends.
                // The approval is withdrawn; an unlock the check did stays.
                approved = None;
                stopped = Some((AuditOutcome::Denied, USER_DENIED));
                return proto::Verdict::Accepted;
            }
            if locked_before_the_click() {
                stopped = Some((AuditOutcome::Refused, LOCKED_MEANWHILE));
                return proto::Verdict::Cancelled;
            }
            // Read before the answer is checked, which can take seconds.
            let locks_seen =
                if plan.ask == Ask::Confirm { locks_seen } else { self.state().locks_of(entry) };
            if check_offered && let Some(answer) = &response.quick_unlock {
                // The check is answered once; after it only the secret is left.
                let Some(pending) = started.take() else {
                    return Said::from(proto::Rejection::QuickUnlockSpent).rejected();
                };
                return match pending.finish(answer, unlock_record.clone()) {
                    // Unlocking is not approving: a gate that wants the secret typed for
                    // each use still wants it, and the dialog stays open for it. A click
                    // the gate wants is the press that started the check.
                    Ok(_)
                        if self.secret_still_owed(
                            entry,
                            described,
                            requester,
                            &policy_in_effect(entry),
                        ) =>
                    {
                        Said::from(proto::Rejection::SecretOwedAfterQuickUnlock).rejected()
                    }
                    Ok(material) => {
                        approved = Some(Approved {
                            key: Some(KeyAtHand::Material(material)),
                            locks_seen,
                            retain: None,
                            burst: offered_burst.filter(|_| response.burst),
                            session: chosen_session(&response),
                            by_quick_unlock: true,
                        });
                        proto::Verdict::Accepted
                    }
                    // Not a wrong answer: the user goes on with the secret.
                    Err(QuickUnlockRefusal::Fallback(line)) => Said::words(line).rejected(),
                    Err(QuickUnlockRefusal::Key(error)) => {
                        stopped = Some((AuditOutcome::Failed, unlock_reason(&error)));
                        proto::Verdict::Cancelled
                    }
                };
            }
            let unlocked = match plan.ask {
                // A click approves the use of a key that is already at hand.
                Ask::Confirm => Ok((None, None)),
                Ask::Passphrase | Ask::MasterPassword => {
                    let Some(secret) =
                        response.secret.as_ref().filter(|secret| !secret.expose().is_empty())
                    else {
                        return answer_required(ask).rejected();
                    };
                    KeyAtHand::unlock(entry, Some(secret.expose())).map(|key| {
                        let retain = plan
                            .retention
                            .is_some()
                            .then(|| plan.resolve_retention(response.retention.as_deref()));
                        (Some(key), retain)
                    })
                }
            };
            match unlocked {
                Ok(_) if self.locked_since(entry, locks_seen) => {
                    stopped = Some((AuditOutcome::Refused, LOCKED_MEANWHILE));
                    proto::Verdict::Cancelled
                }
                Ok((key, retain)) => {
                    approved = Some(Approved {
                        key,
                        locks_seen,
                        retain,
                        burst: offered_burst.filter(|_| response.burst),
                        session: chosen_session(&response),
                        by_quick_unlock: false,
                    });
                    proto::Verdict::Accepted
                }
                Err(UnlockError::WrongSecret) => {
                    wrong_attempts += 1;
                    if wrong_attempts >= MAX_SECRET_ATTEMPTS {
                        stopped = Some((AuditOutcome::Denied, "too-many-attempts"));
                        proto::Verdict::Cancelled
                    } else {
                        Said::from(wrong_secret(plan.ask)).rejected()
                    }
                }
                Err(error) => {
                    stopped = Some((AuditOutcome::Failed, unlock_reason(&error)));
                    proto::Verdict::Cancelled
                }
            }
        });

        match (outcome, approved, stopped) {
            (AskOutcome::Answered, Some(approved), _) => Ok(approved),
            (_, _, Some(stopped)) => Err(stopped),
            (AskOutcome::Answered, None, None) => Err((AuditOutcome::Failed, "prompter-protocol")),
            (AskOutcome::TimedOut, ..) => Err((AuditOutcome::Denied, "timeout")),
            (AskOutcome::Cancelled, ..) if locked_before_the_click() => {
                Err((AuditOutcome::Refused, LOCKED_MEANWHILE))
            }
            (AskOutcome::Cancelled, ..) => Err((AuditOutcome::Denied, "cancelled")),
            (AskOutcome::Failed(_), ..) => Err((AuditOutcome::Failed, "prompter-failed")),
        }
    }

    /// Whether `policy`, the one `entry` carries now, still asks for its secret typed for the
    /// request `described`, once a quick unlock or a click approved it: a gate that retypes
    /// the secret, with no burst grant of `requester` standing in. Both show the user is
    /// there; neither shows they know the secret.
    fn secret_still_owed(
        &self,
        entry: &KeyEntry,
        described: &Described,
        requester: &Requester,
        policy: &KeyPolicy,
    ) -> bool {
        let now = self.clock.now();
        let burst_granted =
            self.burst_covers(entry, &described.origin, requester.lineage.as_ref(), policy, now);
        let decision = decide(&UseRequest {
            policy,
            origin: &described.origin,
            protection: entry.source.protection(),
            material: Material::Ready,
            burst_granted,
            prompter: Prompter::Graphical,
        });
        matches!(
            decision,
            Decision::Ask(AskPlan { ask: Ask::Passphrase | Ask::MasterPassword, .. })
        )
    }

    /// Whether a burst grant lets `lineage` use `entry` from `origin` at `now` without
    /// asking, under the `policy` it was approved under. A request of unknown lineage holds
    /// no grant.
    fn burst_covers(
        &self,
        entry: &KeyEntry,
        origin: &Origin,
        lineage: Option<&Lineage>,
        policy: &KeyPolicy,
        now: Instant,
    ) -> bool {
        lineage.is_some_and(|lineage| {
            self.state().grants.covers(&BurstKey::of(entry, policy), origin, lineage, now)
        })
    }

    /// Whether a signing session lets `lineage` sign the file of `described` with `entry`
    /// without asking. Only under `gate = "confirm"`, which is where one is offered.
    fn session_covers(
        &self,
        entry: &KeyEntry,
        described: &Described,
        lineage: Option<&Lineage>,
        policy: &KeyPolicy,
        now: Instant,
    ) -> bool {
        let (Some(namespace), Some(lineage)) = (session_namespace(described), lineage) else {
            return false;
        };
        policy.gate == Gate::Confirm && {
            let scope = SessionScope {
                key: entry.public.fingerprint.clone(),
                origin: described.origin.clone(),
                namespace: namespace.to_owned(),
            };
            let unix_now = self.clock.unix_now();
            self.state().sessions.covers(&scope, lineage, policy, now, unix_now)
        }
    }

    /// Stores what an approval allows beyond this one signature, under the `policy` it was
    /// judged by. Returns whether the key itself is now kept unlocked.
    ///
    /// # Errors
    ///
    /// [`LockedMeanwhile`] when a lock came since the approval began, and nothing is stored.
    #[expect(clippy::too_many_arguments, reason = "one approval needs all of it")]
    fn apply(
        &self,
        entry: &Arc<KeyEntry>,
        key: &KeyAtHand<'_>,
        origin: &Origin,
        // The namespace of a file signature, for a signing session.
        namespace: Option<&str>,
        lineage: Option<&Lineage>,
        approved: &Approved<'_>,
        policy: &KeyPolicy,
        now: Instant,
    ) -> Result<bool, LockedMeanwhile> {
        // Sealed before the state is locked, so the backend call does not hold up other
        // requests. A key that does not seal is not retained, and the next signature asks
        // again. A device key has nothing to keep.
        let material = match key {
            KeyAtHand::Material(material) => Some(material),
            KeyAtHand::Device(_) => None,
        };
        let sealed =
            approved.retain.filter(|retain| *retain > Retention::Never).zip(material).and_then(
                |(retain, material)| {
                    let expires_at = match retain {
                        // A duration from configuration or the vault can be too large to add
                        // to the clock; such a deadline is as good as never, so the key stays
                        // for the session instead of the addition panicking.
                        Retention::For(duration) => now.checked_add(duration),
                        Retention::Never | Retention::Session => None,
                    };
                    Retained::seal(material, expires_at).ok()
                },
            );
        let unix_now = self.clock.unix_now();
        let mut state = self.state();
        // Asked with the state locked, as a lock counts under it: one that comes later finds
        // what is stored here.
        if state.locks_of(entry) != approved.locks_seen {
            return Err(LockedMeanwhile);
        }
        // The key set may have been replaced since `policy` was read. Nothing is kept for a key
        // that is gone or now has another policy.
        let Some(slot) = state.slots.iter_mut().find(|slot| {
            Arc::ptr_eq(&slot.entry, entry)
                || (slot.entry.public.blob == entry.public.blob
                    && slot.entry.kind == entry.kind
                    && slot.entry.policy == *policy)
        }) else {
            return Ok(false);
        };
        let mut retained = false;
        if let Some(sealed) = sealed {
            slot.retained = Some(sealed);
            self.retention_changed.notify_all();
            retained = true;
        }
        if let Some(burst) = approved.burst
            && let Some(lineage) = lineage
            && policy.burst
        {
            state.grants.grant(
                BurstKey::of(entry, policy),
                origin.clone(),
                lineage.clone(),
                now,
                // Read with the state locked, so that `set_settings` cuts the grant or this
                // reads the shorter duration.
                burst.min(self.settings().burst),
            );
        }
        if let Some(anchor) = &approved.session
            && let Some(namespace) = namespace
            && policy.gate == Gate::Confirm
        {
            let scope = SessionScope {
                key: entry.public.fingerprint.clone(),
                origin: origin.clone(),
                namespace: namespace.to_owned(),
            };
            state.sessions.grant(scope, anchor.clone(), policy, now, unix_now);
        }
        drop(state);
        if retained {
            self.keys_changed();
        }
        Ok(retained)
    }
}

/// Whether `approver` can show a check of `mode` in the dialog of a key: Windows Hello
/// runs in the prompter, Touch ID in the daemon behind a button the prompter shows.
fn approver_takes_check(approver: &dyn Approver, mode: proto::QuickUnlockMode) -> bool {
    match mode {
        proto::QuickUnlockMode::Unlock => approver.supports().quick_unlock_check,
        proto::QuickUnlockMode::UnlockInDaemon => approver.supports().daemon_quick_unlock,
        // Turning quick unlock on is a question of the control channel, never of a key.
        proto::QuickUnlockMode::Enrol => false,
    }
}

/// The policy to offer a locked vault key's unlock under, for a request that `listed`, the
/// cautious policy the key was listed with, refuses by origin: `listed` with the origins
/// the key's local entry names. `None` unless the vault is locked and nothing vouches for
/// the key's own policy yet.
///
/// The answer is a master password, which the user types only with the request's path on
/// screen, and the policy the unlock reveals still decides the signature.
fn unlock_offered_under(entry: &KeyEntry, listed: &KeyPolicy) -> Option<KeyPolicy> {
    let source = &entry.source;
    if source.protection() != Protection::MasterPassword
        || source.is_ready()
        || source.policy_now().is_some()
    {
        return None;
    }
    let origins = source.origins_named_locally();
    (!origins.is_empty()).then(|| KeyPolicy { origins, ..listed.clone() })
}

/// The namespace a signing session of `described` would cover: that of a file signature
/// whose origin the agent can tell. `None` for a login and everything else.
fn session_namespace(described: &Described) -> Option<&str> {
    match &described.action {
        proto::Action::SshSignature { namespace } if described.origin != Origin::Unknown => {
            Some(namespace)
        }
        _ => None,
    }
}

/// The key as a dialog names it.
fn subject_of(entry: &KeyEntry) -> proto::Subject {
    proto::Subject::SshKey {
        name: entry.name.clone(),
        fingerprint: entry.public.fingerprint.clone(),
        algorithm: entry.public.algorithm.clone(),
        source: entry.kind,
    }
}

const fn wrong_secret(ask: Ask) -> proto::Rejection {
    match ask {
        Ask::MasterPassword => proto::Rejection::WrongMasterPassword,
        Ask::Passphrase | Ask::Confirm => proto::Rejection::WrongPassphrase,
    }
}

/// What a dialog says when its quick unlock check answers a second time: the unlock it
/// started is spent, and only the master password is left.
pub const QUICK_UNLOCK_SPENT: &str = proto::Rejection::QuickUnlockSpent.english();

/// The audit reason of a signature refused because the gate in force, changed by a sync
/// after a quick unlock or a click answered the dialog, wants the secret typed.
const GATE_TIGHTENED: &str = "gate-tightened";

const fn unlock_reason(error: &UnlockError) -> &'static str {
    match error {
        UnlockError::WrongSecret => "wrong-secret",
        UnlockError::SecretRequired => "secret-required",
        UnlockError::KeyChanged => "key-changed",
        UnlockError::Unavailable(_) => "key-unavailable",
    }
}

fn audit_process(process: &proto::Process) -> AuditProcess {
    AuditProcess {
        pid: process.pid,
        name: process.name.clone(),
        executable: process.executable.clone(),
        ancestors: process.ancestors.clone(),
    }
}

/// One client connection: the binds it has sent, and the requests it makes.
#[derive(Debug)]
pub struct Connection<'a> {
    agent: &'a Agent,
    transport: Transport,
    requester: Requester,
    binds: SessionBinds,
}

impl Connection<'_> {
    /// Handles one request frame body and appends one reply frame to `reply`.
    ///
    /// `body` is wiped: a request may carry secrets (an `ssh-add` of a private key, a lock
    /// passphrase), and one that does not parse cannot say. `cancelled` is polled while a dialog is open; return true once the
    /// client has gone away so the dialog closes with it.
    pub fn handle(
        &mut self,
        body: &mut Vec<u8>,
        reply: &mut Vec<u8>,
        cancelled: &dyn Fn() -> bool,
    ) {
        match self.respond(body, cancelled) {
            Reply::Failure => Response::Failure.encode(reply),
            Reply::Success => Response::Success.encode(reply),
            Reply::ExtensionFailure => Response::ExtensionFailure.encode(reply),
            Reply::Signature(signature) => Response::Signature(&signature).encode(reply),
            Reply::Identities(identities) => {
                let borrowed: Vec<Identity<'_>> = identities
                    .iter()
                    .map(|(key_blob, comment)| Identity { key_blob, comment })
                    .collect();
                Response::Identities(&borrowed).encode(reply);
            }
        }
        body.zeroize();
    }

    fn respond(&mut self, body: &[u8], cancelled: &dyn Fn() -> bool) -> Reply {
        let Ok(request) = Request::parse(body) else {
            return Reply::Failure;
        };
        match request {
            Request::RequestIdentities => Reply::Identities(self.agent.identities()),
            Request::Sign { key_blob, data, flags } => {
                let context = Context {
                    transport: self.transport,
                    requester: &self.requester,
                    binds: &self.binds,
                };
                match self.agent.sign(&context, key_blob, data, flags, cancelled) {
                    Ok(signature) => Reply::Signature(signature),
                    Err(_) => Reply::Failure,
                }
            }
            Request::Extension { name: SESSION_BIND_EXTENSION, contents } => {
                match self.binds.record(contents, self.agent.clock.unix_now()) {
                    Ok(()) => Reply::Success,
                    Err(_) => Reply::ExtensionFailure,
                }
            }
            Request::Mutation(_) => {
                // Keys and locking are managed through the configuration, the vault and
                // the chaveiro CLI, never through ssh-add.
                self.agent.audit.record(AuditEvent {
                    reason: Some("agent-is-read-only".to_owned()),
                    process: self.requester.process.as_ref().map(audit_process),
                    ..AuditEvent::new(AuditAction::Mutate, AuditOutcome::Refused)
                });
                Reply::Failure
            }
            Request::Extension { .. } | Request::Unknown { .. } => Reply::Failure,
        }
    }
}

enum Reply {
    Failure,
    Success,
    ExtensionFailure,
    Signature(Vec<u8>),
    Identities(Vec<(Vec<u8>, String)>),
}

#[cfg(test)]
mod tests;
