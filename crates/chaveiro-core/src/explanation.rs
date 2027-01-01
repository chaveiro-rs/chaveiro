// SPDX-License-Identifier: GPL-3.0-or-later

//! Why the agent says what it says, where it explains something to the user in a sentence:
//! the standing of the configuration's baseline, the machine settings and the install
//! warnings.
//!
//! The agent sends the reason beside the English sentence, which [`Explanation::english`]
//! writes, so an older client shows the sentence and a newer one words the reason in its
//! own language (`shared/window-and-cli/explanation.rs`). A reason a client does not know
//! reads as [`Explanation::Unknown`], and the client then shows the English sentence.
//! For that a code's fields never change: another shape is another code.
//!
//! A sentence the agent adds is a variant here, which the client's wording must then
//! match, and the catalog test asks for its translation.

use serde::{Deserialize, Serialize};

/// A reason the agent has for a state or a warning, with the values its sentence names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "kebab-case")]
pub enum Explanation {
    /// Text every language shows as it is: a diagnostic, or a setting's own words such as
    /// `ptrace_scope 0`. Never a sentence written for the user.
    Verbatim {
        /// The text.
        text: String,
    },
    /// Two reasons of one state.
    Both {
        /// The first.
        first: Box<Explanation>,
        /// The second.
        second: Box<Explanation>,
    },

    /// There is no baseline yet.
    BaselineMissing,
    /// No key can authenticate a baseline, and there is none.
    BaselineNothingToVerifyWith,
    /// There is a baseline and no key to authenticate it with.
    BaselineWithoutKey,
    /// The baseline cannot be used.
    BaselineUnusable {
        /// The diagnostic that says why.
        why: String,
    },
    /// The baseline waits for a key this configuration cannot unlock.
    BaselineNeverChecked {
        /// The key, in words.
        what: Box<Explanation>,
        /// The key the baseline names.
        key_id: String,
    },
    /// The baseline waits for the first unlock.
    BaselineWaiting {
        /// The key, in words.
        what: Box<Explanation>,
    },
    /// The baseline does not match its authentication code.
    BaselineTampered {
        /// The key the baseline names.
        key_id: String,
    },
    /// An unlock verified the baseline.
    BaselineVerified,
    /// This run recorded the baseline.
    BaselineRecorded,
    /// What the user approved is not written yet.
    BaselineUnrecorded,
    /// The user refused to load what loosens the baseline.
    BaselineRefused {
        /// What the file loosens, or why it was refused.
        summary: String,
    },
    /// A baseline sentence, with the dialog in use until the baseline is verified.
    BundledDialogUntilThen {
        /// The sentence.
        sentence: Box<Explanation>,
    },
    /// A baseline sentence, with the bundled dialog in use instead of the program the file
    /// names, which nothing vouches for.
    BundledDialogInUse {
        /// The sentence.
        sentence: Box<Explanation>,
    },
    /// The vault, as the key of a baseline.
    TheVault,
    /// A configured key file, as the key of a baseline.
    TheKey {
        /// Its name.
        name: String,
    },
    /// A key file the configuration no longer names, as the key of a baseline.
    TheKeyFile {
        /// The key's fingerprint.
        fingerprint: String,
    },

    /// There is no directory whose volume to read.
    NoDirectory,
    /// A directory is on a network share.
    OnShare {
        /// The directory.
        directory: String,
        /// The share.
        root: String,
    },
    /// BitLocker protects the volume.
    BitLockerOn {
        /// The volume.
        root: String,
    },
    /// BitLocker has not finished encrypting the volume.
    BitLockerEncrypting {
        /// The volume.
        root: String,
    },
    /// BitLocker is off.
    BitLockerOff {
        /// The volume.
        root: String,
    },
    /// BitLocker is decrypting the volume.
    BitLockerDecrypting {
        /// The volume.
        root: String,
    },
    /// BitLocker is suspended.
    BitLockerSuspended {
        /// The volume.
        root: String,
    },
    /// BitLocker is set up and not activated.
    BitLockerWaitingActivation {
        /// The volume.
        root: String,
    },
    /// The volume cannot use BitLocker.
    BitLockerImpossible {
        /// The volume.
        root: String,
    },
    /// The shell gave a value this program does not know.
    BitLockerUnknownValue {
        /// The volume.
        root: String,
        /// The value.
        value: String,
    },
    /// The shell gave no value.
    BitLockerNoValue {
        /// The volume.
        root: String,
    },
    /// The machine hibernates.
    Hibernates,
    /// The machine cannot hibernate.
    CannotHibernate,
    /// Hibernation is turned off.
    TurnedOff,
    /// A file or directory cannot be read.
    CannotRead {
        /// Its path.
        path: String,
        /// The system's error.
        error: String,
    },
    /// The file system has no block device of its own.
    NoBlockDevice {
        /// The directory.
        directory: String,
    },
    /// No dm-crypt under the device.
    NoDmCrypt {
        /// Its `major:minor` numbers.
        device: String,
    },
    /// There is no swap.
    NoSwap,
    /// Some swap areas are not encrypted.
    SwapExposed {
        /// Their names.
        areas: String,
    },
    /// What lies under some swap areas cannot be told.
    SwapUntold {
        /// Their names.
        areas: String,
    },
    /// Every swap area is safe.
    SwapSafe,
    /// Yama's setting holds a value this program does not know.
    PtraceScopeReads {
        /// The value.
        value: String,
    },
    /// The kernel has no Yama.
    NoYama,
    /// FileVault is not read.
    FileVaultNotRead,
    /// System Integrity Protection allows some things.
    IntegrityProtectionAllows {
        /// What it allows.
        allowed: String,
    },

    /// A suspend waits for the lock.
    LogindWaits,
    /// A lock on suspend may race the suspend.
    SuspendRaces {
        /// Why.
        reason: Box<Explanation>,
    },
    /// The system bus could not be reached.
    NoSystemBus,
    /// The connection to the system bus dropped and is not back yet.
    SystemBusLost,
    /// logind is not running.
    NoLogind,
    /// The inhibitor is released for the suspend or shutdown in progress.
    InhibitorReleased,
    /// The session monitor has stopped.
    MonitorStopped,
    /// The session monitor did not start.
    MonitorNotStarted,
    /// The credential store is files.
    CredentialFilesUnencrypted {
        /// The store, as the status describes it.
        store: String,
    },

    /// A directory of programs can be written by the user's programs.
    WritableDirectory {
        /// The directory.
        directory: String,
        /// The programs in it.
        programs: Vec<String>,
    },
    /// A program can be written by the user's programs.
    WritableProgram {
        /// The program.
        program: String,
    },

    /// The file names another prompter than the one the daemon started with.
    PrompterChanged {
        /// The program the file names.
        now: String,
        /// The program in use.
        then: String,
    },
    /// The file names another source for a vault than the one the daemon opened.
    VaultSourceChanged {
        /// The source the file names, `None` when it names no vault.
        now: Option<String>,
        /// The source in use, `None` when there was no vault at start.
        then: Option<String>,
    },
    /// The file has another value for a setting the daemon reads at start only.
    SettingReadAtStart,

    /// A reason this program does not know, from a newer agent.
    #[serde(other)]
    Unknown,
}

impl Explanation {
    /// Text shown as it is in every language. See [`Explanation::Verbatim`].
    #[must_use]
    pub fn verbatim(text: impl Into<String>) -> Self {
        Self::Verbatim { text: text.into() }
    }

    /// The sentence in English.
    #[must_use]
    pub fn english(&self) -> String {
        match self {
            Self::Verbatim { text } => text.clone(),
            Self::Both { first, second } => format!("{}; {}", first.english(), second.english()),
            Self::BaselineMissing => "not verified: there is no baseline of the configuration \
                                      yet; the first unlock records one"
                .to_owned(),
            Self::BaselineNothingToVerifyWith => {
                "not verified: no key file with a passphrase and no vault to authenticate a \
                 baseline with; the configuration is served as the file says"
                    .to_owned()
            }
            Self::BaselineWithoutKey => "not verified: there is a baseline and no key file with a \
                                         passphrase and no vault to authenticate it with, so \
                                         each key is served with the stricter of the file and \
                                         the baseline until `chaveiro reload` loads what you \
                                         approve"
                .to_owned(),
            Self::BaselineUnusable { why } => format!(
                "not verified: the baseline cannot be used, so the configuration is served as \
                 the file says: {why}"
            ),
            Self::BaselineNeverChecked { what, key_id } => format!(
                "not verified: the baseline waits for {} ({key_id}), which no vault or key file \
                 of this configuration unlocks, so it is never checked and what you approve is \
                 not recorded; run `chaveiro reload` to load what you approve",
                what.english()
            ),
            Self::BaselineWaiting { what } => format!(
                "not verified: waiting for the first unlock of {}; until then each key is served \
                 with the stricter of the file and the baseline",
                what.english()
            ),
            Self::BaselineTampered { key_id } => format!(
                "not verified: the baseline does not match its authentication code ({key_id}), \
                 so it or the key was changed; the stricter of the file and the baseline is \
                 served until `chaveiro reload` loads what you approve"
            ),
            Self::BaselineVerified => {
                "verified against the last baseline this device kept, at an unlock".to_owned()
            }
            Self::BaselineRecorded => {
                "not verified: the baseline was recorded in this run and checks the next start"
                    .to_owned()
            }
            Self::BaselineUnrecorded => {
                "not verified: what you approved is recorded at the next unlock".to_owned()
            }
            Self::BaselineRefused { summary } => format!(
                "matches the last baseline this device kept, but the file loosens what you \
                 approved ({summary}) and it was not loaded, so the stricter configuration is \
                 served; `chaveiro reload` asks again"
            ),
            Self::BundledDialogUntilThen { sentence } => format!(
                "{}; the dialog is the bundled chaveiro-prompt until then",
                sentence.english()
            ),
            Self::BundledDialogInUse { sentence } => format!(
                "{}; the dialog in use is the bundled chaveiro-prompt, not the program the file \
                 names, which `chaveiro reload` asks about",
                sentence.english()
            ),
            Self::TheVault => "the vault".to_owned(),
            Self::TheKey { name } => format!("the key {name}"),
            Self::TheKeyFile { fingerprint } => format!("the key file {fingerprint}"),
            Self::NoDirectory => "no directory to read".to_owned(),
            Self::OnShare { directory, root } => format!("{directory} is on the share {root}"),
            Self::BitLockerOn { root } => format!("BitLocker on {root}"),
            Self::BitLockerEncrypting { root } => {
                format!("BitLocker is still encrypting {root}")
            }
            Self::BitLockerOff { root } => format!("BitLocker is off on {root}"),
            Self::BitLockerDecrypting { root } => format!("BitLocker is decrypting {root}"),
            Self::BitLockerSuspended { root } => format!("BitLocker is suspended on {root}"),
            Self::BitLockerWaitingActivation { root } => {
                format!("BitLocker waits for activation on {root}: its key is kept in the clear")
            }
            Self::BitLockerImpossible { root } => format!("{root} cannot use BitLocker"),
            Self::BitLockerUnknownValue { root, value } => {
                format!("the shell gives {root} the BitLocker value {value}")
            }
            Self::BitLockerNoValue { root } => {
                format!("the shell has no BitLocker value for {root}")
            }
            Self::Hibernates => "memory is written to hiberfil.sys".to_owned(),
            Self::CannotHibernate => "this machine cannot hibernate".to_owned(),
            Self::TurnedOff => "turned off".to_owned(),
            Self::CannotRead { path, error } => format!("{path} cannot be read: {error}"),
            Self::NoBlockDevice { directory } => {
                format!("{directory} is on a file system without a block device of its own")
            }
            Self::NoDmCrypt { device } => format!("no dm-crypt under {device}"),
            Self::NoSwap => "no swap".to_owned(),
            Self::SwapExposed { areas } => format!("not encrypted: {areas}"),
            Self::SwapUntold { areas } => format!("cannot tell what lies under: {areas}"),
            Self::SwapSafe => "every swap area is encrypted or in memory".to_owned(),
            Self::PtraceScopeReads { value } => format!("ptrace_scope reads {value}"),
            Self::NoYama => "Yama is not in this kernel".to_owned(),
            Self::FileVaultNotRead => {
                "FileVault is not read: only a program (fdesetup) tells it".to_owned()
            }
            Self::IntegrityProtectionAllows { allowed } => format!("allows {allowed}"),
            Self::LogindWaits => {
                "logind waits for the lock before it sleeps, up to its InhibitDelayMaxSec"
                    .to_owned()
            }
            Self::SuspendRaces { reason } => {
                format!("{}: the lock may race the suspend", reason.english())
            }
            Self::NoSystemBus => "the system bus could not be reached".to_owned(),
            Self::SystemBusLost => {
                "the system bus connection dropped, and events are missed until it is back"
                    .to_owned()
            }
            Self::NoLogind => "logind is not running".to_owned(),
            Self::InhibitorReleased => {
                "released for the suspend or shutdown in progress".to_owned()
            }
            Self::MonitorStopped => "the session monitor has stopped".to_owned(),
            Self::MonitorNotStarted => "the session monitor did not start".to_owned(),
            Self::CredentialFilesUnencrypted { store } => {
                format!("{store}: its entries are not encrypted")
            }
            Self::WritableDirectory { directory, programs } => format!(
                "{directory} can be written by your programs, so one of them can replace {}; \
                 install to a directory only an administrator can write",
                programs.join(" and ")
            ),
            Self::WritableProgram { program } => format!(
                "{program} can be written by your programs, so one of them can change what it \
                 does"
            ),
            Self::PrompterChanged { now, then } => {
                format!("changed to {now}; the daemon keeps using {then} until it is restarted")
            }
            Self::VaultSourceChanged { now, then } => format!(
                "changed to {}; the daemon keeps {} until it is restarted",
                now.as_deref().unwrap_or("no vault"),
                then.as_deref().unwrap_or("no vault")
            ),
            Self::SettingReadAtStart => {
                "changed; the daemon keeps the value it started with until it is restarted"
                    .to_owned()
            }
            // Only a client reads this, and it has the agent's sentence.
            Self::Unknown => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_from_a_newer_agent_reads_as_unknown_with_its_values_ignored() {
        let read: Explanation =
            serde_json::from_str(r#"{"code":"something-new","root":"C:\\","n":3}"#).unwrap();
        assert_eq!(read, Explanation::Unknown, "(a code of a newer agent)");
    }

    #[test]
    fn a_reason_goes_over_the_wire_with_its_code_and_values() {
        let reason = Explanation::SuspendRaces { reason: Box::new(Explanation::NoLogind) };
        let text = serde_json::to_string(&reason).unwrap();
        assert_eq!(
            text, r#"{"code":"suspend-races","reason":{"code":"no-logind"}}"#,
            "(wire form)"
        );
        assert_eq!(serde_json::from_str::<Explanation>(&text).unwrap(), reason);
        assert_eq!(reason.english(), "logind is not running: the lock may race the suspend");
    }
}
