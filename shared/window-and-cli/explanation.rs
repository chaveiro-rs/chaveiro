// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent's explanations in the language of this program. The agent sends each as a
//! sentence in English and the reason behind it; this words the reason.

use chaveiro_i18n::tr;
use chaveiro_proto::Explanation;

/// What to show for `english`, the agent's sentence, with the reason `explanation` behind
/// it: the reason in this program's language, or the sentence as the agent wrote it when
/// it gave no reason, or one this program does not know.
#[must_use]
pub fn worded(explanation: Option<&Explanation>, english: &str) -> String {
    explanation.and_then(words).unwrap_or_else(|| english.to_owned())
}

/// `None` when `why`, or a reason inside it, is one this program does not know.
fn words(why: &Explanation) -> Option<String> {
    use Explanation as E;
    Some(match why {
        E::Verbatim { text } => text.clone(),
        E::Both { first, second } => {
            tr!("{first}; {second}", first = words(first)?, second = words(second)?)
        }
        E::BaselineMissing => tr!(
            "not verified: there is no baseline of the configuration yet; the first unlock records one"
        )
        .to_owned(),
        E::BaselineNothingToVerifyWith => tr!(
            "not verified: no key file with a passphrase and no vault to authenticate a baseline with; the configuration is served as the file says"
        )
        .to_owned(),
        E::BaselineWithoutKey => tr!(
            "not verified: there is a baseline and no key file with a passphrase and no vault to authenticate it with, so each key is served with the stricter of the file and the baseline until `chaveiro reload` loads what you approve"
        )
        .to_owned(),
        E::BaselineUnusable { why } => tr!(
            "not verified: the baseline cannot be used, so the configuration is served as the file says: {why}",
            why = why
        ),
        E::BaselineNeverChecked { what, key_id } => tr!(
            "not verified: the baseline waits for {what} ({key_id}), which no vault or key file of this configuration unlocks, so it is never checked and what you approve is not recorded; run `chaveiro reload` to load what you approve",
            what = words(what)?,
            key_id = key_id
        ),
        E::BaselineWaiting { what } => tr!(
            "not verified: waiting for the first unlock of {what}; until then each key is served with the stricter of the file and the baseline",
            what = words(what)?
        ),
        E::BaselineTampered { key_id } => tr!(
            "not verified: the baseline does not match its authentication code ({key_id}), so it or the key was changed; the stricter of the file and the baseline is served until `chaveiro reload` loads what you approve",
            key_id = key_id
        ),
        E::BaselineVerified => {
            tr!("verified against the last baseline this device kept, at an unlock").to_owned()
        }
        E::BaselineRecorded => {
            tr!("not verified: the baseline was recorded in this run and checks the next start")
                .to_owned()
        }
        E::BaselineUnrecorded => {
            tr!("not verified: what you approved is recorded at the next unlock").to_owned()
        }
        E::BaselineRefused { summary } => tr!(
            "matches the last baseline this device kept, but the file loosens what you approved ({summary}) and it was not loaded, so the stricter configuration is served; `chaveiro reload` asks again",
            summary = summary
        ),
        E::BundledDialogUntilThen { sentence } => tr!(
            "{sentence}; the dialog is the bundled chaveiro-prompt until then",
            sentence = words(sentence)?
        ),
        E::BundledDialogInUse { sentence } => tr!(
            "{sentence}; the dialog in use is the bundled chaveiro-prompt, not the program the file names, which `chaveiro reload` asks about",
            sentence = words(sentence)?
        ),
        E::TheVault => tr!("the vault").to_owned(),
        E::TheKey { name } => tr!("the key {name}", name = name),
        E::TheKeyFile { fingerprint } => {
            tr!("the key file {fingerprint}", fingerprint = fingerprint)
        }
        E::NoDirectory => tr!("no directory to read").to_owned(),
        E::OnShare { directory, root } => {
            tr!("{directory} is on the share {root}", directory = directory, root = root)
        }
        E::BitLockerOn { root } => tr!("BitLocker on {root}", root = root),
        E::BitLockerEncrypting { root } => {
            tr!("BitLocker is still encrypting {root}", root = root)
        }
        E::BitLockerOff { root } => tr!("BitLocker is off on {root}", root = root),
        E::BitLockerDecrypting { root } => tr!("BitLocker is decrypting {root}", root = root),
        E::BitLockerSuspended { root } => tr!("BitLocker is suspended on {root}", root = root),
        E::BitLockerWaitingActivation { root } => tr!(
            "BitLocker waits for activation on {root}: its key is kept in the clear",
            root = root
        ),
        E::BitLockerImpossible { root } => tr!("{root} cannot use BitLocker", root = root),
        E::BitLockerUnknownValue { root, value } => {
            tr!("the shell gives {root} the BitLocker value {value}", root = root, value = value)
        }
        E::BitLockerNoValue { root } => {
            tr!("the shell has no BitLocker value for {root}", root = root)
        }
        E::Hibernates => tr!("memory is written to hiberfil.sys").to_owned(),
        E::CannotHibernate => tr!("this machine cannot hibernate").to_owned(),
        E::TurnedOff => tr!("turned off").to_owned(),
        E::CannotRead { path, error } => {
            tr!("{path} cannot be read: {error}", path = path, error = error)
        }
        E::NoBlockDevice { directory } => tr!(
            "{directory} is on a file system without a block device of its own",
            directory = directory
        ),
        E::NoDmCrypt { device } => tr!("no dm-crypt under {device}", device = device),
        E::NoSwap => tr!("no swap").to_owned(),
        E::SwapExposed { areas } => tr!("not encrypted: {areas}", areas = areas),
        E::SwapUntold { areas } => tr!("cannot tell what lies under: {areas}", areas = areas),
        E::SwapSafe => tr!("every swap area is encrypted or in memory").to_owned(),
        E::PtraceScopeReads { value } => tr!("ptrace_scope reads {value}", value = value),
        E::NoYama => tr!("Yama is not in this kernel").to_owned(),
        E::FileVaultNotRead => {
            tr!("FileVault is not read: only a program (fdesetup) tells it").to_owned()
        }
        E::IntegrityProtectionAllows { allowed } => tr!("allows {allowed}", allowed = allowed),
        E::LogindWaits => {
            tr!("logind waits for the lock before it sleeps, up to its InhibitDelayMaxSec")
                .to_owned()
        }
        E::SuspendRaces { reason } => {
            tr!("{reason}: the lock may race the suspend", reason = words(reason)?)
        }
        E::NoSystemBus => tr!("the system bus could not be reached").to_owned(),
        E::SystemBusLost => tr!(
            "the system bus connection dropped, and events are missed until it is back"
        )
        .to_owned(),
        E::NoLogind => tr!("logind is not running").to_owned(),
        E::InhibitorReleased => {
            tr!("released for the suspend or shutdown in progress").to_owned()
        }
        E::MonitorStopped => tr!("the session monitor has stopped").to_owned(),
        E::MonitorNotStarted => tr!("the session monitor did not start").to_owned(),
        E::CredentialFilesUnencrypted { store } => {
            tr!("{store}: its entries are not encrypted", store = store)
        }
        E::WritableDirectory { directory, programs } => {
            let programs = programs.iter().cloned().reduce(|first, second| {
                tr!("{first} and {second}", first = first, second = second)
            });
            tr!(
                "{directory} can be written by your programs, so one of them can replace {programs}; install to a directory only an administrator can write",
                directory = directory,
                programs = programs.unwrap_or_default()
            )
        }
        E::WritableProgram { program } => tr!(
            "{program} can be written by your programs, so one of them can change what it does",
            program = program
        ),
        E::PrompterChanged { now, then } => tr!(
            "changed to {now}; the daemon keeps using {then} until it is restarted",
            now = now,
            then = then
        ),
        E::VaultSourceChanged { now, then } => {
            let none = tr!("no vault");
            tr!(
                "changed to {now}; the daemon keeps {then} until it is restarted",
                now = now.as_deref().unwrap_or(none),
                then = then.as_deref().unwrap_or(none)
            )
        }
        E::SettingReadAtStart => {
            tr!("changed; the daemon keeps the value it started with until it is restarted").into()
        }
        E::Unknown => return None,
    })
}

#[cfg(test)]
mod tests {
    use chaveiro_i18n::{Language, with_language};

    use super::*;

    /// One of each reason the agent has, with values that read the same in every language.
    fn every_reason() -> Vec<Explanation> {
        use Explanation as E;
        let v = || "C:\\x".to_owned();
        let in_it = |why: E| Box::new(why);
        vec![
            E::Both { first: in_it(E::NoSwap), second: in_it(E::SwapSafe) },
            E::BaselineMissing,
            E::BaselineNothingToVerifyWith,
            E::BaselineWithoutKey,
            E::BaselineUnusable { why: v() },
            E::BaselineNeverChecked { what: in_it(E::TheVault), key_id: v() },
            E::BaselineWaiting { what: in_it(E::TheKey { name: v() }) },
            E::BaselineTampered { key_id: v() },
            E::BaselineVerified,
            E::BaselineRecorded,
            E::BaselineUnrecorded,
            E::BaselineRefused { summary: v() },
            E::BundledDialogUntilThen { sentence: in_it(E::BaselineVerified) },
            E::BundledDialogInUse { sentence: in_it(E::BaselineMissing) },
            E::TheVault,
            E::TheKey { name: v() },
            E::TheKeyFile { fingerprint: v() },
            E::NoDirectory,
            E::OnShare { directory: v(), root: v() },
            E::BitLockerOn { root: v() },
            E::BitLockerEncrypting { root: v() },
            E::BitLockerOff { root: v() },
            E::BitLockerDecrypting { root: v() },
            E::BitLockerSuspended { root: v() },
            E::BitLockerWaitingActivation { root: v() },
            E::BitLockerImpossible { root: v() },
            E::BitLockerUnknownValue { root: v(), value: v() },
            E::BitLockerNoValue { root: v() },
            E::Hibernates,
            E::CannotHibernate,
            E::TurnedOff,
            E::CannotRead { path: v(), error: v() },
            E::NoBlockDevice { directory: v() },
            E::NoDmCrypt { device: v() },
            E::NoSwap,
            E::SwapExposed { areas: v() },
            E::SwapUntold { areas: v() },
            E::SwapSafe,
            E::PtraceScopeReads { value: v() },
            E::NoYama,
            E::FileVaultNotRead,
            E::IntegrityProtectionAllows { allowed: v() },
            E::LogindWaits,
            E::SuspendRaces { reason: in_it(E::NoLogind) },
            E::NoSystemBus,
            E::SystemBusLost,
            E::NoLogind,
            E::InhibitorReleased,
            E::MonitorStopped,
            E::MonitorNotStarted,
            E::CredentialFilesUnencrypted { store: v() },
            E::WritableDirectory { directory: v(), programs: vec![v(), v()] },
            E::WritableProgram { program: v() },
            E::PrompterChanged { now: v(), then: v() },
            E::VaultSourceChanged { now: None, then: Some(v()) },
            E::SettingReadAtStart,
        ]
    }

    #[test]
    fn in_english_each_reason_reads_as_the_agent_wrote_it() {
        with_language(Language::English, || {
            for why in every_reason() {
                assert_eq!(worded(Some(&why), "unused"), why.english(), "({why:?})");
            }
        });
    }

    #[test]
    fn in_portuguese_each_reason_has_words_of_its_own() {
        with_language(Language::BrazilianPortuguese, || {
            for why in every_reason() {
                let english = why.english();
                assert_ne!(
                    worded(Some(&why), &english),
                    english,
                    "({why:?}): expected a pt-BR sentence | received: the English one"
                );
            }
        });
    }

    #[test]
    fn a_reason_this_program_does_not_know_keeps_the_agents_sentence() {
        with_language(Language::BrazilianPortuguese, || {
            let inside = Explanation::SuspendRaces { reason: Box::new(Explanation::Unknown) };
            for why in [None, Some(&Explanation::Unknown), Some(&inside)] {
                assert_eq!(worded(why, "as the agent wrote"), "as the agent wrote", "({why:?})");
            }
            let diagnostic = Explanation::verbatim("(x): expected a | received: b");
            assert_eq!(worded(Some(&diagnostic), "unused"), "(x): expected a | received: b");
        });
    }
}
