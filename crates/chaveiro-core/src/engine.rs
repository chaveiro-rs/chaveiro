// SPDX-License-Identifier: GPL-3.0-or-later

//! The decision for one use of a secret: proceed, ask the user, or deny.
//!
//! The engine is a pure function of the policy and the state around the request. It does no
//! I/O and holds no state, so every rule is covered by a table test, and the same engine
//! gates an SSH signature and the read of a vault field.

use std::time::Duration;

use crate::policy::{Gate, KeyPolicy, Origin, PromptMode, Retention};

/// The secret that protects a key at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// The passphrase of an encrypted key file.
    Passphrase,
    /// The master password of the vault.
    MasterPassword,
    /// Nothing: a key file stored unencrypted, accepted with `allow_unencrypted`.
    Unprotected,
    /// A device that keeps the private key and signs on request: a FIDO security key, a
    /// TPM, a Secure Enclave. Nothing is typed into chaveiro and nothing is decrypted; the
    /// device asks for its own touch or PIN when it signs.
    Device,
}

/// Whether the decrypted secret is in memory right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Material {
    /// Decrypted: a retained file key, or a vault key while the vault is unlocked.
    Ready,
    /// Still encrypted. Its [`Protection`] has to be typed before it can be used.
    Locked,
}

/// Which prompter can reach the user for this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompter {
    /// The graphical prompter the daemon spawns.
    Graphical,
    /// The terminal of a CLI client. It is an IPC client like any other, so it can prove
    /// the user's presence only with a typed secret, never with a bare yes.
    Terminal,
    /// Nobody can be asked.
    Unavailable,
}

/// Everything the decision depends on.
#[derive(Debug, Clone, Copy)]
pub struct UseRequest<'a> {
    /// The policy of the secret.
    pub policy: &'a KeyPolicy,
    /// Where the request came from.
    pub origin: &'a Origin,
    /// What protects the secret at rest.
    pub protection: Protection,
    /// Whether it is decrypted in memory.
    pub material: Material,
    /// True when a burst grant covers this requester.
    pub burst_granted: bool,
    /// Who can ask the user.
    pub prompter: Prompter,
}

/// What the user is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// One click.
    Confirm,
    /// The passphrase of the key file.
    Passphrase,
    /// The master password of the vault.
    MasterPassword,
}

/// A question for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskPlan {
    /// What to ask for.
    pub ask: Ask,
    /// Retentions the user may pick, shortest first, and the one selected by default.
    /// `None` when the answer unlocks nothing or the policy leaves no choice.
    pub retention: Option<RetentionOffer>,
    /// Whether to offer "allow this process for a short time".
    pub offer_burst: bool,
    /// The longest signing session to offer for a file signature, under `gate = "confirm"`
    /// with a `sign_session` of the key's.
    pub offer_sign_session: Option<Duration>,
}

/// The retention choices of an [`AskPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionOffer {
    /// Allowed values, shortest first.
    pub choices: Vec<Retention>,
    /// The value selected when the dialog opens.
    pub default: Retention,
}

impl AskPlan {
    /// The retention to apply after approval. `chosen` is what the prompter returned; a
    /// value that was not offered falls back to the default, so a prompter can pick less
    /// than the ceiling but never more.
    #[must_use]
    pub fn resolve_retention(&self, chosen: Option<&str>) -> Retention {
        let Some(offer) = &self.retention else { return Retention::Never };
        chosen
            .and_then(|text| text.parse::<Retention>().ok())
            .filter(|retention| offer.choices.contains(retention))
            .unwrap_or(offer.default)
    }
}

/// Why a request is refused without asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// The request came from an origin the key's `origins` list does not include.
    OriginNotAllowed,
    /// The key needs an approval and there is no graphical session or terminal to ask on.
    NoPrompter,
    /// The key is `gui-only` and only a terminal is available.
    GuiOnly,
    /// A terminal can approve only by a typed secret, and this key has none.
    TerminalNeedsSecret,
}

impl DenyReason {
    /// Stable identifier for the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginNotAllowed => "origin-not-allowed",
            Self::NoPrompter => "no-prompter",
            Self::GuiOnly => "gui-only",
            Self::TerminalNeedsSecret => "terminal-needs-secret",
        }
    }
}

/// The outcome of [`decide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Use the secret now.
    Proceed,
    /// Ask the user first.
    Ask(AskPlan),
    /// Refuse.
    Deny(DenyReason),
}

/// Decides one use of a secret.
///
/// The rules, in order:
///
/// 1. An origin outside the policy's list is denied before anything else, so a request
///    from the wrong place never opens a dialog.
/// 2. A locked secret needs its protection typed. That typing is the approval; no click
///    follows it.
/// 3. An unlocked secret follows its gate: nothing, one click, or the secret typed again.
///    A burst grant stands in for the click. It stands in for a retyped secret only when
///    the policy opts in.
/// 4. A terminal cannot answer a click, so it is asked for the secret instead; a
///    `gui-only` key refuses the terminal altogether.
#[must_use]
pub fn decide(request: &UseRequest<'_>) -> Decision {
    let UseRequest { policy, origin, protection, material, burst_granted, prompter } = *request;

    if !policy.allows_origin(origin) {
        return Decision::Deny(DenyReason::OriginNotAllowed);
    }

    let secret_ask = match protection {
        Protection::Passphrase => Some(Ask::Passphrase),
        Protection::MasterPassword => Some(Ask::MasterPassword),
        Protection::Unprotected | Protection::Device => None,
    };
    let unlocks = material == Material::Locked && secret_ask.is_some();

    let ask = if unlocks {
        secret_ask
    } else {
        match policy.gate {
            Gate::None => None,
            Gate::Confirm if burst_granted => None,
            Gate::Confirm => Some(Ask::Confirm),
            Gate::Passphrase | Gate::Master if burst_granted && policy.burst => None,
            // A retyping gate on a secret with nothing to type degrades to a click. The
            // configuration loader rejects that combination; this arm keeps the engine
            // total without ever being looser than a click.
            Gate::Passphrase | Gate::Master => secret_ask.or(Some(Ask::Confirm)),
        }
    };
    let Some(mut ask) = ask else { return Decision::Proceed };

    match prompter {
        Prompter::Graphical => {}
        Prompter::Unavailable => return Decision::Deny(DenyReason::NoPrompter),
        Prompter::Terminal => {
            if policy.prompt == PromptMode::GuiOnly {
                return Decision::Deny(DenyReason::GuiOnly);
            }
            if ask == Ask::Confirm {
                match secret_ask {
                    Some(secret) => ask = secret,
                    None => return Decision::Deny(DenyReason::TerminalNeedsSecret),
                }
            }
        }
    }

    // A key behind the master password is at hand exactly while the vault is unlocked.
    // The vault's own lock decides how long that is; a copy kept beside it would outlive
    // a locked vault.
    let retention = (unlocks
        && protection != Protection::MasterPassword
        && !policy.gate.retypes_secret()
        && policy.max_retain > Retention::Never)
        .then(|| RetentionOffer {
            choices: Retention::choices(policy.max_retain, policy.retain),
            default: policy.retain.min(policy.max_retain),
        });
    let offer_burst = policy.burst && policy.gate != Gate::None;

    let offer_sign_session = (policy.gate == Gate::Confirm && !policy.sign_session.is_zero())
        .then_some(policy.sign_session);

    Decision::Ask(AskPlan { ask, retention, offer_burst, offer_sign_session })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::policy::OriginRule;

    fn policy(gate: Gate, retain: &str) -> KeyPolicy {
        let retain: Retention = retain.parse().unwrap();
        KeyPolicy {
            gate,
            retain,
            max_retain: retain,
            relock_on: BTreeSet::new(),
            origins: vec![OriginRule::Local],
            prompt: PromptMode::Any,
            burst: !gate.retypes_secret(),
            sign_session: Duration::ZERO,
        }
    }

    fn request<'a>(policy: &'a KeyPolicy, material: Material) -> UseRequest<'a> {
        UseRequest {
            policy,
            origin: &Origin::Local,
            protection: Protection::Passphrase,
            material,
            burst_granted: false,
            prompter: Prompter::Graphical,
        }
    }

    fn asked(decision: Decision) -> AskPlan {
        match decision {
            Decision::Ask(plan) => plan,
            other => panic!("expected Decision::Ask | received: {other:?}"),
        }
    }

    #[test]
    fn origin_outside_the_list_is_denied_before_any_prompt() {
        let policy = policy(Gate::None, "session");
        for origin in [
            Origin::Wsl,
            Origin::Container,
            Origin::Unknown,
            Origin::Forwarded { host_key_fingerprint: "SHA256:x".into(), host_names: vec![] },
        ] {
            for material in [Material::Ready, Material::Locked] {
                let decision =
                    decide(&UseRequest { origin: &origin, ..request(&policy, material) });
                assert_eq!(decision, Decision::Deny(DenyReason::OriginNotAllowed));
            }
        }
    }

    #[test]
    fn session_profile_asks_the_passphrase_once_then_signs_freely() {
        let policy = policy(Gate::None, "session");
        let plan = asked(decide(&request(&policy, Material::Locked)));
        assert_eq!(plan.ask, Ask::Passphrase);
        assert!(!plan.offer_burst, "a key with no gate has nothing for a burst to skip");
        assert_eq!(plan.retention.unwrap().default, Retention::Session);

        assert_eq!(decide(&request(&policy, Material::Ready)), Decision::Proceed);
    }

    #[test]
    fn confirm_profile_asks_the_passphrase_first_and_a_click_after() {
        let policy = policy(Gate::Confirm, "8h");
        let first = asked(decide(&request(&policy, Material::Locked)));
        assert_eq!(first.ask, Ask::Passphrase, "typing the passphrase is the approval");
        assert!(first.offer_burst);
        let offer = first.retention.unwrap();
        assert_eq!(offer.default.to_string(), "8h");
        assert_eq!(offer.choices.last().unwrap().to_string(), "8h");

        let next = asked(decide(&request(&policy, Material::Ready)));
        assert_eq!(
            next,
            AskPlan {
                ask: Ask::Confirm,
                retention: None,
                offer_burst: true,
                offer_sign_session: None
            }
        );
    }

    #[test]
    fn strict_profile_asks_the_passphrase_every_time_and_offers_nothing() {
        let policy = policy(Gate::Passphrase, "never");
        for material in [Material::Locked, Material::Ready] {
            let plan = asked(decide(&request(&policy, material)));
            assert_eq!(
                plan,
                AskPlan {
                    ask: Ask::Passphrase,
                    retention: None,
                    offer_burst: false,
                    offer_sign_session: None
                }
            );
        }
    }

    #[test]
    fn vault_key_follows_the_vault_lock_and_its_gate() {
        let confirm = policy(Gate::Confirm, "session");
        let vault = |policy, material| UseRequest {
            protection: Protection::MasterPassword,
            ..request(policy, material)
        };
        assert_eq!(asked(decide(&vault(&confirm, Material::Locked))).ask, Ask::MasterPassword);
        assert_eq!(asked(decide(&vault(&confirm, Material::Ready))).ask, Ask::Confirm);

        let strict = policy(Gate::Master, "never");
        assert_eq!(asked(decide(&vault(&strict, Material::Ready))).ask, Ask::MasterPassword);
    }

    /// Regression: the dialog that unlocked the vault offered to keep the key, and the
    /// copy the agent kept stayed usable after the vault was locked.
    #[test]
    fn a_key_behind_the_master_password_is_never_offered_retention() {
        for retain in ["session", "8h"] {
            let keeps = policy(Gate::Confirm, retain);
            let from_the_vault = UseRequest {
                protection: Protection::MasterPassword,
                ..request(&keeps, Material::Locked)
            };
            let plan = asked(decide(&from_the_vault));
            assert_eq!(plan.ask, Ask::MasterPassword);
            assert_eq!(plan.retention, None, "(retain = {retain}): expected nothing to keep");
            // The same policy on a key file does offer it.
            assert!(asked(decide(&request(&keeps, Material::Locked))).retention.is_some());
        }
    }

    #[test]
    fn burst_grant_replaces_the_click_but_not_an_unlock() {
        let policy = policy(Gate::Confirm, "8h");
        let granted = |material| UseRequest { burst_granted: true, ..request(&policy, material) };
        assert_eq!(decide(&granted(Material::Ready)), Decision::Proceed);
        assert_eq!(asked(decide(&granted(Material::Locked))).ask, Ask::Passphrase);
    }

    #[test]
    fn burst_grant_skips_a_retyped_secret_only_when_the_policy_opts_in() {
        // A function, not a closure: a closure would tie both calls to one borrow of the
        // policy, and the policy changes between them.
        fn granted(policy: &KeyPolicy) -> UseRequest<'_> {
            UseRequest {
                burst_granted: true,
                // A strict file key is never retained, so in practice it is always locked;
                // a vault key behind `master` is the case where the secret is ready.
                protection: Protection::MasterPassword,
                ..request(policy, Material::Ready)
            }
        }
        let mut policy = policy(Gate::Passphrase, "never");
        assert_eq!(asked(decide(&granted(&policy))).ask, Ask::MasterPassword);
        policy.burst = true;
        assert_eq!(decide(&granted(&policy)), Decision::Proceed);
    }

    #[test]
    fn unprotected_key_never_asks_for_a_secret() {
        let unprotected = |policy, material| UseRequest {
            protection: Protection::Unprotected,
            ..request(policy, material)
        };
        let free = policy(Gate::None, "session");
        assert_eq!(decide(&unprotected(&free, Material::Locked)), Decision::Proceed);

        let confirm = policy(Gate::Confirm, "session");
        let plan = asked(decide(&unprotected(&confirm, Material::Locked)));
        assert_eq!(plan.ask, Ask::Confirm);
        assert_eq!(plan.retention, None);

        // The loader rejects this combination; the engine still must not sign silently.
        let strict = policy(Gate::Passphrase, "never");
        assert_eq!(asked(decide(&unprotected(&strict, Material::Ready))).ask, Ask::Confirm);
    }

    #[test]
    fn device_key_follows_its_gate_and_is_never_offered_retention() {
        let on_device = |policy, prompter| UseRequest {
            protection: Protection::Device,
            prompter,
            ..request(policy, Material::Ready)
        };
        let free = policy(Gate::None, "never");
        assert_eq!(decide(&on_device(&free, Prompter::Unavailable)), Decision::Proceed);

        let confirm = policy(Gate::Confirm, "never");
        let plan = asked(decide(&on_device(&confirm, Prompter::Graphical)));
        assert_eq!(
            plan,
            AskPlan {
                ask: Ask::Confirm,
                retention: None,
                offer_burst: true,
                offer_sign_session: None
            }
        );
        // A terminal cannot click, and a device key has no secret for it to type instead.
        assert_eq!(
            decide(&on_device(&confirm, Prompter::Terminal)),
            Decision::Deny(DenyReason::TerminalNeedsSecret)
        );
    }

    #[test]
    fn without_a_prompter_only_ungated_ready_secrets_proceed() {
        let headless = |policy, material| UseRequest {
            prompter: Prompter::Unavailable,
            ..request(policy, material)
        };
        let free = policy(Gate::None, "session");
        assert_eq!(decide(&headless(&free, Material::Ready)), Decision::Proceed);
        assert_eq!(
            decide(&headless(&free, Material::Locked)),
            Decision::Deny(DenyReason::NoPrompter)
        );
        let confirm = policy(Gate::Confirm, "8h");
        assert_eq!(
            decide(&headless(&confirm, Material::Ready)),
            Decision::Deny(DenyReason::NoPrompter)
        );
    }

    #[test]
    fn terminal_turns_a_click_into_the_secret() {
        let policy = policy(Gate::Confirm, "8h");
        let on_terminal =
            UseRequest { prompter: Prompter::Terminal, ..request(&policy, Material::Ready) };
        assert_eq!(asked(decide(&on_terminal)).ask, Ask::Passphrase);

        let vault_on_terminal =
            UseRequest { protection: Protection::MasterPassword, ..on_terminal };
        assert_eq!(asked(decide(&vault_on_terminal)).ask, Ask::MasterPassword);
    }

    #[test]
    fn terminal_cannot_confirm_a_key_with_no_secret() {
        let policy = policy(Gate::Confirm, "session");
        let decision = decide(&UseRequest {
            prompter: Prompter::Terminal,
            protection: Protection::Unprotected,
            ..request(&policy, Material::Ready)
        });
        assert_eq!(decision, Decision::Deny(DenyReason::TerminalNeedsSecret));
    }

    #[test]
    fn gui_only_key_refuses_the_terminal() {
        let mut policy = policy(Gate::Passphrase, "never");
        policy.prompt = PromptMode::GuiOnly;
        let on_terminal =
            UseRequest { prompter: Prompter::Terminal, ..request(&policy, Material::Locked) };
        assert_eq!(decide(&on_terminal), Decision::Deny(DenyReason::GuiOnly));
        // The graphical prompter is unaffected.
        assert_eq!(asked(decide(&request(&policy, Material::Locked))).ask, Ask::Passphrase);
    }

    #[test]
    fn retention_offer_is_capped_by_the_ceiling() {
        let mut policy = policy(Gate::Confirm, "8h");
        policy.max_retain = "1h".parse().unwrap();
        let offer = asked(decide(&request(&policy, Material::Locked))).retention.unwrap();
        assert_eq!(offer.default.to_string(), "1h");
        assert!(offer.choices.iter().all(|choice| *choice <= policy.max_retain));
    }

    #[test]
    fn resolve_retention_accepts_only_offered_values() {
        let policy = policy(Gate::Confirm, "8h");
        let plan = asked(decide(&request(&policy, Material::Locked)));
        assert_eq!(plan.resolve_retention(Some("1h")).to_string(), "1h");
        assert_eq!(plan.resolve_retention(Some("never")), Retention::Never);
        assert_eq!(plan.resolve_retention(None).to_string(), "8h");
        // More than the ceiling, an off-ladder value and garbage all fall back.
        assert_eq!(plan.resolve_retention(Some("session")).to_string(), "8h");
        assert_eq!(plan.resolve_retention(Some("7h")).to_string(), "8h");
        assert_eq!(plan.resolve_retention(Some("soon")).to_string(), "8h");

        let click = asked(decide(&request(&policy, Material::Ready)));
        assert_eq!(click.resolve_retention(Some("8h")), Retention::Never);
    }

    #[test]
    fn deny_reasons_have_stable_audit_names() {
        assert_eq!(DenyReason::OriginNotAllowed.as_str(), "origin-not-allowed");
        assert_eq!(DenyReason::NoPrompter.as_str(), "no-prompter");
        assert_eq!(DenyReason::GuiOnly.as_str(), "gui-only");
        assert_eq!(DenyReason::TerminalNeedsSecret.as_str(), "terminal-needs-secret");
    }
}
