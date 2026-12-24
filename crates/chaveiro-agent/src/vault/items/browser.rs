// SPDX-License-Identifier: GPL-3.0-or-later

//! Logins for a browser's extension.
//!
//! A browser profile holds a key of its own. It proves so on each connection by signing
//! bytes the agent picked, and it gets nothing until the user paired that key with the
//! vault in the agent's dialog. From then on it may list the logins of a page, by name and
//! user name, and ask for one of them.
//!
//! The page is the extension's word: the agent has no way to see the browser's tab. What
//! the agent holds to is that a login leaves only for a page its own URIs stand for
//! ([`PageAddress`]), one login at a time, and that the user allowed that profile to fill it
//! on that site since the vault was unlocked. No terminal answers any of it.

use std::sync::OnceLock;

use chaveiro_core::display_text::is_hidden_in_display;
use chaveiro_proto::{
    BROWSER_NOT_PAIRED_REASON, BROWSER_PROOF_CONTEXT, BrowserLogin, BrowserProfile, BrowserProof,
    MAX_BROWSER_PROFILE_CHARS, NO_LOGIN_REASON,
};
use chaveiro_vault::model::{PageAddress, UriMatch};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};

use super::*;

mod pairings;
#[cfg(test)]
mod tests;

pub(crate) use pairings::BrowserPairings;
use pairings::{
    FillGrant, PAIRINGS_CHANGED, PAIRINGS_LABEL, Pairing, PairingsKey, check_room, fingerprint,
};

/// The most regular expressions of one item that are tried on a page. Whoever shares the
/// item wrote them, and the costliest takes tens of milliseconds.
const MAX_PATTERNS_PER_ITEM: usize = 16;

/// The most characters of the item id a client sent that go to the audit log.
const MAX_RECORDED_ID_CHARS: usize = 64;

/// What one control connection asked a browser profile to sign.
#[derive(Debug, Default)]
pub(crate) struct BrowserSession(OnceLock<[u8; 32]>);

/// A browser profile that proved it holds its key on this connection. Not that it is
/// paired.
struct ProvenKey {
    /// The uncompressed point, in Base64 as this agent writes it.
    public_key: String,
}

/// Answers `browser-challenge`: the same bytes for as long as the connection lasts.
pub(crate) fn challenge(caller: &Caller<'_>) -> Result<String, ControlError> {
    let Some(session) = caller.browser else { return Err(no_challenge()) };
    if let Some(bytes) = session.0.get() {
        return Ok(BASE64.encode(bytes));
    }
    let mut fresh = [0_u8; 32];
    getrandom::fill(&mut fresh).map_err(|error| {
        ControlError::new(
            ErrorCode::Failed,
            format!("(browser challenge): expected random bytes | received: {error}"),
        )
    })?;
    Ok(BASE64.encode(session.0.get_or_init(|| fresh)))
}

fn no_challenge() -> ControlError {
    ControlError::new(
        ErrorCode::NotAllowed,
        "(browser): expected a browser-challenge asked on this connection first | received: none"
            .to_owned(),
    )
    .with_reason("no-challenge")
}

/// Checks `proof` against what this connection was asked to sign.
fn proven(caller: &Caller<'_>, proof: &BrowserProof) -> Result<ProvenKey, ControlError> {
    let challenge = caller.browser.and_then(|session| session.0.get()).ok_or_else(no_challenge)?;
    let mut signed = BROWSER_PROOF_CONTEXT.as_bytes().to_vec();
    signed.push(0);
    signed.extend_from_slice(challenge);
    let point = BASE64.decode(&proof.public_key).ok().filter(|point| point.len() == 65);
    let verified = point.and_then(|point| {
        let key = VerifyingKey::from_sec1_bytes(&point).ok()?;
        let signature = Signature::from_slice(&BASE64.decode(&proof.signature).ok()?).ok()?;
        key.verify(&signed, &signature).ok()?;
        Some(ProvenKey { public_key: BASE64.encode(point) })
    });
    verified.ok_or_else(|| {
        ControlError::new(
            ErrorCode::NotAllowed,
            "(browser): expected a P-256 key and its signature over this connection's challenge | \
             received: another"
                .to_owned(),
        )
        .with_reason("bad-proof")
    })
}

fn not_paired() -> ControlError {
    ControlError::new(
        ErrorCode::NotAllowed,
        "(browser): expected a browser profile paired with this vault | received: one that is \
         not; pair it from the extension"
            .to_owned(),
    )
    .with_reason(BROWSER_NOT_PAIRED_REASON)
}

fn locked(vault: &OpenVault) -> ControlError {
    ControlError::new(
        ErrorCode::VaultLocked,
        format!("(vault {}): expected an unlocked vault | received: locked", vault.source),
    )
}

/// The key that seals the pairings of `vault`, which has to be unlocked.
fn sealing_key(vault: &OpenVault) -> Result<PairingsKey, ControlError> {
    if let Some(key) = vault.service.derived_key(PAIRINGS_LABEL) {
        return Ok(key);
    }
    Err(match vault.service.state() {
        VaultState::LoggedOut { .. } => logged_out(vault, "use it from a browser"),
        VaultState::Locked { .. } => locked(vault),
        // Whoever reads the key file could seal a list too.
        VaultState::Unlocked { .. } => ControlError::new(
            ErrorCode::NotAllowed,
            format!(
                "(vault {}): expected a vault with a master password, which protects the list of \
                 paired browsers | received: a database a key file alone opens",
                vault.source
            ),
        )
        .with_reason("no-master-password"),
    })
}

/// The pairing of `key` with `vault`, when it has one the vault vouches for.
fn pairing_of(
    state: &DaemonState,
    vault: &OpenVault,
    key: &ProvenKey,
) -> Result<Pairing, ControlError> {
    state
        .browser_pairings
        .verified(&vault.name, &sealing_key(vault)?)
        .map_err(Refusal::into_error)?
        .into_iter()
        .find(|known| known.public_key == key.public_key)
        .ok_or_else(not_paired)
}

fn page_address(page: &str) -> Result<PageAddress, ControlError> {
    // The address is not repeated: it may hold a sign-in token.
    PageAddress::parse(page).ok_or_else(|| {
        ControlError::new(
            ErrorCode::Failed,
            "(browser): expected the http or https address of a page | received: another"
                .to_owned(),
        )
        .with_reason("not-a-web-page")
    })
}

/// Whether `item` is a login with a password that belongs to `page`.
fn belongs_to(item: &VaultItem, page: &PageAddress) -> bool {
    let mut patterns = 0;
    item.item_type == ItemType::Login
        && item.stored_secrets.contains(&SecretField::Password)
        && item.uris.iter().enumerate().any(|(index, uri)| {
            let setting = item.uri_matches.get(index).copied().flatten();
            patterns += usize::from(setting == Some(UriMatch::RegularExpression));
            (setting != Some(UriMatch::RegularExpression) || patterns <= MAX_PATTERNS_PER_ITEM)
                && page.matches(uri, setting)
        })
}

fn items_of(vault: &OpenVault) -> Result<Vec<VaultItem>, ControlError> {
    vault.service.items().map_err(|error| {
        ControlError::new(ErrorCode::Failed, error.to_string()).with_reason("unavailable")
    })
}

/// The name of a profile as the user reads it in a dialog.
fn profile_name(asked: &str) -> Result<String, ControlError> {
    let name = asked.trim();
    let length = name.chars().count();
    if (1..=MAX_BROWSER_PROFILE_CHARS).contains(&length) && !name.chars().any(is_hidden_in_display)
    {
        return Ok(name.to_owned());
    }
    Err(ControlError::new(
        ErrorCode::Failed,
        format!(
            "(browser pair): expected a name of 1 to {MAX_BROWSER_PROFILE_CHARS} visible \
             characters | received: {length} characters, or a hidden one"
        ),
    )
    .with_reason("bad-browser-name"))
}

/// A record of a change to the paired browsers.
fn pairing_event(
    caller: &Caller<'_>,
    outcome: AuditOutcome,
    purpose: &str,
    name: &str,
    fingerprint: &str,
) -> AuditEvent {
    AuditEvent {
        subject_id: Some(fingerprint.to_owned()),
        purpose: Some(purpose.to_owned()),
        ..vault_event(AuditAction::Policy, outcome, name, caller)
    }
}

/// Answers `browser-pair`.
pub(crate) fn pair(
    state: &DaemonState,
    caller: &Caller<'_>,
    proof: &BrowserProof,
    profile: &str,
) -> Result<BrowserProfile, ControlError> {
    let caller = &Caller { terminal: None, ..*caller };
    let key = proven(caller, proof)?;
    let name = profile_name(profile)?;
    let vault = open_vault(state, caller)?;
    let account = match unlock(state, caller)?.account {
        Some(account) => account,
        None => vault.source.clone(),
    };
    // Before the dialog: one that leads to a refusal asks the user for nothing.
    let known = match state.browser_pairings.verified(&vault.name, &sealing_key(vault)?) {
        // A list the vault does not vouch for is replaced: this is the way out of it.
        Err(refusal) if refusal.reason == PAIRINGS_CHANGED => Vec::new(),
        known => known.map_err(Refusal::into_error)?,
    };
    let others: Vec<Pairing> =
        known.into_iter().filter(|known| known.public_key != key.public_key).collect();
    check_room(&others, &name).map_err(Refusal::into_error)?;

    let fingerprint = fingerprint(&key.public_key);
    let question = Question {
        burst_seconds: None,
        ask: prompt::Ask::Confirm,
        subject: vault.dialog_subject(&account),
        action: prompt::Action::PairBrowser {
            profile: name.clone(),
            fingerprint: fingerprint.clone(),
        },
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: state.vault_name_for_dialog(vault),
        unapproved_source: None,
    };
    let outcome =
        state.agent.ask_question(question, None, caller.hung_up, &mut |_| Judgement::Accept);
    let event = |outcome| pairing_event(caller, outcome, "paired a browser", &name, &fingerprint);
    if outcome != QuestionOutcome::Accepted {
        if outcome.is_worth_recording() {
            state.audit.record(AuditEvent {
                reason: outcome.audit_reason().map(str::to_owned),
                ..event(audit_outcome_of(&outcome))
            });
        }
        let asker = state.agent.prompter_with(None);
        return Err(not_answered("browser pair", "an approval", outcome, asker));
    }

    let pairing = Pairing { name: name.clone(), public_key: key.public_key, paired_at: unix_now() };
    let listed = pairing.listed();
    // The key is taken again: the vault may have locked while the dialog was open.
    let written = sealing_key(vault).and_then(|key| {
        state.browser_pairings.add(&vault.name, &key, pairing).map_err(Refusal::into_error)
    });
    state.audit.record(match &written {
        Ok(()) => {
            AuditEvent { approval: Some("confirm".to_owned()), ..event(AuditOutcome::Allowed) }
        }
        Err(error) => AuditEvent { reason: error.reason.clone(), ..event(AuditOutcome::Failed) },
    });
    written.map(|()| listed)
}

/// Answers `browser-logins`.
pub(crate) fn logins(
    state: &DaemonState,
    caller: &Caller<'_>,
    proof: &BrowserProof,
    page: &str,
) -> Result<Vec<BrowserLogin>, ControlError> {
    let key = proven(caller, proof)?;
    let page = page_address(page)?;
    let vault = open_vault(state, caller)?;
    pairing_of(state, vault, &key)?;
    let mut logins: Vec<BrowserLogin> = items_of(vault)?
        .into_iter()
        // One the account may not see could not be filled.
        .filter(|item| belongs_to(item, &page) && !item.password_hidden)
        .map(|item| BrowserLogin {
            name: shown_name(&item).to_owned(),
            id: item.id,
            username: item.username.filter(|username| !username.is_empty()),
        })
        .collect();
    logins.sort_by_cached_key(|login| (login.name.to_lowercase(), login.username.clone()));
    Ok(logins)
}

/// What a fill came to so far, for its audit record.
struct FillAttempt {
    /// The item's name, or the site until the item is known to belong to it.
    subject: String,
    /// The item's id, as it was asked for.
    item_id: String,
    site: String,
    /// The profile's name, or the fingerprint of a key that is not paired.
    browser: String,
    outcome: AuditOutcome,
    approval: Option<&'static str>,
    /// False for a retry refused during a pause after its first: it leaves no record.
    worth_recording: bool,
}

/// Answers `browser-fill`: the user name and password of `item_id`, for `page`. Each one is
/// one audit record, given or not.
pub(crate) fn fill(
    state: &DaemonState,
    caller: &Caller<'_>,
    proof: &BrowserProof,
    page: &str,
    item_id: &str,
) -> Result<VaultCredential, ControlError> {
    let caller = &Caller { terminal: None, ..*caller };
    let page = page_address(page)?;
    let mut attempt = FillAttempt {
        subject: page.origin(),
        // Whatever the client sent, cut to well over the length of an id.
        item_id: item_id.chars().take(MAX_RECORDED_ID_CHARS).collect(),
        site: page.origin(),
        browser: "a browser without a valid key".to_owned(),
        outcome: AuditOutcome::Refused,
        approval: None,
        worth_recording: true,
    };
    let filled = proven(caller, proof)
        .and_then(|key| fill_for(state, caller, &key, &page, item_id, &mut attempt));
    if attempt.worth_recording {
        let purpose = format!("password on {} in {}", attempt.site, attempt.browser);
        let reason = filled.as_ref().err().map(|error| {
            error.reason.clone().unwrap_or_else(|| match error.code {
                ErrorCode::VaultLocked => "locked".to_owned(),
                ErrorCode::VaultLoggedOut => "logged-out".to_owned(),
                _ => "unavailable".to_owned(),
            })
        });
        state.audit.record(AuditEvent {
            reason,
            approval: attempt.approval.map(str::to_owned),
            ..reveal_event(
                caller,
                if filled.is_ok() { AuditOutcome::Allowed } else { attempt.outcome },
                &attempt.subject,
                Some(&attempt.item_id),
                &purpose,
            )
        });
    }
    filled
}

/// What a fill of `item` has to ask, whatever was allowed before.
fn fill_gate(state: &DaemonState, vault: &OpenVault, item: &VaultItem) -> prompt::Ask {
    let gate = if item.reprompt { Gate::Master } else { state.vault_cli_gate(&vault.name) };
    match gate {
        Gate::Master | Gate::Passphrase => prompt::Ask::MasterPassword,
        // `none` lets a program read a field unasked. The site here is the extension's
        // word, so the first fill asks all the same.
        Gate::None | Gate::Confirm => prompt::Ask::Confirm,
    }
}

fn fill_for(
    state: &DaemonState,
    caller: &Caller<'_>,
    key: &ProvenKey,
    page: &PageAddress,
    item_id: &str,
    attempt: &mut FillAttempt,
) -> Result<VaultCredential, ControlError> {
    attempt.browser = fingerprint(&key.public_key);
    let vault = open_vault(state, caller)?;
    if matches!(vault.service.state(), VaultState::Locked { .. }) {
        // A key the file does not name opens no dialog. Whether the vault vouches for the
        // file shows once it is unlocked.
        let claimed =
            state.browser_pairings.unverified(&vault.name).map_err(Refusal::into_error)?;
        if !claimed.iter().any(|known| known.public_key == key.public_key) {
            return Err(not_paired());
        }
        unlock(state, caller)?;
    }

    // Everything is read again after a dialog: while it was open the pairing may have been
    // revoked, the vault locked, or a sync brought an item that has another address or
    // asks for more.
    let mut answered = None;
    let (item, approval) = loop {
        let pairing = pairing_of(state, vault, key)?;
        attempt.browser.clone_from(&pairing.name);
        let found =
            items_of(vault)?.into_iter().find(|item| item.id == item_id && belongs_to(item, page));
        // The same answer for an item that is not there and one of another site.
        let Some(item) = found else {
            return Err(Refusal::new(
                NO_LOGIN_REASON,
                format!(
                    "(browser fill): expected a login with a password for {} | received: an \
                     item that is not one",
                    attempt.site
                ),
            )
            .into_error());
        };
        shown_name(&item).clone_into(&mut attempt.subject);
        let password = FoundField {
            field: ItemField::Secret(SecretField::Password),
            name: "password".to_owned(),
            label: "password".to_owned(),
        };
        if let Some(refusal) = hidden_field(&item, &password) {
            return Err(refusal.into_error());
        }
        let grant = FillGrant {
            vault: vault.name.clone(),
            // Taken before the dialog, so a lock while it is open ends what it grants.
            times_closed: vault.service.times_closed(),
            public_key: key.public_key.clone(),
            item_id: item.id.clone(),
            site: attempt.site.clone(),
        };
        let ask = fill_gate(state, vault, &item);
        match answered {
            Some(prompt::Ask::MasterPassword) => break (item, "master-password"),
            Some(_) if ask == prompt::Ask::Confirm => break (item, "confirm"),
            // Allowed with a click, and it takes the master password now.
            Some(_) => {}
            None if ask == prompt::Ask::Confirm
                && state.browser_pairings.may_fill_again(&grant) =>
            {
                break (item, "until-locked");
            }
            None => {}
        }

        let action = prompt::Action::FillInBrowser {
            site: attempt.site.clone(),
            profile: pairing.name,
            until_locked: ask == prompt::Ask::Confirm,
        };
        let subject = (shown_name(&item), password.label.as_str());
        let (outcome, _) = ask_about_reveal(state, vault, caller, subject, ask, action, None);
        if outcome != QuestionOutcome::Accepted {
            attempt.outcome = audit_outcome_of(&outcome);
            attempt.worth_recording = outcome.is_worth_recording();
            let wanted =
                if ask == prompt::Ask::Confirm { "an approval" } else { "the master password" };
            let asker = state.agent.prompter_with(None);
            return Err(not_answered("browser fill", wanted, outcome, asker));
        }
        if ask == prompt::Ask::Confirm {
            let sealing = sealing_key(vault)?;
            state.browser_pairings.remember_fill(&sealing, grant).map_err(Refusal::into_error)?;
        }
        answered = Some(ask);
    };

    attempt.approval = Some(approval);
    attempt.outcome = AuditOutcome::Failed;
    let name = shown_name(&item);
    let revealed = vault
        .service
        .reveal(&item.id, SecretField::Password, unix_now())
        .map_err(|error| Refusal::new("unavailable", error.to_string()).into_error())?
        .ok_or_else(|| absent_field(name, "password").into_error())?;
    Ok(VaultCredential {
        item: name.to_owned(),
        item_id: item.id.clone(),
        username: item.username.clone().filter(|username| !username.is_empty()),
        password: SecretText::new(String::from(revealed.value.as_str())),
    })
}

/// Answers `browser-profiles`: the paired profiles, and whether the vault vouched for them.
pub(crate) fn profiles(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<(Vec<BrowserProfile>, bool), ControlError> {
    let vault = open_vault(state, caller)?;
    let key = vault.service.derived_key(PAIRINGS_LABEL);
    let pairings = match &key {
        Some(key) => state.browser_pairings.verified(&vault.name, key),
        None => state.browser_pairings.unverified(&vault.name),
    }
    .map_err(Refusal::into_error)?;
    Ok((pairings.iter().map(Pairing::listed).collect(), key.is_some()))
}

/// Answers `browser-revoke`.
pub(crate) fn revoke(
    state: &DaemonState,
    caller: &Caller<'_>,
    profile: &str,
) -> Result<BrowserProfile, ControlError> {
    let vault = open_vault(state, caller)?;
    unlock(state, caller)?;
    let removed = state
        .browser_pairings
        .remove(&vault.name, &sealing_key(vault)?, profile)
        .map_err(Refusal::into_error)?
        .listed();
    state.audit.record(pairing_event(
        caller,
        AuditOutcome::Allowed,
        "revoked a browser",
        &removed.name,
        &removed.fingerprint,
    ));
    Ok(removed)
}
