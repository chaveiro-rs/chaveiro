// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening the vault: its state, logins, quick unlock and the browsers paired with it.

use chaveiro_core::display_text::without_disguises;
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::{tr, trn};
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_proto::{
    BrowserProfile, VaultLoginMethod, VaultQuickUnlock, VaultSourceApproved, VaultState,
    VaultStatus,
};

use super::{Style, Tone, header_row, in_vault, seconds_words, table, write_rows};
use crate::duration::human_duration;
use crate::offers::VaultOffers;

pub(super) fn vault_state_word(vault: &VaultStatus) -> (&'static str, Tone) {
    match vault.state {
        // Nobody can log in to a file that is missing: it is not "logged out".
        VaultState::LoggedOut if VaultOffers::of(vault).unavailable() => {
            (tr!("vault state" => "unavailable"), Tone::Warning)
        }
        VaultState::LoggedOut => (tr!("vault state" => "logged out"), Tone::Warning),
        VaultState::Locked => (tr!("vault state" => "locked"), Tone::Dim),
        VaultState::Unlocked => (tr!("vault state" => "unlocked"), Tone::Good),
    }
}

/// `3 SSH keys`, for a sentence about the vault.
fn ssh_keys_of_the_vault(count: u32) -> String {
    match count {
        0 => tr!("no SSH keys").to_owned(),
        count => trn!("{count} SSH key", "{count} SSH keys", u64::from(count), count = count),
    }
}

/// `3 SSH keys served`, for the line of `vault status`.
fn ssh_keys_served(count: u32) -> String {
    match count {
        0 => tr!("no SSH keys served").to_owned(),
        count => {
            trn!(
                "{count} SSH key served",
                "{count} SSH keys served",
                u64::from(count),
                count = count
            )
        }
    }
}

/// `chaveiro vault`.
#[must_use]
pub fn vault_status(style: Style, vault: &VaultStatus) -> String {
    let (state, tone) = vault_state_word(vault);
    let offers = VaultOffers::of(vault);
    let mut rows = vec![(tr!("row label" => "state"), style.paint(tone, state))];
    if let Some(source) = offers.source_words() {
        rows.push((tr!("row label" => "source"), source));
    }
    // Only a source with an account has one to show, a login to describe and a sync to
    // report on; a file's account is its name, which the heading carries.
    if offers.login()
        && let Some(account) = &vault.account
    {
        rows.push((tr!("row label" => "account"), without_disguises(account)));
    }
    if offers.login()
        && let Some(method) = vault.login_method
    {
        rows.push((tr!("row label" => "login"), login_method_words(method).to_owned()));
    }
    if let Some(reason) = &vault.reason {
        rows.push((tr!("row label" => "why"), without_disguises(reason)));
    }
    let sync_problem = vault.sync_problem.as_deref().map(without_disguises);
    rows.push((tr!("row label" => "ssh keys"), ssh_keys_served(vault.ssh_keys)));
    if offers.sync() {
        if let Some(seconds) = vault.synced_seconds_ago {
            rows.push((
                tr!("row label" => "synced"),
                tr!("{age} ago", age = human_duration(seconds)),
            ));
        }
        if vault.login_required {
            // The server asked for nothing when the agent could not read its tokens from
            // the keyring: the words must not blame it.
            let words = if vault.keyring_problem.is_some() {
                tr!("the keyring was not in use when the agent started, so its stored login was \
                     not read; unlock the keyring and restart the agent, or log in again")
            } else {
                tr!("the server wants a new login before it syncs again")
            };
            rows.push((tr!("row label" => "sync"), style.paint(Tone::Warning, words)));
        } else if let Some(problem) = &sync_problem {
            // The copy on the device stays usable, so this is a warning and not an error.
            rows.push((
                tr!("row label" => "sync"),
                style.paint(Tone::Warning, &tr!("failed: {problem}", problem = problem)),
            ));
        }
    }
    // A file is read, not synced, and by the agent itself when it changes.
    if !offers.sync() && !offers.login() {
        if let Some(seconds) = vault.synced_seconds_ago {
            rows.push((
                tr!("row label" => "read"),
                tr!("{age} ago", age = human_duration(seconds)),
            ));
        }
        if let Some(problem) = &sync_problem {
            // What was read before stays usable, so this is a warning and not an error.
            rows.push((
                tr!("row label" => "reload"),
                style.paint(Tone::Warning, &tr!("failed: {problem}", problem = problem)),
            ));
        }
    }
    for warning in &vault.warnings {
        // The warning is the agent's own sentence, in English.
        rows.push((
            tr!("row label" => "warning"),
            style.paint(Tone::Warning, &without_disguises(&warning.to_string())),
        ));
    }
    let server = without_disguises(&vault.server);
    let mut out = format!("{} {server}\n", style.paint(Tone::Strong, tr!("vault")));
    write_rows(&mut out, style, &rows);
    out
}

/// The account of `vault`, or its server or file when it has none to name.
fn account_name(vault: &VaultStatus) -> String {
    without_disguises(vault.account.as_deref().unwrap_or(&vault.server))
}

/// `chaveiro vault unlock`. `now` says whether this command unlocked it.
#[must_use]
pub fn vault_unlocked(vault: &VaultStatus, now: bool) -> String {
    if !now {
        return tr!("The vault is already unlocked.\n").to_owned();
    }
    let account = account_name(vault);
    tr!(
        "Vault unlocked: {account}, {keys} at hand.\n",
        account = account,
        keys = ssh_keys_of_the_vault(vault.ssh_keys)
    )
}

/// `chaveiro vault login`. `now` says whether this command logged in.
#[must_use]
pub fn vault_logged_in(vault: &VaultStatus, now: bool, chosen: Option<&str>) -> String {
    let account = account_name(vault);
    match (now, vault.state) {
        (true, _) => tr!(
            "Logged in as {account}: the vault is unlocked, {keys} at hand.\n",
            account = account,
            keys = ssh_keys_of_the_vault(vault.ssh_keys)
        ),
        (false, VaultState::Unlocked) => {
            tr!("Already logged in as {account}.\n", account = account)
        }
        (false, VaultState::Locked | VaultState::LoggedOut) => tr!(
            "Already logged in as {account}. The vault is locked; `{command}` opens it.\n",
            account = account,
            command = in_vault("chaveiro vault unlock", chosen)
        ),
    }
}

/// `chaveiro vault quick-unlock [status]`.
#[must_use]
pub fn quick_unlock_status(style: Style, held: &VaultQuickUnlock) -> String {
    let (state, tone) = match (held.enabled, &held.unusable) {
        (false, _) => (tr!("quick unlock state" => "off"), Tone::Dim),
        (true, Some(_)) => (tr!("quick unlock state" => "on, unusable"), Tone::Warning),
        (true, None) => (tr!("quick unlock state" => "on"), Tone::Good),
    };
    let mut rows = vec![(tr!("row label" => "state"), style.paint(tone, state))];
    if let Some(reason) = &held.unusable {
        rows.push((tr!("row label" => "why"), without_disguises(reason)));
    }
    if let Some(seconds) = held.expires_in_seconds {
        rows.push((
            tr!("row label" => "expires"),
            tr!("in {time}; then it is off until turned on", time = human_duration(seconds)),
        ));
    }
    if held.needs_password_first {
        rows.push((
            tr!("row label" => "password"),
            tr!("needed once since the agent started").to_owned(),
        ));
    }
    rows.push((tr!("row label" => "max age"), human_duration(held.max_age_seconds)));
    // Only where the choice exists: the agent reports a key variant on Touch ID, and the
    // setting is on only where someone asked for it.
    if held.login_password || held.key_login_password.is_some() {
        rows.push((tr!("row label" => "login password"), login_password_line(held)));
    }
    match &held.unavailable {
        Some(reason) => rows.push((
            tr!("row label" => "here"),
            style.paint(Tone::Warning, &without_disguises(reason)),
        )),
        None => rows.push((
            tr!("row label" => "here"),
            tr!("{mechanism} is ready", mechanism = Mechanism::of_this_system().name()),
        )),
    }
    let mut out = format!("{}\n", style.paint(Tone::Strong, tr!("quick unlock")));
    write_rows(&mut out, style, &rows);
    out
}

/// What the status row of the Mac's login password says: the setting, and when the key held
/// was made otherwise, that and how to bring the key to the setting.
fn login_password_line(held: &VaultQuickUnlock) -> String {
    let short = |on: bool| -> String {
        if on {
            tr!("setting value" => "on").to_owned()
        } else {
            tr!("setting value" => "off").to_owned()
        }
    };
    let meaning = |on: bool| -> String {
        if on {
            tr!("on: the Mac's login password also unlocks the vault").to_owned()
        } else {
            tr!("off: fingerprints only").to_owned()
        }
    };
    match held.key_login_password {
        Some(key) if key != held.login_password => tr!(
            "set to {setting}, but the key held is {key}; turn quick unlock on again to apply it",
            setting = short(held.login_password),
            key = short(key)
        ),
        Some(key) => meaning(key),
        None => meaning(held.login_password),
    }
}

/// `chaveiro vault quick-unlock enable`, once the agent turned it on.
#[must_use]
pub fn quick_unlock_enabled(held: &VaultQuickUnlock) -> String {
    tr!(
        "Quick unlock is on: the vault unlocks with {mechanism}. It turns off in {time}; turn it \
         on again with the master password.\n",
        mechanism = Mechanism::of_this_system().name(),
        time = human_duration(held.expires_in_seconds.unwrap_or(held.max_age_seconds))
    )
}

/// `chaveiro vault quick-unlock disable`.
#[must_use]
pub fn quick_unlock_disabled() -> String {
    tr!(
        "Quick unlock is off and its {mechanism} key is deleted.\n",
        mechanism = Mechanism::of_this_system().name()
    )
}

/// `chaveiro vault sync`.
#[must_use]
pub fn vault_synced(vault: &VaultStatus) -> String {
    tr!("Vault synced: {keys} at hand.\n", keys = ssh_keys_of_the_vault(vault.ssh_keys))
}

/// `chaveiro vault approve`: each vault now trusted with the source it reads, and whether
/// the next start trusts them too.
#[must_use]
pub fn vault_sources_approved(approved: &VaultSourceApproved) -> String {
    let mut text = String::new();
    for source in &approved.approved {
        text.push_str(&tr!(
            "Approved the vault {vault}, which reads {source}.\n",
            vault = without_disguises(&source.vault),
            source = without_disguises(&source.source)
        ));
    }
    if approved.recorded {
        text.push_str(tr!("The baseline of the configuration names them now.\n"));
    } else {
        text.push_str(tr!(
            "Trusted until the agent stops: the baseline of the configuration does not name \
             every one of them, and `chaveiro reload` on a device with a dialog approves the \
             rest.\n"
        ));
    }
    text
}

/// `chaveiro browser list`. `verified` is false while the vault is locked: its key, which
/// authenticates the list, is not there to check it with.
#[must_use]
pub fn browser_profiles(
    style: Style,
    profiles: &[BrowserProfile],
    verified: bool,
    offsets: &dyn UtcOffsets,
) -> String {
    if profiles.is_empty() {
        return tr!("No browser is paired with the vault.\n").to_owned();
    }
    let header = [
        tr!("column title" => "BROWSER"),
        tr!("column title" => "PAIRED"),
        tr!("column title" => "KEY"),
    ];
    let mut rows = vec![header_row(&header)];
    for profile in profiles {
        rows.push(vec![
            (profile.name.clone(), Some(Tone::Strong)),
            (seconds_words(profile.paired_at, offsets), None),
            (profile.fingerprint.clone(), None),
        ]);
    }
    let mut text = table(style, &rows);
    if !verified {
        text.push_str(tr!("The vault is locked, so this list is not checked yet.\n"));
    }
    text
}

/// `chaveiro browser revoke`.
#[must_use]
pub fn browser_revoked(profile: &BrowserProfile) -> String {
    tr!(
        "Revoked {name}. Its extension gets nothing from the vault until you pair it again.\n",
        name = without_disguises(&profile.name)
    )
}

/// `chaveiro vault logout`.
#[must_use]
pub fn vault_logged_out() -> String {
    tr!("Logged out: the account's offline copy, session and API key are off this device.\n")
        .to_owned()
}

/// How the session was opened, as `vault status` says it.
fn login_method_words(method: VaultLoginMethod) -> &'static str {
    match method {
        VaultLoginMethod::Password => tr!("email and master password"),
        VaultLoginMethod::ApiKey => tr!("personal API key, kept to renew the session"),
        // A newer agent's method: this chaveiro has no words for it.
        VaultLoginMethod::Other => tr!("another method"),
    }
}

/// `chaveiro vault lock`.
#[must_use]
pub fn vault_locked(vault: &VaultStatus) -> String {
    match vault.state {
        VaultState::LoggedOut if VaultOffers::of(vault).unavailable() => {
            tr!("The vault is unavailable: there is nothing to lock.\n").to_owned()
        }
        VaultState::LoggedOut => {
            tr!("No account is logged in: there is nothing to lock.\n").to_owned()
        }
        VaultState::Locked | VaultState::Unlocked => tr!("The vault is locked.\n").to_owned(),
    }
}

#[cfg(test)]
mod tests;
