// SPDX-License-Identifier: GPL-3.0-or-later

//! The browser profiles paired with each vault, and what each was allowed to fill.
//!
//! The pairings are kept in the state directory. Each vault's list carries an HMAC-SHA256
//! by a key derived from that vault, which the agent holds only while the vault is
//! unlocked: a program that writes the file cannot add a profile. As with the baseline of
//! the configuration ([`crate::baseline`]), nothing binds the file to its newest version,
//! so a copy from before a revocation, put back, brings the pairing back.
//!
//! What a profile was allowed to fill is kept in memory only.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaveiro_proto::BrowserProfile;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::Refusal;
use crate::baseline::BaselineFile;

/// The version of the file's layout.
const FORMAT_VERSION: u32 = 1;
/// What the key that authenticates a vault's list is derived for: one use, no other.
pub(super) const PAIRINGS_LABEL: &[u8] = b"chaveiro browser pairings v1";
/// The reason of a list that does not carry its vault's MAC, or does not read. Pairing
/// again replaces it.
pub(super) const PAIRINGS_CHANGED: &str = "browser-pairings-changed";
/// Starts what the MAC covers.
const MAC_CONTEXT: &[u8] = b"chaveiro browser pairings v1 mac";
/// The most profiles one vault is paired with.
const MAX_PROFILES: usize = 64;
/// The most fills remembered at once; past it the oldest is asked about again.
const MAX_GRANTS: usize = 1024;

/// The key that authenticates the pairings of one vault.
pub(super) type PairingsKey = Zeroizing<[u8; 32]>;

/// A paired profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pairing {
    /// What the user calls it.
    pub(super) name: String,
    /// Its public key: the uncompressed point, in Base64.
    pub(super) public_key: String,
    /// In seconds since the Unix epoch.
    pub(super) paired_at: u64,
}

impl Pairing {
    /// The pairing as the control channel lists it.
    pub(super) fn listed(&self) -> BrowserProfile {
        BrowserProfile {
            name: self.name.clone(),
            fingerprint: fingerprint(&self.public_key),
            paired_at: self.paired_at,
        }
    }
}

/// The `SHA256:` fingerprint of a public key in Base64, over the bytes of its point.
pub(super) fn fingerprint(public_key: &str) -> String {
    let point = BASE64.decode(public_key).unwrap_or_default();
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(point));
    format!("SHA256:{digest}")
}

/// The list of one vault, with its MAC in Base64.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedProfiles {
    profiles: Vec<Pairing>,
    mac: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingsText {
    version: u32,
    /// By the vault's name.
    vaults: BTreeMap<String, SealedProfiles>,
}

impl Default for PairingsText {
    fn default() -> Self {
        Self { version: FORMAT_VERSION, vaults: BTreeMap::new() }
    }
}

/// One fill the user allowed: a login, on a site, by a profile, until the vault closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FillGrant {
    /// The vault's name.
    pub(super) vault: String,
    /// [`crate::vault::VaultService::times_closed`] when the approval was asked for.
    pub(super) times_closed: u64,
    /// The profile's public key.
    pub(super) public_key: String,
    /// The item's id.
    pub(super) item_id: String,
    /// The scheme, host and port of the page.
    pub(super) site: String,
}

/// The pairings of every vault.
pub(crate) struct BrowserPairings {
    /// Held while the file is read, changed and written.
    file: Mutex<Box<dyn BaselineFile>>,
    grants: Mutex<Vec<FillGrant>>,
}

impl BrowserPairings {
    pub(crate) fn new(file: Box<dyn BaselineFile>) -> Self {
        Self { file: Mutex::new(file), grants: Mutex::default() }
    }

    /// What the file says of `vault`, unchecked: enough to refuse a stranger before any
    /// dialog, and to show a list while the vault is locked.
    pub(super) fn unverified(&self, vault: &str) -> Result<Vec<Pairing>, Refusal> {
        let mut text = read(&**self.lock())?;
        Ok(text.vaults.remove(vault).map(|sealed| sealed.profiles).unwrap_or_default())
    }

    /// The profiles paired with `vault`, checked with `key`.
    pub(super) fn verified(&self, vault: &str, key: &PairingsKey) -> Result<Vec<Pairing>, Refusal> {
        verified_in(&read(&**self.lock())?, vault, key)
    }

    /// Pairs `added` with `vault`, in place of a pairing of the same key. A list that does
    /// not carry the MAC of `key` is dropped: nobody approved what it holds, or the vault is
    /// another one now. So is a file that does not read at all.
    pub(super) fn add(
        &self,
        vault: &str,
        key: &PairingsKey,
        added: Pairing,
    ) -> Result<(), Refusal> {
        let file = self.lock();
        let mut text = match read(&**file) {
            Err(refusal) if refusal.reason == PAIRINGS_CHANGED => PairingsText::default(),
            text => text?,
        };
        let mut profiles = verified_in(&text, vault, key).unwrap_or_default();
        profiles.retain(|known| known.public_key != added.public_key);
        check_room(&profiles, &added.name)?;
        profiles.push(added);
        profiles.sort_by_key(|pairing| pairing.name.to_lowercase());
        write(&**file, &mut text, vault, key, profiles)
    }

    /// Ends the pairing called `name`, in any case, and what it was allowed to fill.
    pub(super) fn remove(
        &self,
        vault: &str,
        key: &PairingsKey,
        name: &str,
    ) -> Result<Pairing, Refusal> {
        let file = self.lock();
        let mut text = read(&**file)?;
        let mut profiles = verified_in(&text, vault, key)?;
        let wanted = name.trim().to_lowercase();
        let Some(at) = profiles.iter().position(|known| known.name.to_lowercase() == wanted) else {
            let known: Vec<&str> = profiles.iter().map(|known| known.name.as_str()).collect();
            return Err(Refusal::new(
                "unknown-browser",
                format!(
                    "(browser revoke): expected a paired browser ({}) | received: {name:?}",
                    if known.is_empty() { "none".to_owned() } else { known.join(", ") }
                ),
            ));
        };
        let removed = profiles.remove(at);
        write(&**file, &mut text, vault, key, profiles)?;
        self.grants()
            .retain(|grant| grant.vault != vault || grant.public_key != removed.public_key);
        Ok(removed)
    }

    /// Whether the user allowed this fill since the vault last closed.
    pub(super) fn may_fill_again(&self, wanted: &FillGrant) -> bool {
        self.grants().contains(wanted)
    }

    /// Remembers a fill the user allowed, when the profile is paired still. `key` checks the
    /// list. A revocation holds the same lock while it drops what a profile was allowed, so
    /// none is left behind.
    pub(super) fn remember_fill(
        &self,
        key: &PairingsKey,
        allowed: FillGrant,
    ) -> Result<(), Refusal> {
        let file = self.lock();
        let profiles = verified_in(&read(&**file)?, &allowed.vault, key)?;
        if !profiles.iter().any(|known| known.public_key == allowed.public_key) {
            return Ok(());
        }
        let mut grants = self.grants();
        // Those of an earlier unlock can never apply again.
        grants.retain(|grant| {
            grant.vault != allowed.vault || grant.times_closed == allowed.times_closed
        });
        if grants.len() >= MAX_GRANTS {
            grants.remove(0);
        }
        if !grants.contains(&allowed) {
            grants.push(allowed);
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Box<dyn BaselineFile>> {
        self.file.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn grants(&self) -> MutexGuard<'_, Vec<FillGrant>> {
        self.grants.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Refuses a new profile `name` beside `profiles` when it cannot be told from one of them,
/// or there is no room for it.
pub(super) fn check_room(profiles: &[Pairing], name: &str) -> Result<(), Refusal> {
    if profiles.iter().any(|known| known.name.to_lowercase() == name.to_lowercase()) {
        return Err(Refusal::new(
            "browser-name-taken",
            format!(
                "(browser pair): expected a name no paired browser has | received: {name:?}; \
                 `chaveiro browser revoke` ends the other pairing"
            ),
        ));
    }
    if profiles.len() >= MAX_PROFILES {
        return Err(Refusal::new(
            "too-many-browsers",
            format!(
                "(browser pair): expected at most {MAX_PROFILES} paired browsers | received: one \
                 more"
            ),
        ));
    }
    Ok(())
}

fn unusable(received: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        "browser-pairings-unusable",
        format!(
            "(browser-pairings.json): expected a file this version reads | received: {received}"
        ),
    )
}

fn read(file: &dyn BaselineFile) -> Result<PairingsText, Refusal> {
    /// All a file of another version is sure to have.
    #[derive(Deserialize)]
    struct Versioned {
        version: u32,
    }

    let Some(text) = file.read().map_err(unusable)? else { return Ok(PairingsText::default()) };
    // Not one to replace: a newer agent wrote it.
    if let Ok(Versioned { version }) = serde_json::from_str(&text)
        && version != FORMAT_VERSION
    {
        return Err(unusable(format_args!("version {version}")));
    }
    serde_json::from_str(&text).map_err(|error| {
        Refusal::new(
            PAIRINGS_CHANGED,
            format!(
                "(browser-pairings.json): expected the list this agent wrote | received: {error}; \
                 pair the browsers again"
            ),
        )
    })
}

fn verified_in(
    text: &PairingsText,
    vault: &str,
    key: &PairingsKey,
) -> Result<Vec<Pairing>, Refusal> {
    let Some(sealed) = text.vaults.get(vault) else { return Ok(Vec::new()) };
    let matches = BASE64.decode(&sealed.mac).is_ok_and(|mac| {
        mac_of(vault, key, &sealed.profiles).is_ok_and(|made| made.verify_slice(&mac).is_ok())
    });
    if matches {
        Ok(sealed.profiles.clone())
    } else {
        Err(Refusal::new(
            PAIRINGS_CHANGED,
            format!(
                "(browser pairings of vault {vault}): expected the list this vault sealed | \
                 received: one that something else wrote, or that another account or master key \
                 sealed; pair the browsers again"
            ),
        ))
    }
}

fn mac_of(vault: &str, key: &PairingsKey, profiles: &[Pairing]) -> Result<Hmac<Sha256>, Refusal> {
    let content = serde_json::to_vec(profiles).map_err(unusable)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_slice()).map_err(unusable)?;
    mac.update(MAC_CONTEXT);
    // Length first, so the name and the content cannot run into each other.
    mac.update(&(vault.len() as u64).to_be_bytes());
    mac.update(vault.as_bytes());
    mac.update(&content);
    Ok(mac)
}

fn write(
    file: &dyn BaselineFile,
    text: &mut PairingsText,
    vault: &str,
    key: &PairingsKey,
    profiles: Vec<Pairing>,
) -> Result<(), Refusal> {
    let mac = BASE64.encode(mac_of(vault, key, &profiles)?.finalize().into_bytes());
    text.vaults.insert(vault.to_owned(), SealedProfiles { profiles, mac });
    let written = serde_json::to_string_pretty(text).map_err(unusable)?;
    file.replace(&written).map_err(|error| {
        Refusal::new(
            "browser-pairings-unwritten",
            format!("(browser pairings): expected the file written | received: {error}"),
        )
    })
}
