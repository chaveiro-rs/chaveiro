// SPDX-License-Identifier: GPL-3.0-or-later

//! The record of when the master password last opened the account, which is what the age
//! limit of quick unlock counts from.
//!
//! The envelope cannot carry it: it is sealed when quick unlock is turned on, and a
//! password unlock later has no secret from the system to seal it again with. So the
//! record is a second token store entry, `quick-unlock-proof`, written after every
//! password unlock while an envelope exists and never by a quick unlock:
//!
//! ```text
//! {"v":1,"provedAt":<unix seconds>,"mac":"<base64>"}
//! ```
//!
//! `mac` is HMAC-SHA256 over the account digest and `provedAt`, under a key that HKDF
//! makes from the user key. Only a process that has the user key can write a record that
//! verifies, so a quick unlock can check it once the envelope has opened and nobody who
//! only reaches the store can make the window longer. What that someone can do is put back
//! an older record the store once held, which makes the window shorter. A missing record,
//! an unreadable one and one that does not verify all read as "the master password is
//! needed".

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{FUTURE_SKEW_SECONDS, QuickUnlockLimits};
use crate::crypto::encoding::{b64_decode, b64_encode};
use crate::crypto::keys::SymmetricKey;
use crate::crypto::{hkdf_sha256, hmac_sha256, hmac_sha256_verify};

/// Token store entry of the record.
pub(in crate::account) const ENTRY: &str = "quick-unlock-proof";
const VERSION: u32 = 1;
/// Domain separation of the MAC key.
const KEY_INFO: &[u8] = b"chaveiro quick-unlock password proof v1";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Stored {
    v: u32,
    proved_at: u64,
    /// Base64 of the MAC.
    mac: String,
}

/// A record after its fields were read; it still has to be [`verify`](Self::verify)ed.
pub(super) struct ParsedProof {
    pub(super) proved_at: u64,
    mac: Vec<u8>,
}

/// The MAC key: HKDF-SHA256 of the user key's bytes, with its own label so it shares
/// nothing with the key that seals the envelope.
fn mac_key(user_key: &SymmetricKey) -> Zeroizing<[u8; 32]> {
    // This cannot fail; a failure would give zeros for sealing and checking alike.
    hkdf_sha256(user_key.material(), KEY_INFO).unwrap_or_default()
}

/// The stored text of a record saying the password was proved at `proved_at`.
pub(super) fn seal(
    user_key: &SymmetricKey,
    binding: &[u8; 32],
    proved_at: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let at = proved_at.to_be_bytes();
    let mac = hmac_sha256(mac_key(user_key).as_slice(), &[binding.as_slice(), at.as_slice()]);
    serde_json::to_vec(&Stored { v: VERSION, proved_at, mac: b64_encode(&mac) })
}

/// Reads stored bytes. The error is the received part of a message.
pub(super) fn parse(bytes: &[u8]) -> Result<ParsedProof, String> {
    let stored: Stored = serde_json::from_slice(bytes)
        .map_err(|error| format!("an unreadable master password record ({error})"))?;
    if stored.v != VERSION {
        return Err(format!(
            "a master password record of version {}, this build reads {VERSION}",
            stored.v
        ));
    }
    let mac = b64_decode("quick unlock proof", &stored.mac).map_err(|error| error.to_string())?;
    Ok(ParsedProof { proved_at: stored.proved_at, mac })
}

impl ParsedProof {
    /// Whether the record was written by a holder of `user_key` for this account.
    pub(super) fn verify(&self, user_key: &SymmetricKey, binding: &[u8; 32]) -> bool {
        let at = self.proved_at.to_be_bytes();
        hmac_sha256_verify(
            mac_key(user_key).as_slice(),
            &[binding.as_slice(), at.as_slice()],
            &self.mac,
        )
    }
}

/// Whether a password proved at `proved_at` is older than `limits` allow at `now`: the
/// age limit ran out, as opposed to a record dated ahead of the clock.
pub(super) fn is_expired(proved_at: u64, limits: &QuickUnlockLimits, now: u64) -> bool {
    proved_at <= now.saturating_add(FUTURE_SKEW_SECONDS)
        && now.saturating_sub(proved_at) > limits.max_age_seconds
}

/// Why a password proved at `proved_at` is too old, or too far ahead of the clock, at
/// `now` for `limits`.
pub(super) fn age_refusal(proved_at: u64, limits: &QuickUnlockLimits, now: u64) -> Option<String> {
    if proved_at > now.saturating_add(FUTURE_SKEW_SECONDS) {
        return Some(format!(
            "a master password proof dated {} seconds ahead of the clock",
            proved_at - now
        ));
    }
    let age = now.saturating_sub(proved_at);
    (age > limits.max_age_seconds).then(|| {
        format!(
            "the master password was last proved {age} seconds ago, the limit is {}",
            limits.max_age_seconds
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::test_rng::HashRng;

    fn key(seed: u64) -> SymmetricKey {
        SymmetricKey::generate_aes256_cbc_hmac(&mut HashRng::new(seed))
    }

    #[test]
    fn a_record_verifies_for_its_key_account_and_time_only() {
        let (user_key, binding) = (key(1), [3u8; 32]);
        let stored = seal(&user_key, &binding, 1_000).unwrap();
        let record = parse(&stored).unwrap();
        assert_eq!(record.proved_at, 1_000);
        assert!(record.verify(&user_key, &binding));
        assert!(!record.verify(&key(2), &binding), "another user key");
        assert!(!record.verify(&user_key, &[4u8; 32]), "another account");

        let text = String::from_utf8(stored).unwrap();
        let later = parse(text.replace("\"provedAt\":1000", "\"provedAt\":2000").as_bytes());
        assert!(
            !later.unwrap().verify(&user_key, &binding),
            "(edited date): expected the MAC to fail"
        );
    }

    #[test]
    fn parse_names_what_is_wrong() {
        let received = |text: &str| parse(text.as_bytes()).err().unwrap_or_default();
        assert!(received("nope").starts_with("an unreadable master password record"));
        assert!(
            received(r#"{"v":1,"provedAt":1,"mac":"AA==","x":1}"#)
                .starts_with("an unreadable master password record")
        );
        assert_eq!(
            received(r#"{"v":3,"provedAt":1,"mac":"AA=="}"#),
            "a master password record of version 3, this build reads 1"
        );
        assert!(received(r#"{"v":1,"provedAt":1,"mac":"!!"}"#).starts_with("(quick unlock proof)"));
    }

    #[test]
    fn the_age_limit_counts_from_the_proof_and_refuses_the_future() {
        let limits = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: None };
        assert_eq!(age_refusal(1_000, &limits, 1_100), None, "the limit itself is allowed");
        assert_eq!(
            age_refusal(1_000, &limits, 1_101).as_deref(),
            Some("the master password was last proved 101 seconds ago, the limit is 100")
        );
        assert_eq!(age_refusal(1_300, &limits, 1_000), None, "small clock skew is allowed");
        assert_eq!(
            age_refusal(1_301, &limits, 1_000).as_deref(),
            Some("a master password proof dated 301 seconds ahead of the clock")
        );
    }

    #[test]
    fn only_an_age_past_the_limit_counts_as_expired() {
        let limits = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: None };
        assert!(!is_expired(1_000, &limits, 1_100), "(age at the limit): expected not expired");
        assert!(is_expired(1_000, &limits, 1_101), "(age past the limit): expected expired");
        assert!(
            !is_expired(1_301, &limits, 1_000),
            "(dated ahead of the clock): expected refused as edited, not as expired"
        );
    }
}
