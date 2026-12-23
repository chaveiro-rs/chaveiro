// SPDX-License-Identifier: GPL-3.0-or-later

//! Authorization sessions: the key derivations, the HMAC that authorizes a command, and the
//! obfuscation of a command's first parameter, so that an authorization value never travels
//! in the clear between this program and the TPM.
//!
//! A *salted* HMAC session is started with a random salt that only the TPM can recover (it
//! is agreed with the storage key by ECDH). The session key derived from it is unknown to
//! anything that only watches the bus, and the key's authorization value is only ever an
//! HMAC key here, never sent. A password session (`TPM_RS_PW`) sends the value as it is, and
//! this program uses one only where the value is empty.
//!
//! Sources, all TCG TPM 2.0 Library: Part 1 (Architecture) section 11.4.10 (`KDFa`, `KDFe`),
//! section 19.6 (session key, `authHMAC`, `rpHMAC`) and section 21 (parameter encryption:
//! the XOR obfuscation); Part 3 (Commands) `TPM2_StartAuthSession`.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::wire::Writer;

/// The size of a SHA-256 digest, which is also the size of every nonce and key here.
pub(super) const DIGEST_LENGTH: usize = 32;

/// `TPMA_SESSION.decrypt`: the session decrypts the first parameter of the command.
pub(super) const SESSION_DECRYPT: u8 = 0x20;

/// The session attribute that has the TPM obfuscate the first parameter of its answer.
pub(super) const SESSION_ENCRYPT: u8 = 0x40;

type HmacSha256 = Hmac<Sha256>;

/// `HMAC-SHA256(key, parts…)`.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; DIGEST_LENGTH], String> {
    // HMAC takes a key of any length, so this does not fail in practice.
    let mut mac = HmacSha256::new_from_slice(key).map_err(|error| {
        format!("(HMAC-SHA256 key): expected any length to be accepted | received: {error}")
    })?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// `KDFa` (Part 1, section 11.4.10.2): the counter-mode HMAC KDF of the session keys.
///
/// `K(i) = HMAC(key, i || label || 0x00 || contextU || contextV || bits)`, `i` and `bits`
/// as four big-endian bytes, the output the first `bits / 8` bytes of `K(1) || K(2) || …`.
///
/// # Errors
///
/// The HMAC rejected the key, which SHA-256 HMACs do not do.
pub(super) fn kdfa(
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let length = usize::try_from(bits / 8).unwrap_or_default();
    let mut output = Zeroizing::new(Vec::with_capacity(length + DIGEST_LENGTH));
    let mut counter: u32 = 0;
    while output.len() < length {
        counter += 1;
        output.extend_from_slice(&hmac_sha256(
            key,
            &[
                &counter.to_be_bytes(),
                label.as_bytes(),
                &[0],
                context_u,
                context_v,
                &bits.to_be_bytes(),
            ],
        )?);
    }
    output.truncate(length);
    Ok(output)
}

/// `KDFe` (Part 1, section 11.4.10.3, the SP 800-56A concatenation KDF with SHA-256):
/// derives the salt of an ECC-salted session from the ECDH `z` value (the x coordinate of the
/// shared point).
///
/// `K(i) = SHA256(i || z || label || 0x00 || partyU || partyV)`. The label's terminating zero
/// is part of what is hashed, as the reference implementation hashes the string with its NUL.
pub(super) fn kdfe(
    z: &[u8],
    label: &str,
    party_u: &[u8],
    party_v: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let length = usize::try_from(bits / 8).unwrap_or_default();
    let mut output = Zeroizing::new(Vec::with_capacity(length + DIGEST_LENGTH));
    let mut counter: u32 = 0;
    while output.len() < length {
        counter += 1;
        let mut hash = Sha256::new();
        hash.update(counter.to_be_bytes());
        hash.update(z);
        hash.update(label.as_bytes());
        hash.update([0]);
        hash.update(party_u);
        hash.update(party_v);
        output.extend_from_slice(&hash.finalize());
    }
    output.truncate(length);
    output
}

/// An authorization value as the TPM keys the HMAC with it: without its trailing zero bytes
/// (Part 1, section 19.6.4.3).
pub(super) fn trimmed_auth(auth_value: &[u8]) -> &[u8] {
    let end = auth_value.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    auth_value.get(..end).unwrap_or_default()
}

/// A started HMAC session: its handle, the key derived from its salt, and the last nonce the
/// TPM gave.
pub(super) struct HmacSession {
    pub(super) handle: u32,
    session_key: Zeroizing<Vec<u8>>,
    nonce_tpm: Vec<u8>,
}

impl std::fmt::Debug for HmacSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The session key is a secret for as long as the session lives.
        f.debug_struct("HmacSession").field("handle", &self.handle).finish_non_exhaustive()
    }
}

/// What the check of the TPM's answer to one command needs.
pub(super) struct PendingResponse {
    command_code: u32,
    nonce_caller: [u8; DIGEST_LENGTH],
    hmac_key: Zeroizing<Vec<u8>>,
}

/// One authorization area entry, ready to be put in a command.
pub(super) struct Authorization {
    /// `sessionHandle`, `nonce`, `sessionAttributes`, `hmac`: the entry as it goes on the wire.
    pub(super) entry: Vec<u8>,
    pub(super) pending: PendingResponse,
}

impl HmacSession {
    /// The session `handle` started with `salt` and the two nonces of `TPM2_StartAuthSession`.
    ///
    /// `sessionKey = KDFa(authHash, bindAuth || salt, "ATH", nonceTPM, nonceCaller, bits)`;
    /// the session is not bound, so `bindAuth` is empty.
    ///
    /// # Errors
    ///
    /// The key derivation failed (see [`kdfa`]).
    pub(super) fn new(
        handle: u32,
        salt: &[u8],
        nonce_caller: &[u8],
        nonce_tpm: &[u8],
    ) -> Result<Self, String> {
        let session_key = kdfa(salt, "ATH", nonce_tpm, nonce_caller, bit_length(DIGEST_LENGTH))?;
        Ok(Self { handle, session_key, nonce_tpm: nonce_tpm.to_vec() })
    }

    /// The authorization of `command_code` on the entities named `names` (the `Name` of each
    /// handle in the command), with the command's parameters `parameters`.
    ///
    /// With [`SESSION_DECRYPT`] in `attributes`, the contents of the first parameter (a
    /// `TPM2B`: the bytes after its size) are XORed with a mask derived from the session
    /// before the command hash is taken; the TPM undoes it before it uses them.
    ///
    /// `authHMAC = HMAC(sessionKey || authValue, cpHash || nonceCaller || nonceTPM ||
    /// attributes)`, `cpHash = SHA256(commandCode || names || parameters)`. The session ends
    /// with the command: `continueSession` is not set.
    ///
    /// # Errors
    ///
    /// The system has no random source for the nonce, or a derivation failed.
    pub(super) fn authorize(
        &self,
        command_code: u32,
        names: &[&[u8]],
        parameters: &mut [u8],
        auth_value: &[u8],
        attributes: u8,
    ) -> Result<Authorization, String> {
        let mut nonce_caller = [0u8; DIGEST_LENGTH];
        getrandom::fill(&mut nonce_caller).map_err(|error| {
            format!("(random source): expected a session nonce | received: {error}")
        })?;
        // The capacity is the final size: a buffer that grew would leave the session key in a
        // freed allocation this wipe cannot reach.
        let auth_value = trimmed_auth(auth_value);
        let mut hmac_key =
            Zeroizing::new(Vec::with_capacity(self.session_key.len() + auth_value.len()));
        hmac_key.extend_from_slice(&self.session_key);
        hmac_key.extend_from_slice(auth_value);

        if attributes & SESSION_DECRYPT != 0 {
            // The mask of a command's parameter: the newer nonce is the caller's.
            obfuscate_first_parameter(&hmac_key, &nonce_caller, &self.nonce_tpm, parameters)?;
        }

        let mut command_hash = Sha256::new();
        command_hash.update(command_code.to_be_bytes());
        for name in names {
            command_hash.update(name);
        }
        command_hash.update(&*parameters);
        let command_hash: [u8; DIGEST_LENGTH] = command_hash.finalize().into();
        let proof = hmac_sha256(
            &hmac_key,
            &[&command_hash, &nonce_caller, &self.nonce_tpm, &[attributes]],
        )?;

        let mut entry = Writer::new();
        entry.u32(self.handle).sized(&nonce_caller).u8(attributes).sized(&proof);
        Ok(Authorization {
            entry: entry.into_bytes(),
            pending: PendingResponse { command_code, nonce_caller, hmac_key },
        })
    }
}

impl PendingResponse {
    /// Whether the TPM's answer carries the HMAC of a TPM that holds the session key: the
    /// response parameters `parameters`, the new TPM nonce, the response's session attributes
    /// and its HMAC.
    ///
    /// `rpHMAC = HMAC(sessionKey || authValue, rpHash || nonceTPM || nonceCaller ||
    /// attributes)`, `rpHash = SHA256(responseCode || commandCode || parameters)`, with
    /// `responseCode` zero for a success.
    pub(super) fn verifies(
        &self,
        parameters: &[u8],
        nonce_tpm: &[u8],
        attributes: u8,
        proof: &[u8],
    ) -> bool {
        let mut response_hash = Sha256::new();
        response_hash.update(0u32.to_be_bytes());
        response_hash.update(self.command_code.to_be_bytes());
        response_hash.update(parameters);
        let response_hash: [u8; DIGEST_LENGTH] = response_hash.finalize().into();
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.hmac_key) else { return false };
        for part in [&response_hash[..], nonce_tpm, &self.nonce_caller[..], &[attributes]] {
            mac.update(part);
        }
        // A constant-time comparison.
        mac.verify_slice(proof).is_ok()
    }

    /// Undoes what [`SESSION_ENCRYPT`] did to the first parameter of the answer, whose
    /// new TPM nonce is `nonce_tpm`. Only after [`Self::verifies`], which covers the
    /// parameters as they were sent.
    ///
    /// # Errors
    ///
    /// The parameters do not start with a `TPM2B`, or the derivation failed.
    pub(super) fn reveal(&self, parameters: &mut [u8], nonce_tpm: &[u8]) -> Result<(), String> {
        // The mask of an answer's parameter: the newer nonce is the TPM's.
        obfuscate_first_parameter(&self.hmac_key, nonce_tpm, &self.nonce_caller, parameters)
    }
}

/// The number of bits in `bytes` bytes, as the KDFs take it.
fn bit_length(bytes: usize) -> u32 {
    u32::try_from(bytes.saturating_mul(8)).unwrap_or(u32::MAX)
}

/// XORs the contents of the `TPM2B` at the start of `parameters` with
/// `KDFa(sessionKey || authValue, "XOR", nonceNewer, nonceOlder, bits)` (Part 1, section
/// 21.2). The size field stays as it is. Applying it twice gives the bytes back, which is
/// what the TPM does.
fn obfuscate_first_parameter(
    hmac_key: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    parameters: &mut [u8],
) -> Result<(), String> {
    let Some((size, contents)) = parameters.split_at_mut_checked(2) else {
        return Err(
            "(first command parameter): expected a TPM2B to obfuscate | received: fewer than 2 bytes"
                .to_owned(),
        );
    };
    let length = usize::from(u16::from_be_bytes([
        size.first().copied().unwrap_or_default(),
        size.get(1).copied().unwrap_or_default(),
    ]));
    let Some(contents) = contents.get_mut(..length) else {
        return Err(format!(
            "(first command parameter): expected {length} bytes after its size | received: {}",
            parameters.len().saturating_sub(2)
        ));
    };
    let mask = kdfa(hmac_key, "XOR", nonce_newer, nonce_older, bit_length(length))?;
    for (byte, mask_byte) in contents.iter_mut().zip(mask.iter()) {
        *byte ^= mask_byte;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes a hex string written in a test.
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kdfa_is_the_counter_mode_hmac_of_the_specification() {
        // K(1) by hand for the empty key: HMAC-SHA256("", 00000001 || "ATH" || 00 || u || v || 00000100).
        let derived = kdfa(b"", "ATH", b"u", b"v", 256).unwrap();
        let expected = hmac_sha256(
            b"",
            &[&1u32.to_be_bytes(), b"ATH", &[0], b"u", b"v", &256u32.to_be_bytes()],
        )
        .unwrap();
        assert_eq!(derived.as_slice(), expected.as_slice());
        // More bits than one block continue the counter and cut the last block.
        let long = kdfa(b"key", "XOR", b"a", b"b", 8 * 70).unwrap();
        assert_eq!(long.len(), 70, "(KDFa output): expected 70 bytes");
        let second = hmac_sha256(
            b"key",
            &[&2u32.to_be_bytes(), b"XOR", &[0], b"a", b"b", &(8u32 * 70).to_be_bytes()],
        )
        .unwrap();
        assert_eq!(long.get(32..64), Some(&second[..]));
    }

    #[test]
    fn kdfe_hashes_the_counter_z_label_with_its_nul_and_both_parties() {
        let derived = kdfe(b"zed", "SECRET", b"U", b"V", 256);
        let mut hash = Sha256::new();
        hash.update([0, 0, 0, 1]);
        hash.update(b"zed");
        hash.update(b"SECRET\0");
        hash.update(b"U");
        hash.update(b"V");
        assert_eq!(derived.as_slice(), hash.finalize().as_slice());
    }

    #[test]
    fn trailing_zero_bytes_of_an_authorization_value_are_dropped_and_inner_ones_stay() {
        assert_eq!(trimmed_auth(&[1, 0, 2, 0, 0]), &[1, 0, 2]);
        assert_eq!(trimmed_auth(&[0, 0]), &[] as &[u8]);
        assert_eq!(trimmed_auth(&[]), &[] as &[u8]);
    }

    #[test]
    fn the_obfuscation_changes_the_contents_not_the_size_and_undoes_itself() {
        let original = hex("0007aabbccddeeff00ff");
        let mut parameters = original.clone();
        obfuscate_first_parameter(b"key", b"newer", b"older", &mut parameters).unwrap();
        assert_eq!(parameters.get(..2), original.get(..2), "(size field): expected it unchanged");
        assert_ne!(parameters.get(2..9), original.get(2..9), "(contents): expected them masked");
        assert_eq!(parameters.get(9..), original.get(9..), "(bytes after the TPM2B): untouched");
        obfuscate_first_parameter(b"key", b"newer", b"older", &mut parameters).unwrap();
        assert_eq!(parameters, original, "(obfuscation twice): expected the original bytes");
    }

    #[test]
    fn a_first_parameter_that_is_no_tpm2b_is_refused_with_its_length() {
        let error = obfuscate_first_parameter(b"k", b"a", b"b", &mut [0x00]).unwrap_err();
        assert!(error.contains("expected a TPM2B") && error.contains("fewer than 2"), "{error}");
        let error = obfuscate_first_parameter(b"k", b"a", b"b", &mut [0x00, 0x05, 1]).unwrap_err();
        assert!(error.contains("expected 5 bytes") && error.contains("received: 1"), "{error}");
    }

    /// The entry of an authorization area, taken apart.
    fn parse_entry(entry: &[u8]) -> (u32, Vec<u8>, u8, Vec<u8>) {
        let mut reader = super::super::wire::Reader::new(entry);
        let handle = reader.u32("handle").unwrap();
        let nonce = reader.sized("nonce").unwrap().to_vec();
        let attributes = reader.u8("attributes").unwrap();
        let proof = reader.sized("hmac").unwrap().to_vec();
        (handle, nonce, attributes, proof)
    }

    #[test]
    fn an_authorization_is_the_hmac_of_the_command_hash_and_both_nonces_and_never_the_value() {
        let session = HmacSession::new(0x0200_0000, b"salt", b"caller", b"tpm-nonce").unwrap();
        let auth_value = b"a secret auth value of the key..";
        let names: [&[u8]; 1] = [b"name-of-the-key"];
        let mut parameters = b"parameters".to_vec();
        let authorization =
            session.authorize(0x15D, &names, &mut parameters, auth_value, 0).unwrap();
        let (handle, nonce, attributes, proof) = parse_entry(&authorization.entry);
        assert_eq!((handle, attributes), (0x0200_0000, 0));
        assert_eq!(parameters, b"parameters", "(parameters without decrypt): expected unchanged");

        // The same value, computed from the pieces.
        let mut key = kdfa(b"salt", "ATH", b"tpm-nonce", b"caller", 256).unwrap().to_vec();
        key.extend_from_slice(auth_value);
        let mut hash = Sha256::new();
        hash.update(0x15Du32.to_be_bytes());
        hash.update(b"name-of-the-key");
        hash.update(b"parameters");
        let expected = hmac_sha256(&key, &[&hash.finalize(), &nonce, b"tpm-nonce", &[0]]).unwrap();
        assert_eq!(proof, expected, "(authHMAC): expected the HMAC of the specification");
        for part in [&authorization.entry[..], &parameters[..]] {
            assert!(
                !part.windows(auth_value.len()).any(|window| window == auth_value),
                "(bytes on the bus): expected the authorization value nowhere"
            );
        }
    }

    #[test]
    fn a_response_verifies_with_its_hmac_and_not_with_another() {
        let session = HmacSession::new(0x0200_0000, b"salt", b"caller", b"tpm-nonce").unwrap();
        let mut parameters = Vec::new();
        let authorization = session.authorize(0x15D, &[], &mut parameters, b"", 0).unwrap();
        let pending = authorization.pending;
        let (_, nonce_caller, ..) = parse_entry(&authorization.entry);

        let new_nonce = [7u8; 32];
        let mut hash = Sha256::new();
        hash.update(0u32.to_be_bytes());
        hash.update(0x15Du32.to_be_bytes());
        hash.update(b"response parameters");
        let key = kdfa(b"salt", "ATH", b"tpm-nonce", b"caller", 256).unwrap();
        let proof =
            hmac_sha256(&key, &[&hash.finalize(), &new_nonce, &nonce_caller, &[0]]).unwrap();

        assert!(pending.verifies(b"response parameters", &new_nonce, 0, &proof));
        assert!(!pending.verifies(b"other parameters", &new_nonce, 0, &proof));
        assert!(!pending.verifies(b"response parameters", &[8u8; 32], 0, &proof));
        let mut forged = proof;
        forged[0] ^= 1;
        assert!(!pending.verifies(b"response parameters", &new_nonce, 0, &forged));
    }

    #[test]
    fn the_decrypt_attribute_masks_the_first_parameter_in_the_command_and_the_hash_covers_it() {
        let session = HmacSession::new(0x0200_0001, b"salt", b"caller", b"tpm-nonce").unwrap();
        let plain = [0x00, 0x04, b'P', b'I', b'N', b'!'];
        let mut parameters = plain.to_vec();
        let authorization =
            session.authorize(0x153, &[], &mut parameters, b"", SESSION_DECRYPT).unwrap();
        assert_ne!(
            parameters.get(2..),
            plain.get(2..),
            "(first parameter on the bus): expected it masked"
        );
        let (_, nonce, attributes, proof) = parse_entry(&authorization.entry);
        assert_eq!(attributes, SESSION_DECRYPT);

        // The TPM's side: the same mask undoes it, with the hash over the masked bytes.
        let key = kdfa(b"salt", "ATH", b"tpm-nonce", b"caller", 256).unwrap();
        let mut unmasked = parameters.clone();
        obfuscate_first_parameter(&key, &nonce, b"tpm-nonce", &mut unmasked).unwrap();
        assert_eq!(unmasked, plain, "(first parameter at the TPM): expected the plain bytes");
        let mut hash = Sha256::new();
        hash.update(0x153u32.to_be_bytes());
        hash.update(&parameters);
        let expected =
            hmac_sha256(&key, &[&hash.finalize(), &nonce, b"tpm-nonce", &[SESSION_DECRYPT]])
                .unwrap();
        assert_eq!(proof, expected, "(authHMAC): expected the hash over the masked parameters");
    }
}
