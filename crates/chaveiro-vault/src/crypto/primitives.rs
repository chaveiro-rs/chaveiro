// SPDX-License-Identifier: GPL-3.0-or-later

//! Symmetric primitives in the exact compositions the vault formats use.
//!
//! Every buffer that holds plaintext or key bytes is a [`Zeroizing`] vector allocated with
//! its final capacity, so it is wiped on drop and never reallocated with an unwiped copy
//! left behind.

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{
    Array, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::AeadInOut;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::CryptoError;

type HmacSha256 = Hmac<Sha256>;

/// AES block and CBC IV size.
pub(crate) const BLOCK: usize = 16;
/// AEAD tag size for both GCM variants.
pub(crate) const GCM_TAG: usize = 16;

/// AES-256-CBC with PKCS#7 padding.
pub(crate) fn aes256_cbc_encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let encryptor = cbc::Encryptor::<Aes256>::new_from_slices(key, iv).map_err(|_| {
        CryptoError::malformed(
            "AES-256-CBC key",
            "32 bytes and a 16-byte IV",
            format!("{} bytes and {}", key.len(), iv.len()),
        )
    })?;
    let padded_length = (plaintext.len() / BLOCK + 1) * BLOCK;
    // Plaintext goes into the buffer before encryption, so the buffer is wiped on any
    // early return.
    let mut buffer = Zeroizing::new(Vec::with_capacity(padded_length));
    buffer.extend_from_slice(plaintext);
    buffer.resize(padded_length, 0);
    let ciphertext =
        encryptor.encrypt_padded::<Pkcs7>(&mut buffer, plaintext.len()).map_err(|_| {
            CryptoError::malformed("AES-256-CBC buffer", "room for one padding block", "less")
        })?;
    Ok(ciphertext.to_vec())
}

/// AES-256-CBC decryption and PKCS#7 removal. The caller authenticates first.
pub(crate) fn aes256_cbc_decrypt(
    what: &'static str,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(key, iv).map_err(|_| {
        CryptoError::malformed(
            what,
            "a 32-byte key and a 16-byte IV",
            format!("{} and {} bytes", key.len(), iv.len()),
        )
    })?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK) {
        return Err(CryptoError::malformed(
            what,
            "a ciphertext made of whole 16-byte blocks",
            format!("{} bytes", ciphertext.len()),
        ));
    }
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    let length = decryptor
        .decrypt_padded::<Pkcs7>(&mut buffer)
        .map_err(|_| {
            CryptoError::malformed(what, "valid PKCS#7 padding after decryption", "invalid padding")
        })?
        .len();
    buffer.truncate(length);
    Ok(buffer)
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = new_hmac(key);
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Verifies an HMAC-SHA256 tag in constant time.
pub(crate) fn hmac_sha256_verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    let mut mac = new_hmac(key);
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(tag).is_ok()
}

fn new_hmac(key: &[u8]) -> HmacSha256 {
    // HMAC takes keys of any length, so this never fails; the fallback keeps the function
    // total without a panic path.
    <HmacSha256 as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| <HmacSha256 as KeyInit>::new(&Default::default()))
}

/// HKDF-SHA256 of `secret` without a salt, with `label` as its context, to a 32-byte key.
/// `None` is for an output past the HKDF limit, which 32 bytes is far below.
pub(crate) fn hkdf_sha256(secret: &[u8], label: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, secret).expand(label, key.as_mut_slice()).ok()?;
    Some(key)
}

/// AES-256-GCM, returning `ciphertext || tag`.
pub(crate) fn aes256_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
        CryptoError::malformed("AES-256-GCM key", "32 bytes", format!("{} bytes", key.len()))
    })?;
    let nonce = Array::try_from(nonce).map_err(|_| {
        CryptoError::malformed("AES-256-GCM nonce", "12 bytes", format!("{} bytes", nonce.len()))
    })?;
    let mut buffer = Vec::with_capacity(plaintext.len() + GCM_TAG);
    buffer.extend_from_slice(plaintext);
    // The buffer holds plaintext until the call returns; wipe it if encryption fails.
    let mut buffer = Zeroizing::new(buffer);
    cipher
        .encrypt_in_place(&nonce, aad, &mut *buffer)
        .map_err(|_| CryptoError::malformed("AES-256-GCM input", "at most 64 GiB", "more"))?;
    Ok(std::mem::take(&mut *buffer))
}

/// AES-256-GCM decryption of `ciphertext || tag`.
pub(crate) fn aes256_gcm_decrypt(
    what: &'static str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
        CryptoError::malformed(what, "a 32-byte key", format!("{} bytes", key.len()))
    })?;
    let nonce = Array::try_from(nonce).map_err(|_| {
        CryptoError::malformed(what, "a 12-byte nonce", format!("{} bytes", nonce.len()))
    })?;
    if ciphertext.len() < GCM_TAG {
        return Err(CryptoError::malformed(
            what,
            "at least a 16-byte tag",
            format!("{} bytes", ciphertext.len()),
        ));
    }
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(&nonce, aad, &mut *buffer)
        .map_err(|_| CryptoError::Unauthentic { what })?;
    Ok(buffer)
}

/// XAES-256-GCM (C2SP): derives a per-nonce AES-256-GCM key from the first 12 nonce bytes
/// and runs AES-256-GCM with the last 12.
fn xaes_derive_key(
    key: &[u8],
    nonce: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12]), CryptoError> {
    let cipher = Aes256::new_from_slice(key).map_err(|_| {
        CryptoError::malformed("XAES-256-GCM key", "32 bytes", format!("{} bytes", key.len()))
    })?;
    let nonce: &[u8; 24] = nonce.try_into().map_err(|_| {
        CryptoError::malformed("XAES-256-GCM nonce", "24 bytes", format!("{} bytes", nonce.len()))
    })?;
    let (derivation_nonce, gcm_nonce) = nonce.split_at(12);

    // L = AES(K, 0^128); K1 is the CMAC subkey: L doubled in GF(2^128).
    let mut l_block = Array::from([0u8; BLOCK]);
    cipher.encrypt_block(&mut l_block);
    let mut l_bytes = [0u8; BLOCK];
    l_bytes.copy_from_slice(&l_block);
    l_block.as_mut_slice().zeroize();
    let l = Zeroizing::new(u128::from_be_bytes(l_bytes));
    l_bytes.zeroize();
    let carry = if *l >> 127 == 1 { 0x87 } else { 0 };
    let k1 = Zeroizing::new((*l << 1) ^ carry);

    let mut derived = Zeroizing::new([0u8; 32]);
    for (counter, half) in [1u8, 2].into_iter().zip(derived.as_chunks_mut::<BLOCK>().0) {
        // M = 00 counter 'X' 00 || N[0..12], XORed with K1 (the last-block CMAC step).
        let mut message = [0u8; BLOCK];
        message[1] = counter;
        message[2] = 0x58;
        message[4..].copy_from_slice(derivation_nonce);
        let mut block = Array::from((u128::from_be_bytes(message) ^ *k1).to_be_bytes());
        cipher.encrypt_block(&mut block);
        half.copy_from_slice(&block);
        block.as_mut_slice().zeroize();
    }
    let mut gcm = [0u8; 12];
    gcm.copy_from_slice(gcm_nonce);
    Ok((derived, gcm))
}

/// XAES-256-GCM encryption, returning `ciphertext || tag`.
pub(crate) fn xaes256_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (derived, gcm_nonce) = xaes_derive_key(key, nonce)?;
    aes256_gcm_encrypt(derived.as_slice(), &gcm_nonce, aad, plaintext)
}

/// XAES-256-GCM decryption of `ciphertext || tag`.
pub(crate) fn xaes256_gcm_decrypt(
    what: &'static str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (derived, gcm_nonce) = xaes_derive_key(key, nonce)?;
    aes256_gcm_decrypt(what, derived.as_slice(), &gcm_nonce, aad, ciphertext)
}

/// Domain separation prefix of the AES-256-CBC-HMAC-SHA256 AEAD (COSE alg -70011).
const CBC_HMAC_AEAD_LABEL: &[u8] = b"bitwarden.aes256-cbc-hmac-sha256-aead.v1";

/// Decrypts the AES-256-CBC-HMAC-SHA256 AEAD of COSE alg -70011: `ciphertext || mac(32)`
/// with the MAC over the label, the 16-byte nonce and the length-prefixed ciphertext and
/// AAD. The MAC is checked before decryption.
pub(crate) fn aes256_cbc_hmac_aead_decrypt(
    what: &'static str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (enc_key, mac_key) = split_cbc_hmac_key(what, key)?;
    if nonce.len() != BLOCK {
        return Err(CryptoError::malformed(
            what,
            "a 16-byte nonce",
            format!("{} bytes", nonce.len()),
        ));
    }
    let Some(ciphertext_length) = sealed.len().checked_sub(32) else {
        return Err(CryptoError::malformed(
            what,
            "at least a 32-byte MAC",
            format!("{} bytes", sealed.len()),
        ));
    };
    let (ciphertext, mac) = sealed.split_at(ciphertext_length);
    let ciphertext_length = (ciphertext.len() as u64).to_be_bytes();
    let aad_length = (aad.len() as u64).to_be_bytes();
    let parts: [&[u8]; 6] =
        [CBC_HMAC_AEAD_LABEL, nonce, &ciphertext_length, ciphertext, &aad_length, aad];
    if !hmac_sha256_verify(mac_key, &parts, mac) {
        return Err(CryptoError::Unauthentic { what });
    }
    aes256_cbc_decrypt(what, enc_key, nonce, ciphertext)
}

/// Splits a 64-byte AES-CBC-HMAC key into its encryption and MAC halves.
pub(crate) fn split_cbc_hmac_key<'k>(
    what: &'static str,
    key: &'k [u8],
) -> Result<(&'k [u8], &'k [u8]), CryptoError> {
    if key.len() != 64 {
        return Err(CryptoError::malformed(
            what,
            "a 64-byte AES-CBC-HMAC key",
            format!("{} bytes", key.len()),
        ));
    }
    Ok(key.split_at(32))
}

/// Appends the pad of the "pad to at least `minimum`, else one byte" rule: `minimum - len`
/// bytes of that value when shorter, else a single `01`. Used for keys (65) and sealed
/// blobs (64).
pub(crate) fn pad_to_minimum(buffer: &mut Vec<u8>, minimum: usize) {
    let pad = minimum.saturating_sub(buffer.len()).max(1);
    // `minimum` is at most 65 here, so the pad fits a byte.
    let value = u8::try_from(pad).unwrap_or(1);
    buffer.resize(buffer.len() + pad, value);
}

/// Appends the Utf8 content pad of type 7: up to the next multiple of 32, 1 to 32 bytes.
pub(crate) fn pad_utf8(buffer: &mut Vec<u8>) {
    let target = 32 * (1 + buffer.len() / 32);
    let pad = target - buffer.len();
    let value = u8::try_from(pad).unwrap_or(32);
    buffer.resize(target, value);
}

/// Removes a pad written by either rule: reads the last byte `N`, requires
/// `1 <= N <= len`, and drops `N` bytes without checking them, as the reference does.
pub(crate) fn unpad(
    what: &'static str,
    buffer: &mut Zeroizing<Vec<u8>>,
) -> Result<(), CryptoError> {
    let pad = buffer.last().copied().map(usize::from).unwrap_or(0);
    if pad == 0 || pad > buffer.len() {
        return Err(CryptoError::malformed(
            what,
            "a final pad byte between 1 and the length",
            format!("pad {pad} on {} bytes", buffer.len()),
        ));
    }
    let length = buffer.len() - pad;
    buffer.truncate(length);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 5869 appendix A.3: no salt and no context. Its first 32 bytes, which do not
    /// depend on the length asked for.
    #[test]
    fn hkdf_sha256_matches_rfc_5869_without_a_salt() {
        assert_eq!(
            hkdf_sha256(&[0x0b; 22], b"").unwrap().as_slice(),
            hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d")
        );
        let (one, other) = (hkdf_sha256(b"secret", b"one"), hkdf_sha256(b"secret", b"other"));
        assert_ne!(one, other, "(label): expected a key of its own for each label");
    }

    /// C2SP XAES-256-GCM known answer, as quoted in the format notes.
    #[test]
    fn xaes_256_gcm_matches_the_c2sp_known_answer() {
        let key = [1u8; 32];
        let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        let sealed = xaes256_gcm_encrypt(&key, nonce, b"", b"XAES-256-GCM").unwrap();
        assert_eq!(sealed, hex("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"));
        let opened = xaes256_gcm_decrypt("t", &key, nonce, b"", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"XAES-256-GCM");
    }

    /// XAES-256-GCM written straight from the C2SP text, with the CMAC subkey doubling done
    /// byte by byte, as an independent check of [`xaes_derive_key`]'s `u128` arithmetic.
    /// Returns the sealed output and whether `L`'s top bit was set (the `0x87` branch).
    fn reference_xaes_encrypt(
        key: &[u8; 32],
        nonce: &[u8; 24],
        plaintext: &[u8],
    ) -> (Vec<u8>, bool) {
        let cipher = Aes256::new_from_slice(key).unwrap();
        let mut l = Array::from([0u8; BLOCK]);
        cipher.encrypt_block(&mut l);
        let top_bit_set = l[0] & 0x80 != 0;
        let mut k1 = [0u8; BLOCK];
        for index in 0..BLOCK {
            let carry_in = l.get(index + 1).map_or(0, |next| next >> 7);
            k1[index] = (l[index] << 1) | carry_in;
        }
        if top_bit_set {
            k1[BLOCK - 1] ^= 0x87;
        }
        let mut derived = [0u8; 32];
        for (counter, half) in [(1u8, 0..16), (2, 16..32)] {
            let mut block = [0u8; BLOCK];
            block[1] = counter;
            block[2] = b'X';
            block[4..].copy_from_slice(&nonce[..12]);
            for (byte, subkey) in block.iter_mut().zip(k1) {
                *byte ^= subkey;
            }
            let mut block = Array::from(block);
            cipher.encrypt_block(&mut block);
            derived[half].copy_from_slice(&block);
        }
        (aes256_gcm_encrypt(&derived, &nonce[12..], b"", plaintext).unwrap(), top_bit_set)
    }

    /// The C2SP accumulated vector needs SHAKE-128, which this crate does not depend on.
    /// Instead, keys that put `L`'s top bit on each side are found and both derivation
    /// branches are checked against the byte-wise reference above.
    #[test]
    fn xaes_256_gcm_matches_an_independent_derivation_on_both_carry_branches() {
        let nonce = *b"ABCDEFGHIJKLMNOPQRSTUVWX";
        let mut seen = [false; 2];
        for fill in 0..=u8::MAX {
            let key = [fill; 32];
            let (expected, top_bit_set) = reference_xaes_encrypt(&key, &nonce, b"carry");
            let index = usize::from(top_bit_set);
            if seen[index] {
                continue;
            }
            seen[index] = true;
            assert_eq!(
                xaes256_gcm_encrypt(&key, &nonce, b"", b"carry").unwrap(),
                expected,
                "key fill {fill:#04x}, top bit set: {top_bit_set}"
            );
            if seen == [true, true] {
                return;
            }
        }
        panic!("expected keys for both carry branches | received: only top bit set = {seen:?}");
    }

    #[test]
    fn xaes_256_gcm_rejects_a_changed_tag_and_a_short_nonce() {
        let key = [1u8; 32];
        let mut sealed = xaes256_gcm_encrypt(&key, &[7; 24], b"aad", b"x").unwrap();
        *sealed.last_mut().unwrap() ^= 1;
        assert_eq!(
            xaes256_gcm_decrypt("t", &key, &[7; 24], b"aad", &sealed).unwrap_err(),
            CryptoError::Unauthentic { what: "t" }
        );
        let error = xaes256_gcm_decrypt("t", &key, &[7; 12], b"aad", &sealed).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(XAES-256-GCM nonce): expected 24 bytes | received: 12 bytes"
        );
    }

    #[test]
    fn cbc_round_trips_and_pads_a_full_block() {
        let key = [3u8; 32];
        let iv = [4u8; 16];
        let ciphertext = aes256_cbc_encrypt(&key, &iv, &[9u8; 16]).unwrap();
        assert_eq!(ciphertext.len(), 32, "a block-aligned plaintext gains a whole padding block");
        let plaintext = aes256_cbc_decrypt("t", &key, &iv, &ciphertext).unwrap();
        assert_eq!(plaintext.as_slice(), &[9u8; 16]);
        let error = aes256_cbc_decrypt("t", &key, &iv, &ciphertext[..20]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(t): expected a ciphertext made of whole 16-byte blocks | received: 20 bytes"
        );
    }

    #[test]
    fn pad_rules_match_the_formats() {
        let mut key = vec![0u8; 61];
        pad_to_minimum(&mut key, 65);
        assert_eq!(key.len(), 65);
        assert_eq!(&key[61..], &[4, 4, 4, 4]);

        let mut long = vec![0u8; 68];
        pad_to_minimum(&mut long, 65);
        assert_eq!((long.len(), long[68]), (69, 1));

        let mut blob = vec![0u8; 96];
        pad_to_minimum(&mut blob, 64);
        assert_eq!((blob.len(), blob[96]), (97, 1));

        let mut text = vec![b'a'; 32];
        pad_utf8(&mut text);
        assert_eq!(text.len(), 64);
        assert!(text[32..].iter().all(|byte| *byte == 32));
        let mut text = vec![b'a'; 5];
        pad_utf8(&mut text);
        assert_eq!((text.len(), text[31]), (32, 27));

        let mut padded = Zeroizing::new(text);
        unpad("t", &mut padded).unwrap();
        assert_eq!(padded.as_slice(), b"aaaaa");
    }

    #[test]
    fn unpad_rejects_zero_and_overlong_pads() {
        let error = unpad("t", &mut Zeroizing::new(vec![1, 0])).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(t): expected a final pad byte between 1 and the length | received: pad 0 on 2 bytes"
        );
        assert!(unpad("t", &mut Zeroizing::new(vec![1, 3])).is_err());
        assert!(unpad("t", &mut Zeroizing::new(Vec::new())).is_err());
    }
}
