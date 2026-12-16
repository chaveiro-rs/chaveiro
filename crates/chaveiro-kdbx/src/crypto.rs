// SPDX-License-Identifier: GPL-3.0-or-later

//! The symmetric primitives of KDBX: the key schedule, the three outer ciphers, the two
//! inner (protected value) stream ciphers and HMAC-SHA256.
//!
//! Every buffer that holds key bytes or plaintext is [`Zeroizing`] and allocated at its
//! final size, so it is wiped on drop and never reallocated with an unwiped copy behind.

use aes::Aes256;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hmac::{Hmac, Mac};
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use twofish::Twofish;
use zeroize::Zeroizing;

use crate::error::KdbxError;
use crate::header::Cipher;
use crate::key::TransformedKey;

type HmacSha256 = Hmac<Sha256>;

/// AES and Twofish block size, and the CBC IV size.
const BLOCK: usize = 16;
/// The fixed nonce of the Salsa20 inner stream (KeePass `KdbxFile.cs`, `SalsaIV`).
const SALSA20_INNER_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

/// The keys a transformed key and the master seed yield.
pub(crate) struct DerivedKeys {
    /// `SHA-256(master seed || transformed key)`: the outer cipher key.
    pub(crate) cipher_key: Zeroizing<[u8; 32]>,
    /// `SHA-512(master seed || transformed key || 0x01)`: the base of every HMAC key.
    pub(crate) hmac_base: Zeroizing<[u8; 64]>,
}

impl DerivedKeys {
    pub(crate) fn new(master_seed: &[u8; 32], transformed: &TransformedKey) -> Self {
        let cipher_key =
            Sha256::new().chain_update(master_seed).chain_update(transformed.as_bytes()).finalize();
        let hmac_base = Sha512::new()
            .chain_update(master_seed)
            .chain_update(transformed.as_bytes())
            .chain_update([1u8])
            .finalize();
        Self {
            cipher_key: Zeroizing::new(cipher_key.into()),
            hmac_base: Zeroizing::new(hmac_base.into()),
        }
    }
}

/// The HMAC key of block `index`: `SHA-512(index as u64 LE || base)`. The header's HMAC uses
/// index `u64::MAX`.
pub(crate) fn block_hmac_key(base: &[u8; 64], index: u64) -> Zeroizing<[u8; 64]> {
    let key = Sha512::new().chain_update(index.to_le_bytes()).chain_update(base).finalize();
    Zeroizing::new(key.into())
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = new_hmac(key);
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Verifies an HMAC-SHA256 tag over the concatenation of `parts` in constant time.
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

/// Decrypts `data` with the outer cipher. For the CBC ciphers the PKCS#7 padding is left in
/// place: KDBX 3 checks its start bytes before it looks at the padding, so a wrong key reads
/// as a wrong key and not as bad padding.
pub(crate) fn decrypt_outer(
    cipher: Cipher,
    key: &[u8; 32],
    iv: &[u8],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let mut buffer = Zeroizing::new(data.to_vec());
    match cipher {
        Cipher::Aes256Cbc => cbc_decrypt::<Aes256>("AES-256-CBC", key, iv, &mut buffer)?,
        Cipher::Twofish256Cbc => cbc_decrypt::<Twofish>("Twofish-CBC", key, iv, &mut buffer)?,
        Cipher::ChaCha20 => {
            let mut stream = ChaCha20::new_from_slices(key, iv).map_err(|_| {
                KdbxError::corrupt(
                    "ChaCha20 key and nonce",
                    "a 32-byte key and a 12-byte nonce",
                    format!("{} and {} bytes", key.len(), iv.len()),
                )
            })?;
            stream.try_apply_keystream(&mut buffer).map_err(|_| {
                KdbxError::limit(
                    "ChaCha20 keystream bytes",
                    1 << 38,
                    format!("{} bytes", data.len()),
                )
            })?;
        }
    }
    Ok(buffer)
}

fn cbc_decrypt<C>(
    what: &'static str,
    key: &[u8],
    iv: &[u8],
    buffer: &mut [u8],
) -> Result<(), KdbxError>
where
    C: BlockCipherDecrypt + KeyInit,
{
    let decryptor = cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| {
        KdbxError::corrupt(
            what,
            "a 32-byte key and a 16-byte IV",
            format!("{} and {} bytes", key.len(), iv.len()),
        )
    })?;
    if buffer.is_empty() || !buffer.len().is_multiple_of(BLOCK) {
        return Err(KdbxError::corrupt(
            what,
            "a ciphertext of whole 16-byte blocks",
            format!("{} bytes", buffer.len()),
        ));
    }
    decryptor
        .decrypt_padded::<NoPadding>(buffer)
        .map(|_| ())
        .map_err(|_| KdbxError::corrupt(what, "whole 16-byte blocks", "a block error"))
}

/// Removes the PKCS#7 padding the CBC ciphers add: the last byte `n` (1 to 16) says how
/// many identical bytes end the buffer.
pub(crate) fn strip_padding(buffer: &mut Zeroizing<Vec<u8>>) -> Result<(), KdbxError> {
    let pad = buffer.last().copied().map(usize::from).unwrap_or(0);
    let valid = (1..=BLOCK).contains(&pad)
        && buffer.len() >= pad
        && buffer.iter().rev().take(pad).all(|byte| usize::from(*byte) == pad);
    if !valid {
        return Err(KdbxError::corrupt(
            "PKCS#7 padding",
            "a final byte n of 1 to 16 repeated n times",
            format!("{} bytes ending in {pad}", buffer.len()),
        ));
    }
    let length = buffer.len() - pad;
    buffer.truncate(length);
    Ok(())
}

/// The cipher that hides protected values in the XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InnerStreamKind {
    Salsa20,
    ChaCha20,
}

impl InnerStreamKind {
    /// The `InnerRandomStreamID` of the file: 2 is Salsa20, 3 is ChaCha20. ArcFour (1) is
    /// not implemented, as KeePassXC does not.
    pub(crate) fn from_id(id: u32) -> Result<Self, KdbxError> {
        match id {
            2 => Ok(Self::Salsa20),
            3 => Ok(Self::ChaCha20),
            other => Err(KdbxError::unsupported(
                "inner random stream",
                "2 (Salsa20) or 3 (ChaCha20)",
                other.to_string(),
            )),
        }
    }

    pub(crate) fn id(self) -> u32 {
        match self {
            Self::Salsa20 => 2,
            Self::ChaCha20 => 3,
        }
    }

    /// The bytes of key a save draws for the stream, as KeePass draws them: the 32 bytes
    /// Salsa20's key derives from, the 64 ChaCha20's key and nonce derive from. A file's own
    /// key may be any length, so a save never copies it.
    pub(crate) fn key_length(self) -> usize {
        match self {
            Self::Salsa20 => 32,
            Self::ChaCha20 => 64,
        }
    }
}

enum InnerCipher {
    Salsa20(Box<Salsa20>),
    ChaCha20(Box<ChaCha20>),
}

/// The keystream the protected values were XORed with. Every protected value in the
/// document advances it, in document order, history entries included.
pub(crate) struct InnerStream {
    cipher: InnerCipher,
}

impl InnerStream {
    /// Salsa20 takes `SHA-256(key)` and a fixed nonce. ChaCha20 takes `SHA-512(key)`: the
    /// first 32 bytes are the key and the next 12 the nonce.
    pub(crate) fn new(kind: InnerStreamKind, key: &[u8]) -> Result<Self, KdbxError> {
        let bad =
            || KdbxError::corrupt("inner stream key", "a key the cipher accepts", "a rejected key");
        let cipher = match kind {
            InnerStreamKind::Salsa20 => {
                let derived = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(key)));
                InnerCipher::Salsa20(Box::new(
                    Salsa20::new_from_slices(derived.as_slice(), &SALSA20_INNER_IV)
                        .map_err(|_| bad())?,
                ))
            }
            InnerStreamKind::ChaCha20 => {
                let derived = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(key)));
                let (chacha_key, rest) = derived.split_at(32);
                let nonce = rest.get(..12).ok_or_else(bad)?;
                InnerCipher::ChaCha20(Box::new(
                    ChaCha20::new_from_slices(chacha_key, nonce).map_err(|_| bad())?,
                ))
            }
        };
        Ok(Self { cipher })
    }

    /// XORs the next `buffer.len()` keystream bytes into `buffer`.
    pub(crate) fn apply(&mut self, buffer: &mut [u8]) -> Result<(), KdbxError> {
        let result = match &mut self.cipher {
            InnerCipher::Salsa20(stream) => stream.try_apply_keystream(buffer),
            InnerCipher::ChaCha20(stream) => stream.try_apply_keystream(buffer),
        };
        result.map_err(|_| {
            KdbxError::limit("inner stream keystream bytes", 1 << 38, "more protected data")
        })
    }
}

/// Encrypts `plaintext` with the outer cipher, padding the CBC ciphers with PKCS#7. The
/// output is ciphertext, so it needs no wiping; the plaintext copy that padding needs is
/// wiped here.
pub(crate) fn encrypt_outer(
    cipher: Cipher,
    key: &[u8; 32],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, KdbxError> {
    use aes::cipher::block_padding::Pkcs7;
    use aes::cipher::{BlockCipherEncrypt, BlockModeEncrypt};

    fn cbc_encrypt<C>(
        what: &'static str,
        key: &[u8],
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KdbxError>
    where
        C: BlockCipherEncrypt + KeyInit,
    {
        let padded = (plaintext.len() / BLOCK + 1) * BLOCK;
        let mut buffer = Zeroizing::new(vec![0u8; padded]);
        buffer
            .get_mut(..plaintext.len())
            .ok_or_else(|| KdbxError::corrupt(what, "room for the plaintext", "none"))?
            .copy_from_slice(plaintext);
        let encryptor = cbc::Encryptor::<C>::new_from_slices(key, iv).map_err(|_| {
            KdbxError::corrupt(
                what,
                "a 32-byte key and a 16-byte IV",
                format!("{} and {} bytes", key.len(), iv.len()),
            )
        })?;
        let sealed = encryptor
            .encrypt_padded::<Pkcs7>(&mut buffer, plaintext.len())
            .map_err(|_| KdbxError::corrupt(what, "room for the padding", "none"))?;
        Ok(sealed.to_vec())
    }

    match cipher {
        Cipher::Aes256Cbc => cbc_encrypt::<Aes256>("AES-256-CBC", key, iv, plaintext),
        Cipher::Twofish256Cbc => cbc_encrypt::<Twofish>("Twofish-CBC", key, iv, plaintext),
        Cipher::ChaCha20 => {
            let mut stream = ChaCha20::new_from_slices(key, iv).map_err(|_| {
                KdbxError::corrupt(
                    "ChaCha20 key and nonce",
                    "a 32-byte key and a 12-byte nonce",
                    format!("{} and {} bytes", key.len(), iv.len()),
                )
            })?;
            // Plaintext until the keystream is applied, so it is wiped if that fails.
            let mut buffer = Zeroizing::new(plaintext.to_vec());
            stream.try_apply_keystream(&mut buffer).map_err(|_| {
                KdbxError::limit(
                    "ChaCha20 keystream bytes",
                    1 << 38,
                    format!("{} bytes", plaintext.len()),
                )
            })?;
            // Ciphertext now, which needs no wiping.
            Ok(std::mem::take(&mut *buffer))
        }
    }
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

    #[test]
    fn the_key_schedule_hashes_seed_and_transformed_key_in_that_order() {
        let transformed = TransformedKey::copied_from(&[2; 32]);
        let keys = DerivedKeys::new(&[1; 32], &transformed);
        let expected_cipher: [u8; 32] =
            Sha256::new().chain_update([1u8; 32]).chain_update([2u8; 32]).finalize().into();
        assert_eq!(*keys.cipher_key, expected_cipher);
        let expected_hmac: [u8; 64] = Sha512::new()
            .chain_update([1u8; 32])
            .chain_update([2u8; 32])
            .chain_update([1u8])
            .finalize()
            .into();
        assert_eq!(*keys.hmac_base, expected_hmac);
    }

    #[test]
    fn block_hmac_keys_differ_by_index_and_the_header_uses_the_last_one() {
        let base = [7u8; 64];
        let expected: [u8; 64] =
            Sha512::new().chain_update(5u64.to_le_bytes()).chain_update(base).finalize().into();
        assert_eq!(*block_hmac_key(&base, 5), expected);
        assert_ne!(*block_hmac_key(&base, 0), *block_hmac_key(&base, 1));
        assert_ne!(*block_hmac_key(&base, u64::MAX), *block_hmac_key(&base, 0));
    }

    /// RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
    #[test]
    fn hmac_matches_rfc_4231_and_verifies_over_split_parts() {
        let expected = hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let tag = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(tag.as_slice(), expected.as_slice());
        assert!(hmac_sha256_verify(b"Jefe", &[b"what do ya want for nothing?"], &expected));
        assert!(!hmac_sha256_verify(b"Jefe", &[b"what do ya want for nothing!"], &expected));
        assert!(!hmac_sha256_verify(b"Jefe", &[b"what do ya want for nothing?"], &expected[..31]));
    }

    /// NIST SP 800-38A F.2.5 (CBC-AES256.Decrypt), first block.
    #[test]
    fn aes_256_cbc_matches_the_nist_vector() {
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let ciphertext = hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        let plain = decrypt_outer(Cipher::Aes256Cbc, &key, &iv, &ciphertext).unwrap();
        assert_eq!(plain.as_slice(), hex("6bc1bee22e409f96e93d7e117393172a").as_slice());
    }

    /// Twofish-256 known answer from the Twofish paper's ECB_TBL: the "Intermediate value"
    /// test, key 0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF and an
    /// all-zero block encrypt to 37527BE0052334B89F0CFCCAE87CFA20. With a zero IV, CBC of one
    /// block is ECB.
    #[test]
    fn twofish_256_cbc_matches_the_reference_known_answer() {
        let key: [u8; 32] = hex("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        let plain = decrypt_outer(
            Cipher::Twofish256Cbc,
            &key,
            &[0; 16],
            &hex("37527be0052334b89f0cfccae87cfa20"),
        )
        .unwrap();
        assert_eq!(plain.as_slice(), &[0u8; 16]);
    }

    /// RFC 8439 section 2.4.2 uses counter 1; with counter 0 the keystream is section
    /// 2.3.2's first block input. The check here is the full-cipher round trip plus the
    /// RFC 8439 A.1 test vector 1: key 0, nonce 0, counter 0 begins 76b8e0ada0f13d90.
    #[test]
    fn chacha20_outer_matches_the_rfc_8439_zero_key_keystream() {
        let stream = decrypt_outer(Cipher::ChaCha20, &[0; 32], &[0; 12], &[0u8; 8]).unwrap();
        assert_eq!(stream.as_slice(), hex("76b8e0ada0f13d90").as_slice());
    }

    #[test]
    fn every_outer_cipher_round_trips_and_a_wrong_key_does_not_decrypt() {
        for cipher in [Cipher::Aes256Cbc, Cipher::Twofish256Cbc, Cipher::ChaCha20] {
            let iv = vec![9u8; cipher.iv_length()];
            let sealed =
                encrypt_outer(cipher, &[4; 32], &iv, b"the quick brown fox jumps over").unwrap();
            let mut plain = decrypt_outer(cipher, &[4; 32], &iv, &sealed).unwrap();
            if cipher.is_block_mode() {
                assert_eq!(sealed.len(), 32);
                strip_padding(&mut plain).unwrap();
            }
            assert_eq!(plain.as_slice(), b"the quick brown fox jumps over", "{cipher:?}");
            let wrong = decrypt_outer(cipher, &[5; 32], &iv, &sealed).unwrap();
            assert_ne!(&wrong[..10], b"the quick ", "{cipher:?}");
        }
    }

    #[test]
    fn cbc_refuses_partial_and_empty_ciphertext_by_length() {
        for length in [0usize, 15, 17] {
            let error =
                decrypt_outer(Cipher::Aes256Cbc, &[0; 32], &[0; 16], &vec![0; length]).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "(AES-256-CBC): expected a ciphertext of whole 16-byte blocks | received: {length} bytes"
                )
            );
        }
        assert!(decrypt_outer(Cipher::Twofish256Cbc, &[0; 32], &[0; 16], &[0; 20]).is_err());
    }

    #[test]
    fn padding_removal_requires_a_consistent_final_run() {
        let mut ok = Zeroizing::new(vec![1, 2, 3, 3, 3, 3]);
        strip_padding(&mut ok).unwrap();
        assert_eq!(ok.as_slice(), &[1, 2, 3]);
        for bad in [vec![], vec![0], vec![1, 2, 3, 2], vec![4, 4, 4], vec![17; 20]] {
            let error = strip_padding(&mut Zeroizing::new(bad.clone())).unwrap_err();
            assert!(matches!(error, KdbxError::Corrupt { what: "PKCS#7 padding", .. }), "{bad:?}");
        }
        let mut full = Zeroizing::new(vec![16u8; 16]);
        strip_padding(&mut full).unwrap();
        assert!(full.is_empty());
    }

    #[test]
    fn inner_stream_ids_map_to_ciphers_and_arcfour_is_unsupported() {
        assert_eq!(InnerStreamKind::from_id(2).unwrap(), InnerStreamKind::Salsa20);
        assert_eq!(InnerStreamKind::from_id(3).unwrap(), InnerStreamKind::ChaCha20);
        assert_eq!(InnerStreamKind::Salsa20.id(), 2);
        assert_eq!(
            InnerStreamKind::from_id(1).unwrap_err().to_string(),
            "(inner random stream): expected 2 (Salsa20) or 3 (ChaCha20) | received: 1"
        );
    }

    /// The Salsa20 inner stream is the Salsa20 of key SHA-256(stream key) with the nonce
    /// `E830094B97205D2A`; checked against the cipher called directly.
    #[test]
    fn the_salsa20_inner_stream_uses_the_hashed_key_and_the_fixed_nonce() {
        let mut stream = InnerStream::new(InnerStreamKind::Salsa20, b"stream key").unwrap();
        let mut got = [0u8; 100];
        stream.apply(&mut got).unwrap();
        let key = Sha256::digest(b"stream key");
        let mut direct = Salsa20::new_from_slices(key.as_slice(), &SALSA20_INNER_IV).unwrap();
        let mut expected = [0u8; 100];
        direct.apply_keystream(&mut expected);
        assert_eq!(got, expected);
    }

    #[test]
    fn the_chacha20_inner_stream_splits_the_sha512_into_key_and_nonce() {
        let mut stream = InnerStream::new(InnerStreamKind::ChaCha20, b"stream key").unwrap();
        let mut got = [0u8; 100];
        stream.apply(&mut got).unwrap();
        let derived = Sha512::digest(b"stream key");
        let mut direct = ChaCha20::new_from_slices(&derived[..32], &derived[32..44]).unwrap();
        let mut expected = [0u8; 100];
        direct.apply_keystream(&mut expected);
        assert_eq!(got, expected);
    }

    #[test]
    fn the_inner_stream_is_one_continuous_keystream_across_calls() {
        for kind in [InnerStreamKind::Salsa20, InnerStreamKind::ChaCha20] {
            let mut whole = InnerStream::new(kind, b"k").unwrap();
            let mut pieces = InnerStream::new(kind, b"k").unwrap();
            let mut all = [0u8; 150];
            whole.apply(&mut all).unwrap();
            let mut joined = Vec::new();
            for length in [1usize, 63, 64, 22] {
                let mut part = vec![0u8; length];
                pieces.apply(&mut part).unwrap();
                joined.extend(part);
            }
            assert_eq!(joined, all[..150], "{kind:?}");
        }
    }
}
