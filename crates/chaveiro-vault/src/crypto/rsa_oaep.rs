// SPDX-License-Identifier: GPL-3.0-or-later

//! RSA-OAEP decryption (RFC 8017 section 7.1.2) on fixed-size integers.
//!
//! The `rsa` crate decrypts with heap-allocated `BoxedUint`s and frees the intermediate
//! values (resized copies of the primes, their Montgomery parameters, `p - 1`) without
//! wiping them. Here every number is a `crypto-bigint` [`Uint`] of a fixed size, which lives
//! on the stack: the only heap buffers are the blinding bytes, the encoded message and the
//! plaintext, and all three are wiped when dropped. What the arithmetic leaves on the stack
//! stays there until the thread wipes its stack with `chaveiro_core::secret::scrub_stack`,
//! as the agent's threads do after each request.
//!
//! The private operation raises to the private exponent `d` itself, without the CRT: the
//! CRT would run values derived from `p` and `q` through the arithmetic, and an organization
//! key opens once per organization per unlock, so the slower path costs little. The
//! exponentiation is `crypto-bigint`'s fixed-window Montgomery exponentiation, which takes
//! the same steps and table lookups for every exponent of a given size. The ciphertext is
//! blinded with a random factor first, and the result is checked against the public key
//! before the padding is read. The padding check reads every byte whatever it finds and
//! decides once, at the end, so a wrong padding fails the same way and at the same time
//! wherever it is wrong.

use std::cmp::Ordering;

use chaveiro_core::secret::SecretBytes;
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Choice, CtEq, Limb, Odd, U1024, U2048, U3072, U4096, Uint, Word};
use rand_core::CryptoRng;
use rsa::pkcs1::RsaPrivateKeyRef;
use sha2::Digest;
use zeroize::Zeroizing;

use super::CryptoError;

/// What a failed decryption names: the RSA EncString types share this decryption.
const WHAT: &str = "RSA EncString";

/// The modulus sizes this decryption takes. An unlock refuses a key of another size up
/// front (see [`modulus_of_a_supported_size`]), so a key that unlocks always opens its
/// organizations. The `rsa` crate refuses smaller keys too. The stack the arithmetic uses
/// grows with the modulus: in a release build it reaches 40 KiB below the call at 2048
/// bits, 66 KiB at 4096 and 115 KiB at 8192, against the 128 KiB the agent's stack scrub
/// wipes. Bitwarden clients make 2048-bit keys.
const SMALLEST_MODULUS_BITS: usize = 1024;
const LARGEST_MODULUS_BITS: usize = 4096;

/// The modulus of `key`, big-endian without leading zeros, if it is 1024 to 4096 bits.
///
/// # Errors
/// [`CryptoError::Unsupported`] for a modulus of another size.
pub(crate) fn modulus_of_a_supported_size<'key>(
    key: &RsaPrivateKeyRef<'key>,
) -> Result<&'key [u8], CryptoError> {
    let modulus = without_leading_zeros(key.modulus.as_bytes());
    let modulus_bits = bit_length(modulus);
    if !(SMALLEST_MODULUS_BITS..=LARGEST_MODULUS_BITS).contains(&modulus_bits) {
        return Err(CryptoError::unsupported(
            "RSA private key",
            "a modulus of 1024 to 4096 bits",
            format!("{modulus_bits} bits"),
        ));
    }
    Ok(modulus)
}

/// Decrypts `ciphertext` with `key` by RSAES-OAEP with hash `D` for both the label hash and
/// MGF1, and the label `label`. `rng` draws the blinding factor.
///
/// # Errors
/// [`CryptoError::Unauthentic`] when the ciphertext has the wrong size, is not below the
/// modulus, or its padding is wrong; [`CryptoError::Unsupported`] for a modulus outside
/// 1024 to 4096 bits; [`CryptoError::Malformed`] when the key's fields do not fit together.
pub(crate) fn decrypt<D: Digest>(
    key: &RsaPrivateKeyRef<'_>,
    ciphertext: &[u8],
    label: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<SecretBytes, CryptoError> {
    let modulus = modulus_of_a_supported_size(key)?;
    let modulus_bits = bit_length(modulus);
    // The smallest integer type the modulus fits: the work grows with the cube of it.
    if modulus_bits <= 1024 {
        decrypt_with::<{ U1024::LIMBS }, D>(modulus, key, ciphertext, label, rng)
    } else if modulus_bits <= 2048 {
        decrypt_with::<{ U2048::LIMBS }, D>(modulus, key, ciphertext, label, rng)
    } else if modulus_bits <= 3072 {
        decrypt_with::<{ U3072::LIMBS }, D>(modulus, key, ciphertext, label, rng)
    } else {
        decrypt_with::<{ U4096::LIMBS }, D>(modulus, key, ciphertext, label, rng)
    }
}

fn decrypt_with<const LIMBS: usize, D: Digest>(
    modulus: &[u8],
    key: &RsaPrivateKeyRef<'_>,
    ciphertext: &[u8],
    label: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<SecretBytes, CryptoError> {
    let malformed_key = |expected: &'static str, received: &'static str| {
        CryptoError::malformed("RSA private key", expected, received)
    };
    // RFC 8017 section 7.1.2 step 1: sizes, all public.
    let modulus_length = modulus.len();
    let hash_length = <D as Digest>::output_size();
    if ciphertext.len() != modulus_length || modulus_length < 2 * hash_length + 2 {
        return Err(CryptoError::Unauthentic { what: WHAT });
    }

    let modulus = uint_from_be_bytes::<LIMBS>(modulus)
        .and_then(|modulus| Odd::new(modulus).into_option())
        .ok_or_else(|| malformed_key("an odd modulus", "an even one"))?;
    let public_exponent = uint_from_be_bytes::<LIMBS>(key.public_exponent.as_bytes())
        .ok_or_else(|| malformed_key("a public exponent below the modulus", "a longer one"))?;
    let private_exponent = Zeroizing::new(
        uint_from_be_bytes::<LIMBS>(key.private_exponent.as_bytes())
            .ok_or_else(|| malformed_key("a private exponent below the modulus", "a longer one"))?,
    );
    let ciphertext = uint_from_be_bytes::<LIMBS>(ciphertext)
        .filter(|ciphertext| ciphertext.cmp_vartime(modulus.as_ref()) == Ordering::Less)
        .ok_or(CryptoError::Unauthentic { what: WHAT })?;

    // The modulus is public, so its parameters may be computed in variable time.
    let params = FixedMontyParams::new_vartime(modulus);
    let message = private_operation(&ciphertext, &private_exponent, &public_exponent, &params, rng)
        .ok_or_else(|| {
            malformed_key("a private exponent that matches the public key", "another one")
        })?;

    let mut encoded = Zeroizing::new(vec![0_u8; modulus_length]);
    write_be_bytes(&message, &mut encoded);
    oaep_decode::<D>(&mut encoded, label).ok_or(CryptoError::Unauthentic { what: WHAT })
}

/// `ciphertext ^ private_exponent mod n`, blinded: the exponentiation runs on
/// `ciphertext * r^e` for a random `r`, and the result is multiplied by `r^-1`. `None` when
/// the result raised to the public exponent is not the ciphertext again, which is a key
/// whose private exponent does not belong to its public key.
fn private_operation<const LIMBS: usize>(
    ciphertext: &Uint<LIMBS>,
    private_exponent: &Uint<LIMBS>,
    public_exponent: &Uint<LIMBS>,
    params: &FixedMontyParams<LIMBS>,
    rng: &mut impl CryptoRng,
) -> Option<Zeroizing<Uint<LIMBS>>> {
    let (blinding, unblinding) = blinding_factors(params, public_exponent, rng);
    let blinded = Zeroizing::new(FixedMontyForm::new(ciphertext, params).mul(&blinding));
    // Constant-time in the exponent: the same squarings and multiplications, and a lookup
    // that reads the whole table, for every exponent of LIMBS limbs.
    let raised = Zeroizing::new(blinded.pow(private_exponent));
    let message = Zeroizing::new(raised.mul(&unblinding));
    // The public exponent and the ciphertext are public, so this check may take variable
    // time; it fails only for an inconsistent key, never because of the ciphertext.
    let back = message.pow_vartime(public_exponent).retrieve();
    (back.cmp_vartime(ciphertext) == Ordering::Equal).then(|| Zeroizing::new(message.retrieve()))
}

/// `(r^e, r^-1)` in Montgomery form for a random `r` below the modulus that has an inverse.
fn blinding_factors<const LIMBS: usize>(
    params: &FixedMontyParams<LIMBS>,
    public_exponent: &Uint<LIMBS>,
    rng: &mut impl CryptoRng,
) -> (Zeroizing<FixedMontyForm<LIMBS>>, Zeroizing<FixedMontyForm<LIMBS>>) {
    // One byte shorter than the modulus, so below it.
    let length = params.modulus().as_ref().bit_width_vartime().div_ceil(8) as usize - 1;
    loop {
        let mut bytes = Zeroizing::new(vec![0_u8; length]);
        rng.fill_bytes(&mut bytes);
        let Some(factor) = uint_from_be_bytes::<LIMBS>(&bytes) else { continue };
        let factor = Zeroizing::new(FixedMontyForm::new(&factor, params));
        // A factor without an inverse (zero, or one sharing a prime with the modulus) is
        // as unlikely as guessing a prime; draw again.
        if let Some(inverse) = factor.invert().into_option() {
            return (Zeroizing::new(factor.pow_vartime(public_exponent)), Zeroizing::new(inverse));
        }
    }
}

/// EME-OAEP decoding (RFC 8017 section 7.1.2 step 3) of `encoded`, in place: the message, or
/// `None` for a wrong padding. Every check runs over every byte and the result is decided
/// once, so the time taken does not say which check failed or where.
fn oaep_decode<D: Digest>(encoded: &mut [u8], label: &[u8]) -> Option<SecretBytes> {
    let hash_length = <D as Digest>::output_size();
    let (leading_byte, rest) = encoded.split_first_mut()?;
    let (seed, data_block) = rest.split_at_mut_checked(hash_length)?;
    mgf1_xor::<D>(seed, data_block);
    mgf1_xor::<D>(data_block, seed);

    let label_hash = D::digest(label);
    let (data_label_hash, padding_and_message) = data_block.split_at_checked(hash_length)?;
    let well_formed = leading_byte.ct_eq(&0) & data_label_hash.ct_eq(label_hash.as_slice());

    // Zero or more 0x00 bytes, then 0x01, then the message.
    let mut looking_for_one = Choice::TRUE;
    let mut nonzero_before_one = Choice::FALSE;
    let mut one_index = 0_u32;
    for (index, byte) in (0_u32..).zip(padding_and_message.iter()) {
        let is_zero = byte.ct_eq(&0);
        let is_one = byte.ct_eq(&1);
        one_index = (looking_for_one & is_one).select_u32(one_index, index);
        looking_for_one &= !is_one;
        nonzero_before_one |= looking_for_one & !is_zero;
    }
    let valid = well_formed & !nonzero_before_one & !looking_for_one;
    if !valid.to_bool() {
        return None;
    }
    let message_start = usize::try_from(one_index).ok()? + 1;
    let message = padding_and_message.get(message_start..)?;
    let mut out = Vec::with_capacity(message.len());
    out.extend_from_slice(message);
    Some(SecretBytes::new(out))
}

/// XORs `out` with MGF1 (RFC 8017 appendix B.2.1) of `seed` over hash `D`.
fn mgf1_xor<D: Digest>(out: &mut [u8], seed: &[u8]) {
    let hash_length = <D as Digest>::output_size();
    for (counter, chunk) in (0_u32..).zip(out.chunks_mut(hash_length)) {
        let mask = D::new().chain_update(seed).chain_update(counter.to_be_bytes()).finalize();
        for (byte, mask_byte) in chunk.iter_mut().zip(mask.iter()) {
            *byte ^= mask_byte;
        }
    }
}

/// `bytes` without its leading zero bytes. Only for public values: how many there are
/// shows in the time this takes.
fn without_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|&byte| byte != 0).unwrap_or(bytes.len());
    bytes.get(first..).unwrap_or_default()
}

/// The bit length of a big-endian integer without leading zero bytes.
fn bit_length(big_endian: &[u8]) -> usize {
    big_endian.first().map_or(0, |&first| {
        (big_endian.len() - 1) * 8 + (u8::BITS - first.leading_zeros()) as usize
    })
}

/// Reads a big-endian integer into `LIMBS` limbs, or `None` when it has more bytes than
/// they hold. Takes as long for every value of a given length, so it may read a secret.
fn uint_from_be_bytes<const LIMBS: usize>(big_endian: &[u8]) -> Option<Uint<LIMBS>> {
    if big_endian.len() > Uint::<LIMBS>::BYTES {
        return None;
    }
    let mut value = Uint::<LIMBS>::ZERO;
    let words = value.as_mut_words();
    for (position, byte) in big_endian.iter().rev().enumerate() {
        let word = words.get_mut(position / Limb::BYTES)?;
        *word |= Word::from(*byte) << (8 * (position % Limb::BYTES));
    }
    Some(value)
}

/// Writes the low `out.len()` bytes of `value` into `out`, big-endian.
fn write_be_bytes<const LIMBS: usize>(value: &Uint<LIMBS>, out: &mut [u8]) {
    let words = value.as_words();
    for (position, byte) in out.iter_mut().rev().enumerate() {
        let word = words.get(position / Limb::BYTES).copied().unwrap_or(0);
        // Truncation intended: one byte of the word.
        *byte = (word >> (8 * (position % Limb::BYTES))) as u8;
    }
}

#[cfg(test)]
mod tests;
