// SPDX-License-Identifier: GPL-3.0-or-later

//! The two block framings of a KDBX payload: the HMAC block stream of KDBX 4 and the hashed
//! block stream of KDBX 3.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bytes::Cursor;
use crate::crypto::{block_hmac_key, hmac_sha256_verify};
use crate::error::KdbxError;
use crate::limits::ParseLimits;

/// Joins the blocks of a KDBX 4 payload: `HMAC-SHA256 (32) || size (u32 LE) || data`,
/// repeated, ended by a block of size 0. The HMAC covers `index (u64 LE) || size (u32 LE) ||
/// data` under a key derived from the block index, so reordered, dropped or changed blocks
/// fail. Returns the concatenated data, still encrypted.
///
/// # Errors
/// [`KdbxError::Corrupt`] for a failed HMAC, a truncated block or a missing end block;
/// [`KdbxError::LimitExceeded`] for a block or a total above the caps.
pub(crate) fn read_hmac_blocks(
    data: &[u8],
    hmac_base: &[u8; 64],
    limits: &ParseLimits,
) -> Result<Vec<u8>, KdbxError> {
    let mut cursor = Cursor::new(data);
    let mut joined = Vec::new();
    for index in 0u64.. {
        let tag = cursor.take(32, "block HMAC")?;
        let size = cursor.u32("block size")?;
        let length = checked_block_size(size, limits)?;
        let block = cursor.take(length, "block data")?;
        let key = block_hmac_key(hmac_base, index);
        if !hmac_sha256_verify(
            key.as_slice(),
            &[&index.to_le_bytes(), &size.to_le_bytes(), block],
            tag,
        ) {
            return Err(KdbxError::corrupt(
                "block HMAC",
                format!("a valid HMAC for block {index}"),
                "a mismatch (a changed, moved or dropped block)",
            ));
        }
        if length == 0 {
            return Ok(joined);
        }
        check_total(joined.len(), length, limits)?;
        joined.extend_from_slice(block);
    }
    unreachable_end()
}

/// Joins the blocks of a KDBX 3 payload after decryption: `index (u32 LE) || SHA-256 (32) ||
/// size (u32 LE) || data`, repeated, ended by a block of size 0 whose hash is all zero.
///
/// # Errors
/// [`KdbxError::Corrupt`] for a wrong index or hash, a truncated block or a missing end
/// block; [`KdbxError::LimitExceeded`] for a block or a total above the caps.
pub(crate) fn read_hashed_blocks(
    data: &[u8],
    limits: &ParseLimits,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let mut cursor = Cursor::new(data);
    // Room for every block at once: a buffer that grows frees the plaintext it held unwiped.
    let mut joined = Zeroizing::new(Vec::with_capacity(data.len()));
    for expected_index in 0u32.. {
        let index = cursor.u32("block index")?;
        if index != expected_index {
            return Err(KdbxError::corrupt(
                "block index",
                expected_index.to_string(),
                index.to_string(),
            ));
        }
        let hash = cursor.take(32, "block hash")?;
        let size = cursor.u32("block size")?;
        let length = checked_block_size(size, limits)?;
        let block = cursor.take(length, "block data")?;
        if length == 0 {
            if hash.iter().any(|byte| *byte != 0) {
                return Err(KdbxError::corrupt("end block hash", "32 zero bytes", "a hash"));
            }
            return Ok(joined);
        }
        if Sha256::digest(block).as_slice() != hash {
            return Err(KdbxError::corrupt(
                "block hash",
                format!("the SHA-256 of block {index}"),
                "a mismatch",
            ));
        }
        check_total(joined.len(), length, limits)?;
        joined.extend_from_slice(block);
    }
    unreachable_end()
}

fn checked_block_size(size: u32, limits: &ParseLimits) -> Result<usize, KdbxError> {
    match usize::try_from(size) {
        Ok(length) if length <= limits.max_block_bytes => Ok(length),
        _ => Err(KdbxError::limit("block bytes", limits.max_block_bytes as u64, size.to_string())),
    }
}

fn check_total(so_far: usize, next: usize, limits: &ParseLimits) -> Result<(), KdbxError> {
    if so_far.saturating_add(next) > limits.max_payload_bytes {
        return Err(KdbxError::limit(
            "payload bytes",
            limits.max_payload_bytes as u64,
            "more than the cap",
        ));
    }
    Ok(())
}

/// The block counters run to `u32::MAX` or `u64::MAX`, far past what the size caps allow, so
/// the loops above always return first; this keeps them total without a panic path.
fn unreachable_end<T>() -> Result<T, KdbxError> {
    Err(KdbxError::limit("blocks", u64::from(u32::MAX), "more blocks"))
}

/// Splits `ciphertext` into HMAC blocks of `block_size` bytes plus the end block: the
/// framing of [`read_hmac_blocks`], each block authenticated under its own index.
pub(crate) fn write_hmac_blocks(
    ciphertext: &[u8],
    hmac_base: &[u8; 64],
    block_size: usize,
) -> Vec<u8> {
    use crate::crypto::hmac_sha256;
    let mut out = Vec::new();
    for (index, block) in ciphertext.chunks(block_size.max(1)).chain([&[][..]]).enumerate() {
        let index = index as u64;
        let size = (block.len() as u32).to_le_bytes();
        let key = block_hmac_key(hmac_base, index);
        out.extend(hmac_sha256(key.as_slice(), &[&index.to_le_bytes(), &size, block]));
        out.extend(size);
        out.extend(block);
    }
    out
}

/// Splits `plaintext` into hashed blocks of `block_size` bytes plus the end block: the
/// framing of [`read_hashed_blocks`]. The output holds the plaintext, so it is wiped on drop.
pub(crate) fn write_hashed_blocks(plaintext: &[u8], block_size: usize) -> Zeroizing<Vec<u8>> {
    // Allocated at its final size (40 bytes of framing per block and for the end block), so
    // no reallocation leaves an unwiped copy behind.
    let blocks = plaintext.len().div_ceil(block_size.max(1));
    let mut out = Zeroizing::new(Vec::with_capacity(plaintext.len() + 40 * (blocks + 1)));
    for (index, block) in plaintext.chunks(block_size.max(1)).enumerate() {
        out.extend((index as u32).to_le_bytes());
        out.extend(Sha256::digest(block));
        out.extend((block.len() as u32).to_le_bytes());
        out.extend(block);
    }
    out.extend(((plaintext.len().div_ceil(block_size.max(1))) as u32).to_le_bytes());
    out.extend([0u8; 32]);
    out.extend(0u32.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: [u8; 64] = [0x42; 64];

    fn sample() -> Vec<u8> {
        (0..5000u32).map(|n| (n % 251) as u8).collect()
    }

    #[test]
    fn hmac_blocks_round_trip_across_block_sizes() {
        for block_size in [1usize, 7, 1000, 5000, 9999] {
            let framed = write_hmac_blocks(&sample(), &BASE, block_size);
            let joined = read_hmac_blocks(&framed, &BASE, &ParseLimits::HARD).unwrap();
            assert_eq!(joined, sample(), "block size {block_size}");
        }
        let empty = write_hmac_blocks(&[], &BASE, 10);
        assert!(read_hmac_blocks(&empty, &BASE, &ParseLimits::HARD).unwrap().is_empty());
    }

    #[test]
    fn a_changed_byte_anywhere_in_the_hmac_stream_is_refused() {
        let framed = write_hmac_blocks(&sample(), &BASE, 1000);
        for position in (0..framed.len()).step_by(37) {
            let mut changed = framed.clone();
            changed[position] ^= 0x01;
            assert!(
                read_hmac_blocks(&changed, &BASE, &ParseLimits::HARD).is_err(),
                "byte {position} changed without notice"
            );
        }
    }

    #[test]
    fn a_wrong_hmac_key_is_named_as_a_block_hmac_failure() {
        let framed = write_hmac_blocks(&sample(), &BASE, 1000);
        let error = read_hmac_blocks(&framed, &[0x43; 64], &ParseLimits::HARD).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(block HMAC): expected a valid HMAC for block 0 | received: a mismatch (a changed, moved or dropped block)"
        );
    }

    #[test]
    fn truncated_hmac_streams_are_corrupt_at_every_length() {
        let framed = write_hmac_blocks(&sample(), &BASE, 2500);
        for length in 0..framed.len() {
            let error = read_hmac_blocks(&framed[..length], &BASE, &ParseLimits::HARD).unwrap_err();
            assert!(matches!(error, KdbxError::Corrupt { .. }), "cut at {length}: {error}");
        }
    }

    #[test]
    fn reordered_hmac_blocks_fail_because_the_index_is_in_the_hmac() {
        let framed = write_hmac_blocks(&[1u8; 20], &BASE, 10);
        let (first, rest) = framed.split_at(32 + 4 + 10);
        let (second, end) = rest.split_at(32 + 4 + 10);
        let swapped = [second, first, end].concat();
        assert!(read_hmac_blocks(&swapped, &BASE, &ParseLimits::HARD).is_err());
    }

    #[test]
    fn bytes_after_the_end_block_are_ignored() {
        let mut framed = write_hmac_blocks(&sample(), &BASE, 1000);
        framed.extend([0xEE; 50]);
        assert_eq!(read_hmac_blocks(&framed, &BASE, &ParseLimits::HARD).unwrap(), sample());
    }

    #[test]
    fn block_and_total_caps_apply_before_data_is_buffered() {
        let framed = write_hmac_blocks(&sample(), &BASE, 1000);
        let small_blocks = ParseLimits { max_block_bytes: 999, ..ParseLimits::HARD };
        assert_eq!(
            read_hmac_blocks(&framed, &BASE, &small_blocks).unwrap_err(),
            KdbxError::LimitExceeded {
                what: "block bytes",
                limit: 999,
                received: "1000".to_owned()
            }
        );
        let small_total = ParseLimits { max_payload_bytes: 4999, ..ParseLimits::HARD };
        assert!(matches!(
            read_hmac_blocks(&framed, &BASE, &small_total),
            Err(KdbxError::LimitExceeded { what: "payload bytes", .. })
        ));
        let exact = ParseLimits { max_payload_bytes: 5000, ..ParseLimits::HARD };
        assert!(read_hmac_blocks(&framed, &BASE, &exact).is_ok());
        // A block that claims 4 GiB is refused by its size field, not by running out of input.
        let mut huge = vec![0u8; 32];
        huge.extend(u32::MAX.to_le_bytes());
        assert!(matches!(
            read_hmac_blocks(&huge, &BASE, &ParseLimits::HARD),
            Err(KdbxError::LimitExceeded { what: "block bytes", .. })
        ));
    }

    #[test]
    fn hashed_blocks_round_trip_across_block_sizes() {
        for block_size in [1usize, 7, 1000, 5000, 9999] {
            let framed = write_hashed_blocks(&sample(), block_size);
            let joined = read_hashed_blocks(&framed, &ParseLimits::HARD).unwrap();
            assert_eq!(joined.as_slice(), sample().as_slice(), "block size {block_size}");
        }
        let empty = write_hashed_blocks(&[], 10);
        assert!(read_hashed_blocks(&empty, &ParseLimits::HARD).unwrap().is_empty());
    }

    #[test]
    fn a_changed_byte_in_a_hashed_block_is_refused() {
        let framed = write_hashed_blocks(&sample(), 1000);
        // Data bytes of the first block start after index (4), hash (32) and size (4).
        let mut changed = framed.clone();
        changed[40] ^= 1;
        assert_eq!(
            read_hashed_blocks(&changed, &ParseLimits::HARD).unwrap_err().to_string(),
            "(block hash): expected the SHA-256 of block 0 | received: a mismatch"
        );
    }

    #[test]
    fn hashed_blocks_out_of_order_or_cut_short_are_corrupt() {
        let framed = write_hashed_blocks(&[1u8; 20], 10);
        let (first, rest) = framed.split_at(4 + 32 + 4 + 10);
        let (second, end) = rest.split_at(4 + 32 + 4 + 10);
        let swapped = [second, first, end].concat();
        assert_eq!(
            read_hashed_blocks(&swapped, &ParseLimits::HARD).unwrap_err().to_string(),
            "(block index): expected 0 | received: 1"
        );
        for length in 0..framed.len() {
            let error = read_hashed_blocks(&framed[..length], &ParseLimits::HARD).unwrap_err();
            assert!(matches!(error, KdbxError::Corrupt { .. }), "cut at {length}: {error}");
        }
    }

    #[test]
    fn the_hashed_end_block_must_carry_a_zero_hash() {
        let mut framed = write_hashed_blocks(&[1u8; 5], 10);
        let hash_start = framed.len() - 4 - 32;
        framed[hash_start] = 1;
        assert_eq!(
            read_hashed_blocks(&framed, &ParseLimits::HARD).unwrap_err().to_string(),
            "(end block hash): expected 32 zero bytes | received: a hash"
        );
    }

    #[test]
    fn hashed_block_caps_apply() {
        let framed = write_hashed_blocks(&sample(), 1000);
        let small = ParseLimits { max_block_bytes: 10, ..ParseLimits::HARD };
        assert!(matches!(
            read_hashed_blocks(&framed, &small),
            Err(KdbxError::LimitExceeded { what: "block bytes", .. })
        ));
        let total = ParseLimits { max_payload_bytes: 2999, ..ParseLimits::HARD };
        assert!(matches!(
            read_hashed_blocks(&framed, &total),
            Err(KdbxError::LimitExceeded { what: "payload bytes", .. })
        ));
    }
}
