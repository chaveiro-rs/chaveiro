// SPDX-License-Identifier: GPL-3.0-or-later

//! Buffers that hold a file's plaintext, or an encoding of it, while it is built and grow by
//! moving into a bigger zeroizing buffer.
//!
//! `Zeroizing<Vec<u8>>` wipes the block it holds when it drops, but pushing past the
//! capacity reallocates: the old block is freed as it was, and only the last block is ever
//! wiped. Here the old buffer is dropped, and so wiped, once the bigger one holds its
//! content.

use zeroize::Zeroizing;

/// The capacity a buffer moves to at least, so the first few appends do not each move it.
const FIRST_CAPACITY: usize = 4096;

/// Appends `chunk` to `buffer`. When it does not fit, `buffer` moves into a bigger
/// zeroizing one first, doubled so the copies stay linear overall, and the old block is
/// wiped.
pub(crate) fn append_wiping_growth(buffer: &mut Zeroizing<Vec<u8>>, chunk: &[u8]) {
    if buffer.capacity() - buffer.len() < chunk.len() {
        let capacity = buffer
            .len()
            .saturating_add(chunk.len())
            .max(buffer.capacity().saturating_mul(2))
            .max(FIRST_CAPACITY);
        let mut bigger = Zeroizing::new(Vec::with_capacity(capacity));
        bigger.extend_from_slice(buffer);
        // The old buffer drops here, wiped.
        *buffer = bigger;
    }
    buffer.extend_from_slice(chunk);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vector_appended_past_its_capacity_keeps_every_byte_in_order() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(4));
        let mut expected = Vec::new();
        for round in 0..300_u32 {
            let chunk: Vec<u8> = (0..(round % 40)).map(|n| (n + round) as u8).collect();
            append_wiping_growth(&mut buffer, &chunk);
            expected.extend_from_slice(&chunk);
        }
        assert_eq!(buffer.as_slice(), expected.as_slice(), "(grown vector): expected the chunks");
        assert!(
            buffer.capacity() >= FIRST_CAPACITY,
            "(grown vector): expected at least the first capacity | received: {}",
            buffer.capacity()
        );
    }

    #[test]
    fn a_chunk_bigger_than_double_the_capacity_fits_in_one_move() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(8));
        buffer.extend_from_slice(b"head");
        let chunk = vec![7_u8; 20_000];
        append_wiping_growth(&mut buffer, &chunk);
        assert_eq!(
            (buffer.len(), buffer.starts_with(b"head")),
            (20_004, true),
            "(grown vector): expected the head and the whole chunk"
        );
    }
}
