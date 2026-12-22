// SPDX-License-Identifier: MIT OR Apache-2.0

//! A seeded stand-in for the operating system RNG, for reproducible tests. It is marked as
//! a crypto RNG only so tests can pass it where one is required; it is predictable by
//! design.

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

/// SplitMix64 from a seed: a well-spread stream with no short period, without pulling a
/// hash crate into the dependencies.
pub(crate) struct SeededRng {
    state: u64,
}

impl SeededRng {
    /// A stream determined by `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self { state: seed }
    }
}

impl TryRng for SeededRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        // The high half is the better-mixed one.
        Ok((self.try_next_u64()? >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        Ok(mixed ^ (mixed >> 31))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        for chunk in destination.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeededRng {}

#[test]
fn a_seed_gives_the_same_stream_and_another_seed_a_different_one() {
    use rand_core::Rng;
    let mut first = [0u8; 64];
    let mut again = [0u8; 64];
    let mut other = [0u8; 64];
    SeededRng::new(7).fill_bytes(&mut first);
    SeededRng::new(7).fill_bytes(&mut again);
    SeededRng::new(8).fill_bytes(&mut other);
    assert_eq!(first, again);
    assert_ne!(first, other);
}
