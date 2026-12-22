// SPDX-License-Identifier: MIT OR Apache-2.0

//! A scripted stand-in for the operating system RNG, for this crate's tests and those of
//! the crates built on it. Test support: a build without the `test-support` feature does
//! not have it.

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};

/// Yields the scripted bytes first, then a repeating counter. Marked as a crypto RNG only
/// so tests can pass it where one is required; it is predictable by design.
pub struct ScriptedRng {
    script: Vec<u8>,
    position: usize,
    counter: u8,
}

impl ScriptedRng {
    /// An RNG that returns `script`, then 0x01, 0x02, … wrapping.
    #[must_use]
    pub fn new(script: &[u8]) -> Self {
        Self { script: script.to_vec(), position: 0, counter: 0 }
    }
}

impl TryRng for ScriptedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        for byte in destination {
            *byte = if let Some(scripted) = self.script.get(self.position) {
                self.position += 1;
                *scripted
            } else {
                self.counter = self.counter.wrapping_add(1);
                self.counter
            };
        }
        Ok(())
    }
}

impl TryCryptoRng for ScriptedRng {}

#[cfg(test)]
mod tests {
    use rand_core::Rng;

    use super::*;

    #[test]
    fn plays_the_script_then_counts() {
        let mut rng = ScriptedRng::new(&[9, 8]);
        let mut out = [0u8; 4];
        rng.fill_bytes(&mut out);
        assert_eq!(out, [9, 8, 1, 2]);
    }
}
