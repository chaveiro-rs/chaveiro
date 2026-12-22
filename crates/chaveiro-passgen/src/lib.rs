// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random passwords from character classes.
//!
//! Every password that fits the rules is equally likely: characters are drawn uniformly
//! from the chosen classes, by rejection sampling rather than a modulo, and a draw that
//! misses one of the chosen classes is thrown away whole and drawn again. Bitwarden's
//! generator instead places one character of each class and shuffles, which favours
//! passwords with few characters of each class; rejection costs a few more draws and has
//! no such skew.
//!
//! The character sets and the ambiguous characters are Bitwarden's
//! (`libs/tools/generator/core`, `password` generator), so a password generated here passes
//! the same rules there.
//!
//! There is no passphrase mode: the word list Bitwarden uses (EFF's long list) is not in
//! the dependency tree, and its CC BY 3.0 licence would add attribution terms to
//! every program that links this crate.
//!
//! The crate depends only on `rand_core` and `zeroize`: the caller brings the RNG, which
//! should be the operating system's.
//!
//! ```
//! use chaveiro_passgen::{PasswordRules, generate_password};
//! # struct Counter(u32);
//! # impl rand_core::TryRng for Counter {
//! #     type Error = core::convert::Infallible;
//! #     fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
//! #         self.0 = self.0.wrapping_mul(2_654_435_761).wrapping_add(1);
//! #         Ok(self.0)
//! #     }
//! #     fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
//! #         Ok(u64::from(self.try_next_u32()?))
//! #     }
//! #     fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
//! #         bytes.iter_mut().for_each(|byte| *byte = 0);
//! #         Ok(())
//! #     }
//! # }
//! # impl rand_core::TryCryptoRng for Counter {}
//! # let mut rng = Counter(1);
//! // `rng` is the operating system's RNG, e.g. `rand_core::UnwrapErr(getrandom::SysRng)`.
//! let rules = PasswordRules { length: 24, ..PasswordRules::default() };
//! let password = generate_password(&rules, &mut rng)?;
//! assert_eq!(password.len(), 24);
//! # Ok::<(), chaveiro_passgen::GeneratorError>(())
//! ```

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod scripted_rng;
#[cfg(test)]
mod test_rng;

use std::fmt;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// Lowercase letters.
const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
/// Uppercase letters.
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Digits.
const DIGITS: &str = "0123456789";
/// Bitwarden's special characters.
const SYMBOLS: &str = "!@#$%^&*";
/// Characters that read alike in many fonts, left out on request: `l`, `I`, `O`, `0`, `1`.
const AMBIGUOUS: &str = "lIO01";

/// The longest password generated, Bitwarden's limit.
pub const MAX_PASSWORD_LENGTH: usize = 128;

/// What a generated password is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordRules {
    /// Number of characters, from the number of chosen classes up to
    /// [`MAX_PASSWORD_LENGTH`].
    pub length: usize,
    /// Use and require `a` to `z`.
    pub lowercase: bool,
    /// Use and require `A` to `Z`.
    pub uppercase: bool,
    /// Use and require `0` to `9`.
    pub digits: bool,
    /// Use and require `!@#$%^&*`.
    pub symbols: bool,
    /// Leave out `l`, `I`, `O`, `0` and `1`.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordRules {
    /// 20 characters of all four classes, ambiguous ones included: 20 draws from 70
    /// characters, about 122.6 bits.
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

/// Why rules cannot produce a password.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GeneratorError {
    /// No character class is chosen.
    NoCharacterClass,
    /// The length cannot hold one character of each chosen class, or is above the limit.
    Length {
        /// The length asked for.
        length: usize,
        /// The shortest length the rules allow.
        minimum: usize,
        /// The longest length allowed.
        maximum: usize,
    },
}

impl fmt::Display for GeneratorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCharacterClass => f.write_str(
                "(password rules): expected at least one of lowercase, uppercase, digits, \
                 symbols | received: none",
            ),
            Self::Length { length, minimum, maximum } => write!(
                f,
                "(password length): expected {minimum} to {maximum}, one character per chosen \
                 class at least | received: {length}"
            ),
        }
    }
}

impl std::error::Error for GeneratorError {}

/// The character classes `rules` chooses, each as a list of characters.
fn classes(rules: &PasswordRules) -> Vec<Vec<char>> {
    [
        (rules.lowercase, LOWERCASE),
        (rules.uppercase, UPPERCASE),
        (rules.digits, DIGITS),
        (rules.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(chosen, _)| *chosen)
    .map(|(_, set)| {
        set.chars()
            .filter(|character| !(rules.avoid_ambiguous && AMBIGUOUS.contains(*character)))
            .collect()
    })
    .collect()
}

/// Checks `rules` and returns their classes.
fn checked_classes(rules: &PasswordRules) -> Result<Vec<Vec<char>>, GeneratorError> {
    let classes = classes(rules);
    if classes.is_empty() {
        return Err(GeneratorError::NoCharacterClass);
    }
    if rules.length < classes.len() || rules.length > MAX_PASSWORD_LENGTH {
        return Err(GeneratorError::Length {
            length: rules.length,
            minimum: classes.len(),
            maximum: MAX_PASSWORD_LENGTH,
        });
    }
    Ok(classes)
}

/// A uniform number below `bound` (which must be above zero), without modulo bias: draws
/// that fall in the incomplete last block of `bound` values are drawn again.
pub(crate) fn uniform_below(bound: u32, rng: &mut impl CryptoRng) -> u32 {
    debug_assert!(bound > 0, "uniform_below needs a bound above zero");
    let bound = bound.max(1);
    // The largest multiple of `bound` that fits in 2^32 values; numbers at or above it
    // would make the low residues more likely.
    let limit = u32::MAX - u32::MAX % bound;
    loop {
        let value = rng.next_u32();
        if value < limit {
            return value % bound;
        }
    }
}

/// A random password that follows `rules`, from `rng`, which should be the operating
/// system's.
///
/// # Errors
/// [`GeneratorError`] for rules no password can meet.
pub fn generate_password(
    rules: &PasswordRules,
    rng: &mut impl CryptoRng,
) -> Result<Zeroizing<String>, GeneratorError> {
    let classes = checked_classes(rules)?;
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    // At most 92 characters, so the length fits a u32.
    let alphabet_len = u32::try_from(alphabet.len()).unwrap_or(u32::MAX);
    // All characters are ASCII, one byte each: the buffer never grows, so no unwiped copy
    // of a rejected or final password is left behind.
    let mut password = Zeroizing::new(String::with_capacity(rules.length));
    loop {
        password.clear();
        for _ in 0..rules.length {
            let index = uniform_below(alphabet_len, rng) as usize;
            password.push(alphabet.get(index).copied().unwrap_or('a'));
        }
        if classes.iter().all(|class| password.chars().any(|character| class.contains(&character)))
        {
            return Ok(password);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripted_rng::ScriptedRng;
    use crate::test_rng::SeededRng;

    fn rules(length: usize) -> PasswordRules {
        PasswordRules { length, ..PasswordRules::default() }
    }

    #[test]
    fn passwords_have_the_length_and_every_chosen_class() {
        let mut rng = SeededRng::new(1);
        for length in [4, 5, 20, MAX_PASSWORD_LENGTH] {
            for _ in 0..50 {
                let password = generate_password(&rules(length), &mut rng).unwrap();
                assert_eq!(password.len(), length, "{}", password.as_str());
                for set in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                    assert!(
                        password.chars().any(|character| set.contains(character)),
                        "(password {}): expected a character of {set} | received: none",
                        password.as_str()
                    );
                }
            }
        }
    }

    #[test]
    fn unchosen_and_ambiguous_characters_are_left_out() {
        let mut rng = SeededRng::new(2);
        let digits_only = PasswordRules {
            length: 30,
            lowercase: false,
            uppercase: false,
            symbols: false,
            ..PasswordRules::default()
        };
        let password = generate_password(&digits_only, &mut rng).unwrap();
        assert!(password.chars().all(|character| character.is_ascii_digit()), "{}", *password);

        let clear = PasswordRules { avoid_ambiguous: true, ..rules(MAX_PASSWORD_LENGTH) };
        for _ in 0..50 {
            let password = generate_password(&clear, &mut rng).unwrap();
            assert!(
                !password.chars().any(|character| AMBIGUOUS.contains(character)),
                "(password {}): expected none of {AMBIGUOUS} | received: some",
                password.as_str()
            );
        }
    }

    #[test]
    fn impossible_rules_are_refused_with_the_value() {
        let mut rng = SeededRng::new(3);
        let none = PasswordRules {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        assert_eq!(
            generate_password(&none, &mut rng).unwrap_err(),
            GeneratorError::NoCharacterClass
        );
        assert_eq!(
            generate_password(&rules(3), &mut rng).unwrap_err().to_string(),
            "(password length): expected 4 to 128, one character per chosen class at least \
             | received: 3"
        );
        assert_eq!(
            generate_password(&rules(129), &mut rng).unwrap_err(),
            GeneratorError::Length { length: 129, minimum: 4, maximum: 128 }
        );
        assert!(GeneratorError::NoCharacterClass.to_string().ends_with("| received: none"));
    }

    #[test]
    fn uniform_below_redraws_the_incomplete_last_block() {
        // 0xFFFF_FFFF is in the last, incomplete block of 10 values: rejected. The next draw
        // (little-endian 0x0000_0007) is kept.
        let mut rng = ScriptedRng::new(&[0xFF, 0xFF, 0xFF, 0xFF, 7, 0, 0, 0]);
        assert_eq!(uniform_below(10, &mut rng), 7);
        // The first value of the incomplete block is rejected too; the one below is kept.
        let limit = u32::MAX - u32::MAX % 10;
        let mut script = limit.to_le_bytes().to_vec();
        script.extend_from_slice(&(limit - 1).to_le_bytes());
        assert_eq!(uniform_below(10, &mut ScriptedRng::new(&script)), (limit - 1) % 10);
        assert_eq!(uniform_below(1, &mut SeededRng::new(4)), 0);
    }

    /// Deterministic chi-square check: 20 000 lowercase characters from a seeded RNG
    /// spread over the 26 letters as a uniform source would. The bound 52.6 is the 0.999
    /// quantile of chi-square with 25 degrees of freedom; with a fixed seed the result is
    /// fixed, so the test cannot flake.
    #[test]
    fn characters_are_spread_uniformly() {
        let mut rng = SeededRng::new(5);
        let lowercase = PasswordRules {
            length: 100,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        let mut counts = [0u32; 26];
        for _ in 0..200 {
            for byte in generate_password(&lowercase, &mut rng).unwrap().bytes() {
                counts[usize::from(byte - b'a')] += 1;
            }
        }
        let expected = 20_000.0 / 26.0;
        let chi_square: f64 =
            counts.iter().map(|&count| (f64::from(count) - expected).powi(2) / expected).sum();
        assert!(
            chi_square < 52.6,
            "(chi-square over 26 letters): expected below 52.6 | received: {chi_square:.1} \
             from {counts:?}"
        );
    }

    #[test]
    fn default_rules_use_every_class_at_twenty_characters() {
        let default = PasswordRules::default();
        assert_eq!(default.length, 20);
        assert!(default.lowercase && default.uppercase && default.digits && default.symbols);
        assert!(!default.avoid_ambiguous);
        assert_eq!(classes(&default).iter().map(Vec::len).sum::<usize>(), 26 + 26 + 10 + 8);
    }
}
