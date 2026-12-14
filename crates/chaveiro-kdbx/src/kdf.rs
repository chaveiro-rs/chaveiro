// SPDX-License-Identifier: GPL-3.0-or-later

//! The key derivation functions of KDBX (AES-KDF, Argon2d, Argon2id) and the resource
//! ceiling that stands before them.
//!
//! The file picks its own KDF cost. [`crate::Header::parse`] reads the parameters without
//! running anything; [`crate::Header::transform`] refuses parameters above
//! [`TransformLimits`] (and above [`TransformLimits::HARD`] whatever the caller passes) before
//! the first byte of derivation.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::KdbxError;
use crate::key::{CompositeKey, TransformedKey};
use crate::variant::VariantDictionary;

/// `$UUID` of AES-KDF as KDBX 3 and (for compatibility) KeePassXC's KDBX 4 write it.
const UUID_AES_KDF_KDBX3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
/// `$UUID` of AES-KDF as KeePass writes it in KDBX 4.
const UUID_AES_KDF_KDBX4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const UUID_ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const UUID_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

/// Argon2 version numbers KDBX files carry in `V`.
const ARGON2_V0X10: u32 = 0x10;
const ARGON2_V0X13: u32 = 0x13;
/// The `argon2` crate holds associated data in a 32-byte buffer.
const MAX_ARGON2_ASSOCIATED_DATA: usize = 32;
const MIN_ARGON2_SALT: usize = 8;
/// The least memory Argon2 runs with, per lane (RFC 9106: m >= 8p KiB).
const ARGON2_MIN_KIB_PER_LANE: u64 = 8;

/// Which Argon2 variant a database uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    /// Argon2d.
    D,
    /// Argon2id.
    Id,
}

/// The key derivation function of a database and its cost, as the file states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kdf {
    /// AES-KDF: `rounds` iterations of AES-256 over the composite key, keyed by the seed.
    AesKdf {
        /// Number of rounds.
        rounds: u64,
    },
    /// Argon2, with a 32-byte output.
    Argon2 {
        /// Argon2d or Argon2id.
        variant: Argon2Variant,
        /// Argon2 version number: `0x13` (1.3) or `0x10` (1.0).
        version: u32,
        /// Memory in bytes, as the file stores it (KeePass writes whole KiB).
        memory_bytes: u64,
        /// Passes over memory (`t`).
        iterations: u64,
        /// Lanes (`p`).
        parallelism: u32,
    },
}

/// Ceilings a caller puts on the cost of the KDF it is willing to run for an untrusted file.
///
/// Values above [`TransformLimits::HARD`] are lowered to it: the crate keeps its own ceiling
/// whatever the caller passes. A policy that wants less (a floor for acceptable security is
/// the caller's business) inspects [`crate::Header::kdf`] before calling the transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransformLimits {
    /// Most AES-KDF rounds. Hard cap: 1,000,000,000.
    pub max_aes_rounds: u64,
    /// Most Argon2 memory, in bytes. Hard cap: 4 GiB.
    pub max_argon2_memory_bytes: u64,
    /// Most Argon2 passes. Hard cap: 1,024.
    pub max_argon2_iterations: u64,
    /// Most Argon2 lanes. Hard cap: 64.
    pub max_argon2_parallelism: u32,
}

impl TransformLimits {
    /// The ceilings the crate enforces whatever the caller asks for.
    pub const HARD: Self = Self {
        max_aes_rounds: 1_000_000_000,
        max_argon2_memory_bytes: 4 << 30,
        max_argon2_iterations: 1_024,
        max_argon2_parallelism: 64,
    };

    /// These limits with every field lowered to its hard ceiling where it exceeds it.
    #[must_use]
    pub fn clamped(self) -> Self {
        let hard = Self::HARD;
        Self {
            max_aes_rounds: self.max_aes_rounds.min(hard.max_aes_rounds),
            max_argon2_memory_bytes: self.max_argon2_memory_bytes.min(hard.max_argon2_memory_bytes),
            max_argon2_iterations: self.max_argon2_iterations.min(hard.max_argon2_iterations),
            max_argon2_parallelism: self.max_argon2_parallelism.min(hard.max_argon2_parallelism),
        }
    }
}

impl Default for TransformLimits {
    /// 100 million AES-KDF rounds (KeePass tunes to about one second at 6 million on a
    /// current machine), 1 GiB, 64 passes and 16 lanes for Argon2.
    fn default() -> Self {
        Self {
            max_aes_rounds: 100_000_000,
            max_argon2_memory_bytes: 1 << 30,
            max_argon2_iterations: 64,
            max_argon2_parallelism: 16,
        }
    }
}

/// The full KDF parameters of a file, seeds included.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum KdfParameters {
    Aes {
        seed: [u8; 32],
        rounds: u64,
    },
    Argon2 {
        variant: Argon2Variant,
        version: u32,
        salt: Vec<u8>,
        memory_bytes: u64,
        iterations: u64,
        parallelism: u32,
        /// The optional secret key (`K`), which is a secret.
        secret: Zeroizing<Vec<u8>>,
        associated_data: Vec<u8>,
    },
}

impl KdfParameters {
    /// Reads the `$UUID`-selected parameters of a KDBX 4 variant dictionary.
    pub(crate) fn from_dictionary(dictionary: &VariantDictionary) -> Result<Self, KdbxError> {
        let uuid = dictionary.require_bytes("$UUID")?;
        if uuid == UUID_AES_KDF_KDBX3 || uuid == UUID_AES_KDF_KDBX4 {
            let seed = fixed_seed(dictionary.require_bytes("S")?)?;
            let rounds = dictionary.require_u64("R")?;
            return Self::aes(seed, rounds);
        }
        let variant = if uuid == UUID_ARGON2D {
            Argon2Variant::D
        } else if uuid == UUID_ARGON2ID {
            Argon2Variant::Id
        } else {
            return Err(KdbxError::unsupported(
                "KDF",
                "AES-KDF, Argon2d or Argon2id",
                format!("KDF {}", hex(uuid)),
            ));
        };
        let version = dictionary.require_u32("V")?;
        if version != ARGON2_V0X10 && version != ARGON2_V0X13 {
            return Err(KdbxError::unsupported(
                "Argon2 version",
                "0x10 or 0x13",
                format!("{version:#x}"),
            ));
        }
        let salt = dictionary.require_bytes("S")?;
        if salt.len() < MIN_ARGON2_SALT {
            return Err(KdbxError::corrupt(
                "Argon2 salt",
                format!("at least {MIN_ARGON2_SALT} bytes"),
                format!("{} bytes", salt.len()),
            ));
        }
        let parallelism = dictionary.require_u32("P")?;
        let iterations = dictionary.require_u64("I")?;
        let memory_bytes = dictionary.require_u64("M")?;
        if parallelism == 0 || iterations == 0 {
            return Err(KdbxError::corrupt(
                "Argon2 parameters",
                "at least 1 pass and 1 lane",
                format!("{iterations} passes, {parallelism} lanes"),
            ));
        }
        let associated_data = dictionary.optional_bytes("A")?.unwrap_or_default();
        if associated_data.len() > MAX_ARGON2_ASSOCIATED_DATA {
            return Err(KdbxError::unsupported(
                "Argon2 associated data",
                format!("at most {MAX_ARGON2_ASSOCIATED_DATA} bytes"),
                format!("{} bytes", associated_data.len()),
            ));
        }
        Ok(Self::Argon2 {
            variant,
            version,
            salt: salt.to_vec(),
            memory_bytes,
            iterations,
            parallelism,
            secret: Zeroizing::new(dictionary.optional_bytes("K")?.unwrap_or_default().to_vec()),
            associated_data: associated_data.to_vec(),
        })
    }

    /// AES-KDF parameters from the KDBX 3 header fields.
    pub(crate) fn aes(seed: [u8; 32], rounds: u64) -> Result<Self, KdbxError> {
        if rounds == 0 {
            return Err(KdbxError::corrupt("AES-KDF rounds", "at least 1", "0"));
        }
        Ok(Self::Aes { seed, rounds })
    }

    /// The cost, without the seeds.
    pub(crate) fn public(&self) -> Kdf {
        match self {
            Self::Aes { rounds, .. } => Kdf::AesKdf { rounds: *rounds },
            Self::Argon2 { variant, version, memory_bytes, iterations, parallelism, .. } => {
                Kdf::Argon2 {
                    variant: *variant,
                    version: *version,
                    memory_bytes: *memory_bytes,
                    iterations: *iterations,
                    parallelism: *parallelism,
                }
            }
        }
    }

    /// Fails when a parameter is above `limits`. Runs before any derivation.
    pub(crate) fn check_limits(&self, limits: &TransformLimits) -> Result<(), KdbxError> {
        let limits = limits.clamped();
        match self {
            Self::Aes { rounds, .. } if *rounds > limits.max_aes_rounds => {
                Err(KdbxError::limit("AES-KDF rounds", limits.max_aes_rounds, rounds.to_string()))
            }
            Self::Aes { .. } => Ok(()),
            Self::Argon2 { memory_bytes, iterations, parallelism, .. } => {
                if *memory_bytes > limits.max_argon2_memory_bytes {
                    return Err(KdbxError::limit(
                        "Argon2 memory bytes",
                        limits.max_argon2_memory_bytes,
                        memory_bytes.to_string(),
                    ));
                }
                if *iterations > limits.max_argon2_iterations {
                    return Err(KdbxError::limit(
                        "Argon2 iterations",
                        limits.max_argon2_iterations,
                        iterations.to_string(),
                    ));
                }
                if *parallelism > limits.max_argon2_parallelism {
                    return Err(KdbxError::limit(
                        "Argon2 parallelism",
                        u64::from(limits.max_argon2_parallelism),
                        parallelism.to_string(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Bytes that identify these parameters, seeds included, for [`crate::Header::kdf_digest`].
    pub(crate) fn identity_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Aes { seed, rounds } => {
                out.push(1);
                out.extend(seed);
                out.extend(rounds.to_le_bytes());
            }
            Self::Argon2 {
                variant,
                version,
                salt,
                memory_bytes,
                iterations,
                parallelism,
                secret,
                associated_data,
            } => {
                out.push(match variant {
                    Argon2Variant::D => 2,
                    Argon2Variant::Id => 3,
                });
                out.extend(version.to_le_bytes());
                out.extend(memory_bytes.to_le_bytes());
                out.extend(iterations.to_le_bytes());
                out.extend(parallelism.to_le_bytes());
                // Each variable-length part is length-prefixed so two parameter sets cannot
                // concatenate to the same bytes. The secret enters as its digest.
                for part in [
                    salt.as_slice(),
                    associated_data.as_slice(),
                    &Sha256::digest(secret.as_slice()),
                ] {
                    out.extend((part.len() as u64).to_le_bytes());
                    out.extend(part);
                }
            }
        }
        out
    }
}

/// AES-KDF of `rounds` under `seed` as a KDBX 4 dictionary, with the `$UUID` KDBX 3 files
/// and KeePassXC use. The editor keeps a KDBX 3 file's two header fields in this form, so
/// that a save draws a new seed the same way for both versions.
pub(crate) fn aes_kdf_dictionary(seed: &[u8; 32], rounds: u64) -> VariantDictionary {
    use crate::variant::Variant;
    VariantDictionary::from_entries(&[
        ("$UUID", Variant::Bytes(UUID_AES_KDF_KDBX3.to_vec())),
        ("R", Variant::U64(rounds)),
        ("S", Variant::Bytes(seed.to_vec())),
    ])
}

impl Kdf {
    /// What KeePassXC 2.7 sets for a new database before it measures the machine: Argon2id
    /// version 1.3 with 64 MiB and 10 passes (`Argon2Kdf`'s constructor). KeePassXC then
    /// runs as many lanes as the machine has threads and tunes the passes to one second of
    /// work; this crate does neither, so it takes 2 lanes, KeePass 2's default, and a caller
    /// that wants the machine's measure passes its own.
    pub const KEEPASSXC_DEFAULT: Self = Self::Argon2 {
        variant: Argon2Variant::Id,
        version: ARGON2_V0X13,
        memory_bytes: 64 << 20,
        iterations: 10,
        parallelism: 2,
    };

    /// The KDF as the KDBX 4 dictionary that names it, with a placeholder 32-byte seed
    /// (`S`) that every save replaces.
    ///
    /// # Errors
    /// [`KdbxError::LimitExceeded`] for a cost above `limits`; [`KdbxError::Unsupported`]
    /// for an Argon2 version other than 1.0 and 1.3 or Argon2 memory below 8 KiB per lane;
    /// [`KdbxError::Corrupt`] for no round, pass or lane, as a file holding them would be.
    pub(crate) fn dictionary(
        &self,
        limits: &TransformLimits,
    ) -> Result<VariantDictionary, KdbxError> {
        use crate::variant::Variant;
        let dictionary = match *self {
            Self::AesKdf { rounds } => aes_kdf_dictionary(&[0; 32], rounds),
            Self::Argon2 { variant, version, memory_bytes, iterations, parallelism } => {
                let uuid = match variant {
                    Argon2Variant::D => UUID_ARGON2D,
                    Argon2Variant::Id => UUID_ARGON2ID,
                };
                VariantDictionary::from_entries(&[
                    ("$UUID", Variant::Bytes(uuid.to_vec())),
                    ("S", Variant::Bytes(vec![0; 32])),
                    ("V", Variant::U32(version)),
                    ("M", Variant::U64(memory_bytes)),
                    ("I", Variant::U64(iterations)),
                    ("P", Variant::U32(parallelism)),
                ])
            }
        };
        // Read back as a file would be: the same checks, the same limits.
        KdfParameters::from_dictionary(&dictionary)?.check_limits(&limits.clamped())?;
        // Argon2 runs on at least 8 KiB per lane; less would only fail at every save. The
        // limits above keep the memory well inside the u32 KiB Argon2 counts in.
        if let Self::Argon2 { memory_bytes, parallelism, .. } = *self {
            let minimum = u64::from(parallelism) * ARGON2_MIN_KIB_PER_LANE * 1024;
            if memory_bytes < minimum {
                return Err(KdbxError::unsupported(
                    "Argon2 memory",
                    format!("at least 8 KiB per lane, {minimum} bytes for {parallelism} lane(s)"),
                    format!("{memory_bytes} bytes"),
                ));
            }
        }
        Ok(dictionary)
    }
}

fn fixed_seed(seed: &[u8]) -> Result<[u8; 32], KdbxError> {
    <[u8; 32]>::try_from(seed).map_err(|_| {
        KdbxError::corrupt("AES-KDF seed", "32 bytes", format!("{} bytes", seed.len()))
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Runs the derivation. A trait so tests can count calls and prove the ceiling holds before
/// any derivation starts.
pub(crate) trait KdfEngine {
    fn derive(
        &self,
        parameters: &KdfParameters,
        composite: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, KdbxError>;
}

/// The RustCrypto implementation.
pub(crate) struct RustCryptoEngine;

impl KdfEngine for RustCryptoEngine {
    fn derive(
        &self,
        parameters: &KdfParameters,
        composite: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, KdbxError> {
        match parameters {
            KdfParameters::Aes { seed, rounds } => aes_kdf(seed, *rounds, composite),
            KdfParameters::Argon2 {
                variant,
                version,
                salt,
                memory_bytes,
                iterations,
                parallelism,
                secret,
                associated_data,
            } => {
                let invalid = |error: argon2::Error| {
                    KdbxError::corrupt(
                        "Argon2 parameters",
                        "values the Argon2 implementation accepts",
                        error.to_string(),
                    )
                };
                // KeePass stores bytes and Argon2 counts KiB; KeePass divides, so do we.
                let memory_kib = u32::try_from(memory_bytes / 1024).map_err(|_| {
                    KdbxError::limit(
                        "Argon2 memory KiB",
                        u64::from(u32::MAX),
                        memory_bytes.to_string(),
                    )
                })?;
                let passes = u32::try_from(*iterations).map_err(|_| {
                    KdbxError::limit(
                        "Argon2 iterations",
                        u64::from(u32::MAX),
                        iterations.to_string(),
                    )
                })?;
                let mut builder = ParamsBuilder::new();
                builder.m_cost(memory_kib).t_cost(passes).p_cost(*parallelism).output_len(32);
                if !associated_data.is_empty() {
                    builder.data(AssociatedData::new(associated_data).map_err(invalid)?);
                }
                let params = builder.build().map_err(invalid)?;
                let algorithm = match variant {
                    Argon2Variant::D => Algorithm::Argon2d,
                    Argon2Variant::Id => Algorithm::Argon2id,
                };
                let version =
                    if *version == ARGON2_V0X10 { Version::V0x10 } else { Version::V0x13 };
                let context = if secret.is_empty() {
                    Argon2::new(algorithm, version, params)
                } else {
                    Argon2::new_with_secret(secret, algorithm, version, params).map_err(invalid)?
                };
                let mut out = Zeroizing::new([0u8; 32]);
                let lanes = usize::try_from(*parallelism).unwrap_or(usize::MAX);
                // The lanes run on threads that wipe their stacks afterwards, not on rayon's
                // global ones, which would keep what the derivation left there.
                chaveiro_core::secret::on_scrubbing_pool("argon2", lanes, || {
                    context.hash_password_into(composite, salt, out.as_mut_slice())
                })
                .map_err(|error| {
                    KdbxError::unsupported(
                        "Argon2 worker threads",
                        "threads the system can start",
                        error.to_string(),
                    )
                })?
                .map_err(invalid)?;
                Ok(out)
            }
        }
    }
}

/// AES-KDF: both 16-byte halves of the composite key are encrypted `rounds` times with
/// AES-256 under the seed, then the 32 bytes are hashed with SHA-256.
fn aes_kdf(
    seed: &[u8; 32],
    rounds: u64,
    composite: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, KdbxError> {
    let cipher = Aes256::new_from_slice(seed).map_err(|_| {
        KdbxError::corrupt("AES-KDF seed", "32 bytes", format!("{} bytes", seed.len()))
    })?;
    let (low, high) = composite.split_at(16);
    let mut blocks =
        [Array::try_from(low).unwrap_or_default(), Array::try_from(high).unwrap_or_default()];
    for _ in 0..rounds {
        cipher.encrypt_blocks(&mut blocks);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha256::new();
    for block in &mut blocks {
        hasher.update(block.as_slice());
        block.as_mut_slice().zeroize();
    }
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

impl crate::header::Header {
    /// Runs the key derivation of this file over `key`: the only slow step of opening a
    /// database.
    ///
    /// The parameters are checked against `limits` first, and nothing is derived when one is
    /// above them.
    ///
    /// # Errors
    /// [`KdbxError::LimitExceeded`] when the file asks for more than `limits` allow;
    /// [`KdbxError::Corrupt`] for parameters the KDF implementation rejects.
    pub fn transform(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
    ) -> Result<TransformedKey, KdbxError> {
        self.transform_with(key, limits, &RustCryptoEngine)
    }

    pub(crate) fn transform_with(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
        engine: &impl KdfEngine,
    ) -> Result<TransformedKey, KdbxError> {
        self.kdf_parameters().check_limits(limits)?;
        let derived = engine.derive(self.kdf_parameters(), key.expose_digest())?;
        Ok(TransformedKey::copied_from(&derived))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::variant::{Variant, encode};

    /// Counts derivations and returns a fixed key: a named fake for the slow step.
    struct CountingEngine {
        calls: Cell<usize>,
    }

    impl KdfEngine for CountingEngine {
        fn derive(
            &self,
            _: &KdfParameters,
            _: &[u8; 32],
        ) -> Result<Zeroizing<[u8; 32]>, KdbxError> {
            self.calls.set(self.calls.get() + 1);
            Ok(Zeroizing::new([0x5a; 32]))
        }
    }

    fn argon2_parameters(memory_bytes: u64, iterations: u64, parallelism: u32) -> KdfParameters {
        KdfParameters::Argon2 {
            variant: Argon2Variant::Id,
            version: ARGON2_V0X13,
            salt: vec![2; 16],
            memory_bytes,
            iterations,
            parallelism,
            secret: Zeroizing::new(Vec::new()),
            associated_data: Vec::new(),
        }
    }

    fn dictionary(entries: &[(&str, Variant)]) -> VariantDictionary {
        VariantDictionary::parse(&encode(entries)).unwrap()
    }

    #[test]
    fn aes_kdf_matches_an_independent_block_by_block_derivation() {
        let seed = [0x11u8; 32];
        let composite: [u8; 32] = std::array::from_fn(|i| i as u8);
        let derived = aes_kdf(&seed, 1000, &composite).unwrap();

        // The same algorithm one block at a time, written separately from `aes_kdf`.
        let cipher = Aes256::new_from_slice(&seed).unwrap();
        let mut halves = [composite[..16].to_vec(), composite[16..].to_vec()];
        for half in &mut halves {
            let mut block = Array::try_from(half.as_slice()).unwrap();
            for _ in 0..1000 {
                cipher.encrypt_block(&mut block);
            }
            half.copy_from_slice(&block);
        }
        let expected: [u8; 32] =
            Sha256::new().chain_update(&halves[0]).chain_update(&halves[1]).finalize().into();
        assert_eq!(*derived, expected);
    }

    #[test]
    fn aes_kdf_with_zero_rounds_hashes_the_composite_key_and_each_round_changes_it() {
        let seed = [3u8; 32];
        let composite = [4u8; 32];
        assert_eq!(
            *aes_kdf(&seed, 0, &composite).unwrap(),
            <[u8; 32]>::from(Sha256::digest(composite))
        );
        assert_ne!(
            *aes_kdf(&seed, 1, &composite).unwrap(),
            *aes_kdf(&seed, 2, &composite).unwrap()
        );
    }

    /// RFC 9106 section 5.1 (Argon2d) and 5.3 (Argon2id), version 0x13, with the secret and
    /// associated data the KDBX `K` and `A` parameters carry: 32 KiB, 3 passes, 4 lanes.
    #[test]
    fn argon2_matches_the_rfc_9106_vectors() {
        let engine = RustCryptoEngine;
        let secret = Zeroizing::new(vec![3u8; 8]);
        for (variant, version, expected) in [
            (
                Argon2Variant::D,
                ARGON2_V0X13,
                "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
            ),
            (
                Argon2Variant::Id,
                ARGON2_V0X13,
                "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
            ),
            (
                Argon2Variant::D,
                ARGON2_V0X10,
                "96a9d4e5a1734092c85e29f410a45914a5dd1f5cbf08b2670da68a0285abf32b",
            ),
            (
                Argon2Variant::Id,
                ARGON2_V0X10,
                "b64615f07789b66b645b67ee9ed3b377ae350b6bfcbb0fc95141ea8f322613c0",
            ),
        ] {
            let parameters = KdfParameters::Argon2 {
                variant,
                version,
                salt: vec![2u8; 16],
                memory_bytes: 32 * 1024,
                iterations: 3,
                parallelism: 4,
                secret: secret.clone(),
                associated_data: vec![4u8; 12],
            };
            let derived = engine.derive(&parameters, &[1u8; 32]).unwrap();
            assert_eq!(hex(derived.as_slice()), expected, "{variant:?} {version:#x}");
        }
    }

    /// Set for the child process of [`argon2_lanes_do_not_run_on_rayons_global_threads`].
    const FRESH_PROCESS_CHILD_VARIABLE: &str = "CHAVEIRO_TEST_KDBX_ARGON2_FRESH_PROCESS";

    #[test]
    fn argon2_lanes_do_not_run_on_rayons_global_threads() {
        if std::env::var_os(FRESH_PROCESS_CHILD_VARIABLE).is_none() {
            // In a fresh process, where no other test has started rayon's global pool.
            let name = "argon2_lanes_do_not_run_on_rayons_global_threads";
            let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
                .env(FRESH_PROCESS_CHILD_VARIABLE, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed"),
                "(derivation in a fresh process): expected its one test to pass | \
                 received: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        RustCryptoEngine.derive(&argon2_parameters(64 * 1024, 1, 4), &[1; 32]).unwrap();
        // The global pool can still be set up only if nothing started it: its threads
        // never wipe their stacks, so the lanes must have run elsewhere.
        let global = rayon::ThreadPoolBuilder::new().build_global();
        assert!(
            global.is_ok(),
            "(rayon's global pool after an Argon2 derivation): expected never started | \
             received: {global:?}"
        );
    }

    #[test]
    fn argon2_parameters_the_implementation_rejects_are_corrupt_not_a_panic() {
        // 8 KiB per lane is the least; 4 lanes at 16 KiB is below it.
        let error =
            RustCryptoEngine.derive(&argon2_parameters(16 * 1024, 1, 4), &[0; 32]).unwrap_err();
        assert!(matches!(error, KdbxError::Corrupt { what: "Argon2 parameters", .. }), "{error}");
    }

    #[test]
    fn dictionary_parameters_become_aes_and_argon2_parameters() {
        let aes = KdfParameters::from_dictionary(&dictionary(&[
            ("$UUID", Variant::Bytes(UUID_AES_KDF_KDBX3.to_vec())),
            ("R", Variant::U64(60_000)),
            ("S", Variant::Bytes(vec![9; 32])),
        ]))
        .unwrap();
        assert_eq!(aes.public(), Kdf::AesKdf { rounds: 60_000 });
        let kdbx4_uuid = KdfParameters::from_dictionary(&dictionary(&[
            ("$UUID", Variant::Bytes(UUID_AES_KDF_KDBX4.to_vec())),
            ("R", Variant::U64(1)),
            ("S", Variant::Bytes(vec![9; 32])),
        ]))
        .unwrap();
        assert_eq!(kdbx4_uuid.public(), Kdf::AesKdf { rounds: 1 });

        let argon = KdfParameters::from_dictionary(&dictionary(&[
            ("$UUID", Variant::Bytes(UUID_ARGON2D.to_vec())),
            ("V", Variant::U32(0x13)),
            ("S", Variant::Bytes(vec![1; 32])),
            ("P", Variant::U32(2)),
            ("I", Variant::U64(3)),
            ("M", Variant::U64(64 << 20)),
        ]))
        .unwrap();
        assert_eq!(
            argon.public(),
            Kdf::Argon2 {
                variant: Argon2Variant::D,
                version: 0x13,
                memory_bytes: 64 << 20,
                iterations: 3,
                parallelism: 2
            }
        );
    }

    #[test]
    fn the_aes_kdf_dictionary_reads_back_as_the_same_parameters() {
        let dictionary = aes_kdf_dictionary(&[7; 32], 6_000);
        assert!(
            KdfParameters::from_dictionary(&dictionary).unwrap()
                == KdfParameters::aes([7; 32], 6_000).unwrap(),
            "(AES-KDF dictionary): expected the seed and rounds it was built from"
        );
    }

    #[test]
    fn unknown_kdfs_versions_and_bad_parameters_are_named() {
        let unknown = dictionary(&[("$UUID", Variant::Bytes(vec![0xAB; 16]))]);
        assert_eq!(
            KdfParameters::from_dictionary(&unknown).err().unwrap().to_string(),
            "(KDF): expected AES-KDF, Argon2d or Argon2id | received: KDF abababababababababababababababab"
        );
        let base = |version: u32, salt: usize, p: u32, i: u64| {
            dictionary(&[
                ("$UUID", Variant::Bytes(UUID_ARGON2ID.to_vec())),
                ("V", Variant::U32(version)),
                ("S", Variant::Bytes(vec![1; salt])),
                ("P", Variant::U32(p)),
                ("I", Variant::U64(i)),
                ("M", Variant::U64(1 << 20)),
            ])
        };
        assert_eq!(
            KdfParameters::from_dictionary(&base(0x11, 32, 1, 1)).err().unwrap().to_string(),
            "(Argon2 version): expected 0x10 or 0x13 | received: 0x11"
        );
        assert_eq!(
            KdfParameters::from_dictionary(&base(0x13, 4, 1, 1)).err().unwrap().to_string(),
            "(Argon2 salt): expected at least 8 bytes | received: 4 bytes"
        );
        assert!(KdfParameters::from_dictionary(&base(0x13, 32, 0, 1)).is_err());
        assert!(KdfParameters::from_dictionary(&base(0x13, 32, 1, 0)).is_err());
        assert_eq!(
            KdfParameters::aes([0; 32], 0).err().unwrap().to_string(),
            "(AES-KDF rounds): expected at least 1 | received: 0"
        );
        let short_seed = dictionary(&[
            ("$UUID", Variant::Bytes(UUID_AES_KDF_KDBX4.to_vec())),
            ("R", Variant::U64(1)),
            ("S", Variant::Bytes(vec![0; 16])),
        ]);
        assert_eq!(
            KdfParameters::from_dictionary(&short_seed).err().unwrap().to_string(),
            "(AES-KDF seed): expected 32 bytes | received: 16 bytes"
        );
        let long_data = dictionary(&[
            ("$UUID", Variant::Bytes(UUID_ARGON2ID.to_vec())),
            ("V", Variant::U32(0x13)),
            ("S", Variant::Bytes(vec![1; 32])),
            ("P", Variant::U32(1)),
            ("I", Variant::U64(1)),
            ("M", Variant::U64(1 << 20)),
            ("A", Variant::Bytes(vec![0; 33])),
        ]);
        assert!(matches!(
            KdfParameters::from_dictionary(&long_data),
            Err(KdbxError::Unsupported { what: "Argon2 associated data", .. })
        ));
    }

    #[test]
    fn limits_name_the_parameter_the_cap_and_the_value() {
        let limits = TransformLimits {
            max_aes_rounds: 100,
            max_argon2_memory_bytes: 1 << 20,
            max_argon2_iterations: 3,
            max_argon2_parallelism: 2,
        };
        assert!(KdfParameters::aes([0; 32], 100).unwrap().check_limits(&limits).is_ok());
        assert_eq!(
            KdfParameters::aes([0; 32], 101)
                .unwrap()
                .check_limits(&limits)
                .unwrap_err()
                .to_string(),
            "(AES-KDF rounds): expected at most 100 | received: 101"
        );
        assert!(argon2_parameters(1 << 20, 3, 2).check_limits(&limits).is_ok());
        assert_eq!(
            argon2_parameters((1 << 20) + 1, 3, 2).check_limits(&limits).unwrap_err().to_string(),
            "(Argon2 memory bytes): expected at most 1048576 | received: 1048577"
        );
        assert_eq!(
            argon2_parameters(1 << 20, 4, 2).check_limits(&limits).unwrap_err().to_string(),
            "(Argon2 iterations): expected at most 3 | received: 4"
        );
        assert_eq!(
            argon2_parameters(1 << 20, 3, 3).check_limits(&limits).unwrap_err().to_string(),
            "(Argon2 parallelism): expected at most 2 | received: 3"
        );
    }

    #[test]
    fn a_caller_cannot_raise_the_ceiling_past_the_hard_limits() {
        let everything = TransformLimits {
            max_aes_rounds: u64::MAX,
            max_argon2_memory_bytes: u64::MAX,
            max_argon2_iterations: u64::MAX,
            max_argon2_parallelism: u32::MAX,
        };
        assert_eq!(everything.clamped(), TransformLimits::HARD);
        assert!(matches!(
            KdfParameters::aes([0; 32], u64::MAX).unwrap().check_limits(&everything),
            Err(KdbxError::LimitExceeded { what: "AES-KDF rounds", .. })
        ));
        assert!(matches!(
            argon2_parameters(8 << 30, 1, 1).check_limits(&everything),
            Err(KdbxError::LimitExceeded { what: "Argon2 memory bytes", .. })
        ));
        assert!(TransformLimits::default().max_aes_rounds <= TransformLimits::HARD.max_aes_rounds);
    }

    #[test]
    fn identity_bytes_differ_for_every_parameter_including_seed_and_secret() {
        let base = argon2_parameters(1 << 20, 2, 1);
        let mut other_salt = base.clone();
        if let KdfParameters::Argon2 { salt, .. } = &mut other_salt {
            salt[0] ^= 1;
        }
        let mut other_secret = base.clone();
        if let KdfParameters::Argon2 { secret, .. } = &mut other_secret {
            *secret = Zeroizing::new(vec![1]);
        }
        let identities = [
            base.identity_bytes(),
            other_salt.identity_bytes(),
            other_secret.identity_bytes(),
            argon2_parameters(1 << 21, 2, 1).identity_bytes(),
            argon2_parameters(1 << 20, 3, 1).identity_bytes(),
            argon2_parameters(1 << 20, 2, 2).identity_bytes(),
            KdfParameters::aes([0; 32], 2).unwrap().identity_bytes(),
            KdfParameters::aes([1; 32], 2).unwrap().identity_bytes(),
        ];
        for (i, left) in identities.iter().enumerate() {
            for right in &identities[i + 1..] {
                assert_ne!(left, right);
            }
        }
        assert_eq!(base.identity_bytes(), base.clone().identity_bytes());
    }

    #[test]
    fn the_transform_refuses_an_over_limit_file_before_any_derivation() {
        let header =
            crate::header::Header::for_tests(KdfParameters::aes([0; 32], u64::MAX).unwrap());
        let engine = CountingEngine { calls: Cell::new(0) };
        let key = CompositeKey::copied_from_digest(&[1; 32]);
        let error =
            header.transform_with(&key, &TransformLimits::default(), &engine).err().unwrap();
        assert!(
            matches!(error, KdbxError::LimitExceeded { what: "AES-KDF rounds", .. }),
            "{error}"
        );
        assert_eq!(engine.calls.get(), 0, "no derivation may run above the ceiling");

        let within = crate::header::Header::for_tests(KdfParameters::aes([0; 32], 10).unwrap());
        let transformed =
            within.transform_with(&key, &TransformLimits::default(), &engine).unwrap();
        assert_eq!(engine.calls.get(), 1);
        assert_eq!(transformed.as_bytes(), &[0x5a; 32]);
    }

    #[test]
    fn the_public_transform_is_the_real_derivation() {
        let header = crate::header::Header::for_tests(KdfParameters::aes([7; 32], 50).unwrap());
        let key = CompositeKey::copied_from_digest(&[2; 32]);
        let transformed = header.transform(&key, &TransformLimits::default()).unwrap();
        assert_eq!(transformed.as_bytes(), &*aes_kdf(&[7; 32], 50, &[2; 32]).unwrap());
    }
}
