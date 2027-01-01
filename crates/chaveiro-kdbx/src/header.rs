// SPDX-License-Identifier: GPL-3.0-or-later

//! The outer header: format version, ciphers and KDF parameters, parsed without deriving
//! anything.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bytes::Cursor;
use crate::error::KdbxError;
use crate::kdf::{Kdf, KdfParameters};
use crate::limits::{MAX_HEADER_BYTES, ParseLimits};
use crate::variant::VariantDictionary;

pub(crate) const SIGNATURE_1: u32 = 0x9AA2_D903;
pub(crate) const SIGNATURE_2_KDBX: u32 = 0xB54B_FB67;
const SIGNATURE_2_KDBX_PRERELEASE: u32 = 0xB54B_FB66;
const SIGNATURE_2_KDB: u32 = 0xB54B_FB65;

const CIPHER_AES256: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const CIPHER_TWOFISH: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];

pub(crate) const FIELD_END: u8 = 0;
pub(crate) const FIELD_CIPHER_ID: u8 = 2;
pub(crate) const FIELD_COMPRESSION: u8 = 3;
pub(crate) const FIELD_MASTER_SEED: u8 = 4;
pub(crate) const FIELD_TRANSFORM_SEED: u8 = 5;
pub(crate) const FIELD_TRANSFORM_ROUNDS: u8 = 6;
pub(crate) const FIELD_ENCRYPTION_IV: u8 = 7;
pub(crate) const FIELD_PROTECTED_STREAM_KEY: u8 = 8;
pub(crate) const FIELD_STREAM_START_BYTES: u8 = 9;
pub(crate) const FIELD_INNER_STREAM_ID: u8 = 10;
pub(crate) const FIELD_KDF_PARAMETERS: u8 = 11;

/// Domain separator of [`Header::kdf_digest`].
const KDF_DIGEST_LABEL: &[u8] = b"chaveiro-kdbx kdf digest v1";

/// The format version of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// 3 or 4.
    pub major: u16,
    /// 0 or 1 for the versions that exist.
    pub minor: u16,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The outer cipher of a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cipher {
    /// AES-256 in CBC mode with PKCS#7 padding.
    Aes256Cbc,
    /// ChaCha20 (RFC 8439, 12-byte nonce).
    ChaCha20,
    /// Twofish-256 in CBC mode with PKCS#7 padding.
    Twofish256Cbc,
}

impl Cipher {
    /// Length of the IV or nonce the header must carry.
    pub(crate) fn iv_length(self) -> usize {
        match self {
            Self::Aes256Cbc | Self::Twofish256Cbc => 16,
            Self::ChaCha20 => 12,
        }
    }

    /// The cipher id the header field 2 holds.
    pub(crate) fn id_bytes(self) -> [u8; 16] {
        match self {
            Self::Aes256Cbc => CIPHER_AES256,
            Self::ChaCha20 => CIPHER_CHACHA20,
            Self::Twofish256Cbc => CIPHER_TWOFISH,
        }
    }

    /// True for the block ciphers, whose output carries PKCS#7 padding.
    pub(crate) fn is_block_mode(self) -> bool {
        !matches!(self, Self::ChaCha20)
    }
}

/// Compression of the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Compression {
    /// Stored as is.
    None,
    /// One gzip member.
    Gzip,
}

/// Fields only KDBX 3 carries.
pub(crate) struct LegacyFields {
    pub(crate) stream_start_bytes: [u8; 32],
    pub(crate) protected_stream_key: Zeroizing<Vec<u8>>,
    pub(crate) inner_stream_id: u32,
}

/// A parsed outer header. Nothing has been derived or decrypted.
///
/// `Debug` omits the seeds and stream key.
pub struct Header {
    version: Version,
    cipher: Cipher,
    compression: Compression,
    pub(crate) master_seed: [u8; 32],
    pub(crate) encryption_iv: Vec<u8>,
    kdf: KdfParameters,
    /// The KDBX 4 KDF dictionary as the file holds it, which a save keeps whole and edits
    /// only in its seed.
    pub(crate) kdf_dictionary: Option<VariantDictionary>,
    /// Header fields this crate does not read (the comment, the public custom data of
    /// plugins), in file order, which a save writes back as they are.
    pub(crate) extra_fields: Vec<(u8, Vec<u8>)>,
    pub(crate) legacy: Option<LegacyFields>,
    raw: Vec<u8>,
    header_digest: [u8; 32],
    kdf_digest: [u8; 32],
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("version", &self.version)
            .field("cipher", &self.cipher)
            .field("compression", &self.compression)
            .field("kdf", &self.kdf.public())
            .finish_non_exhaustive()
    }
}

/// The raw field values of a header, before they are checked against the version.
#[derive(Default)]
struct RawFields<'a> {
    cipher_id: Option<&'a [u8]>,
    compression: Option<&'a [u8]>,
    master_seed: Option<&'a [u8]>,
    transform_seed: Option<&'a [u8]>,
    transform_rounds: Option<&'a [u8]>,
    encryption_iv: Option<&'a [u8]>,
    protected_stream_key: Option<&'a [u8]>,
    stream_start_bytes: Option<&'a [u8]>,
    inner_stream_id: Option<&'a [u8]>,
    kdf_parameters: Option<&'a [u8]>,
}

impl Header {
    /// Parses the outer header of `bytes`: the signature, the version and the field list up
    /// to the end marker. Runs no key derivation and decrypts nothing.
    ///
    /// # Errors
    /// [`KdbxError::Unsupported`] for KDBX 1 (`.kdb`), KDBX 2 pre-releases, other major
    /// versions, unknown ciphers, KDFs or compression; [`KdbxError::Corrupt`] for a bad
    /// signature, a truncated or malformed field; [`KdbxError::LimitExceeded`] for a file or
    /// header above the caps.
    pub fn parse(bytes: &[u8]) -> Result<Self, KdbxError> {
        if bytes.len() > ParseLimits::HARD.max_file_bytes {
            return Err(KdbxError::limit(
                "file bytes",
                ParseLimits::HARD.max_file_bytes as u64,
                bytes.len().to_string(),
            ));
        }
        let mut cursor = Cursor::new(bytes);
        let signature_1 = cursor.u32("file signature")?;
        let signature_2 = cursor.u32("file signature")?;
        if signature_1 != SIGNATURE_1 {
            return Err(KdbxError::corrupt(
                "file signature",
                "9aa2d903 (a KeePass database)",
                format!("{signature_1:08x}"),
            ));
        }
        match signature_2 {
            SIGNATURE_2_KDBX => {}
            SIGNATURE_2_KDB => {
                return Err(KdbxError::unsupported(
                    "file format",
                    "KDBX 3 or 4",
                    "KDBX 1 (.kdb); export it from KeePass as KDBX",
                ));
            }
            SIGNATURE_2_KDBX_PRERELEASE => {
                return Err(KdbxError::unsupported(
                    "file format",
                    "KDBX 3 or 4",
                    "KDBX 2 pre-release; open and save it with KeePass 2.x",
                ));
            }
            other => {
                return Err(KdbxError::corrupt(
                    "file signature",
                    "b54bfb67 (KDBX)",
                    format!("{other:08x}"),
                ));
            }
        }
        let minor = cursor.u16("file version")?;
        let major = cursor.u16("file version")?;
        let version = Version { major, minor };
        if major != 3 && major != 4 {
            return Err(KdbxError::unsupported(
                "file version",
                "KDBX 3.x or 4.x",
                format!("KDBX {version}"),
            ));
        }
        let is_v4 = major == 4;

        let mut fields = RawFields::default();
        let mut extra_fields = Vec::new();
        loop {
            let id = cursor.u8("header field id")?;
            let length = if is_v4 {
                usize::try_from(cursor.u32("header field length")?).unwrap_or(usize::MAX)
            } else {
                usize::from(cursor.u16("header field length")?)
            };
            let data = cursor.take(length, "header field data")?;
            let consumed = bytes.len() - cursor.remaining();
            if consumed > MAX_HEADER_BYTES {
                return Err(KdbxError::limit(
                    "header bytes",
                    MAX_HEADER_BYTES as u64,
                    format!("at least {consumed}"),
                ));
            }
            match id {
                FIELD_END => break,
                FIELD_CIPHER_ID => fields.cipher_id = Some(data),
                FIELD_COMPRESSION => fields.compression = Some(data),
                FIELD_MASTER_SEED => fields.master_seed = Some(data),
                FIELD_TRANSFORM_SEED if !is_v4 => fields.transform_seed = Some(data),
                FIELD_TRANSFORM_ROUNDS if !is_v4 => fields.transform_rounds = Some(data),
                FIELD_ENCRYPTION_IV => fields.encryption_iv = Some(data),
                FIELD_PROTECTED_STREAM_KEY if !is_v4 => fields.protected_stream_key = Some(data),
                FIELD_STREAM_START_BYTES if !is_v4 => fields.stream_start_bytes = Some(data),
                FIELD_INNER_STREAM_ID if !is_v4 => fields.inner_stream_id = Some(data),
                FIELD_KDF_PARAMETERS if is_v4 => fields.kdf_parameters = Some(data),
                // Comment, public custom data and fields this crate does not know.
                _ => extra_fields.push((id, data.to_vec())),
            }
        }
        let header_length = bytes.len() - cursor.remaining();
        let raw = bytes.get(..header_length).unwrap_or_default().to_vec();

        let cipher = parse_cipher(required(fields.cipher_id, "cipher id")?)?;
        let compression = parse_compression(required(fields.compression, "compression flags")?)?;
        let master_seed = fixed::<32>("master seed", required(fields.master_seed, "master seed")?)?;
        let encryption_iv = required(fields.encryption_iv, "encryption IV")?;
        if encryption_iv.len() != cipher.iv_length() {
            return Err(KdbxError::corrupt(
                "encryption IV",
                format!("{} bytes for {cipher:?}", cipher.iv_length()),
                format!("{} bytes", encryption_iv.len()),
            ));
        }

        let (kdf, legacy, kdf_identity, kdf_dictionary) = if is_v4 {
            let raw_parameters = required(fields.kdf_parameters, "KDF parameters")?;
            let dictionary = VariantDictionary::parse(raw_parameters)?;
            (
                KdfParameters::from_dictionary(&dictionary)?,
                None,
                raw_parameters.to_vec(),
                Some(dictionary),
            )
        } else {
            let seed =
                fixed::<32>("transform seed", required(fields.transform_seed, "transform seed")?)?;
            let rounds_bytes = required(fields.transform_rounds, "transform rounds")?;
            let rounds = u64::from_le_bytes(fixed::<8>("transform rounds", rounds_bytes)?);
            let kdf = KdfParameters::aes(seed, rounds)?;
            let legacy = LegacyFields {
                stream_start_bytes: fixed::<32>(
                    "stream start bytes",
                    required(fields.stream_start_bytes, "stream start bytes")?,
                )?,
                protected_stream_key: Zeroizing::new(
                    required(fields.protected_stream_key, "protected stream key")?.to_vec(),
                ),
                inner_stream_id: u32::from_le_bytes(fixed::<4>(
                    "inner random stream id",
                    required(fields.inner_stream_id, "inner random stream id")?,
                )?),
            };
            // 1 for AES-KDF, which is the only one KDBX 3 has.
            let identity = [&[1], seed.as_slice(), rounds_bytes].concat();
            (kdf, Some(legacy), identity, None)
        };
        let header_digest: [u8; 32] = Sha256::digest(&raw).into();
        let kdf_digest: [u8; 32] = Sha256::new()
            .chain_update(KDF_DIGEST_LABEL)
            .chain_update([major as u8])
            .chain_update(&kdf_identity)
            .finalize()
            .into();
        Ok(Self {
            version,
            cipher,
            compression,
            master_seed,
            encryption_iv: encryption_iv.to_vec(),
            kdf,
            kdf_dictionary,
            extra_fields,
            legacy,
            raw,
            header_digest,
            kdf_digest,
        })
    }

    /// The format version.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The outer cipher.
    #[must_use]
    pub fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// The payload compression.
    #[must_use]
    pub fn compression(&self) -> Compression {
        self.compression
    }

    /// The key derivation function and its cost, for a caller to judge before
    /// [`Header::transform`] runs it.
    #[must_use]
    pub fn kdf(&self) -> Kdf {
        self.kdf.public()
    }

    /// SHA-256 of the header bytes (signature through the end marker). It changes whenever
    /// any client saves the database, so a caller can bind a sealed value to one file
    /// version with it.
    #[must_use]
    pub fn header_digest(&self) -> [u8; 32] {
        self.header_digest
    }

    /// SHA-256 over the format's major version and the KDF with its cost and its seed or
    /// salt: the KDF dictionary as a KDBX 4 file holds it, or the AES-KDF seed and rounds of
    /// a KDBX 3 file. Equal digests mean the same credentials derive the same
    /// [`crate::TransformedKey`], so a caller can bind a sealed transformed key to it.
    ///
    /// KeePass clients draw a new seed on every save, which changes this digest; see
    /// [`crate::TransformedKey`].
    #[must_use]
    pub fn kdf_digest(&self) -> [u8; 32] {
        self.kdf_digest
    }

    /// Length of the header in bytes: where the SHA-256, HMAC and payload start.
    #[must_use]
    pub fn len(&self) -> usize {
        self.raw.len()
    }

    /// Always false: a parsed header has at least its signature.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    pub(crate) fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub(crate) fn kdf_parameters(&self) -> &KdfParameters {
        &self.kdf
    }

    pub(crate) fn is_v4(&self) -> bool {
        self.version.major == 4
    }

    /// A header around `kdf` for tests of the transform.
    #[cfg(test)]
    pub(crate) fn for_tests(kdf: KdfParameters) -> Self {
        Self {
            version: Version { major: 4, minor: 0 },
            cipher: Cipher::Aes256Cbc,
            compression: Compression::None,
            master_seed: [0; 32],
            encryption_iv: vec![0; 16],
            kdf,
            kdf_dictionary: None,
            extra_fields: Vec::new(),
            legacy: None,
            raw: vec![0],
            header_digest: [0; 32],
            kdf_digest: [0; 32],
        }
    }
}

fn required<'a>(field: Option<&'a [u8]>, name: &'static str) -> Result<&'a [u8], KdbxError> {
    field.ok_or_else(|| KdbxError::corrupt("header", format!("a {name} field"), "none"))
}

fn fixed<const N: usize>(name: &'static str, data: &[u8]) -> Result<[u8; N], KdbxError> {
    <[u8; N]>::try_from(data).map_err(|_| {
        KdbxError::corrupt(
            "header field",
            format!("{name} of {N} bytes"),
            format!("{} bytes", data.len()),
        )
    })
}

fn parse_cipher(id: &[u8]) -> Result<Cipher, KdbxError> {
    if id == CIPHER_AES256 {
        Ok(Cipher::Aes256Cbc)
    } else if id == CIPHER_CHACHA20 {
        Ok(Cipher::ChaCha20)
    } else if id == CIPHER_TWOFISH {
        Ok(Cipher::Twofish256Cbc)
    } else {
        Err(KdbxError::unsupported(
            "cipher",
            "AES-256, ChaCha20 or Twofish",
            id.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        ))
    }
}

fn parse_compression(flags: &[u8]) -> Result<Compression, KdbxError> {
    match u32::from_le_bytes(fixed::<4>("compression flags", flags)?) {
        0 => Ok(Compression::None),
        1 => Ok(Compression::Gzip),
        other => {
            Err(KdbxError::unsupported("compression", "0 (none) or 1 (gzip)", other.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::HeaderFields;

    fn v4_header() -> Vec<u8> {
        HeaderFields::kdbx4_aes_kdf(10).encode()
    }

    #[test]
    fn parses_a_kdbx4_header_into_its_public_fields() {
        let bytes = v4_header();
        let header = Header::parse(&bytes).unwrap();
        assert_eq!(header.version(), Version { major: 4, minor: 0 });
        assert_eq!(header.cipher(), Cipher::Aes256Cbc);
        assert_eq!(header.compression(), Compression::Gzip);
        assert_eq!(header.kdf(), Kdf::AesKdf { rounds: 10 });
        assert_eq!(header.len(), bytes.len());
        assert!(!header.is_empty());
        assert!(header.is_v4());
        assert_eq!(header.version().to_string(), "4.0");
    }

    #[test]
    fn parses_a_kdbx3_header_with_its_legacy_fields() {
        let bytes = HeaderFields::kdbx3(7).encode();
        let header = Header::parse(&bytes).unwrap();
        assert_eq!(header.version(), Version { major: 3, minor: 1 });
        assert_eq!(header.kdf(), Kdf::AesKdf { rounds: 7 });
        assert!(!header.is_v4());
        let legacy = header.legacy.as_ref().unwrap();
        assert_eq!(legacy.inner_stream_id, 2);
        assert_eq!(legacy.stream_start_bytes, [0x33; 32]);
    }

    #[test]
    fn reads_every_cipher_and_compression_choice() {
        for (id, cipher, iv) in [
            (CIPHER_AES256, Cipher::Aes256Cbc, 16),
            (CIPHER_CHACHA20, Cipher::ChaCha20, 12),
            (CIPHER_TWOFISH, Cipher::Twofish256Cbc, 16),
        ] {
            let mut fields = HeaderFields::kdbx4_aes_kdf(1);
            fields.cipher_id = id.to_vec();
            fields.encryption_iv = vec![5; iv];
            fields.compression = 0;
            let header = Header::parse(&fields.encode()).unwrap();
            assert_eq!(header.cipher(), cipher);
            assert_eq!(header.compression(), Compression::None);
        }
    }

    #[test]
    fn the_digests_follow_the_header_bytes_and_the_kdf_parameters() {
        let first = Header::parse(&v4_header()).unwrap();
        assert_eq!(first.header_digest(), <[u8; 32]>::from(Sha256::digest(first.raw())));

        let mut reseeded = HeaderFields::kdbx4_aes_kdf(10);
        reseeded.master_seed = vec![0x99; 32];
        let second = Header::parse(&reseeded.encode()).unwrap();
        assert_ne!(
            first.header_digest(),
            second.header_digest(),
            "the master seed is in the header"
        );
        assert_eq!(first.kdf_digest(), second.kdf_digest(), "the master seed is not a KDF input");

        let mut other_seed = HeaderFields::kdbx4_aes_kdf(10);
        other_seed.kdf_seed = vec![0x77; 32];
        assert_ne!(first.kdf_digest(), Header::parse(&other_seed.encode()).unwrap().kdf_digest());
        assert_ne!(
            first.kdf_digest(),
            Header::parse(&HeaderFields::kdbx4_aes_kdf(11).encode()).unwrap().kdf_digest()
        );
    }

    /// Keys sealed for quick unlock are bound to this digest, so its bytes must not change.
    #[test]
    fn the_kdf_digest_of_a_kdbx3_file_is_over_its_seed_and_rounds() {
        let fields = HeaderFields::kdbx3(7);
        let mut input = KDF_DIGEST_LABEL.to_vec();
        input.extend([3, 1]);
        input.extend(&fields.kdf_seed);
        input.extend(7u64.to_le_bytes());
        let expected = <[u8; 32]>::from(Sha256::digest(&input));
        assert_eq!(Header::parse(&fields.encode()).unwrap().kdf_digest(), expected);
    }

    #[test]
    fn kdbx1_and_pre_release_signatures_get_a_clear_unsupported_error() {
        let mut bytes = v4_header();
        bytes[4..8].copy_from_slice(&SIGNATURE_2_KDB.to_le_bytes());
        assert_eq!(
            Header::parse(&bytes).unwrap_err().to_string(),
            "(file format): expected KDBX 3 or 4 | received: KDBX 1 (.kdb); export it from KeePass as KDBX"
        );
        bytes[4..8].copy_from_slice(&SIGNATURE_2_KDBX_PRERELEASE.to_le_bytes());
        assert!(matches!(
            Header::parse(&bytes),
            Err(KdbxError::Unsupported { what: "file format", .. })
        ));
    }

    #[test]
    fn other_signatures_and_versions_are_named() {
        let mut bytes = v4_header();
        bytes[0] = 0;
        assert_eq!(
            Header::parse(&bytes).unwrap_err().to_string(),
            "(file signature): expected 9aa2d903 (a KeePass database) | received: 9aa2d900"
        );
        let mut bytes = v4_header();
        bytes[4] = 0;
        assert!(matches!(
            Header::parse(&bytes),
            Err(KdbxError::Corrupt { what: "file signature", .. })
        ));
        let mut bytes = v4_header();
        bytes[10] = 2;
        assert_eq!(
            Header::parse(&bytes).unwrap_err().to_string(),
            "(file version): expected KDBX 3.x or 4.x | received: KDBX 2.0"
        );
        bytes[10] = 5;
        assert!(matches!(
            Header::parse(&bytes),
            Err(KdbxError::Unsupported { what: "file version", .. })
        ));
        assert!(Header::parse(b"").is_err());
        assert!(Header::parse(b"not a database").is_err());
    }

    #[test]
    fn a_missing_required_field_is_named() {
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.omit = vec![FIELD_MASTER_SEED];
        assert_eq!(
            Header::parse(&fields.encode()).unwrap_err().to_string(),
            "(header): expected a master seed field | received: none"
        );
        let mut fields = HeaderFields::kdbx3(1);
        fields.omit = vec![FIELD_STREAM_START_BYTES];
        assert_eq!(
            Header::parse(&fields.encode()).unwrap_err().to_string(),
            "(header): expected a stream start bytes field | received: none"
        );
    }

    #[test]
    fn unknown_ciphers_compression_and_bad_lengths_are_refused_by_name() {
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.cipher_id = vec![0xEE; 16];
        assert_eq!(
            Header::parse(&fields.encode()).unwrap_err().to_string(),
            "(cipher): expected AES-256, ChaCha20 or Twofish | received: eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        );
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.compression = 2;
        assert_eq!(
            Header::parse(&fields.encode()).unwrap_err().to_string(),
            "(compression): expected 0 (none) or 1 (gzip) | received: 2"
        );
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.master_seed = vec![0; 31];
        assert_eq!(
            Header::parse(&fields.encode()).unwrap_err().to_string(),
            "(header field): expected master seed of 32 bytes | received: 31 bytes"
        );
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.encryption_iv = vec![0; 12];
        assert_eq!(
            Header::parse(&fields.encode()).unwrap_err().to_string(),
            "(encryption IV): expected 16 bytes for Aes256Cbc | received: 12 bytes"
        );
    }

    #[test]
    fn unknown_fields_and_legacy_fields_in_a_v4_header_are_skipped() {
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.extra = vec![
            (1, b"a comment".to_vec()),
            (200, vec![1, 2, 3]),
            (FIELD_TRANSFORM_SEED, vec![0; 3]),
        ];
        assert!(Header::parse(&fields.encode()).is_ok());
    }

    #[test]
    fn a_kdbx_3_header_keeps_the_fields_it_does_not_read_for_a_save() {
        let mut fields = HeaderFields::kdbx3(1);
        fields.extra = vec![(1, b"a comment".to_vec()), (200, vec![1, 2, 3])];
        let header = Header::parse(&fields.encode()).unwrap();
        assert_eq!(
            header.extra_fields, fields.extra,
            "(KDBX 3 fields this crate does not read): expected them kept in file order"
        );
    }

    #[test]
    fn a_header_that_never_ends_or_is_cut_short_is_corrupt() {
        let bytes = v4_header();
        for length in 0..bytes.len() {
            let error = Header::parse(&bytes[..length]).unwrap_err();
            assert!(matches!(error, KdbxError::Corrupt { .. }), "cut at {length}: {error}");
        }
    }

    #[test]
    fn a_header_above_the_cap_is_refused_before_it_is_read_whole() {
        let mut fields = HeaderFields::kdbx4_aes_kdf(1);
        fields.extra = vec![(1, vec![0u8; MAX_HEADER_BYTES])];
        assert!(matches!(
            Header::parse(&fields.encode()),
            Err(KdbxError::LimitExceeded { what: "header bytes", .. })
        ));
        // A field that claims more bytes than the file holds is a truncation, not an allocation.
        let mut bytes = v4_header();
        bytes.truncate(12);
        bytes.extend([1, 0xff, 0xff, 0xff, 0x7f]);
        assert!(matches!(
            Header::parse(&bytes),
            Err(KdbxError::Corrupt { what: "header field data", .. })
        ));
    }

    #[test]
    fn debug_shows_the_algorithms_and_no_seeds() {
        let header = Header::parse(&v4_header()).unwrap();
        let shown = format!("{header:?}");
        assert!(shown.contains("AesKdf { rounds: 10 }"), "{shown}");
        assert!(!shown.contains("seed"), "{shown}");
    }
}
