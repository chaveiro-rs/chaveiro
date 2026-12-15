// SPDX-License-Identifier: GPL-3.0-or-later

//! A KDBX writer and fixture builders for tests.
//!
//! The crate writes databases with [`crate::Editor::save`], but only from a document it read
//! and with fresh random seeds. This module exists so tests, here and in the crates that read
//! vaults, can build files the editor never would: any document text (elements of other
//! clients, `Meta/Binaries` in a KDBX 4 file, attachments stored inside an entry, a wrong
//! header hash), small blocks, fixed seeds, and damaged files. The XML is supplied by the
//! test or built from [`TestGroup`] and [`TestEntry`]. A test checks that, given the seeds
//! and document of a real save, both writers produce the editor's bytes exactly. It is
//! compiled for this crate's tests and behind the `test-support` feature, and it may panic
//! on invalid input: it is not production code.
//!
//! Everything is deterministic: seeds and IVs are fields the test sets, never drawn from a
//! random source.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs,
    unreachable_pub
)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

use crate::blocks::{write_hashed_blocks, write_hmac_blocks};
use crate::crypto::{
    DerivedKeys, InnerStream, InnerStreamKind, block_hmac_key, encrypt_outer, hmac_sha256,
};
use crate::gzip::gzip_compress;
use crate::header::{Cipher, Compression, Header};
use crate::kdf::{Argon2Variant, TransformLimits};
use crate::key::CompositeKey;
use crate::variant::{Variant, encode};

const CIPHER_AES256: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const CIPHER_TWOFISH: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];
const KDF_AES_KDBX3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const KDF_ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

/// `data` as the gzip member a save puts in a file before it encrypts it, for a test that
/// learns what the compressed stream of a payload looks like.
#[must_use]
pub fn gzip_member(data: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    gzip_compress(data)
}

/// The outer cipher id bytes of `cipher`.
#[must_use]
pub fn cipher_uuid(cipher: Cipher) -> [u8; 16] {
    match cipher {
        Cipher::Aes256Cbc => CIPHER_AES256,
        Cipher::ChaCha20 => CIPHER_CHACHA20,
        Cipher::Twofish256Cbc => CIPHER_TWOFISH,
    }
}

/// Which stream cipher hides protected values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerStreamChoice {
    Salsa20,
    ChaCha20,
}

impl InnerStreamChoice {
    fn kind(self) -> InnerStreamKind {
        match self {
            Self::Salsa20 => InnerStreamKind::Salsa20,
            Self::ChaCha20 => InnerStreamKind::ChaCha20,
        }
    }
}

/// The raw fields of an outer header, for tests that damage or omit one.
#[derive(Debug, Clone)]
pub struct HeaderFields {
    pub major: u16,
    pub minor: u16,
    pub cipher_id: Vec<u8>,
    pub compression: u32,
    pub master_seed: Vec<u8>,
    pub encryption_iv: Vec<u8>,
    /// The AES-KDF seed (KDBX 3 `TransformSeed`, or `S` in the KDBX 4 dictionary).
    pub kdf_seed: Vec<u8>,
    pub rounds: u64,
    /// Replaces the KDBX 4 KDF dictionary bytes when set.
    pub kdf_dictionary: Option<Vec<u8>>,
    pub stream_start_bytes: Vec<u8>,
    pub protected_stream_key: Vec<u8>,
    pub inner_stream_id: u32,
    /// Field ids left out of the header.
    pub omit: Vec<u8>,
    /// Further fields, written before the end marker.
    pub extra: Vec<(u8, Vec<u8>)>,
}

impl HeaderFields {
    /// A KDBX 4.0 header with AES-256, gzip and AES-KDF at `rounds`.
    #[must_use]
    pub fn kdbx4_aes_kdf(rounds: u64) -> Self {
        Self {
            major: 4,
            minor: 0,
            cipher_id: CIPHER_AES256.to_vec(),
            compression: 1,
            master_seed: vec![0x01; 32],
            encryption_iv: vec![0x02; 16],
            kdf_seed: vec![0x03; 32],
            rounds,
            kdf_dictionary: None,
            stream_start_bytes: vec![0x33; 32],
            protected_stream_key: vec![0x44; 32],
            inner_stream_id: 2,
            omit: Vec::new(),
            extra: Vec::new(),
        }
    }

    /// A KDBX 3.1 header with AES-256, gzip, AES-KDF at `rounds` and a Salsa20 inner stream.
    #[must_use]
    pub fn kdbx3(rounds: u64) -> Self {
        Self { major: 3, minor: 1, ..Self::kdbx4_aes_kdf(rounds) }
    }

    /// The header bytes: signature, version, fields and the end marker.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let v4 = self.major == 4;
        let mut fields: Vec<(u8, Vec<u8>)> = vec![
            (2, self.cipher_id.clone()),
            (3, self.compression.to_le_bytes().to_vec()),
            (4, self.master_seed.clone()),
        ];
        if v4 {
            fields.push((7, self.encryption_iv.clone()));
            let dictionary = self.kdf_dictionary.clone().unwrap_or_else(|| {
                encode(&[
                    ("$UUID", Variant::Bytes(KDF_AES_KDBX3.to_vec())),
                    ("R", Variant::U64(self.rounds)),
                    ("S", Variant::Bytes(self.kdf_seed.clone())),
                ])
            });
            fields.push((11, dictionary));
        } else {
            fields.push((5, self.kdf_seed.clone()));
            fields.push((6, self.rounds.to_le_bytes().to_vec()));
            fields.push((7, self.encryption_iv.clone()));
            fields.push((8, self.protected_stream_key.clone()));
            fields.push((9, self.stream_start_bytes.clone()));
            fields.push((10, self.inner_stream_id.to_le_bytes().to_vec()));
        }
        fields.retain(|(id, _)| !self.omit.contains(id));
        fields.extend(self.extra.iter().cloned());
        fields.push((0, b"\r\n\r\n".to_vec()));

        let mut out = Vec::new();
        out.extend(0x9AA2_D903u32.to_le_bytes());
        out.extend(0xB54B_FB67u32.to_le_bytes());
        out.extend(self.minor.to_le_bytes());
        out.extend(self.major.to_le_bytes());
        for (id, data) in fields {
            out.push(id);
            if v4 {
                out.extend((data.len() as u32).to_le_bytes());
            } else {
                out.extend((data.len() as u16).to_le_bytes());
            }
            out.extend(data);
        }
        out
    }
}

/// Encrypts protected values with the same keystream the reader decrypts with. Values must
/// be protected in document order, history entries included.
pub struct Protector {
    stream: InnerStream,
}

impl Protector {
    pub(crate) fn new(kind: InnerStreamKind, key: &[u8]) -> Self {
        Self { stream: InnerStream::new(kind, key).expect("inner stream key") }
    }

    /// A protector for `choice` and `key`, which starts at the beginning of the keystream.
    #[must_use]
    pub fn for_choice(choice: InnerStreamChoice, key: &[u8]) -> Self {
        Self::new(choice.kind(), key)
    }

    /// The base64 text of `plain` XORed with the next keystream bytes.
    pub fn protect(&mut self, plain: &[u8]) -> String {
        let mut bytes = plain.to_vec();
        self.stream.apply(&mut bytes).expect("keystream");
        STANDARD.encode(bytes)
    }
}

/// The KDF a writer uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterKdf {
    Aes {
        rounds: u64,
    },
    Argon2 {
        variant: Argon2Variant,
        version: u32,
        memory_bytes: u64,
        iterations: u64,
        parallelism: u32,
    },
}

/// Builds KDBX 4 files.
#[derive(Debug, Clone)]
pub struct Kdbx4Writer {
    pub cipher: Cipher,
    pub compression: Compression,
    pub kdf: WriterKdf,
    pub master_seed: [u8; 32],
    pub kdf_seed: Vec<u8>,
    pub encryption_iv: Vec<u8>,
    pub inner_stream: InnerStreamChoice,
    pub inner_stream_key: Vec<u8>,
    /// The attachment pool of the inner header, referenced by index.
    pub binaries: Vec<Vec<u8>>,
    pub block_size: usize,
    /// The minor version: 0 for KDBX 4.0, 1 for 4.1.
    pub minor: u16,
    /// Header fields the reader does not know (a comment, public custom data), written
    /// before the end marker.
    pub extra_fields: Vec<(u8, Vec<u8>)>,
}

impl Default for Kdbx4Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Kdbx4Writer {
    /// AES-256, gzip, AES-KDF with 2 rounds, ChaCha20 inner stream, 1 KiB blocks.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cipher: Cipher::Aes256Cbc,
            compression: Compression::Gzip,
            kdf: WriterKdf::Aes { rounds: 2 },
            master_seed: [0x11; 32],
            kdf_seed: vec![0x22; 32],
            encryption_iv: vec![0x33; 16],
            inner_stream: InnerStreamChoice::ChaCha20,
            inner_stream_key: (0..64u8).map(|n| n ^ 0x5c).collect(),
            binaries: Vec::new(),
            block_size: 1024,
            minor: 0,
            extra_fields: Vec::new(),
        }
    }

    /// Sets the cipher and an IV of the length it needs.
    #[must_use]
    pub fn with_cipher(mut self, cipher: Cipher) -> Self {
        self.cipher = cipher;
        self.encryption_iv = vec![0x33; cipher_iv_length(cipher)];
        self
    }

    /// The outer header bytes.
    #[must_use]
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut fields = HeaderFields::kdbx4_aes_kdf(0);
        fields.minor = self.minor;
        fields.extra = self.extra_fields.clone();
        fields.cipher_id = cipher_uuid(self.cipher).to_vec();
        fields.compression = u32::from(self.compression == Compression::Gzip);
        fields.master_seed = self.master_seed.to_vec();
        fields.encryption_iv = self.encryption_iv.clone();
        fields.kdf_dictionary = Some(match self.kdf {
            WriterKdf::Aes { rounds } => encode(&[
                ("$UUID", Variant::Bytes(KDF_AES_KDBX3.to_vec())),
                ("R", Variant::U64(rounds)),
                ("S", Variant::Bytes(self.kdf_seed.clone())),
            ]),
            WriterKdf::Argon2 { variant, version, memory_bytes, iterations, parallelism } => {
                encode(&[
                    (
                        "$UUID",
                        Variant::Bytes(
                            match variant {
                                Argon2Variant::D => KDF_ARGON2D,
                                Argon2Variant::Id => KDF_ARGON2ID,
                            }
                            .to_vec(),
                        ),
                    ),
                    ("V", Variant::U32(version)),
                    ("S", Variant::Bytes(self.kdf_seed.clone())),
                    ("P", Variant::U32(parallelism)),
                    ("I", Variant::U64(iterations)),
                    ("M", Variant::U64(memory_bytes)),
                ])
            }
        });
        fields.encode()
    }

    /// A [`Protector`] at the start of this writer's inner keystream.
    #[must_use]
    pub fn protector(&self) -> Protector {
        Protector::for_choice(self.inner_stream, &self.inner_stream_key)
    }

    /// The file for `xml` under `key`.
    #[must_use]
    pub fn write(&self, key: &CompositeKey, xml: &str) -> Vec<u8> {
        let header_bytes = self.header_bytes();
        let header = Header::parse(&header_bytes).expect("the writer builds a parseable header");
        let transformed = header.transform(key, &TransformLimits::HARD).expect("the KDF runs");
        let keys = DerivedKeys::new(&self.master_seed, &transformed);

        let mut payload = Vec::new();
        payload.push(1);
        payload.extend(4u32.to_le_bytes());
        payload.extend(self.inner_stream.kind().id().to_le_bytes());
        payload.push(2);
        payload.extend((self.inner_stream_key.len() as u32).to_le_bytes());
        payload.extend(&self.inner_stream_key);
        for binary in &self.binaries {
            payload.push(3);
            payload.extend((binary.len() as u32 + 1).to_le_bytes());
            payload.push(1);
            payload.extend(binary);
        }
        payload.push(0);
        payload.extend(0u32.to_le_bytes());
        payload.extend(xml.as_bytes());

        let payload = match self.compression {
            Compression::None => payload,
            Compression::Gzip => gzip_compress(&payload).to_vec(),
        };
        let encrypted =
            encrypt_outer(self.cipher, &keys.cipher_key, &self.encryption_iv, &payload).unwrap();

        let hmac_key = block_hmac_key(&keys.hmac_base, u64::MAX);
        let mut file = header_bytes.clone();
        file.extend(Sha256::digest(&header_bytes));
        file.extend(hmac_sha256(hmac_key.as_slice(), &[&header_bytes]));
        file.extend(write_hmac_blocks(&encrypted, &keys.hmac_base, self.block_size));
        file
    }
}

fn cipher_iv_length(cipher: Cipher) -> usize {
    cipher.iv_length()
}

/// Builds KDBX 3.1 files: AES-KDF, hashed blocks, start bytes and the header hash in the XML.
#[derive(Debug, Clone)]
pub struct Kdbx3Writer {
    pub cipher: Cipher,
    pub compression: Compression,
    pub rounds: u64,
    pub master_seed: [u8; 32],
    pub transform_seed: [u8; 32],
    pub encryption_iv: Vec<u8>,
    pub stream_start_bytes: [u8; 32],
    pub inner_stream: InnerStreamChoice,
    pub protected_stream_key: Vec<u8>,
    pub block_size: usize,
}

impl Default for Kdbx3Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Kdbx3Writer {
    /// AES-256, gzip, AES-KDF with 2 rounds, Salsa20 inner stream, 1 KiB blocks.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cipher: Cipher::Aes256Cbc,
            compression: Compression::Gzip,
            rounds: 2,
            master_seed: [0x11; 32],
            transform_seed: [0x22; 32],
            encryption_iv: vec![0x33; 16],
            stream_start_bytes: [0x44; 32],
            inner_stream: InnerStreamChoice::Salsa20,
            protected_stream_key: vec![0x55; 32],
            block_size: 1024,
        }
    }

    /// The outer header bytes.
    #[must_use]
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut fields = HeaderFields::kdbx3(self.rounds);
        fields.cipher_id = cipher_uuid(self.cipher).to_vec();
        fields.compression = u32::from(self.compression == Compression::Gzip);
        fields.master_seed = self.master_seed.to_vec();
        fields.kdf_seed = self.transform_seed.to_vec();
        fields.encryption_iv = self.encryption_iv.clone();
        fields.stream_start_bytes = self.stream_start_bytes.to_vec();
        fields.protected_stream_key = self.protected_stream_key.clone();
        fields.inner_stream_id = self.inner_stream.kind().id();
        fields.encode()
    }

    /// A [`Protector`] at the start of this writer's inner keystream.
    #[must_use]
    pub fn protector(&self) -> Protector {
        Protector::for_choice(self.inner_stream, &self.protected_stream_key)
    }

    /// The file for `xml` under `key`. The text `{HEADER_HASH}` in `xml` is replaced by the
    /// base64 of the header's SHA-256, as KeePass writes it in `Meta`.
    #[must_use]
    pub fn write(&self, key: &CompositeKey, xml: &str) -> Vec<u8> {
        let header_bytes = self.header_bytes();
        let header = Header::parse(&header_bytes).expect("the writer builds a parseable header");
        let transformed = header.transform(key, &TransformLimits::HARD).expect("the KDF runs");
        let keys = DerivedKeys::new(&self.master_seed, &transformed);

        let xml = xml.replace("{HEADER_HASH}", &STANDARD.encode(Sha256::digest(&header_bytes)));
        let payload = match self.compression {
            Compression::None => xml.into_bytes(),
            Compression::Gzip => gzip_compress(xml.as_bytes()).to_vec(),
        };
        let mut stream = self.stream_start_bytes.to_vec();
        stream.extend_from_slice(&write_hashed_blocks(&payload, self.block_size));
        let encrypted =
            encrypt_outer(self.cipher, &keys.cipher_key, &self.encryption_iv, &stream).unwrap();
        let mut file = header_bytes;
        file.extend(encrypted);
        file
    }
}

/// One string field of a [`TestEntry`].
#[derive(Debug, Clone)]
pub struct TestField {
    pub key: String,
    pub value: String,
    pub protected: bool,
}

/// An entry to serialise.
#[derive(Debug, Clone, Default)]
pub struct TestEntry {
    pub uuid: [u8; 16],
    pub fields: Vec<TestField>,
    pub tags: String,
    /// Attachments as `(name, pool index)`.
    pub attachments: Vec<(String, usize)>,
    pub history: Vec<TestEntry>,
}

impl TestEntry {
    /// An entry with a title, user name and protected password.
    #[must_use]
    pub fn login(uuid_byte: u8, title: &str, user: &str, password: &str) -> Self {
        Self {
            uuid: [uuid_byte; 16],
            fields: vec![
                TestField { key: "Title".into(), value: title.into(), protected: false },
                TestField { key: "UserName".into(), value: user.into(), protected: false },
                TestField { key: "Password".into(), value: password.into(), protected: true },
            ],
            ..Self::default()
        }
    }

    fn xml(&self, protector: &mut Protector, out: &mut String) {
        out.push_str(&format!("<Entry><UUID>{}</UUID>", STANDARD.encode(self.uuid)));
        for field in &self.fields {
            if field.protected {
                let value = protector.protect(field.value.as_bytes());
                out.push_str(&format!(
                    "<String><Key>{}</Key><Value Protected=\"True\">{value}</Value></String>",
                    escape(&field.key)
                ));
            } else {
                out.push_str(&format!(
                    "<String><Key>{}</Key><Value>{}</Value></String>",
                    escape(&field.key),
                    escape(&field.value)
                ));
            }
        }
        for (name, index) in &self.attachments {
            out.push_str(&format!(
                "<Binary><Key>{}</Key><Value Ref=\"{index}\"/></Binary>",
                escape(name)
            ));
        }
        if !self.tags.is_empty() {
            out.push_str(&format!("<Tags>{}</Tags>", escape(&self.tags)));
        }
        if !self.history.is_empty() {
            out.push_str("<History>");
            for old in &self.history {
                old.xml(protector, out);
            }
            out.push_str("</History>");
        }
        out.push_str("</Entry>");
    }
}

/// A group to serialise.
#[derive(Debug, Clone, Default)]
pub struct TestGroup {
    pub uuid: [u8; 16],
    pub name: String,
    pub entries: Vec<TestEntry>,
    pub groups: Vec<TestGroup>,
}

impl TestGroup {
    fn xml(&self, protector: &mut Protector, out: &mut String) {
        out.push_str(&format!(
            "<Group><UUID>{}</UUID><Name>{}</Name>",
            STANDARD.encode(self.uuid),
            escape(&self.name)
        ));
        for entry in &self.entries {
            entry.xml(protector, out);
        }
        for group in &self.groups {
            group.xml(protector, out);
        }
        out.push_str("</Group>");
    }
}

/// The document for a database called `name` whose recycle bin is `recycle_bin`, with the
/// groups and entries of `root` serialised in order and protected values encrypted with
/// `protector`.
#[must_use]
pub fn database_xml(
    name: &str,
    recycle_bin: Option<[u8; 16]>,
    root: &TestGroup,
    protector: &mut Protector,
) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile><Meta>",
    );
    out.push_str(&format!(
        "<Generator>chaveiro-kdbx test support</Generator><DatabaseName>{}</DatabaseName>",
        escape(name)
    ));
    out.push_str(&format!("<RecycleBinEnabled>{}</RecycleBinEnabled>", recycle_bin.is_some()));
    out.push_str(&format!(
        "<RecycleBinUUID>{}</RecycleBinUUID></Meta><Root>",
        STANDARD.encode(recycle_bin.unwrap_or([0; 16]))
    ));
    root.xml(protector, &mut out);
    out.push_str("</Root></KeePassFile>");
    out
}

/// Adds the KDBX 3 `Meta/HeaderHash` placeholder that [`Kdbx3Writer::write`] fills in.
#[must_use]
pub fn with_header_hash(xml: &str) -> String {
    xml.replacen("<Meta>", "<Meta><HeaderHash>{HEADER_HASH}</HeaderHash>", 1)
}

/// Escapes the five XML special characters.
#[must_use]
pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A seeded generator for mutation tests: SplitMix64, which is small, fast and has no
/// dependency. Not for cryptography.
#[derive(Debug, Clone)]
pub struct TestRng {
    state: u64,
}

impl TestRng {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value below `bound` (`bound` must be non-zero).
    pub fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % bound as u64).expect("fits")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rng_is_deterministic_and_spreads() {
        let mut a = TestRng::new(7);
        let mut b = TestRng::new(7);
        let first: Vec<u64> = (0..4).map(|_| a.next_u64()).collect();
        assert_eq!(first, (0..4).map(|_| b.next_u64()).collect::<Vec<_>>());
        assert_ne!(TestRng::new(8).next_u64(), first[0]);
        let mut rng = TestRng::new(1);
        assert!((0..100).all(|_| rng.below(10) < 10));
    }

    #[test]
    fn escape_covers_the_markup_characters() {
        assert_eq!(escape("a<b>&\"c"), "a&lt;b&gt;&amp;&quot;c");
    }

    #[test]
    fn header_fields_encode_each_version_with_its_own_length_width() {
        let v4 = HeaderFields::kdbx4_aes_kdf(1).encode();
        assert_eq!(&v4[..12], &[3, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0, 0, 4, 0]);
        let v3 = HeaderFields::kdbx3(1).encode();
        assert_eq!(&v3[10..12], &[3, 0]);
        // The first field of a KDBX 3 header: id 2, a u16 length of 16.
        assert_eq!(&v3[12..15], &[2, 16, 0]);
    }

    #[test]
    fn writers_produce_files_the_reader_parses() {
        let key = CompositeKey::new(Some("pw"), None).unwrap();
        let root = TestGroup { name: "Root".into(), ..TestGroup::default() };
        let mut protector = Kdbx4Writer::new().protector();
        let xml = database_xml("db", None, &root, &mut protector);
        let file = Kdbx4Writer::new().write(&key, &xml);
        assert_eq!(Header::parse(&file).unwrap().version().major, 4);
        let file3 = Kdbx3Writer::new().write(&key, &xml);
        assert_eq!(Header::parse(&file3).unwrap().version().major, 3);
    }
}
