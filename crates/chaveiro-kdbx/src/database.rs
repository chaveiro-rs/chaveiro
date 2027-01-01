// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening a database: authenticate, decrypt, decompress and read.

use zeroize::Zeroizing;

use crate::blocks::{read_hashed_blocks, read_hmac_blocks};
use crate::bytes::Cursor;
use crate::crypto::{
    DerivedKeys, InnerStream, InnerStreamKind, block_hmac_key, decrypt_outer, hmac_sha256_verify,
    strip_padding,
};
use crate::document::{Document, parse_document};
use crate::editor::{Editor, kdf_dictionary_of};
use crate::error::KdbxError;
use crate::gzip::gunzip;
use crate::header::{Compression, Header};
use crate::key::TransformedKey;
use crate::limits::ParseLimits;
use crate::model::{Database, SecretBytes};

pub(crate) const INNER_END: u8 = 0;
pub(crate) const INNER_STREAM_ID: u8 = 1;
pub(crate) const INNER_STREAM_KEY: u8 = 2;
pub(crate) const INNER_BINARY: u8 = 3;

/// What the KDBX 4 inner header says about the document that follows it.
struct InnerHeader<'a> {
    stream_id: u32,
    stream_key: Zeroizing<Vec<u8>>,
    binaries: Vec<SecretBytes>,
    /// The flags byte of each binary, in the order of `binaries`.
    binary_flags: Vec<u8>,
    document: &'a [u8],
}

/// A file decrypted and decompressed, before the XML is read: what both the reader and the
/// editor start from.
pub(crate) struct Decrypted {
    payload: Zeroizing<Vec<u8>>,
    /// Where the XML document starts in `payload`; after the inner header for KDBX 4.
    document_offset: usize,
    pub(crate) stream_id: u32,
    pub(crate) stream_key: Zeroizing<Vec<u8>>,
    pub(crate) binaries: Vec<SecretBytes>,
    pub(crate) binary_flags: Vec<u8>,
}

impl Decrypted {
    /// The XML document.
    pub(crate) fn xml(&self) -> Result<&str, KdbxError> {
        let document = self.payload.get(self.document_offset..).unwrap_or_default();
        std::str::from_utf8(document)
            .map_err(|_| KdbxError::corrupt("XML document", "UTF-8 text", "other bytes"))
    }
}

/// Verifies `bytes` against `header` and `key` and decrypts them, under `limits`.
pub(crate) fn decrypt_file(
    bytes: &[u8],
    header: &Header,
    key: &TransformedKey,
    limits: &ParseLimits,
) -> Result<Decrypted, KdbxError> {
    let limits = limits.clamped();
    if bytes.len() > limits.max_file_bytes {
        return Err(KdbxError::limit(
            "file bytes",
            limits.max_file_bytes as u64,
            bytes.len().to_string(),
        ));
    }
    let body = bytes.strip_prefix(header.raw()).ok_or_else(|| {
        KdbxError::corrupt("header", "the header parsed from these bytes", "different bytes")
    })?;
    let keys = DerivedKeys::new(&header.master_seed, key);
    let payload = if header.is_v4() {
        decrypt_v4(body, header, &keys, &limits)?
    } else {
        decrypt_v3(body, header, &keys, &limits)?
    };
    if header.is_v4() {
        let inner = read_inner_header(&payload, &limits)?;
        let document_offset = payload.len() - inner.document.len();
        let (stream_id, stream_key, binaries, binary_flags) =
            (inner.stream_id, inner.stream_key, inner.binaries, inner.binary_flags);
        Ok(Decrypted { payload, document_offset, stream_id, stream_key, binaries, binary_flags })
    } else {
        let legacy = header
            .legacy
            .as_ref()
            .ok_or_else(|| KdbxError::corrupt("header", "KDBX 3 fields", "none"))?;
        Ok(Decrypted {
            payload,
            document_offset: 0,
            stream_id: legacy.inner_stream_id,
            stream_key: legacy.protected_stream_key.clone(),
            binaries: Vec::new(),
            binary_flags: Vec::new(),
        })
    }
}

impl Database {
    /// Opens the database in `bytes` with the key `key` derived from `header`, under the
    /// default [`ParseLimits`].
    ///
    /// For KDBX 4 the header SHA-256 and HMAC are verified before anything is decrypted. A
    /// KDBX 3 file proves the key by its stream start bytes.
    ///
    /// `header` must be [`Header::parse`] of these same `bytes`, and `key` the result of
    /// [`Header::transform`] on that header.
    ///
    /// # Errors
    /// [`KdbxError::WrongKey`] when the HMAC (KDBX 4) or the start bytes (KDBX 3) do not
    /// match; [`KdbxError::Corrupt`] for damage found after the key checked out;
    /// [`KdbxError::Unsupported`] for a feature this crate does not read;
    /// [`KdbxError::LimitExceeded`] above the caps.
    pub fn open(bytes: &[u8], header: &Header, key: &TransformedKey) -> Result<Self, KdbxError> {
        Self::open_with_limits(bytes, header, key, &ParseLimits::default())
    }

    /// Like [`Database::open`] under caps the caller lowers; values above
    /// [`ParseLimits::HARD`] are lowered to it.
    ///
    /// # Errors
    /// As [`Database::open`].
    pub fn open_with_limits(
        bytes: &[u8],
        header: &Header,
        key: &TransformedKey,
        limits: &ParseLimits,
    ) -> Result<Self, KdbxError> {
        let limits = limits.clamped();
        let mut decrypted = decrypt_file(bytes, header, key, &limits)?;
        // The pool moves into the parser; the XML is read in place.
        let binaries = std::mem::take(&mut decrypted.binaries);
        Self::from_decrypted(&decrypted, binaries, header, &limits)
    }

    /// Opens the database in `bytes` as [`Database::open_with_limits`] does, and an
    /// [`Editor`] of it from the same decryption, which a caller that reads the file and may
    /// write it then needs only once. The editor's error does not fail the read: a file can
    /// read and still not rewrite (an attachment reference to no binary, say).
    ///
    /// # Errors
    /// As [`Database::open`], for the database.
    pub fn open_with_editor(
        bytes: &[u8],
        header: &Header,
        key: &TransformedKey,
        limits: &ParseLimits,
    ) -> Result<(Self, Result<Editor, KdbxError>), KdbxError> {
        let limits = limits.clamped();
        let mut decrypted = decrypt_file(bytes, header, key, &limits)?;
        let binaries = std::mem::take(&mut decrypted.binaries);
        // Each takes its own pool; the editor's is a copy, wiped with it.
        let editor = kdf_dictionary_of(header).and_then(|kdf_dictionary| {
            Editor::from_decrypted(&decrypted, binaries.clone(), header, kdf_dictionary, &limits)
        });
        let database = Self::from_decrypted(&decrypted, binaries, header, &limits)?;
        Ok((database, editor))
    }

    /// The database of a file [`decrypt_file`] decrypted, with its inner-header attachments
    /// `binaries`. `limits` are clamped.
    fn from_decrypted(
        decrypted: &Decrypted,
        binaries: Vec<SecretBytes>,
        header: &Header,
        limits: &ParseLimits,
    ) -> Result<Self, KdbxError> {
        let xml = decrypted.xml()?;
        let mut stream = InnerStream::new(
            InnerStreamKind::from_id(decrypted.stream_id)?,
            &decrypted.stream_key,
        )?;
        let parsed = parse_document(xml, &mut stream, binaries, limits)?;
        check_header_hash(header, parsed.header_hash.as_deref().unwrap_or_default())?;
        Ok(assemble(header, parsed))
    }
}

/// Checks `claimed`, the decoded `Meta/HeaderHash`, against the header of a KDBX 3 file.
///
/// KDBX 4 authenticates the header with its HMAC; only KDBX 3 repeats its hash in the XML.
/// KeePass and KeePassXC check it only when there is one, so none (empty) passes.
pub(crate) fn check_header_hash(header: &Header, claimed: &[u8]) -> Result<(), KdbxError> {
    if header.is_v4() || claimed.is_empty() || claimed == header.header_digest() {
        return Ok(());
    }
    Err(KdbxError::corrupt(
        "Meta HeaderHash",
        "the SHA-256 of the file header",
        "a different digest",
    ))
}

/// KDBX 4: check the header, then the blocks, then decrypt and decompress. Returns the
/// payload that starts with the inner header.
fn decrypt_v4(
    body: &[u8],
    header: &Header,
    keys: &DerivedKeys,
    limits: &ParseLimits,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let mut cursor = Cursor::new(body);
    let sha256 = cursor.array::<32>("header SHA-256")?;
    let hmac = cursor.array::<32>("header HMAC")?;
    if sha256 != header.header_digest() {
        return Err(KdbxError::corrupt(
            "header SHA-256",
            "the SHA-256 of the header bytes",
            "a different digest (the header was changed)",
        ));
    }
    let hmac_key = block_hmac_key(&keys.hmac_base, u64::MAX);
    if !hmac_sha256_verify(hmac_key.as_slice(), &[header.raw()], &hmac) {
        return Err(KdbxError::WrongKey);
    }
    let ciphertext = read_hmac_blocks(cursor.rest(), &keys.hmac_base, limits)?;
    let mut plain =
        decrypt_outer(header.cipher(), &keys.cipher_key, &header.encryption_iv, &ciphertext)?;
    drop(ciphertext);
    if header.cipher().is_block_mode() {
        strip_padding(&mut plain)?;
    }
    decompress(plain, header.compression(), limits)
}

/// KDBX 3: decrypt, check the start bytes, then unframe the hashed blocks.
fn decrypt_v3(
    body: &[u8],
    header: &Header,
    keys: &DerivedKeys,
    limits: &ParseLimits,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let legacy = header
        .legacy
        .as_ref()
        .ok_or_else(|| KdbxError::corrupt("header", "KDBX 3 fields", "none"))?;
    let mut plain = decrypt_outer(header.cipher(), &keys.cipher_key, &header.encryption_iv, body)?;
    // The start bytes prove the key. The padding is looked at only after they match, so a
    // wrong key reads as a wrong key.
    let start = plain.get(..legacy.stream_start_bytes.len());
    if start != Some(legacy.stream_start_bytes.as_slice()) {
        return Err(KdbxError::WrongKey);
    }
    if header.cipher().is_block_mode() {
        strip_padding(&mut plain)?;
    }
    let framed = plain.get(legacy.stream_start_bytes.len()..).unwrap_or_default();
    let blocks = read_hashed_blocks(framed, limits)?;
    drop(plain);
    decompress(blocks, header.compression(), limits)
}

fn decompress(
    plain: Zeroizing<Vec<u8>>,
    compression: Compression,
    limits: &ParseLimits,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    match compression {
        Compression::None => Ok(plain),
        Compression::Gzip => gunzip(&plain, limits.max_payload_bytes),
    }
}

/// Reads the KDBX 4 inner header: a list of `id (u8) || length (u32 LE) || data` ended by id
/// 0, holding the inner stream cipher and key and the attachment binaries.
fn read_inner_header<'a>(
    payload: &'a [u8],
    limits: &ParseLimits,
) -> Result<InnerHeader<'a>, KdbxError> {
    let mut cursor = Cursor::new(payload);
    let mut stream_id = None;
    let mut stream_key = None;
    let mut binaries = Vec::new();
    let mut binary_flags = Vec::new();
    loop {
        let id = cursor.u8("inner header field id")?;
        let length =
            usize::try_from(cursor.u32("inner header field length")?).unwrap_or(usize::MAX);
        let data = cursor.take(length, "inner header field data")?;
        match id {
            INNER_END => break,
            INNER_STREAM_ID => {
                stream_id = Some(u32::from_le_bytes(<[u8; 4]>::try_from(data).map_err(|_| {
                    KdbxError::corrupt(
                        "inner random stream id",
                        "4 bytes",
                        format!("{} bytes", data.len()),
                    )
                })?));
            }
            INNER_STREAM_KEY => stream_key = Some(Zeroizing::new(data.to_vec())),
            INNER_BINARY => {
                // The first byte holds flags (bit 0: protect in memory); the content follows
                // unencrypted, since the whole payload is already.
                let (flags, content) = data.split_first().ok_or_else(|| {
                    KdbxError::corrupt("inner header binary", "a flags byte and content", "0 bytes")
                })?;
                if binaries.len() >= limits.max_binaries {
                    return Err(KdbxError::limit(
                        "binaries",
                        limits.max_binaries as u64,
                        "more binaries",
                    ));
                }
                binaries.push(SecretBytes::new(Zeroizing::new(content.to_vec())));
                binary_flags.push(*flags);
            }
            _ => {}
        }
    }
    let (Some(stream_id), Some(stream_key)) = (stream_id, stream_key) else {
        return Err(KdbxError::corrupt(
            "inner header",
            "an inner random stream id and key",
            "one of them missing",
        ));
    };
    Ok(InnerHeader { stream_id, stream_key, binaries, binary_flags, document: cursor.rest() })
}

/// Marks the recycle bin and what lies under it, then builds the public database.
fn assemble(header: &Header, parsed: Document) -> Database {
    let Document { name, recycle_bin_enabled, recycle_bin_uuid, mut groups, mut entries, .. } =
        parsed;
    // A bin named as the root group is no bin: everything would be in it. Nor is one that
    // names no group. Either way the public UUID reads as `None` too, so a caller deciding
    // "in the bin" from it agrees with the flags set here and with the editor.
    let bin = recycle_bin_uuid.and_then(|uuid| {
        groups.iter().position(|group| group.uuid == uuid && group.parent.is_some())
    });
    let recycle_bin_uuid = bin.and_then(|index| groups.get(index)).map(|group| group.uuid);
    // Parents come before their children, so one forward pass sees each parent decided.
    let mut under_bin = vec![false; groups.len()];
    for index in 0..groups.len() {
        let inherited = groups
            .get(index)
            .and_then(|group| group.parent)
            .and_then(|parent| under_bin.get(parent).copied())
            .unwrap_or(false);
        if let Some(flag) = under_bin.get_mut(index) {
            *flag = inherited || bin == Some(index);
        }
    }
    for (group, flag) in groups.iter_mut().zip(&under_bin) {
        group.in_recycle_bin = *flag;
    }
    for entry in &mut entries {
        entry.in_recycle_bin = under_bin.get(entry.group).copied().unwrap_or(false);
    }
    Database {
        version: header.version(),
        name,
        recycle_bin_enabled,
        recycle_bin_uuid,
        groups,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::header::Cipher;
    use crate::kdf::{Argon2Variant, TransformLimits};
    use crate::key::CompositeKey;
    use crate::test_support::{
        InnerStreamChoice, Kdbx3Writer, Kdbx4Writer, TestEntry, TestField, TestGroup, WriterKdf,
        database_xml, with_header_hash,
    };

    fn key() -> CompositeKey {
        CompositeKey::new(Some("correct horse"), None).unwrap()
    }

    fn open(file: &[u8], key: &CompositeKey) -> Result<Database, KdbxError> {
        open_with(file, key, &ParseLimits::default())
    }

    fn open_with(
        file: &[u8],
        key: &CompositeKey,
        limits: &ParseLimits,
    ) -> Result<Database, KdbxError> {
        let header = Header::parse(file)?;
        let transformed = header.transform(key, &TransformLimits::HARD)?;
        Database::open_with_limits(file, &header, &transformed, limits)
    }

    /// Root (uuid 1) with one entry and a subgroup "Work" holding an entry with history,
    /// plus the recycle bin (uuid 9) holding an entry and a subgroup with another.
    fn sample_tree() -> TestGroup {
        let mut with_history = TestEntry::login(3, "Mail", "ana", "current-password");
        with_history.history = vec![
            TestEntry::login(3, "Mail", "ana", "old-password"),
            TestEntry::login(3, "Mail", "ana", "older-password"),
        ];
        with_history.fields.push(TestField {
            key: "recovery code".into(),
            value: "1234-5678".into(),
            protected: true,
        });
        with_history.fields.push(TestField {
            key: "note".into(),
            value: "plain <text> & more".into(),
            protected: false,
        });
        with_history.tags = "mail;personal".into();
        TestGroup {
            uuid: [1; 16],
            name: "Root".into(),
            entries: vec![TestEntry::login(2, "Bank", "bob", "bank-password")],
            groups: vec![
                TestGroup {
                    uuid: [4; 16],
                    name: "Work".into(),
                    entries: vec![with_history],
                    groups: vec![],
                },
                TestGroup {
                    uuid: [9; 16],
                    name: "Recycle Bin".into(),
                    entries: vec![TestEntry::login(5, "Deleted", "eve", "deleted-password")],
                    groups: vec![TestGroup {
                        uuid: [6; 16],
                        name: "Old".into(),
                        entries: vec![TestEntry::login(7, "Older", "eve", "older-deleted")],
                        groups: vec![],
                    }],
                },
            ],
        }
    }

    fn assert_sample(database: &Database) {
        assert_eq!(database.name(), "Sample & <db>");
        assert!(database.recycle_bin_enabled());
        assert_eq!(database.recycle_bin_uuid().map(|uuid| *uuid.as_bytes()), Some([9; 16]));
        let titles: Vec<_> =
            database.entries().iter().map(|entry| entry.title().unwrap()).collect();
        assert_eq!(titles, ["Bank", "Mail", "Deleted", "Older"]);
        let mail = &database.entries()[1];
        assert_eq!(mail.password().unwrap().expose(), "current-password");
        assert_eq!(mail.field("recovery code").unwrap().value.expose(), "1234-5678");
        assert!(mail.field("recovery code").unwrap().protected);
        assert!(!mail.field("note").unwrap().protected);
        assert_eq!(mail.field("note").unwrap().value.expose(), "plain <text> & more");
        assert_eq!(mail.tags, ["mail", "personal"]);
        assert_eq!(mail.group_path, ["Work"]);
        assert_eq!(database.entries()[3].group_path, ["Recycle Bin", "Old"]);
        let flags: Vec<_> = database.entries().iter().map(|entry| entry.in_recycle_bin).collect();
        assert_eq!(flags, [false, false, true, true]);
        let group_flags: Vec<_> =
            database.groups().iter().map(|group| group.in_recycle_bin).collect();
        assert_eq!(group_flags, [false, false, true, true]);
        assert_eq!(database.entries()[0].password().unwrap().expose(), "bank-password");
        assert_eq!(database.entries()[3].password().unwrap().expose(), "older-deleted");
    }

    fn sample_xml(writer: &Kdbx4Writer) -> String {
        database_xml("Sample & <db>", Some([9; 16]), &sample_tree(), &mut writer.protector())
    }

    #[test]
    fn kdbx4_opens_under_every_cipher_compression_inner_stream_and_kdf() {
        let kdfs = [
            WriterKdf::Aes { rounds: 3 },
            WriterKdf::Argon2 {
                variant: Argon2Variant::D,
                version: 0x13,
                memory_bytes: 64 * 1024,
                iterations: 1,
                parallelism: 1,
            },
            WriterKdf::Argon2 {
                variant: Argon2Variant::Id,
                version: 0x13,
                memory_bytes: 64 * 1024,
                iterations: 2,
                parallelism: 2,
            },
            WriterKdf::Argon2 {
                variant: Argon2Variant::Id,
                version: 0x10,
                memory_bytes: 32 * 1024,
                iterations: 1,
                parallelism: 1,
            },
        ];
        for cipher in [Cipher::Aes256Cbc, Cipher::ChaCha20, Cipher::Twofish256Cbc] {
            for compression in [Compression::None, Compression::Gzip] {
                for inner_stream in [InnerStreamChoice::Salsa20, InnerStreamChoice::ChaCha20] {
                    for kdf in kdfs {
                        let mut writer = Kdbx4Writer::new().with_cipher(cipher);
                        writer.compression = compression;
                        writer.inner_stream = inner_stream;
                        writer.kdf = kdf;
                        writer.block_size = 100;
                        let file = writer.write(&key(), &sample_xml(&writer));
                        let database = open(&file, &key()).unwrap_or_else(|error| {
                            panic!("{cipher:?} {compression:?} {inner_stream:?} {kdf:?}: {error}")
                        });
                        assert_sample(&database);
                        assert_eq!(database.version().major, 4);
                    }
                }
            }
        }
    }

    #[test]
    fn the_transformed_key_can_be_exported_and_rebuilt() {
        let writer = Kdbx4Writer::new();
        let file = writer.write(&key(), &sample_xml(&writer));
        let header = Header::parse(&file).unwrap();
        let transformed = header.transform(&key(), &TransformLimits::HARD).unwrap();
        let rebuilt = TransformedKey::copied_from(transformed.as_bytes());
        assert_sample(&Database::open(&file, &header, &rebuilt).unwrap());
        let digest = CompositeKey::copied_from_digest(key().expose_digest());
        let again = header.transform(&digest, &TransformLimits::HARD).unwrap();
        assert_eq!(again.as_bytes(), transformed.as_bytes());
    }

    #[test]
    fn a_wrong_password_key_file_or_missing_factor_is_wrong_key_not_corrupt() {
        let writer = Kdbx4Writer::new();
        let file = writer.write(&key(), &sample_xml(&writer));
        for wrong in [
            CompositeKey::new(Some("wrong"), None).unwrap(),
            CompositeKey::new(Some("correct horse"), Some(b"a key file")).unwrap(),
            CompositeKey::new(None, Some(b"a key file")).unwrap(),
        ] {
            let error = open(&file, &wrong).unwrap_err();
            assert!(error.is_wrong_key(), "expected WrongKey | received: {error:?}");
        }
    }

    #[test]
    fn password_and_key_file_together_open_and_either_alone_does_not() {
        let both = CompositeKey::new(Some("pw"), Some(b"key file bytes")).unwrap();
        let writer = Kdbx4Writer::new();
        let file = writer.write(&both, &sample_xml(&writer));
        assert_sample(&open(&file, &both).unwrap());
        assert!(
            open(&file, &CompositeKey::new(Some("pw"), None).unwrap()).unwrap_err().is_wrong_key()
        );
        assert!(
            open(&file, &CompositeKey::new(None, Some(b"key file bytes")).unwrap())
                .unwrap_err()
                .is_wrong_key()
        );
    }

    /// Position of the 32-byte master seed in a file written by [`Kdbx4Writer::new`].
    fn master_seed_offset(file: &[u8]) -> usize {
        file.windows(32).position(|window| window == [0x11; 32]).unwrap()
    }

    #[test]
    fn a_changed_header_byte_fails_the_header_sha256_before_anything_is_decrypted() {
        let writer = Kdbx4Writer::new();
        let mut file = writer.write(&key(), &sample_xml(&writer));
        let offset = master_seed_offset(&file);
        file[offset] ^= 1;
        let error = open(&file, &key()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(header SHA-256): expected the SHA-256 of the header bytes | received: a different \
             digest (the header was changed)"
        );
    }

    #[test]
    fn a_changed_header_with_a_fixed_up_sha256_fails_the_header_hmac_as_a_wrong_key() {
        let writer = Kdbx4Writer::new();
        let mut file = writer.write(&key(), &sample_xml(&writer));
        let header_length = Header::parse(&file).unwrap().len();
        let offset = master_seed_offset(&file);
        file[offset] ^= 1;
        let digest = Sha256::digest(&file[..header_length]);
        file[header_length..header_length + 32].copy_from_slice(&digest);
        // KeePass cannot tell this from a wrong key either: the HMAC key depends on the seed.
        assert!(open(&file, &key()).unwrap_err().is_wrong_key());
    }

    #[test]
    fn every_truncation_of_a_file_is_an_error_and_never_a_panic() {
        let mut writer = Kdbx4Writer::new();
        writer.block_size = 64;
        let file = writer.write(&key(), &sample_xml(&writer));
        let header = Header::parse(&file).unwrap();
        let transformed = header.transform(&key(), &TransformLimits::HARD).unwrap();
        for length in 0..file.len() {
            let truncated = &file[..length];
            let result = if length < header.len() {
                Header::parse(truncated).map(|_| ())
            } else {
                Database::open(truncated, &header, &transformed).map(|_| ())
            };
            assert!(result.is_err(), "a file cut to {length} of {} bytes opened", file.len());
        }
    }

    #[test]
    fn a_header_that_belongs_to_other_bytes_is_refused() {
        let writer = Kdbx4Writer::new();
        let file = writer.write(&key(), &sample_xml(&writer));
        let mut other = Kdbx4Writer::new();
        other.master_seed = [0x77; 32];
        let other_file = other.write(&key(), &sample_xml(&other));
        let other_header = Header::parse(&other_file).unwrap();
        let transformed = other_header.transform(&key(), &TransformLimits::HARD).unwrap();
        assert_eq!(
            Database::open(&file, &other_header, &transformed).unwrap_err().to_string(),
            "(header): expected the header parsed from these bytes | received: different bytes"
        );
    }

    #[test]
    fn a_file_over_the_size_cap_is_refused_before_it_is_read() {
        let writer = Kdbx4Writer::new();
        let file = writer.write(&key(), &sample_xml(&writer));
        let limits = ParseLimits { max_file_bytes: file.len() - 1, ..ParseLimits::default() };
        assert_eq!(
            open_with(&file, &key(), &limits).unwrap_err().to_string(),
            format!("(file bytes): expected at most {} | received: {}", file.len() - 1, file.len())
        );
        let exact = ParseLimits { max_file_bytes: file.len(), ..ParseLimits::default() };
        assert!(open_with(&file, &key(), &exact).is_ok());
    }

    #[test]
    fn a_gzip_bomb_stops_at_the_payload_cap() {
        let writer = Kdbx4Writer::new();
        let xml =
            sample_xml(&writer).replace("<Meta>", &format!("<Meta><!--{}-->", " ".repeat(1 << 20)));
        let file = writer.write(&key(), &xml);
        assert!(file.len() < 8 * 1024, "the bomb compresses: {} bytes", file.len());
        let limits = ParseLimits { max_payload_bytes: 64 * 1024, ..ParseLimits::default() };
        assert!(matches!(
            open_with(&file, &key(), &limits),
            Err(KdbxError::LimitExceeded { what: "decompressed payload bytes", .. })
        ));
        assert!(open(&file, &key()).is_ok(), "the default cap admits it");
    }

    #[test]
    fn caps_above_the_hard_ceiling_are_lowered_to_it() {
        let writer = Kdbx4Writer::new();
        let file = writer.write(&key(), &sample_xml(&writer));
        let absurd = ParseLimits {
            max_file_bytes: usize::MAX,
            max_payload_bytes: usize::MAX,
            max_xml_depth: usize::MAX,
            ..ParseLimits::default()
        };
        assert!(open_with(&file, &key(), &absurd).is_ok());
        assert_eq!(absurd.clamped().max_file_bytes, ParseLimits::HARD.max_file_bytes);
    }

    #[test]
    fn deeply_nested_groups_stop_at_the_xml_depth_cap() {
        let writer = Kdbx4Writer::new();
        let mut group = TestGroup { name: "leaf".into(), ..TestGroup::default() };
        for depth in 0..40 {
            group = TestGroup {
                name: format!("g{depth}"),
                groups: vec![group],
                ..TestGroup::default()
            };
        }
        let xml = database_xml("deep", None, &group, &mut writer.protector());
        let file = writer.write(&key(), &xml);
        let limits = ParseLimits { max_xml_depth: 32, ..ParseLimits::default() };
        assert!(matches!(
            open_with(&file, &key(), &limits),
            Err(KdbxError::LimitExceeded { what: "XML element depth", .. })
        ));
        assert_eq!(open(&file, &key()).unwrap().groups().len(), 41);
    }

    #[test]
    fn history_values_advance_the_protected_stream_so_later_entries_still_decrypt() {
        // `sample_tree` puts two history entries with protected passwords between the
        // protected values of "Mail" and the entries after it.
        let writer = Kdbx4Writer::new();
        let file = writer.write(&key(), &sample_xml(&writer));
        let database = open(&file, &key()).unwrap();
        assert_eq!(database.entries()[2].password().unwrap().expose(), "deleted-password");
        assert_eq!(database.entries().len(), 4, "history entries are not listed");
    }

    #[test]
    fn attachments_come_from_the_inner_header_pool_by_index() {
        let mut writer = Kdbx4Writer::new();
        writer.binaries = vec![b"first".to_vec(), vec![0xAB; 5000], b"third".to_vec()];
        let mut entry = TestEntry::login(2, "Files", "u", "p");
        entry.attachments =
            vec![("notes.txt".into(), 2), ("blob.bin".into(), 1), ("again.txt".into(), 2)];
        let root =
            TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![entry], groups: vec![] };
        let xml = database_xml("files", None, &root, &mut writer.protector());
        let database = open(&writer.write(&key(), &xml), &key()).unwrap();
        let entry = &database.entries()[0];
        assert_eq!(entry.attachment("notes.txt").unwrap().data.expose(), b"third");
        assert_eq!(entry.attachment("blob.bin").unwrap().data.len(), 5000);
        assert_eq!(entry.attachment("again.txt").unwrap().data.expose(), b"third");
        assert_eq!(entry.attachments.len(), 3);
    }

    #[test]
    fn an_entry_with_keeagent_settings_and_a_key_attachment_is_readable() {
        let settings = br#"<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey><Location><SelectedType>attachment</SelectedType><AttachmentName>id_ed25519</AttachmentName></Location></EntrySettings>"#;
        let mut writer = Kdbx4Writer::new();
        writer.binaries = vec![settings.to_vec(), b"PRIVATE KEY".to_vec()];
        let mut entry = TestEntry::login(2, "ssh", "git", "passphrase");
        entry.attachments = vec![("KeeAgent.settings".into(), 0), ("id_ed25519".into(), 1)];
        let root =
            TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![entry], groups: vec![] };
        let xml = database_xml("ssh", None, &root, &mut writer.protector());
        let database = open(&writer.write(&key(), &xml), &key()).unwrap();
        let parsed = database.entries()[0].keeagent_settings().unwrap().unwrap();
        assert!(parsed.allow_use);
        assert_eq!(
            parsed.location,
            Some(crate::KeeAgentLocation::Attachment { name: "id_ed25519".into() })
        );
        assert_eq!(
            database.entries()[0].attachment("id_ed25519").unwrap().data.expose(),
            b"PRIVATE KEY"
        );
    }

    #[test]
    fn a_missing_inner_header_field_or_unknown_inner_stream_is_named() {
        // An inner header with only the end marker.
        let payload = [0u8, 0, 0, 0, 0];
        assert_eq!(
            read_inner_header(&payload, &ParseLimits::default()).err().unwrap().to_string(),
            "(inner header): expected an inner random stream id and key | received: one of them missing"
        );
        let mut arcfour = vec![1u8, 4, 0, 0, 0, 1, 0, 0, 0, 2, 1, 0, 0, 0, 7, 0, 0, 0, 0, 0];
        arcfour.extend(b"<KeePassFile/>");
        let inner = read_inner_header(&arcfour, &ParseLimits::default()).unwrap();
        assert_eq!(inner.stream_id, 1);
        assert_eq!(
            InnerStreamKind::from_id(inner.stream_id).err().unwrap().to_string(),
            "(inner random stream): expected 2 (Salsa20) or 3 (ChaCha20) | received: 1"
        );
    }

    #[test]
    fn kdbx3_opens_with_hashed_blocks_start_bytes_and_a_checked_header_hash() {
        for cipher in [Cipher::Aes256Cbc, Cipher::Twofish256Cbc] {
            for compression in [Compression::None, Compression::Gzip] {
                let mut writer = Kdbx3Writer::new();
                writer.cipher = cipher;
                writer.compression = compression;
                writer.block_size = 90;
                let xml = with_header_hash(&database_xml(
                    "Sample & <db>",
                    Some([9; 16]),
                    &sample_tree(),
                    &mut writer.protector(),
                ));
                let file = writer.write(&key(), &xml);
                let database = open(&file, &key())
                    .unwrap_or_else(|error| panic!("KDBX 3 {cipher:?} {compression:?}: {error}"));
                assert_sample(&database);
                assert_eq!((database.version().major, database.version().minor), (3, 1));
            }
        }
    }

    #[test]
    fn kdbx3_wrong_key_is_wrong_key_even_though_the_padding_would_be_garbage() {
        let writer = Kdbx3Writer::new();
        let xml = database_xml("x", None, &sample_tree(), &mut writer.protector());
        let file = writer.write(&key(), &xml);
        for seed in 0..64u8 {
            let wrong = CompositeKey::new(Some(&format!("wrong {seed}")), None).unwrap();
            assert!(open(&file, &wrong).unwrap_err().is_wrong_key(), "wrong key #{seed}");
        }
    }

    #[test]
    fn kdbx3_header_hash_in_the_xml_must_match_the_header() {
        let writer = Kdbx3Writer::new();
        let xml = database_xml("x", None, &sample_tree(), &mut writer.protector()).replace(
            "<Meta>",
            "<Meta><HeaderHash>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</HeaderHash>",
        );
        let error = open(&writer.write(&key(), &xml), &key()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(Meta HeaderHash): expected the SHA-256 of the file header | received: a different digest"
        );
    }

    /// Regression: an empty element was compared with the real hash and refused. KeePass and
    /// KeePassXC compare only a hash that is there.
    #[test]
    fn kdbx3_with_an_empty_header_hash_opens_for_reading_and_editing() {
        let writer = Kdbx3Writer::new();
        let xml = database_xml("x", None, &sample_tree(), &mut writer.protector())
            .replace("<Meta>", "<Meta><HeaderHash/>");
        let file = writer.write(&key(), &xml);
        let header = Header::parse(&file).unwrap();
        let transformed = header.transform(&key(), &TransformLimits::HARD).unwrap();
        let (_, editor) =
            Database::open_with_editor(&file, &header, &transformed, &ParseLimits::HARD).unwrap();
        editor.unwrap();
    }

    #[test]
    fn kdbx3_without_a_header_hash_element_still_opens() {
        let writer = Kdbx3Writer::new();
        let xml = database_xml("x", None, &sample_tree(), &mut writer.protector());
        assert!(open(&writer.write(&key(), &xml), &key()).is_ok());
    }

    #[test]
    fn kdbx3_truncation_never_opens_and_never_panics() {
        let mut writer = Kdbx3Writer::new();
        writer.block_size = 64;
        let xml =
            with_header_hash(&database_xml("x", None, &sample_tree(), &mut writer.protector()));
        let file = writer.write(&key(), &xml);
        let header = Header::parse(&file).unwrap();
        let transformed = header.transform(&key(), &TransformLimits::HARD).unwrap();
        for length in header.len()..file.len() {
            assert!(
                Database::open(&file[..length], &header, &transformed).is_err(),
                "a KDBX 3 file cut to {length} of {} bytes opened",
                file.len()
            );
        }
    }

    #[test]
    fn assemble_marks_nothing_when_the_recycle_bin_is_absent_or_unknown() {
        let writer = Kdbx4Writer::new();
        for bin in [None, Some([0x55; 16])] {
            let xml = database_xml("x", bin, &sample_tree(), &mut writer.protector());
            let database = open(&writer.write(&key(), &xml), &key()).unwrap();
            assert!(database.entries().iter().all(|entry| !entry.in_recycle_bin));
            assert_eq!(database.recycle_bin_enabled(), bin.is_some());
        }
    }

    #[test]
    fn a_database_opened_with_its_editor_is_the_one_each_opens_alone() {
        let mut writer = Kdbx4Writer::new();
        writer.binaries.push(b"attached".to_vec());
        let mut tree = sample_tree();
        if let Some(entry) = tree.entries.first_mut() {
            entry.attachments = vec![("a.txt".to_owned(), 0)];
        }
        let xml = database_xml("x", Some([9; 16]), &tree, &mut writer.protector());
        let file = writer.write(&key(), &xml);
        let header = Header::parse(&file).unwrap();
        let transformed = header.transform(&key(), &TransformLimits::HARD).unwrap();
        let limits = ParseLimits::default();

        let (database, editor) =
            Database::open_with_editor(&file, &header, &transformed, &limits).unwrap();
        let editor = editor.unwrap();
        let alone = Editor::open(&file, &header, &transformed, &limits).unwrap();
        assert_eq!(database, open(&file, &key()).unwrap(), "(database): expected as opened alone");
        assert_eq!(editor.groups(), alone.groups(), "(editor groups): expected as opened alone");
        assert_eq!(editor.entry_uuids(), alone.entry_uuids());
        // With the same random bytes, the two write the same file.
        let save = |editor: &Editor| {
            let mut fill = |buffer: &mut [u8]| {
                buffer.fill(7);
                Ok(())
            };
            editor.save(&key(), &TransformLimits::HARD, &mut fill).unwrap().bytes
        };
        assert!(save(&editor) == save(&alone), "(editor saved): expected the file alone writes");
    }

    #[test]
    fn the_entries_taken_out_of_a_database_are_the_ones_it_lists() {
        let writer = Kdbx4Writer::new();
        let xml = database_xml("x", None, &sample_tree(), &mut writer.protector());
        let database = open(&writer.write(&key(), &xml), &key()).unwrap();
        let listed = database.entries().to_vec();
        assert!(!listed.is_empty(), "(sample tree): expected entries");
        assert_eq!(
            database.into_entries(),
            listed,
            "(entries taken out): expected the listed ones"
        );
    }

    #[test]
    fn a_recycle_bin_naming_the_root_or_no_group_reads_as_no_bin() {
        let writer = Kdbx4Writer::new();
        // [1; 16] is the root group of the sample tree; [0x55; 16] names no group.
        for bin in [[1; 16], [0x55; 16]] {
            let xml = database_xml("x", Some(bin), &sample_tree(), &mut writer.protector());
            let database = open(&writer.write(&key(), &xml), &key()).unwrap();
            assert_eq!(
                database.recycle_bin_uuid(),
                None,
                "(recycle bin uuid for a file naming {bin:02x?}): expected None | received: {:?}",
                database.recycle_bin_uuid()
            );
            let binned: Vec<_> = database
                .entries()
                .iter()
                .filter(|entry| entry.in_recycle_bin)
                .map(|entry| entry.title().unwrap_or_default().to_owned())
                .collect();
            assert!(
                binned.is_empty(),
                "(entries in a bin naming {bin:02x?}): expected none | received: {binned:?}"
            );
        }
    }
}
