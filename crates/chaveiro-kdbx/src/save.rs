// SPDX-License-Identifier: GPL-3.0-or-later

//! Writing an [`Editor`] out as a KDBX file of the version it was read from.
//!
//! Every save is a new file as far as the keys go, as KeePass clients do it: a new master
//! seed, a new outer IV, a new KDF seed (or Argon2 salt) and a new inner stream key, and for
//! KDBX 3 new stream start bytes, so a file never repeats a keystream. Everything else the
//! header says stays: the outer cipher, compression, the KDF and its cost, and the header
//! fields this crate does not read.
//!
//! The two versions frame the same document differently:
//!
//! - KDBX 4: the header's SHA-256 and HMAC, then HMAC blocks of the encrypted, compressed
//!   payload, which starts with the inner header (inner stream, attachment pool).
//! - KDBX 3.1: the header (AES-KDF seed and rounds, inner stream key and stream start bytes
//!   as fields), then the encrypted stream start bytes and hashed blocks of the compressed
//!   document. The attachment pool is `Meta/Binaries` and `Meta/HeaderHash` holds the
//!   header's SHA-256.
//!
//! The crate draws no randomness itself. The caller passes a function that fills buffers
//! with random bytes, which keeps the crate free of I/O and lets a test pass a fixed one.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::blocks::{write_hashed_blocks, write_hmac_blocks};
use crate::crypto::{DerivedKeys, InnerStream, block_hmac_key, encrypt_outer, hmac_sha256};
use crate::editor::Editor;
use crate::error::KdbxError;
use crate::gzip::gzip_compress;
use crate::header::Compression;
use crate::kdf::{KdfEngine, KdfParameters, RustCryptoEngine, TransformLimits};
use crate::key::{CompositeKey, TransformedKey};
use crate::limits::ParseLimits;
use crate::tree::{Kdbx3Meta, write_tree};
use crate::variant::VariantDictionary;

const SIGNATURE_1: u32 = 0x9AA2_D903;
const SIGNATURE_2_KDBX: u32 = 0xB54B_FB67;

/// The size of one block of the payload, as KeePass clients write them.
const BLOCK_BYTES: usize = 1 << 20;

const FIELD_END: u8 = 0;
const FIELD_CIPHER_ID: u8 = 2;
const FIELD_COMPRESSION: u8 = 3;
const FIELD_MASTER_SEED: u8 = 4;
const FIELD_TRANSFORM_SEED: u8 = 5;
const FIELD_TRANSFORM_ROUNDS: u8 = 6;
const FIELD_ENCRYPTION_IV: u8 = 7;
const FIELD_PROTECTED_STREAM_KEY: u8 = 8;
const FIELD_STREAM_START_BYTES: u8 = 9;
const FIELD_INNER_STREAM_ID: u8 = 10;
const FIELD_KDF_PARAMETERS: u8 = 11;

const INNER_END: u8 = 0;
const INNER_STREAM_ID: u8 = 1;
const INNER_STREAM_KEY: u8 = 2;
const INNER_BINARY: u8 = 3;

/// A file written by [`Editor::save`].
pub struct Saved {
    /// The whole file. It is ciphertext, so it needs no wiping.
    pub bytes: Vec<u8>,
    /// The key the KDF derived for this file, so the caller can open it again (to check it,
    /// or to carry on editing it) without running the KDF a second time.
    pub transformed: TransformedKey,
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved").field("bytes", &self.bytes.len()).finish_non_exhaustive()
    }
}

/// Length of the KDF seed or salt a save draws.
const KDF_SEED_LENGTH: usize = 32;

/// The fresh random values of one save.
struct Seeds {
    master_seed: [u8; 32],
    encryption_iv: Vec<u8>,
    kdf_seed: Vec<u8>,
    inner_key: Zeroizing<Vec<u8>>,
}

impl Editor {
    /// Writes the database as a new file of the version it was read from, under `key`.
    ///
    /// `fill_random` fills the buffer it is given with random bytes, or says why it
    /// cannot: a save never goes ahead on seeds that are not random. It is called for the
    /// master seed, the IV, the KDF seed, the inner stream key and, for KDBX 3, the stream
    /// start bytes, each of the length the format needs. The key derivation runs again
    /// here, with the new seed and the cost the file already had, so a save takes about as
    /// long as an unlock; `limits` bounds that cost as it does when opening.
    ///
    /// Attachments that no entry refers to any more are dropped, identical ones are stored
    /// once, and the rest are renumbered.
    ///
    /// # Errors
    /// [`KdbxError::LimitExceeded`] for a KDF cost above `limits`, or a document nested
    /// deeper than [`crate::ParseLimits::HARD`] lets a reader open;
    /// [`KdbxError::Unsupported`] for a KDBX 3.1 file that now holds what only KDBX 4 can
    /// ([`Editor::needs_kdbx4`]); [`KdbxError::Corrupt`] when the parts cannot form a file
    /// (an inner stream key the cipher rejects, an attachment reference outside the pool) or
    /// `fill_random` failed.
    pub fn save(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
        fill_random: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>,
    ) -> Result<Saved, KdbxError> {
        if let Some(content) = self.needs_kdbx4() {
            return Err(KdbxError::unsupported(
                "content of a KDBX 3.1 file",
                "what KDBX 3.1 can hold",
                format!(
                    "{content}, which needs KDBX 4; save the file as KDBX 4 in KeePassXC or \
                     KeePass 2 first"
                ),
            ));
        }
        // The changes refuse to nest past the cap; this keeps any other way there from
        // writing a file that does not open again.
        let depth = self.root.height();
        let cap = ParseLimits::HARD.max_xml_depth;
        if depth > cap {
            return Err(KdbxError::limit(
                "XML element depth of the document",
                cap as u64,
                depth.to_string(),
            ));
        }
        let mut draw = |buffer: &mut [u8]| {
            fill_random(buffer).map_err(|error| {
                KdbxError::corrupt(
                    "random bytes for the new seeds",
                    "the system's random source to answer",
                    error.to_string(),
                )
            })
        };
        let mut seeds = Seeds {
            master_seed: [0u8; 32],
            encryption_iv: vec![0u8; self.cipher.iv_length()],
            // 32 bytes whatever the file had, as KeePass draws for the AES-KDF seed and the
            // Argon2 salt: a short salt in the file must not stay short.
            kdf_seed: vec![0u8; KDF_SEED_LENGTH],
            inner_key: Zeroizing::new(vec![0u8; self.inner_stream.key_length()]),
        };
        draw(&mut seeds.master_seed)?;
        draw(&mut seeds.encryption_iv)?;
        draw(&mut seeds.kdf_seed)?;
        draw(&mut seeds.inner_key)?;
        if self.version.major >= 4 {
            self.write_kdbx4(key, limits, &seeds)
        } else {
            let mut stream_start_bytes = [0u8; 32];
            draw(&mut stream_start_bytes)?;
            self.write_kdbx3(key, limits, &seeds, &stream_start_bytes)
        }
    }

    /// The KDF with the new seed: the one slow step, so it runs before anything else is
    /// built. Returns the dictionary as the header will hold it, the parameters it names
    /// and the key they derive.
    fn derive_for_save(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
        seeds: &Seeds,
    ) -> Result<(Vec<u8>, KdfParameters, TransformedKey), KdbxError> {
        let dictionary_bytes = self.kdf_dictionary.encode_replacing_bytes("S", &seeds.kdf_seed);
        let parameters =
            KdfParameters::from_dictionary(&VariantDictionary::parse(&dictionary_bytes)?)?;
        parameters.check_limits(limits)?;
        let derived = RustCryptoEngine.derive(&parameters, key.expose_digest())?;
        let transformed = TransformedKey::copied_from(&derived);
        Ok((dictionary_bytes, parameters, transformed))
    }

    fn write_kdbx4(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
        seeds: &Seeds,
    ) -> Result<Saved, KdbxError> {
        let (dictionary_bytes, _, transformed) = self.derive_for_save(key, limits, seeds)?;
        let keys = DerivedKeys::new(&seeds.master_seed, &transformed);

        let (pool, references) = self.compact_pool();
        let mut stream = InnerStream::new(self.inner_stream, &seeds.inner_key)?;
        let xml = write_tree(&self.root, &mut stream, &references, None)?;

        // Sized for everything it will hold: a buffer that grew would free its old block as
        // it was, attachments (an SSH key's text, say) and all. Each binary takes its record
        // header (a byte and a length) and flag byte; 128 covers the inner header fields.
        let binaries: usize = pool.iter().map(|binary| binary.data.len() + 6).sum();
        let mut payload = Zeroizing::new(Vec::with_capacity(xml.len() + binaries + 128));
        write_inner_field(&mut payload, INNER_STREAM_ID, &self.inner_stream.id().to_le_bytes());
        write_inner_field(&mut payload, INNER_STREAM_KEY, &seeds.inner_key);
        for binary in pool {
            payload.push(INNER_BINARY);
            payload.extend(((binary.data.len() + 1) as u32).to_le_bytes());
            payload.push(binary.flags);
            payload.extend(binary.data.expose());
        }
        write_inner_field(&mut payload, INNER_END, &[]);
        payload.extend(xml.as_bytes());

        let payload = self.compress(payload);
        let encrypted =
            encrypt_outer(self.cipher, &keys.cipher_key, &seeds.encryption_iv, &payload)?;

        let header = self.kdbx4_header(seeds, &dictionary_bytes);
        let hmac_key = block_hmac_key(&keys.hmac_base, u64::MAX);
        let mut bytes = header.clone();
        bytes.extend(Sha256::digest(&header));
        bytes.extend(hmac_sha256(hmac_key.as_slice(), &[&header]));
        bytes.extend(write_hmac_blocks(&encrypted, &keys.hmac_base, BLOCK_BYTES));
        Ok(Saved { bytes, transformed })
    }

    fn write_kdbx3(
        &self,
        key: &CompositeKey,
        limits: &TransformLimits,
        seeds: &Seeds,
        stream_start_bytes: &[u8; 32],
    ) -> Result<Saved, KdbxError> {
        let (_, parameters, transformed) = self.derive_for_save(key, limits, seeds)?;
        let KdfParameters::Aes { seed, rounds } = parameters else {
            return Err(KdbxError::unsupported(
                "key derivation of a KDBX 3.1 file",
                "AES-KDF",
                "Argon2, which needs KDBX 4",
            ));
        };
        let keys = DerivedKeys::new(&seeds.master_seed, &transformed);
        let header = self.kdbx3_header(seeds, &seed, rounds, stream_start_bytes)?;

        let (pool, references) = self.compact_pool();
        let meta = Kdbx3Meta {
            binaries: &pool,
            compress: self.compression == Compression::Gzip,
            header_hash: STANDARD.encode(Sha256::digest(&header)),
        };
        let mut stream = InnerStream::new(self.inner_stream, &seeds.inner_key)?;
        let xml = write_tree(&self.root, &mut stream, &references, Some(&meta))?;
        let payload = self.compress(Zeroizing::new(xml.as_bytes().to_vec()));

        // The start bytes come first, so a reader proves its key before anything else.
        let blocks = write_hashed_blocks(&payload, BLOCK_BYTES);
        let mut framed =
            Zeroizing::new(Vec::with_capacity(stream_start_bytes.len() + blocks.len()));
        framed.extend_from_slice(stream_start_bytes);
        framed.extend_from_slice(&blocks);
        let encrypted =
            encrypt_outer(self.cipher, &keys.cipher_key, &seeds.encryption_iv, &framed)?;
        let mut bytes = header;
        bytes.extend(encrypted);
        Ok(Saved { bytes, transformed })
    }

    fn compress(&self, payload: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
        match self.compression {
            Compression::None => payload,
            Compression::Gzip => Zeroizing::new(gzip_compress(&payload)),
        }
    }

    /// The KDBX 4 outer header: the fields this crate writes, then the ones it only carries.
    fn kdbx4_header(&self, seeds: &Seeds, dictionary: &[u8]) -> Vec<u8> {
        let compression = u32::from(self.compression == Compression::Gzip);
        let mut out = self.signature();
        write_header_field(&mut out, FIELD_CIPHER_ID, &self.cipher.id_bytes());
        write_header_field(&mut out, FIELD_COMPRESSION, &compression.to_le_bytes());
        write_header_field(&mut out, FIELD_MASTER_SEED, &seeds.master_seed);
        write_header_field(&mut out, FIELD_ENCRYPTION_IV, &seeds.encryption_iv);
        write_header_field(&mut out, FIELD_KDF_PARAMETERS, dictionary);
        for (id, data) in &self.extra_header_fields {
            write_header_field(&mut out, *id, data);
        }
        write_header_field(&mut out, FIELD_END, b"\r\n\r\n");
        out
    }

    /// The KDBX 3.1 outer header, fields in the order KeePass writes them, with 16-bit
    /// lengths, then the ones this crate only carries.
    fn kdbx3_header(
        &self,
        seeds: &Seeds,
        transform_seed: &[u8; 32],
        rounds: u64,
        stream_start_bytes: &[u8; 32],
    ) -> Result<Vec<u8>, KdbxError> {
        let cipher_id = self.cipher.id_bytes();
        let compression = u32::from(self.compression == Compression::Gzip).to_le_bytes();
        let rounds = rounds.to_le_bytes();
        let stream_id = self.inner_stream.id().to_le_bytes();
        let mut fields: Vec<(u8, &[u8])> = vec![
            (FIELD_CIPHER_ID, &cipher_id),
            (FIELD_COMPRESSION, &compression),
            (FIELD_MASTER_SEED, &seeds.master_seed),
            (FIELD_TRANSFORM_SEED, transform_seed),
            (FIELD_TRANSFORM_ROUNDS, &rounds),
            (FIELD_ENCRYPTION_IV, &seeds.encryption_iv),
            (FIELD_PROTECTED_STREAM_KEY, &seeds.inner_key),
            (FIELD_STREAM_START_BYTES, stream_start_bytes),
            (FIELD_INNER_STREAM_ID, &stream_id),
        ];
        fields.extend(self.extra_header_fields.iter().map(|(id, data)| (*id, data.as_slice())));
        fields.push((FIELD_END, b"\r\n\r\n"));
        let mut out = self.signature();
        for (id, data) in fields {
            let length = u16::try_from(data.len()).map_err(|_| {
                KdbxError::limit(
                    "KDBX 3 header field bytes",
                    u64::from(u16::MAX),
                    data.len().to_string(),
                )
            })?;
            out.push(id);
            out.extend(length.to_le_bytes());
            out.extend(data);
        }
        Ok(out)
    }

    fn signature(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(SIGNATURE_1.to_le_bytes());
        out.extend(SIGNATURE_2_KDBX.to_le_bytes());
        out.extend(self.version.minor.to_le_bytes());
        out.extend(self.version.major.to_le_bytes());
        out
    }
}

fn write_header_field(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
}

fn write_inner_field(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
}
