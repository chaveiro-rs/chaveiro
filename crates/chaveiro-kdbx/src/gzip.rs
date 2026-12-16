// SPDX-License-Identifier: GPL-3.0-or-later

//! The gzip container (RFC 1952) over `miniz_oxide`'s raw inflate and deflate.
//!
//! The container is parsed here, not by a library: the header fields, the 32 KiB window
//! growth policy, the output cap and the CRC-32 and size checks of the trailer. The output
//! of [`gunzip`] is a [`Zeroizing`] buffer, and growing it moves into a new zeroizing
//! buffer, so no plaintext is left behind in a freed allocation. [`gzip_compress`] wipes
//! the compressor's own copies of its input.

use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress};
use zeroize::Zeroizing;

use crate::bytes::Cursor;
use crate::error::KdbxError;
use crate::wiped::append_wiping_growth;

const FLAG_HEADER_CRC: u8 = 0x02;
const FLAG_EXTRA: u8 = 0x04;
const FLAG_NAME: u8 = 0x08;
const FLAG_COMMENT: u8 = 0x10;
const FLAGS_RESERVED: u8 = 0xE0;
/// The smallest output buffer: most payloads fit after a few doublings from here.
const MIN_OUTPUT_BUFFER: usize = 4096;

/// Inflates one gzip member, refusing output above `max_output` bytes.
///
/// # Errors
/// [`KdbxError::Corrupt`] for a bad container, a truncated or invalid deflate stream, or a
/// CRC-32 or size mismatch; [`KdbxError::LimitExceeded`] when the output would pass
/// `max_output`.
pub(crate) fn gunzip(input: &[u8], max_output: usize) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let body = input.get(header_length(input)?..).unwrap_or_default();
    let mut decompressor = Box::new(DecompressorOxide::new());
    let initial = input.len().saturating_mul(4).max(MIN_OUTPUT_BUFFER).min(max_output);
    let mut output = Zeroizing::new(vec![0u8; initial]);
    let (mut consumed_total, mut produced_total) = (0usize, 0usize);

    loop {
        let (status, consumed, produced) = decompress(
            &mut decompressor,
            body.get(consumed_total..).unwrap_or_default(),
            &mut output,
            produced_total,
            TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        consumed_total += consumed;
        produced_total += produced;
        match status {
            TINFLStatus::Done => break,
            TINFLStatus::HasMoreOutput => {
                if output.len() >= max_output {
                    return Err(KdbxError::limit(
                        "decompressed payload bytes",
                        max_output as u64,
                        "more than the cap",
                    ));
                }
                output = grown(output, produced_total, max_output);
            }
            other => {
                return Err(KdbxError::corrupt(
                    "gzip deflate stream",
                    "a complete, valid deflate stream",
                    format!("{other:?} after {consumed_total} input bytes"),
                ));
            }
        }
    }

    let mut trailer = Cursor::new(body.get(consumed_total..).unwrap_or_default());
    let expected_crc = trailer.u32("gzip trailer CRC-32")?;
    let expected_size = trailer.u32("gzip trailer size")?;
    output.truncate(produced_total);
    let actual_crc = crc32fast::hash(&output);
    if actual_crc != expected_crc {
        return Err(KdbxError::corrupt(
            "gzip CRC-32",
            format!("{expected_crc:08x}"),
            format!("{actual_crc:08x}"),
        ));
    }
    // ISIZE is the length modulo 2^32.
    let actual_size = produced_total as u32;
    if actual_size != expected_size {
        return Err(KdbxError::corrupt(
            "gzip size",
            format!("{expected_size} bytes"),
            format!("{actual_size} bytes"),
        ));
    }
    Ok(output)
}

/// A zero-filled buffer twice as long (up to `max_output`) holding the first `used` bytes of
/// `old`, which is wiped when it drops.
fn grown(old: Zeroizing<Vec<u8>>, used: usize, max_output: usize) -> Zeroizing<Vec<u8>> {
    let new_length = old.len().saturating_mul(2).max(MIN_OUTPUT_BUFFER).min(max_output);
    let mut bigger = Zeroizing::new(vec![0u8; new_length]);
    if let (Some(target), Some(source)) = (bigger.get_mut(..used), old.get(..used)) {
        target.copy_from_slice(source);
    }
    bigger
}

/// Length of the member header: the fixed ten bytes and the optional fields its flags name.
fn header_length(input: &[u8]) -> Result<usize, KdbxError> {
    let mut header = Cursor::new(input);
    let magic = header.array::<2>("gzip magic")?;
    if magic != [0x1f, 0x8b] {
        return Err(KdbxError::corrupt(
            "gzip magic",
            "1f8b",
            format!("{:02x}{:02x}", magic[0], magic[1]),
        ));
    }
    let method = header.u8("gzip method")?;
    if method != 8 {
        return Err(KdbxError::corrupt("gzip method", "8 (deflate)", method.to_string()));
    }
    let flags = header.u8("gzip flags")?;
    if flags & FLAGS_RESERVED != 0 {
        return Err(KdbxError::corrupt(
            "gzip flags",
            "reserved bits 5 to 7 clear",
            format!("{flags:#04x}"),
        ));
    }
    // Modification time, extra flags and operating system.
    header.take(6, "gzip header")?;
    if flags & FLAG_EXTRA != 0 {
        let extra = header.u16("gzip extra length")?;
        header.take(usize::from(extra), "gzip extra field")?;
    }
    for flag in [FLAG_NAME, FLAG_COMMENT] {
        if flags & flag != 0 {
            let text = header.rest();
            let end = text.iter().position(|byte| *byte == 0).ok_or_else(|| {
                KdbxError::corrupt(
                    "gzip name or comment",
                    "a zero-terminated string",
                    "no terminator",
                )
            })?;
            header.take(end + 1, "gzip name or comment")?;
        }
    }
    if flags & FLAG_HEADER_CRC != 0 {
        header.take(2, "gzip header CRC-16")?;
    }
    Ok(input.len() - header.remaining())
}

/// Deflates `data` at level 6 onto the end of `out`, as
/// `miniz_oxide::deflate::compress_to_vec` does, and wipes the compressor before it is
/// freed.
///
/// The compressor keeps a copy of the data it read: the 32 KiB window, the buffer of
/// literals and matches, and the output it staged. `compress_to_vec` frees them as they
/// stand, so whatever secret `data` held (an SSH key's attachment, say) stays in freed
/// memory. [`CompressorOxide::reset`] zero-fills them, and `black_box` keeps the compiler
/// from dropping those writes as dead stores right before the free.
fn deflate_wiping_the_compressor(data: &[u8], out: &mut Zeroizing<Vec<u8>>) {
    const LEVEL: i32 = 6;
    // No zlib header (window bits 0), the default strategy: what `compress_to_vec` asks.
    let mut compressor = CompressorOxide::new(create_comp_flags_from_zip_params(LEVEL, 0, 0));
    // The sink always takes what it is given, so one call with `Finish` reads all of `data`.
    let (status, _) = compress_to_output(&mut compressor, data, TDEFLFlush::Finish, |chunk| {
        append_wiping_growth(out, chunk);
        true
    });
    compressor.reset();
    std::hint::black_box(&mut compressor);
    drop(compressor);
    assert!(
        status == TDEFLStatus::Done,
        "(deflate of {} bytes): expected Done | received: {status:?}",
        data.len()
    );
}

/// Wraps `data` in a gzip member, with the CRC-32 and size trailer [`gunzip`] checks.
///
/// The member is a reversible encoding of `data`, so it is a [`Zeroizing`] buffer too, and
/// it moves into a bigger one rather than growing in place.
pub(crate) fn gzip_compress(data: &[u8]) -> Zeroizing<Vec<u8>> {
    const HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    // The header and trailer, and a guess at the deflated size.
    let mut member = Zeroizing::new(Vec::with_capacity(HEADER.len() + 8 + data.len() / 2 + 64));
    member.extend_from_slice(&HEADER);
    deflate_wiping_the_compressor(data, &mut member);
    append_wiping_growth(&mut member, &crc32fast::hash(data).to_le_bytes());
    // The trailer holds the size modulo 2^32, as RFC 1952 says.
    append_wiping_growth(&mut member, &(data.len() as u32).to_le_bytes());
    member
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `printf hello | gzip -n`: a public known answer. The trailer holds the CRC-32 of
    /// "hello" (0x3610a686) and the size 5.
    const HELLO_GZIP: [u8; 25] = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn inflates_a_gzip_member_made_by_the_gzip_tool() {
        let output = gunzip(&HELLO_GZIP, 1024).unwrap();
        assert_eq!(output.as_slice(), b"hello");
    }

    #[test]
    fn round_trips_data_larger_than_the_first_buffer() {
        let data: Vec<u8> =
            (0..200_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        let packed = gzip_compress(&data);
        assert_eq!(gunzip(&packed, 1 << 20).unwrap().as_slice(), data.as_slice());
    }

    #[test]
    fn the_wiping_compressor_writes_the_stream_compress_to_vec_writes() {
        let noise: Vec<u8> =
            (0..70_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        for (name, data) in [
            ("empty", Vec::new()),
            ("short", b"-----BEGIN OPENSSH PRIVATE KEY-----".to_vec()),
            ("repeated", vec![7u8; 100_000]),
            ("noise past the window", noise),
        ] {
            let mut ours = Zeroizing::new(Vec::new());
            deflate_wiping_the_compressor(&data, &mut ours);
            let theirs = miniz_oxide::deflate::compress_to_vec(&data, 6);
            assert_eq!(
                ours.as_slice(),
                theirs.as_slice(),
                "(deflate of {name} data): expected the stream compress_to_vec writes"
            );
        }
    }

    #[test]
    fn skips_the_optional_header_fields() {
        // FEXTRA (2 bytes "ab"), FNAME "n", FCOMMENT "c", FHCRC: flags 0x1e.
        let mut member = vec![0x1f, 0x8b, 8, 0x1e, 0, 0, 0, 0, 0, 3];
        member.extend([2, 0, b'a', b'b']);
        member.extend([b'n', 0]);
        member.extend([b'c', 0]);
        member.extend([0x12, 0x34]);
        member.extend(&HELLO_GZIP[10..]);
        assert_eq!(gunzip(&member, 64).unwrap().as_slice(), b"hello");
    }

    #[test]
    fn a_bomb_is_refused_at_the_cap() {
        let packed = gzip_compress(&vec![0u8; 8 << 20]);
        assert!(packed.len() < 64 << 10, "zeros compress about 1000 to 1");
        let error = gunzip(&packed, 1 << 20).unwrap_err();
        assert_eq!(
            error,
            KdbxError::LimitExceeded {
                what: "decompressed payload bytes",
                limit: 1 << 20,
                received: "more than the cap".to_owned()
            }
        );
    }

    #[test]
    fn output_exactly_at_the_cap_is_accepted() {
        let packed = gzip_compress(&[7u8; 5000]);
        assert_eq!(gunzip(&packed, 5000).unwrap().len(), 5000);
        assert!(matches!(gunzip(&packed, 4999), Err(KdbxError::LimitExceeded { .. })));
    }

    #[test]
    fn a_changed_trailer_is_named() {
        let mut crc_off = HELLO_GZIP;
        crc_off[17] ^= 1;
        assert_eq!(
            gunzip(&crc_off, 64).unwrap_err().to_string(),
            "(gzip CRC-32): expected 3610a687 | received: 3610a686"
        );
        let mut size_off = HELLO_GZIP;
        size_off[21] = 6;
        assert_eq!(
            gunzip(&size_off, 64).unwrap_err().to_string(),
            "(gzip size): expected 6 bytes | received: 5 bytes"
        );
    }

    #[test]
    fn a_truncated_member_is_corrupt_wherever_it_ends() {
        for length in 0..HELLO_GZIP.len() {
            let error = gunzip(&HELLO_GZIP[..length], 64).unwrap_err();
            assert!(matches!(error, KdbxError::Corrupt { .. }), "cut at {length}: {error}");
        }
    }

    #[test]
    fn rejects_a_wrong_magic_method_and_reserved_flags() {
        let mut bad = HELLO_GZIP;
        bad[0] = 0x1e;
        assert_eq!(
            gunzip(&bad, 64).unwrap_err().to_string(),
            "(gzip magic): expected 1f8b | received: 1e8b"
        );
        let mut method = HELLO_GZIP;
        method[2] = 7;
        assert_eq!(
            gunzip(&method, 64).unwrap_err().to_string(),
            "(gzip method): expected 8 (deflate) | received: 7"
        );
        let mut flags = HELLO_GZIP;
        flags[3] = 0x20;
        assert_eq!(
            gunzip(&flags, 64).unwrap_err().to_string(),
            "(gzip flags): expected reserved bits 5 to 7 clear | received: 0x20"
        );
    }
}
