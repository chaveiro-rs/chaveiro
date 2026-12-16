// SPDX-License-Identifier: GPL-3.0-or-later

//! Text in the system's ANSI code page, for a reader that decodes a pipe that way.
//!
//! The programs write UTF-8 to a pipe or a file, which is what the tools that read JSON
//! and secrets from them expect, and a terminal gets the text as UTF-16 whatever its code
//! page. Windows Installer's `WixQuietExec` is the exception that needs this module: it
//! reads what a custom action's command prints as the ANSI code page (the one of
//! `GetACP`, 1252 on a Western European system) and writes it to the install log. It is not
//! the code page of the console (`GetConsoleOutputCP`, the OEM one, 850 there) that
//! PowerShell and `cmd` decode a pipe with, so one setting could not serve both: a program
//! writes this only when asked to.
//!
//! A character the code page lacks becomes the nearest one it has, or `?`: the text is for a
//! person reading a log, never for a program to parse.

#![allow(unsafe_code)]

/// `text` in the system's ANSI code page. On a system without one (anything but Windows) it
/// is the UTF-8 the programs always write.
#[must_use]
pub fn to_ansi_code_page(text: &str) -> Vec<u8> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::GetACP;

        // SAFETY: `GetACP` takes no argument and reads no memory of ours.
        let code_page = unsafe { GetACP() };
        to_code_page(text, code_page).unwrap_or_else(|| text.as_bytes().to_vec())
    }
    #[cfg(not(windows))]
    {
        text.as_bytes().to_vec()
    }
}

/// `text` in the code page numbered `code_page`; `None` when Windows refuses the
/// conversion, as it does for a code page this system does not have.
#[cfg(windows)]
fn to_code_page(text: &str, code_page: u32) -> Option<Vec<u8>> {
    use windows_sys::Win32::Globalization::WideCharToMultiByte;

    let wide: Vec<u16> = text.encode_utf16().collect();
    if wide.is_empty() {
        return Some(Vec::new());
    }
    let wide_length = i32::try_from(wide.len()).ok()?;
    // The first call asks how many bytes the result takes: no output buffer is given.
    // SAFETY: `wide` is alive for the call and holds `wide_length` units; a null output
    // buffer with a size of 0 only asks for the size, and the defaults are not used.
    let size = unsafe {
        WideCharToMultiByte(
            code_page,
            0,
            wide.as_ptr(),
            wide_length,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    let capacity = usize::try_from(size).ok().filter(|capacity| *capacity > 0)?;
    let mut bytes = vec![0_u8; capacity];
    // SAFETY: as above, and `bytes` holds the `size` bytes the call may write.
    let written = unsafe {
        WideCharToMultiByte(
            code_page,
            0,
            wide.as_ptr(),
            wide_length,
            bytes.as_mut_ptr(),
            size,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    bytes.truncate(usize::try_from(written).ok().filter(|written| *written > 0)?);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_ascii_is_the_same_in_every_encoding() {
        let text = "The agent is not running.\n";
        assert_eq!(
            to_ansi_code_page(text),
            text.as_bytes(),
            "(ascii text): expected the bytes of the text itself"
        );
    }

    #[test]
    fn empty_text_is_empty() {
        assert!(to_ansi_code_page("").is_empty(), "(empty text): expected no bytes");
    }

    #[cfg(not(windows))]
    #[test]
    fn without_an_ansi_code_page_the_text_stays_utf8() {
        let text = "O agente não está em execução.\n";
        assert_eq!(to_ansi_code_page(text), text.as_bytes());
    }

    #[cfg(windows)]
    mod windows_code_pages {
        use super::super::*;

        const WESTERN_EUROPEAN: u32 = 1252;
        const OEM_MULTILINGUAL_LATIN: u32 = 850;
        const UTF8: u32 = 65001;

        #[test]
        fn portuguese_accents_take_the_byte_each_code_page_gives_them() {
            let text = "não está em execução";
            // ã is 0xE3, á 0xE1, ç 0xE7 in 1252; the OEM page 850 puts them elsewhere, which
            // is why a program cannot write one encoding for both readers.
            assert_eq!(
                to_code_page(text, WESTERN_EUROPEAN).as_deref(),
                Some(&b"n\xE3o est\xE1 em execu\xE7\xE3o"[..]),
                "(text {text:?} in code page 1252): expected one byte per accented letter"
            );
            assert_eq!(
                to_code_page(text, OEM_MULTILINGUAL_LATIN).as_deref(),
                Some(&b"n\xC6o est\xA0 em execu\x87\xC6o"[..]),
                "(text {text:?} in code page 850): expected the OEM bytes"
            );
            assert_eq!(
                to_code_page(text, UTF8).as_deref(),
                Some(text.as_bytes()),
                "(text {text:?} in code page 65001): expected UTF-8"
            );
        }

        #[test]
        fn a_letter_the_code_page_lacks_becomes_a_substitute_and_the_rest_survives() {
            let converted = to_code_page("a\u{0416}b", WESTERN_EUROPEAN)
                .expect("(Cyrillic letter in 1252): expected a conversion with a substitute");
            assert_eq!(converted.len(), 3, "(converted {converted:?}): expected one byte each");
            assert_eq!((converted[0], converted[2]), (b'a', b'b'));
        }

        #[test]
        fn a_code_page_the_system_does_not_have_is_refused() {
            assert_eq!(
                to_code_page("text", 4_000_000_000),
                None,
                "(code page 4000000000): expected a refusal"
            );
        }

        #[test]
        fn the_system_code_page_is_the_one_asked_for() {
            let text = "não";
            // SAFETY: `GetACP` takes no argument.
            let code_page = unsafe { windows_sys::Win32::Globalization::GetACP() };
            assert_eq!(Some(to_ansi_code_page(text)), to_code_page(text, code_page));
        }
    }
}
