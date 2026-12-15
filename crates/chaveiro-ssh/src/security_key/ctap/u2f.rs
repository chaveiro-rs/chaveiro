// SPDX-License-Identifier: GPL-3.0-or-later

//! CTAP1 (U2F): the `U2F_AUTHENTICATE` command of a security key that speaks no CTAP2.
//!
//! The device signs `application hash | flags | counter | challenge hash`, which is the
//! authenticator data and the client data hash a CTAP2 assertion signs, in the same order.
//! So an answer becomes an [`Assertion`] by writing the application hash, the flags and the
//! counter in front, and the SSH signature is the same as for CTAP2.

use sha2::{Digest, Sha256};

use crate::security_key::{Assertion, AuthenticatorError};

/// Check only (`0x07`): the device says whether it knows the key handle, and signs nothing.
pub const CONTROL_CHECK_ONLY: u8 = 0x07;
/// Enforce user presence and sign (`0x03`): the device signs once it is touched, and says
/// that a touch is needed until then.
pub const CONTROL_ENFORCE_PRESENCE: u8 = 0x03;
/// Sign without a touch (`0x08`): for a key made with `no-touch-required`.
pub const CONTROL_NO_PRESENCE: u8 = 0x08;

/// The longest key handle the command carries: its length is one byte.
const MAX_KEY_HANDLE: usize = 255;

/// The status word `SW_NO_ERROR`.
const SW_NO_ERROR: u16 = 0x9000;
/// The status word `SW_CONDITIONS_NOT_SATISFIED`: a touch is needed, or for a check, the key
/// handle is known.
const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
/// The status word `SW_WRONG_DATA`: the device does not know the key handle.
const SW_WRONG_DATA: u16 = 0x6a80;

/// The `U2F_AUTHENTICATE` command as `CTAPHID_MSG` carries it: an APDU in its extended
/// length form, with the key handle in the data.
///
/// # Errors
///
/// [`AuthenticatorError::Failed`] for a key handle longer than 255 bytes, which U2F cannot
/// carry.
pub fn encode_authenticate(
    control: u8,
    challenge: &[u8; 32],
    application: &str,
    key_handle: &[u8],
) -> Result<Vec<u8>, AuthenticatorError> {
    if key_handle.len() > MAX_KEY_HANDLE {
        return Err(AuthenticatorError::Failed(format!(
            "(U2F key handle): expected at most {MAX_KEY_HANDLE} bytes | received: {} bytes",
            key_handle.len()
        )));
    }
    let data_length = 32 + 32 + 1 + key_handle.len();
    // The length fits sixteen bits: 320 at most.
    let [high, low] = u16::try_from(data_length).unwrap_or(u16::MAX).to_be_bytes();
    let mut apdu = vec![0x00, 0x02, control, 0x00, 0x00, high, low];
    apdu.extend_from_slice(challenge);
    apdu.extend_from_slice(&Sha256::digest(application.as_bytes()));
    apdu.push(u8::try_from(key_handle.len()).unwrap_or(u8::MAX));
    apdu.extend_from_slice(key_handle);
    // The expected length, as two bytes: any.
    apdu.extend_from_slice(&[0x00, 0x00]);
    Ok(apdu)
}

/// What a device answered to `U2F_AUTHENTICATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// It signed: the flags byte, the counter and the DER signature.
    Signed {
        /// The user-presence byte: 1 after a touch.
        flags: u8,
        /// The signature counter, big-endian.
        counter: [u8; 4],
        /// The ECDSA signature in DER.
        signature: Vec<u8>,
    },
    /// The device needs a touch (or, for a check, knows the key handle).
    ConditionsNotSatisfied,
    /// The device does not know the key handle.
    WrongData,
}

/// Reads the answer to `U2F_AUTHENTICATE`.
///
/// # Errors
///
/// [`AuthenticatorError::Failed`] for an answer without a status word, a signature that is
/// too short to hold its fields, and a status the command does not define.
pub fn parse_authenticate(answer: &[u8]) -> Result<Reply, AuthenticatorError> {
    let failed = |received: String| {
        AuthenticatorError::Failed(format!(
            "(U2F answer): expected a signature | received: {received}"
        ))
    };
    let split = answer.len().saturating_sub(2);
    let (Some(body), Some(status)) =
        (answer.get(..split), answer.get(split..).filter(|status| status.len() == 2))
    else {
        return Err(failed(format!("{} bytes, too few for a status word", answer.len())));
    };
    let status = status.iter().fold(0u16, |sum, byte| sum << 8 | u16::from(*byte));
    match status {
        SW_NO_ERROR => {
            // Flags (1), counter (4), then the signature.
            let (Some(&flags), Some(counter), Some(signature)) =
                (body.first(), body.get(1..5), body.get(5..).filter(|rest| !rest.is_empty()))
            else {
                return Err(failed(format!(
                    "{} bytes, too few for flags, counter and signature",
                    body.len()
                )));
            };
            let mut counter_bytes = [0u8; 4];
            for (slot, byte) in counter_bytes.iter_mut().zip(counter) {
                *slot = *byte;
            }
            Ok(Reply::Signed { flags, counter: counter_bytes, signature: signature.to_vec() })
        }
        SW_CONDITIONS_NOT_SATISFIED => Ok(Reply::ConditionsNotSatisfied),
        SW_WRONG_DATA => Ok(Reply::WrongData),
        other => Err(failed(format!("status word {other:#06x}"))),
    }
}

impl Reply {
    /// The assertion a signed answer makes for `application`, or `None` for any other
    /// answer.
    #[must_use]
    pub fn into_assertion(self, application: &str) -> Option<Assertion> {
        let Self::Signed { flags, counter, signature } = self else {
            return None;
        };
        let mut authenticator_data = Sha256::digest(application.as_bytes()).to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&counter);
        Some(Assertion { authenticator_data, signature })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_is_an_extended_length_apdu_with_the_hashes_and_the_handle() {
        let apdu =
            encode_authenticate(CONTROL_ENFORCE_PRESENCE, &[0x22; 32], "ssh:", &[0xaa, 0xbb, 0xcc])
                .unwrap();

        let mut expected = vec![0x00, 0x02, 0x03, 0x00, 0x00, 0x00, 68];
        expected.extend_from_slice(&[0x22; 32]);
        expected.extend_from_slice(&Sha256::digest(b"ssh:"));
        expected.extend_from_slice(&[3, 0xaa, 0xbb, 0xcc]);
        expected.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(apdu, expected);
    }

    #[test]
    fn the_control_byte_is_the_one_given_and_a_long_handle_has_a_long_length() {
        for control in [CONTROL_CHECK_ONLY, CONTROL_ENFORCE_PRESENCE, CONTROL_NO_PRESENCE] {
            let apdu = encode_authenticate(control, &[0; 32], "ssh:", &[1; 255]).unwrap();
            assert_eq!(apdu.get(2), Some(&control));
            // 32 + 32 + 1 + 255 = 320 = 0x0140.
            assert_eq!(apdu.get(5..7), Some(&[0x01, 0x40][..]));
            assert_eq!(apdu.len(), 7 + 320 + 2);
        }
    }

    #[test]
    fn a_key_handle_longer_than_255_bytes_is_refused_with_its_length() {
        let error =
            encode_authenticate(CONTROL_CHECK_ONLY, &[0; 32], "ssh:", &[1; 256]).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("received: 256 bytes")),
            "received: {error:?}"
        );
    }

    #[test]
    fn a_signed_answer_gives_the_flags_the_counter_and_the_signature() {
        let mut answer = vec![0x01, 0, 0, 1, 2];
        answer.extend_from_slice(&[0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06]);
        answer.extend_from_slice(&[0x90, 0x00]);

        let reply = parse_authenticate(&answer).unwrap();

        assert_eq!(
            reply,
            Reply::Signed {
                flags: 1,
                counter: [0, 0, 1, 2],
                signature: vec![0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06],
            }
        );
    }

    #[test]
    fn a_signed_answer_becomes_the_assertion_a_ctap2_device_would_give() {
        let reply = Reply::Signed { flags: 1, counter: [0, 0, 0, 9], signature: vec![7, 7] };

        let assertion = reply.into_assertion("ssh:").unwrap();

        let mut expected = Sha256::digest(b"ssh:").to_vec();
        expected.extend_from_slice(&[1, 0, 0, 0, 9]);
        assert_eq!(assertion.authenticator_data, expected);
        assert_eq!(assertion.signature, vec![7, 7]);
        assert_eq!(Reply::WrongData.into_assertion("ssh:"), None);
        assert_eq!(Reply::ConditionsNotSatisfied.into_assertion("ssh:"), None);
    }

    #[test]
    fn the_status_words_of_the_command_are_told_apart() {
        assert_eq!(parse_authenticate(&[0x69, 0x85]).unwrap(), Reply::ConditionsNotSatisfied);
        assert_eq!(parse_authenticate(&[0x6a, 0x80]).unwrap(), Reply::WrongData);
    }

    #[test]
    fn an_answer_too_short_or_with_another_status_is_refused_with_what_it_was() {
        for (answer, reason) in [
            (&[][..], "0 bytes, too few for a status word"),
            (&[0x90][..], "1 bytes, too few for a status word"),
            (&[0x90, 0x00][..], "0 bytes, too few for flags, counter and signature"),
            (&[1, 0, 0, 0, 1, 0x90, 0x00][..], "5 bytes, too few for flags, counter and signature"),
            (&[0x67, 0x00][..], "status word 0x6700"),
            (&[0x6d, 0x00][..], "status word 0x6d00"),
        ] {
            let error = parse_authenticate(answer).unwrap_err();
            assert!(
                matches!(&error, AuthenticatorError::Failed(message) if message.contains(reason)),
                "({answer:02x?}): expected {reason} | received: {error:?}"
            );
        }
    }
}
