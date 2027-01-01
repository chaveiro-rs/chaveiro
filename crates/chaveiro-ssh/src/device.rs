// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys whose private half stays in a device: a FIDO security key, a TPM, a Secure Enclave.
//!
//! Such a key has nothing for a [`crate::key::KeySource`] to return. The agent lists it by
//! its public half and hands each approved request to its [`SigningSource`], which asks the
//! device for the signature. Nothing secret passes through the agent, so nothing is
//! retained or sealed for it; the device asks for its own touch or PIN.

use std::fmt;

use chaveiro_ssh_parse::SignFlags;
use chaveiro_ssh_parse::wire::Writer;
use signature::Verifier;
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{PublicKey, Signature};

use crate::key::{KeyError, PublicKeyInfo};
use crate::security_key::pin::PinAsker;

/// The algorithm name of the ECDSA P-256 keys and signatures of a TPM and a Secure Enclave.
pub(crate) const ECDSA_P256_ALGORITHM: &str = "ecdsa-sha2-nistp256";

/// The public key of the SEC1 point `point` an ECDSA P-256 key of a device has. `what` names
/// the device's key in the message.
///
/// # Errors
///
/// [`KeyError::Malformed`] for bytes that are not a P-256 point.
pub(crate) fn ecdsa_p256_public_key(point: &[u8], what: &str) -> Result<PublicKeyInfo, KeyError> {
    // OpenSSH takes the uncompressed form only (`04 || x || y`), and `ssh-key` would pass a
    // compressed point into the listed key, which sshd then refuses.
    if point.first() != Some(&0x04) {
        return Err(KeyError::Malformed(format!(
            "({what}): expected a P-256 point | received: not an uncompressed point (first byte {:?})",
            point.first()
        )));
    }
    let key = EcdsaPublicKey::from_sec1_bytes(point).map_err(|error| {
        KeyError::Malformed(format!("({what}): expected a P-256 point | received: {error}"))
    })?;
    if !matches!(key, EcdsaPublicKey::NistP256(_)) {
        return Err(KeyError::Malformed(format!(
            "({what}): expected a P-256 point | received: another curve"
        )));
    }
    PublicKeyInfo::new(&PublicKey::from(KeyData::Ecdsa(key)))
}

/// The blob of an SSH ECDSA signature (RFC 5656 section 3.1.2): `r` and `s`, unsigned and
/// big-endian, each as an `mpint`.
pub(crate) fn ecdsa_signature_blob(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    Writer::new(&mut blob).string(&mpint(r)).string(&mpint(s));
    blob
}

/// `integer`, an unsigned big-endian value, as the body of an SSH `mpint`: no leading zero
/// bytes, and one zero byte in front when the top bit is set so it does not read as
/// negative.
fn mpint(integer: &[u8]) -> Vec<u8> {
    let first_nonzero = integer.iter().position(|&byte| byte != 0).unwrap_or(integer.len());
    let digits = integer.get(first_nonzero..).unwrap_or_default();
    let mut encoded = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_some_and(|&byte| byte & 0x80 != 0) {
        encoded.push(0);
    }
    encoded.extend_from_slice(digits);
    encoded
}

/// An `ecdsa-sha2-nistp256` signature in SSH wire encoding: the algorithm name, then
/// [`ecdsa_signature_blob`] of `r` and `s`.
pub(crate) fn ecdsa_p256_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut signature = Vec::new();
    Writer::new(&mut signature)
        .string(ECDSA_P256_ALGORITHM.as_bytes())
        .string(&ecdsa_signature_blob(r, s));
    signature
}

/// The integers `r` and `s` of the X9.62 signature `der`
/// (`SEQUENCE { INTEGER r, INTEGER s }`), big-endian and without DER's sign byte.
///
/// # Errors
///
/// What `der` has instead of exactly one such sequence of two positive integers, as the text
/// after `received:`.
pub(crate) fn ecdsa_integers_of_der(der: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let (sequence, trailing) = der_element(der, 0x30)?;
    if !trailing.is_empty() {
        return Err(format!("{} bytes after the sequence", trailing.len()));
    }
    let (r, rest) = der_element(sequence, 0x02)?;
    let (s, rest) = der_element(rest, 0x02)?;
    if !rest.is_empty() {
        return Err(format!("{} bytes after s", rest.len()));
    }
    let r = der_unsigned(r).map_err(|reason| format!("r is {reason}"))?;
    let s = der_unsigned(s).map_err(|reason| format!("s is {reason}"))?;
    Ok((r, s))
}

/// The DER integer's value without its sign byte: `Err` for an empty or negative one.
fn der_unsigned(integer: &[u8]) -> Result<&[u8], String> {
    match integer {
        [] => Err("an INTEGER of no bytes".to_owned()),
        [first, ..] if first & 0x80 != 0 => Err("a negative INTEGER".to_owned()),
        [0, rest @ ..] if !rest.is_empty() => Ok(rest),
        all => Ok(all),
    }
}

/// Reads one DER element of `tag` at the front of `input`: its content and what follows.
fn der_element(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (&found, rest) = input.split_first().ok_or("nothing where a DER element should be")?;
    if found != tag {
        return Err(format!("tag {found:#04x} where {tag:#04x} should be"));
    }
    let (&first, rest) = rest.split_first().ok_or("a DER element without a length")?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&length, rest) = rest.split_first().ok_or("a DER length cut short")?;
            if length < 0x80 {
                return Err("a long-form length that fits the short form".to_owned());
            }
            (usize::from(length), rest)
        }
        other => return Err(format!("a DER length byte {other:#04x}, more than a signature has")),
    };
    if rest.len() < length {
        return Err(format!("{length} bytes of content in {}", rest.len()));
    }
    Ok(rest.split_at(length))
}

/// Checks `signature`, in SSH wire encoding, over `data` with the public key `listed`, as
/// `sshd` will.
///
/// # Errors
///
/// The reason sshd would not take it, as the text after `received:`.
pub(crate) fn verify_as_sshd_does(
    listed: &PublicKeyInfo,
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let public_key = PublicKey::from_bytes(&listed.blob).map_err(|error| error.to_string())?;
    let signature = Signature::try_from(signature).map_err(|error| error.to_string())?;
    public_key.key_data().verify(data, &signature).map_err(|error| error.to_string())
}

/// A key that its device signs with.
pub trait SigningSource: Send + Sync {
    /// Asks the device to sign `data`, the bytes of an ssh-agent sign request, and returns
    /// the signature in SSH wire encoding. `flags` are the request's; only RSA keys read
    /// them, so a device of another algorithm may ignore them.
    ///
    /// The call may wait for the user to touch the device or answer its prompt, for as
    /// long as the device's own timeout allows. `cancelled` returns true once the client
    /// has gone; a source polls it while it waits and gives up when it does. The agent
    /// discards whatever answer comes after that.
    ///
    /// # Errors
    ///
    /// [`DeviceError`] says whether the device was missing, the user refused or did not
    /// answer in time, the key changed or could not be read, the data is not one this key
    /// may sign, or the device failed.
    fn sign(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, DeviceError>;

    /// [`Self::sign`] for a caller that can ask the user for a PIN, through `pins`, if the
    /// device wants one. A source whose device never asks for a PIN keeps this default.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    fn sign_asking(
        &self,
        data: &[u8],
        flags: SignFlags,
        cancelled: &dyn Fn() -> bool,
        _pins: &dyn PinAsker,
    ) -> Result<Vec<u8>, DeviceError> {
        self.sign(data, flags, cancelled)
    }
}

/// Why a device gave no signature. Each variant holds the whole message for the user, in
/// the form `(what): expected X | received: Y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    /// No device that holds the key could be reached: it is unplugged, or the one that is
    /// plugged in does not hold this key.
    Missing(String),
    /// The user said no: cancelled the system prompt, or the device refused.
    Refused(String),
    /// Nobody answered the device before it gave up.
    TimedOut(String),
    /// What backs the key is no longer the key that was listed, such as a file replaced
    /// by one for another key, or a signature the listed key does not verify. Nothing is
    /// signed with a key the user did not see.
    KeyChanged(String),
    /// What backs the key could not be read, such as a file that was deleted.
    KeyUnavailable(String),
    /// The key may not sign this data: a security key made for a web application signs
    /// only SSH logins and `ssh-keygen -Y` signatures, so a web site's challenge cannot be
    /// passed through the agent.
    NotSshData(String),
    /// Anything else: the device answered with an error, or its answer did not parse.
    Failed(String),
}

impl DeviceError {
    /// Stable identifier of the reason, as written to the audit log.
    #[must_use]
    pub const fn audit_reason(&self) -> &'static str {
        match self {
            Self::Missing(_) => "device-missing",
            Self::Refused(_) => "device-refused",
            Self::TimedOut(_) => "device-timeout",
            Self::KeyChanged(_) => "key-changed",
            Self::KeyUnavailable(_) => "key-unavailable",
            Self::NotSshData(_) => "not-ssh-data",
            Self::Failed(_) => "device-failed",
        }
    }

    /// The outcome the audit log gives the request: the data refused by the key's own
    /// restriction is refused, anything else failed.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(self, Self::NotSshData(_))
    }
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(message)
            | Self::Refused(message)
            | Self::TimedOut(message)
            | Self::KeyChanged(message)
            | Self::KeyUnavailable(message)
            | Self::NotSshData(message)
            | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DeviceError {}

#[cfg(test)]
pub(crate) mod ssh_keygen_interop;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ecdsa_blob_is_r_and_s_as_mpints() {
        // The top bit of r is set, so it gains a zero byte; s loses its leading zero.
        assert_eq!(
            ecdsa_signature_blob(&[0x80, 0x01], &[0x00, 0x05]),
            [0, 0, 0, 3, 0x00, 0x80, 0x01, 0, 0, 0, 1, 0x05]
        );
    }

    #[test]
    fn an_mpint_has_no_leading_zero_and_gains_one_before_a_top_bit() {
        for (integer, expected) in [
            (&[0x00, 0x80, 0x01][..], &[0x00, 0x80, 0x01][..]),
            (&[0x00, 0x00, 0x7f], &[0x7f]),
            (&[0x80], &[0x00, 0x80]),
            (&[0x00], &[]),
        ] {
            assert_eq!(mpint(integer), expected, "(integer {integer:02x?})");
        }
    }

    #[test]
    fn a_p256_signature_is_its_name_and_its_blob() {
        let expected = [
            &[0, 0, 0, 19][..],
            b"ecdsa-sha2-nistp256",
            &[0, 0, 0, 10],
            &[0, 0, 0, 1, 7],
            &[0, 0, 0, 1, 9],
        ];
        assert_eq!(ecdsa_p256_signature(&[7], &[9]), expected.concat());
    }

    #[test]
    fn der_gives_two_positive_integers_or_the_reason_it_does_not() {
        // The top bit of r is set, so DER puts a zero in front, which is not part of r.
        let signature = [0x30, 0x08, 0x02, 0x03, 0x00, 0x80, 0x01, 0x02, 0x01, 0x05];
        let integers = (&[0x80, 0x01][..], &[0x05][..]);
        assert_eq!(ecdsa_integers_of_der(&signature), Ok(integers));
        // The one-byte long form, for a sequence that needs it.
        let r = [0x41; 0x7c];
        let long = [&[0x30, 0x81, 0x81, 0x02, 0x7c][..], &r, &[0x02, 0x01, 0x05]].concat();
        assert_eq!(ecdsa_integers_of_der(&long), Ok((&r[..], &[0x05][..])));

        for (broken, reason) in [
            (&[][..], "nothing where a DER element should be"),
            (&[0x31, 0x00], "tag 0x31 where 0x30 should be"),
            (&[0x30, 0x03, 0x02, 0x01], "3 bytes of content in 2"),
            (&[0x30, 0x82, 0x00, 0x00], "a DER length byte 0x82, more than a signature has"),
            (&[0x30, 0x81, 0x06], "a long-form length that fits the short form"),
            (&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x05], "r is a negative INTEGER"),
            (&[0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00], "s is an INTEGER of no bytes"),
        ] {
            let received = ecdsa_integers_of_der(broken);
            assert_eq!(received, Err(reason.to_owned()), "(DER {broken:02x?})");
        }
    }

    #[test]
    fn every_device_error_has_its_own_audit_reason_and_shows_its_message() {
        let errors = [
            DeviceError::Missing("(security key): expected a device | received: none".into()),
            DeviceError::Refused("refused".into()),
            DeviceError::TimedOut("timed out".into()),
            DeviceError::KeyChanged("changed".into()),
            DeviceError::KeyUnavailable("unreadable".into()),
            DeviceError::NotSshData("not ssh".into()),
            DeviceError::Failed("failed".into()),
        ];
        let reasons: Vec<&str> = errors.iter().map(DeviceError::audit_reason).collect();
        assert_eq!(
            reasons,
            [
                "device-missing",
                "device-refused",
                "device-timeout",
                "key-changed",
                "key-unavailable",
                "not-ssh-data",
                "device-failed"
            ]
        );
        let refusals: Vec<&str> = errors
            .iter()
            .filter(|error| error.is_refusal())
            .map(DeviceError::audit_reason)
            .collect();
        assert_eq!(refusals, ["not-ssh-data"], "(refused, not failed): expected only not-ssh-data");
        assert_eq!(
            errors[0].to_string(),
            "(security key): expected a device | received: none",
            "(display): expected the message as given"
        );
    }
}
