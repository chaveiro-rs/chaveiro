// SPDX-License-Identifier: GPL-3.0-or-later

//! The two CTAP2 commands a security key's signature needs: `authenticatorGetAssertion`, and
//! `authenticatorGetInfo` to learn whether the device can check the user by itself.
//!
//! A command is its byte followed by a CBOR map; an answer is a status byte followed by a
//! CBOR map. Everything here is a function of bytes, so it is tested without a device.

use super::cbor::{self, Value};
use crate::security_key::{Assertion, AuthenticatorError};

/// `authenticatorGetAssertion`.
pub const COMMAND_GET_ASSERTION: u8 = 0x02;
/// `authenticatorGetInfo`.
pub const COMMAND_GET_INFO: u8 = 0x04;

/// The `authenticatorGetAssertion` request for one credential.
///
/// What OpenSSH's `sk-usbhid` asks through libfido2: the application as relying party, the
/// SHA-256 of the data as client data hash, the key handle as the one allowed credential,
/// and the options `up` and `uv` from the key's flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetAssertionRequest<'a> {
    /// The relying party ID: the key's application.
    pub rp_id: &'a str,
    /// What the device signs after the authenticator data.
    pub client_data_hash: [u8; 32],
    /// The credential ID: the key handle.
    pub credential_id: &'a [u8],
    /// The option `up`: whether the device asks for a touch. Without it the device signs
    /// at once, which is also how a check for the credential is made without a touch.
    pub user_presence: bool,
    /// The option `uv`, sent when true: the device checks the user itself, with a biometric.
    pub user_verification: bool,
    /// The proof of a PIN the device accepted, for a key that checks the user with one.
    pub pin_uv_auth: Option<PinUvAuth>,
}

/// What a `pinUvAuthToken` makes of a request: the `pinUvAuthParam` and the number of the
/// protocol it was made with. Neither is secret: the parameter is a MAC of this request's
/// client data hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinUvAuth {
    /// The PIN/UV auth protocol, 1 or 2.
    pub protocol: u64,
    /// The `pinUvAuthParam`.
    pub param: Vec<u8>,
}

impl GetAssertionRequest<'_> {
    /// The command as `CTAPHID_CBOR` carries it: the command byte and its parameters.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let credential = Value::Map(vec![
            (Value::Text("type".to_owned()), Value::Text("public-key".to_owned())),
            (Value::Text("id".to_owned()), Value::Bytes(self.credential_id.to_vec())),
        ]);
        let mut options = vec![(Value::Text("up".to_owned()), Value::Bool(self.user_presence))];
        if self.user_verification {
            options.push((Value::Text("uv".to_owned()), Value::Bool(true)));
        }
        let mut entries = vec![
            (Value::Unsigned(1), Value::Text(self.rp_id.to_owned())),
            (Value::Unsigned(2), Value::Bytes(self.client_data_hash.to_vec())),
            (Value::Unsigned(3), Value::Array(vec![credential])),
            (Value::Unsigned(5), Value::Map(options)),
        ];
        if let Some(auth) = &self.pin_uv_auth {
            entries.push((Value::Unsigned(6), Value::Bytes(auth.param.clone())));
            entries.push((Value::Unsigned(7), Value::Unsigned(auth.protocol)));
        }
        let parameters = Value::Map(entries);
        let mut command = vec![COMMAND_GET_ASSERTION];
        command.extend_from_slice(&cbor::encode(&parameters));
        command
    }
}

/// The CTAP2 status byte that starts every answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(pub u8);

impl Status {
    /// `CTAP2_OK`.
    pub const OK: Self = Self(0x00);
    /// `CTAP2_ERR_INVALID_CREDENTIAL`.
    pub const INVALID_CREDENTIAL: Self = Self(0x22);
    /// `CTAP2_ERR_PIN_INVALID`: the PIN was wrong, and the device counted the try.
    pub const PIN_INVALID: Self = Self(0x31);
    /// `CTAP2_ERR_PIN_BLOCKED`: the retries ran out; only a reset of the device helps.
    pub const PIN_BLOCKED: Self = Self(0x32);
    /// `CTAP2_ERR_PIN_AUTH_BLOCKED`: too many wrong tries since the device was plugged in;
    /// unplugging it and plugging it in again allows more.
    pub const PIN_AUTH_BLOCKED: Self = Self(0x34);
    /// `CTAP2_ERR_PIN_NOT_SET`: the device has no PIN.
    pub const PIN_NOT_SET: Self = Self(0x35);
    /// `CTAP2_ERR_OPERATION_DENIED`: the user refused, or the device does.
    pub const OPERATION_DENIED: Self = Self(0x27);
    /// `CTAP2_ERR_KEEPALIVE_CANCEL`: the request was cancelled with `CTAPHID_CANCEL`.
    pub const KEEPALIVE_CANCEL: Self = Self(0x2d);
    /// `CTAP2_ERR_NO_CREDENTIALS`: the device holds none of the credentials asked for.
    pub const NO_CREDENTIALS: Self = Self(0x2e);
    /// `CTAP2_ERR_USER_ACTION_TIMEOUT`: nobody touched the device.
    pub const USER_ACTION_TIMEOUT: Self = Self(0x2f);
    /// `CTAP2_ERR_UP_REQUIRED`: the device holds the credential and will not sign for it
    /// without a touch, which a request with `up` false asks it to do.
    pub const UP_REQUIRED: Self = Self(0x3b);

    /// The status's name in the specification, or `unknown`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self.0 {
            0x00 => "CTAP2_OK",
            0x01 => "CTAP1_ERR_INVALID_COMMAND",
            0x02 => "CTAP1_ERR_INVALID_PARAMETER",
            0x03 => "CTAP1_ERR_INVALID_LENGTH",
            0x04 => "CTAP1_ERR_INVALID_SEQ",
            0x05 => "CTAP1_ERR_TIMEOUT",
            0x06 => "CTAP1_ERR_CHANNEL_BUSY",
            0x11 => "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
            0x12 => "CTAP2_ERR_INVALID_CBOR",
            0x14 => "CTAP2_ERR_MISSING_PARAMETER",
            0x15 => "CTAP2_ERR_LIMIT_EXCEEDED",
            0x16 => "CTAP2_ERR_UNSUPPORTED_EXTENSION",
            0x22 => "CTAP2_ERR_INVALID_CREDENTIAL",
            0x27 => "CTAP2_ERR_OPERATION_DENIED",
            0x2a => "CTAP2_ERR_NO_OPERATION_PENDING",
            0x2b => "CTAP2_ERR_UNSUPPORTED_OPTION",
            0x2c => "CTAP2_ERR_INVALID_OPTION",
            0x2d => "CTAP2_ERR_KEEPALIVE_CANCEL",
            0x2e => "CTAP2_ERR_NO_CREDENTIALS",
            0x2f => "CTAP2_ERR_USER_ACTION_TIMEOUT",
            0x30 => "CTAP2_ERR_NOT_ALLOWED",
            0x31 => "CTAP2_ERR_PIN_INVALID",
            0x32 => "CTAP2_ERR_PIN_BLOCKED",
            0x33 => "CTAP2_ERR_PIN_AUTH_INVALID",
            0x34 => "CTAP2_ERR_PIN_AUTH_BLOCKED",
            0x35 => "CTAP2_ERR_PIN_NOT_SET",
            0x36 => "CTAP2_ERR_PUAT_REQUIRED",
            0x37 => "CTAP2_ERR_PIN_POLICY_VIOLATION",
            0x39 => "CTAP2_ERR_REQUEST_TOO_LARGE",
            0x3a => "CTAP2_ERR_ACTION_TIMEOUT",
            0x3b => "CTAP2_ERR_UP_REQUIRED",
            0x3c => "CTAP2_ERR_UV_BLOCKED",
            0x3f => "CTAP2_ERR_UV_INVALID",
            0x7f => "CTAP1_ERR_OTHER",
            _ => "unknown",
        }
    }

    /// Whether the status says the key needs its PIN or another check of the user.
    #[must_use]
    pub const fn needs_pin(self) -> bool {
        matches!(self.0, 0x31..=0x36 | 0x3c | 0x3f)
    }

    /// What the device saying `self` means to the agent.
    #[must_use]
    pub fn into_error(self) -> AuthenticatorError {
        match self {
            Self::NO_CREDENTIALS | Self::INVALID_CREDENTIAL => {
                AuthenticatorError::CredentialNotFound
            }
            Self::OPERATION_DENIED | Self::KEEPALIVE_CANCEL => AuthenticatorError::Cancelled,
            Self::USER_ACTION_TIMEOUT | Self(0x05 | 0x3a) => AuthenticatorError::TimedOut,
            status if status.needs_pin() => AuthenticatorError::Failed(format!(
                "the key needs its PIN (CTAP2 status {:#04x}, {}) and did not accept the request as it was sent",
                status.0,
                status.name()
            )),
            status => AuthenticatorError::Failed(format!(
                "CTAP2 status {:#04x} ({})",
                status.0,
                status.name()
            )),
        }
    }
}

/// The CBOR map after the status byte of an answer.
///
/// # Errors
///
/// What the status means, when it is not [`Status::OK`]; [`AuthenticatorError::Failed`]
/// for an answer without a status or with CBOR that is not a map.
pub fn answer_map(answer: &[u8]) -> Result<Value, AuthenticatorError> {
    let (&status, body) = answer.split_first().ok_or_else(|| {
        AuthenticatorError::Failed(
            "(CTAP2 answer): expected a status byte | received: an empty answer".to_owned(),
        )
    })?;
    if Status(status) != Status::OK {
        return Err(Status(status).into_error());
    }
    // An answer with no parameters has no CBOR at all.
    if body.is_empty() {
        return Ok(Value::Map(Vec::new()));
    }
    let map = cbor::decode(body).map_err(|error| AuthenticatorError::Failed(error.to_string()))?;
    if map.as_map().is_none() {
        return Err(AuthenticatorError::Failed(
            "(CTAP2 answer): expected a CBOR map | received: another kind of item".to_owned(),
        ));
    }
    Ok(map)
}

/// The assertion in an `authenticatorGetAssertion` answer: the authenticator data (key 2)
/// and the signature (key 3). The credential (1), the user (4), the number of credentials
/// (5) and the rest are not what an SSH signature carries.
///
/// # Errors
///
/// [`AuthenticatorError`] for a status other than OK, mapped by [`Status::into_error`], and
/// [`AuthenticatorError::Failed`] for an answer missing either part.
pub fn parse_assertion(answer: &[u8]) -> Result<Assertion, AuthenticatorError> {
    let map = answer_map(answer)?;
    let part = |key: u64, name: &str| {
        map.get_unsigned_key(key).and_then(Value::as_bytes).map(<[u8]>::to_vec).ok_or_else(|| {
            AuthenticatorError::Failed(format!(
                "(CTAP2 assertion): expected {name} as a byte string under key {key} | received: none"
            ))
        })
    };
    Ok(Assertion {
        authenticator_data: part(2, "the authenticator data")?,
        signature: part(3, "the signature")?,
    })
}

/// What an `authenticatorGetInfo` answer says about how the device checks the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The option `uv` is true: the device checks the user by itself, with a fingerprint
    /// reader or the like, which needs nothing from the agent.
    pub built_in_user_verification: bool,
    /// The option `clientPin`: `None` when the device has no PIN at all, `Some(false)` when
    /// it has one but none is set, `Some(true)` when a PIN is set.
    pub client_pin: Option<bool>,
    /// The option `pinUvAuthToken` is true: the device gives a token limited to the
    /// permissions asked for (CTAP 2.1), which the older `getPinToken` does not.
    pub token_permissions: bool,
    /// The PIN/UV auth protocols the device supports, by its own order of preference. Empty
    /// when it does not say, which means protocol 1.
    pub pin_uv_auth_protocols: Vec<u64>,
    /// `minPINLength` (key 0x0D): the fewest Unicode code points the device's PIN has, when
    /// it says. A device that does not say takes the 4 CTAP always asks for.
    pub min_pin_length: Option<u64>,
    /// The extension `credProtect` is listed: a credential can be made that the device admits
    /// to only in a request that verified the user.
    pub credential_protection: bool,
}

impl DeviceInfo {
    /// Whether the device may hold a `verify-required` credential and answer, to a request
    /// that did not verify the user, that it does not. It protects credentials, and has a
    /// way to verify the user, without which nobody could have used one.
    #[must_use]
    pub fn may_hide_a_credential(&self) -> bool {
        self.credential_protection
            && (self.built_in_user_verification || self.client_pin == Some(true))
    }
}

/// The parts of an `authenticatorGetInfo` answer that say how the device checks the user:
/// the extensions (key 2), the options (key 4) and the PIN/UV auth protocols (key 6).
///
/// # Errors
///
/// [`AuthenticatorError`] for a status other than OK or an answer that is not a map.
pub fn parse_device_info(answer: &[u8]) -> Result<DeviceInfo, AuthenticatorError> {
    let map = answer_map(answer)?;
    let option = |name: &str| {
        map.get_unsigned_key(4)
            .and_then(|options| options.get_text_key(name))
            .and_then(Value::as_bool)
    };
    let protocols = match map.get_unsigned_key(6) {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_unsigned).collect(),
        _ => Vec::new(),
    };
    let credential_protection = match map.get_unsigned_key(2) {
        Some(Value::Array(extensions)) => {
            extensions.contains(&Value::Text("credProtect".to_owned()))
        }
        _ => false,
    };
    Ok(DeviceInfo {
        // A device without the option has no built-in check.
        built_in_user_verification: option("uv").unwrap_or(false),
        client_pin: option("clientPin"),
        token_permissions: option("pinUvAuthToken").unwrap_or(false),
        pin_uv_auth_protocols: protocols,
        min_pin_length: map.get_unsigned_key(0x0d).and_then(Value::as_unsigned),
        credential_protection,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(user_presence: bool, user_verification: bool) -> Vec<u8> {
        GetAssertionRequest {
            rp_id: "ssh:",
            client_data_hash: [0x11; 32],
            credential_id: &[0xaa, 0xbb, 0xcc],
            user_presence,
            user_verification,
            pin_uv_auth: None,
        }
        .encode()
    }

    /// The request as bytes, written out from the CTAP2 specification's layout and not by
    /// the encoder: command 02, then a map of 4: 1 -> "ssh:", 2 -> 32 bytes, 3 -> one
    /// descriptor `{"id": h'aabbcc', "type": "public-key"}`, 5 -> `{"up": true}`.
    #[test]
    fn the_request_is_the_command_byte_and_the_canonical_map_of_the_specification() {
        let mut expected = vec![0x02, 0xa4];
        expected.extend_from_slice(&[0x01, 0x64, b's', b's', b'h', b':']);
        expected.extend_from_slice(&[0x02, 0x58, 0x20]);
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&[0x03, 0x81, 0xa2, 0x62, b'i', b'd', 0x43, 0xaa, 0xbb, 0xcc]);
        expected.extend_from_slice(&[0x64, b't', b'y', b'p', b'e', 0x6a]);
        expected.extend_from_slice(b"public-key");
        expected.extend_from_slice(&[0x05, 0xa1, 0x62, b'u', b'p', 0xf5]);

        assert_eq!(request(true, false), expected);
    }

    #[test]
    fn up_is_always_sent_and_uv_only_when_asked_for() {
        let silent = request(false, false);
        assert!(silent.ends_with(&[0x05, 0xa1, 0x62, b'u', b'p', 0xf4]), "received: {silent:02x?}");
        let verified = request(true, true);
        assert!(
            verified.ends_with(&[0x05, 0xa2, 0x62, b'u', b'p', 0xf5, 0x62, b'u', b'v', 0xf5]),
            "received: {verified:02x?}"
        );
        assert!(!request(true, false).windows(2).any(|pair| pair == b"uv"));
    }

    fn answer_with(status: u8, entries: Vec<(Value, Value)>) -> Vec<u8> {
        let mut answer = vec![status];
        answer.extend_from_slice(&cbor::encode(&Value::Map(entries)));
        answer
    }

    #[test]
    fn a_device_may_hide_a_credential_when_it_protects_them_and_can_verify_the_user() {
        let option = |name: &str, on| (Value::Text(name.to_owned()), Value::Bool(on));
        let extensions = |names: &[&str]| {
            Value::Array(names.iter().map(|name| Value::Text((*name).to_owned())).collect())
        };
        let cases = [
            (vec!["hmac-secret", "credProtect"], vec![option("clientPin", true)], true),
            (vec!["credProtect"], vec![option("uv", true)], true),
            (vec!["credProtect"], vec![option("clientPin", false), option("uv", false)], false),
            (vec!["credProtect"], vec![], false),
            (vec!["hmac-secret"], vec![option("clientPin", true)], false),
        ];
        for (listed, options, expected) in cases {
            let case = format!("(extensions {listed:?}, options {options:?})");
            let entries = vec![
                (Value::Unsigned(2), extensions(&listed)),
                (Value::Unsigned(4), Value::Map(options)),
            ];
            let info = parse_device_info(&answer_with(0, entries)).unwrap();
            assert_eq!(info.may_hide_a_credential(), expected, "{case}");
        }
    }

    #[test]
    fn an_assertion_answer_gives_the_authenticator_data_and_the_signature() {
        let answer = answer_with(
            0,
            vec![
                (
                    Value::Unsigned(1),
                    Value::Map(vec![(Value::Text("id".into()), Value::Bytes(vec![1]))]),
                ),
                (Value::Unsigned(2), Value::Bytes(vec![0xa1; 37])),
                (Value::Unsigned(3), Value::Bytes(vec![0xb2; 64])),
                (Value::Unsigned(5), Value::Unsigned(1)),
            ],
        );

        let assertion = parse_assertion(&answer).unwrap();

        assert_eq!(assertion.authenticator_data, vec![0xa1; 37]);
        assert_eq!(assertion.signature, vec![0xb2; 64]);
    }

    #[test]
    fn an_answer_missing_a_part_or_not_a_map_says_which() {
        let no_signature = answer_with(0, vec![(Value::Unsigned(2), Value::Bytes(vec![1]))]);
        let error = parse_assertion(&no_signature).unwrap_err();
        assert!(
            matches!(&error, AuthenticatorError::Failed(message) if message.contains("the signature") && message.contains("key 3")),
            "received: {error:?}"
        );
        let no_data = answer_with(0, vec![(Value::Unsigned(3), Value::Bytes(vec![1]))]);
        assert!(
            matches!(parse_assertion(&no_data), Err(AuthenticatorError::Failed(message)) if message.contains("the authenticator data"))
        );
        let text_signature = answer_with(
            0,
            vec![
                (Value::Unsigned(2), Value::Bytes(vec![1])),
                (Value::Unsigned(3), Value::Text("x".into())),
            ],
        );
        assert!(parse_assertion(&text_signature).is_err());
        let mut not_a_map = vec![0];
        not_a_map.extend_from_slice(&cbor::encode(&Value::Array(vec![])));
        assert!(
            matches!(parse_assertion(&not_a_map), Err(AuthenticatorError::Failed(message)) if message.contains("expected a CBOR map"))
        );
        assert!(
            matches!(parse_assertion(&[0, 0xff]), Err(AuthenticatorError::Failed(message)) if message.starts_with("(CBOR)"))
        );
        assert!(
            matches!(parse_assertion(&[]), Err(AuthenticatorError::Failed(message)) if message.contains("an empty answer"))
        );
        // OK with no parameters at all is a map with nothing in it, so a part is missing.
        assert!(
            matches!(parse_assertion(&[0]), Err(AuthenticatorError::Failed(message)) if message.contains("the authenticator data"))
        );
    }

    #[test]
    fn statuses_map_to_the_agents_reasons() {
        for (code, expected) in [
            (0x2e, AuthenticatorError::CredentialNotFound),
            (0x22, AuthenticatorError::CredentialNotFound),
            (0x27, AuthenticatorError::Cancelled),
            (0x2d, AuthenticatorError::Cancelled),
            (0x2f, AuthenticatorError::TimedOut),
            (0x3a, AuthenticatorError::TimedOut),
            (0x05, AuthenticatorError::TimedOut),
        ] {
            assert_eq!(Status(code).into_error(), expected, "(status {code:#04x})");
            assert_eq!(parse_assertion(&[code]).unwrap_err(), expected, "(answer {code:#04x})");
        }
    }

    #[test]
    fn a_status_that_needs_a_pin_says_so_and_any_other_names_itself() {
        for code in [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x3c, 0x3f] {
            let AuthenticatorError::Failed(message) = Status(code).into_error() else {
                panic!("(status {code:#04x}): expected Failed");
            };
            assert!(
                message.contains("needs its PIN") && message.contains(Status(code).name()),
                "(status {code:#04x}) received: {message}"
            );
        }
        let AuthenticatorError::Failed(message) = Status(0x7f).into_error() else {
            panic!("expected Failed");
        };
        assert_eq!(message, "CTAP2 status 0x7f (CTAP1_ERR_OTHER)");
        let AuthenticatorError::Failed(message) = Status(0xe0).into_error() else {
            panic!("expected Failed");
        };
        assert_eq!(message, "CTAP2 status 0xe0 (unknown)");
        assert!(!Status(0x2b).needs_pin() && !Status::NO_CREDENTIALS.needs_pin());
        for status in [
            Status::PIN_INVALID,
            Status::PIN_BLOCKED,
            Status::PIN_AUTH_BLOCKED,
            Status::PIN_NOT_SET,
        ] {
            assert!(status.needs_pin(), "(status {:#04x}): expected a PIN status", status.0);
        }
    }

    #[test]
    fn built_in_user_verification_is_the_option_uv_of_the_device_info() {
        let info = |options: Vec<(Value, Value)>| {
            answer_with(0, vec![(Value::Unsigned(4), Value::Map(options))])
        };
        let built_in =
            |answer: &[u8]| parse_device_info(answer).unwrap().built_in_user_verification;
        let yes = info(vec![(Value::Text("uv".into()), Value::Bool(true))]);
        let off = info(vec![(Value::Text("uv".into()), Value::Bool(false))]);
        let pin_only = info(vec![(Value::Text("clientPin".into()), Value::Bool(true))]);
        assert!(built_in(&yes));
        assert!(!built_in(&off));
        assert!(!built_in(&pin_only));
        assert!(!built_in(&answer_with(0, vec![])));
        assert_eq!(parse_device_info(&[0x7f]).unwrap_err(), Status(0x7f).into_error());
    }

    #[test]
    fn the_device_info_says_whether_a_pin_is_set_and_which_protocols_and_tokens_it_takes() {
        let info = |options: Vec<(Value, Value)>, protocols: Option<Vec<u64>>| {
            let mut entries = vec![(Value::Unsigned(4), Value::Map(options))];
            if let Some(protocols) = protocols {
                let list = protocols.into_iter().map(Value::Unsigned).collect();
                entries.push((Value::Unsigned(6), Value::Array(list)));
            }
            parse_device_info(&answer_with(0, entries)).unwrap()
        };
        let option = |name: &str, value: bool| (Value::Text(name.into()), Value::Bool(value));

        let set =
            info(vec![option("clientPin", true), option("pinUvAuthToken", true)], Some(vec![2, 1]));
        assert_eq!(
            set,
            DeviceInfo {
                built_in_user_verification: false,
                client_pin: Some(true),
                token_permissions: true,
                pin_uv_auth_protocols: vec![2, 1],
                min_pin_length: None,
                credential_protection: false,
            }
        );
        let with_minimum = parse_device_info(&answer_with(
            0,
            vec![
                (Value::Unsigned(4), Value::Map(vec![])),
                (Value::Unsigned(0x0d), Value::Unsigned(8)),
            ],
        ))
        .unwrap();
        assert_eq!(with_minimum.min_pin_length, Some(8), "(minPINLength): expected key 0x0D read");
        let unset = info(vec![option("clientPin", false)], None);
        assert_eq!(unset.client_pin, Some(false));
        assert!(!unset.token_permissions && unset.pin_uv_auth_protocols.is_empty());
        let without = info(vec![], None);
        assert_eq!(
            without.client_pin, None,
            "(clientPin): expected none for a device without a PIN"
        );
    }

    #[test]
    fn a_request_with_a_pin_proof_carries_the_param_and_the_protocol_after_the_options() {
        let request = GetAssertionRequest {
            rp_id: "ssh:",
            client_data_hash: [0x11; 32],
            credential_id: &[0xaa],
            user_presence: true,
            user_verification: false,
            pin_uv_auth: Some(PinUvAuth { protocol: 2, param: vec![0x5a; 32] }),
        };
        let encoded = request.encode();
        // Entries 6 (a 32-byte string) and 7 (the protocol) close the map of 6 entries.
        let mut tail = vec![0x06, 0x58, 0x20];
        tail.extend_from_slice(&[0x5a; 32]);
        tail.extend_from_slice(&[0x07, 0x02]);
        assert!(encoded.ends_with(&tail), "received: {encoded:02x?}");
        assert_eq!(encoded.get(..2), Some(&[0x02, 0xa6][..]));
    }
}
