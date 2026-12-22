// SPDX-License-Identifier: MIT OR Apache-2.0

//! ssh-agent messages (draft-ietf-sshm-ssh-agent): framing, request decoding and response
//! encoding.

use std::io::{self, Read};

use crate::wire::{ParseError, ParseErrorKind, Reader, Writer};

/// Largest frame body accepted, the same limit OpenSSH uses (`AGENT_MAX_LEN`).
pub const MAX_FRAME_LENGTH: usize = 256 * 1024;

/// Message number of a refused or failed request.
pub const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
/// Message number of a client asking for the agent's keys.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// Message number of the answer that lists the agent's keys.
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
const SSH_AGENTC_ADD_SMARTCARD_KEY: u8 = 20;
const SSH_AGENTC_REMOVE_SMARTCARD_KEY: u8 = 21;
const SSH_AGENTC_LOCK: u8 = 22;
const SSH_AGENTC_UNLOCK: u8 = 23;
const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
const SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;

/// Flags of a sign request. Only the RSA hash selectors are defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignFlags(pub u32);

impl SignFlags {
    const RSA_SHA2_256: u32 = 0x02;
    const RSA_SHA2_512: u32 = 0x04;

    /// The client asks for an `rsa-sha2-256` signature.
    #[must_use]
    pub const fn rsa_sha2_256(self) -> bool {
        self.0 & Self::RSA_SHA2_256 != 0
    }

    /// The client asks for an `rsa-sha2-512` signature.
    #[must_use]
    pub const fn rsa_sha2_512(self) -> bool {
        self.0 & Self::RSA_SHA2_512 != 0
    }
}

/// A request that changes the agent's key set or lock state.
///
/// The body is never decoded: it carries private keys or a lock passphrase, and an agent that
/// refuses these requests should not hold that material longer than the frame itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    /// `SSH_AGENTC_ADD_IDENTITY`.
    AddIdentity,
    /// `SSH_AGENTC_ADD_ID_CONSTRAINED`.
    AddIdentityConstrained,
    /// `SSH_AGENTC_REMOVE_IDENTITY`.
    RemoveIdentity,
    /// `SSH_AGENTC_REMOVE_ALL_IDENTITIES`.
    RemoveAllIdentities,
    /// `SSH_AGENTC_ADD_SMARTCARD_KEY`.
    AddSmartcardKey,
    /// `SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED`.
    AddSmartcardKeyConstrained,
    /// `SSH_AGENTC_REMOVE_SMARTCARD_KEY`.
    RemoveSmartcardKey,
    /// `SSH_AGENTC_LOCK`.
    Lock,
    /// `SSH_AGENTC_UNLOCK`.
    Unlock,
}

/// A decoded client request, borrowing from the frame body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request<'a> {
    /// List the public keys the agent holds.
    RequestIdentities,
    /// Sign `data` with the private half of `key_blob`.
    Sign {
        /// Public key (or certificate) in SSH wire encoding.
        key_blob: &'a [u8],
        /// The bytes to sign; see [`crate::SignData`].
        data: &'a [u8],
        /// RSA hash selection.
        flags: SignFlags,
    },
    /// Add or remove keys, or lock or unlock the agent.
    Mutation(Mutation),
    /// A vendor extension such as `session-bind@openssh.com`.
    Extension {
        /// Extension name, `name@domain`.
        name: &'a str,
        /// Extension-specific body.
        contents: &'a [u8],
    },
    /// A message number this crate does not know. The agent answers it with a failure.
    Unknown {
        /// The message number.
        message_type: u8,
    },
}

impl<'a> Request<'a> {
    /// Decodes one frame body (the bytes after the length prefix).
    pub fn parse(body: &'a [u8]) -> Result<Self, ParseError> {
        let mut reader = Reader::new(body);
        let message_type = reader.u8("agent message type")?;
        let request = match message_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                reader.finish("identities request")?;
                Self::RequestIdentities
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let key_blob = reader.string("sign request key blob")?;
                let data = reader.string("sign request data")?;
                let flags = SignFlags(reader.u32("sign request flags")?);
                reader.finish("sign request")?;
                Self::Sign { key_blob, data, flags }
            }
            SSH_AGENTC_EXTENSION => {
                let name = reader.utf8("extension name")?;
                Self::Extension { name, contents: reader.rest() }
            }
            SSH_AGENTC_ADD_IDENTITY => Self::Mutation(Mutation::AddIdentity),
            SSH_AGENTC_ADD_ID_CONSTRAINED => Self::Mutation(Mutation::AddIdentityConstrained),
            SSH_AGENTC_REMOVE_IDENTITY => Self::Mutation(Mutation::RemoveIdentity),
            SSH_AGENTC_REMOVE_ALL_IDENTITIES => Self::Mutation(Mutation::RemoveAllIdentities),
            SSH_AGENTC_ADD_SMARTCARD_KEY => Self::Mutation(Mutation::AddSmartcardKey),
            SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
                Self::Mutation(Mutation::AddSmartcardKeyConstrained)
            }
            SSH_AGENTC_REMOVE_SMARTCARD_KEY => Self::Mutation(Mutation::RemoveSmartcardKey),
            SSH_AGENTC_LOCK => Self::Mutation(Mutation::Lock),
            SSH_AGENTC_UNLOCK => Self::Mutation(Mutation::Unlock),
            _ => Self::Unknown { message_type },
        };
        Ok(request)
    }
}

/// One entry of an identities answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity<'a> {
    /// Public key in SSH wire encoding.
    pub key_blob: &'a [u8],
    /// Free-text label shown by `ssh-add -l`.
    pub comment: &'a str,
}

/// An agent reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response<'a> {
    /// `SSH_AGENT_FAILURE`: the request was refused or failed.
    Failure,
    /// `SSH_AGENT_SUCCESS`.
    Success,
    /// `SSH_AGENT_EXTENSION_FAILURE`: the extension is known but its request failed.
    ExtensionFailure,
    /// `SSH_AGENT_IDENTITIES_ANSWER`.
    Identities(&'a [Identity<'a>]),
    /// `SSH_AGENT_SIGN_RESPONSE` carrying an SSH-encoded signature.
    Signature(&'a [u8]),
}

impl Response<'_> {
    /// Appends the reply to `output` as one frame, length prefix included.
    pub fn encode(&self, output: &mut Vec<u8>) {
        let frame_start = output.len();
        let mut writer = Writer::new(output);
        writer.u32(0); // Length placeholder, patched below.
        match self {
            Self::Failure => {
                writer.u8(SSH_AGENT_FAILURE);
            }
            Self::Success => {
                writer.u8(SSH_AGENT_SUCCESS);
            }
            Self::ExtensionFailure => {
                writer.u8(SSH_AGENT_EXTENSION_FAILURE);
            }
            Self::Identities(identities) => {
                writer.u8(SSH_AGENT_IDENTITIES_ANSWER);
                writer.u32(u32::try_from(identities.len()).unwrap_or(u32::MAX));
                for identity in *identities {
                    writer.string(identity.key_blob).string(identity.comment.as_bytes());
                }
            }
            Self::Signature(signature_blob) => {
                writer.u8(SSH_AGENT_SIGN_RESPONSE).string(signature_blob);
            }
        }
        let body_length = u32::try_from(output.len() - frame_start - 4).unwrap_or(u32::MAX);
        if let Some(prefix) = output.get_mut(frame_start..frame_start + 4) {
            prefix.copy_from_slice(&body_length.to_be_bytes());
        }
    }
}

/// Reads one frame body into `body`, replacing its contents.
///
/// Returns `Ok(false)` when the peer closed the connection before a new frame started. A
/// frame longer than [`MAX_FRAME_LENGTH`], an empty frame, or a connection that ends inside a
/// frame is an [`io::ErrorKind::InvalidData`] or [`io::ErrorKind::UnexpectedEof`] error.
///
/// `body` is reused across calls so a connection allocates once. The caller should wipe it
/// after handling a [`Request::Mutation`], which carries secrets.
pub fn read_frame(source: &mut impl Read, body: &mut Vec<u8>) -> io::Result<bool> {
    let mut prefix = [0_u8; 4];
    let mut filled = 0;
    while filled < prefix.len() {
        let read = source.read(prefix.get_mut(filled..).unwrap_or_default())?;
        if read == 0 {
            return if filled == 0 {
                Ok(false)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "(ssh-agent frame): expected 4-byte length prefix | received: {filled} bytes then end of stream"
                    ),
                ))
            };
        }
        filled += read;
    }

    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(ssh-agent frame): expected length in 1..={MAX_FRAME_LENGTH} | received: {length}"
            ),
        ));
    }
    body.clear();
    body.resize(length, 0);
    source.read_exact(body)?;
    Ok(true)
}

/// The algorithm name at the start of a public key or certificate blob.
pub fn key_blob_algorithm(key_blob: &[u8]) -> Result<&str, ParseError> {
    Reader::new(key_blob).utf8("key blob algorithm")
}

/// True for certificate algorithms such as `ssh-ed25519-cert-v01@openssh.com`.
#[must_use]
pub fn is_certificate_algorithm(algorithm: &str) -> bool {
    algorithm.contains("-cert-v")
}

/// True for FIDO-backed algorithms such as `sk-ssh-ed25519@openssh.com`.
#[must_use]
pub fn is_security_key_algorithm(algorithm: &str) -> bool {
    algorithm.starts_with("sk-")
}

/// Builds the error for a fixed value that differs from the format.
pub(crate) fn unexpected(
    reader: &Reader<'_>,
    field: &'static str,
    expected: &'static str,
    received: impl Into<String>,
) -> ParseError {
    reader.error(field, ParseErrorKind::Unexpected { expected, received: received.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut framed = Vec::new();
        Writer::new(&mut framed).string(body);
        framed
    }

    #[test]
    fn parses_identities_request() {
        assert_eq!(Request::parse(&[11]).unwrap(), Request::RequestIdentities);
    }

    #[test]
    fn identities_request_with_a_body_is_rejected() {
        let error = Request::parse(&[11, 0]).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::TrailingBytes { remaining: 1 });
    }

    #[test]
    fn parses_sign_request_with_flags() {
        let mut body = vec![13];
        Writer::new(&mut body).string(b"KEY").string(b"DATA").u32(4);
        let request = Request::parse(&body).unwrap();
        assert_eq!(request, Request::Sign { key_blob: b"KEY", data: b"DATA", flags: SignFlags(4) });
        let Request::Sign { flags, .. } = request else { unreachable!() };
        assert!(flags.rsa_sha2_512());
        assert!(!flags.rsa_sha2_256());
    }

    #[test]
    fn sign_request_without_flags_is_truncated() {
        let mut body = vec![13];
        Writer::new(&mut body).string(b"KEY").string(b"DATA");
        let error = Request::parse(&body).unwrap_err();
        assert_eq!(error.field, "sign request flags");
        assert_eq!(error.kind, ParseErrorKind::Truncated { needed: 4, remaining: 0 });
    }

    #[test]
    fn parses_extension_and_keeps_its_body_opaque() {
        let mut body = vec![27];
        Writer::new(&mut body).string(b"session-bind@openssh.com").raw(&[1, 2, 3]);
        assert_eq!(
            Request::parse(&body).unwrap(),
            Request::Extension { name: "session-bind@openssh.com", contents: &[1, 2, 3] }
        );
    }

    #[test]
    fn mutations_are_recognized_without_reading_their_secrets() {
        let cases = [
            (17, Mutation::AddIdentity),
            (25, Mutation::AddIdentityConstrained),
            (18, Mutation::RemoveIdentity),
            (19, Mutation::RemoveAllIdentities),
            (20, Mutation::AddSmartcardKey),
            (26, Mutation::AddSmartcardKeyConstrained),
            (21, Mutation::RemoveSmartcardKey),
            (22, Mutation::Lock),
            (23, Mutation::Unlock),
        ];
        for (message_type, mutation) in cases {
            // A body that would not decode as anything proves it is never read.
            let body = [message_type, 0xFF, 0xFF];
            assert_eq!(Request::parse(&body).unwrap(), Request::Mutation(mutation));
        }
    }

    #[test]
    fn unknown_message_number_is_preserved() {
        assert_eq!(Request::parse(&[200, 1]).unwrap(), Request::Unknown { message_type: 200 });
    }

    #[test]
    fn empty_body_is_a_truncated_message_type() {
        let error = Request::parse(&[]).unwrap_err();
        assert_eq!(error.field, "agent message type");
    }

    #[test]
    fn encodes_simple_replies_as_single_byte_frames() {
        for (response, byte) in
            [(Response::Failure, 5), (Response::Success, 6), (Response::ExtensionFailure, 28)]
        {
            let mut output = Vec::new();
            response.encode(&mut output);
            assert_eq!(output, [0, 0, 0, 1, byte]);
        }
    }

    #[test]
    fn encodes_identities_answer() {
        let identities = [
            Identity { key_blob: b"K1", comment: "one" },
            Identity { key_blob: b"K2", comment: "" },
        ];
        let mut output = Vec::new();
        Response::Identities(&identities).encode(&mut output);

        let mut expected_body = vec![12];
        Writer::new(&mut expected_body)
            .u32(2)
            .string(b"K1")
            .string(b"one")
            .string(b"K2")
            .string(b"");
        assert_eq!(output, frame(&expected_body));
    }

    #[test]
    fn encode_appends_after_existing_bytes() {
        let mut output = vec![0xAA];
        Response::Signature(b"SIG").encode(&mut output);
        assert_eq!(output, [0xAA, 0, 0, 0, 8, 14, 0, 0, 0, 3, b'S', b'I', b'G']);
    }

    #[test]
    fn read_frame_returns_bodies_then_clean_end() {
        let mut stream = Vec::new();
        stream.extend(frame(&[11]));
        stream.extend(frame(&[13, 1, 2]));
        let mut source = stream.as_slice();
        let mut body = Vec::new();

        assert!(read_frame(&mut source, &mut body).unwrap());
        assert_eq!(body, [11]);
        assert!(read_frame(&mut source, &mut body).unwrap());
        assert_eq!(body, [13, 1, 2]);
        assert!(!read_frame(&mut source, &mut body).unwrap());
    }

    #[test]
    fn read_frame_rejects_oversized_and_empty_frames() {
        let mut body = Vec::new();
        let oversized = u32::try_from(MAX_FRAME_LENGTH + 1).unwrap().to_be_bytes();
        let error = read_frame(&mut oversized.as_slice(), &mut body).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "(ssh-agent frame): expected length in 1..=262144 | received: 262145"
        );

        let error = read_frame(&mut [0_u8, 0, 0, 0].as_slice(), &mut body).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_frame_reports_a_stream_cut_inside_the_prefix_or_body() {
        let mut body = Vec::new();
        let error = read_frame(&mut [0_u8, 0].as_slice(), &mut body).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        let error = read_frame(&mut [0_u8, 0, 0, 5, 1].as_slice(), &mut body).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn classifies_key_blob_algorithms() {
        let mut blob = Vec::new();
        Writer::new(&mut blob).string(b"ssh-ed25519-cert-v01@openssh.com").string(b"rest");
        let algorithm = key_blob_algorithm(&blob).unwrap();
        assert!(is_certificate_algorithm(algorithm));
        assert!(!is_security_key_algorithm(algorithm));
        assert!(is_security_key_algorithm("sk-ssh-ed25519@openssh.com"));
        assert!(!is_certificate_algorithm("rsa-sha2-512"));
    }
}
