// SPDX-License-Identifier: GPL-3.0-or-later

//! An [`Authenticator`] that speaks CTAP to the FIDO devices of a Linux system over HID.
//!
//! It follows what OpenSSH's `sk-usbhid.c` does through libfido2: each FIDO device is asked,
//! without a touch, whether it holds the key (a getAssertion that needs no user presence, or
//! U2F's check-only authenticate), and the first that does is asked for the signature. Only
//! that device waits for a touch, so a second key that does not hold the credential never
//! blinks. A device that cannot be opened or does not answer is skipped, and the next one
//! is tried.
//!
//! What it does not do is ask for a PIN: a key made with `verify-required` signs here only
//! on a device that checks the user itself (a fingerprint reader), and is refused with the
//! reason on any other.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Instant;

use super::ctap2::{
    COMMAND_GET_INFO, GetAssertionRequest, Status, parse_assertion,
    parse_built_in_user_verification,
};
use super::ctaphid::{
    COMMAND_CBOR, COMMAND_MSG, Channel, ExchangeError, HidOpener, Timing, Wait, is_unplugged,
};
use super::discovery::Discovery;
use super::u2f::{
    CONTROL_CHECK_ONLY, CONTROL_ENFORCE_PRESENCE, CONTROL_NO_PRESENCE, Reply, encode_authenticate,
    parse_authenticate,
};
use crate::security_key::{
    Assertion, AssertionRequest, Authenticator, AuthenticatorError, OpenRequest,
};

/// Asks the FIDO devices the system lists, through `opener`.
pub struct HidAuthenticator {
    discovery: Discovery,
    opener: Arc<dyn HidOpener>,
    timing: Timing,
    /// Whether a request is under way. The devices serve one at a time, and a second
    /// would only be told they are busy.
    in_flight: Arc<AtomicBool>,
}

impl HidAuthenticator {
    /// An authenticator for the devices `discovery` lists, opened by `opener`.
    #[must_use]
    pub fn new(discovery: Discovery, opener: Arc<dyn HidOpener>) -> Self {
        Self::with_timing(discovery, opener, Timing::default())
    }

    /// As [`Self::new`], with the waits of `timing`. For the tests, which cannot wait for
    /// a device's own.
    #[must_use]
    pub fn with_timing(discovery: Discovery, opener: Arc<dyn HidOpener>, timing: Timing) -> Self {
        Self { discovery, opener, timing, in_flight: Arc::new(AtomicBool::new(false)) }
    }
}

/// How asking one device went, when it did not give the assertion.
enum Attempt {
    /// The device answered, and does not hold the key.
    NotHere,
    /// The user may not open the device's node.
    Denied(String),
    /// The device could not be used, for this reason; the next may.
    Skipped(String),
    /// The device holds the key, or the client left, and this is the request's answer.
    Final(AuthenticatorError),
}

/// What an exchange that failed means to the request, for a device that holds the key or a
/// client that left.
fn final_error(error: ExchangeError) -> Attempt {
    Attempt::Final(match error {
        ExchangeError::Cancelled => AuthenticatorError::Cancelled,
        ExchangeError::TimedOut => AuthenticatorError::TimedOut,
        ExchangeError::Io(error) if is_unplugged(&error) => AuthenticatorError::NoDevice,
        other => AuthenticatorError::Failed(other.to_string()),
    })
}

/// What an exchange that failed while looking for the key means: the client leaving ends
/// the request, anything else only rules this device out.
fn skip_or_final(node: &Path, error: ExchangeError) -> Attempt {
    match error {
        ExchangeError::Cancelled => Attempt::Final(AuthenticatorError::Cancelled),
        other => Attempt::Skipped(format!("{}: {other}", node.display())),
    }
}

/// A nonce for a channel request, from the system's random source.
fn random_nonce() -> Result<[u8; 8], AuthenticatorError> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|error| {
        AuthenticatorError::Failed(format!(
            "(random source): expected a nonce for the device | received: {error}"
        ))
    })?;
    Ok(nonce)
}

impl HidAuthenticator {
    /// Asks the device at `node`, if it holds the key.
    fn ask(
        &self,
        node: &Path,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, Attempt> {
        let mut device = self.opener.open(node).map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                Attempt::Denied(node.display().to_string())
            } else {
                Attempt::Skipped(format!("{}: {error}", node.display()))
            }
        })?;
        let nonce = random_nonce().map_err(Attempt::Final)?;
        let mut channel = Channel::open(&mut *device, self.timing, nonce, cancelled)
            .map_err(|error| skip_or_final(node, error))?;
        if channel.supports_cbor() {
            self.ask_ctap2(&mut channel, node, request, cancelled)
        } else if channel.supports_msg() {
            self.ask_u2f(&mut channel, node, request, cancelled)
        } else {
            Err(Attempt::Skipped(format!(
                "{}: a device that speaks neither CTAP2 nor U2F",
                node.display()
            )))
        }
    }

    fn quick<'a>(&self, cancelled: &'a dyn Fn() -> bool) -> Wait<'a> {
        Wait { deadline: Instant::now() + self.timing.quick, cancelled }
    }

    fn ask_ctap2(
        &self,
        channel: &mut Channel<'_>,
        node: &Path,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, Attempt> {
        // The check: the same request, with no touch asked for and a client data hash of
        // zeros, as OpenSSH makes it. A device that holds the credential signs it at once.
        let check = GetAssertionRequest {
            rp_id: request.application,
            client_data_hash: [0; 32],
            credential_id: request.key_handle,
            user_presence: false,
            user_verification: false,
        };
        let answer = cbor_call(channel, &check.encode(), &self.quick(cancelled))
            .map_err(|error| skip_or_final(node, error))?;
        match parse_assertion(&answer) {
            Ok(_) => {}
            // A device that holds the credential and will not sign without a touch says so
            // (OpenSSH's `sk_try` takes this as a yes as well).
            Err(_) if answer.first() == Some(&Status::UP_REQUIRED.0) => {}
            Err(AuthenticatorError::CredentialNotFound) => return Err(Attempt::NotHere),
            Err(other) => {
                return Err(Attempt::Skipped(format!("{}: {}", node.display(), describe(&other))));
            }
        }

        // The device holds the key. From here its answer is the request's.
        if request.user_verification {
            let info = cbor_call(channel, &[COMMAND_GET_INFO], &self.quick(cancelled))
                .map_err(final_error)?;
            let built_in = parse_built_in_user_verification(&info).map_err(Attempt::Final)?;
            if !built_in {
                return Err(Attempt::Final(AuthenticatorError::Failed(format!(
                    "{}: the key was made with verify-required and the device checks the user only \
                     with a PIN, which the agent does not ask for yet",
                    node.display()
                ))));
            }
        }
        let real = GetAssertionRequest {
            rp_id: request.application,
            client_data_hash: request.client_data_hash(),
            credential_id: request.key_handle,
            user_presence: request.user_presence,
            user_verification: request.user_verification,
        };
        let wait = Wait { deadline: Instant::now() + request.timeout, cancelled };
        let answer = cbor_call(channel, &real.encode(), &wait).map_err(final_error)?;
        parse_assertion(&answer).map_err(Attempt::Final)
    }

    fn ask_u2f(
        &self,
        channel: &mut Channel<'_>,
        node: &Path,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, Attempt> {
        let application = request.application;
        let unknown = |error: AuthenticatorError| {
            Attempt::Skipped(format!("{}: {}", node.display(), describe(&error)))
        };
        let check =
            encode_authenticate(CONTROL_CHECK_ONLY, &[0; 32], application, request.key_handle)
                .map_err(unknown)?;
        let answer = msg_call(channel, &check, &self.quick(cancelled))
            .map_err(|error| skip_or_final(node, error))?;
        // A device that knows the handle answers a check with "conditions not satisfied".
        match parse_authenticate(&answer).map_err(unknown)? {
            Reply::WrongData => return Err(Attempt::NotHere),
            Reply::ConditionsNotSatisfied | Reply::Signed { .. } => {}
        }

        if request.user_verification {
            return Err(Attempt::Final(AuthenticatorError::Failed(format!(
                "{}: the key was made with verify-required and the device speaks only CTAP1 (U2F), \
                 which cannot check the user",
                node.display()
            ))));
        }
        let control =
            if request.user_presence { CONTROL_ENFORCE_PRESENCE } else { CONTROL_NO_PRESENCE };
        let apdu = encode_authenticate(
            control,
            &request.client_data_hash(),
            application,
            request.key_handle,
        )
        .map_err(Attempt::Final)?;
        let deadline = Instant::now() + request.timeout;
        // A U2F device answers at once, and says "conditions not satisfied" until it is
        // touched: the request is repeated until the touch, the deadline or the client's leaving.
        loop {
            if cancelled() {
                return Err(Attempt::Final(AuthenticatorError::Cancelled));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Attempt::Final(AuthenticatorError::TimedOut));
            }
            let wait = Wait { deadline: deadline.min(now + self.timing.quick), cancelled };
            let answer = msg_call(channel, &apdu, &wait).map_err(final_error)?;
            match parse_authenticate(&answer).map_err(Attempt::Final)? {
                Reply::ConditionsNotSatisfied => {
                    thread::sleep(self.timing.poll.min(deadline.saturating_duration_since(now)));
                }
                Reply::WrongData => {
                    return Err(Attempt::Final(AuthenticatorError::CredentialNotFound));
                }
                signed @ Reply::Signed { .. } => {
                    return signed.into_assertion(application).ok_or_else(|| {
                        Attempt::Final(AuthenticatorError::Failed(
                            "(U2F answer): expected a signature | received: none".to_owned(),
                        ))
                    });
                }
            }
        }
    }
}

/// What an error says, as a reason to follow a device's name.
fn describe(error: &AuthenticatorError) -> String {
    match error {
        AuthenticatorError::NoDevice => "the device went away".to_owned(),
        AuthenticatorError::CredentialNotFound => "no such credential".to_owned(),
        AuthenticatorError::Cancelled => "refused".to_owned(),
        AuthenticatorError::TimedOut => "no answer in time".to_owned(),
        AuthenticatorError::Failed(reason) => reason.clone(),
    }
}

/// Sends a CTAP2 command and returns the answer.
fn cbor_call(
    channel: &mut Channel<'_>,
    command: &[u8],
    wait: &Wait<'_>,
) -> Result<Vec<u8>, ExchangeError> {
    let message = channel.call(COMMAND_CBOR, command, wait)?;
    if message.command != COMMAND_CBOR {
        return Err(ExchangeError::Protocol(format!(
            "command {:#04x} in answer to a CBOR request",
            message.command
        )));
    }
    Ok(message.payload)
}

/// Sends a U2F APDU and returns the answer.
fn msg_call(
    channel: &mut Channel<'_>,
    apdu: &[u8],
    wait: &Wait<'_>,
) -> Result<Vec<u8>, ExchangeError> {
    let message = channel.call(COMMAND_MSG, apdu, wait)?;
    if message.command != COMMAND_MSG {
        return Err(ExchangeError::Protocol(format!(
            "command {:#04x} in answer to a MSG request",
            message.command
        )));
    }
    Ok(message.payload)
}

impl Authenticator for HidAuthenticator {
    fn get_assertion(
        &self,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, AuthenticatorError> {
        if cancelled() {
            return Err(AuthenticatorError::Cancelled);
        }
        // One request at a time: a second would find the devices busy with the first.
        let Some(_open) = OpenRequest::take(&self.in_flight) else {
            return Err(OpenRequest::refusal());
        };
        let nodes = self.discovery.devices();
        if nodes.is_empty() {
            return Err(AuthenticatorError::NoDevice);
        }
        let mut denied = Vec::new();
        let mut skipped = Vec::new();
        for node in &nodes {
            if cancelled() {
                return Err(AuthenticatorError::Cancelled);
            }
            match self.ask(node, request, cancelled) {
                Ok(assertion) => return Ok(assertion),
                Err(Attempt::Final(error)) => return Err(error),
                Err(Attempt::NotHere) => {}
                Err(Attempt::Denied(node)) => denied.push(node),
                Err(Attempt::Skipped(reason)) => skipped.push(reason),
            }
        }
        // No device answered that it holds the key. A device that could not be used may
        // be the one that does, so what went wrong comes before "not found".
        if !denied.is_empty() {
            return Err(AuthenticatorError::Failed(format!(
                "(security key): expected permission to use {} | received: permission denied. \
                 Give your user access to the security key with a udev rule (a `uaccess` tag \
                 for hidraw devices of FIDO keys), then unplug the key and plug it in again; \
                 see \"Security keys on Linux\" in docs/security.md",
                denied.join(", ")
            )));
        }
        if !skipped.is_empty() {
            return Err(AuthenticatorError::Failed(format!(
                "(security key): expected a device that answers | received: {}",
                skipped.join("; ")
            )));
        }
        Err(AuthenticatorError::CredentialNotFound)
    }
}

#[cfg(test)]
mod tests;
