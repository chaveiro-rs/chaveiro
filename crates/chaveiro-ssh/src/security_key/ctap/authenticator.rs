// SPDX-License-Identifier: GPL-3.0-or-later

//! An [`Authenticator`] that speaks CTAP to the FIDO devices of a Linux or macOS system over
//! HID.
//!
//! It follows what OpenSSH's `sk-usbhid.c` does through libfido2: each FIDO device is asked,
//! without a touch, whether it holds the key (a getAssertion that needs no user presence, or
//! U2F's check-only authenticate), and the first that does is asked for the signature. Only
//! that device waits for a touch, so a second key that does not hold the credential never
//! blinks. A device that cannot be opened or does not answer is skipped, and the next one
//! is tried.
//!
//! A key made with `verify-required` signs on a device that checks the user itself (a
//! fingerprint reader), or after its PIN: the device is asked for a `pinUvAuthToken` with
//! the PIN the user types into the agent's dialog, as OpenSSH asks for it through libfido2.
//! With no dialog to ask in, such a key is refused with the reason.
//!
//! `ssh-keygen` makes the credential of such a key with `credProtect` at the level where the
//! device denies it to a request that did not verify the user, the check above included. When
//! no device says it holds the key, and exactly one may be hiding it, that one is asked. With
//! several, the agent cannot tell whose PIN the user would type, and a PIN sent to another
//! device costs that device a try: the request is refused and says to leave one plugged in.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Instant;

use zeroize::Zeroizing;

use super::client_pin::{
    PERMISSION_GET_ASSERTION, PinUvAuthToken, PlatformKey, Protocol, TokenAnswer, check_pin_length,
    encode_get_key_agreement, encode_get_pin_retries, encode_get_pin_token,
    encode_get_token_with_permissions, parse_key_agreement, parse_pin_retries, parse_token_answer,
    pin_hash_left,
};
use super::ctap2::{
    COMMAND_GET_INFO, DeviceInfo, GetAssertionRequest, PinUvAuth, Status, parse_assertion,
    parse_device_info,
};
use super::ctaphid::{
    COMMAND_CBOR, COMMAND_MSG, Channel, ExchangeError, HidOpener, Timing, Wait, is_unplugged,
};
use super::discovery::HidDiscovery;
use super::u2f::{
    CONTROL_CHECK_ONLY, CONTROL_ENFORCE_PRESENCE, CONTROL_NO_PRESENCE, Reply, encode_authenticate,
    parse_authenticate,
};
use crate::security_key::pin::{NobodyToAsk, PinAsked, PinAsker, PinCheck, PinQuestion};
use crate::security_key::{
    Assertion, AssertionRequest, Authenticator, AuthenticatorError, OpenRequest,
};

/// Asks the FIDO devices the system lists, through `opener`.
pub struct HidAuthenticator {
    discovery: Box<dyn HidDiscovery>,
    opener: Arc<dyn HidOpener>,
    timing: Timing,
    /// Whether a request is under way. The devices serve one at a time, and a second
    /// would only be told they are busy.
    in_flight: Arc<AtomicBool>,
}

impl HidAuthenticator {
    /// An authenticator for the devices `discovery` lists, opened by `opener`.
    #[must_use]
    pub fn new(discovery: impl HidDiscovery + 'static, opener: Arc<dyn HidOpener>) -> Self {
        Self::with_timing(discovery, opener, Timing::default())
    }

    /// As [`Self::new`], with the waits of `timing`. For the tests, which cannot wait for
    /// a device's own.
    #[must_use]
    pub fn with_timing(
        discovery: impl HidDiscovery + 'static,
        opener: Arc<dyn HidOpener>,
        timing: Timing,
    ) -> Self {
        Self {
            discovery: Box::new(discovery),
            opener,
            timing,
            in_flight: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// How asking one device went, when it did not give the assertion.
enum Attempt {
    /// The device answered, and does not hold the key.
    NotHere,
    /// The device says it does not hold the key, and would say the same if it did: see
    /// [`DeviceInfo::may_hide_a_credential`].
    MayHide,
    /// The user may not open the device's node.
    Denied(String),
    /// The device could not be used, for this reason; the next may.
    Skipped(String),
    /// The device holds the key, or the client left, and this is the request's answer.
    Final(AuthenticatorError),
}

/// What an exchange that failed means to the request, for a device that holds the key or a
/// client that left.
fn exchange_error(error: ExchangeError) -> AuthenticatorError {
    match error {
        ExchangeError::Cancelled => AuthenticatorError::Cancelled,
        ExchangeError::TimedOut => AuthenticatorError::TimedOut,
        ExchangeError::Io(error) if is_unplugged(&error) => AuthenticatorError::NoDevice,
        other => AuthenticatorError::Failed(other.to_string()),
    }
}

/// [`exchange_error`], as the answer of an attempt.
fn final_error(error: ExchangeError) -> Attempt {
    Attempt::Final(exchange_error(error))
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

/// Which device is asked for the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// One that says it holds the key.
    Holder,
    /// The only one that may hide it.
    OnlyCandidate,
}

impl HidAuthenticator {
    /// Asks the device at `node`, if it holds the key, or is the only one that may.
    fn ask(
        &self,
        node: &Path,
        asking: Asking,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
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
            self.ask_ctap2(&mut channel, node, asking, request, cancelled, pins)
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
        asking: Asking,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
    ) -> Result<Assertion, Attempt> {
        if asking == Asking::Holder {
            self.check_ctap2(channel, node, request, cancelled)?;
        }

        // From here the device's answer is the request's.
        let mut user_verification = request.user_verification;
        let mut pin_uv_auth = None;
        if request.user_verification {
            let info = cbor_call(channel, &[COMMAND_GET_INFO], &self.quick(cancelled))
                .map_err(final_error)?;
            let info = parse_device_info(&info).map_err(Attempt::Final)?;
            if !info.built_in_user_verification {
                pin_uv_auth =
                    Some(self.prove_pin(channel, node, asking, &info, request, cancelled, pins)?);
                // The device's own check (the option `uv`) and a PIN's proof are two ways
                // to the same flag; a request that carries the proof does not ask for both.
                user_verification = false;
            }
        }
        let real = GetAssertionRequest {
            rp_id: request.application,
            client_data_hash: request.client_data_hash(),
            credential_id: request.key_handle,
            user_presence: request.user_presence,
            user_verification,
            pin_uv_auth,
        };
        let wait = Wait { deadline: Instant::now() + request.timeout, cancelled };
        let answer = cbor_call(channel, &real.encode(), &wait).map_err(final_error)?;
        parse_assertion(&answer).map_err(Attempt::Final)
    }

    /// Asks whether the device holds the key, without a touch.
    fn check_ctap2(
        &self,
        channel: &mut Channel<'_>,
        node: &Path,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), Attempt> {
        // The check: the same request, with no touch asked for and a client data hash of
        // zeros, as OpenSSH makes it. A device that holds the credential signs it at once.
        let check = GetAssertionRequest {
            rp_id: request.application,
            client_data_hash: [0; 32],
            credential_id: request.key_handle,
            user_presence: false,
            user_verification: false,
            pin_uv_auth: None,
        };
        let answer = cbor_call(channel, &check.encode(), &self.quick(cancelled))
            .map_err(|error| skip_or_final(node, error))?;
        let skipped = |error: AuthenticatorError| {
            Attempt::Skipped(format!("{}: {}", node.display(), describe(&error)))
        };
        match parse_assertion(&answer) {
            Ok(_) => Ok(()),
            // A device that holds the credential and will not sign without a touch says so
            // (OpenSSH's `sk_try` takes this as a yes as well).
            Err(_) if answer.first() == Some(&Status::UP_REQUIRED.0) => Ok(()),
            Err(AuthenticatorError::CredentialNotFound) if request.user_verification => {
                let info = cbor_call(channel, &[COMMAND_GET_INFO], &self.quick(cancelled))
                    .map_err(|error| skip_or_final(node, error))?;
                let hides = parse_device_info(&info).map_err(skipped)?.may_hide_a_credential();
                Err(if hides { Attempt::MayHide } else { Attempt::NotHere })
            }
            Err(AuthenticatorError::CredentialNotFound) => Err(Attempt::NotHere),
            Err(other) => Err(skipped(other)),
        }
    }

    /// The proof of the PIN the user types, for the request of a key made with
    /// `verify-required` on a device that checks the user with a PIN.
    ///
    /// Each PIN typed goes through a fresh key agreement, as the device regenerates its key
    /// after a wrong one. A wrong PIN is told to the dialog with the tries that are left, so
    /// the user is asked again where they are; a blocked device ends the question. On a device
    /// that only may hold the key, the question and that answer say so.
    #[expect(clippy::too_many_arguments, reason = "one exchange needs all of it")]
    fn prove_pin(
        &self,
        channel: &mut Channel<'_>,
        node: &Path,
        asking: Asking,
        info: &DeviceInfo,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
    ) -> Result<PinUvAuth, Attempt> {
        let device = node.display();
        let refused = |why: &str| {
            Attempt::Final(AuthenticatorError::Failed(format!(
                "{device}: the key was made with verify-required and {why}"
            )))
        };
        match info.client_pin {
            None => {
                return Err(refused(
                    "the device has neither a built-in check nor a PIN to check the user with",
                ));
            }
            Some(false) => return Err(Attempt::Final(pin_not_set(&device.to_string()))),
            Some(true) => {}
        }
        let Some(protocol) = Protocol::preferred(&info.pin_uv_auth_protocols) else {
            return Err(Attempt::Final(AuthenticatorError::Failed(format!(
                "{device}: (PIN/UV auth protocols): expected protocol 1 or 2 | received: {:?}",
                info.pin_uv_auth_protocols
            ))));
        };
        if !pins.can_ask() {
            return Err(refused(
                "the device checks the user with a PIN, and there is no dialog to ask for it \
                 (no display)",
            ));
        }
        let retries = self.pin_retries(channel, protocol, cancelled).map_err(Attempt::Final)?;
        if retries == 0 {
            return Err(Attempt::Final(pin_blocked()));
        }

        // What the check learned that ends the question: the token, or why there is none.
        let mut outcome: Option<Result<PinUvAuthToken, AuthenticatorError>> = None;
        let may_lack_key = asking == Asking::OnlyCandidate;
        let question = PinQuestion { retries: Some(retries), may_lack_key };
        let asked = pins.ask(&question, cancelled, &mut |pin| {
            if let Err(message) = check_pin_length(pin, info.min_pin_length) {
                return PinCheck::Rejected(message);
            }
            let answer =
                self.exchange_pin(channel, request.application, info, protocol, pin, cancelled);
            match answer {
                Ok(TokenAnswer::Token(token)) => {
                    outcome = Some(Ok(token));
                    PinCheck::Accepted
                }
                Ok(TokenAnswer::Invalid) => {
                    match self.pin_retries(channel, protocol, cancelled) {
                        Ok(0) => outcome = Some(Err(pin_blocked())),
                        Ok(left) => {
                            let doubt = if may_lack_key {
                                " This security key may not be the one that holds the key."
                            } else {
                                ""
                            };
                            return PinCheck::Rejected(format!(
                                "Wrong PIN. Tries left: {left}.{doubt}"
                            ));
                        }
                        Err(error) => outcome = Some(Err(error)),
                    }
                    PinCheck::Stop
                }
                Ok(TokenAnswer::Blocked) => {
                    outcome = Some(Err(pin_blocked()));
                    PinCheck::Stop
                }
                Ok(TokenAnswer::AuthBlocked) => {
                    outcome = Some(Err(pin_auth_blocked()));
                    PinCheck::Stop
                }
                Ok(TokenAnswer::NotSet) => {
                    outcome = Some(Err(pin_not_set(&device.to_string())));
                    PinCheck::Stop
                }
                Err(error) => {
                    outcome = Some(Err(error));
                    PinCheck::Stop
                }
            }
        });

        let token = match (outcome, asked) {
            (Some(Err(error)), _) => return Err(Attempt::Final(error)),
            (Some(Ok(token)), PinAsked::Done) => token,
            (None, PinAsked::Done) => {
                return Err(Attempt::Final(AuthenticatorError::Failed(
                    "(PIN dialog): expected a PIN the device took | received: an answer with none"
                        .to_owned(),
                )));
            }
            (_, PinAsked::Declined | PinAsked::Cancelled) | (Some(Ok(_)), _) => {
                return Err(Attempt::Final(AuthenticatorError::Cancelled));
            }
            (None, PinAsked::TimedOut) => {
                return Err(Attempt::Final(AuthenticatorError::TimedOut));
            }
            (None, PinAsked::Failed(reason)) => {
                return Err(Attempt::Final(AuthenticatorError::Failed(format!(
                    "(PIN dialog): expected the PIN to be asked | received: {reason}"
                ))));
            }
        };
        let param = token.param(protocol, &request.client_data_hash()).map_err(Attempt::Final)?;
        Ok(PinUvAuth { protocol: protocol.number(), param })
    }

    /// How many tries the PIN has left.
    fn pin_retries(
        &self,
        channel: &mut Channel<'_>,
        protocol: Protocol,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<u8, AuthenticatorError> {
        let answer = cbor_call(channel, &encode_get_pin_retries(protocol), &self.quick(cancelled))
            .map_err(exchange_error)?;
        parse_pin_retries(&answer)
    }

    /// One try of `pin`: a key agreement, then the request for a token that carries the PIN
    /// encrypted under it.
    fn exchange_pin(
        &self,
        channel: &mut Channel<'_>,
        rp_id: &str,
        info: &DeviceInfo,
        protocol: Protocol,
        pin: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<TokenAnswer, AuthenticatorError> {
        let answer =
            cbor_call(channel, &encode_get_key_agreement(protocol), &self.quick(cancelled))
                .map_err(exchange_error)?;
        let device_key = parse_key_agreement(&answer)?;
        let platform = PlatformKey::generate()?;
        let secret = platform.agree(protocol, &device_key)?;
        let pin_hash_enc = secret.encrypt(&*pin_hash_left(pin))?;
        let command = if info.token_permissions {
            encode_get_token_with_permissions(
                protocol,
                platform.cose_key(),
                &pin_hash_enc,
                PERMISSION_GET_ASSERTION,
                rp_id,
            )
        } else {
            encode_get_pin_token(protocol, platform.cose_key(), &pin_hash_enc)
        };
        let answer = Zeroizing::new(
            cbor_call(channel, &command, &self.quick(cancelled)).map_err(exchange_error)?,
        );
        parse_token_answer(&answer, &secret)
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

/// The device has no tries left for its PIN.
fn pin_blocked() -> AuthenticatorError {
    AuthenticatorError::Failed(
        "(security key PIN): expected a PIN with tries left | received: none left \
         (CTAP2_ERR_PIN_BLOCKED); the key must be reset, which erases its credentials"
            .to_owned(),
    )
}

/// The device wants to be plugged in again before it takes another PIN.
fn pin_auth_blocked() -> AuthenticatorError {
    AuthenticatorError::Failed(
        "(security key PIN): expected a key that takes a PIN | received: too many wrong tries \
         (CTAP2_ERR_PIN_AUTH_BLOCKED); unplug the key, plug it in again and sign again"
            .to_owned(),
    )
}

/// The device at `node` has no PIN set.
fn pin_not_set(node: &str) -> AuthenticatorError {
    AuthenticatorError::Failed(format!(
        "(security key PIN): expected a PIN set on {node} | received: none \
         (CTAP2_ERR_PIN_NOT_SET); set one first, for example with fido2-token -S"
    ))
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
        self.get_assertion_asking(request, cancelled, &NobodyToAsk)
    }

    fn get_assertion_asking(
        &self,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
        pins: &dyn PinAsker,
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
        let mut may_hide = Vec::new();
        for node in &nodes {
            if cancelled() {
                return Err(AuthenticatorError::Cancelled);
            }
            match self.ask(node, Asking::Holder, request, cancelled, pins) {
                Ok(assertion) => return Ok(assertion),
                Err(Attempt::Final(error)) => return Err(error),
                Err(Attempt::NotHere) => {}
                Err(Attempt::MayHide) => may_hide.push(node),
                Err(Attempt::Denied(node)) => denied.push(node),
                Err(Attempt::Skipped(reason)) => skipped.push(reason),
            }
        }
        // No device answered that it holds the key. A device that could not be used may
        // be the one that does, so what went wrong comes before "not found".
        if !denied.is_empty() {
            return Err(AuthenticatorError::Failed(format!(
                "(security key): expected permission to use {} | received: permission denied. {}",
                denied.join(", "),
                self.discovery.permission_advice()
            )));
        }
        if !skipped.is_empty() {
            return Err(AuthenticatorError::Failed(format!(
                "(security key): expected a device that answers | received: {}",
                skipped.join("; ")
            )));
        }
        match may_hide[..] {
            [] => Err(AuthenticatorError::CredentialNotFound),
            [node] => {
                self.ask(node, Asking::OnlyCandidate, request, cancelled, pins).map_err(|attempt| {
                    match attempt {
                        Attempt::Final(error) => error,
                        Attempt::NotHere | Attempt::MayHide => {
                            AuthenticatorError::CredentialNotFound
                        }
                        Attempt::Denied(reason) | Attempt::Skipped(reason) => {
                            AuthenticatorError::Failed(reason)
                        }
                    }
                })
            }
            _ => Err(AuthenticatorError::Failed(format!(
                "(security key): expected one device that may hold a verify-required key | \
                 received: {} that do not say without a PIN or biometric check; leave only the \
                 key's device plugged in and sign again",
                may_hide.len()
            ))),
        }
    }
}

#[cfg(test)]
mod tests;
