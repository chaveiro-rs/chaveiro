// SPDX-License-Identifier: GPL-3.0-or-later

//! An [`Authenticator`] over the system's WebAuthn service (`webauthn.dll` on Windows).
//!
//! The service call blocks until the touch and has no deadline of the caller's: it ends on
//! its own timeout, or when it is cancelled by an identifier made for the request. It runs
//! on a thread of its own, so that this one can watch the client and the clock, and
//! cancel the request when the client goes away.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_platform::webauthn::{
    AssertionCall, CancellationId, FailureKind, RawAssertion, WebAuthnApi, WebAuthnFailure,
};

use super::{Assertion, AssertionRequest, Authenticator, AuthenticatorError};

/// How often the client is looked at while the service waits for the touch.
const POLL: Duration = Duration::from_millis(50);
/// How long a cancelled request is given to end before it is left behind.
const CANCEL_GRACE: Duration = Duration::from_secs(5);
/// How long past its own timeout the service is given to answer before it is cancelled.
const TIMEOUT_GRACE: Duration = Duration::from_secs(10);

/// Asks the WebAuthn service for what the device signs.
pub struct WebAuthnAuthenticator {
    api: Arc<dyn WebAuthnApi>,
    poll: Duration,
    cancel_grace: Duration,
    timeout_grace: Duration,
}

impl WebAuthnAuthenticator {
    /// An authenticator over `api`.
    #[must_use]
    pub fn new(api: Arc<dyn WebAuthnApi>) -> Self {
        Self::with_pacing(api, POLL, CANCEL_GRACE, TIMEOUT_GRACE)
    }

    /// An authenticator over `api` that looks at the client every `poll`, leaves a request
    /// `cancel_grace` after cancelling it, and cancels one that outlives its timeout by
    /// `timeout_grace`. For the tests, which cannot wait for the real ones.
    #[must_use]
    pub fn with_pacing(
        api: Arc<dyn WebAuthnApi>,
        poll: Duration,
        cancel_grace: Duration,
        timeout_grace: Duration,
    ) -> Self {
        Self { api, poll, cancel_grace, timeout_grace }
    }
}

/// The call the service is asked to make for `request`.
fn call_for(request: &AssertionRequest<'_>) -> AssertionCall {
    AssertionCall {
        rp_id: request.application.to_owned(),
        // Windows hashes this with SHA-256 into the client data hash, as OpenSSH does.
        client_data: request.client_data.to_vec(),
        credential_id: request.key_handle.to_vec(),
        user_verification: request.user_verification,
        timeout: request.timeout,
    }
}

/// What the device not signing means to the agent.
fn error_for(failure: &WebAuthnFailure) -> AuthenticatorError {
    match failure.kind() {
        FailureKind::NoDevice => AuthenticatorError::NoDevice,
        FailureKind::CredentialNotFound => AuthenticatorError::CredentialNotFound,
        FailureKind::Cancelled => AuthenticatorError::Cancelled,
        FailureKind::TimedOut => AuthenticatorError::TimedOut,
        FailureKind::Other => AuthenticatorError::Failed(failure.to_string()),
    }
}

fn assertion_from(raw: RawAssertion) -> Assertion {
    Assertion { authenticator_data: raw.authenticator_data, signature: raw.signature }
}

impl Authenticator for WebAuthnAuthenticator {
    fn get_assertion(
        &self,
        request: &AssertionRequest<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Assertion, AuthenticatorError> {
        let call = call_for(request);
        let id = self.api.new_cancellation_id().map_err(|failure| error_for(&failure))?;
        let (sender, receiver) = mpsc::channel();
        let worker_api = Arc::clone(&self.api);
        // The thread owns what it needs and is left behind when the request is given up
        // on: it ends when the service does.
        thread::Builder::new()
            .name("webauthn".into())
            .spawn(move || {
                // A receiver that is gone has stopped waiting; nobody wants the answer.
                let _ = sender.send(worker_api.get_assertion(&call, &id));
            })
            .map_err(|error| {
                AuthenticatorError::Failed(format!(
                    "(webauthn thread): expected to start | received: {error}"
                ))
            })?;

        let started = Instant::now();
        let deadline = request.timeout + self.timeout_grace;
        loop {
            match receiver.recv_timeout(self.poll) {
                Ok(Ok(raw)) => return Ok(assertion_from(raw)),
                Ok(Err(failure)) => return Err(error_for(&failure)),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(AuthenticatorError::Failed(
                        "(webauthn call): expected an answer | received: the call ended without one"
                            .to_owned(),
                    ));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if cancelled() {
                self.cancel_and_wait(&id, &receiver);
                // A touch that came as the client left signs for nobody.
                return Err(AuthenticatorError::Cancelled);
            }
            if started.elapsed() >= deadline {
                self.cancel_and_wait(&id, &receiver);
                return Err(AuthenticatorError::TimedOut);
            }
        }
    }
}

impl WebAuthnAuthenticator {
    /// Cancels the request `id` and gives it the grace period to end.
    fn cancel_and_wait(
        &self,
        id: &CancellationId,
        receiver: &mpsc::Receiver<Result<RawAssertion, WebAuthnFailure>>,
    ) {
        self.api.cancel(id);
        let _ = receiver.recv_timeout(self.cancel_grace);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};

    use chaveiro_platform::webauthn::{
        HRESULT_ERROR_TIMEOUT, NTE_DEVICE_NOT_FOUND, NTE_EXISTS, NTE_NOT_FOUND, NTE_USER_CANCELLED,
    };

    use super::super::tests::{
        KEY_HANDLE, ScriptedAuthenticator, SecurityKeyFixture, verify_as_sshd,
    };
    use super::super::{FLAG_USER_PRESENCE_REQUIRED, FLAG_USER_VERIFICATION_REQUIRED};
    use super::*;
    use crate::device::SigningSource;
    use crate::security_key::SecurityKeySource;
    use chaveiro_ssh_parse::SignFlags;

    /// What the next call to a [`ScriptedWebAuthn`] does.
    enum Script {
        /// Answers with this.
        Answers(Result<RawAssertion, WebAuthnFailure>),
        /// Waits for the touch that does not come, until it is cancelled, then fails as
        /// Windows does.
        WaitsForCancel,
        /// Waits and does not end when cancelled, until the test lets it go.
        IgnoresCancel,
        /// Waits for nothing and does not answer until the test lets it go, whatever happens.
        Hangs,
        /// Panics, as a bug in the service's binding would.
        Panics,
    }

    /// The WebAuthn service as a test scripts it: it records the calls it gets and the
    /// cancellations, and answers as it is told.
    struct ScriptedWebAuthn {
        script: Mutex<VecDeque<Script>>,
        calls: Mutex<Vec<AssertionCall>>,
        cancelled: Mutex<Vec<CancellationId>>,
        ids_given: Mutex<Vec<CancellationId>>,
        id_fails: AtomicBool,
        wake: (Mutex<bool>, Condvar),
        released: (Mutex<bool>, Condvar),
    }

    impl ScriptedWebAuthn {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::default(),
                calls: Mutex::default(),
                cancelled: Mutex::default(),
                ids_given: Mutex::default(),
                id_fails: AtomicBool::new(false),
                wake: (Mutex::new(false), Condvar::new()),
                released: (Mutex::new(false), Condvar::new()),
            })
        }

        fn next(&self, script: Script) {
            self.script.lock().unwrap().push_back(script);
        }

        /// Lets a call that [`Script::IgnoresCancel`] or [`Script::Hangs`] end.
        fn release(&self) {
            *self.released.0.lock().unwrap() = true;
            self.released.1.notify_all();
        }

        fn wait_until(&self, flag: &(Mutex<bool>, Condvar)) {
            let mut set = flag.0.lock().unwrap();
            while !*set {
                set = flag.1.wait(set).unwrap();
            }
        }
    }

    impl WebAuthnApi for ScriptedWebAuthn {
        fn new_cancellation_id(&self) -> Result<CancellationId, WebAuthnFailure> {
            if self.id_fails.load(Ordering::SeqCst) {
                return Err(WebAuthnFailure::new(NTE_EXISTS, Some("InvalidStateError".into())));
            }
            let mut given = self.ids_given.lock().unwrap();
            let id = CancellationId([u8::try_from(given.len() + 1).unwrap(); 16]);
            given.push(id);
            Ok(id)
        }

        fn get_assertion(
            &self,
            call: &AssertionCall,
            _cancellation: &CancellationId,
        ) -> Result<RawAssertion, WebAuthnFailure> {
            self.calls.lock().unwrap().push(call.clone());
            let script = self.script.lock().unwrap().pop_front();
            match script {
                Some(Script::Answers(answer)) => answer,
                Some(Script::WaitsForCancel) => {
                    self.wait_until(&self.wake);
                    Err(WebAuthnFailure::new(NTE_USER_CANCELLED, Some("NotAllowedError".into())))
                }
                Some(Script::IgnoresCancel | Script::Hangs) => {
                    self.wait_until(&self.released);
                    Err(WebAuthnFailure::new(NTE_USER_CANCELLED, None))
                }
                Some(Script::Panics) => panic!("(scripted service): a bug in the binding"),
                None => panic!("(scripted service): expected a scripted answer | received: none"),
            }
        }

        fn cancel(&self, cancellation: &CancellationId) {
            self.cancelled.lock().unwrap().push(*cancellation);
            *self.wake.0.lock().unwrap() = true;
            self.wake.1.notify_all();
        }
    }

    /// A service that signs as a real device holding `device` does: through the same
    /// scripted device the other tests use, with the call as Windows would hand it on.
    struct DeviceBehindWebAuthn {
        device: Arc<ScriptedAuthenticator>,
    }

    impl WebAuthnApi for DeviceBehindWebAuthn {
        fn new_cancellation_id(&self) -> Result<CancellationId, WebAuthnFailure> {
            Ok(CancellationId([1; 16]))
        }

        fn get_assertion(
            &self,
            call: &AssertionCall,
            _cancellation: &CancellationId,
        ) -> Result<RawAssertion, WebAuthnFailure> {
            // Windows always asks for the touch, so the device sees one required.
            let request = AssertionRequest {
                application: &call.rp_id,
                client_data: &call.client_data,
                key_handle: &call.credential_id,
                user_presence: true,
                user_verification: call.user_verification,
                timeout: call.timeout,
            };
            let assertion =
                self.device.get_assertion(&request, &|| false).unwrap_or_else(|error| {
                    panic!("(scripted device): expected a signature | {error:?}")
                });
            Ok(RawAssertion {
                authenticator_data: assertion.authenticator_data,
                signature: assertion.signature,
            })
        }

        fn cancel(&self, _cancellation: &CancellationId) {}
    }

    fn request<'a>(
        handle: &'a [u8],
        data: &'a [u8],
        user_verification: bool,
    ) -> AssertionRequest<'a> {
        AssertionRequest {
            application: "ssh:",
            client_data: data,
            key_handle: handle,
            user_presence: true,
            user_verification,
            timeout: Duration::from_secs(30),
        }
    }

    fn quick(api: &Arc<ScriptedWebAuthn>) -> WebAuthnAuthenticator {
        WebAuthnAuthenticator::with_pacing(
            Arc::clone(api) as Arc<dyn WebAuthnApi>,
            Duration::from_millis(5),
            Duration::from_millis(100),
            Duration::from_millis(100),
        )
    }

    fn raw() -> RawAssertion {
        RawAssertion { authenticator_data: vec![1, 2, 3], signature: vec![4, 5, 6] }
    }

    #[test]
    fn the_request_reaches_the_service_as_the_application_the_raw_data_and_the_handle() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::Answers(Ok(raw())));
        let authenticator = quick(&service);

        let assertion = authenticator
            .get_assertion(&request(b"handle", b"data to sign", true), &|| false)
            .unwrap();

        assert_eq!(
            assertion,
            Assertion { authenticator_data: vec![1, 2, 3], signature: vec![4, 5, 6] },
            "(assertion): expected what the service answered"
        );
        let calls = service.calls.lock().unwrap();
        assert_eq!(
            *calls,
            [AssertionCall {
                rp_id: "ssh:".into(),
                // Raw, not hashed: Windows hashes it, so the device signs OpenSSH's hash.
                client_data: b"data to sign".to_vec(),
                credential_id: b"handle".to_vec(),
                user_verification: true,
                timeout: Duration::from_secs(30),
            }],
            "(call to the service)"
        );
    }

    #[test]
    fn each_failure_of_the_service_is_the_error_it_means() {
        let cases = [
            (NTE_DEVICE_NOT_FOUND, AuthenticatorError::NoDevice),
            (NTE_NOT_FOUND, AuthenticatorError::CredentialNotFound),
            (NTE_USER_CANCELLED, AuthenticatorError::Cancelled),
            (HRESULT_ERROR_TIMEOUT, AuthenticatorError::TimedOut),
            (
                NTE_EXISTS,
                AuthenticatorError::Failed(
                    "Windows WebAuthn error 0x8009000f (InvalidStateError)".into(),
                ),
            ),
        ];
        for (hresult, expected) in cases {
            let service = ScriptedWebAuthn::new();
            service.next(Script::Answers(Err(WebAuthnFailure::new(
                hresult,
                (hresult == NTE_EXISTS).then(|| "InvalidStateError".to_owned()),
            ))));

            let error = quick(&service)
                .get_assertion(&request(b"handle", b"data", false), &|| false)
                .unwrap_err();

            assert_eq!(error, expected, "(error for {hresult:#010x})");
        }
    }

    #[test]
    fn a_client_that_leaves_cancels_the_request_the_service_is_waiting_on() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::WaitsForCancel);
        let gone_after = Instant::now() + Duration::from_millis(30);

        let error = quick(&service)
            .get_assertion(&request(b"handle", b"data", false), &|| Instant::now() >= gone_after)
            .unwrap_err();

        assert_eq!(error, AuthenticatorError::Cancelled);
        assert_eq!(
            *service.cancelled.lock().unwrap(),
            *service.ids_given.lock().unwrap(),
            "(cancelled ids): expected the one id the request was made with"
        );
        assert_eq!(service.cancelled.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_service_that_ignores_the_cancel_is_left_behind_after_the_grace() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::IgnoresCancel);
        let started = Instant::now();

        let error = quick(&service)
            .get_assertion(&request(b"handle", b"data", false), &|| true)
            .unwrap_err();
        let waited = started.elapsed();
        service.release();

        assert_eq!(error, AuthenticatorError::Cancelled);
        assert!(
            waited >= Duration::from_millis(100) && waited < Duration::from_secs(3),
            "(wait after cancelling): expected the 100 ms grace | received: {waited:?}"
        );
    }

    #[test]
    fn a_service_that_outlives_its_timeout_is_cancelled_and_reported_as_timed_out() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::WaitsForCancel);
        let mut short = request(b"handle", b"data", false);
        short.timeout = Duration::from_millis(50);

        let error = quick(&service).get_assertion(&short, &|| false).unwrap_err();

        assert_eq!(error, AuthenticatorError::TimedOut);
        assert_eq!(service.cancelled.lock().unwrap().len(), 1, "(cancels): expected one");
    }

    #[test]
    fn a_service_call_that_panics_is_a_failure_and_not_a_hang() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::Panics);

        let error = quick(&service)
            .get_assertion(&request(b"handle", b"data", false), &|| false)
            .unwrap_err();

        assert!(
            matches!(&error, AuthenticatorError::Failed(reason) if reason.contains("ended without one")),
            "(error): expected Failed naming the call | received: {error:?}"
        );
    }

    #[test]
    fn a_service_that_cannot_make_a_cancellation_id_fails_before_asking_the_device() {
        let service = ScriptedWebAuthn::new();
        service.id_fails.store(true, Ordering::SeqCst);

        let error = quick(&service)
            .get_assertion(&request(b"handle", b"data", false), &|| false)
            .unwrap_err();

        assert!(matches!(error, AuthenticatorError::Failed(_)), "received: {error:?}");
        assert!(service.calls.lock().unwrap().is_empty(), "(calls): expected none");
    }

    #[test]
    fn a_hung_service_does_not_block_a_later_request() {
        // The first request is given up on and its worker left behind; the second, on a
        // service that answers, is not held up by it.
        let service = ScriptedWebAuthn::new();
        service.next(Script::Hangs);
        service.next(Script::Answers(Ok(raw())));
        let authenticator = quick(&service);
        let first = authenticator.get_assertion(&request(b"handle", b"data", false), &|| true);
        assert_eq!(first.unwrap_err(), AuthenticatorError::Cancelled);

        let second = authenticator.get_assertion(&request(b"handle", b"data", false), &|| false);

        service.release();
        assert!(second.is_ok(), "(second request): expected an assertion | received: {second:?}");
    }

    #[test]
    fn a_security_key_signs_through_the_service_as_sshd_verifies_it() {
        for flags in [
            FLAG_USER_PRESENCE_REQUIRED,
            FLAG_USER_PRESENCE_REQUIRED | FLAG_USER_VERIFICATION_REQUIRED,
        ] {
            let device = Arc::new(ScriptedAuthenticator::ed25519());
            let fixture = SecurityKeyFixture::write(
                &format!("webauthn-{flags}"),
                &device.key_file_text(flags),
            );
            let authenticator: Arc<dyn Authenticator> =
                Arc::new(WebAuthnAuthenticator::new(Arc::new(DeviceBehindWebAuthn {
                    device: Arc::clone(&device),
                })));
            let (source, public) = SecurityKeySource::open(&fixture.path, authenticator).unwrap();
            let data = b"the exact bytes ssh-agent was asked to sign";

            let signature = source
                .sign(data, SignFlags(0), &|| false)
                .unwrap_or_else(|error| panic!("(signature, flags {flags}): {error}"));

            // `sshd` checks the device's signature over the hash of exactly these bytes.
            verify_as_sshd(&public.blob, data, &signature, true)
                .unwrap_or_else(|error| panic!("(signature, flags {flags}): {error}"));
            let seen = device.seen();
            assert_eq!(seen.len(), 1);
            assert_eq!(
                (seen[0].application.as_str(), seen[0].key_handle.as_slice()),
                ("ssh:", KEY_HANDLE),
                "(request the device saw, flags {flags})"
            );
            assert_eq!(
                seen[0].user_verification,
                flags & FLAG_USER_VERIFICATION_REQUIRED != 0,
                "(verification asked for, flags {flags})"
            );
        }
    }

    /// Signs with a real security key through the real WebAuthn service, and checks the
    /// signature as `sshd` does. For a person with a key, on Windows:
    ///
    /// ```text
    /// $env:CHAVEIRO_TEST_SECURITY_KEY = "C:\path\to\id_ed25519_sk"
    /// cargo test -p chaveiro-ssh --lib -- --ignored a_real_security_key_signs
    /// ```
    ///
    /// The file is one made with `ssh-keygen -t ed25519-sk` (or `ecdsa-sk`) for the key
    /// plugged in, without a passphrase. Windows shows its prompt: touch the key, and give
    /// its PIN if it asks.
    #[test]
    #[cfg(windows)]
    #[ignore = "needs a security key and a person to touch it; see the doc comment"]
    fn a_real_security_key_signs_through_windows_as_sshd_verifies_it() {
        let path = std::env::var_os("CHAVEIRO_TEST_SECURITY_KEY").unwrap_or_else(|| {
            panic!("(CHAVEIRO_TEST_SECURITY_KEY): expected the path of an id_*_sk file | received: unset")
        });
        let authenticator = crate::security_key::platform_authenticator()
            .unwrap_or_else(|reason| panic!("(authenticator): expected one on Windows | {reason}"));
        let (source, public) = SecurityKeySource::open(std::path::Path::new(&path), authenticator)
            .unwrap_or_else(|error| panic!("(security key file): expected it to open | {error}"));
        let data = b"the bytes a real device signs under the hash OpenSSH uses";

        let signature = source.sign(data, SignFlags(0), &|| false).unwrap_or_else(|error| {
            panic!("(signature): expected the touched key to sign | {error}")
        });

        verify_as_sshd(&public.blob, data, &signature, true)
            .unwrap_or_else(|error| panic!("(signature): expected sshd to accept it | {error}"));
    }
}
