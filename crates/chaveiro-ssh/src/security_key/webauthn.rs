// SPDX-License-Identifier: GPL-3.0-or-later

//! An [`Authenticator`] over the system's WebAuthn service (`webauthn.dll` on Windows).
//!
//! The service call blocks until the touch and has no deadline of the caller's: it ends on
//! its own timeout, or when it is cancelled by an identifier made for the request. It runs
//! on a thread of its own, so that this one can watch the client and the clock, and
//! cancel the request when the client goes away.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_platform::webauthn::{
    AssertionCall, CancellationId, FailureKind, NTE_USER_CANCELLED, RawAssertion, WebAuthnApi,
    WebAuthnFailure,
};

use super::{Assertion, AssertionRequest, Authenticator, AuthenticatorError, OpenRequest};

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
    /// Whether a call to the service is still open, even if its client gave up on it.
    in_flight: Arc<AtomicBool>,
    /// Runs on the worker before it checks whether it was abandoned, so a test can hold it
    /// there and cancel in the gap between the thread starting and the service's call.
    #[cfg(test)]
    before_call: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Whether a call to the service is open in this process. Windows runs one WebAuthn
/// operation per process, whichever security key entry asked for it, so every authenticator
/// made by [`WebAuthnAuthenticator::new`] shares this one guard.
fn process_in_flight() -> &'static Arc<AtomicBool> {
    static IN_FLIGHT: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    IN_FLIGHT.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

impl WebAuthnAuthenticator {
    /// An authenticator over `api`, whose one-request-at-a-time guard is the process's: it
    /// refuses a request while any other authenticator made this way has one open.
    #[must_use]
    pub fn new(api: Arc<dyn WebAuthnApi>) -> Self {
        Self::with_guard(api, Arc::clone(process_in_flight()), POLL, CANCEL_GRACE, TIMEOUT_GRACE)
    }

    /// An authenticator over `api` that looks at the client every `poll`, leaves a request
    /// `cancel_grace` after cancelling it, and cancels one that outlives its timeout by
    /// `timeout_grace`. For the tests, which cannot wait for the real ones, and which each
    /// need a guard of their own: this one does not share the process's.
    #[must_use]
    pub fn with_pacing(
        api: Arc<dyn WebAuthnApi>,
        poll: Duration,
        cancel_grace: Duration,
        timeout_grace: Duration,
    ) -> Self {
        Self::with_guard(api, Arc::new(AtomicBool::new(false)), poll, cancel_grace, timeout_grace)
    }

    fn with_guard(
        api: Arc<dyn WebAuthnApi>,
        in_flight: Arc<AtomicBool>,
        poll: Duration,
        cancel_grace: Duration,
        timeout_grace: Duration,
    ) -> Self {
        Self {
            api,
            poll,
            cancel_grace,
            timeout_grace,
            in_flight,
            #[cfg(test)]
            before_call: None,
        }
    }
}

/// The call the service is asked to make for `request`.
fn call_for(request: &AssertionRequest<'_>) -> AssertionCall {
    AssertionCall {
        rp_id: request.application.to_owned(),
        // Windows hashes this with SHA-256 into the client data hash, as OpenSSH does.
        client_data: request.client_data.to_vec(),
        credential_id: request.key_handle.to_vec(),
        more_credential_ids: Vec::new(),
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
        self.ask_service(call_for(request), cancelled).map(assertion_from)
    }

    // One call with all of them: Windows shows one prompt, for whichever key is at hand.
    fn get_assertion_of_any(
        &self,
        request: &AssertionRequest<'_>,
        others: &[Vec<u8>],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<u8>, Assertion), AuthenticatorError> {
        let call = AssertionCall { more_credential_ids: others.to_vec(), ..call_for(request) };
        let raw = self.ask_service(call, cancelled)?;
        let signed_with = if raw.credential_id.is_empty() && others.is_empty() {
            request.key_handle.to_vec()
        } else {
            raw.credential_id.clone()
        };
        Ok((signed_with, assertion_from(raw)))
    }
}

impl WebAuthnAuthenticator {
    /// Makes `call` on the service, watching the client and the clock.
    fn ask_service(
        &self,
        call: AssertionCall,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<RawAssertion, AuthenticatorError> {
        // A cancel can only end a call the service has begun: one sent before that is lost,
        // and the prompt would stay up for nobody. A client already gone starts nothing.
        if cancelled() {
            return Err(AuthenticatorError::Cancelled);
        }
        // The service holds one request at a time for the process; an earlier one whose
        // client left may still be on its way out.
        let Some(open) = OpenRequest::take(&self.in_flight) else {
            return Err(OpenRequest::refusal());
        };
        let timeout = call.timeout;
        let id = self.api.new_cancellation_id().map_err(|failure| error_for(&failure))?;
        let (sender, receiver) = mpsc::channel();
        let worker_api = Arc::clone(&self.api);
        // Set when the client has gone or the time is up: the worker then does not start a
        // call nobody waits for, which no later cancel would reach.
        let abandoned = Arc::new(AtomicBool::new(false));
        let worker_abandoned = Arc::clone(&abandoned);
        #[cfg(test)]
        let before_call = self.before_call.clone();
        // The thread owns what it needs and is left behind when the request is given up
        // on: it ends when the service does.
        thread::Builder::new()
            .name("webauthn".into())
            .spawn(move || {
                #[cfg(test)]
                if let Some(pause) = before_call {
                    pause();
                }
                let answer = if worker_abandoned.load(Ordering::Acquire) {
                    Err(WebAuthnFailure::new(NTE_USER_CANCELLED, None))
                } else {
                    worker_api.get_assertion(&call, &id)
                };
                // Closed before the answer is sent, so a client that gets it can ask again.
                drop(open);
                // A receiver that is gone has stopped waiting; nobody wants the answer.
                let _ = sender.send(answer);
            })
            .map_err(|error| {
                AuthenticatorError::Failed(format!(
                    "(webauthn thread): expected to start | received: {error}"
                ))
            })?;

        let started = Instant::now();
        let deadline = timeout + self.timeout_grace;
        loop {
            match receiver.recv_timeout(self.poll) {
                Ok(Ok(raw)) => return Ok(raw),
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
                abandoned.store(true, Ordering::Release);
                self.cancel_and_wait(&id, &receiver);
                // A touch that came as the client left signs for nobody.
                return Err(AuthenticatorError::Cancelled);
            }
            if started.elapsed() >= deadline {
                abandoned.store(true, Ordering::Release);
                self.cancel_and_wait(&id, &receiver);
                return Err(AuthenticatorError::TimedOut);
            }
        }
    }
}

impl WebAuthnAuthenticator {
    /// Cancels the request `id` and gives it the grace period to end. The cancel is sent
    /// again on every poll: the worker may not have entered the service's call yet, and a
    /// cancel that comes before it is not remembered.
    fn cancel_and_wait(
        &self,
        id: &CancellationId,
        receiver: &mpsc::Receiver<Result<RawAssertion, WebAuthnFailure>>,
    ) {
        let started = Instant::now();
        loop {
            self.api.cancel(id);
            match receiver.recv_timeout(self.poll) {
                Err(RecvTimeoutError::Timeout) if started.elapsed() < self.cancel_grace => {}
                _ => return,
            }
        }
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
        /// As [`Script::WaitsForCancel`], but takes this long to register the call, as
        /// Windows does between being asked and being able to cancel: a cancel in the
        /// meantime is lost.
        RegistersAfter(Duration),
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
        /// Whether a call is registered, so that a cancel can find it.
        registered: AtomicBool,
        /// Cancels that came when no call was registered, and so did nothing.
        lost_cancels: Mutex<usize>,
        /// Set once the worker has reached the service's call.
        entered: (Mutex<bool>, Condvar),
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
                registered: AtomicBool::new(false),
                lost_cancels: Mutex::new(0),
                entered: (Mutex::new(false), Condvar::new()),
            })
        }

        /// Blocks until the worker is inside the service's call. A test that gives up on a
        /// request calls this first: a worker that starts late on a busy machine would
        /// otherwise see the request abandoned and end before it ever asked the service.
        fn wait_for_call(&self) {
            let (lock, signal) = &self.entered;
            let (entered, timeout) = signal
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(30), |entered| {
                    !*entered
                })
                .unwrap();
            assert!(
                !timeout.timed_out() && *entered,
                "(service call): expected the worker to reach it within 30 s | received: none"
            );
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
            *self.entered.0.lock().unwrap() = true;
            self.entered.1.notify_all();
            let script = self.script.lock().unwrap().pop_front();
            match script {
                Some(Script::Answers(answer)) => answer,
                Some(Script::WaitsForCancel) => {
                    self.registered.store(true, Ordering::SeqCst);
                    self.wait_until(&self.wake);
                    Err(WebAuthnFailure::new(NTE_USER_CANCELLED, Some("NotAllowedError".into())))
                }
                Some(Script::RegistersAfter(delay)) => {
                    thread::sleep(delay);
                    self.registered.store(true, Ordering::SeqCst);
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
            // Like the real service, a cancel that finds no call does nothing and is not
            // remembered for the call that comes after it.
            if self.registered.load(Ordering::SeqCst) {
                *self.wake.0.lock().unwrap() = true;
                self.wake.1.notify_all();
            } else {
                *self.lost_cancels.lock().unwrap() += 1;
            }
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
                credential_id: Vec::new(),
                authenticator_data: assertion.authenticator_data,
                signature: assertion.signature,
            })
        }

        fn cancel(&self, _cancellation: &CancellationId) {}
    }

    #[test]
    fn several_credentials_go_to_the_service_in_one_call_and_the_signer_is_named() {
        let api = ScriptedWebAuthn::new();
        api.next(Script::Answers(Ok(RawAssertion {
            authenticator_data: vec![1],
            signature: vec![2],
            credential_id: b"second".to_vec(),
        })));
        let others = [b"second".to_vec()];

        let (signed_with, assertion) = quick(&api)
            .get_assertion_of_any(&request(b"first", b"data", false), &others, &|| false)
            .unwrap();

        assert_eq!(signed_with, b"second");
        assert_eq!(assertion.signature, [2]);
        let calls = api.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "(calls): received: {calls:?}");
        assert_eq!(calls[0].credential_id, b"first");
        assert_eq!(calls[0].more_credential_ids, others);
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

    /// A client that is there for its first look and gone from the second: the request has
    /// started, and is then given up on.
    fn gone_from_the_second_look() -> impl Fn() -> bool {
        let looks = std::sync::atomic::AtomicUsize::new(0);
        move || looks.fetch_add(1, Ordering::SeqCst) >= 1
    }

    /// As [`gone_from_the_second_look`], but the client leaves only once the worker is inside
    /// the service's call, so the request is abandoned while the service holds it however
    /// late the worker thread was scheduled.
    fn gone_once_the_service_has_the_call(
        service: &Arc<ScriptedWebAuthn>,
    ) -> impl Fn() -> bool + use<> {
        let looks = std::sync::atomic::AtomicUsize::new(0);
        let service = Arc::clone(service);
        move || {
            if looks.fetch_add(1, Ordering::SeqCst) == 0 {
                return false;
            }
            service.wait_for_call();
            true
        }
    }

    /// Waits for the open request of `authenticator` to end, as the service ends it.
    fn wait_until_no_request_is_open(authenticator: &WebAuthnAuthenticator) {
        let limit = Instant::now() + Duration::from_secs(5);
        while authenticator.in_flight.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < limit,
                "(open request): expected it to end within 5 s | received: still open"
            );
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn raw() -> RawAssertion {
        RawAssertion {
            authenticator_data: vec![1, 2, 3],
            signature: vec![4, 5, 6],
            credential_id: Vec::new(),
        }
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
                more_credential_ids: Vec::new(),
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
        let given = service.ids_given.lock().unwrap().clone();
        let cancelled = service.cancelled.lock().unwrap().clone();
        assert!(
            !cancelled.is_empty() && cancelled.iter().all(|id| given == [*id]),
            "(cancelled ids): expected only the one id the request was made with | received: \
             {cancelled:?} for {given:?}"
        );
    }

    #[test]
    fn a_client_already_gone_starts_no_request_and_cancels_nothing() {
        let service = ScriptedWebAuthn::new();
        let authenticator = quick(&service);

        let error =
            authenticator.get_assertion(&request(b"handle", b"data", false), &|| true).unwrap_err();

        assert_eq!(error, AuthenticatorError::Cancelled);
        assert!(
            service.calls.lock().unwrap().is_empty()
                && service.ids_given.lock().unwrap().is_empty(),
            "(service): expected no call and no id | received: calls {:?}, ids {:?}",
            service.calls.lock().unwrap(),
            service.ids_given.lock().unwrap()
        );
        assert!(
            !authenticator.in_flight.load(Ordering::SeqCst),
            "(open request): expected none after a request that never started"
        );
    }

    #[test]
    fn a_client_that_leaves_before_the_worker_reaches_the_service_starts_no_call() {
        // The worker is held where it would check whether it was abandoned. The client
        // leaves in that gap: a cancel sent to the service now would find no call, so the
        // call must not be made at all.
        let service = ScriptedWebAuthn::new();
        service.next(Script::WaitsForCancel);
        let latch = Arc::new((Mutex::new(false), Condvar::new()));
        let held = Arc::clone(&latch);
        let mut authenticator = quick(&service);
        authenticator.before_call = Some(Arc::new(move || {
            let mut open = held.0.lock().unwrap();
            while !*open {
                open = held.1.wait(open).unwrap();
            }
        }));
        let opener = {
            let latch = Arc::clone(&latch);
            let service = Arc::clone(&service);
            thread::spawn(move || {
                // Let the worker go only once the client has given up on the request: the
                // first cancel the service gets is sent after the request is marked
                // abandoned. A fixed delay would race the client on a busy machine.
                let limit = Instant::now() + Duration::from_secs(30);
                while service.cancelled.lock().unwrap().is_empty() {
                    assert!(
                        Instant::now() < limit,
                        "(cancel): expected the client to give up within 30 s | received: none"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                *latch.0.lock().unwrap() = true;
                latch.1.notify_all();
            })
        };

        let error = authenticator
            .get_assertion(&request(b"handle", b"data", false), &gone_from_the_second_look())
            .unwrap_err();
        opener.join().unwrap();
        wait_until_no_request_is_open(&authenticator);

        assert_eq!(error, AuthenticatorError::Cancelled);
        assert!(
            service.calls.lock().unwrap().is_empty(),
            "(calls): expected the abandoned request never to reach the service | received: {:?}",
            service.calls.lock().unwrap()
        );
    }

    #[test]
    fn a_cancel_sent_before_the_service_registers_the_call_is_sent_again() {
        // The worker passed its check and is on its way into the service, which only
        // knows the call a moment later: the first cancels are lost, and a later one must
        // end the prompt well before the grace is up.
        let service = ScriptedWebAuthn::new();
        service.next(Script::RegistersAfter(Duration::from_millis(60)));
        let authenticator = WebAuthnAuthenticator::with_pacing(
            Arc::clone(&service) as Arc<dyn WebAuthnApi>,
            Duration::from_millis(5),
            Duration::from_secs(10),
            Duration::from_secs(10),
        );
        let started = Instant::now();

        let error = authenticator
            .get_assertion(&request(b"handle", b"data", false), &gone_from_the_second_look())
            .unwrap_err();
        let waited = started.elapsed();

        assert_eq!(error, AuthenticatorError::Cancelled);
        assert!(
            *service.lost_cancels.lock().unwrap() >= 1,
            "(lost cancels): expected the first cancel to come before the call was registered"
        );
        assert!(
            waited < Duration::from_secs(5),
            "(wait after cancelling): expected the call to end on a repeated cancel | received: \
             {waited:?} of a 10 s grace"
        );
        wait_until_no_request_is_open(&authenticator);
    }

    #[test]
    fn a_service_that_ignores_the_cancel_is_left_behind_after_the_grace() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::IgnoresCancel);
        let started = Instant::now();

        let error = quick(&service)
            .get_assertion(
                &request(b"handle", b"data", false),
                &gone_once_the_service_has_the_call(&service),
            )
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
        assert!(!service.cancelled.lock().unwrap().is_empty(), "(cancels): expected at least one");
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
    fn a_request_while_an_abandoned_one_is_still_open_is_told_so_and_one_after_it_ends_works() {
        // The first request is given up on and its worker left behind with the service
        // still holding it. A second must not start a call beside it: it is refused with
        // a plain reason, and the service is not asked.
        let service = ScriptedWebAuthn::new();
        service.next(Script::Hangs);
        service.next(Script::Answers(Ok(raw())));
        let authenticator = quick(&service);
        let first = authenticator.get_assertion(
            &request(b"handle", b"data", false),
            &gone_once_the_service_has_the_call(&service),
        );
        assert_eq!(first.unwrap_err(), AuthenticatorError::Cancelled);

        let second = authenticator.get_assertion(&request(b"handle", b"data", false), &|| false);

        assert!(
            matches!(&second, Err(AuthenticatorError::Failed(reason))
                if reason.contains("a previous security key request is still open")),
            "(second request): expected Failed naming the open request | received: {second:?}"
        );
        assert_eq!(service.calls.lock().unwrap().len(), 1, "(calls): expected only the first");

        service.release();
        wait_until_no_request_is_open(&authenticator);
        let third = authenticator.get_assertion(&request(b"handle", b"data", false), &|| false);
        assert!(third.is_ok(), "(third request): expected an assertion | received: {third:?}");
    }

    #[test]
    fn security_key_entries_share_one_open_request_guard_for_the_process() {
        // Two entries, as `platform::authenticator` makes them: one authenticator each,
        // over the same service. Windows runs one WebAuthn operation per process, so a
        // request open through the first must turn the second away before it reaches the
        // service.
        let service = ScriptedWebAuthn::new();
        let api = Arc::clone(&service) as Arc<dyn WebAuthnApi>;
        let first = WebAuthnAuthenticator::new(Arc::clone(&api));
        let second = WebAuthnAuthenticator::new(api);
        let open = OpenRequest::take(&first.in_flight).expect("(guard): expected it free at first");

        let refused = second.get_assertion(&request(b"handle", b"data", false), &|| false);

        assert!(
            matches!(&refused, Err(AuthenticatorError::Failed(reason))
                if reason.contains("a previous security key request is still open")),
            "(second entry): expected Failed naming the open request | received: {refused:?}"
        );
        assert!(service.calls.lock().unwrap().is_empty(), "(calls): expected none");
        drop(open);
        assert!(
            OpenRequest::take(&second.in_flight).is_some(),
            "(guard): expected it free once the first request ended"
        );
    }

    #[test]
    fn authenticators_made_with_pacing_keep_guards_of_their_own() {
        // The tests build many, side by side, and none may turn another away.
        let service = ScriptedWebAuthn::new();
        let first = quick(&service);
        let second = quick(&service);
        let _open = OpenRequest::take(&first.in_flight).expect("(guard): expected it free");

        assert!(OpenRequest::take(&second.in_flight).is_some());
    }

    #[test]
    fn a_request_that_ends_normally_leaves_none_open() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::Answers(Ok(raw())));
        service.next(Script::Answers(Ok(raw())));
        let authenticator = quick(&service);

        for round in 1..=2 {
            let answer =
                authenticator.get_assertion(&request(b"handle", b"data", false), &|| false);
            assert!(
                answer.is_ok(),
                "(request {round}): expected an assertion | received: {answer:?}"
            );
        }
    }

    #[test]
    fn a_panicking_call_does_not_leave_a_request_open() {
        let service = ScriptedWebAuthn::new();
        service.next(Script::Panics);
        let authenticator = quick(&service);

        let _ = authenticator.get_assertion(&request(b"handle", b"data", false), &|| false);

        wait_until_no_request_is_open(&authenticator);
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
            // Not `new`: its guard is the process's, which the test of that guard holds.
            let authenticator: Arc<dyn Authenticator> =
                Arc::new(WebAuthnAuthenticator::with_pacing(
                    Arc::new(DeviceBehindWebAuthn { device: Arc::clone(&device) }),
                    POLL,
                    CANCEL_GRACE,
                    TIMEOUT_GRACE,
                ));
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
