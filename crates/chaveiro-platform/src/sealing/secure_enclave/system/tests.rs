// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::{Duration, Instant};

use chaveiro_core::seal::{SESSION_KEY_LEN, SealingSession};

use super::*;
use crate::sealing::detect_memory_sealer;

/// Set to `1` to make the test fail, instead of noting the reason, where this Mac's
/// Secure Enclave gives no key.
const REQUIRE_VARIABLE: &str = "CHAVEIRO_TEST_SECURE_ENCLAVE";

/// How many unwraps the cost is measured over.
const MEASURED_UNWRAPS: usize = 50;

/// The real enclave, from a test binary that carries no entitlement and only the linker's
/// ad hoc signature. Where it gives no key, detection must fall back with the same
/// reason; where it does, a session seals through it and one unwrap is timed. Both
/// outcomes print a `::notice::` line for the CI log.
#[test]
fn the_secure_enclave_of_this_mac_seals_or_detection_says_why_not() {
    let started = Instant::now();
    let key = match SystemEnclaveKey::create() {
        Ok(key) => key,
        Err(error) => {
            println!(
                "::notice title=Secure Enclave::no key from this Mac's Secure Enclave: {error}"
            );
            assert!(
                std::env::var_os(REQUIRE_VARIABLE).is_none(),
                "({REQUIRE_VARIABLE} set): expected a Secure Enclave key | received: {error}"
            );
            let reason = detect_memory_sealer().map(|sealer| sealer.backend()).unwrap_err();
            assert_eq!(reason, error.to_string(), "(detection without an enclave key)");
            return;
        }
    };
    let created_in = started.elapsed();

    let sealer = detect_memory_sealer().unwrap();
    assert_eq!(sealer.backend(), BACKEND);
    let session = SealingSession::with_sealer(sealer).unwrap();
    let sealed = session.seal(b"vault user key").unwrap();
    assert_eq!(sealed.unseal().unwrap().expose(), b"vault user key");
    drop(session);
    assert!(sealed.unseal().is_err(), "(a value after its enclave key was released)");

    let wrapped = key.wrap(&[7; SESSION_KEY_LEN]).unwrap();
    let mut times: Vec<Duration> = (0..MEASURED_UNWRAPS)
        .map(|_| {
            let started = Instant::now();
            assert_eq!(key.unwrap(&wrapped).unwrap().expose(), [7; SESSION_KEY_LEN]);
            started.elapsed()
        })
        .collect();
    times.sort();
    println!(
        "::notice title=Secure Enclave::ephemeral key created in {created_in:?}; one unwrap \
         (the cost each seal and open adds): median {:?}, fastest {:?}, slowest {:?} over \
         {MEASURED_UNWRAPS}",
        times[MEASURED_UNWRAPS / 2],
        times[0],
        times[MEASURED_UNWRAPS - 1]
    );
}
