// SPDX-License-Identifier: GPL-3.0-or-later

//! The PIN of a security key goes through the PIN/UV auth protocols (hashed, encrypted, put
//! in a request, decrypted again), and no memory block freed on the way still holds the
//! PIN or the hash the device compares.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

use chaveiro_ssh::security_key::ctap::client_pin::{
    PlatformKey, Protocol, SharedSecret, encode_get_pin_token, encode_get_token_with_permissions,
    pin_hash_left,
};
use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, watch, watch_for,
};
use zeroize::Zeroizing;

const PIN: &str = "482913 pin";

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

#[test]
fn a_pin_through_both_protocols_leaves_no_unwiped_copy() {
    let expected_hash = *pin_hash_left(PIN.as_bytes());
    watch_for(vec![
        Needle::new("the PIN", PIN),
        Needle::new("the PIN hash", expected_hash.to_vec()),
    ]);
    watch(|| {
        let pin = Zeroizing::new(PIN.as_bytes().to_vec());
        for protocol in [Protocol::One, Protocol::Two] {
            let secret = SharedSecret::derive(protocol, &[7; 32]).unwrap();
            let platform = PlatformKey::generate().unwrap();
            let hash = pin_hash_left(&pin);
            let encrypted = secret.encrypt(&*hash).unwrap();
            let _ = encode_get_pin_token(protocol, platform.cose_key(), &encrypted);
            let _ = encode_get_token_with_permissions(
                protocol,
                platform.cose_key(),
                &encrypted,
                0x02,
                "ssh:",
            );
            let decrypted = secret.decrypt(&encrypted).unwrap();
            assert_eq!(
                decrypted.as_slice(),
                hash.as_slice(),
                "(protocol {protocol:?}): expected the hash back after the round trip"
            );
        }
    });
    assert_no_unwiped_copy("the PIN");
    assert_no_unwiped_copy("the PIN hash");
}
