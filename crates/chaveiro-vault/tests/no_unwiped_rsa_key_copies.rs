// SPDX-License-Identifier: GPL-3.0-or-later

//! An account unlocks, its keys are sealed, its private key is opened once and opens an
//! organization key, and no memory block freed on the way still holds a piece of the
//! account's RSA private key: neither the PKCS#8 bytes nor a big integer's limbs of `d`,
//! `p` or `q`.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

#![allow(clippy::indexing_slicing, reason = "windows of a 2048-bit key's components")]

use std::collections::HashMap;

use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, watch, watch_for,
};
use chaveiro_vault::account::system_rng;
use chaveiro_vault::crypto::keys::SymmetricKey;
use chaveiro_vault::crypto::unlock::{
    SealedAccountKeys, WrappedAccountKeys, decrypt_organization_key, unlock_with_user_key,
};
use chaveiro_vault::crypto::{ContentFormat, EncString};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PrivateKeyParts;

/// How many bytes of a key component make one needle: long enough that no other value
/// matches by chance, short enough to fit in a part of a split or resized limb buffer.
const NEEDLE_LENGTH: usize = 24;

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

/// A window from the middle of `big_endian` as it is, and two windows of it byte-reversed:
/// how a big integer's little-endian limbs hold it. The first reversed window skips the
/// lowest limbs, so `p - 1` and the like match as well as `p`.
fn needles_of(name: &str, big_endian: &[u8]) -> Vec<Needle> {
    let middle = big_endian.len() / 2 - NEEDLE_LENGTH / 2;
    let mut little_endian = big_endian.to_vec();
    little_endian.reverse();
    vec![
        Needle::new(format!("{name}, big-endian"), &big_endian[middle..middle + NEEDLE_LENGTH]),
        Needle::new(format!("{name}, little-endian low"), &little_endian[16..16 + NEEDLE_LENGTH]),
        Needle::new(
            format!("{name}, little-endian middle"),
            &little_endian[middle..middle + NEEDLE_LENGTH],
        ),
    ]
}

#[test]
fn unlocking_an_account_and_opening_an_organization_key_leave_no_unwiped_copy_of_its_rsa_key() {
    let mut rng = system_rng();
    // The key and its encodings are made before the allocator watches: what generating
    // it frees is not the code under test.
    let user_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
    let (wrapped_private_key, wrapped_organization_key) = {
        let key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let mut needles = needles_of("PKCS#8 DER", der.as_bytes());
        needles.extend(needles_of("d", &key.d().to_be_bytes()));
        needles.extend(needles_of("p", &key.primes()[0].to_be_bytes()));
        needles.extend(needles_of("q", &key.primes()[1].to_be_bytes()));
        watch_for(needles);
        // Type 4, RSA-OAEP with SHA-1: how the server hands out organization keys.
        let organization_ciphertext = key
            .to_public_key()
            .encrypt(&mut rng, rsa::Oaep::<sha1::Sha1>::new(), &organization_key.to_bytes())
            .unwrap();
        (
            EncString::encrypt(&user_key, der.as_bytes(), ContentFormat::OctetStream, &mut rng)
                .unwrap()
                .to_string(),
            EncString::RsaOaepSha1 { data: organization_ciphertext }.to_string(),
        )
    };

    watch(|| {
        let keys = WrappedAccountKeys {
            wrapped_private_key: Some(&wrapped_private_key),
            ..WrappedAccountKeys::default()
        };
        let account = unlock_with_user_key(user_key, &keys).unwrap();
        let sealed = SealedAccountKeys::seal(account, HashMap::new()).unwrap();
        let opened = sealed.private_key().unwrap();
        assert!(opened.pkcs8_der().len() > 1000, "(opened private key): expected its PKCS#8");
        let opened_organization_key =
            decrypt_organization_key(&opened, &wrapped_organization_key, &mut rng).unwrap();
        assert_eq!(
            opened_organization_key.id(),
            organization_key.id(),
            "(opened organization key): expected the key it was made from"
        );
    });
    assert_no_unwiped_copy("the RSA private key");
}
