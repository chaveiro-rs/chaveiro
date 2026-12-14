// SPDX-License-Identifier: GPL-3.0-or-later

//! Not a check: what the requests to an unlocked database cost, on a database of a size a
//! person keeps. Run with
//! `cargo nextest run -p chaveiro-agent --release --run-ignored only --no-capture -E
//! 'test(costs_of_the_requests_to_a_large_database)'`.
//!
//! The derivation is AES-KDF with two rounds, so an unlock and a write measure what the
//! agent does around it: a real file adds its own derivation to both. The system's sealer is
//! registered, as the agent registers it at start.

use std::time::{Duration, Instant};

use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestGroup, database_xml};
use chaveiro_ssh::key::private_key_from_openssh_text;

use super::write::{a_login, run_ok};
use super::*;
use crate::vault::VaultWrite;

/// Logins in each group of the measured database.
const LOGINS: u8 = 250;
/// Groups of logins: a thousand logins in all, besides the two SSH keys.
const COPIES: u8 = 4;

/// The database: `LOGINS * COPIES` logins with notes, a hidden custom field and, for one in
/// ten, a TOTP seed; and two SSH keys, one with a passphrase.
fn large_database(writer: &mut Kdbx4Writer) -> Vec<u8> {
    let notes = "a line of notes that a person keeps with a login ".repeat(4);
    let mut groups = Vec::new();
    for copy in 0..COPIES {
        let mut entries = Vec::new();
        for n in 0..LOGINS {
            let mut entry = TestEntry::login(
                n.wrapping_add(1),
                &format!("site {copy}-{n}"),
                "user",
                &format!("pw-{copy}-{n}"),
            );
            // Unique per group and login, and never the nil UUID.
            entry.uuid[0] = 200 + copy;
            entry.fields.push(field("URL", &format!("https://site{n}.example"), false));
            entry.fields.push(field("Notes", &notes, false));
            entry.fields.push(field("Security answer", &format!("answer {n}"), true));
            if n % 10 == 0 {
                entry.fields.push(field("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", true));
            }
            entries.push(entry);
        }
        groups.push(TestGroup {
            uuid: [100 + copy; 16],
            name: format!("Group {copy}"),
            entries,
            groups: Vec::new(),
        });
    }
    let plain = ssh_entry(writer, 251, "plain key", "", &ssh_fixture("id_ed25519_plain"), vec![]);
    let encrypted =
        ssh_entry(writer, 252, "encrypted key", KEY_PASSPHRASE, &ssh_fixture("id_ed25519"), vec![]);
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![plain, encrypted], groups };
    let xml = database_xml("Measured", None, &root, &mut writer.protector());
    writer.write(&CompositeKey::new(Some(WRITTEN_PASSWORD), None).unwrap(), &xml)
}

/// Runs `step` `runs` times and prints the median, the fastest and the slowest.
fn measure(what: &str, runs: usize, mut step: impl FnMut()) -> Duration {
    let mut times: Vec<Duration> = (0..runs)
        .map(|_| {
            let started = Instant::now();
            step();
            started.elapsed()
        })
        .collect();
    times.sort();
    let median = times[times.len() / 2];
    let micros = |time: Duration| time.as_secs_f64() * 1e6;
    println!(
        "{what}: median {:.1} µs, min {:.1} µs, max {:.1} µs ({runs} runs)",
        micros(median),
        micros(times[0]),
        micros(times[times.len() - 1])
    );
    median
}

#[test]
#[ignore = "a measurement, not a check"]
fn costs_of_the_requests_to_a_large_database() {
    if let Ok(sealer) = chaveiro_platform::sealing::detect_memory_sealer() {
        chaveiro_core::seal::set_memory_sealer(sealer);
    }
    println!("sealer: {:?}", chaveiro_core::seal::registered_backend());
    let scratch = Scratch::new("measure");
    let mut writer = Kdbx4Writer::new();
    scratch.hold_bytes(&large_database(&mut writer));
    println!("database: {} bytes", fs::metadata(scratch.database()).unwrap().len());
    let mut account = scratch.account_accepting_weak_kdf();

    measure("unlock", 11, || {
        account.lock();
        account.unlock(WRITTEN_PASSWORD).unwrap();
    });
    let items = account.items().unwrap();
    println!("items: {}", items.len());
    measure("list", 51, || {
        assert_eq!(account.items().unwrap().len(), items.len());
    });
    let login = item_named(&items, "site 2-125");
    measure("vault get password", 201, || {
        assert!(revealed(&account, login, SecretField::Password).is_some());
    });
    let totp = item_named(&items, "site 2-120");
    measure("vault get totp", 201, || {
        assert!(revealed(&account, totp, SecretField::Totp).is_some());
    });
    for (name, fixture) in [("plain key", "id_ed25519_plain"), ("encrypted key", "id_ed25519")] {
        let key = item_named(&items, name);
        let public = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../chaveiro-ssh/tests/fixtures")
                .join(format!("{fixture}.pub")),
        )
        .unwrap();
        let blob = blob_of(public.trim());
        measure(&format!("signature key, {name}"), 51, || {
            let text = account.ssh_private_key(&key.id).unwrap();
            let text = std::str::from_utf8(text.expose()).unwrap();
            private_key_from_openssh_text(text, &blob).unwrap();
        });
    }
    let id = item_named(&account.items().unwrap(), "site 3-7").id.clone();
    let mut round = 0;
    measure("write (edit one login)", 11, || {
        round += 1;
        let login = a_login(&format!("renamed {round}"));
        run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    });
}
