// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::{Mutex, mpsc};

use chaveiro_core::policy::{Gate, OriginRule};
use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};

use super::*;
use crate::vault::tests::{
    FAKE_CHALLENGE, FakeVaultAccount, MASTER_PASSWORD, SERVER, config, fixture,
    fixture_key_certificate, load_vault_keys, service, strict_policy,
};
use crate::vault::{ProviderContext, ProviderError, VaultChange};

#[test]
fn a_locked_vault_key_gets_the_default_policy_and_its_own_after_the_unlock() {
    let (service, _changes) =
        service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
    let config = config(SERVER);

    let locked = load_vault_keys(&service, &config, &[], None);
    assert!(locked.problems.is_empty(), "received: {:?}", locked.problems);
    assert_eq!(locked.entries.len(), 1);
    assert_eq!(locked.entries[0].name, "deploy");
    assert_eq!(locked.entries[0].kind, proto::KeySource::Vault);
    assert_eq!(locked.entries[0].policy, KeyPolicy::vault_default());
    assert!(!locked.entries[0].source.is_ready());

    service.prove_password(MASTER_PASSWORD).unwrap();
    let unlocked = load_vault_keys(&service, &config, &[], None);
    assert_eq!(unlocked.entries[0].policy, strict_policy());
    assert!(unlocked.entries[0].source.is_ready());
}

#[test]
fn the_certificate_of_a_vault_key_is_offered_and_outlives_a_lock() {
    let line = fixture_key_certificate(&CertificateSpec {
        key_id: "deploy cert".into(),
        ..CertificateSpec::default()
    });
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_certificate("item-1", &line),
    );
    let config = config(SERVER);

    // Locked since the start: the custom fields cannot be read, so there is none yet.
    let locked = load_vault_keys(&service, &config, &[], None);
    assert!(locked.entries[0].certificate.is_none(), "(vault never unlocked)");

    service.prove_password(MASTER_PASSWORD).unwrap();
    let unlocked = load_vault_keys(&service, &config, &[], None);
    let reading = unlocked.entries[0].certificate.as_ref().unwrap().current();
    assert!(
        matches!(&reading, CertificateReading::Found(found) if found.key_id == "deploy cert"),
        "(unlocked vault): expected the certificate | received: {reading:?}"
    );

    // The key list is rebuilt from the cleartext index at each lock: the certificate
    // read while unlocked stays with the key.
    assert!(service.lock("test"));
    let relocked = load_vault_keys(&service, &config, &[], None);
    assert_eq!(
        relocked.entries[0].certificate.as_ref().unwrap().current(),
        reading,
        "(locked again)"
    );
}

#[test]
fn a_logout_forgets_the_certificates_of_the_vault() {
    let line = fixture_key_certificate(&CertificateSpec::default());
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_certificate("item-1", &line),
    );
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert_eq!(service.ssh_key_certificates().len(), 1);

    service.logout().unwrap();

    assert!(service.ssh_key_certificates().is_empty(), "(after a logout): expected no certificate");
}

#[test]
fn a_vault_certificate_for_another_key_is_kept_as_unusable_and_the_key_is_served() {
    let other = {
        let public = PublicKeyInfo::from_openssh_line(&fixture("id_ecdsa_p256.pub")).unwrap();
        certificate_line_for_blob(&public.blob, &CertificateSpec::default())
    };
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_certificate("item-1", &other),
    );
    service.prove_password(MASTER_PASSWORD).unwrap();

    let loaded = load_vault_keys(&service, &config(SERVER), &[], None);

    assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
    let reading = loaded.entries[0].certificate.as_ref().unwrap().current();
    assert!(
        matches!(&reading, CertificateReading::Unusable(reason) if reason.contains("SHA256:")),
        "(certificate of another key): expected Unusable | received: {reading:?}"
    );
}

#[test]
fn a_configured_entry_renames_the_key_and_only_tightens_its_policy() {
    let (service, _changes) = service(FakeVaultAccount::locked().with_key(
        "item-1",
        "deploy",
        KeyPolicy::vault_default(),
    ));
    let config = config(&format!(
        "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"master\"\norigins = [\"local\", \"wsl\"]\n"
    ));
    service.prove_password(MASTER_PASSWORD).unwrap();

    let loaded = load_vault_keys(&service, &config, &[], None);

    assert!(loaded.problems.is_empty(), "received: {:?}", loaded.problems);
    assert_eq!(loaded.entries[0].name, "infra");
    assert_eq!(loaded.entries[0].policy.gate, Gate::Master, "the stricter gate wins");
    // `wsl` is not in the item's origins, so the entry cannot add it.
    assert_eq!(loaded.entries[0].policy.origins, vec![OriginRule::Local]);
}

/// #208: an entry that names another vault is left to it, and one that names none is
/// the default vault's.
#[test]
fn a_vault_serves_only_the_entries_of_its_scope() {
    let (service, _changes) = service(FakeVaultAccount::locked().with_key(
        "item-1",
        "deploy",
        KeyPolicy::vault_default(),
    ));
    let config = config(
        "[vaults.home]\nserver = \"https://vault.example.com\"\n\
         [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
         [keys.infra]\nsource = \"vault\"\nvault = \"work\"\nitem = \"deploy\"\n",
    );
    service.prove_password(MASTER_PASSWORD).unwrap();

    let home = VaultScope { name: Some("home"), takes_unnamed: false };
    let at_home =
        load_scoped_vault_keys(&service, &config, home, &BTreeSet::new(), &[], None, None);
    assert!(at_home.problems.is_empty(), "(home): received: {:?}", at_home.problems);
    assert_eq!(at_home.entries[0].name, "deploy", "(home): expected work's entry left out");

    let work = VaultScope { name: Some("work"), takes_unnamed: false };
    let at_work =
        load_scoped_vault_keys(&service, &config, work, &BTreeSet::new(), &[], None, None);
    assert_eq!(at_work.entries[0].name, "infra", "(work): expected its entry's name");

    let unnamed = ConfiguredSource::Vault {
        vault: None,
        selector: VaultKeySelector::ItemName("deploy".into()),
        tighten: PolicyOverride::default(),
    };
    assert!(VaultScope::EVERY_ENTRY.holds(&unnamed));
    assert!(!home.holds(&unnamed), "(unnamed entry, not the default vault): expected not held");
    assert!(VaultScope { takes_unnamed: true, ..home }.holds(&unnamed));
}

#[test]
fn an_entry_that_names_no_item_or_several_is_a_problem() {
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", KeyPolicy::vault_default())
            .with_item(
                VaultSshKey {
                    id: "item-2".into(),
                    name: "deploy".into(),
                    public_key: Some(fixture("id_rsa.pub")),
                    policy: None,
                },
                "",
            ),
    );
    let config = config(&format!(
        "{SERVER}[keys.gone]\nsource = \"vault\"\nitem = \"no such\"\n[keys.twice]\nsource = \"vault\"\nitem = \"deploy\"\n"
    ));

    let loaded = load_vault_keys(&service, &config, &[], None);

    let problems: Vec<(&str, &str)> = loaded
        .problems
        .iter()
        .map(|problem| (problem.name.as_str(), problem.message.as_str()))
        .collect();
    assert_eq!(
        problems,
        [
            (
                "gone",
                "(vault item): expected an SSH key item named \"no such\" | received: no such SSH key in the vault"
            ),
            (
                "twice",
                "(vault item): expected an SSH key item named \"deploy\" to name one SSH key | received: 2 of them, each served under this entry's restrictions; use item_id or fingerprint"
            ),
        ]
    );
    // Both items are still served, under their own names made distinct.
    let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["deploy", "deploy (vault)"]);
}

/// Regression: the restrictions of the second entry were dropped with a warning, while
/// the restore dialog showed them as applied.
#[test]
fn a_second_entry_for_the_same_item_still_restricts_its_key() {
    let carried = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
    let (service, _changes) =
        service(FakeVaultAccount::locked().with_key("item-1", "deploy", carried));
    let config = config(&format!(
        "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\norigins = [\"local\"]\n\
         [keys.strict]\nsource = \"vault\"\nitem_id = \"item-1\"\ngate = \"master\"\n"
    ));
    service.prove_password(MASTER_PASSWORD).unwrap();

    let loaded = load_vault_keys(&service, &config, &[], None);

    let [entry] = loaded.entries.as_slice() else {
        panic!("(served keys): expected one | received: {}", loaded.entries.len());
    };
    let shown = served_policy(&service.ssh_keys()[0], &config, VaultScope::EVERY_ENTRY);
    assert_eq!(shown.gate, Gate::Master, "(policy a dialog shows): received {shown:?}");
    assert_eq!(entry.policy, shown, "(listed policy): expected the one a dialog shows");
    assert_eq!(entry.source.policy_now(), Some(shown), "(policy of a signature)");
    assert_eq!(entry.name, "infra", "(key name): expected the first entry's");
    assert_eq!(
        loaded.problems.iter().map(|problem| problem.message.as_str()).collect::<Vec<_>>(),
        ["(vault item \"deploy\"): expected one entry per item | received: also named by \
          \"infra\", whose name it keeps; the restrictions of both apply"]
    );
}

/// Regression: of two items with one key the first is served, and what the other one
/// or its entry restricts was dropped with it.
#[test]
fn a_key_two_items_hold_is_served_under_the_restrictions_of_both() {
    let loose = KeyPolicy {
        gate: Gate::None,
        origins: vec![OriginRule::Local, OriginRule::Wsl],
        ..KeyPolicy::vault_default()
    };
    let strict = KeyPolicy { origins: vec![OriginRule::Local], ..strict_policy() };
    // Served is the first by name, "a", whichever is the strict one.
    for strict_item in ["a", "b"] {
        for strict_in_entry in [true, false] {
            let case = format!("strict: {strict_item}, by its entry: {strict_in_entry}");
            let policy_of = |name: &str| {
                if name == strict_item && !strict_in_entry { strict.clone() } else { loose.clone() }
            };
            let (service, _changes) = service(
                FakeVaultAccount::locked().with_key("item-a", "a", policy_of("a")).with_key(
                    "item-b",
                    "b",
                    policy_of("b"),
                ),
            );
            let entry = format!(
                "[keys.strict]\nsource = \"vault\"\nitem_id = \"item-{strict_item}\"\n\
                 gate = \"master\"\norigins = [\"local\"]\n"
            );
            let config = config(&format!("{SERVER}{}", if strict_in_entry { &entry } else { "" }));
            let listed_locked = load_vault_keys(&service, &config, &[], None);
            service.prove_password(MASTER_PASSWORD).unwrap();
            let listed_unlocked = load_vault_keys(&service, &config, &[], None);

            // The key listed while the vault was locked signs once it is unlocked.
            for (listed, loaded) in [("locked", listed_locked), ("unlocked", listed_unlocked)] {
                let [key] = loaded.entries.as_slice() else {
                    panic!("({case}): expected one key | received: {}", loaded.entries.len());
                };
                let now = key.source.policy_now().expect("the policy of an unlocked vault");
                assert_eq!(
                    (now.gate, now.origins.as_slice()),
                    (Gate::Master, [OriginRule::Local].as_slice()),
                    "({case}; policy of a signature, listed {listed})"
                );
                if listed == "unlocked" {
                    assert_eq!(key.policy, now, "({case}; listed policy)");
                }
            }
        }
    }
}

#[test]
fn an_item_that_takes_a_configured_name_frees_neither_key_from_the_entry() {
    // The configured key asks for the master password; a second item named alike,
    // as `ssh new deploy` would have made, carries no policy at all.
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", KeyPolicy::vault_default())
            .with_item(
                VaultSshKey {
                    id: "item-2".into(),
                    name: "deploy".into(),
                    public_key: Some(fixture("id_rsa.pub")),
                    policy: Some(KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() }),
                },
                "",
            ),
    );
    let config = config(&format!(
        "{SERVER}[keys.deploy]\nsource = \"vault\"\nitem = \"deploy\"\ngate = \"master\"\norigins = [\"local\"]\n"
    ));
    service.prove_password(MASTER_PASSWORD).unwrap();

    let loaded = load_vault_keys(&service, &config, &[], None);

    assert_eq!(loaded.problems.len(), 1, "received: {:?}", loaded.problems);
    for entry in &loaded.entries {
        assert_eq!(
            (entry.policy.gate, entry.source.policy_now().map(|policy| policy.gate)),
            (Gate::Master, Some(Gate::Master)),
            "({}): expected the entry's gate on each candidate",
            entry.name
        );
        assert_eq!(entry.source.origins_named_locally(), [OriginRule::Local]);
    }
    assert_eq!(loaded.entries.len(), 2);
}

#[test]
fn an_item_without_a_usable_public_key_or_with_a_served_key_is_left_out() {
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "first", KeyPolicy::vault_default())
            .with_key("item-2", "same key again", KeyPolicy::vault_default())
            .with_item(
                VaultSshKey {
                    id: "item-3".into(),
                    name: "no public".into(),
                    public_key: None,
                    policy: None,
                },
                "",
            )
            .with_item(
                VaultSshKey {
                    id: "item-4".into(),
                    name: "garbage".into(),
                    public_key: Some("ssh-ed25519 not-base64".into()),
                    policy: None,
                },
                "",
            ),
    );

    let loaded = load_vault_keys(&service, &config(SERVER), &[], None);

    let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["first"]);
    let problems: Vec<&str> = loaded.problems.iter().map(|problem| problem.name.as_str()).collect();
    assert_eq!(problems, ["garbage", "no public", "same key again"]);
    assert_eq!(
        loaded.problems[2].message,
        "(vault item \"same key again\"): expected a key no other entry uses | received: the \
         key of \"first\", which the restrictions of this item apply to as well"
    );
    // A key served from elsewhere follows its own source alone.
    let elsewhere = load_vault_keys(&service, &config(SERVER), &loaded.entries, None);
    assert_eq!(
        elsewhere.problems.iter().map(|problem| problem.message.as_str()).next(),
        Some(
            "(vault item \"first\"): expected a key no other entry uses | received: the key \
             of \"first\""
        )
    );
    assert_eq!(
        loaded.problems[1].message,
        "(vault item \"no public\"): expected a public key | received: none"
    );
}

#[test]
fn every_problem_of_a_vault_key_is_a_key_problem_whatever_the_key_is_named() {
    use chaveiro_proto::ProblemKind;
    // A configured entry that selects nothing, and an item without a public key; each
    // named like a subject the daemon uses for a problem of its own.
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "first", KeyPolicy::vault_default())
            .with_item(
                VaultSshKey {
                    id: "item-3".into(),
                    name: "hardening".into(),
                    public_key: None,
                    policy: None,
                },
                "",
            ),
    );
    let config = config(&format!("{SERVER}[keys.vault]\nsource = \"vault\"\nitem = \"no such\"\n"));

    let loaded = load_vault_keys(&service, &config, &[], None);

    let problems: Vec<(ProblemKind, &str)> =
        loaded.problems.iter().map(|problem| (problem.kind, problem.name.as_str())).collect();
    assert_eq!(
        problems,
        [(ProblemKind::Key, "vault"), (ProblemKind::Key, "hardening")],
        "received: {:?}",
        loaded.problems
    );
}

/// Regression: the keys came in the server's order, which a sync could reverse.
#[test]
fn vault_keys_are_listed_by_name_whatever_order_the_server_has_them_in() {
    let item = |id: &str, name: &str, key_fixture: &str| VaultSshKey {
        id: id.into(),
        name: name.into(),
        public_key: Some(fixture(key_fixture)),
        policy: None,
    };
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_item(item("item-9", "work", "id_rsa.pub"), "")
            .with_item(item("item-5", "Backup", "id_ed25519.pub"), "")
            .with_item(item("item-7", "archive", "id_ecdsa_p256.pub"), ""),
    );

    let loaded = load_vault_keys(&service, &config(SERVER), &[], None);

    let names: Vec<&str> = loaded.entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["archive", "Backup", "work"]);
}

#[test]
fn a_logged_out_vault_serves_nothing_and_says_so_for_a_configured_key() {
    let (service, _changes) = service(FakeVaultAccount::logged_out().with_key(
        "item-1",
        "deploy",
        KeyPolicy::vault_default(),
    ));
    let config = config(&format!("{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\n"));

    let loaded = load_vault_keys(&service, &config, &[], None);

    assert!(loaded.entries.is_empty());
    assert_eq!(
        loaded.problems[0].message,
        "(vault item): expected an SSH key item named \"deploy\" | received: no SSH key in the vault, or no vault on this device"
    );
}

#[test]
fn the_key_source_signs_only_through_an_unlocked_vault() {
    let (service, _changes) =
        service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
    let loaded = load_vault_keys(&service, &config(SERVER), &[], None);
    let source = loaded.entries[0].source.private_key_source().unwrap();

    assert_eq!(source.protection(), Protection::MasterPassword);
    assert!(source.ready().is_none(), "(locked vault): expected no key at hand");
    assert!(matches!(source.unlock(None), Err(UnlockError::SecretRequired)));
    assert!(matches!(source.unlock(Some("wrong")), Err(UnlockError::WrongSecret)));
    assert!(!service.state().is_unlocked());

    // The master password unlocks the whole vault, not this key alone.
    let material = source.unlock(Some(MASTER_PASSWORD)).unwrap();
    assert!(service.state().is_unlocked());
    assert_eq!(
        source.ready().map(|ready| ready.expose().to_vec()),
        Some(material.expose().to_vec())
    );

    service.lock("test");
    assert!(source.ready().is_none(), "(locked again): expected no key at hand");
}

/// An audit sink that keeps the records of a key's quick unlock.
#[derive(Default)]
struct KeptUnlockRecords(Mutex<Vec<AuditEvent>>);

impl chaveiro_core::audit::AuditSink for KeptUnlockRecords {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[test]
fn a_vault_key_offers_windows_hello_only_with_support_and_while_locked() {
    use base64::Engine as _;
    use chaveiro_core::audit::{AuditAction, AuditOutcome};
    use quick_unlock::QuickUnlockSettings;
    use quick_unlock::fake::FakeQuickUnlockSystem;

    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_quick_unlock(),
    );
    let config = config(SERVER);
    let without = load_vault_keys(&service, &config, &[], None);
    let offer = without.entries[0].source.quick_unlock(&|| true);
    assert!(offer.check.is_none(), "(no support): expected no check | received: {offer:?}");

    let records = Arc::new(KeptUnlockRecords::default());
    let support = Arc::new(VaultKeyQuickUnlock {
        system: Arc::new(FakeQuickUnlockSystem::default()),
        settings: QuickUnlockSettings::of(&config, "default"),
        audit: Arc::clone(&records) as Arc<dyn chaveiro_core::audit::AuditSink>,
        server: "https://vault.example.com".into(),
        vault: None,
    });
    let with = load_vault_keys(&service, &config, &[], Some(&support));
    let source = with.entries[0].source.private_key_source().unwrap();
    let template = || AuditEvent {
        origin: Some("local".into()),
        ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
    };

    // A cancelled check leaves the vault locked and says so.
    let (_, started) = source.quick_unlock(&|| true).check.expect("(locked): expected a check");
    let refused = started.finish(&proto::QuickUnlockAnswer::Cancelled, template());
    assert!(
        matches!(&refused, Err(QuickUnlockRefusal::Fallback(line)) if line == "Windows Hello was cancelled."),
        "(cancelled): expected the fallback line | received: {refused:?}"
    );
    assert!(
        !service.state().is_unlocked(),
        "(vault after a cancelled check): expected locked | received: unlocked"
    );

    // A signed one unlocks the vault and hands over this key.
    let (_, started) = source.quick_unlock(&|| true).check.expect("(locked): expected a check");
    let signature =
        proto::Secret::new(base64::engine::general_purpose::STANDARD.encode([5_u8; 256]));
    let material = started
        .finish(&proto::QuickUnlockAnswer::Signed { signature }, template())
        .expect("(signed): expected the key");
    assert!(
        service.state().is_unlocked(),
        "(vault after a signed check): expected unlocked | received: locked"
    );
    assert_eq!(
        Some(material.expose().to_vec()),
        source.ready().map(|ready| ready.expose().to_vec())
    );

    let kept: Vec<_> = records
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|event| {
            (event.outcome, event.subject.clone(), event.origin.clone(), event.approval.clone())
        })
        .collect();
    let subject = Some("ana@example.com".to_owned());
    let origin = Some("local".to_owned());
    assert_eq!(
        kept,
        [
            (AuditOutcome::Denied, subject.clone(), origin.clone(), None),
            (AuditOutcome::Allowed, subject, origin, Some("quick-unlock".to_owned())),
        ]
    );

    // Nothing left to unlock.
    assert!(source.quick_unlock(&|| true).check.is_none(), "(unlocked): expected no check");
}

/// The keys of a locked vault whose quick unlock is Touch ID, asked by the daemon
/// through `provider`.
fn touch_id_keys(
    provider: &Arc<chaveiro_vault::account::FakeQuickUnlockProvider>,
    records: &Arc<KeptUnlockRecords>,
) -> (Arc<VaultService>, LoadedKeys, mpsc::Receiver<VaultChange>) {
    use quick_unlock::QuickUnlockSettings;
    use quick_unlock::fake::FakeQuickUnlockSystem;

    let (service, changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_quick_unlock(),
    );
    provider.enrol(&FAKE_CHALLENGE, &ProviderContext::default()).unwrap();
    let config = config(SERVER);
    let support = Arc::new(VaultKeyQuickUnlock {
        system: Arc::new(FakeQuickUnlockSystem::in_the_daemon(Arc::clone(provider))),
        settings: QuickUnlockSettings::of(&config, "default"),
        audit: Arc::clone(records) as Arc<dyn chaveiro_core::audit::AuditSink>,
        server: "https://vault.example.com".into(),
        vault: None,
    });
    let loaded = load_vault_keys(&service, &config, &[], Some(&support));
    (service, loaded, changes)
}

#[test]
fn a_touch_id_key_dialog_asks_the_system_for_a_press_and_for_nothing_else() {
    use chaveiro_core::audit::{AuditAction, AuditOutcome};

    let provider = Arc::new(chaveiro_vault::account::FakeQuickUnlockProvider::new());
    let records = Arc::new(KeptUnlockRecords::default());
    let (service, loaded, _changes) = touch_id_keys(&provider, &records);
    let source = loaded.entries[0].source.private_key_source().unwrap();
    let template = || AuditEvent {
        origin: Some("local".into()),
        ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
    };
    let offered = || source.quick_unlock(&|| true).check.expect("(locked): expected a check");

    // The check is a button for the daemon, and carries no challenge to sign.
    let (check, started) = offered();
    assert_eq!(check.mode, proto::QuickUnlockMode::UnlockInDaemon);
    // Anything but a press is no proof: nothing is asked of the system.
    let refused = started.finish(&proto::QuickUnlockAnswer::Cancelled, template());
    assert!(
        matches!(&refused, Err(QuickUnlockRefusal::Fallback(line)) if line.starts_with("Touch ID did not unlock: ")),
        "(an answer that is no press): expected the Touch ID failure line | received: {refused:?}"
    );
    assert_eq!(provider.derives(), 0, "(Touch ID prompts after a non-press): expected none");

    // A cancelled sheet falls back with its own line and leaves the vault locked.
    provider.fail_next_derive(ProviderError::Cancelled);
    let (_, started) = offered();
    let cancelled = started.finish(&proto::QuickUnlockAnswer::Pressed, template());
    assert!(
        matches!(&cancelled, Err(QuickUnlockRefusal::Fallback(line)) if line == proto::Rejection::TouchIdCancelled.english()),
        "(cancelled sheet): expected the fallback line | received: {cancelled:?}"
    );
    assert!(!service.state().is_unlocked(), "(cancelled sheet): expected a locked vault");

    // A press the system honours unlocks the vault and hands over the key.
    let (_, started) = offered();
    let material = started
        .finish(&proto::QuickUnlockAnswer::Pressed, template())
        .expect("(press): expected the key");
    assert!(service.state().is_unlocked(), "(after a press): expected an unlocked vault");
    assert_eq!(
        Some(material.expose().to_vec()),
        source.ready().map(|ready| ready.expose().to_vec())
    );
    assert_eq!(provider.derives(), 2, "(Touch ID prompts): expected one per press");

    let kept: Vec<_> = records
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|event| (event.outcome, event.approval.clone(), event.reason.clone()))
        .collect();
    assert_eq!(
        kept,
        [
            (AuditOutcome::Failed, None, Some("unavailable".to_owned())),
            (AuditOutcome::Denied, None, Some("cancelled".to_owned())),
            (AuditOutcome::Allowed, Some("quick-unlock".to_owned()), None),
        ]
    );
}

#[test]
fn a_key_dialog_of_a_vault_whose_check_the_dialog_runs_refuses_a_press() {
    use chaveiro_core::audit::{AuditAction, AuditOutcome};
    use quick_unlock::QuickUnlockSettings;
    use quick_unlock::fake::FakeQuickUnlockSystem;

    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", strict_policy())
            .with_quick_unlock(),
    );
    let config = config(SERVER);
    let support = Arc::new(VaultKeyQuickUnlock {
        system: Arc::new(FakeQuickUnlockSystem::default()),
        settings: QuickUnlockSettings::of(&config, "default"),
        audit: Arc::new(KeptUnlockRecords::default()),
        server: "https://vault.example.com".into(),
        vault: None,
    });
    let loaded = load_vault_keys(&service, &config, &[], Some(&support));
    let source = loaded.entries[0].source.private_key_source().unwrap();
    let template = AuditEvent {
        origin: Some("local".into()),
        ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
    };

    let (check, started) = source.quick_unlock(&|| true).check.expect("(locked): a check");
    assert_eq!(check.mode, proto::QuickUnlockMode::Unlock);
    let refused = started.finish(&proto::QuickUnlockAnswer::Pressed, template);

    assert!(
        matches!(&refused, Err(QuickUnlockRefusal::Fallback(line)) if line.starts_with("Windows Hello did not unlock: ")),
        "(press for a Windows Hello check): expected a refusal | received: {refused:?}"
    );
    assert!(!service.state().is_unlocked(), "(refused press): expected a locked vault");
}

#[test]
fn a_key_listed_from_a_locked_vault_reveals_its_policy_once_unlocked() {
    let (service, _changes) =
        service(FakeVaultAccount::locked().with_key("item-1", "deploy", strict_policy()));
    let config = config(&format!(
        "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\norigins = [\"local\"]\n"
    ));
    let loaded = load_vault_keys(&service, &config, &[], None);
    let entry = &loaded.entries[0];

    assert_eq!(entry.source.policy_now(), None, "(locked vault): expected no policy revealed");
    service.prove_password(MASTER_PASSWORD).unwrap();

    // The item's own policy, still tightened by the local entry: `wsl` is cut.
    let revealed = entry.source.policy_now().unwrap();
    assert_eq!(revealed.gate, Gate::Master);
    assert_eq!(revealed.origins, vec![OriginRule::Local]);
    assert_ne!(revealed, entry.policy, "the key was listed with the default policy");

    service.lock("test");
    assert_eq!(entry.source.policy_now(), None);
}

#[test]
fn a_vault_key_names_the_origins_of_its_local_entry_and_none_without_them() {
    let (service, _changes) = service(
        FakeVaultAccount::locked()
            .with_key("item-1", "deploy", KeyPolicy::vault_default())
            .with_item(
                VaultSshKey {
                    id: "item-2".into(),
                    name: "backup".into(),
                    public_key: Some(fixture("id_rsa.pub")),
                    policy: None,
                },
                "",
            ),
    );
    let config = config(&format!(
        "{SERVER}[keys.infra]\nsource = \"vault\"\nitem = \"deploy\"\norigins = [\"forwarded:hop.example.com\"]\n"
    ));
    let loaded = load_vault_keys(&service, &config, &[], None);
    let named: Vec<(&str, Vec<OriginRule>)> = loaded
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.source.origins_named_locally()))
        .collect();
    assert_eq!(
        named,
        [
            ("backup", Vec::new()),
            ("infra", vec![OriginRule::ForwardedHost("hop.example.com".into())]),
        ]
    );
}

#[test]
fn an_item_whose_private_key_is_not_the_listed_one_is_refused_as_changed() {
    let item = VaultSshKey {
        id: "item-1".into(),
        name: "swapped".into(),
        public_key: Some(fixture("id_rsa.pub")),
        policy: None,
    };
    let (service, _changes) =
        service(FakeVaultAccount::locked().with_item(item, &fixture("id_ed25519_plain")));
    let loaded = load_vault_keys(&service, &config(SERVER), &[], None);
    let source = loaded.entries[0].source.private_key_source().unwrap();

    let error = source.unlock(Some(MASTER_PASSWORD)).unwrap_err();

    assert!(matches!(error, UnlockError::KeyChanged), "received: {error}");
    assert!(source.ready().is_none(), "(changed item): expected it never at hand");
}

#[test]
fn names_are_made_unique_against_the_keys_already_served() {
    let taken = |name: &str| matches!(name, "work" | "work (vault)");
    assert_eq!(unique_name("git", "0123456789", taken), "git");
    assert_eq!(unique_name("work", "0123456789", |name| name == "work"), "work (vault)");
    assert_eq!(unique_name("work", "0123456789", taken), "work (vault 01234567)");
}
