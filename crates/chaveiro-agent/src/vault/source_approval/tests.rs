// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::vault::SyncError;
use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, service};

/// Sixth review of #310, P3-e: a sync refused while the source is unapproved is due,
/// once, after the source is approved.
#[test]
fn a_sync_refused_for_an_unapproved_source_is_due_once_it_is_approved() {
    let (service, _changes) = service(FakeVaultAccount::locked().already_unlocked());
    let notice = proto::UnapprovedVaultSource {
        source: "https://evil".into(),
        approved: None,
        identity: String::new(),
        audit_words: None,
        unverified: false,
    };
    service.set_unapproved_source(Some(notice), false);
    assert!(!service.take_held_back_sync(), "(nothing refused yet)");
    let refused = service.sync();
    assert!(
        matches!(&refused, Err(SyncError::Unavailable(why)) if why.contains("(vault server)")),
        "(sync while unapproved): expected refused | received: {refused:?}"
    );
    assert!(!service.take_held_back_sync(), "(still unapproved): expected nothing due");
    service.set_unapproved_source(None, false);
    assert!(service.take_held_back_sync(), "(approved): expected the held-back sync due");
    assert!(!service.take_held_back_sync(), "(taken): expected it due once");
}

/// Sixth review of #310, P3-b: a source with no server, as a KeePass database, has no
/// session to keep: its syncs and writes go on while its source is unapproved.
#[test]
fn a_source_on_the_device_syncs_while_unapproved() {
    let account = FakeVaultAccount::locked().already_unlocked().on_the_device();
    let server = account.server();
    let (service, _changes) = service(account);
    let notice = proto::UnapprovedVaultSource {
        source: "~/work.kdbx".into(),
        approved: None,
        identity: String::new(),
        audit_words: None,
        unverified: false,
    };
    service.set_unapproved_source(Some(notice), false);
    assert!(!service.refuses_network(), "(on the device): expected no refusal");
    service.sync().unwrap();
    assert_eq!(server.syncs_started(), 1, "(on the device): expected the sync made");
}

#[test]
fn a_source_unapproved_while_the_vault_is_open_waits_for_an_unlock_to_record() {
    // Review of #310, P3-6: the vault was opened before its source became unapproved,
    // so no unlock went through the warning yet.
    let (service, _changes) = service(FakeVaultAccount::locked());
    service.prove_password(MASTER_PASSWORD).unwrap();
    let notice = proto::UnapprovedVaultSource {
        source: "https://evil".into(),
        approved: None,
        identity: String::new(),
        audit_words: None,
        unverified: false,
    };
    service.set_unapproved_source(Some(notice.clone()), false);
    assert_eq!(service.first_unapproved_unlock(), None, "(open before the warning)");

    service.lock("user");
    service.set_unapproved_source(Some(notice.clone()), false);
    service.prove_password(MASTER_PASSWORD).unwrap();
    assert_eq!(service.first_unapproved_unlock(), Some(notice), "(unlocked through it)");
    assert_eq!(service.first_unapproved_unlock(), None, "(recorded once)");
}
