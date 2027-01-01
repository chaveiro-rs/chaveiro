// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::request::Request;
use crate::response::Response;
use crate::test_support::{request_line, sample_keepass_settings};
use crate::wire::write_response;

#[test]
fn settings_requests_and_their_answers_have_a_stable_wire_form() {
    assert_eq!(
        request_line(&Request::VaultKeepassSettings { prompt: true }),
        "{\"version\":1,\"request\":\"vault-keepass-settings\"}\n"
    );
    assert_eq!(
        request_line(&Request::VaultKeepassSettings { prompt: false }),
        "{\"version\":1,\"request\":\"vault-keepass-settings\",\"prompt\":false}\n"
    );
    assert_eq!(
        request_line(&Request::VaultKeepassSettingsSet {
            changes: KeepassSettingsChanges {
                kdf_defaults: true,
                recycle_bin_group: Some("Archive/Bin".into()),
                history_max_size: Some(-1),
                ..KeepassSettingsChanges::default()
            },
        }),
        "{\"version\":1,\"request\":\"vault-keepass-settings-set\",\"changes\":\
         {\"kdf_defaults\":true,\"recycle_bin_group\":\"Archive/Bin\",\
         \"history_max_size\":-1}}\n"
    );
    // A client older than a field leaves it out: the setting stays as it is.
    let read: Request = serde_json::from_str(
        "{\"version\":1,\"request\":\"vault-keepass-settings-set\",\"changes\":{}}",
    )
    .unwrap();
    assert_eq!(
        read,
        Request::VaultKeepassSettingsSet { changes: KeepassSettingsChanges::default() }
    );
    let mut line = Vec::new();
    write_response(
        &mut line,
        &Response::VaultKeepassSettingsChanged(KeepassSettingsChanged {
            changed: vec!["name".into()],
            settings: KeepassSettings {
                kdf_memory_kib: None,
                kdf_iterations: None,
                kdf_parallelism: None,
                kdf_rounds: Some(100_000),
                recycle_bin_group: None,
                kdf: "aes-kdf".into(),
                ..sample_keepass_settings()
            },
            prunes_history: false,
            sync_problem: None,
        }),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"vault-keepass-settings-changed\",\"changed\":[\"name\"],\
         \"settings\":{\"path\":\"/home/ana/vault.kdbx\",\"format\":\"KDBX 4.0\",\
         \"name\":\"Home\",\"description\":\"\",\"cipher\":\"aes256\",\
         \"compression\":\"gzip\",\"key_derivation\":\"Argon2id, 64 MiB, 10 iterations, \
         parallelism 2\",\"kdf\":\"aes-kdf\",\"kdf_rounds\":100000,\"recycle_bin\":true,\
         \"history_max_items\":10,\"history_max_size\":6291456}}\n"
    );
}

#[test]
fn a_new_database_and_a_changed_key_have_a_stable_wire_form() {
    let created = Response::KeepassCreated(KeepassCreated {
        path: "/home/ana/vault.kdbx".into(),
        key_file: None,
        key_file_created: false,
        key_derivation: "Argon2id".into(),
    });
    let mut line = Vec::new();
    write_response(&mut line, &created).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"keepass-created\",\"path\":\"/home/ana/vault.kdbx\",\
         \"key_derivation\":\"Argon2id\"}\n"
    );
    let changed = Response::KeepassKeyChanged(KeepassKeyChanged {
        path: "/home/ana/vault.kdbx".into(),
        password_changed: true,
        key_file: None,
        key_file_changed: false,
        key_file_created: false,
        quick_unlock_turned_off: true,
        vault_locked: false,
        old_copies: None,
    });
    let mut line = Vec::new();
    write_response(&mut line, &changed).unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "{\"response\":\"keepass-key-changed\",\"path\":\"/home/ana/vault.kdbx\",\
         \"password_changed\":true,\"quick_unlock_turned_off\":true}\n"
    );
}
