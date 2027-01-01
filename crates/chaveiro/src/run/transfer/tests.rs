// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{ControlError, ErrorCode, VaultState};

use super::*;
use crate::cli::Command;
use crate::run::test_support::{converse, converse_write};
use crate::test_support::{sample_vault, status_with};

#[test]
fn a_merge_goes_only_to_an_agent_that_lists_the_merge_preview_and_sends_the_picks() {
    let command = Command::VaultMove {
        item: "GitHub".into(),
        to: "work".into(),
        into: Some("GitHub (work)".into()),
        keep: vec![
            VaultMergePick {
                field: "password".into(),
                keep: chaveiro_proto::VaultMergeKeep::Source,
            },
            VaultMergePick {
                field: "field:pin".into(),
                keep: chaveiro_proto::VaultMergeKeep::Both,
            },
        ],
    };
    let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
    let moved = Response::VaultMoved(chaveiro_proto::VaultMoved {
        item: "GitHub".into(),
        from: "home".into(),
        from_id: "47899195-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        to: "work".into(),
        to_id: "3f1c2a9e-0000-4000-8000-000000000000".into(),
        deleted_for_good: false,
        sync_problem: None,
        sync_problem_vaults: Vec::new(),
        merged: true,
    });

    let (result, sent, _, _) = converse_write(
        &command,
        &[unlocked(), status_with(Some(chaveiro_proto::capabilities())), moved],
    );
    assert!(
        result.unwrap().starts_with("Merged GitHub into the item 3f1c2a9e of the vault work."),
        "(merge answer): expected it said as a merge"
    );
    assert!(
        sent.contains(
            r#""into":"GitHub (work)","picks":[{"field":"password","keep":"source"},{"field":"field:pin","keep":"both"}]"#
        ),
        "(request): expected the item and the picks sent | received: {sent}"
    );

    // An agent that moves but does not list the preview would move it as a new item.
    let older = vec!["status".to_owned(), "vault-move".to_owned()];
    let (result, sent, _, _) = converse_write(&command, &[unlocked(), status_with(Some(older))]);
    let error = result.unwrap_err().to_string();
    assert!(
        error.starts_with(
            "(vault move --into): expected an agent that lists vault-merge-preview | \
             received: one that does not"
        ),
        "(older agent): received {error}"
    );
    assert!(!sent.contains("vault-move"), "(older agent): nothing sent | {sent}");
}

#[test]
fn an_import_is_previewed_first_and_sends_no_write_when_it_would_add_nothing() {
    let file = std::env::temp_dir().join("chaveiro-import-run.csv");
    let command = Command::VaultImport {
        file: file.to_string_lossy().into_owned(),
        format: chaveiro_proto::VaultImportFormat::Csv,
        columns: Vec::new(),
        duplicates: false,
        dry_run: false,
    };
    let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
    let report = |logins, imported| {
        Response::VaultImport(chaveiro_proto::VaultImportReport {
            vault: "default".into(),
            counts: chaveiro_proto::TransferCounts {
                logins,
                ..chaveiro_proto::TransferCounts::default()
            },
            imported,
            ..chaveiro_proto::VaultImportReport::default()
        })
    };

    let (written, sent, notices, _) =
        converse_write(&command, &[unlocked(), report(2, false), report(2, true)]);
    let (nothing, sent_for_nothing, ..) = converse_write(&command, &[unlocked(), report(0, false)]);

    assert!(written.unwrap().starts_with("Imported 2 items into the vault default."));
    assert!(notices.iter().any(|notice| notice.contains("logins: 2")), "{notices:?}");
    // The first request asks whether the vault is unlocked.
    let lines: Vec<&str> = sent.lines().skip(1).collect();
    assert!(
        lines.len() == 2 && lines[0].contains("\"dry_run\":true") && !lines[1].contains("dry_run"),
        "(requests): expected a preview, then the write | received: {sent}"
    );
    assert!(nothing.unwrap().contains("Vault default"));
    assert_eq!(sent_for_nothing.lines().count(), 2, "{sent_for_nothing}");

    let unknown = Response::Error(ControlError::new(
        ErrorCode::UnknownRequest,
        "(request): expected a request this daemon knows | received: \"vault-import\"",
    ));
    let (older, ..) = converse_write(&command, &[unlocked(), unknown]);
    assert!(
        matches!(older, Err(Failure::OlderAgent(_))),
        "(preview of an older agent): expected OlderAgent | received: {older:?}"
    );
}

#[test]
fn an_export_sends_an_absolute_path_and_prints_what_the_file_holds() {
    let file = std::env::temp_dir().join("chaveiro-export-run.json");
    let command = Command::VaultExport {
        file: file.to_string_lossy().into_owned(),
        format: chaveiro_proto::VaultExportFormat::BitwardenJson,
        unencrypted: true,
    };
    let report = Response::VaultExport(chaveiro_proto::VaultExportReport {
        vault: "default".into(),
        file: "out.json".into(),
        counts: chaveiro_proto::TransferCounts {
            logins: 2,
            ..chaveiro_proto::TransferCounts::default()
        },
        left_out: Vec::new(),
    });

    let (result, sent, notices) = converse(&command, &[report]);

    assert_eq!(
        result.unwrap(),
        "Wrote 2 items of the vault default to out.json.\n  logins: 2\n\
         The file is not encrypted: delete it once you have used it.\n"
    );
    assert!(sent.contains("\"request\":\"vault-export\"") && sent.contains("\"unencrypted\":true"));
    assert_eq!(notices, [export_notice(true)]);
}
