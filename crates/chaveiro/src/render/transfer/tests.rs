// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::TransferLoss;

use super::*;

#[test]
fn a_move_says_where_the_item_and_the_original_are() {
    let answer = |deleted_for_good, sync_problem: Option<&str>| VaultMoved {
        item: "GitHub".into(),
        from: "home".into(),
        from_id: "47899195-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        to: "work".into(),
        to_id: "3f1c2a9e-0000-4000-8000-000000000000".into(),
        deleted_for_good,
        sync_problem: sync_problem.map(str::to_owned),
        sync_problem_vaults: Vec::new(),
        merged: false,
    };
    assert_eq!(
        vault_moved(&VaultMoved { merged: true, ..answer(false, None) }),
        "Merged GitHub into the item 3f1c2a9e of the vault work. The original is in the \
         trash of home (47899195).\n"
    );
    assert_eq!(
        vault_moved(&answer(false, None)),
        "Moved GitHub to the vault work (3f1c2a9e). The original is in the trash of home \
         (47899195).\n"
    );
    assert_eq!(
        vault_moved(&answer(true, Some("offline"))),
        "Moved GitHub to the vault work (3f1c2a9e). The original in home (47899195) is \
         deleted for good: that database has no recycle bin.\nThe server has it, but this \
         device does not show it yet: offline.\n",
        "(agent older than the vaults to sync): expected no command"
    );
    for vaults in [&["work"][..], &["home"], &["work", "home"]] {
        let text = vault_moved(&VaultMoved {
            sync_problem_vaults: vaults.iter().map(|&vault| vault.to_owned()).collect(),
            ..answer(false, Some("offline"))
        });
        let (_, hints) = text.split_once("yet: offline.\n").unwrap();
        let expected: String = vaults
            .iter()
            .map(|vault| {
                format!("`chaveiro vault sync --vault {vault}` brings what changed in {vault}.\n")
            })
            .collect();
        assert_eq!(hints, expected, "(to sync: {vaults:?})");
    }
}

#[test]
fn an_import_report_counts_what_it_creates_and_names_what_it_leaves_behind() {
    let mut report = VaultImportReport {
        vault: "home".into(),
        counts: TransferCounts { logins: 2, duplicates: 1, ..TransferCounts::default() },
        folders: Vec::new(),
        duplicates: vec!["Mail".into()],
        left_out: vec![VaultTransferOmission {
            what: TransferLoss::Passkeys,
            count: 3,
            names: vec!["GitHub".into()],
        }],
        imported: false,
        needs_password: false,
        sync_problem: None,
    };

    let preview = vault_import(&report, None);
    report.imported = true;
    let done = vault_import(&report, None);

    assert_eq!(
        preview,
        "Vault home: an import would add:\n  logins: 2\n\
         Left out, as the vault has them already (1): Mail. --duplicates adds them as well.\n\
         Not carried, passkeys (3): GitHub, and 2 more\n"
    );
    assert!(done.starts_with("Imported 2 items into the vault home.\n"), "{done}");
}
