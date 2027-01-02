// SPDX-License-Identifier: GPL-3.0-or-later

//! #328: a move into an item of the target merges it, and the merge is written as approved.

use chaveiro_proto::{VaultMergeKeep, VaultMergePick};

use super::*;

mod kinds;

const TARGET_PASSWORD: &str = "work-password-8642";
const TARGET_PIN: &str = "work-pin-9753";
const TARGET_NOTES: &str = "work notes only the target has";
/// The id of the item of `work` the merges go into.
const TARGET_ID: &str = "work-1";

/// The item of `work` that [`github`] merges into: the same user name and address, other
/// secrets, an address and a field of its own.
fn work_github() -> LoginItem {
    LoginItem {
        name: "GitHub".into(),
        notes: Some(Zeroizing::new(TARGET_NOTES.into())),
        username: Some("octo".into()),
        password: Some(Zeroizing::new(TARGET_PASSWORD.into())),
        totp: None,
        uris: vec![LoginUri::new("https://github.com"), LoginUri::new("https://docs.github.com")],
        fields: vec![
            CustomField {
                name: Some("pin".into()),
                value: CustomValue::Hidden(Some(Zeroizing::new(TARGET_PIN.into()))),
            },
            CustomField::text("region", "eu"),
        ],
        favorite: true,
        folder_id: None,
    }
}

fn work_with_github() -> FakeVaultAccount {
    FakeVaultAccount::locked().with_content(TARGET_ID, &EditableItem::Login(work_github()))
}

fn pick(field: &str, keep: VaultMergeKeep) -> VaultMergePick {
    VaultMergePick { field: field.to_owned(), keep }
}

/// The picks settling the three conflicts of [`github`] and [`work_github`].
fn picks(
    password: VaultMergeKeep,
    notes: VaultMergeKeep,
    pin: VaultMergeKeep,
) -> Vec<VaultMergePick> {
    vec![pick("password", password), pick("notes", notes), pick("field:pin", pin)]
}

/// [`picks`] for the entries of [`merging_entries`], whose hidden field is named `PIN`.
fn keepass_picks(
    password: VaultMergeKeep,
    notes: VaultMergeKeep,
    pin: VaultMergeKeep,
) -> Vec<VaultMergePick> {
    vec![pick("password", password), pick("notes", notes), pick("field:PIN", pin)]
}

impl Moving {
    /// Moves `item` of `from` into the item `into` of `to`, with `picks`.
    fn merge_item(
        &self,
        from: &str,
        item: &str,
        to: &str,
        into: &str,
        picks: Vec<VaultMergePick>,
    ) -> Response {
        self.call(
            from,
            &Request::VaultMove {
                item: item.to_owned(),
                to: to.to_owned(),
                into: Some(into.to_owned()),
                picks,
            },
        )
    }

    /// Merges the `GitHub` item of `from` into the one of `work`, settling with the source's
    /// value each conflict `settle` names: [`picks`] or [`keepass_picks`].
    fn merge_github_keeping_source(
        &self,
        from: &str,
        settle: fn(VaultMergeKeep, VaultMergeKeep, VaultMergeKeep) -> Vec<VaultMergePick>,
    ) -> Response {
        let source = VaultMergeKeep::Source;
        self.merge_item(from, "GitHub", "work", "GitHub", settle(source, source, source))
    }

    /// What a merge of `item` of `from` into `into` of `to` would hold.
    fn preview(&self, from: &str, item: &str, to: &str, into: &str) -> Response {
        self.call(
            from,
            &Request::VaultMergePreview {
                item: item.to_owned(),
                to: to.to_owned(),
                into: into.to_owned(),
            },
        )
    }
}

/// `home` holding [`github`] and `work` holding [`work_github`], the dialog approving once.
fn merging(label: &str) -> Moving {
    Moving::two(label, home_with_github(), work_with_github(), &[DialogAnswer::Approve])
}

const SECRETS: [&str; 6] =
    [PASSWORD, TARGET_PASSWORD, HIDDEN_PIN, TARGET_PIN, "JBSWY3DPEHPK3PXP", TARGET_NOTES];

fn assert_no_secret(place: &str, text: &str) {
    for secret in SECRETS.iter().copied().chain(["recovery codes"]) {
        assert!(!text.contains(secret), "({place}): expected no secret value | received: {text}");
    }
}

fn field_text(login: &LoginItem, name: &str) -> Option<String> {
    login.fields.iter().find(|field| field.is_named(name)).and_then(|field| match &field.value {
        CustomValue::Text(text) => text.clone(),
        CustomValue::Hidden(text) => text.as_ref().map(|text| text.to_string()),
        _ => None,
    })
}

/// Regression: the lock was told as a change of an item, with the reason `conflict`.
#[test]
fn a_source_locked_during_either_sync_of_a_merge_is_recorded_as_a_lock() {
    for syncing in ["home", "work"] {
        let moving = merging(&format!("merge-source-locked-{syncing}"));
        let error = moving.locking_during_a_sync("home", syncing, || {
            refused(moving.merge_github_keeping_source("home", picks))
        });
        assert_eq!(
            (error.code, error.reason.as_deref()),
            (chaveiro_proto::ErrorCode::VaultLocked, Some("vault-locked")),
            "(lock of home, sync of {syncing}): {}",
            error.message
        );
        assert!(
            error.message.contains("--vault home"),
            "(lock of home, sync of {syncing}): expected the command that unlocks home | \
             received: {}",
            error.message
        );
        let audit = moving.audit();
        assert!(
            audit.contains("vault-locked") && !audit.contains("conflict"),
            "(audit, sync of {syncing}): expected vault-locked only | received: {audit}"
        );
        for vault in ["home", "work"] {
            let writes = moving.server(vault).writes();
            assert!(
                writes.is_empty(),
                "({vault}): expected nothing written | received: {writes:?}"
            );
        }
    }
}

/// Regression: the advice named the vault the item goes to, whichever one was closed.
#[test]
fn a_merge_whose_source_sync_ends_the_session_asks_for_a_login_to_the_source() {
    let moving = merging("merge-source-session-ended");
    moving.server("home").end_the_session_at_next_sync();
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("login-required"), "{}", error.message);
    for part in ["the security stamp changed", "https://vault.example.com", "login --vault home"] {
        assert!(
            error.message.contains(part),
            "(source session ended): expected {part:?} | received: {}",
            error.message
        );
    }
    assert!(moving.server("work").writes().is_empty(), "(work): expected nothing written");
}

/// Regression: two opposite merges held one item each, so both could run, and each trashed
/// its original into the other.
#[test]
fn a_merge_into_an_item_being_moved_is_refused() {
    let moving = merging("merge-opposite");
    let in_progress = || moving.daemon.state().moves_in_progress.lock().unwrap().clone();
    // The opposite merge, entered as it would be while its dialog is open.
    let target = ("work".to_owned(), TARGET_ID.to_owned());
    moving.daemon.state().moves_in_progress.lock().unwrap().push(target.clone());

    let error = refused(moving.merge_github_keeping_source("home", picks));

    assert_eq!(error.reason.as_deref(), Some("move-in-progress"), "{}", error.message);
    assert!(
        error.message.contains("item work-1 of vault \"work\""),
        "(refusal): expected the target item named | received: {}",
        error.message
    );
    assert!(moving.shown().is_empty(), "(dialog): expected none for a refused merge");
    for vault in ["home", "work"] {
        let writes = moving.server(vault).writes();
        assert!(writes.is_empty(), "({vault}): expected no write | received: {writes:?}");
    }
    assert_eq!(in_progress(), [target], "(after the refusal): expected the other move's alone");

    moving.daemon.state().moves_in_progress.lock().unwrap().clear();
    moved(moving.merge_github_keeping_source("home", picks));
    assert!(
        in_progress().is_empty(),
        "(after the merge): expected neither item in progress | received: {:?}",
        in_progress()
    );
}

#[test]
fn a_merge_keeps_exactly_the_values_picked_and_the_original_goes_to_the_trash() {
    let moving = merging("merge-picks");
    let answer = moved(moving.merge_item(
        "home",
        "GitHub",
        "work",
        "GitHub",
        picks(VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both),
    ));

    assert!(answer.merged, "(answer): expected a merge");
    assert_eq!((answer.from_id.as_str(), answer.to_id.as_str()), ("login-1", TARGET_ID));
    let work = moving.server("work");
    assert_eq!(work.writes(), [format!("update {TARGET_ID}")], "(work): expected one update");
    let login = work.written_login(TARGET_ID).expect("(work): the merged login");
    // password: source; notes: target; pin: both.
    assert_eq!(login.password.as_deref().map(String::as_str), Some(PASSWORD));
    assert_eq!(login.notes.as_deref().map(String::as_str), Some(TARGET_NOTES));
    assert_eq!(field_text(&login, "pin").as_deref(), Some(TARGET_PIN));
    assert_eq!(field_text(&login, "pin (from home)").as_deref(), Some(HIDDEN_PIN));
    // What only the source had comes over; what only the target had stays; the name,
    // favorite mark and equal values are the target's.
    assert_eq!(login.totp.as_deref().map(String::as_str), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(login.username.as_deref(), Some("octo"));
    assert_eq!(field_text(&login, "region").as_deref(), Some("eu"));
    assert_eq!((login.name.as_str(), login.favorite), ("GitHub", true));
    let uris: Vec<&str> = login.uris.iter().filter_map(|uri| uri.uri.as_deref()).collect();
    assert_eq!(uris, ["https://github.com", "https://docs.github.com"]);
    assert_eq!(moving.server("home").writes(), ["trash login-1"], "(home): expected the trash");
    assert!(
        work.earlier_passwords_of(TARGET_ID).is_empty(),
        "(history): the target's own password is recorded by the update, not asked for"
    );
}

#[test]
fn the_password_the_target_keeps_is_not_lost_the_one_it_gives_up_goes_to_its_history() {
    // The source's password loses: it is handed to the target's history.
    let moving = merging("merge-history-target");
    moved(moving.merge_item(
        "home",
        "GitHub",
        "work",
        "GitHub",
        picks(VaultMergeKeep::Target, VaultMergeKeep::Target, VaultMergeKeep::Target),
    ));
    let work = moving.server("work");
    let login = work.written_login(TARGET_ID).unwrap();
    assert_eq!(login.password.as_deref().map(String::as_str), Some(TARGET_PASSWORD));
    assert_eq!(work.earlier_passwords_of(TARGET_ID), [PASSWORD]);
    let words = format!("{:?}", moving.shown()[0].action);
    assert!(words.contains("password history"), "(dialog): expected the history named | {words}");

    // Both kept: the source's password is a field of the target, and nothing goes to the
    // history.
    let moving = merging("merge-history-both");
    moved(moving.merge_item(
        "home",
        "GitHub",
        "work",
        "GitHub",
        picks(VaultMergeKeep::Both, VaultMergeKeep::Target, VaultMergeKeep::Target),
    ));
    let work = moving.server("work");
    let login = work.written_login(TARGET_ID).unwrap();
    assert_eq!(login.password.as_deref().map(String::as_str), Some(TARGET_PASSWORD));
    assert_eq!(field_text(&login, "password (from home)").as_deref(), Some(PASSWORD));
    assert!(work.earlier_passwords_of(TARGET_ID).is_empty());
}

#[test]
fn the_dialog_names_the_target_item_and_what_changes_and_no_value_reaches_a_log() {
    let moving = merging("merge-dialog");
    moved(moving.merge_item(
        "home",
        "GitHub",
        "work",
        "GitHub",
        picks(VaultMergeKeep::Source, VaultMergeKeep::Both, VaultMergeKeep::Target),
    ));
    let shown = moving.shown();
    assert_eq!(shown.len(), 1, "(dialogs): expected one for the whole merge");
    let prompt::Action::MoveItem { from, to, into, changes, .. } = &shown[0].action else {
        panic!("(dialog): expected a move | received: {:?}", shown[0].action);
    };
    assert_eq!((from.as_str(), to.as_str(), into.as_deref()), ("home", "work", Some("GitHub")));
    let words = format!("{changes:?}");
    // The source's address is the target's already, so no URI is named.
    assert!(!words.contains("URI"), "(dialog): expected no address named | received: {words}");
    for expected in ["password", "TOTP", "notes (from home)", "password history"] {
        let found = words.contains(expected)
            || (expected == "notes (from home)" && words.contains("field notes (from home)"));
        assert!(found, "(dialog): expected {expected:?} | received: {words}");
    }
    assert_no_secret("dialog", &format!("{:?}", shown[0].action));

    let audit = moving.audit();
    assert!(
        audit.contains(&format!(r#"move to \"work\" into {TARGET_ID}: "#)),
        "(audit): expected the merge with the target id | received: {audit}"
    );
    assert_no_secret("audit", &audit);
}

/// What the target's pick sets aside or leaves out is in the target or named: the original
/// goes to the trash, so a value that is nowhere is lost.
#[test]
fn a_pick_of_target_sets_the_sources_secrets_aside_and_names_what_it_leaves_out() {
    const TARGET_TOTP: &str = "WORKTOTPSECRET234";
    let work = LoginItem {
        totp: Some(Zeroizing::new(TARGET_TOTP.into())),
        username: Some("octo-work".into()),
        ..work_github()
    };
    let moving = Moving::two(
        "merge-target-pick",
        home_with_github(),
        FakeVaultAccount::locked().with_content(TARGET_ID, &EditableItem::Login(work)),
        &[DialogAnswer::Approve],
    );
    let mut given = picks(VaultMergeKeep::Target, VaultMergeKeep::Target, VaultMergeKeep::Target);
    given.push(pick("totp", VaultMergeKeep::Target));
    given.push(pick("username", VaultMergeKeep::Target));
    moved(moving.merge_item("home", "GitHub", "work", "GitHub", given));

    let work = moving.server("work");
    let login = work.written_login(TARGET_ID).expect("(work): the merged login");
    assert_eq!(login.totp.as_deref().map(String::as_str), Some(TARGET_TOTP));
    assert_eq!(field_text(&login, "totp (from home)").as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(field_text(&login, "pin (from home)").as_deref(), Some(HIDDEN_PIN));
    assert_eq!(work.earlier_passwords_of(TARGET_ID), [PASSWORD]);

    // The dialog and the audit record name what is left out, and the notes are not a secret
    // to name but the text of one.
    let shown = moving.shown();
    let prompt::Action::MoveItem { left_behind, .. } = &shown[0].action else {
        panic!("(dialog): expected a move | received: {:?}", shown[0].action);
    };
    for (expected, part) in
        [("user name", prompt::ItemPart::UserName), ("notes", prompt::ItemPart::Notes)]
    {
        assert!(
            left_behind.contains(&prompt::LeftBehind::LeftOut {
                what: expected.to_owned(),
                part: Some(part)
            }),
            "(dialog): expected {expected:?} left out, with its part | received: {left_behind:?}"
        );
    }
    let audit = moving.audit();
    for expected in ["user name left out", "notes left out", "hidden field totp (from home)"] {
        assert!(audit.contains(expected), "(audit): expected {expected:?} | received: {audit}");
    }
    assert_no_secret("dialog", &format!("{:?}", shown[0].action));
    assert_no_secret("audit", &audit);
    assert!(!audit.contains(TARGET_TOTP) && !audit.contains("octo-work"), "{audit}");
}

/// An earlier merge left `password (from home)` in the item that moves: a pick of both on
/// the password would set the moved one aside under the same name and the source's field
/// would erase it.
#[test]
fn a_source_field_named_like_the_value_a_pick_of_both_adds_is_refused_and_nothing_is_written() {
    let mut earlier = github();
    earlier.fields.push(CustomField::hidden(
        "password (from home)",
        Zeroizing::new("from-an-earlier-merge".into()),
    ));
    let moving = Moving::two(
        "merge-set-aside-name-taken",
        FakeVaultAccount::locked().with_content("login-1", &EditableItem::Login(earlier)),
        work_with_github(),
        &[DialogAnswer::Approve],
    );
    let error = refused(moving.merge_item(
        "home",
        "GitHub",
        "work",
        "GitHub",
        picks(VaultMergeKeep::Both, VaultMergeKeep::Target, VaultMergeKeep::Target),
    ));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    assert!(error.message.contains("\"password (from home)\""), "{}", error.message);
    assert!(moving.shown().is_empty(), "(dialog): expected none");
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
}

#[test]
fn a_conflict_without_a_pick_or_a_pick_that_fits_nothing_is_refused_before_the_dialog() {
    let moving = merging("merge-invalid-picks");
    let cases: [(Vec<VaultMergePick>, &str); 4] = [
        (vec![pick("password", VaultMergeKeep::Source)], "none for notes, field:pin"),
        (
            vec![
                pick("password", VaultMergeKeep::Source),
                pick("notes", VaultMergeKeep::Source),
                pick("field:pin", VaultMergeKeep::Source),
                pick("username", VaultMergeKeep::Source),
            ],
            "\"username\", which needs none",
        ),
        (
            vec![
                pick("password", VaultMergeKeep::Source),
                pick("password", VaultMergeKeep::Target),
                pick("notes", VaultMergeKeep::Source),
                pick("field:pin", VaultMergeKeep::Source),
            ],
            "\"password\" picked twice",
        ),
        (Vec::new(), "none for password, notes, field:pin"),
    ];
    for (given, expected) in cases {
        let error = refused(moving.merge_item("home", "GitHub", "work", "GitHub", given));
        assert_eq!(error.reason.as_deref(), Some("invalid-pick"), "{}", error.message);
        assert!(
            error.message.contains(expected),
            "(message): expected {expected:?} | {}",
            error.message
        );
        assert_no_secret("message", &error.message);
    }
    // Picks without an item to merge into.
    let error = refused(moving.call(
        "home",
        &Request::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: None,
            picks: vec![pick("password", VaultMergeKeep::Source)],
        },
    ));
    assert_eq!(error.reason.as_deref(), Some("invalid-pick"), "{}", error.message);
    assert!(moving.shown().is_empty(), "(dialog): expected none");
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
}

#[test]
fn items_that_do_not_merge_or_a_missing_target_are_refused_before_the_dialog() {
    // A card in the target; the source is a login.
    let card = EditableItem::Card(chaveiro_vault::model::CardItem {
        name: "GitHub".into(),
        ..chaveiro_vault::model::CardItem::default()
    });
    let work = FakeVaultAccount::locked().with_content(TARGET_ID, &card);
    let moving = Moving::two("merge-card-target", home_with_github(), work, &[]);
    let error = refused(moving.merge_item("home", "GitHub", "work", "GitHub", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);

    let moving = merging("merge-unknown-target");
    let error = refused(moving.merge_item("home", "GitHub", "work", "Nothing like it", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("unknown-item"), "{}", error.message);
    assert!(moving.shown().is_empty(), "(dialog): expected none");

    // What a move does not carry stays refused for a merge.
    let extras = ItemExtras { attachments: 1, ..ItemExtras::default() };
    let moving = Moving::two(
        "merge-attachments",
        home_with_github().with_extras("login-1", extras),
        work_with_github(),
        &[],
    );
    let error = refused(moving.merge_item("home", "GitHub", "work", "GitHub", Vec::new()));
    assert_eq!(error.reason.as_deref(), Some("not-carried"), "{}", error.message);
}

#[test]
fn a_target_item_that_changes_after_the_dialog_is_a_conflict_and_nothing_is_written() {
    let moving = merging("merge-target-changed");
    // Reads of work: 1 before the dialog, 2 after it, 3 under the target's turn.
    let edited =
        LoginItem { password: Some(Zeroizing::new("changed elsewhere".into())), ..work_github() };
    moving.server("work").change_content_from_read(3, EditableItem::Login(edited));
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("conflict"), "{}", error.message);
    assert!(error.message.contains("nothing was written"), "{}", error.message);
    assert!(
        moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
        "(both vaults): expected nothing written"
    );
    assert!(moving.audit().contains(r#""reason":"conflict""#), "(audit): expected the conflict");
}

#[test]
fn a_source_item_that_changes_after_the_dialog_is_a_conflict_and_nothing_is_written() {
    let moving = merging("merge-source-changed");
    let edited = LoginItem { username: Some("someone else".into()), ..github() };
    // Reads of home: 1 before the dialog, 2 after it, 3 under the target's turn.
    moving.server("home").change_content_from_read(3, EditableItem::Login(edited));
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("conflict"), "{}", error.message);
    assert!(
        moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty(),
        "(both vaults): expected nothing written"
    );
}

#[test]
fn a_change_before_the_dialog_ends_is_refused_as_changed_while_asked() {
    let moving = merging("merge-changed-while-asked");
    // The target gains the TOTP the merge was going to add: what the dialog listed is no
    // longer what the merge would do.
    let edited =
        LoginItem { totp: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".into())), ..work_github() };
    moving.server("work").change_content_from_read(2, EditableItem::Login(edited));
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("changed-while-asked"), "{}", error.message);
    assert!(moving.server("work").writes().is_empty());
}

#[test]
fn a_target_that_refuses_the_write_leaves_both_items_as_they_were_and_says_so() {
    let moving = merging("merge-write-refused");
    moving.server("work").refuse_writes();
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert!(
        error.message.ends_with(
            "the item stays in vault \"home\" only, as it was, and the item it merges into is \
             unchanged"
        ),
        "(write refused): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
}

#[test]
fn a_merge_that_does_not_read_back_keeps_the_original_and_names_both_items() {
    let moving = merging("merge-read-back");
    // Reads of work: 1 and 2 around the dialog, 3 the check, 4 the write's own, 5 the read
    // back, which finds another password than the one written.
    let other = LoginItem {
        password: Some(Zeroizing::new("not what was written".into())),
        ..work_github()
    };
    moving.server("work").change_content_from_read(5, EditableItem::Login(other));
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("read-back-mismatch"), "{}", error.message);
    assert!(
        error.message.contains("the password differs")
            && error.message.contains("the original stays in vault \"home\" (item login-1)")
            && error.message.contains(&format!("item {TARGET_ID} in \"work\"")),
        "(read-back): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
}

#[test]
fn a_merge_target_that_does_not_answer_may_hold_the_merge() {
    for (label, failure) in unanswered_writes() {
        let moving = merging(&format!("merge-no-answer-{label}"));
        moving.server("work").fail_writes_with(Some(failure));
        let error = refused(moving.merge_github_keeping_source("home", picks));
        assert_eq!(error.reason.as_deref(), Some("target-unanswered"), "({label})");
        assert!(
            error.message.contains("vault \"work\" may hold the merge in its item work-1 even so")
                && !error.message.contains("is unchanged"),
            "({label}): received: {}",
            error.message
        );
        assert!(moving.server("home").writes().is_empty(), "({label})");
    }
}

#[test]
fn an_original_that_cannot_be_trashed_after_the_merge_stays_and_the_error_says_so() {
    let moving = merging("merge-trash-fails");
    moving.server("home").fail_writes_with(Some(WriteError::Unavailable(
        "(vault write): expected an answer | received: none".into(),
    )));
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("source-not-removed"), "{}", error.message);
    assert!(
        error.message.contains(
            "the item is in both vaults now, as item login-1 in \"home\" and merged into item \
             work-1 in \"work\""
        ) && error.message.contains("chaveiro vault rm --vault home login-1"),
        "(trash failed): received: {}",
        error.message
    );
    assert_eq!(moving.server("work").writes().len(), 1, "(work): expected the merge written");
    assert_no_secret("message", &error.message);
}

#[test]
fn a_source_that_changes_after_the_merge_was_written_is_kept_and_both_are_named() {
    let moving = merging("merge-source-changed-late");
    // Reads of home: 1 and 2 around the dialog, 3 the check under the target's turn, 4 the
    // last look before the trash.
    let edited =
        LoginItem { notes: Some(Zeroizing::new("edited at the last moment".into())), ..github() };
    moving.server("home").change_content_from_read(4, EditableItem::Login(edited));
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert_eq!(error.reason.as_deref(), Some("source-changed"), "{}", error.message);
    assert!(
        error.message.contains("merged into item work-1"),
        "(source changed): received: {}",
        error.message
    );
    assert!(moving.server("home").writes().is_empty(), "(home): expected nothing trashed");
}

#[test]
fn a_denied_merge_writes_nothing() {
    let moving =
        Moving::two("merge-denied", home_with_github(), work_with_github(), &[DialogAnswer::Deny]);
    let error = refused(moving.merge_github_keeping_source("home", picks));
    assert!(error.message.contains("vault move"), "{}", error.message);
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
}

#[test]
fn the_preview_names_the_fields_and_where_they_differ_and_holds_no_value() {
    let moving = Moving::two("merge-preview", home_with_github(), work_with_github(), &[]);
    let Response::VaultMergePreview(preview) = moving.preview("home", "GitHub", "work", "GitHub")
    else {
        panic!("(preview): expected a merge preview");
    };
    assert_eq!(
        (preview.item.as_str(), preview.into.as_str(), preview.into_id.as_str()),
        ("GitHub", "GitHub", TARGET_ID)
    );
    let conflicts: Vec<&str> = preview
        .fields
        .iter()
        .filter(|field| field.conflicts())
        .map(|field| field.field.as_str())
        .collect();
    assert_eq!(conflicts, ["password", "notes", "field:pin"]);
    let same: Vec<&str> = preview
        .fields
        .iter()
        .filter(|field| field.same)
        .map(|field| field.field.as_str())
        .collect();
    assert_eq!(same, ["username", "uri:1"]);
    assert_no_secret("preview", &format!("{preview:?}"));
    assert_no_secret("preview on the wire", &serde_json::to_string(&preview).unwrap());
    // Nothing was asked and nothing was written.
    assert!(moving.shown().is_empty(), "(dialog): expected none");
    assert!(moving.server("work").writes().is_empty() && moving.server("home").writes().is_empty());
    assert_no_secret("audit", &moving.audit());
}

#[test]
fn the_preview_refuses_what_the_merge_would_before_its_dialog() {
    let moving = Moving::two(
        "merge-preview-refused",
        home_with_github(),
        FakeVaultAccount::locked().with_content(
            TARGET_ID,
            &EditableItem::Note(NoteItem { name: "Notes".into(), ..NoteItem::default() }),
        ),
        &[],
    );
    let error = refused(moving.preview("home", "GitHub", "work", "Notes"));
    assert_eq!(error.reason.as_deref(), Some("not-mergeable"), "{}", error.message);
    let error = refused(moving.preview("home", "GitHub", "home", "GitHub"));
    assert_eq!(error.reason.as_deref(), Some("same-vault"), "{}", error.message);
    let error = refused(moving.preview("home", "GitHub", "work", "Nothing like it"));
    assert_eq!(error.reason.as_deref(), Some("unknown-item"), "{}", error.message);
}

// ----- two real KeePass databases -----

const WORK_ENTRY: u8 = 9;

/// The entries of the two databases: `personal` holds the GitHub login of [`github`]'s
/// secrets, and `work` holds one of its own with the same user name and other secrets.
fn merging_entries() -> (TestEntry, TestEntry) {
    let field = |key: &str, value: &str, protected: bool| TestField {
        key: key.into(),
        value: value.into(),
        protected,
    };
    let mut source = TestEntry::login(7, "GitHub", "octo", PASSWORD);
    source.fields.push(field("URL", "https://github.com", false));
    source.fields.push(field("Notes", "recovery codes in the safe", false));
    source.fields.push(field("PIN", HIDDEN_PIN, true));
    let mut target = TestEntry::login(WORK_ENTRY, "GitHub", "octo", TARGET_PASSWORD);
    target.fields.push(field("URL", "https://github.com", false));
    target.fields.push(field("Notes", TARGET_NOTES, false));
    target.fields.push(field("PIN", TARGET_PIN, true));
    (source, target)
}

/// Two real databases, `personal` and `work`, each holding its entry of [`merging_entries`].
fn two_merging_databases(
    label: &str,
    answers: &[DialogAnswer],
) -> (crate::test_support::ScratchDirectory, Moving, std::path::PathBuf) {
    let scratch = crate::test_support::ScratchDirectory::created(label);
    let (personal, work) = (scratch.path().join("personal.kdbx"), scratch.path().join("work.kdbx"));
    let (source, target) = merging_entries();
    keepass_database(&personal, vec![source]);
    keepass_database(&work, vec![target]);
    let path_of = |path: &std::path::Path| path.to_string_lossy().replace('\\', "/");
    let config = format!(
        "[vaults.personal]\nkind = \"keepass\"\npath = \"{}\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n\n[vaults.work]\nkind = \"keepass\"\npath = \"{}\"\n\
         lock_after = \"never\"\ncli_gate = \"confirm\"\n",
        path_of(&personal),
        path_of(&work)
    );
    let accounts: Vec<(&str, Box<dyn VaultAccount>)> = vec![
        ("personal", Box::new(keepass_account(&personal))),
        ("work", Box::new(keepass_account(&work))),
    ];
    let moving = Moving::start_over(label, &config, accounts, answers);
    (scratch, moving, work)
}

/// The login of `work.kdbx`, read cold.
fn work_login_cold(work: &std::path::Path) -> LoginItem {
    let mut reopened = keepass_account(work);
    reopened.unlock(MASTER_PASSWORD).unwrap();
    let items = reopened.items().unwrap();
    let item = items.iter().find(|item| item.name == "GitHub").expect("(work.kdbx): GitHub");
    match reopened.editable_item(&item.id).unwrap() {
        EditableItem::Login(login) => login,
        other => panic!("(work.kdbx): expected a login | received: {:?}", other.item_type()),
    }
}

#[test]
fn a_merge_between_two_databases_leaves_the_picked_values_and_the_replaced_password_in_the_history()
{
    let (_scratch, moving, work) = two_merging_databases(
        "merge-keepass-history",
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    let answer = moved(moving.merge_item(
        "personal",
        "GitHub",
        "work",
        "GitHub",
        keepass_picks(VaultMergeKeep::Source, VaultMergeKeep::Target, VaultMergeKeep::Both),
    ));
    assert!(answer.merged && answer.deleted_for_good);

    let Response::VaultHistory(history) =
        moving.call("work", &Request::VaultHistory { item: "GitHub".into(), prompt: false })
    else {
        panic!("(history): expected the history of the merged entry");
    };
    let with_password: Vec<u32> = history
        .versions
        .iter()
        .filter(|version| version.differs.contains(&chaveiro_proto::VaultHistoryField::Password))
        .map(|version| version.number)
        .collect();
    assert_eq!(
        with_password.len(),
        1,
        "(history): expected one earlier version holding another password | received: {history:?}"
    );
    // Restoring it brings the password the merge replaced back.
    let restored = moving.call(
        "work",
        &Request::VaultHistoryRestore { item: "GitHub".into(), number: with_password[0] },
    );
    assert!(
        matches!(restored, Response::VaultHistoryWritten(_)),
        "(restore): expected the version restored | received: {restored:?}"
    );
    drop(moving);
    let login = work_login_cold(&work);
    assert_eq!(login.password.as_deref().map(String::as_str), Some(TARGET_PASSWORD));
}

#[test]
fn a_merge_that_keeps_the_targets_password_puts_the_sources_in_its_history() {
    let (_scratch, moving, work) = two_merging_databases(
        "merge-keepass-earlier",
        &[DialogAnswer::Approve, DialogAnswer::Approve],
    );
    moved(moving.merge_item(
        "personal",
        "GitHub",
        "work",
        "GitHub",
        keepass_picks(VaultMergeKeep::Target, VaultMergeKeep::Target, VaultMergeKeep::Target),
    ));
    let Response::VaultHistory(history) =
        moving.call("work", &Request::VaultHistory { item: "GitHub".into(), prompt: false })
    else {
        panic!("(history): expected the history of the merged entry");
    };
    let earlier = history
        .versions
        .iter()
        .find(|version| version.differs.contains(&chaveiro_proto::VaultHistoryField::Password))
        .unwrap_or_else(|| {
            panic!(
                "(history): expected a version with the source's password | received: {history:?}"
            )
        });
    let restored = moving.call(
        "work",
        &Request::VaultHistoryRestore { item: "GitHub".into(), number: earlier.number },
    );
    assert!(matches!(restored, Response::VaultHistoryWritten(_)), "(restore): {restored:?}");
    drop(moving);
    let login = work_login_cold(&work);
    assert_eq!(
        login.password.as_deref().map(String::as_str),
        Some(PASSWORD),
        "(work.kdbx after restoring the earlier version): expected the source's password"
    );
}

#[test]
fn a_merge_between_two_databases_leaves_no_unwiped_copy_of_either_password() {
    let (_scratch, moving, work) =
        two_merging_databases("merge-keepass-freed", &[DialogAnswer::Approve]);
    let mut answer = None;
    let freed_source = unwiped_copies_freed(PASSWORD.as_bytes(), || {
        answer = Some(moving.merge_item(
            "personal",
            "GitHub",
            "work",
            "GitHub",
            keepass_picks(VaultMergeKeep::Target, VaultMergeKeep::Target, VaultMergeKeep::Target),
        ));
    });
    assert!(moved(answer.unwrap()).merged);
    assert_eq!(
        freed_source, 0,
        "(merge between databases): expected no unwiped copy of the moved password freed | received: {freed_source}"
    );
    drop(moving);
    assert_eq!(
        work_login_cold(&work).password.as_deref().map(String::as_str),
        Some(TARGET_PASSWORD)
    );

    // The password the target gives up is a secret of the merge too: the other way round.
    let (_scratch, moving, _work) =
        two_merging_databases("merge-keepass-freed-target", &[DialogAnswer::Approve]);
    let mut answer = None;
    let freed_target = unwiped_copies_freed(TARGET_PASSWORD.as_bytes(), || {
        answer = Some(moving.merge_github_keeping_source("personal", keepass_picks));
    });
    assert!(moved(answer.unwrap()).merged);
    assert_eq!(
        freed_target, 0,
        "(merge between databases): expected no unwiped copy of the replaced password freed | received: {freed_target}"
    );
}

#[test]
fn a_merge_between_two_databases_reads_back_as_merged() {
    let (_scratch, moving, work) =
        two_merging_databases("merge-keepass-readback", &[DialogAnswer::Approve]);
    moved(moving.merge_item(
        "personal",
        "GitHub",
        "work",
        "GitHub",
        keepass_picks(VaultMergeKeep::Source, VaultMergeKeep::Both, VaultMergeKeep::Target),
    ));
    drop(moving);
    let login = work_login_cold(&work);
    assert_eq!(login.password.as_deref().map(String::as_str), Some(PASSWORD));
    assert_eq!(login.notes.as_deref().map(String::as_str), Some(TARGET_NOTES));
    assert_eq!(
        field_text(&login, "notes (from personal)").as_deref(),
        Some("recovery codes in the safe")
    );
    assert_eq!(field_text(&login, "PIN").as_deref(), Some(TARGET_PIN));
}

/// `work.kdbx` after a merge of `personal`'s entry into `work`'s: the password from the
/// source, the notes of both, the PIN from the target. The scratch directory holds it.
fn merged_work_database(
    label: &str,
) -> (crate::test_support::ScratchDirectory, std::path::PathBuf) {
    let (scratch, moving, work) = two_merging_databases(label, &[DialogAnswer::Approve]);
    moved(moving.merge_item(
        "personal",
        "GitHub",
        "work",
        "GitHub",
        keepass_picks(VaultMergeKeep::Source, VaultMergeKeep::Both, VaultMergeKeep::Target),
    ));
    drop(moving);
    (scratch, work)
}

/// What `keepassxc-cli` prints for each of `arguments`, run with the test password on its
/// standard input.
fn keepassxc_output(arguments: &[&str], database: &std::path::Path) -> String {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut command = Command::new("keepassxc-cli");
    command.args(arguments).arg(database);
    // `show` names the entry; `export` takes the whole database.
    if arguments.first() == Some(&"show") {
        command.arg("GitHub");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!("(keepassxc-cli): expected it on the PATH | received: {error}")
        });
    writeln!(child.stdin.take().unwrap(), "{MASTER_PASSWORD}").unwrap();
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "(keepassxc-cli {arguments:?}): expected it to read the merged entry | received: {} \
         {text} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    text
}

/// KeePassXC reads the entry a merge wrote: the picked values, the field the pick of both
/// added, and the replaced password in the entry's history.
/// Needs `keepassxc-cli` on the PATH, so it runs on request.
#[test]
#[ignore = "needs keepassxc-cli on the PATH; run with --run-ignored only"]
fn keepassxc_reads_a_merged_entry_and_its_history() {
    let (scratch, work) = merged_work_database("merge-keepassxc");
    for (attribute, expected) in [
        ("Password", PASSWORD),
        ("Notes", TARGET_NOTES),
        ("notes (from personal)", "recovery codes in the safe"),
        ("PIN", TARGET_PIN),
    ] {
        let shown =
            keepassxc_output(&["show", "--quiet", "--show-protected", "-a", attribute], &work);
        assert_eq!(
            shown.trim_end(),
            expected,
            "(keepassxc-cli show -a {attribute}): expected the value the merge kept"
        );
    }
    // The password the pick replaced is in the history, which an XML export carries.
    let xml = keepassxc_output(&["export", "--quiet", "--format", "xml"], &work);
    let history = xml.split("<History>").nth(1).unwrap_or_default();
    assert!(
        history.contains(TARGET_PASSWORD),
        "(keepassxc-cli export): expected the replaced password in the entry's history"
    );
    drop(scratch);
}

/// KeePass 2.62 reads the same entry through KPScript. Needs KPScript (set `KPSCRIPT` to its
/// path) on Windows, so it runs on request.
#[test]
#[ignore = "needs KPScript 2.62 (set KPSCRIPT to its path) on Windows; run with --run-ignored only"]
fn keepass_2_reads_a_merged_entry() {
    let kpscript = std::env::var("KPSCRIPT").unwrap_or_else(|_| {
        panic!("(KPSCRIPT): expected the path of KPScript.exe | received: unset")
    });
    let (scratch, work) = merged_work_database("merge-keepass2");
    for (field, expected) in [
        ("Password", PASSWORD),
        ("Notes", TARGET_NOTES),
        ("notes (from personal)", "recovery codes in the safe"),
        ("PIN", TARGET_PIN),
    ] {
        let output = std::process::Command::new(&kpscript)
            .arg("-c:GetEntryString")
            .arg(&work)
            .arg(format!("-pw:{MASTER_PASSWORD}"))
            .arg("-ref-Title:GitHub")
            .arg(format!("-Field:{field}"))
            .output()
            .unwrap_or_else(|error| {
                panic!("(KPScript {kpscript}): expected it to run | received: {error}")
            });
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains("OK: Operation completed successfully.")
                && text.lines().next().map(str::trim) == Some(expected),
            "(KPScript GetEntryString {field}): expected {expected:?} | received: {text} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    drop(scratch);
}

#[test]
fn a_field_reference_a_merge_would_put_in_a_keepass_entry_is_refused() {
    let scratch = crate::test_support::ScratchDirectory::created("merge-ref-into-keepass");
    let work = scratch.path().join("work.kdbx");
    keepass_database(&work, vec![TestEntry::login(WORK_ENTRY, "GitHub", "octo", TARGET_PASSWORD)]);
    let config = format!(
        "[vaults.home]\nserver = \"https://vault.example.com\"\nlock_after = \"never\"\n\
         cli_gate = \"confirm\"\n\n[vaults.work]\nkind = \"keepass\"\npath = \"{}\"\n\
         lock_after = \"never\"\ncli_gate = \"confirm\"\n",
        work.to_string_lossy().replace('\\', "/")
    );
    // Only the source has notes, so the merge adds them with no pick.
    let source = LoginItem {
        name: "GitHub".into(),
        notes: Some(Zeroizing::new("{REF:P@T:x}".into())),
        username: Some("octo".into()),
        password: None,
        totp: None,
        uris: Vec::new(),
        fields: Vec::new(),
        favorite: false,
        folder_id: None,
    };
    let home = FakeVaultAccount::locked().with_content("login-1", &EditableItem::Login(source));
    let accounts: Vec<(&str, Box<dyn VaultAccount>)> =
        vec![("home", Box::new(home)), ("work", Box::new(keepass_account(&work)))];
    let moving =
        Moving::start_over("merge-ref-keepass", &config, accounts, &[DialogAnswer::Approve]);
    let before = fs::read(&work).unwrap();

    let error = refused(moving.merge_item("home", "GitHub", "work", "GitHub", Vec::new()));

    assert_eq!(error.reason.as_deref(), Some("not-carried"), "{}", error.message);
    assert!(
        error.message.contains(
            "text that vault \"work\" keeps as written, without {REF:, which a move does not \
             carry | received: a field reference in the string \"Notes\""
        ),
        "(merge with {{REF: into KeePass): expected the string named | received: {}",
        error.message
    );
    assert!(moving.shown().is_empty(), "(dialog): expected none for a refused merge");
    assert_eq!(fs::read(&work).unwrap(), before, "(work.kdbx): expected it unchanged");
}
