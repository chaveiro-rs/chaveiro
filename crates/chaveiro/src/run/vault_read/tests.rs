// SPDX-License-Identifier: GPL-3.0-or-later

use std::io;

use chaveiro_i18n::{Language, with_language};
use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_proto::{
    ControlError, ErrorCode, SecretText, VaultFolder, VaultItemType, VaultState, VaultStatus,
};

use super::*;
use crate::run::test_support::{ScriptedDaemon, converse, in_json};
use crate::run::{pretty_json, unlock_notice};
use crate::test_support::sample_vault;

fn sample_items() -> Vec<VaultItem> {
    vec![VaultItem {
        id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
        name: "GitHub".into(),
        item_type: VaultItemType::Login,
        subtitle: Some("ana".into()),
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: None,
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }]
}

fn sample_field(field: &str, value: &str, seconds_remaining: Option<u32>) -> Response {
    Response::VaultField(sample_field_value(field, value, seconds_remaining))
}

fn sample_field_value(field: &str, value: &str, seconds_remaining: Option<u32>) -> VaultFieldValue {
    VaultFieldValue {
        item: "GitHub".into(),
        item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
        field: field.into(),
        value: SecretText::new(value.into()),
        seconds_remaining,
    }
}

#[test]
fn vault_list_says_a_dialog_opens_only_for_a_locked_vault_and_prints_the_items() {
    let list = Command::VaultList {
        search: Some("git".into()),
        trash: false,
        in_notes: false,
        folder: None,
    };
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let items = Response::VaultItems { items: sample_items() };

    let (result, sent, notices) = converse(&list, &[locked, items.clone()]);
    assert_eq!(result.unwrap(), "NAME    TYPE   SUBTITLE  ID\nGitHub  login  ana       0b9c1a6e\n");
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-items\",\"search\":\"git\"}\n"
    );
    assert_eq!(notices, [unlock_notice()]);

    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let json = Command::VaultList { search: None, trash: false, in_notes: false, folder: None };
    let (result, _, notices) = converse(in_json(&json), &[unlocked, items]);
    assert_eq!(serde_json::from_str::<Vec<VaultItem>>(&result.unwrap()).unwrap(), sample_items());
    assert!(notices.is_empty(), "received: {notices:?}");
}

#[test]
fn vault_list_in_notes_sends_a_search_of_its_own() {
    let list = Command::VaultList {
        search: Some("pin 90".into()),
        in_notes: true,
        trash: false,
        folder: None,
    };
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, _) =
        converse(&list, &[unlocked, Response::VaultItems { items: sample_items() }]);

    assert!(result.unwrap().contains("GitHub"));
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"vault-search\",\"search\":\"pin 90\"}\n"),
        "(vault list --in-notes): expected a vault-search request | received: {sent}"
    );
}

#[test]
fn vault_list_trash_asks_for_the_trashed_items_and_says_when_there_are_none() {
    let list = Command::VaultList { search: None, trash: true, in_notes: false, folder: None };
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, _) =
        converse(&list, &[unlocked, Response::VaultItems { items: Vec::new() }]);

    assert_eq!(result.unwrap(), "The trash is empty.\n");
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"vault-trashed\"}\n"),
        "(vault list --trash): expected a vault-trashed request | received: {sent}"
    );
}

fn folder_listing() -> Response {
    Response::VaultFolders {
        folders: vec![
            VaultFolder { path: "Work".into(), items: 3, trashed: false },
            VaultFolder { path: "Work/Servers".into(), items: 1, trashed: false },
            VaultFolder { path: "Old".into(), items: 0, trashed: true },
        ],
    }
}

#[test]
fn folder_list_asks_for_the_folders_and_shows_those_the_trash_flag_picks() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let list = |trash| Command::VaultFolderList { trash };

    let (result, sent, _) = converse(&list(false), &[unlocked.clone(), folder_listing()]);
    let text = result.unwrap();
    assert!(
        text.contains("Work/Servers") && !text.contains("Old"),
        "(vault folder list): expected the folders outside the recycle bin | received: {text}"
    );
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"vault-folders\"}\n"),
        "(vault folder list): expected a vault-folders request | received: {sent}"
    );

    let (result, _, _) = converse(&list(true), &[unlocked.clone(), folder_listing()]);
    let text = result.unwrap();
    assert!(
        text.contains("Old") && !text.contains("Work"),
        "(vault folder list --trash): expected the recycle bin's folders | received: {text}"
    );

    let (result, _, _) = converse(in_json(&list(false)), &[unlocked, folder_listing()]);
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!([
            {"path": "Work", "items": 3},
            {"path": "Work/Servers", "items": 1}
        ])
    );
}

#[test]
fn folder_list_in_a_locked_vault_announces_the_dialog() {
    let list = Command::VaultFolderList { trash: false };
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (result, _, notices) = converse(&list, &[locked, folder_listing()]);
    result.unwrap();
    assert_eq!(notices, [unlock_notice()]);
}

fn history_answer() -> Response {
    Response::VaultHistory(chaveiro_proto::VaultHistory {
        id: "a1".into(),
        item: "GitHub".into(),
        versions: vec![chaveiro_proto::VaultHistoryVersion {
            number: 1,
            saved: None,
            differs: vec![chaveiro_proto::VaultHistoryField::Password],
        }],
    })
}

#[test]
fn the_history_list_asks_for_the_item_and_prints_fields_and_never_values() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let list = Command::VaultHistory { item: "GitHub".into() };

    let (result, sent, _) = converse(&list, &[unlocked.clone(), history_answer()]);
    let text = result.unwrap();
    assert!(
        text.contains("VERSION") && text.contains("password"),
        "(vault history): expected the version and the field it differs in | received: {text}"
    );
    assert!(
        sent.ends_with("{\"version\":1,\"request\":\"vault-history\",\"item\":\"GitHub\"}\n"),
        "(vault history): expected a vault-history request | received: {sent}"
    );

    let (result, _, _) = converse(in_json(&list), &[unlocked, history_answer()]);
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({
            "id": "a1",
            "item": "GitHub",
            "versions": [{"number": 1, "differs": [{"field": "password"}]}]
        })
    );
}

#[test]
fn the_history_list_in_a_locked_vault_announces_the_dialog() {
    let list = Command::VaultHistory { item: "GitHub".into() };
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (result, _, notices) = converse(&list, &[locked, history_answer()]);
    result.unwrap();
    assert_eq!(notices, [unlock_notice()]);
}

#[test]
fn vault_get_prints_the_value_alone_and_the_rest_on_the_side() {
    let get = |field: &str| Command::VaultGet {
        item: "GitHub".into(),
        field: field.into(),
        copy: false,
        show: false,
        previous: None,
    };
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

    let (result, sent, notices) =
        converse(&get("password"), &[unlocked.clone(), sample_field("password", "hunter2", None)]);
    assert_eq!(result.unwrap(), "hunter2\n");
    assert!(
        sent.ends_with(
            "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"password\"}\n"
        ),
        "received: {sent}"
    );
    assert!(notices.is_empty(), "received: {notices:?}");

    let code = sample_field("totp", "492039", Some(17));
    let (result, _, notices) = converse(&get("totp"), &[unlocked.clone(), code.clone()]);
    assert_eq!(result.unwrap(), "492039\n");
    assert_eq!(notices, ["The code is good for 17 more seconds."]);

    let (result, _, notices) = converse(in_json(&get("totp")), &[unlocked, code]);
    let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert_eq!(printed["value"], "492039");
    assert_eq!(printed["seconds_remaining"], 17);
    assert!(notices.is_empty(), "(--json): expected everything on stdout | received: {notices:?}");

    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let (_, _, notices) =
        converse(&get("password"), &[locked, sample_field("password", "x", None)]);
    assert_eq!(notices, [unlock_notice()]);
}

/// Records the regions a secret buffer asks to pin and unpin, standing in for the
/// platform's `mlock`/`VirtualLock`. Whether an unpinned region was wiped first is kept too.
struct RecordingMemoryGuard {
    calls: std::sync::Mutex<Vec<(&'static str, usize, bool)>>,
}

impl chaveiro_core::secret::MemoryGuard for RecordingMemoryGuard {
    fn lock(&self, region: &[u8]) {
        self.calls.lock().unwrap().push(("lock", region.len(), false));
    }

    fn unlock(&self, region: &[u8]) {
        let wiped = region.iter().all(|byte| *byte == 0);
        self.calls.lock().unwrap().push(("unlock", region.len(), wiped));
    }
}

static RECORDING_MEMORY_GUARD: RecordingMemoryGuard =
    RecordingMemoryGuard { calls: std::sync::Mutex::new(Vec::new()) };

#[test]
fn a_released_field_is_pinned_while_held_and_wiped_before_it_is_unpinned() {
    // The guard is process-wide; the value has a length no other test uses, so only its
    // own calls are looked at.
    const LENGTH: usize = 4111;
    let registered = chaveiro_core::secret::set_memory_guard(&RECORDING_MEMORY_GUARD);
    assert!(registered, "(memory guard): expected this test to register the only one");
    let value = "s".repeat(LENGTH);

    let released = ReleasedField::pin(sample_field_value("password", &value, None));
    let calls_of_value = || -> Vec<(&str, usize, bool)> {
        let calls = RECORDING_MEMORY_GUARD.calls.lock().unwrap();
        calls.iter().copied().filter(|(_, length, _)| *length == LENGTH).collect()
    };
    assert_eq!(
        calls_of_value(),
        [("lock", LENGTH, false)],
        "(released field): expected its value pinned while it is held"
    );
    assert_eq!(released.value(), value);

    drop(released);
    assert_eq!(
        calls_of_value(),
        [("lock", LENGTH, false), ("unlock", LENGTH, true)],
        "(released field): expected its value wiped, then unpinned, when dropped"
    );
}

#[test]
fn a_released_field_prints_the_same_json_as_the_agent_sent() {
    for (value, seconds) in [("hunter2", None), ("49\"20\\39\u{e9}", Some(17))] {
        let received = sample_field_value("totp", value, seconds);
        let sent = serde_json::to_value(&received).unwrap();
        let printed = serde_json::to_value(ReleasedField::pin(received)).unwrap();
        assert_eq!(printed, sent, "({value:?}): expected the agent's JSON | received: {printed}");
    }
}

/// The JSON `vault get --json` prints is built in one buffer that never grows, so no
/// reallocation leaves an unwiped copy; `to_string_pretty` grew its buffer as it went.
/// The worst cases for the bound: every byte escaped six-fold, and every field present.
#[test]
fn the_printed_json_fits_the_buffer_reserved_for_it_whatever_it_escapes() {
    let control = "\u{1}".repeat(700);
    let mixed = format!("\"\\\u{1f}\u{e9}{}", "\u{7}".repeat(50));
    for (value, seconds) in [
        ("", None),
        ("hunter2", Some(0)),
        (control.as_str(), Some(u32::MAX)),
        (mixed.as_str(), Some(u32::MAX)),
    ] {
        let mut received = sample_field_value("totp", value, seconds);
        received.item = control.clone();
        received.item_id = mixed.clone();
        received.field = control.clone();
        let field = ReleasedField::pin(received);

        let printed = released_field_json(&field);

        assert_eq!(
            printed.as_str(),
            pretty_json(&field),
            "({value:?}): expected the same text as to_string_pretty and a newline"
        );
    }
}

#[test]
fn a_write_past_the_reserved_capacity_is_refused_and_the_buffer_does_not_move() {
    let mut buffer = Vec::with_capacity(8);
    let capacity = buffer.capacity();
    let start = buffer.as_ptr();

    WithinCapacity(&mut buffer).write_all(b"1234").unwrap();
    let refused = WithinCapacity(&mut buffer).write_all(b"56789");

    assert_eq!(
        refused.map_err(|error| error.kind()),
        Err(io::ErrorKind::WriteZero),
        "(write past the capacity): expected it refused"
    );
    assert_eq!(buffer, b"1234", "(buffer): expected only the write that fit");
    assert_eq!(buffer.capacity(), capacity, "(capacity): expected it unchanged");
    assert_eq!(buffer.as_ptr(), start, "(buffer): expected it not reallocated");
}

fn vault_get_of(field: &str, copy: bool, show: bool) -> Command {
    Command::VaultGet { item: "GitHub".into(), field: field.into(), copy, show, previous: None }
}

#[test]
fn only_the_documented_plain_fields_are_plain_whatever_their_case() {
    for plain in ["username", "uri", "public-key", "fingerprint", "Username", "URI"] {
        assert!(is_plain_field(plain), "({plain:?}): expected a plain field");
    }
    for secret in ["password", "totp", "notes", "card-number", "pin", "Recovery code", ""] {
        assert!(!is_plain_field(secret), "({secret:?}): expected a secret field");
    }
}

#[test]
fn a_secret_is_not_printed_on_a_terminal_without_show() {
    for field in ["password", "totp", "notes", "Recovery code"] {
        let refused =
            refuse_a_secret_on_a_terminal(&vault_get_of(field, false, false), true).unwrap_err();
        let message = refused.to_string();
        assert!(
            message.contains("--show") && message.contains("--copy") && message.contains(field),
            "({field}): expected a refusal naming --show, --copy and the field | received: {message}"
        );
    }
    // The same goes for the JSON form, which holds the value.
    assert!(refuse_a_secret_on_a_terminal(&vault_get_as_json(), true).is_err());
}

/// The command of `vault get GitHub --json`.
fn vault_get_as_json() -> Command {
    let arguments = ["vault", "get", "GitHub", "--json"];
    let invocation = crate::cli::parse_invocation(arguments.map(Into::into)).unwrap();
    assert!(invocation.json, "({arguments:?}): expected --json");
    invocation.command
}

#[test]
fn a_secret_prints_when_shown_copied_or_not_on_a_terminal() {
    let allowed =
        |command: Command, terminal| refuse_a_secret_on_a_terminal(&command, terminal).is_ok();
    assert!(allowed(vault_get_of("password", false, true), true), "--show");
    assert!(allowed(vault_get_of("password", true, false), true), "--copy");
    assert!(allowed(vault_get_of("password", false, false), false), "a pipe");
    assert!(allowed(vault_get_as_json(), false), "a pipe, --json");
}

#[test]
fn a_plain_field_prints_on_a_terminal_as_before() {
    for field in ["username", "uri", "public-key", "fingerprint"] {
        assert!(
            refuse_a_secret_on_a_terminal(&vault_get_of(field, false, false), true).is_ok(),
            "({field}): expected it to print on a terminal"
        );
    }
}

#[test]
fn other_commands_are_never_refused_for_a_terminal() {
    assert!(refuse_a_secret_on_a_terminal(&Command::VaultUnlock, true).is_ok());
    assert!(
        refuse_a_secret_on_a_terminal(
            &Command::VaultList { search: None, trash: false, in_notes: false, folder: None },
            true
        )
        .is_ok()
    );
}

/// A field to copy, as the tests compare it: its name, its value and how many seconds
/// the clipboard keeps it.
type FetchedForCopy = (String, String, Option<u64>);

/// Runs `fetch_field_to_copy` against `responses`. Returns the result, what the daemon was
/// sent and the notices.
fn fetch_for_copy(
    command: &Command,
    responses: &[Response],
) -> (Result<FetchedForCopy, Failure>, String, Vec<String>) {
    let mut client = ScriptedDaemon::answering_each(responses);
    let mut notices = Vec::new();
    let result =
        fetch_field_to_copy(command, &mut client, &mut |text| notices.push(text.to_owned()), None)
            .map(|fetched| {
                (
                    fetched.field.field.clone(),
                    fetched.field.value().to_owned(),
                    fetched.keep_for_seconds,
                )
            });
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices)
}

#[test]
fn a_field_to_copy_comes_with_the_time_the_agent_keeps_it_on_the_clipboard() {
    let vault =
        VaultStatus { clipboard_clear_seconds: Some(45), ..sample_vault(VaultState::Unlocked) };
    let (result, sent, notices) = fetch_for_copy(
        &vault_get_of("password", true, false),
        &[Response::Vault(vault), sample_field("password", "hunter2", None)],
    );
    assert_eq!(result.unwrap(), ("password".to_owned(), "hunter2".to_owned(), Some(45)));
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"vault-status\"}\n\
         {\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"password\"}\n"
    );
    assert!(notices.is_empty(), "received: {notices:?}");
}

#[test]
fn a_field_to_copy_announces_the_dialog_of_a_locked_vault_and_how_long_a_code_lasts() {
    let (result, _, notices) = fetch_for_copy(
        &vault_get_of("totp", true, false),
        &[
            Response::Vault(sample_vault(VaultState::Locked)),
            sample_field("totp", "492039", Some(17)),
        ],
    );
    assert_eq!(result.unwrap(), ("totp".to_owned(), "492039".to_owned(), None));
    assert_eq!(notices, [unlock_notice(), "The code is good for 17 more seconds."]);
}

#[test]
fn a_refused_field_to_copy_is_the_agents_refusal() {
    let refusal = ControlError::new(ErrorCode::Failed, "(vault get): expected approval");
    let (result, _, _) = fetch_for_copy(
        &vault_get_of("password", true, false),
        &[Response::Vault(sample_vault(VaultState::Unlocked)), Response::Error(refusal)],
    );
    assert_eq!(result.unwrap_err().to_string(), "(vault get): expected approval");
}

#[test]
fn only_vault_get_with_copy_is_fetched_to_copy() {
    for command in [vault_get_of("password", false, false), Command::VaultUnlock] {
        let (result, sent, _) = fetch_for_copy(&command, &[]);
        assert!(
            matches!(result, Err(Failure::NotForTheDaemon)) && sent.is_empty(),
            "({command:?}): expected it refused before anything is sent | received: {sent}"
        );
    }
    // And `execute` leaves a copy to it.
    let (result, sent, _) = converse(&vault_get_of("password", true, false), &[]);
    assert!(matches!(result, Err(Failure::NotForTheDaemon)) && sent.is_empty());
}

#[test]
fn a_value_line_is_the_value_and_one_newline() {
    let field = ReleasedField::pin(sample_field_value("notes", "two\nlines", None));
    let line = value_line(&field);
    assert_eq!(line.as_str(), "two\nlines\n");
    assert_eq!(line.capacity(), line.len(), "(value line): expected no room to grow into");
}

#[test]
fn vault_list_folder_keeps_the_items_of_a_group_and_those_below_it_or_those_in_none() {
    let item = |name: &str, folder: Option<&str>| VaultItem {
        name: name.into(),
        folder: folder.map(str::to_owned),
        ..sample_items().remove(0)
    };
    let items = vec![
        item("root", None),
        item("work", Some("Work")),
        item("server", Some("Work/Servers")),
        item("workshop", Some("Workshop")),
    ];
    let names = |folder: Option<&str>| -> Vec<String> {
        in_folder(items.clone(), folder).into_iter().map(|item| item.name).collect()
    };
    assert_eq!(names(None), ["root", "work", "server", "workshop"]);
    assert_eq!(names(Some("Work")), ["work", "server"]);
    assert_eq!(names(Some("/Work/Servers/")), ["server"]);
    assert_eq!(names(Some("")), ["root"]);
    assert!(names(Some("Home")).is_empty(), "(folder Home): expected no items");
}

#[test]
fn the_code_that_is_about_to_expire_counts_seconds_in_the_plural_of_each_language() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let get = Command::VaultGet {
        item: "GitHub".into(),
        field: "totp".into(),
        copy: false,
        show: false,
        previous: None,
    };
    let counts = [(1, "mais 1 segundo."), (2, "mais 2 segundos."), (30, "mais 30 segundos.")];
    for (seconds, expected) in counts {
        let code = sample_field("totp", "492039", Some(seconds));
        let (_, _, notices) = with_language(Language::BrazilianPortuguese, || {
            converse(&get, &[unlocked.clone(), code])
        });
        assert!(
            notices.iter().any(|notice| notice.ends_with(expected)),
            "(seconds {seconds}): expected a notice ending in {expected:?} | received: {notices:?}"
        );
    }
}

#[test]
fn what_vault_get_prints_as_json_is_the_same_in_each_language() {
    let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
    let get = Command::VaultGet {
        item: "GitHub".into(),
        field: "totp".into(),
        copy: false,
        show: false,
        previous: None,
    };
    let printed = |language| {
        let code = sample_field("totp", "492039", Some(17));
        with_language(language, || converse(in_json(&get), &[unlocked.clone(), code]).0.unwrap())
    };
    let english = printed(Language::English);
    assert!(english.contains("\"seconds_remaining\": 17"), "received: {english}");
    for language in Language::ALL {
        assert_eq!(
            printed(language),
            english,
            "(vault get --json, {tag}): expected the English bytes | received different",
            tag = language.tag()
        );
    }
}

#[test]
fn a_released_attachment_is_saved_where_output_says() {
    let directory = ScratchDirectory::created("save");
    let output = directory.path().join("saved.bin").to_str().unwrap().to_owned();
    let field = VaultFieldValue {
        item: "GitHub".into(),
        item_id: "a1".into(),
        field: "attachment".into(),
        value: SecretText::new("AP9jb2Rlcw==".to_owned()),
        seconds_remaining: None,
    };

    let said = save_attachment(&output, false, &field).unwrap();

    assert_eq!(std::fs::read(&output).unwrap(), b"\x00\xffcodes");
    assert!(said.starts_with("Saved 7 bytes to "), "received: {said}");
    let refused = save_attachment(&output, false, &field).unwrap_err().to_string();
    assert!(refused.contains("--force overwrites"), "received: {refused}");
}
