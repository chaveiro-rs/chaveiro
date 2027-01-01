// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use chaveiro_core::shortcut::Shortcut;
use chaveiro_proto::{ControlError, ErrorCode, PasswordRules, Request, VaultItemType};

use super::*;
use crate::custom_fields::CustomEdit;
use crate::daemon::Daemon;
use crate::fixture::{FixtureDaemon, Scenario};
use crate::login_editor::LoginEdit;
use crate::view::{ActivityScreen, WritesView};
use crate::worker::ItemWrite;
use crate::worker::poll_once;
use chaveiro_clipboard::{ClipboardMark, FakeClipboard, Holding};

mod folders;
mod history;
mod merge;
mod portuguese;
mod quick_unlock;
mod read_only;
mod replacement;
mod search;
mod several_vaults;

/// A fake clipboard the test keeps a handle on while the model owns it.
#[derive(Clone, Default)]
struct SharedFakeClipboard(Rc<RefCell<FakeClipboard>>);

impl SecretClipboard for SharedFakeClipboard {
    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
        self.0.borrow_mut().put(text, sensitive)
    }
    fn holding(&mut self, mark: &ClipboardMark) -> Holding {
        self.0.borrow_mut().holding(mark)
    }
    fn clear(&mut self) -> Result<(), String> {
        self.0.borrow_mut().clear()
    }
}

impl SharedFakeClipboard {
    fn text(&self) -> Option<String> {
        self.0.borrow().text.clone()
    }
    fn sensitive(&self) -> bool {
        self.0.borrow().sensitive
    }
}

fn fixture(name: &str) -> FixtureDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
    FixtureDaemon::open(&directory).unwrap_or_else(|message| panic!("{message}"))
}

/// A model, the clipboard it copies to, and a start time.
fn new_model() -> (AppModel, SharedFakeClipboard, Instant) {
    let clipboard = SharedFakeClipboard::default();
    (AppModel::new(Box::new(clipboard.clone())), clipboard, Instant::now())
}

/// `effects` without the read of quick unlock a poll asks for when the vault's state
/// changed, for the tests of other matters.
fn beside_quick_unlock(effects: Vec<Effect>) -> Vec<Effect> {
    effects.into_iter().filter(|effect| *effect != Effect::Run(Job::FetchQuickUnlock)).collect()
}

/// A model that polled the standard fixture and received its items and quick unlock.
fn unlocked_model() -> (AppModel, SharedFakeClipboard, Instant) {
    let (mut model, clipboard, now) = new_model();
    let daemon = fixture("vault");
    let effects = model.apply(poll_once(&daemon), now);
    assert_eq!(
        effects,
        [Effect::Run(Job::FetchQuickUnlock), Effect::Run(Job::FetchItems)],
        "(first poll of an unlocked vault): expected quick unlock and the items fetched"
    );
    let items = daemon.call(&Request::VaultItems { search: None, prompt: true });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    let quick_unlock = daemon.call(&Request::VaultQuickUnlockStatus);
    model.apply(
        Event::Finished { vault: None, job: Job::FetchQuickUnlock, outcome: quick_unlock },
        now,
    );
    (model, clipboard, now)
}

/// The `keepass` fixture, its dialogs answering at once, changed by `adjust`.
fn keepass_daemon(adjust: impl FnOnce(&mut Scenario)) -> FixtureDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
    FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        adjust(scenario);
    })
    .unwrap_or_else(|message| panic!("(fixture keepass): expected it to open | {message}"))
}

/// Answers the reads among `effects` from `daemon`, and those the answers ask for in turn.
/// A write is left waiting: [`settle`] carries those out too.
fn settle_reads(model: &mut AppModel, daemon: &FixtureDaemon, effects: Vec<Effect>, now: Instant) {
    let mut pending = effects;
    while let Some(effect) = pending.pop() {
        let Effect::Run(job) = effect else { continue };
        if matches!(
            job,
            Job::FetchItems | Job::FetchHistory { .. } | Job::FetchTrash | Job::FetchFolders
        ) {
            pending.extend(answer(model, daemon, &job, now));
        }
    }
}

/// Sends `job` to `daemon` and gives its answer to `model`.
fn answer(model: &mut AppModel, daemon: &FixtureDaemon, job: &Job, now: Instant) -> Vec<Effect> {
    let request = job.request().unwrap_or_else(|error| panic!("(job {job:?}): {error}"));
    let outcome = daemon.call(&request);
    model.apply(Event::Finished { vault: None, job: job.clone(), outcome }, now)
}

/// A model that polled `daemon` and read its items.
fn database_of(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, _, now) = new_model();
    let effects = beside_quick_unlock(model.apply(poll_once(daemon), now));
    settle_reads(&mut model, daemon, effects, now);
    (model, now)
}

fn select_named(model: &mut AppModel, query: &str) {
    model.set_query(query);
    assert!(
        model.view(Instant::now()).vault.detail.is_some(),
        "(search {query:?}): expected an item selected"
    );
}

#[test]
fn the_detail_names_the_item_by_its_id_and_not_by_its_row() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    let fastmail = model.view(now).vault.detail.map(|detail| detail.id);
    let selected = model.selected_item().map(|item| item.id.clone());
    assert_eq!(
        fastmail, selected,
        "(detail of Fastmail): expected the id of the selected item | received: {fastmail:?}"
    );
    select_named(&mut model, "github");
    let github = model.view(now).vault.detail.map(|detail| detail.id);
    assert!(
        github.is_some() && github != fastmail,
        "(detail of GitHub): expected another id than Fastmail's | received: {github:?} and {fastmail:?}"
    );
}

fn field_index(model: &AppModel, name: &str) -> usize {
    model
        .view(Instant::now())
        .vault
        .detail
        .and_then(|detail| detail.fields.iter().position(|field| field.name == name))
        .unwrap_or_else(|| panic!("(selected item): expected a field {name}"))
}

fn field(model: &AppModel, name: &str, now: Instant) -> FieldView {
    let index = field_index(model, name);
    model
        .view(now)
        .vault
        .detail
        .and_then(|detail| detail.fields.get(index).cloned())
        .unwrap_or_else(|| panic!("field {name}"))
}

fn answered(
    item_id: &str,
    field: &str,
    value: &str,
    seconds: Option<u32>,
) -> Result<Response, DaemonError> {
    Ok(Response::VaultField(VaultFieldValue {
        item: "x".into(),
        item_id: item_id.into(),
        field: field.into(),
        value: SecretText::new(value.into()),
        seconds_remaining: seconds,
    }))
}

fn the_job(effects: &[Effect]) -> Job {
    match effects {
        [Effect::Run(job)] => job.clone(),
        other => panic!("expected one job | received: {other:?}"),
    }
}

/// Asks for `name` of the selected item and answers with `value` after `took`.
fn fetch_field(
    model: &mut AppModel,
    name: &str,
    purpose: FieldPurpose,
    value: &str,
    seconds: Option<u32>,
    took: Duration,
    now: Instant,
) {
    let index = field_index(model, name);
    let job = the_job(&model.field_action(index, purpose, now));
    let Job::GetField { item_id, field, .. } = &job else {
        panic!("expected a field request | received: {job:?}")
    };
    assert_eq!(field, name);
    let outcome = answered(item_id, name, value, seconds);
    model.apply(Event::Finished { vault: None, job, outcome }, now + took);
}

#[test]
fn an_unlocked_vault_lists_its_items_and_selects_the_first() {
    let (mut model, _, now) = new_model();
    let daemon = fixture("vault");
    model.apply(poll_once(&daemon), now);
    assert_eq!(model.view(now).vault.screen, VaultScreen::Loading);
    // A second poll while the items are on their way does not ask again.
    assert!(model.apply(poll_once(&daemon), now).is_empty());

    let items = daemon.call(&Request::VaultItems { search: None, prompt: true });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    let view = model.view(now).vault;
    assert_eq!(view.screen, VaultScreen::Unlocked);
    assert_eq!((view.item_count, view.visible_count, view.selected_position), (43, 43, Some(0)));
    // Favorites first: the first GitHub by id is one.
    assert_eq!(view.detail.map(|detail| detail.name), Some("GitHub".to_owned()));
    assert!(
        model.apply(poll_once(&daemon), now).is_empty(),
        "(later polls): expected no new fetch"
    );
}

#[test]
fn search_filters_locally_and_keeps_the_selection_on_a_visible_item() {
    let (mut model, _, now) = unlocked_model();
    model.set_query("git");
    let view = model.view(now).vault;
    // GitHub twice and GitLab first, then crates.io (its user name), DigitalOcean (digit-al)
    // and the recovery codes note.
    assert_eq!(view.visible_count, 6, "(search git): received {view:?}");
    assert_eq!(view.detail.map(|detail| detail.name), Some("GitHub".to_owned()));
    model.move_selection(1);
    model.move_selection(1);
    assert_eq!(model.selected_position(), Some(2));
    model.move_selection(10);
    assert_eq!(model.selected_position(), Some(5), "(move past the end): expected the last row");
    model.move_selection(-10);
    assert_eq!(model.selected_position(), Some(0));
    model.set_query("nothing like this");
    let view = model.view(now).vault;
    assert_eq!((view.visible_count, view.detail.is_none()), (0, true));
    assert!(
        view.empty_text.starts_with("No item matches “nothing like this”"),
        "{}",
        view.empty_text
    );
    model.select_visible(5);
    assert_eq!(model.selected_position(), None);
}

#[test]
fn a_locked_vault_unlocks_once_at_a_time_and_says_why_it_did_not() {
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&fixture("locked")), now);
    let view = model.view(now).vault;
    assert_eq!((view.screen, view.heading.as_str()), (VaultScreen::Locked, "The vault is locked"));
    assert_eq!(model.unlock(), [Effect::Run(Job::Unlock)]);
    assert!(model.unlock().is_empty(), "(second click while waiting): expected nothing sent");
    assert_eq!(model.view(now).vault.busy_text, "Type the master password in the chaveiro dialog.");

    let denied = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::NotApproved,
        "(vault unlock): expected the master password in the dialog | received: the dialog was denied",
    )));
    let effects =
        model.apply(Event::Finished { vault: None, job: Job::Unlock, outcome: denied }, now);
    assert_eq!(effects, [Effect::PollNow]);
    let view = model.view(now).vault;
    assert_eq!(view.busy, None);
    assert_eq!(
        view.notice,
        Some((
            Tone::Neutral,
            "Did not unlock: the dialog was closed without approving.".to_owned()
        ))
    );
}

/// The poll of a logged-out vault, as a daemon would answer it whose configuration names
/// `configured_email`, or as a daemon older than the vault's settings would.
fn logged_out_poll(configured_email: Option<&str>, reports_settings: bool) -> Event {
    let Event::Polled { mut status, keys, .. } = poll_once(&fixture("logged-out")) else {
        panic!("(logged-out fixture): expected a poll result");
    };
    if let Some(vault) = status.vault.as_mut() {
        vault.configured_email = configured_email.map(str::to_owned);
        if !reports_settings {
            (vault.cli_gate, vault.clipboard_clear_seconds) = (None, None);
        }
    }
    Event::Polled { status, keys, items: None }
}

#[test]
fn a_login_asks_for_the_email_up_front_when_the_configuration_names_none() {
    let (mut model, _, now) = new_model();
    model.apply(logged_out_poll(None, true), now);
    let view = model.view(now).vault;
    assert_eq!(view.screen, VaultScreen::LoggedOut);
    assert!(view.ask_email, "(no configured email): expected the email field at once");
    assert!(model.login("").is_empty(), "(no email typed): expected nothing sent");

    let (mut configured, _, now) = new_model();
    configured.apply(logged_out_poll(Some("ana@example.com"), true), now);
    let view = configured.view(now).vault;
    assert!(!view.ask_email);
    assert_eq!(view.account, "ana@example.com", "(login screen): expected the account it uses");
    assert_eq!(configured.login(""), [Effect::Run(Job::Login { email: None })]);
}

#[test]
fn an_older_daemon_asks_for_the_email_only_after_a_login_without_one() {
    let (mut model, _, now) = new_model();
    model.apply(logged_out_poll(None, false), now);
    assert_eq!(model.view(now).vault.screen, VaultScreen::LoggedOut);
    assert!(!model.view(now).vault.ask_email);
    assert_eq!(model.login("  "), [Effect::Run(Job::Login { email: None })]);
    let no_email = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::Malformed,
        "(vault login): expected the account's email, in the request or as `email` in [vault] | received: neither",
    )));
    model.apply(
        Event::Finished { vault: None, job: Job::Login { email: None }, outcome: no_email },
        now,
    );
    let view = model.view(now).vault;
    assert!(view.ask_email);
    assert_eq!(view.notice.map(|notice| notice.0), Some(Tone::Caution));
    assert!(
        model.login("").is_empty(),
        "(empty email after the daemon asked for one): expected nothing sent"
    );
    assert_eq!(
        model.login(" ana@example.com "),
        [Effect::Run(Job::Login { email: Some("ana@example.com".into()) })]
    );
}

#[test]
fn a_revealed_secret_hides_after_a_while_on_focus_loss_and_on_another_selection() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    let masked = field(&model, "password", now);
    assert_eq!((masked.shown, masked.value.as_str()), (false, "••••••••••"));

    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::from_secs(2),
        now,
    );
    let shown = field(&model, "password", now);
    assert_eq!((shown.shown, shown.value.as_str()), (true, "fastmail-quiet-lake"));
    assert_eq!(model.next_deadline(now), Some(now + Duration::from_secs(2) + REVEAL_FOR));

    model.tick(now + Duration::from_secs(2) + REVEAL_FOR);
    assert!(
        !field(&model, "password", now).shown,
        "(after REVEAL_FOR): expected the password hidden"
    );

    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    model.focus_changed(false, Instant::now());
    assert!(!field(&model, "password", now).shown, "(focus lost): expected the password hidden");

    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    model.set_query("proton");
    select_named(&mut model, "fastmail");
    assert!(
        !field(&model, "password", now).shown,
        "(selected away and back): expected the password hidden"
    );

    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    let index = field_index(&model, "password");
    assert!(
        model.field_action(index, FieldPurpose::Reveal, now).is_empty(),
        "(reveal on a shown field): expected it to hide, no request"
    );
    assert!(!field(&model, "password", now).shown);
}

#[test]
fn a_copied_secret_is_marked_sensitive_counted_down_and_cleared() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    assert_eq!(clipboard.text().as_deref(), Some("fastmail-quiet-lake"));
    assert!(clipboard.sensitive());
    assert!(!field(&model, "password", now).shown, "(copy): expected the value copied, not shown");
    assert_eq!(
        model.view(now).toast,
        (Tone::Neutral, "Copied password · clears in 30 s".to_owned())
    );
    assert_eq!(
        model.view(now + Duration::from_millis(3_200)).toast.1,
        "Copied password · clears in 27 s"
    );
    assert_eq!(
        model.next_deadline(now),
        Some(now + Duration::from_secs(1)),
        "(countdown on screen): expected a tick each second"
    );
    assert!(model.clipboard_pending());

    model.tick(now + CLEAR_AFTER);
    assert_eq!(clipboard.text(), None);
    assert_eq!(model.view(now + CLEAR_AFTER).toast.1, "Clipboard cleared");
    model.tick(now + CLEAR_AFTER + PASSING_FOR);
    assert_eq!(model.view(now + CLEAR_AFTER + PASSING_FOR).toast.1, "");
    assert_eq!(
        model.next_deadline(now + CLEAR_AFTER + PASSING_FOR),
        None,
        "(nothing pending): expected no timer"
    );
}

#[test]
fn a_clear_that_cannot_be_confirmed_is_told_to_the_user() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    clipboard.0.borrow_mut().unreadable_reads = u32::MAX;

    model.tick(now + CLEAR_AFTER);
    assert_eq!(clipboard.text(), None, "(clipboard): expected it cleared although unreadable");
    let (tone, words) = model.view(now + CLEAR_AFTER).toast;
    assert_eq!(tone, Tone::Danger);
    assert!(
        words.starts_with("Cleared the clipboard but could not confirm it"),
        "(toast): expected the unconfirmed clear | received: {words:?}"
    );
}

#[test]
fn values_from_the_list_are_copied_without_asking_the_daemon_and_not_cleared() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    assert!(model.copy_field_named("username", now).is_empty());
    assert_eq!(clipboard.text().as_deref(), Some("ana@fastmail.example"));
    assert!(!clipboard.sensitive());
    assert!(!model.clipboard_pending());
    assert_eq!(model.view(now).toast.1, "Copied user name");
    assert!(
        model.copy_field_named("card-number", now).is_empty(),
        "(a login): expected no card number to copy"
    );
}

#[test]
fn copying_a_shown_value_asks_the_daemon_nothing_more() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    assert!(model.copy_field_named("password", now).is_empty());
    assert_eq!(clipboard.text().as_deref(), Some("fastmail-quiet-lake"));
    assert!(
        field(&model, "password", now).shown,
        "(copy of a shown value): expected it to stay shown"
    );
}

/// An unlocked model over the standard vault, with `adjust` applied to its scenario.
fn unlocked_model_with(adjust: impl FnOnce(&mut Scenario)) -> (AppModel, Instant) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = FixtureDaemon::with_scenario(&directory, adjust)
        .unwrap_or_else(|message| panic!("{message}"));
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&daemon), now);
    let items = daemon.call(&Request::VaultItems { search: None, prompt: false });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    (model, now)
}

/// Shows Fastmail's code, then lets it run out: the refresh the window asks for, if any.
fn refresh_after_expiry(model: &mut AppModel, now: Instant) -> Vec<Effect> {
    select_named(model, "fastmail");
    fetch_field(model, "totp", FieldPurpose::Reveal, "492039", Some(17), Duration::ZERO, now);
    model.tick(now + Duration::from_secs(17))
}

#[test]
fn a_code_refreshes_by_itself_without_a_prompt_when_the_gate_lets_it() {
    let (mut model, now) = unlocked_model_with(|scenario| scenario.gate = Some("none".into()));
    select_named(&mut model, "fastmail");
    fetch_field(&mut model, "totp", FieldPurpose::Reveal, "492039", Some(17), Duration::ZERO, now);
    let code = field(&model, "totp", now);
    assert_eq!((code.value.as_str(), code.countdown), ("492 039", Some(17)));
    assert_eq!(field(&model, "totp", now + Duration::from_millis(4_500)).countdown, Some(13));

    let expiry = now + Duration::from_secs(17);
    let job = the_job(&model.tick(expiry));
    let Job::GetField { item_id, field: name, purpose, prompt } = &job else {
        panic!("(expired code): expected a field request | received: {job:?}")
    };
    assert_eq!(
        (name.as_str(), *purpose, *prompt),
        ("totp", FieldPurpose::Reveal, false),
        "(refresh): expected the code without a prompt"
    );
    let outcome = answered(item_id, "totp", "771204", Some(30));
    model.apply(Event::Finished { vault: None, job: job.clone(), outcome }, expiry);
    assert_eq!(field(&model, "totp", expiry).value, "771 204");
}

#[test]
fn a_code_refreshes_in_the_daemons_window_under_confirm_and_nowhere_else() {
    let (mut window, now) = unlocked_model_with(|_| {});
    window.apply(Event::Watching { window: true }, now);
    assert_eq!(refresh_after_expiry(&mut window, now).len(), 1, "(daemon's window)");

    let (mut ordinary, now) = unlocked_model_with(|_| {});
    ordinary.apply(Event::Watching { window: false }, now);
    assert!(refresh_after_expiry(&mut ordinary, now).is_empty(), "(ordinary client)");
    assert!(!field(&ordinary, "totp", now + Duration::from_secs(17)).shown);

    let (mut master, now) = unlocked_model_with(|scenario| scenario.gate = Some("master".into()));
    master.apply(Event::Watching { window: true }, now);
    assert!(refresh_after_expiry(&mut master, now).is_empty(), "(master gate)");

    // An older daemon may not know `prompt`: its codes are fetched only when asked.
    let (mut old, now) = unlocked_model_with(|scenario| scenario.without_events = true);
    assert!(refresh_after_expiry(&mut old, now).is_empty(), "(daemon without settings)");
}

#[test]
fn a_refresh_the_daemon_would_have_asked_for_ends_quietly() {
    let (mut model, now) = unlocked_model_with(|scenario| scenario.gate = Some("none".into()));
    let expiry = now + Duration::from_secs(17);
    let job = the_job(&refresh_after_expiry(&mut model, now));
    let not_asked = Err(DaemonError::Refused(
        ControlError::new(
            ErrorCode::NotApproved,
            "(vault get): expected no dialog | received: one needed",
        )
        .with_reason("not-asked"),
    ));
    model.apply(Event::Finished { vault: None, job, outcome: not_asked }, expiry);
    let code = field(&model, "totp", expiry);
    assert!(
        !code.shown && !code.waiting && code.note.is_empty(),
        "(refused refresh): expected the code hidden without a note | received: {code:?}"
    );
    assert!(model.tick(expiry + Duration::from_secs(30)).is_empty(), "expected no further refresh");
}

#[test]
fn a_field_says_it_waits_for_the_dialog_only_after_a_moment() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    let index = field_index(&model, "password");
    assert_eq!(model.field_action(index, FieldPurpose::Reveal, now).len(), 1);
    assert!(
        model.field_action(field_index(&model, "notes"), FieldPurpose::Reveal, now).is_empty(),
        "(second field while one waits): expected nothing sent"
    );
    let early = field(&model, "password", now + Duration::from_millis(100));
    assert!(early.waiting && early.note.is_empty(), "received: {early:?}");
    assert_eq!(model.next_deadline(now), Some(now + WAITING_NOTE_AFTER));
    let later = field(&model, "password", now + Duration::from_secs(1));
    assert_eq!(later.note, "Waiting for approval in the chaveiro dialog…");
}

#[test]
fn a_slow_field_says_what_it_waits_for_as_the_gate_and_the_window_decide() {
    let note = |gate: &str, window: bool| {
        let (mut model, now) = unlocked_model_with(|scenario| scenario.gate = Some(gate.into()));
        model.apply(Event::Watching { window }, now);
        select_named(&mut model, "fastmail");
        let index = field_index(&model, "password");
        assert_eq!(model.field_action(index, FieldPurpose::Reveal, now).len(), 1);
        field(&model, "password", now + Duration::from_secs(1)).note.clone()
    };
    assert_eq!(note("confirm", false), "Waiting for approval in the chaveiro dialog…");
    // The daemon's own window gets no dialog under `confirm`: it says none.
    assert_eq!(note("confirm", true), "Loading…");
    assert_eq!(note("none", false), "Loading…");
    assert_eq!(note("master", true), "Type the master password in the chaveiro dialog…");
}

#[test]
fn refused_and_absent_fields_say_so_on_their_row() {
    let (mut model, _, now) = unlocked_model();
    // Emptied since the list came: the daemon refuses with the reason.
    select_named(&mut model, "fastmail");
    let index = field_index(&model, "password");
    let job = the_job(&model.field_action(index, FieldPurpose::Reveal, now));
    let absent = Err(DaemonError::Refused(
        ControlError::new(
            ErrorCode::Failed,
            "(vault item \"Fastmail\"): expected a value in password | received: nothing",
        )
        .with_reason("field-absent"),
    ));
    model.apply(Event::Finished { vault: None, job, outcome: absent }, now);
    assert_eq!(field(&model, "password", now).note, "Not set on this item.");

    select_named(&mut model, "home router");

    let index = field_index(&model, "password");
    let job = the_job(&model.field_action(index, FieldPurpose::Copy, now));
    let denied = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::NotApproved,
        "(vault get): expected an approval in the dialog | received: no answer in time",
    )));
    model.apply(Event::Finished { vault: None, job, outcome: denied }, now);
    let password = field(&model, "password", now);
    assert_eq!(
        (password.note.as_str(), password.note_tone),
        ("Did not show it: the dialog timed out.", Tone::Neutral)
    );
}

#[test]
fn a_field_the_list_says_is_empty_offers_nothing_and_asks_nothing() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "home router");
    let code = field(&model, "totp", now);
    assert_eq!(
        (code.value.as_str(), code.can_reveal, code.can_copy, code.shortcut.as_str()),
        ("Not set", false, false, ""),
        "(Home router one-time code): expected an empty row without buttons"
    );
    let index = field_index(&model, "totp");
    assert!(model.field_action(index, FieldPurpose::Reveal, now).is_empty());
    assert!(model.copy_field_named("totp", now).is_empty(), "(Ctrl+T): expected no request");
    assert_eq!(model.view(now).toast, (Tone::Neutral, "No one-time code on this item".to_owned()));
    let password = field(&model, "password", now);
    assert!(password.can_reveal && password.can_copy, "(password): expected its buttons");

    // From a daemon that does not list filled fields, every field keeps its buttons.
    let mut items = match fixture("vault").call(&Request::VaultItems { search: None, prompt: true })
    {
        Ok(Response::VaultItems { items }) => items,
        other => panic!("expected items | received: {other:?}"),
    };
    for item in &mut items {
        item.filled_fields = None;
    }
    model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchItems,
            outcome: Ok(Response::VaultItems { items }),
        },
        now,
    );
    select_named(&mut model, "home router");
    assert!(field(&model, "totp", now).can_copy, "(old daemon): expected the code's buttons");
}

#[test]
fn a_copied_secret_stays_as_long_as_the_configuration_says() {
    let (mut model, clipboard, now) = new_model();
    let daemon = FixtureDaemon::with_scenario(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault"),
        |scenario| scenario.clipboard_clear_seconds = Some(5),
    )
    .unwrap_or_else(|message| panic!("{message}"));
    model.apply(poll_once(&daemon), now);
    let items = daemon.call(&Request::VaultItems { search: None, prompt: true });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    select_named(&mut model, "fastmail");
    fetch_field(&mut model, "password", FieldPurpose::Copy, "secret", None, Duration::ZERO, now);
    assert_eq!(clipboard.text().as_deref(), Some("secret"));
    model.tick(now + Duration::from_secs(4));
    assert_eq!(clipboard.text().as_deref(), Some("secret"), "(after 4 s of 5): expected it kept");
    model.tick(now + Duration::from_secs(5));
    assert_eq!(clipboard.text(), None, "(after 5 s of 5): expected it cleared");
}

#[test]
fn a_listed_item_is_named_and_one_that_left_the_list_is_the_item() {
    let (mut model, _, _) = unlocked_model();
    select_named(&mut model, "fastmail");
    let item = model.selected_item().expect("(fastmail): expected it selected");
    let (id, name) = (item.id.clone(), item.name.clone());
    assert_eq!(model.listed_name(&id), name);
    assert_eq!(model.listed_name("gone"), "the item");
}

#[test]
fn an_answer_of_the_wrong_shape_is_a_danger_notice_that_stays() {
    let expected = Notice {
        tone: Tone::Danger,
        text: "The agent answered with something else.".to_owned(),
        until: None,
    };
    let notice = answered_otherwise_notice();
    assert_eq!(notice, expected, "(wrong shape): expected {expected:?} | received: {notice:?}");
}

#[test]
fn a_vault_that_locks_takes_every_item_and_secret_with_it() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    assert_eq!(model.lock(), [Effect::Run(Job::Lock)]);
    assert!(!field(&model, "password", now).shown, "(lock asked): expected secrets hidden at once");

    let locked = fixture("locked");
    model.apply(poll_once(&locked), now);
    let view = model.view(now).vault;
    assert_eq!(
        (view.screen, view.item_count, view.detail.is_none()),
        (VaultScreen::Locked, 0, true)
    );
    assert_eq!(model.catalog_generation(), 0);
}

#[test]
fn the_same_items_again_keep_the_listing_the_window_built_its_rows_from() {
    let (mut model, _, now) = unlocked_model();
    let listed = model.listing_generation();
    let again = |model: &mut AppModel, outcome: Result<Response, DaemonError>| {
        model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome }, now);
        model.listing_generation()
    };
    let same = again(&mut model, fixture_items());
    assert_eq!(same, listed, "(same items fetched again): expected the listing kept");

    let Ok(Response::VaultItems { mut items }) = fixture_items() else {
        panic!("(fixture items): expected the list");
    };
    items.pop();
    let fewer = again(&mut model, Ok(Response::VaultItems { items }));
    assert_ne!(fewer, listed, "(one item fewer): expected a new listing");

    model.apply(poll_once(&fixture("locked")), now);
    model.apply(poll_once(&fixture("vault")), now);
    let unlocked_again = again(&mut model, fixture_items());
    assert!(
        unlocked_again != fewer && unlocked_again != listed,
        "(locked and unlocked): expected a listing of its own | received: {unlocked_again:?} \
         after {listed:?} and {fewer:?}"
    );
}

#[test]
fn an_empty_list_fetched_counts_as_fetched() {
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&fixture("vault")), now);
    let outcome = Ok(Response::VaultItems { items: Vec::new() });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome }, now);
    assert_eq!(model.catalog_generation(), 1, "(empty vault listed): expected it counted");
}

/// The view's `search` is what the search box has to show. The box is built anew with the
/// vault section and with each unlock, so the text it starts from has to be the one that
/// really filters the list (issue 69). A lock, a log out and an agent that is gone clear it.
#[test]
fn the_view_gives_the_search_that_filters_the_list_across_a_section_switch_and_a_lock_clears_it() {
    let (mut model, _, now) = unlocked_model();
    model.set_query("git");
    model.select_visible(1);
    let filtered = model.view(now).vault;
    assert_eq!(filtered.search, "git", "(typed search): expected the view to carry it");
    assert!(
        filtered.visible_count < filtered.item_count,
        "(search \"git\"): expected a narrowed list | received: {} of {}",
        filtered.visible_count,
        filtered.item_count
    );
    let selected = selected_name(&model, now);

    model.select_section(Section::SshKeys);
    model.select_section(Section::Vault);
    let back = model.view(now).vault;
    assert_eq!(
        (back.search.as_str(), back.visible_count, selected_name(&model, now)),
        ("git", filtered.visible_count, selected),
        "(section switch): expected the same search, list and selection"
    );

    // A lock starts clean: what was searched for is a trace of the vault, so it goes with
    // the items, and the list is whole when they come back.
    model.apply(poll_once(&fixture("locked")), now);
    assert_eq!(model.view(now).vault.search, "", "(locked): expected the search cleared");
    let daemon = fixture("vault");
    let effects = model.apply(poll_once(&daemon), now);
    assert_eq!(effects, [Effect::Run(Job::FetchItems)]);
    let items = daemon.call(&Request::VaultItems { search: None, prompt: false });
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: items }, now);
    let relocked = model.view(now).vault;
    assert_eq!(
        (relocked.search.as_str(), relocked.visible_count, relocked.item_count),
        ("", relocked.item_count, filtered.item_count),
        "(unlocked again): expected an empty search and the whole list"
    );
}

#[test]
fn a_log_out_or_an_absent_agent_clears_the_search_too() {
    for (state, fixture_name) in [("logged out", "logged-out"), ("agent gone", "absent")] {
        let (mut model, _, now) = unlocked_model();
        model.set_query("git");
        model.apply(poll_once(&fixture(fixture_name)), now);
        assert_eq!(
            model.view(now).vault.search,
            "",
            "(search \"git\", then {state}): expected the search cleared"
        );
    }
}

#[test]
fn an_absent_agent_shows_how_to_start_it_and_forgets_the_vault() {
    let (mut model, _, now) = unlocked_model();
    model.apply(poll_once(&fixture("absent")), now);
    let view = model.view(now);
    let ConnectionView::Down { title, detail, note } = &view.connection else {
        panic!("expected down | received: {:?}", view.connection)
    };
    assert_eq!(title, "The agent is not running");
    assert_eq!(note, "Checking again every few seconds");
    assert!(detail.contains("chaveiro autostart enable"), "{detail}");
    assert_eq!(view.footer.agent, FooterLine::of(Tone::Caution, "Agent not running"));
    assert_eq!(view.vault.screen, VaultScreen::AgentDown);
    assert!(model.keys().is_empty());
    assert!(
        model.unlock().is_empty() && model.sync().is_empty(),
        "(agent down): expected no action sent"
    );
}

#[test]
fn a_sync_fetches_the_items_again_or_says_why_it_failed() {
    let (mut model, _, now) = unlocked_model();
    assert_eq!(model.sync(), [Effect::Run(Job::Sync)]);
    assert_eq!(model.view(now).vault.busy, Some(VaultAction::Sync));
    let vault = fixture("vault").call(&Request::VaultStatus);
    let effects = model.apply(Event::Finished { vault: None, job: Job::Sync, outcome: vault }, now);
    assert_eq!(effects, [Effect::Run(Job::FetchItems), Effect::PollNow]);
    assert_eq!(model.view(now).vault.notice, Some((Tone::Good, "Synced.".to_owned())));

    assert_eq!(model.sync(), [Effect::Run(Job::Sync)]);
    let failed = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::Failed,
        "(server connection): expected an answer in time | received: a timeout",
    )));
    model.apply(Event::Finished { vault: None, job: Job::Sync, outcome: failed }, now);
    assert_eq!(
        model.view(now).vault.notice,
        Some((
            Tone::Danger,
            "Could not sync: (server connection): expected an answer in time | received: a timeout"
                .to_owned()
        ))
    );
}

#[test]
fn a_sync_the_daemon_did_by_itself_brings_the_items_again() {
    let (mut model, _, now) = unlocked_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&fixture("vault")) else {
        panic!("expected a poll")
    };
    if let Some(vault) = &mut status.vault {
        vault.synced_seconds_ago = Some(3);
    }
    assert_eq!(
        model.apply(Event::Polled { status, keys, items: None }, now),
        [Effect::Run(Job::FetchItems)]
    );
}

/// The first poll of the `vault` fixture, with the items it would carry unless `items` says
/// otherwise.
fn first_poll_carrying(items: Option<Result<Response, DaemonError>>) -> Event {
    let daemon = fixture("vault");
    let Event::Polled { status, keys, .. } = poll_once(&daemon) else { panic!("expected a poll") };
    Event::Polled { status, keys, items }
}

fn fixture_items() -> Result<Response, DaemonError> {
    fixture("vault").call(&Request::VaultItems { search: None, prompt: false })
}

#[test]
fn the_items_a_poll_carries_are_the_first_list_and_ask_for_no_fetch() {
    let (mut model, _, now) = new_model();
    let effects = beside_quick_unlock(model.apply(first_poll_carrying(Some(fixture_items())), now));
    assert_eq!(
        effects,
        [],
        "(first poll carrying the items): expected no fetch to ask for | received: {effects:?}"
    );
    let view = model.view(now);
    assert_eq!(
        (view.vault.screen, view.vault.item_count),
        (VaultScreen::Unlocked, 43),
        "(first poll carrying the items): expected the list shown"
    );
    // The next poll, which carries none, asks for nothing either: the list is there.
    let effects = model.apply(poll_once(&fixture("vault")), now);
    assert_eq!(effects, [], "(next poll): expected no fetch | received: {effects:?}");
}

#[test]
fn a_poll_that_carries_no_items_still_asks_for_them() {
    // What an older poll, or a daemon whose items could not be read at that moment, gives.
    let (mut model, _, now) = new_model();
    let effects = beside_quick_unlock(model.apply(first_poll_carrying(None), now));
    assert_eq!(effects, [Effect::Run(Job::FetchItems)]);
}

#[test]
fn items_a_poll_carries_do_not_replace_a_fetch_the_events_asked_for() {
    let (mut model, _, now) = new_model();
    // The daemon said the vault was unlocked or replaced before this poll was read.
    model.apply(
        Event::Changed(DaemonEvent::Vault { change: VaultChange::Unlocked, vault: None }),
        now,
    );
    let effects = beside_quick_unlock(model.apply(first_poll_carrying(Some(fixture_items())), now));
    assert_eq!(
        effects,
        [Effect::Run(Job::FetchItems)],
        "(items stale since the poll's read): expected a fetch of their own | received: {effects:?}"
    );
}

#[test]
fn items_a_poll_could_not_read_show_why_and_are_asked_for_again_at_the_next_poll() {
    let (mut model, _, now) = new_model();
    let refused = Err(DaemonError::Failed("(items): the agent went away".to_owned()));
    let effects = beside_quick_unlock(model.apply(first_poll_carrying(Some(refused)), now));
    assert_eq!(effects, [], "(failed prefetch): expected the reason shown, no fetch yet");
    assert!(
        model.view(now).vault.empty_text.contains("list the items"),
        "(failed prefetch): expected the reason to name what failed | received: {:?}",
        model.view(now).vault.empty_text
    );
    let effects = model.apply(poll_once(&fixture("vault")), now);
    assert_eq!(effects, [Effect::Run(Job::FetchItems)], "(poll after the failure)");
}

#[test]
fn items_that_could_not_be_read_again_say_why_and_are_asked_for_at_the_next_poll() {
    let (mut model, _, now) = unlocked_model();
    let daemon = fixture("vault");
    model.apply(
        Event::Changed(DaemonEvent::Vault { change: VaultChange::Replaced, vault: None }),
        now,
    );
    assert_eq!(model.apply(poll_once(&daemon), now), [Effect::Run(Job::FetchItems)]);

    let lost = Err(DaemonError::Failed("(items): the agent went away".to_owned()));
    let failed = Event::Finished { vault: None, job: Job::FetchItems, outcome: lost };
    let effects = model.apply(failed, now);

    assert_eq!(effects, [], "(failed read): expected the retry left to the poll");
    let view = model.view(now).vault;
    assert_eq!(view.visible_count, 43, "(failed read): expected the old list kept");
    let notice = view.notice.map(|(_, words)| words).unwrap_or_default();
    assert!(
        notice.contains("list the items"),
        "(failed read beside the old list): expected a notice of it | received: {notice:?}"
    );

    let effects = model.apply(poll_once(&daemon), now);
    assert_eq!(effects, [Effect::Run(Job::FetchItems)], "(poll after the failure)");
    answer(&mut model, &daemon, &Job::FetchItems, now);
    let notice = model.view(now).vault.notice;
    assert_eq!(notice, None, "(read again): expected the notice gone");
}

/// Polls `daemon`, its vault reported in `state`.
fn poll_in_state(daemon: &FixtureDaemon, state: VaultState) -> Event {
    let mut event = poll_once(daemon);
    if let Event::Polled { status, .. } = &mut event
        && let Some(vault) = &mut status.vault
    {
        vault.state = state;
    }
    event
}

#[test]
fn a_read_that_fails_after_a_lock_is_not_shown_at_the_next_unlock() {
    let (mut model, _, now) = new_model();
    let daemon = fixture("vault");
    model.apply(poll_once(&daemon), now);
    model.apply(poll_in_state(&daemon, VaultState::Locked), now);
    let locked = Err(DaemonError::Refused(ControlError::new(ErrorCode::NotAllowed, "locked")));
    model.apply(Event::Finished { vault: None, job: Job::FetchItems, outcome: locked }, now);

    model.apply(poll_once(&daemon), now);

    let screen = model.view(now).vault.screen;
    assert_eq!(screen, VaultScreen::Loading, "(unlocked again): expected the items being read");
}

/// A login the daemon wants because it could not read its tokens from the keyring is not
/// the server's doing: the footer says so, and keeps the old words for a daemon that
/// does not know of the keyring.
#[test]
fn the_footer_blames_the_keyring_and_not_the_server_when_the_daemon_says_so() {
    let footer_with = |keyring_problem: Option<&str>| {
        let (mut model, _, now) = new_model();
        let Event::Polled { mut status, keys, .. } = poll_once(&fixture("vault")) else {
            panic!("expected a poll")
        };
        if let Some(vault) = &mut status.vault {
            vault.login_required = true;
            vault.keyring_problem = keyring_problem.map(str::to_owned);
        }
        model.apply(Event::Polled { status, keys, items: None }, now);
        model.view(now).footer.problems
    };

    let keyring = footer_with(Some("(secret service collection \"Login\"): locked"));
    let (subject, words) = keyring.first().cloned().unwrap_or_default();
    assert!(
        subject == "vault"
            && words.starts_with("The keyring was not in use when the agent started")
            && !words.contains("server"),
        "(footer with a keyring problem): expected the keyring named, not the server | \
         received: {keyring:?}"
    );
    let server = footer_with(None);
    assert_eq!(
        server.first(),
        Some(&(
            "vault".to_owned(),
            "The server wants a new login before it syncs again.".to_owned()
        )),
        "(footer without a keyring problem): expected the old words"
    );
}

#[test]
fn the_footer_lists_what_the_daemon_reports_as_not_working() {
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&fixture("sync-problem")), now);
    let footer = model.view(now).footer;
    // The state and what qualifies it are apart, so a narrow sidebar can put the second
    // under the first and cut neither.
    assert_eq!(
        footer.vault,
        FooterLine {
            tone: Tone::Caution,
            text: "Vault unlocked".to_owned(),
            detail: "sync failed".to_owned()
        }
    );
    let subjects: Vec<&str> = footer.problems.iter().map(|(subject, _)| subject.as_str()).collect();
    assert_eq!(subjects, ["sync", "old"]);

    let (mut model, _, now) = new_model();
    model.apply(poll_once(&fixture("no-vault")), now);
    let view = model.view(now);
    assert_eq!(view.vault.screen, VaultScreen::NoVault);
    assert!(
        view.vault.explanation.contains("/home/ana/.config/chaveiro/config.toml"),
        "{}",
        view.vault.explanation
    );
    assert_eq!(view.footer.vault.text, "No vault configured");
    assert_eq!(view.footer.problems.first().map(|(subject, _)| subject.as_str()), Some("dialog"));
    assert!(view.keys.rows.is_empty());
}

#[test]
fn the_footer_lists_each_vault_warning_as_a_sentence() {
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&fixture("vault")) else {
        panic!("expected a poll")
    };
    if let Some(vault) = &mut status.vault {
        vault.warnings = vec![
            chaveiro_proto::VaultWarning::KdfBelowRecommended { iterations: 5000 },
            chaveiro_proto::VaultWarning::KdfChanged,
        ];
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    let footer = model.view(now).footer;
    let kdf: Vec<&str> = footer
        .problems
        .iter()
        .filter(|(subject, _)| subject == "kdf")
        .map(|(_, text)| text.as_str())
        .collect();
    assert_eq!(
        kdf,
        [
            "The master password is stretched with PBKDF2 at 5000 iterations, fewer than \
             recommended; raise them in the web vault's security settings.",
            "The server's key derivation settings changed, and this device now uses them.",
        ]
    );
}

#[test]
fn a_sentence_starts_with_a_capital_and_ends_with_a_full_stop() {
    assert_eq!(sentence(&"the vault is locked"), "The vault is locked.");
    assert_eq!(sentence(&""), "");
}

#[test]
fn keys_are_listed_with_their_policy_and_lock_one_by_one_or_all() {
    let (mut model, clipboard, now) = unlocked_model();
    let keys = model.view(now).keys;
    assert_eq!(keys.rows.len(), 7);
    let infra = keys.rows.first().cloned().unwrap_or_else(|| panic!("expected a key"));
    assert_eq!(
        (infra.name.as_str(), infra.state.as_str(), infra.unlocked),
        ("infra", "Unlocked · 7h 59m left", true)
    );
    assert!(keys.any_unlocked);

    assert_eq!(
        model.lock_keys(Some(0)),
        [Effect::Run(Job::LockKeys { key: Some("infra".into()) })]
    );
    assert!(model.lock_keys(Some(99)).is_empty());
    assert_eq!(model.lock_keys(None), [Effect::Run(Job::LockKeys { key: None })]);
    let job = Job::LockKeys { key: None };
    model.apply(
        Event::Finished { vault: None, job, outcome: Ok(Response::SshLocked { locked: 2 }) },
        now,
    );
    assert_eq!(model.view(now).keys.notice, Some((Tone::Good, "Locked 2 keys.".to_owned())));

    model.copy_key(0, true, now);
    assert_eq!(
        clipboard.text().as_deref(),
        Some("SHA256:ZanicJayWZmrKTySGA+rZVt8YOuq4TJc4IYi2SW99sc")
    );
    model.copy_key(0, false, now);
    assert!(clipboard.text().is_some_and(|text| text.starts_with("ssh-ed25519 ")));
    assert!(
        !clipboard.sensitive(),
        "(public key): expected no history exclusion for a public value"
    );
}

#[test]
fn closing_the_window_takes_a_copied_secret_with_it() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    assert!(!model.clear_clipboard_now(), "(nothing copied): expected nothing to clear");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    assert!(model.clear_clipboard_now());
    assert_eq!(clipboard.text(), None);
}

#[test]
fn a_copy_that_fails_says_why() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    clipboard.0.borrow_mut().fail_next =
        Some("(clipboard): expected it to open | received: no display".into());
    model.copy_field_named("username", now);
    assert_eq!(
        model.view(now).toast,
        (
            Tone::Danger,
            "Could not copy: (clipboard): expected it to open | received: no display".to_owned()
        )
    );
}

#[test]
fn the_poll_cadence_follows_the_keyboard_focus() {
    let (mut model, _, _) = new_model();
    assert_eq!(model.poll_cadence(), Some(POLL_FOCUSED));
    assert!(model.focus_changed(false, Instant::now()).is_empty());
    assert_eq!(model.poll_cadence(), Some(POLL_UNFOCUSED));
    assert_eq!(model.focus_changed(true, Instant::now()), [Effect::PollNow]);
    assert_eq!(model.select_section(Section::SshKeys), [Effect::PollNow]);
    assert_eq!(model.section(), Section::SshKeys);
}

#[test]
fn with_events_the_window_polls_only_when_told_and_falls_back_without_them() {
    let (mut model, _, now) = new_model();
    assert_eq!(model.apply(Event::Watching { window: false }, now), [Effect::PollNow]);
    assert_eq!(model.poll_cadence(), Some(POLL_WATCHING_FOCUSED));
    model.focus_changed(false, Instant::now());
    assert_eq!(model.poll_cadence(), None, "(unfocused, watching): expected no timed poll");
    assert_eq!(model.apply(Event::Changed(DaemonEvent::SshKeys), now), [Effect::PollNow]);
    assert_eq!(model.apply(Event::WatchEnded, now), [Effect::PollNow]);
    assert_eq!(model.poll_cadence(), Some(POLL_UNFOCUSED));
    assert!(model.apply(Event::WatchUnsupported, now).is_empty());
    assert_eq!(model.poll_cadence(), Some(POLL_UNFOCUSED));
}

#[test]
fn an_event_that_replaces_the_vault_fetches_the_items_again() {
    let (mut model, _, now) = unlocked_model();
    let daemon = fixture("vault");
    model.apply(Event::Watching { window: false }, now);
    assert!(
        model.apply(poll_once(&daemon), now).is_empty(),
        "(poll without a change): expected no fetch"
    );
    let replaced =
        Event::Changed(DaemonEvent::Vault { change: VaultChange::Replaced, vault: None });
    assert_eq!(model.apply(replaced, now), [Effect::PollNow]);
    assert_eq!(model.apply(poll_once(&daemon), now), [Effect::Run(Job::FetchItems)]);
    let locked = Event::Changed(DaemonEvent::Vault { change: VaultChange::Locked, vault: None });
    assert_eq!(model.apply(locked, now), [Effect::PollNow]);
    assert!(
        model.apply(poll_once(&daemon), now).is_empty(),
        "(lock event, fetch in flight): expected no second fetch"
    );
}

#[test]
fn favorites_lead_the_list_and_a_folder_choice_narrows_it() {
    let (mut model, _, now) = unlocked_model();
    let view = model.view(now).vault;
    assert_eq!(
        view.folder_choices,
        ["All items", "Finance", "Home", "Personal", "Work", "No folder", "Trash"],
        "(standard fixture): expected its folders sorted, between all and none, then the trash"
    );
    assert_eq!(view.folder_choice, 0);
    let first = model.visible().first().and_then(|index| model.catalog().get(*index));
    assert!(first.is_some_and(|item| item.favorite), "(listing): expected a favorite first");

    model.choose_folder(4);
    let view = model.view(now).vault;
    assert_eq!(view.folder_choice, 4);
    assert!(view.visible_count < view.item_count);
    let all_work = model
        .visible()
        .iter()
        .filter_map(|index| model.catalog().get(*index))
        .all(|item| item.folder.as_deref() == Some("Work"));
    assert!(all_work, "(folder Work): expected only its items");
    model.set_query("zzz");
    assert_eq!(
        model.view(now).vault.empty_text,
        "No item in Work matches “zzz”. Search looks at names, user names and websites."
    );

    // Out of range: nothing changes.
    model.choose_folder(99);
    assert_eq!(model.view(now).vault.folder_choice, 4);
}

#[test]
fn a_locked_key_unlocks_through_the_dialog_and_shows_its_time_left() {
    let (mut model, _, now) = unlocked_model();
    let locked = model
        .keys()
        .iter()
        .position(|key| key.name == "backup")
        .unwrap_or_else(|| panic!("(standard fixture): expected the key backup"));
    let name = model.keys().get(locked).map(|key| key.name.clone()).unwrap_or_default();
    assert_eq!(model.unlock_key(locked), [Effect::Run(Job::UnlockKey { key: name.clone() })]);
    let keys = model.view(now).keys;
    assert!(keys.any_unlocking);
    assert!(keys.rows.get(locked).is_some_and(|row| row.unlocking));
    assert_eq!(
        keys.notice,
        Some((Tone::Neutral, format!("Answer the chaveiro dialog to unlock {name}.")))
    );
    assert!(model.unlock_key(locked).is_empty(), "(second unlock while one waits): expected none");

    let unlocked = Ok(Response::SshUnlocked {
        key: name.clone(),
        already: false,
        remaining_seconds: Some(28_740),
    });
    let effects = model.apply(
        Event::Finished {
            vault: None,
            job: Job::UnlockKey { key: name.clone() },
            outcome: unlocked,
        },
        now,
    );
    assert_eq!(effects, [Effect::PollNow]);
    let keys = model.view(now).keys;
    let row = keys.rows.get(locked).cloned().unwrap_or_else(|| panic!("key row {locked}"));
    assert_eq!(
        (row.unlocked, row.unlocking, row.state.as_str()),
        (true, false, "Unlocked · 7h 59m left")
    );
    assert_eq!(keys.notice, Some((Tone::Good, format!("Unlocked {name} for 7h 59m."))));
    assert!(model.unlock_key(locked).is_empty(), "(unlocked key): expected no request");
    // It was the only key with an unlock to offer: the hint stops naming Space.
    assert!(!keys.any_can_unlock, "(nothing left to unlock): expected no Space in the hint");
}

#[test]
fn a_key_from_a_daemon_that_says_nothing_of_its_passphrase_still_offers_an_unlock() {
    let (model, now) = unlocked_model_with(|scenario| scenario.without_events = true);
    let keys = model.view(now).keys;
    let offer = keys.rows.iter().find(|row| row.name == "ci-bot").map(|row| row.can_unlock);
    // The daemon refuses if the file has none, and the refusal says why.
    assert_eq!(offer, Some(true), "(ci-bot from an old daemon): expected the offer");
    assert!(keys.any_can_unlock, "(old daemon): expected Space in the hint");
}

#[test]
fn only_a_key_the_daemon_would_keep_unlocked_offers_an_unlock() {
    let (mut model, _, now) = unlocked_model();
    let offers: Vec<(String, bool)> =
        model.view(now).keys.rows.iter().map(|row| (row.name.clone(), row.can_unlock)).collect();
    let expected = [
        // Unlocked already.
        ("infra", false),
        ("git-signing", false),
        ("backup", true),
        // Its passphrase every use; a vault key that unlocks with the vault; a file
        // without a passphrase, which has nothing to unlock.
        ("legacy", false),
        ("deploy", false),
        ("ci-bot", false),
        // A security key's device signs: nothing to unlock.
        ("yubikey", false),
    ]
    .map(|(name, offer)| (name.to_owned(), offer));
    assert_eq!(offers, expected);
    for index in [0, 1, 3, 4, 5, 6] {
        assert!(model.unlock_key(index).is_empty(), "(key {index}): expected no request");
    }
}

#[test]
fn a_key_unlock_denied_in_the_dialog_says_so_calmly() {
    let (mut model, _, now) = unlocked_model();
    let locked = model
        .keys()
        .iter()
        .position(|key| key.name == "backup")
        .unwrap_or_else(|| panic!("(standard fixture): expected the key backup"));
    let job = the_job(&model.unlock_key(locked));
    let Job::UnlockKey { key: name } = &job else {
        panic!("expected a key unlock | received: {job:?}")
    };
    let name = name.clone();
    let denied = Err(DaemonError::Refused(
        ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied"),
    ));
    model.apply(Event::Finished { vault: None, job, outcome: denied }, now);
    let keys = model.view(now).keys;
    assert!(!keys.any_unlocking);
    assert_eq!(
        keys.notice,
        Some((
            Tone::Neutral,
            format!("Did not unlock {name}: the dialog was closed without approving.")
        ))
    );
}

#[test]
fn a_raise_brings_the_window_forward() {
    let (mut model, _, now) = new_model();
    assert_eq!(model.apply(Event::Changed(DaemonEvent::Raise), now), [Effect::Raise]);
}

#[test]
fn the_daemons_window_closes_when_its_daemon_is_gone_or_forgets_it() {
    let (mut gone, _, now) = new_model();
    gone.apply(Event::Watching { window: true }, now);
    gone.apply(Event::Changed(DaemonEvent::Stopping), now);
    assert_eq!(gone.apply(Event::WatchEnded, now), [Effect::PollNow]);
    let not_running = DaemonError::NotRunning { endpoint: "e".into() };
    assert_eq!(gone.apply(Event::WatchFailed { error: not_running.clone() }, now), [Effect::Close]);

    let (mut forgotten, _, now) = new_model();
    forgotten.apply(Event::Watching { window: true }, now);
    forgotten.apply(Event::WatchEnded, now);
    assert_eq!(forgotten.apply(Event::Watching { window: false }, now), [Effect::Close]);

    // Dropped as a slow subscriber, and taken back as the window: it stays.
    let (mut dropped, _, now) = new_model();
    dropped.apply(Event::Watching { window: true }, now);
    dropped.apply(Event::WatchEnded, now);
    assert_eq!(dropped.apply(Event::Watching { window: true }, now), [Effect::PollNow]);

    // A window the user started stays when the agent goes, and says so.
    let (mut ordinary, _, now) = new_model();
    ordinary.apply(Event::Watching { window: false }, now);
    ordinary.apply(Event::WatchEnded, now);
    assert!(ordinary.apply(Event::WatchFailed { error: not_running }, now).is_empty());
}

#[test]
fn the_daemons_window_ended_without_a_shutdown_is_no_longer_its_window_and_closes() {
    // `chaveiro stop --force`: no Stopping event, the subscription just breaks.
    let (mut orphan, _, now) = unlocked_model();
    orphan.apply(Event::Watching { window: true }, now);
    // The fixture's gate is "confirm": the agent's window reads codes without a dialog.
    assert!(orphan.codes_refresh_quietly(), "(the agent's window): expected quiet codes");
    orphan.hide_to_tray();
    assert_eq!(orphan.apply(Event::WatchEnded, now), [Effect::PollNow]);
    assert!(
        !orphan.codes_refresh_quietly(),
        "(subscription lost): expected the window no longer to count itself as the agent's"
    );
    // A new agent answers a poll before the subscription is tried again: the window reads
    // it as any client does, and closes once the new agent says it is not its window.
    orphan.apply(poll_once(&fixture("vault")), now);
    assert_eq!(
        orphan.apply(Event::Watching { window: false }, now),
        [Effect::Close],
        "(new agent): expected the old agent's window to close rather than stay beside a new one"
    );

    // Gone for good: the next subscription finds nothing listening.
    let (mut gone, _, now) = unlocked_model();
    gone.apply(Event::Watching { window: true }, now);
    gone.apply(Event::WatchEnded, now);
    gone.apply(poll_once(&fixture("absent")), now);
    assert!(
        gone.view(now).vault.detail.is_none(),
        "(agent gone): expected no item, and so no revealed field, left on screen"
    );
    let not_running = DaemonError::NotRunning { endpoint: "e".into() };
    assert_eq!(gone.apply(Event::WatchFailed { error: not_running }, now), [Effect::Close]);
}

#[test]
fn an_agent_that_does_not_answer_is_named_and_waited_for() {
    let (mut model, _, now) = unlocked_model();
    let late = DaemonError::NoAnswer(
        "(agent): expected an answer within 10s | received: none yet; if it hangs, `chaveiro stop --force` ends it"
            .into(),
    );
    assert!(model.apply(Event::Unreachable { error: late }, now).is_empty());
    let view = model.view(now);
    let ConnectionView::Down { title, detail, note } = &view.connection else {
        panic!("(no answer): expected the agent down | received: {:?}", view.connection)
    };
    assert_eq!(title, "The agent does not answer");
    // Words for a person, not the error a terminal would print.
    assert_eq!(
        detail,
        "It is running, and has been silent for a while. If it stays that way, end it from a terminal and start it again:\nchaveiro stop --force"
    );
    assert_eq!(note, "Waiting for its answer");
    assert_eq!(view.footer.agent, FooterLine::of(Tone::Caution, "Agent not answering"));
    assert_eq!(model.tray_view().status, "Agent not answering");
    assert_eq!(view.vault.screen, VaultScreen::AgentDown);

    // The late answer comes: the window is back with the agent.
    model.apply(poll_once(&fixture("vault")), now);
    assert_eq!(model.view(now).connection, ConnectionView::Up);
}

#[test]
fn hiding_in_the_tray_wipes_revealed_values_as_a_lock_does_and_keeps_the_clipboard_timer() {
    let (mut model, clipboard, now) = unlocked_model();
    model.apply(Event::Watching { window: true }, now);
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Reveal,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    // Shown already: copied without a second request.
    model.copy_field_named("password", now);
    assert!(field(&model, "password", now).shown, "(before hiding): expected the password shown");
    assert!(model.clipboard_pending(), "(copied password): expected a clipboard deadline");

    // A reveal asked for just before the window goes, answered after.
    let totp = field_index(&model, "totp");
    let late = the_job(&model.field_action(totp, FieldPurpose::Reveal, now));
    model.hide_to_tray();
    assert!(model.hidden());

    let wiped = field(&model, "password", now);
    assert_eq!(
        (wiped.shown, wiped.value.as_str()),
        (false, "••••••••••"),
        "(hidden in the tray): expected the password masked"
    );
    let Job::GetField { item_id, .. } = &late else { panic!("expected a field request") };
    let outcome = answered(item_id, "totp", "123456", Some(20));
    model.apply(Event::Finished { vault: None, job: late.clone(), outcome }, now);
    assert!(
        !field(&model, "totp", now).shown,
        "(reveal answered while hidden): expected the code not shown"
    );

    assert_eq!(model.poll_cadence(), None, "(hidden): expected no timed poll");
    let pending = model.next_deadline(now);
    assert!(
        pending.is_some_and(|deadline| deadline > now + Duration::from_secs(1)),
        "(hidden with a copied secret): expected only the clipboard's deadline | received: {pending:?}"
    );
    model.tick(now + Duration::from_secs(60));
    assert_eq!(clipboard.text(), None, "(hidden, time up): expected the clipboard cleared");
    assert_eq!(model.next_deadline(now + Duration::from_secs(60)), None, "(hidden, nothing left)");

    model.show_again();
    assert!(!model.hidden());
    assert_eq!(model.focus_changed(true, Instant::now()), [Effect::PollNow]);
    assert_eq!(model.poll_cadence(), Some(POLL_WATCHING_FOCUSED));
}

#[test]
fn lock_everything_locks_the_vault_and_the_keys_that_are_unlocked() {
    let (mut model, _, _) = unlocked_model();
    assert_eq!(
        model.lock_everything(),
        [Effect::Run(Job::Lock), Effect::Run(Job::LockKeys { key: None })],
        "(vault and a key unlocked): expected both locked"
    );

    let (mut model, _, now) = new_model();
    model.apply(poll_once(&fixture("no-vault")), now);
    assert!(model.lock_everything().is_empty(), "(nothing unlocked): expected nothing to run");
}

#[test]
fn the_tray_says_how_the_vault_and_the_keys_are_in_one_line() {
    let (model, _, now) = new_model();
    assert_eq!(
        model.tray_view(),
        TrayView { status: "Connecting to the agent".into(), anything_unlocked: false }
    );

    let (unlocked, _, _) = unlocked_model();
    let keys_unlocked = unlocked.view(now).keys.rows.iter().filter(|key| key.unlocked).count();
    let expected = match keys_unlocked {
        1 => "Vault unlocked · 1 key unlocked".to_owned(),
        count => format!("Vault unlocked · {count} keys unlocked"),
    };
    assert!(keys_unlocked > 0, "(fixture vault): expected an unlocked key to count");
    assert_eq!(unlocked.tray_view(), TrayView { status: expected, anything_unlocked: true });

    let mut locked = AppModel::new(Box::new(SharedFakeClipboard::default()));
    locked.apply(poll_once(&fixture("locked")), now);
    let tray = locked.tray_view();
    assert!(
        tray.status.starts_with("Vault locked"),
        "(tray status): expected \"Vault locked…\" | received: {:?}",
        tray.status
    );

    let mut bare = AppModel::new(Box::new(SharedFakeClipboard::default()));
    bare.apply(poll_once(&fixture("no-vault")), now);
    assert_eq!(
        bare.tray_view(),
        TrayView { status: "No vault or keys".into(), anything_unlocked: false }
    );

    let mut absent = AppModel::new(Box::new(SharedFakeClipboard::default()));
    absent.apply(poll_once(&fixture("absent")), now);
    assert_eq!(
        absent.tray_view(),
        TrayView { status: "Agent not running".into(), anything_unlocked: false }
    );
}

/// An update that replaced the agent's program while it ran, as the daemon reports it.
fn with_update_installed(mut model: AppModel) -> AppModel {
    let status = model.status.as_mut().expect("(model after a poll): expected a status");
    status.update_installed = true;
    model
}

#[test]
fn an_installed_update_is_said_in_the_footer_and_the_tray_and_is_not_a_problem() {
    let (model, _, now) = unlocked_model();
    let plain = model.view(now).footer;
    assert_eq!(plain.agent.detail, "", "(no update): expected nothing under the agent line");
    assert_eq!(plain.agent.tone, Tone::Good);

    let before_problems = plain.problems.len();
    let (updated, _, _) = unlocked_model();
    let updated = with_update_installed(updated);
    let footer = updated.view(now).footer;
    assert_eq!(
        footer.agent,
        FooterLine {
            tone: Tone::Caution,
            text: plain.agent.text.clone(),
            detail: "Update installed, restart needed".to_owned()
        },
        "(update installed): expected the agent line to say what waits"
    );
    assert_eq!(
        footer.problems.len(),
        before_problems,
        "(update installed): expected the update not to count as a problem | received: {:?}",
        footer.problems
    );
    let tray = updated.tray_view().status;
    assert!(
        tray.starts_with("Vault unlocked · ")
            && tray.ends_with(" · update installed, restart needed"),
        "(tray line with an update): expected the update to end the line | received: {tray:?}"
    );
}

/// A release the daemon's daily check found, as the status reports it.
fn with_update_available(mut model: AppModel, version: &str) -> AppModel {
    let status = model.status.as_mut().expect("(model after a poll): expected a status");
    status.update_available = Some(version.to_owned());
    model
}

#[test]
fn an_available_update_is_said_under_the_agent_line_and_is_not_a_problem() {
    let (model, _, now) = unlocked_model();
    let plain = model.view(now).footer;
    let (found, _, _) = unlocked_model();
    let footer = with_update_available(found, "0.2.0").view(now).footer;
    assert_eq!(
        footer.agent,
        FooterLine {
            tone: Tone::Good,
            text: plain.agent.text.clone(),
            detail: "Update 0.2.0 available".to_owned()
        },
        "(update available): expected the version under the agent line, in the good tone"
    );
    assert_eq!(
        footer.problems.len(),
        plain.problems.len(),
        "(update available): expected the update not to count as a problem | received: {:?}",
        footer.problems
    );
}

#[test]
fn an_installed_update_outranks_an_available_one_in_the_agent_line() {
    let (model, _, now) = unlocked_model();
    let model = with_update_available(with_update_installed(model), "0.3.0");
    assert_eq!(
        model.view(now).footer.agent.detail,
        "Update installed, restart needed",
        "(both reported): expected the restart, which is what the user must do first"
    );
}

#[test]
fn an_agent_that_does_not_answer_says_nothing_about_an_update() {
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&fixture("absent")), now);
    assert_eq!(model.view(now).footer.agent.detail, "");
    assert_eq!(model.tray_view().status, "Agent not running");
}

#[test]
fn a_tray_line_starts_with_a_capital() {
    assert_eq!(capitalized("no key unlocked").as_deref(), Some("No key unlocked"));
    assert_eq!(capitalized("").as_deref(), None);
}

#[test]
fn only_printable_keys_start_a_search() {
    for typed in ["g", "Á", "7", "@", "ç"] {
        assert!(starts_search(typed), "(typed {typed:?}): expected it to start a search");
    }
    // Slint's names for Escape, Return, Tab, the up arrow and F5, then a space and nothing.
    for typed in ["\u{1b}", "\n", "\t", "\u{f700}", "\u{f708}", " ", ""] {
        assert!(!starts_search(typed), "(typed {typed:?}): expected no search");
    }
}

#[test]
fn small_helpers_read_as_expected() {
    assert_eq!(copy_shortcut("username"), "Ctrl+U");
    assert_eq!(copy_shortcut("password"), "Ctrl+P");
    assert_eq!(copy_shortcut("totp"), "Ctrl+T");
    assert_eq!(copy_shortcut("notes"), "");
    assert_eq!(grouped_code("12345678"), "1234 5678");
    assert_eq!(grouped_code("12345"), "12345");
    assert_eq!(grouped_code("12a456"), "12a456");
    let unnamed = VaultItem {
        id: "1".into(),
        name: String::new(),
        item_type: VaultItemType::Login,
        subtitle: None,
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
    };
    assert_eq!(display_name(&unnamed), "(name could not be read)");
}

/// A model on the standard fixture, polled once, so the agent counts as up.
fn polled_model() -> (AppModel, FixtureDaemon, Instant) {
    let (mut model, _, now) = new_model();
    let daemon = fixture("vault");
    model.apply(poll_once(&daemon), now);
    (model, daemon, now)
}

fn runs_activity_fetch(effects: &[Effect]) -> bool {
    effects.contains(&Effect::Run(Job::FetchActivity))
}

/// Answers the fetch of the Activity log as the fixture would.
fn finish_activity_fetch(
    model: &mut AppModel,
    daemon: &FixtureDaemon,
    now: Instant,
) -> Vec<Effect> {
    let outcome = Job::FetchActivity.request().and_then(|request| daemon.call(&request));
    model.apply(Event::Finished { vault: None, job: Job::FetchActivity, outcome }, now)
}

#[test]
fn the_activity_section_reads_the_log_when_it_opens_and_not_twice() {
    let (mut model, daemon, now) = polled_model();
    assert_eq!(model.view(now).activity.screen, ActivityScreen::Loading);
    let effects = model.select_section(Section::Activity);
    assert_eq!(effects, [Effect::PollNow, Effect::Run(Job::FetchActivity)]);
    assert!(
        !runs_activity_fetch(&model.select_section(Section::Activity)),
        "(opened again while the read is out): expected no second fetch"
    );
    assert!(finish_activity_fetch(&mut model, &daemon, now).is_empty());
    let view = model.view(now).activity;
    assert_eq!(view.screen, ActivityScreen::List);
    assert!((35..=50).contains(&view.total), "(records loaded): received {}", view.total);
    assert!(view.refused > 0, "(refused records in the standard log)");
    assert!(!view.older_exist);
    assert_eq!(model.activity_rows(SystemTime::now()).len(), view.total);
}

#[test]
fn nothing_is_read_before_the_agent_answers_or_while_another_section_is_up() {
    let (mut model, _, now) = new_model();
    assert_eq!(
        model.select_section(Section::Activity),
        [Effect::PollNow],
        "(agent not heard yet): expected only a poll"
    );
    let daemon = fixture("vault");
    let effects = model.apply(poll_once(&daemon), now);
    assert!(
        runs_activity_fetch(&effects),
        "(first poll, Activity up): expected the log read | received: {effects:?}"
    );
    let (mut vault_model, _, _) = new_model();
    assert!(
        !runs_activity_fetch(&vault_model.apply(poll_once(&daemon), now)),
        "(first poll, Vault up): expected no read of the log"
    );
}

#[test]
fn with_events_a_record_written_meanwhile_is_read_at_once_or_when_the_section_comes_up() {
    let (mut model, daemon, now) = polled_model();
    model.apply(Event::Watching { window: false }, now);
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);

    // On screen: one read per announcement.
    let effects = model.apply(Event::Changed(DaemonEvent::Audit), now);
    assert_eq!(effects, [Effect::Run(Job::FetchActivity)]);
    let again = model.apply(Event::Changed(DaemonEvent::Audit), now);
    assert!(again.is_empty(), "(announced while a read is out): expected no second read");
    // The announcement came after the read began, so the answer leaves another read due.
    assert_eq!(finish_activity_fetch(&mut model, &daemon, now), [Effect::Run(Job::FetchActivity)]);
    assert!(finish_activity_fetch(&mut model, &daemon, now).is_empty());

    // Away: marked, not read; read when the section comes back, once.
    model.select_section(Section::SshKeys);
    assert!(model.apply(Event::Changed(DaemonEvent::Audit), now).is_empty());
    let back = model.select_section(Section::Activity);
    assert_eq!(back, [Effect::PollNow, Effect::Run(Job::FetchActivity)]);
    finish_activity_fetch(&mut model, &daemon, now);
    model.select_section(Section::Vault);
    let unchanged = model.select_section(Section::Activity);
    assert!(
        !runs_activity_fetch(&unchanged),
        "(back to Activity, nothing announced, events heard): expected no read"
    );
}

#[test]
fn without_events_the_log_is_read_each_time_the_section_comes_up_or_the_window_gets_focus() {
    let (mut model, daemon, now) = polled_model();
    model.apply(Event::WatchUnsupported, now);
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);
    model.select_section(Section::Vault);
    assert!(runs_activity_fetch(&model.select_section(Section::Activity)), "(reopened)");
    finish_activity_fetch(&mut model, &daemon, now);

    model.focus_changed(false, Instant::now());
    assert!(
        !runs_activity_fetch(&model.apply(Event::Changed(DaemonEvent::Audit), now)),
        "(window without the keyboard): expected no read, even for an announcement"
    );
    assert!(
        runs_activity_fetch(&model.focus_changed(true, Instant::now())),
        "(keyboard back): expected a read"
    );
    finish_activity_fetch(&mut model, &daemon, now);
    model.select_section(Section::Vault);
    model.focus_changed(false, Instant::now());
    assert!(
        !runs_activity_fetch(&model.focus_changed(true, Instant::now())),
        "(keyboard back, another section up): expected no read"
    );
}

#[test]
fn a_log_that_was_announced_while_the_window_was_away_is_read_when_the_keyboard_returns() {
    let (mut model, daemon, now) = polled_model();
    model.apply(Event::Watching { window: false }, now);
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);
    model.focus_changed(false, Instant::now());
    assert!(model.apply(Event::Changed(DaemonEvent::Audit), now).is_empty());
    assert!(runs_activity_fetch(&model.focus_changed(true, Instant::now())));
}

#[test]
fn a_log_read_that_failed_says_so_and_is_tried_again_only_when_asked_or_reopened() {
    let (mut model, _, now) = polled_model();
    model.apply(Event::Watching { window: false }, now);
    model.select_section(Section::Activity);
    let failure = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::UnknownRequest,
        "(control request): expected one this daemon knows | received: \"audit-tail\"",
    )));
    let effects = model
        .apply(Event::Finished { vault: None, job: Job::FetchActivity, outcome: failure }, now);
    assert!(effects.is_empty(), "(failed read): expected no retry by itself | {effects:?}");
    let view = model.view(now).activity;
    assert_eq!(view.screen, ActivityScreen::Failed);
    assert!(view.problem.contains("older than this window"), "received: {}", view.problem);
    assert!(runs_activity_fetch(&model.refresh_activity()), "(Try again)");
    let failure = Err(DaemonError::Failed("(socket): expected an answer | received: none".into()));
    model.apply(Event::Finished { vault: None, job: Job::FetchActivity, outcome: failure }, now);
    model.select_section(Section::Vault);
    assert!(
        runs_activity_fetch(&model.select_section(Section::Activity)),
        "(reopened after a failed read, events heard): expected another try"
    );
}

#[test]
fn losing_the_agent_takes_the_records_with_it_and_the_return_reads_them_again() {
    let (mut model, daemon, now) = polled_model();
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);
    assert_eq!(model.view(now).activity.screen, ActivityScreen::List);
    let gone = Event::Unreachable {
        error: DaemonError::NotRunning { endpoint: "the-endpoint".to_owned() },
    };
    assert!(model.apply(gone, now).is_empty());
    let view = model.view(now).activity;
    assert_eq!((view.screen, view.total), (ActivityScreen::Loading, 0));
    assert!(model.activity_rows(SystemTime::now()).is_empty());
    let effects = model.apply(poll_once(&daemon), now);
    assert!(runs_activity_fetch(&effects), "(agent back): expected the log read | {effects:?}");
}

#[test]
fn the_filter_the_search_and_the_selection_work_through_the_model() {
    let (mut model, daemon, now) = polled_model();
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);
    let all = model.view(now).activity;
    model.set_activity_filter(ActivityFilter::Refused);
    let refused = model.view(now).activity;
    assert_eq!((refused.visible, refused.total), (all.refused, all.total));
    assert_eq!(model.activity_visible().len(), refused.visible);
    model.set_activity_filter(ActivityFilter::All);
    model.set_activity_query("bastion");
    let found = model.view(now).activity.visible;
    assert!(0 < found && found < all.total, "(search bastion): received {found} of {}", all.total);

    model.move_activity_selection(1);
    assert_eq!(model.view(now).activity.selected_position, Some(0));
    model.open_activity_detail();
    let detail = model.view(now).activity.detail;
    assert!(detail.is_some_and(|detail| !detail.facts.is_empty()), "(Enter): expected a detail");
    assert!(model.close_activity_detail());
    assert!(!model.close_activity_detail());
    model.open_activity_at(1);
    assert_eq!(model.view(now).activity.selected_position, Some(1));
    assert!(model.view(now).activity.detail.is_some(), "(click): expected the detail open");
}

#[test]
fn the_ages_in_the_list_are_written_again_every_half_minute_only_while_it_is_up() {
    let (mut model, daemon, now) = polled_model();
    assert_eq!(model.next_deadline(now), None, "(Vault section, nothing waits)");
    model.select_section(Section::Activity);
    assert_eq!(model.next_deadline(now), None, "(Activity, no record yet)");
    finish_activity_fetch(&mut model, &daemon, now);
    assert_eq!(model.next_deadline(now), Some(now + ACTIVITY_AGES_EVERY));
    model.select_section(Section::SshKeys);
    assert_eq!(model.next_deadline(now), None, "(another section up)");
}

#[test]
fn a_minimized_window_runs_no_countdown_and_the_restored_one_runs_it_again() {
    let (mut model, clipboard, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    fetch_field(
        &mut model,
        "password",
        FieldPurpose::Copy,
        "fastmail-quiet-lake",
        None,
        Duration::ZERO,
        now,
    );
    let window_up = model.next_deadline(now);
    assert_eq!(
        window_up,
        Some(now + Duration::from_secs(1)),
        "(copied, window up): expected a tick in 1 s for the seconds of the countdown | received: {window_up:?}"
    );

    model.set_minimized(true);
    assert!(
        model.minimized(),
        "(set_minimized(true)): expected the model minimized | received: not minimized"
    );
    let minimized = model.next_deadline(now);
    assert_eq!(
        minimized,
        Some(now + CLEAR_AFTER),
        "(copied, minimized): expected only the moment the clipboard is cleared, {CLEAR_AFTER:?} on | received: {minimized:?}"
    );
    // The clear is exact: the one wake that is left does the work.
    model.tick(now + CLEAR_AFTER);
    assert_eq!(
        clipboard.text(),
        None,
        "(minimized, time up): expected the clipboard cleared | received: {:?}",
        clipboard.text()
    );

    model.set_minimized(false);
    assert!(
        !model.minimized(),
        "(set_minimized(false)): expected the model restored | received: minimized"
    );
    model.tick(now + CLEAR_AFTER + PASSING_FOR);
    let restored = model.next_deadline(now + CLEAR_AFTER + PASSING_FOR);
    assert_eq!(
        restored, None,
        "(restored, nothing pending): expected no timer | received: {restored:?}"
    );
}

#[test]
fn a_minimized_window_still_hides_a_value_on_time_and_has_no_second_ticks_for_it() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    // A code the agent answers just as the window goes to the taskbar, with a deadline in
    // 17 s, shows until it expires or the reveal time is up.
    fetch_field(&mut model, "totp", FieldPurpose::Reveal, "123456", Some(17), Duration::ZERO, now);
    let window_up = model.next_deadline(now);
    assert_eq!(
        window_up,
        Some(now + Duration::from_secs(1)),
        "(code shown, window up): expected a tick in 1 s for the ring | received: {window_up:?}"
    );

    model.set_minimized(true);
    let minimized = model.next_deadline(now);
    assert_eq!(
        minimized,
        Some(now + Duration::from_secs(17)),
        "(code shown, minimized): expected the code's expiry in 17 s and no second ticks | received: {minimized:?}"
    );
    model.tick(now + Duration::from_secs(17));
    assert!(
        !field(&model, "totp", now).shown,
        "(code expired while minimized): expected it hidden at its deadline | received: still shown"
    );
}

#[test]
fn the_ages_in_the_activity_list_wait_for_the_window_to_be_seen() {
    let (mut model, daemon, now) = polled_model();
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);
    let window_up = model.next_deadline(now);
    assert_eq!(
        window_up,
        Some(now + ACTIVITY_AGES_EVERY),
        "(Activity list, window up): expected the ages' timer in {ACTIVITY_AGES_EVERY:?} | received: {window_up:?}"
    );
    model.set_minimized(true);
    let minimized = model.next_deadline(now);
    assert_eq!(
        minimized, None,
        "(Activity list, minimized): expected no timer for the ages | received: {minimized:?}"
    );
    model.set_minimized(false);
    let restored = model.next_deadline(now);
    assert_eq!(
        restored,
        Some(now + ACTIVITY_AGES_EVERY),
        "(Activity list, restored): expected the ages' timer back | received: {restored:?}"
    );
}

#[test]
fn the_view_reads_ages_against_the_clock_it_is_given() {
    let (mut model, daemon, now) = polled_model();
    model.select_section(Section::Activity);
    finish_activity_fetch(&mut model, &daemon, now);
    let soon = SystemTime::now();
    let later = soon + Duration::from_secs(3 * 3600);
    let newest_soon = model.activity_rows(soon).first().map(|row| row.when.clone());
    let newest_later = model.activity_rows(later).first().map(|row| row.when.clone());
    assert_eq!(newest_soon.as_deref(), Some("1m ago"), "(the fixture's newest is 90 s old)");
    assert_eq!(newest_later.as_deref(), Some("3h ago"));
    assert_eq!(
        model.view_at(now, later).activity.detail,
        None,
        "(nothing opened): expected no detail"
    );
}

/// The standard fixture with `adjust` applied, its dialogs answered at once.
fn fixture_with(adjust: impl FnOnce(&mut Scenario)) -> FixtureDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        adjust(scenario);
    })
    .unwrap_or_else(|message| panic!("{message}"))
}

fn key_index(model: &AppModel, name: &str) -> usize {
    model
        .keys()
        .iter()
        .position(|key| key.name == name)
        .unwrap_or_else(|| panic!("(standard fixture): expected the key {name}"))
}

/// Carries out the editor's save against `daemon`, as the worker would.
fn finish_policy_save(
    model: &mut AppModel,
    daemon: &FixtureDaemon,
    effects: &[Effect],
    now: Instant,
) -> Vec<Effect> {
    let job = the_job(effects);
    let outcome = job.request().and_then(|request| daemon.call(&request));
    model.apply(Event::Finished { vault: None, job, outcome }, now)
}

#[test]
fn a_policy_edit_waits_for_the_dialog_and_saves() {
    let (mut model, _, now) = new_model();
    let daemon = fixture_with(|_| {});
    model.apply(poll_once(&daemon), now);
    let infra = key_index(&model, "infra");
    assert!(model.view(now).keys.rows[infra].editable);
    model.open_policy_editor(infra);
    model.edit_policy(PolicyEdit::Retain(2));
    let effects = model.save_policy();
    assert!(matches!(the_job(&effects), Job::SetPolicy { ref key, .. } if key == "infra"));

    let keys = model.view(now).keys;
    let (index, editor) = keys.editor.clone().expect("(waiting): expected the editor open");
    assert_eq!(index, infra);
    assert!(editor.waiting && !editor.can_save);
    assert_eq!(
        keys.notice,
        Some((Tone::Neutral, "Answer the chaveiro dialog to save the policy of infra.".into()))
    );
    assert!(!model.close_policy_editor(), "(waiting): expected Esc to keep the editor");

    assert_eq!(finish_policy_save(&mut model, &daemon, &effects, now), [Effect::PollNow]);
    let keys = model.view(now).keys;
    assert_eq!(keys.editor, None);
    assert_eq!(keys.notice, Some((Tone::Good, "Saved the policy of infra.".into())));
    assert_eq!(model.keys()[infra].policy.retain, "1h");
}

#[test]
fn a_denied_policy_edit_keeps_the_draft_and_says_why_in_place() {
    let (mut model, _, now) = new_model();
    let daemon = fixture_with(|scenario| scenario.policy_answers = vec!["deny".into()]);
    model.apply(poll_once(&daemon), now);
    model.open_policy_editor(key_index(&model, "infra"));
    model.edit_policy(PolicyEdit::Gate(0));
    let effects = model.save_policy();
    finish_policy_save(&mut model, &daemon, &effects, now);

    let (_, editor) = model.view(now).keys.editor.expect("(denied): expected the editor kept");
    assert!(editor.failure.contains("not approved"), "received: {}", editor.failure);
    assert!(editor.can_save && editor.loosens);
    assert_eq!(model.keys()[key_index(&model, "infra")].policy.gate, "confirm");
    assert!(model.close_policy_editor());
}

#[test]
fn an_older_agent_offers_no_policy_editor() {
    let (mut model, now) = unlocked_model_with(|scenario| scenario.without_events = true);
    assert!(model.view(now).keys.rows.iter().all(|row| !row.editable));
    model.open_policy_editor(0);
    assert_eq!(model.view(now).keys.editor, None);
}

#[test]
fn a_vault_key_editor_closes_when_the_vault_locks() {
    let (mut model, _, now) = new_model();
    let daemon = fixture_with(|_| {});
    model.apply(poll_once(&daemon), now);
    model.open_policy_editor(key_index(&model, "deploy"));
    assert!(model.view(now).keys.editor.is_some());
    daemon.call(&Request::VaultLock).unwrap();
    model.apply(poll_once(&daemon), now);
    assert_eq!(model.view(now).keys.editor, None);
    let deploy = &model.view(now).keys.rows[key_index(&model, "deploy")];
    assert!(!deploy.edit_blocked.is_empty());
}

// Writes to the vault.

/// Carries out every job in `effects` against `daemon` as the workers would, and the jobs
/// those ask for in turn; a poll is a poll of `daemon`. Returns the withdrawals asked for.
fn settle(
    model: &mut AppModel,
    daemon: &FixtureDaemon,
    effects: Vec<Effect>,
    now: Instant,
) -> Vec<u64> {
    let mut pending = effects;
    let mut withdrawn = Vec::new();
    for _ in 0..50 {
        let Some(effect) = pending.pop() else { return withdrawn };
        match effect {
            Effect::Run(job) => {
                let outcome = job.request().and_then(|request| daemon.call(&request));
                pending.extend(model.apply(Event::Finished { vault: None, job, outcome }, now));
            }
            Effect::PollNow => pending.extend(model.apply(poll_once(daemon), now)),
            Effect::Withdraw(write) => withdrawn.push(write),
            Effect::Raise | Effect::Close | Effect::EndReplaced { .. } => {}
            Effect::Type { window, .. } => {
                panic!("(settle): expected nothing typed | received: a typing into {window:?}")
            }
            Effect::OpenAddress(address) => {
                panic!("(settle): expected no address opened | received: {address:?}")
            }
            Effect::SetShortcut(None) | Effect::FocusSearch => {}
            Effect::SetShortcut(Some(shortcut)) => {
                panic!("(settle): expected no shortcut asked for | received: {shortcut}")
            }

            Effect::RunInVault { vault, job } => {
                panic!(
                    "(settle): expected no job in another vault of a one-vault fixture | received: {job:?} in {vault:?}"
                )
            }
            Effect::ReplaceProcess => {
                let job = Job::ReplaceWindow;
                let outcome = job.request().and_then(|request| daemon.call(&request));
                pending.extend(model.apply(Event::Finished { vault: None, job, outcome }, now));
            }
        }
    }
    panic!("(settle): expected the jobs to end within 50 steps");
}

/// A model over `daemon`, polled, with its items and the check of writes answered.
fn writing_model(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, _, now) = new_model();
    let effects = model.apply(poll_once(daemon), now);
    settle(&mut model, daemon, effects, now);
    (model, now)
}

/// Two collections of the organization Acme that the standard fixture may add to.
pub(crate) fn acme_collections(scenario: &mut Scenario) {
    scenario.collections = [("col-1", "Shared"), ("col-2", "Ops")]
        .map(|(id, name)| chaveiro_proto::VaultCollection {
            id: id.into(),
            name: name.into(),
            organization_id: "org-1".into(),
            organization: "Acme".into(),
        })
        .into();
}

#[test]
fn a_new_item_is_saved_in_the_collections_checked_on_its_form() {
    let daemon = fixture_with(acme_collections);
    let (mut model, now) = writing_model(&daemon);
    let effects = model.open_new_item(ItemKind::Note);
    assert_eq!(effects, [Effect::Run(Job::FetchCollections)]);
    settle(&mut model, &daemon, effects, now);
    let places = |model: &AppModel| {
        let form = model.view(now).vault.item_editor.expect("(form): expected it open");
        form.places.into_iter().map(|place| (place.label, place.chosen)).collect::<Vec<_>>()
    };
    assert_eq!(
        places(&model),
        [("Acme / Ops".to_owned(), false), ("Acme / Shared".to_owned(), false)]
    );

    model.form_text("name", -1, "Wifi".into());
    model.form_toggle("place", 1, true);
    assert!(places(&model)[1].1, "(checked): expected Shared");
    let effects = model.save_form();

    let [Effect::Run(Job::WriteItem { what: ItemWrite::CreateShared { .. }, .. })] = &effects[..]
    else {
        panic!("(save): expected an organization's item | received: {effects:?}")
    };
    let Some(Effect::Run(job)) = effects.first() else { unreachable!() };
    let Request::VaultCreateInCollections { organization, collections, .. } =
        job.request().unwrap()
    else {
        panic!("(request): expected a create in collections | received: {job:?}")
    };
    assert_eq!((organization.as_str(), collections), ("org-1", vec!["col-1".to_owned()]));
    settle(&mut model, &daemon, effects, now);
    assert!(model.view(now).vault.item_editor.is_none(), "(saved): expected the form closed");
    assert_eq!(selected_name(&model, now), "Wifi");
}

#[test]
fn a_new_item_form_offers_no_collection_without_an_agent_that_saves_there() {
    let daemon = fixture_with(|scenario| {
        acme_collections(scenario);
        scenario.without_item_types = true;
    });
    let (mut model, now) = writing_model(&daemon);

    let effects = model.open_new_login();

    assert!(effects.is_empty(), "(older agent): expected nothing read | received: {effects:?}");
    assert_eq!(editor(&model, now).places, []);
}

fn writes(model: &AppModel, now: Instant) -> WritesView {
    model.view(now).vault.writes
}

fn editor(model: &AppModel, now: Instant) -> crate::login_editor::LoginEditorView {
    model.view(now).vault.editor.unwrap_or_else(|| panic!("(form): expected it open"))
}

fn selected_name(model: &AppModel, now: Instant) -> String {
    model.view(now).vault.detail.map(|detail| detail.name).unwrap_or_default()
}

#[test]
fn the_status_says_whether_the_agent_writes_and_the_window_sends_nothing_to_find_out() {
    let daemon = fixture_with(|_| {});
    let (mut model, _, now) = new_model();
    let effects = model.apply(poll_once(&daemon), now);
    assert_eq!(
        beside_quick_unlock(effects.clone()),
        [Effect::Run(Job::FetchItems)],
        "(first poll): expected only the items"
    );
    settle(&mut model, &daemon, effects, now);
    let view = writes(&model, now);
    assert!(view.can_create && view.can_edit && view.can_trash, "(agent that writes): {view:?}");

    // An agent whose list leaves writes out offers none, at once.
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    status.capabilities = Some(vec!["status".into(), "vault-items".into()]);
    model.apply(Event::Polled { status, keys, items: None }, now);
    let view = writes(&model, now);
    assert!(!view.can_create && !view.can_edit, "(list without writes): {view:?}");
    assert!(view.blocked.contains("older than the window"), "{}", view.blocked);
}

/// A poll of `daemon` as an agent older than the list of what it supports answers it.
fn poll_without_list(daemon: &FixtureDaemon) -> Event {
    let Event::Polled { mut status, keys, .. } = poll_once(daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    status.capabilities = None;
    Event::Polled { status, keys, items: None }
}

/// A model over `daemon` answering as an agent older than the list, with the check of
/// writes and the items answered.
fn model_without_list(daemon: &FixtureDaemon) -> (AppModel, Instant) {
    let (mut model, _, now) = new_model();
    let effects = model.apply(poll_without_list(daemon), now);
    settle(&mut model, daemon, effects, now);
    (model, now)
}

#[test]
fn an_agent_older_than_the_list_is_asked_once_and_one_older_than_writes_offers_none() {
    let old = fixture("old-agent");
    let (mut model, _, now) = new_model();
    let effects = model.apply(poll_once(&old), now);
    assert!(
        effects.contains(&Effect::Run(Job::GeneratePassword {
            rules: chaveiro_proto::PasswordRules::default(),
            asked: 0
        })),
        "(no list): expected the one-shot check | received: {effects:?}"
    );
    assert!(!writes(&model, now).can_create, "(checking): expected nothing offered yet");
    settle(&mut model, &old, effects, now);
    let view = writes(&model, now);
    assert!(!view.can_create && !view.can_edit && !view.can_trash, "(old agent): {view:?}");
    assert!(view.blocked.contains("older than the window"), "(old agent): {}", view.blocked);
    // Polled again, it asks nothing more.
    let again = model.apply(poll_once(&old), now);
    assert!(
        !again.iter().any(|effect| matches!(effect, Effect::Run(Job::GeneratePassword { .. })))
    );
}

#[test]
fn an_agent_older_than_the_list_that_passes_the_check_loses_writes_when_one_comes_back_unknown() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = model_without_list(&daemon);
    let view = writes(&model, now);
    assert!(view.can_create && view.can_edit, "(check passed): expected writes on: {view:?}");
    model.open_new_login();
    model.edit_login(LoginEdit::Name("Mail".into()));
    let effects = model.save_form();
    let job = the_job(&effects);
    let unknown = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::UnknownRequest,
        "(request): expected a request this agent knows | received: vault-create-login",
    )));
    model.apply(Event::Finished { vault: None, job, outcome: unknown }, now);
    model.close_form();
    let view = writes(&model, now);
    assert!(!view.can_create && !view.can_edit && !view.can_trash, "(unknown write): {view:?}");
    assert!(view.blocked.contains("older than the window"), "{}", view.blocked);
}

#[test]
fn an_agent_that_lists_refusals_is_trusted_and_a_one_off_refusal_does_not_stick() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "gitlab");
    model.open_edit();
    model.edit_login(LoginEdit::Favorite(true));
    let effects = model.save_form();
    let job = the_job(&effects);
    let refused = Err(DaemonError::Refused(
        ControlError::new(
            ErrorCode::NotApproved,
            "(vault write): expected a personal item | received: one of another account",
        )
        .with_reason("refused"),
    ));
    model.apply(Event::Finished { vault: None, job, outcome: refused }, now);
    model.close_form();
    let view = writes(&model, now);
    assert!(
        view.can_edit && view.can_trash,
        "(listing says nothing): expected writes on: {view:?}"
    );
}

#[test]
fn an_ssh_key_item_may_be_trashed_when_the_listing_says_so_but_not_edited() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "backup host");
    let view = writes(&model, now);
    assert!(view.can_trash && !view.can_edit, "(ssh key item, listed): {view:?}");
    // The account's own refusal of the SSH key edit, as the listing gives it.
    assert!(view.blocked.contains("received: a type 5 item"), "{}", view.blocked);

    let (mut model, now) = model_without_list(&daemon);
    select_named(&mut model, "backup host");
    let view = writes(&model, now);
    assert!(!view.can_trash && !view.can_edit, "(ssh key item, older agent): {view:?}");
}

#[test]
fn a_new_login_is_saved_after_the_dialog_and_selected_in_the_list() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    let count = model.view(now).vault.item_count;
    model.open_new_login();
    assert_eq!(editor(&model, now).title, "New login");
    assert!(!writes(&model, now).can_create, "(form open): expected New login off");
    for edit in [
        LoginEdit::Name("Forgejo".into()),
        LoginEdit::Secret(crate::login_editor::SecretSlot::Password, "pw-123".into()),
    ] {
        assert!(model.edit_login(edit).is_empty());
    }
    let effects = model.save_form();
    let Job::WriteItem { what: ItemWrite::Create(login), .. } = the_job(&effects) else {
        panic!("(save): expected a create | received: {effects:?}");
    };
    assert_eq!(login.name, "Forgejo");
    let waiting = writes(&model, now);
    assert!(waiting.waiting && editor(&model, now).waiting);
    assert_eq!(waiting.wait_text, "Approve in the chaveiro dialog to save…");

    settle(&mut model, &daemon, effects, now);
    let view = model.view(now).vault;
    assert_eq!(view.editor, None, "(saved): expected the form closed");
    assert_eq!(view.item_count, count + 1);
    assert_eq!(selected_name(&model, now), "Forgejo", "(saved): expected the new item selected");
    assert_eq!(view.notice, Some((Tone::Good, "Saved Forgejo.".to_owned())));
}

#[test]
fn an_edit_starts_from_the_listed_values_and_sends_only_the_change() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "gitlab");
    model.open_edit();
    let form = editor(&model, now);
    assert_eq!((form.name.as_str(), form.username.as_str()), ("GitLab", "ana.souza"));
    assert!(form.secrets.iter().all(|secret| secret.is_empty()), "(edit): expected no secret");
    assert!(!form.can_save, "(untouched edit): expected Save off");
    model.edit_login(LoginEdit::Username("ana".into()));
    let effects = model.save_form();
    let Job::WriteItem { what: ItemWrite::Edit { changes, .. }, .. } = the_job(&effects) else {
        panic!("(save): expected an edit");
    };
    assert_eq!(changes.touched(), ["username"], "(edit): expected only the user name sent");
    settle(&mut model, &daemon, effects, now);
    assert_eq!(model.view(now).vault.detail.map(|detail| detail.subtitle), Some("ana".to_owned()));
}

#[test]
fn an_edit_moves_the_item_to_the_folder_typed_and_an_older_agent_hides_the_input() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "slack");
    model.open_edit();
    let form = editor(&model, now);
    assert!(form.folder_shown, "(agent listing vault-folder): expected the folder input");
    assert_eq!(form.folder, "Work", "(edit): expected the listed folder");
    model.form_text("folder", -1, "Work/Chat".into());
    let effects = model.save_form();
    let Job::WriteItem { what: ItemWrite::Edit { changes, .. }, .. } = the_job(&effects) else {
        panic!("(save): expected an edit | received: {effects:?}");
    };
    assert_eq!(changes.touched(), ["folder"], "(edit): expected only the folder sent");
    assert_eq!(changes.folder.as_deref(), Some("Work/Chat"));
    settle(&mut model, &daemon, effects, now);
    assert_eq!(model.view(now).vault.editor, None, "(saved): expected the form closed");

    // An agent that writes but lists no folders.
    let (mut model, now) = writing_model(&daemon);
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != capability::FOLDER);
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    select_named(&mut model, "slack");
    model.open_edit();
    assert!(!editor(&model, now).folder_shown, "(older agent): expected no folder input");
}

#[test]
fn a_denied_save_keeps_the_form_and_says_so_calmly() {
    let daemon = fixture_with(|scenario| scenario.write_answers = vec!["deny".into()]);
    let (mut model, now) = writing_model(&daemon);
    model.open_new_login();
    model.edit_login(LoginEdit::Name("Mail".into()));
    let effects = model.save_form();
    settle(&mut model, &daemon, effects, now);
    let form = editor(&model, now);
    assert_eq!(form.outcome, Some((Tone::Neutral, "Not saved: denied in the dialog.".into())));
    assert!(form.can_save && !form.waiting, "(denied): expected the draft ready to save again");
}

#[test]
fn a_refused_item_has_its_buttons_off_up_front_and_a_conflict_says_to_sync() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "acme");
    let view = writes(&model, now);
    assert!(!view.can_edit && !view.can_trash, "(listed refusal): expected both buttons off");
    assert_eq!(
        view.blocked,
        "The agent will not change or trash this item here: (vault write): expected a personal \
         item | received: one of the organization Acme; change it in the web vault"
    );
    model.open_edit();
    assert_eq!(model.view(now).vault.editor, None, "(refused item): expected no form");

    select_named(&mut model, "hetzner");
    model.open_edit();
    model.edit_login(LoginEdit::Favorite(true));
    let effects = model.save_form();
    settle(&mut model, &daemon, effects, now);
    let (tone, text) = editor(&model, now).outcome.unwrap_or_default();
    assert_eq!(tone, Tone::Caution);
    assert!(text.contains("Sync (Ctrl+R)"), "(conflict): {text}");
}

#[test]
fn an_older_listing_says_nothing_and_a_refused_write_teaches_the_buttons() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = model_without_list(&daemon);
    // The same list from an agent older than the refusals it lists.
    let Ok(Response::VaultItems { mut items }) =
        daemon.call(&Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(vault-items): expected items");
    };
    for item in &mut items {
        item.edit_refusal = None;
        item.trash_refusal = None;
    }
    model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchItems,
            outcome: Ok(Response::VaultItems { items }),
        },
        now,
    );
    select_named(&mut model, "acme");
    assert!(writes(&model, now).can_edit, "(acme, older list): nothing says it is refused");
    model.open_edit();
    model.edit_login(LoginEdit::Favorite(true));
    // Answered here, not settled: a poll would bring the fixture's list back.
    let job = the_job(&model.save_form());
    let outcome = job.request().and_then(|request| daemon.call(&request));
    model.apply(Event::Finished { vault: None, job, outcome }, now);
    let (tone, text) = editor(&model, now).outcome.unwrap_or_default();
    assert_eq!(tone, Tone::Caution);
    assert!(text.contains("expected a personal item"), "(refused edit): {text}");
    model.close_form();
    let view = writes(&model, now);
    assert!(!view.can_edit && !view.can_trash, "(refused item): expected its buttons off");
    assert!(view.blocked.contains("organization Acme"), "(refused item): {}", view.blocked);
}

#[test]
fn a_listed_trash_refusal_alone_leaves_edit_on_and_says_which_write_is_off() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    let Ok(Response::VaultItems { mut items }) =
        daemon.call(&Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(vault-items): expected items");
    };
    for item in items.iter_mut().filter(|item| item.name == "GitLab") {
        item.trash_refusal = Some("(vault rm \"GitLab\"): kept by a policy".into());
    }
    model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchItems,
            outcome: Ok(Response::VaultItems { items }),
        },
        now,
    );
    select_named(&mut model, "gitlab");
    let view = writes(&model, now);
    assert!(view.can_edit && !view.can_trash, "(trash refused): {view:?}");
    assert_eq!(
        view.blocked,
        "The agent will not move this item to the trash here: kept by a policy"
    );
    assert!(model.trash_selected().is_empty(), "(trash refused): expected nothing sent");
}

#[test]
fn a_checkbox_field_is_shown_with_its_kind_and_a_new_one_is_written_as_one() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "aws");
    model.open_edit();
    let form = editor(&model, now);
    let kinds: Vec<(&str, &str)> =
        form.custom.iter().map(|field| (field.name.as_str(), field.kind_label.as_str())).collect();
    assert_eq!(
        kinds,
        [
            ("Account ID", "Text"),
            ("Recovery PIN", "Hidden"),
            ("Root MFA on", "Checkbox"),
            ("Sign-in alias", "Linked")
        ]
    );
    for edit in [
        LoginEdit::Custom(CustomEdit::Add),
        LoginEdit::Custom(CustomEdit::Name(4, "Billing alerts".into())),
        LoginEdit::Custom(CustomEdit::Kind(4, 2)),
        LoginEdit::Custom(CustomEdit::Check(4, 1)),
    ] {
        model.edit_login(edit);
    }
    let effects = model.save_form();
    let Job::WriteItem { what: ItemWrite::Edit { changes, .. }, .. } = the_job(&effects) else {
        panic!("(save): expected an edit");
    };
    let field = &changes.fields[0];
    assert_eq!(
        (field.name.as_str(), field.value.expose(), field.kind),
        ("Billing alerts", "true", Some(chaveiro_proto::VaultFieldKind::Boolean))
    );
    settle(&mut model, &daemon, effects, now);
    select_named(&mut model, "aws");
    model.open_edit();
    let listed =
        editor(&model, now).custom.into_iter().find(|field| field.name == "Billing alerts");
    assert_eq!(listed.map(|field| field.kind_label), Some("Checkbox".to_owned()));
}

#[test]
fn only_written_kinds_can_be_changed_and_a_trash_moves_the_selection_to_the_next_item() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "nubank conta");
    let view = writes(&model, now);
    assert!(
        !view.can_edit && !view.can_trash && view.blocked.starts_with("Only logins"),
        "(bank account): {view:?}"
    );
    assert!(model.trash_selected().is_empty());

    model.set_query("git");
    let names: Vec<String> = model
        .visible()
        .iter()
        .filter_map(|index| model.catalog().get(*index))
        .map(display_name)
        .collect();
    model.select_visible(1);
    let trashed = selected_name(&model, now);
    let effects = model.trash_selected();
    assert!(writes(&model, now).waiting);
    assert!(writes(&model, now).wait_text.contains(&format!("to move {trashed} to the trash")));
    settle(&mut model, &daemon, effects, now);
    assert_eq!(
        selected_name(&model, now),
        names[2],
        "(trash of {trashed}): expected the next item of {names:?} selected"
    );
    assert!(
        model
            .view(now)
            .vault
            .notice
            .is_some_and(|(_, text)| text.starts_with(&format!("Moved {trashed}"))),
    );
}

#[test]
fn a_remove_that_deleted_for_good_says_so_and_does_not_point_to_a_restore() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.set_query("git");
    model.select_visible(1);
    let removed = selected_name(&model, now);
    let job = the_job(&model.trash_selected());
    // The agent's answer for a database with no recycle bin.
    let answer = VaultWritten {
        item: removed.clone(),
        item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        sync_problem: None,
        deleted_for_good: true,
    };
    model.apply(
        Event::Finished { vault: None, job, outcome: Ok(Response::VaultWritten(answer)) },
        now,
    );
    let notice = model.view(now).vault.notice.map(|(_, text)| text);
    assert_eq!(
        notice.as_deref(),
        Some(format!("Deleted {removed} for good; it cannot be restored.").as_str()),
        "(notice after rm, no recycle bin): expected a permanent delete said as such"
    );
}

#[test]
fn a_vault_that_deletes_for_good_says_delete_before_the_dialog_and_not_trash() {
    let daemon = fixture_with(|scenario| scenario.trash_deletes_for_good = true);
    let (mut model, now) = writing_model(&daemon);
    model.set_query("git");
    model.select_visible(1);
    let removed = selected_name(&model, now);
    assert!(
        writes(&model, now).deletes_for_good,
        "(status of a vault with no recycle bin): expected the trash button worded as a delete"
    );

    model.trash_selected();
    let view = writes(&model, now);
    assert!(view.waiting, "(rm asked): expected the window to wait for the dialog");
    assert_eq!(
        view.wait_text,
        format!("Approve in the chaveiro dialog to delete {removed} for good…"),
        "(waiting line, no recycle bin): expected a delete for good, not a move to the trash"
    );

    // Withdrawn before the answer: the line that says nothing was moved says nothing was deleted.
    let withdrawn = model.withdraw_write();
    assert_eq!(withdrawn.len(), 1, "(withdraw): expected one withdrawal | received: {withdrawn:?}");
    let notice = model.view(now).vault.notice.map(|(_, text)| text);
    assert_eq!(notice.as_deref(), Some("Withdrawn: nothing deleted."), "(withdrawn rm)");

    // Asked again and approved: the answer says it was deleted, and the list drops it.
    let effects = model.trash_selected();
    settle(&mut model, &daemon, effects, now);
    let notice = model.view(now).vault.notice.map(|(_, text)| text);
    assert_eq!(
        notice.as_deref(),
        Some(format!("Deleted {removed} for good; it cannot be restored.").as_str()),
        "(notice after rm, no recycle bin)"
    );
}

#[test]
fn a_vault_with_a_trash_and_an_older_agent_keep_the_words_about_the_trash() {
    // The standard fixture's status never says the field: an agent older than it.
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.set_query("git");
    model.select_visible(1);
    let moved = selected_name(&model, now);
    assert!(
        !writes(&model, now).deletes_for_good,
        "(status without trash_deletes_for_good): expected a move to the trash"
    );
    model.trash_selected();
    assert_eq!(
        writes(&model, now).wait_text,
        format!("Approve in the chaveiro dialog to move {moved} to the trash…")
    );
    model.withdraw_write();
    let notice = model.view(now).vault.notice.map(|(_, text)| text);
    assert_eq!(notice.as_deref(), Some("Withdrawn: nothing moved to the trash."));
}

#[test]
fn a_delete_for_good_asked_with_the_master_password_says_so_in_its_waiting_line() {
    let daemon = fixture_with(|scenario| {
        scenario.trash_deletes_for_good = true;
        scenario.gate = Some("master".into());
    });
    let (mut model, now) = writing_model(&daemon);
    model.set_query("git");
    model.select_visible(1);
    let removed = selected_name(&model, now);
    model.trash_selected();
    assert_eq!(
        writes(&model, now).wait_text,
        format!("Type the master password in the chaveiro dialog to delete {removed} for good…"),
        "(waiting line, master gate, no recycle bin)"
    );
}

#[test]
fn a_delete_for_good_denied_in_the_dialog_is_not_called_a_move_to_the_trash() {
    let daemon = fixture_with(|scenario| {
        scenario.trash_deletes_for_good = true;
        scenario.write_answers = vec!["deny".into()];
    });
    let (mut model, now) = writing_model(&daemon);
    model.set_query("git");
    model.select_visible(1);
    let effects = model.trash_selected();
    settle(&mut model, &daemon, effects, now);
    let notice = model.view(now).vault.notice.map(|(_, text)| text);
    assert_eq!(
        notice.as_deref(),
        Some("Not deleted: denied in the dialog."),
        "(denied rm, no recycle bin)"
    );
}

#[test]
fn a_refused_delete_for_good_is_worded_as_a_delete() {
    let daemon = fixture_with(|scenario| scenario.trash_deletes_for_good = true);
    let (mut model, now) = writing_model(&daemon);
    let Ok(Response::VaultItems { mut items }) =
        daemon.call(&Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(vault-items): expected items");
    };
    for item in items.iter_mut().filter(|item| item.name == "GitLab") {
        item.trash_refusal = Some("(vault rm \"GitLab\"): kept by a policy".into());
    }
    model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchItems,
            outcome: Ok(Response::VaultItems { items }),
        },
        now,
    );
    select_named(&mut model, "gitlab");
    assert_eq!(
        writes(&model, now).blocked,
        "The agent will not delete this item for good here: kept by a policy",
        "(refused rm, no recycle bin)"
    );
}

#[test]
fn a_save_withdrawn_while_the_dialog_is_up_keeps_the_form_and_ignores_the_late_answer() {
    let daemon = fixture_with(|scenario| scenario.write_answers = vec!["deny".into()]);
    let (mut model, now) = writing_model(&daemon);
    model.open_new_login();
    model.edit_login(LoginEdit::Name("Mail".into()));
    let effects = model.save_form();
    let job = the_job(&effects);
    let write = job.write_number().unwrap_or_default();
    assert_eq!(model.close_form(), [Effect::Withdraw(write)], "(Escape while waiting)");
    let withdrawn = editor(&model, now).outcome.unwrap_or_default().1;
    assert!(withdrawn.starts_with("Withdrawn"), "{withdrawn}");
    // The answer of the hung-up call comes late, and changes nothing on screen.
    let late = Err(DaemonError::Failed("connection aborted".into()));
    model.apply(Event::Finished { vault: None, job, outcome: late }, now);
    assert_eq!(editor(&model, now).outcome.unwrap_or_default().1, withdrawn);
    // Escape again closes it.
    assert!(model.close_form().is_empty());
    assert_eq!(model.view(now).vault.editor, None);
}

#[test]
fn the_generator_fills_the_password_through_the_agent() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.open_new_login();
    let effects = model.edit_login(LoginEdit::Generator(true));
    let Job::GeneratePassword { rules, asked } = the_job(&effects) else {
        panic!("(open generator): expected a password asked for");
    };
    assert!(asked > 0 && rules == PasswordRules::default());
    settle(&mut model, &daemon, effects, now);
    assert_eq!(editor(&model, now).secrets[0].len(), 20);
    let effects = model.edit_login(LoginEdit::GeneratorLength(40));
    settle(&mut model, &daemon, effects, now);
    assert_eq!(editor(&model, now).secrets[0].len(), 40);
}

#[test]
fn a_vault_that_locks_or_a_window_that_hides_closes_an_idle_form() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.open_new_login();
    model.hide_to_tray();
    assert_eq!(model.view(now).vault.editor, None, "(tray): expected the form gone");
    model.show_again();
    model.open_new_login();
    daemon.call(&Request::VaultLock).unwrap();
    model.apply(poll_once(&daemon), now);
    assert_eq!(model.view(now).vault.editor, None, "(locked): expected the form gone");
}

// New SSH keys.

fn creator(model: &AppModel, now: Instant) -> crate::key_creator::KeyCreatorView {
    model.view(now).keys.creator.unwrap_or_else(|| panic!("(new key form): expected it open"))
}

#[test]
fn a_new_key_is_generated_by_the_agent_and_its_line_shown_with_whether_it_is_served() {
    let daemon = fixture_with(|_| {});
    let (mut model, clipboard, now) = new_model();
    let effects = model.apply(poll_once(&daemon), now);
    settle(&mut model, &daemon, effects, now);
    let count = model.keys().len();
    assert!(model.view(now).keys.can_create, "(unlocked vault): expected New key on");
    model.open_key_creator();
    assert!(!model.view(now).keys.can_create, "(form open): expected New key off");
    let form = creator(&model, now);
    assert!(form.policy.gates[1].selected, "(new key): expected the vault default, Confirm");
    model.edit_new_key(NewKeyEdit::Name("laptop".into()));
    model.edit_policy(PolicyEdit::Gate(0));
    let effects = model.save_new_key();
    let Job::CreateSshKey { key, .. } = the_job(&effects) else {
        panic!("(create): expected a new key job | received: {effects:?}");
    };
    assert_eq!(key.policy.gate.as_deref(), Some("none"));
    assert!(creator(&model, now).waiting);
    assert_eq!(
        model.view(now).keys.notice,
        Some((Tone::Neutral, "Answer the chaveiro dialog to create the key.".to_owned()))
    );

    settle(&mut model, &daemon, effects, now);
    let shown = creator(&model, now).created.unwrap_or_else(|| panic!("(created): expected it"));
    assert_eq!(shown.title, "Created laptop");
    assert!(shown.authorized_key.starts_with("ssh-ed25519 "), "{}", shown.authorized_key);
    assert_eq!(shown.served, "The agent serves it now.");
    assert_eq!(model.keys().len(), count + 1, "(created): expected the key in the list");
    model.copy_created_key(now);
    assert_eq!(clipboard.text(), Some(shown.authorized_key), "(Copy): expected the key line");
    assert!(!clipboard.sensitive(), "(public key): expected it copied as not secret");
    assert!(model.close_key_creator().is_empty());
    assert_eq!(model.view(now).keys.creator, None);
}

#[test]
fn an_import_sends_the_file_to_the_agent_and_a_wrong_passphrase_keeps_the_form() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    let keys = crate::key_creator::owner_only_keys::OwnerOnlyKeys::new("model-import");
    let path = keys.fixture("id_ed25519");
    model.open_key_creator();
    for edit in [
        NewKeyEdit::Source(1),
        NewKeyEdit::Path(path),
        NewKeyEdit::Passphrase("not the passphrase".into()),
    ] {
        model.edit_new_key(edit);
    }
    let effects = model.save_new_key();
    assert!(creator(&model, now).passphrase.is_empty(), "(sent): expected the passphrase gone");
    settle(&mut model, &daemon, effects, now);
    let (tone, text) = creator(&model, now).outcome.unwrap_or_default();
    assert_eq!(tone, Tone::Caution);
    assert!(text.contains("does not decrypt the key file. Type it again"), "{text}");

    model.edit_new_key(NewKeyEdit::Passphrase("correct horse battery staple".into()));
    let effects = model.save_new_key();
    settle(&mut model, &daemon, effects, now);
    let shown = creator(&model, now).created.unwrap_or_else(|| panic!("(imported): expected it"));
    // The fixture reads no comment: with no name typed, the file names the key.
    assert_eq!(shown.title, "Created id_ed25519", "(no name typed): expected the file's name");
}

#[test]
fn an_agent_that_does_not_list_key_files_offers_generate_only() {
    let daemon = fixture_with(|_| {});
    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != capability::IMPORT_KEY_FILE);
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    model.open_key_creator();
    model.edit_new_key(NewKeyEdit::Source(1));
    let form = creator(&model, now);
    assert!(!form.import && !form.sources[1].enabled, "(no import-file): {form:?}");
}

#[test]
fn a_new_key_takes_a_folder_only_from_an_agent_that_lists_it() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.open_key_creator();
    assert!(creator(&model, now).folder_shown, "(agent lists it): expected the folder input");
    model.edit_new_key(NewKeyEdit::Name("laptop".into()));
    model.edit_new_key(NewKeyEdit::Folder("Work/Servers".into()));
    let effects = model.save_new_key();
    let Job::CreateSshKey { key, .. } = the_job(&effects) else {
        panic!("(create): expected a new key job | received: {effects:?}");
    };
    assert_eq!(key.folder.as_deref(), Some("Work/Servers"));

    let (mut model, _, now) = new_model();
    let Event::Polled { mut status, keys, .. } = poll_once(&daemon) else {
        panic!("(poll): expected the fixture to answer");
    };
    if let Some(listed) = &mut status.capabilities {
        listed.retain(|name| name != capability::NEW_KEY_FOLDER);
    }
    model.apply(Event::Polled { status, keys, items: None }, now);
    model.open_key_creator();
    assert!(
        !creator(&model, now).folder_shown,
        "(agent without {}): expected no folder input",
        capability::NEW_KEY_FOLDER
    );
}

#[test]
fn a_denied_or_withdrawn_new_key_keeps_the_form_and_an_older_agent_offers_none() {
    let daemon = fixture_with(|scenario| scenario.write_answers = vec!["deny".into()]);
    let (mut model, now) = writing_model(&daemon);
    model.open_key_creator();
    model.edit_new_key(NewKeyEdit::Name("laptop".into()));
    let effects = model.save_new_key();
    settle(&mut model, &daemon, effects, now);
    let form = creator(&model, now);
    assert_eq!(form.outcome, Some((Tone::Neutral, "Not created: denied in the dialog.".into())));
    assert!(form.can_save);

    let effects = model.save_new_key();
    let write = the_job(&effects).write_number().unwrap_or_default();
    assert_eq!(model.close_key_creator(), [Effect::Withdraw(write)], "(Escape while waiting)");
    assert!(creator(&model, now).outcome.is_some_and(|(_, text)| text.starts_with("Withdrawn")));

    // An agent older than writes fails the one-shot check: no New key at all.
    let old = fixture("old-agent");
    let (model, now) = writing_model(&old);
    let keys = model.view(now).keys;
    assert!(!keys.can_create && keys.create_blocked.contains("older than the window"), "{keys:?}");

    // One that writes logins but lists nothing: the Create's answer says it is too old.
    let (mut model, now) = model_without_list(&daemon);
    assert!(model.view(now).keys.can_create, "(no list): expected New key on until told");
    model.open_key_creator();
    model.edit_new_key(NewKeyEdit::Name("laptop".into()));
    let job = the_job(&model.save_new_key());
    let unknown = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::UnknownRequest,
        "(request): expected a request this agent knows | received: vault-create-ssh-key",
    )));
    model.apply(Event::Finished { vault: None, job, outcome: unknown }, now);
    let (tone, text) = creator(&model, now).outcome.unwrap_or_default();
    assert!(tone == Tone::Caution && text.contains("older than this window"), "{text}");
    model.close_key_creator();
    let keys = model.view(now).keys;
    assert!(!keys.can_create && keys.create_blocked.contains("older than the window"));
    model.open_key_creator();
    assert_eq!(model.view(now).keys.creator, None);
}

#[test]
fn a_locked_vault_offers_no_new_key_and_one_editor_opens_at_a_time() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.open_key_creator();
    model.open_policy_editor(key_index(&model, "infra"));
    let keys = model.view(now).keys;
    assert!(keys.editor.is_some() && keys.creator.is_none(), "(policy editor): expected it alone");
    model.open_key_creator();
    let keys = model.view(now).keys;
    assert!(keys.editor.is_none() && keys.creator.is_some(), "(new key): expected it alone");

    daemon.call(&Request::VaultLock).unwrap();
    model.apply(poll_once(&daemon), now);
    let keys = model.view(now).keys;
    assert_eq!(keys.creator, None, "(locked): expected the form gone with its passphrase");
    assert_eq!(keys.create_blocked, "Unlock the vault to create or import an SSH key.");
}

fn item_form(model: &AppModel, now: Instant) -> crate::item_editor::ItemEditorView {
    model.view(now).vault.item_editor.unwrap_or_else(|| panic!("(item form): expected it open"))
}

/// Types `text` into the field `key` of the open item form.
fn type_into(model: &mut AppModel, kind: ItemKind, key: &str, text: &str) {
    let edit = ItemEdit::typed(kind, key, text.to_owned())
        .unwrap_or_else(|| panic!("({kind:?} form): expected a field {key}"));
    model.edit_item(edit);
}

#[test]
fn a_new_card_is_written_by_its_own_request_and_selected_once_listed() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    model.open_new_item(ItemKind::Card);
    assert!(model.view(now).vault.editor.is_none(), "(new card): expected no login form");
    let form = item_form(&model, now);
    assert_eq!((form.kind, form.editing), (ItemKind::Card, false));
    model.edit_item(ItemEdit::Name("Inter Visa".into()));
    type_into(&mut model, ItemKind::Card, "number", "4111 1111 1111 1111");
    type_into(&mut model, ItemKind::Card, "exp_month", "7");
    let effects = model.save_form();
    let Job::WriteItem { what, .. } = the_job(&effects) else {
        panic!("(save): expected a write | received: {effects:?}");
    };
    assert!(
        matches!(what.request(), Request::VaultCreateCard { .. }),
        "(new card): expected vault-create-card | received: {:?}",
        what.request().name()
    );
    settle(&mut model, &daemon, effects, now);
    assert!(model.view(now).vault.item_editor.is_none(), "(saved): expected the form closed");
    assert_eq!(selected_name(&model, now), "Inter Visa");
}

#[test]
fn editing_a_card_opens_its_own_form_with_the_listed_brand_and_secrets_unchanged() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "itaú visa");
    model.open_edit();
    let form = item_form(&model, now);
    assert_eq!((form.kind, form.editing, form.name.as_str()), (ItemKind::Card, true, "Itaú Visa"));
    let brand = form.fields.iter().find(|field| field.key == "brand");
    assert_eq!(
        brand.map(|field| field.choices.get(field.choice).cloned()),
        Some(Some("Visa".to_owned())),
        "(card listed as \"Visa, *0187\"): expected the brand Visa chosen"
    );
    // The plain fields come from the listing; only the secrets stay unknown.
    let cardholder = form.fields.iter().find(|field| field.key == "cardholder_name");
    assert_eq!(cardholder.map(|field| field.value.as_str()), Some("ANA P SOUZA"));
    let number = form.fields.iter().find(|field| field.key == "number");
    assert!(
        number.is_some_and(|field| field.secret && field.value.is_empty() && field.can_clear),
        "(number on file): expected an empty secret that can be cleared | received: {number:?}"
    );
    // Only a changed name is sent; the secrets stay as they are.
    model.edit_item(ItemEdit::Name("Itaú Visa Platinum".into()));
    let effects = model.save_form();
    let Job::WriteItem { what, .. } = the_job(&effects) else { panic!("expected a write") };
    let Request::VaultEditCard { changes, .. } = what.request() else {
        panic!("(card edit): expected vault-edit-card | received: {:?}", what.request().name());
    };
    assert_eq!(changes.touched(), ["name"]);
    settle(&mut model, &daemon, effects, now);
    assert_eq!(selected_name(&model, now), "Itaú Visa Platinum");
}

#[test]
fn the_custom_fields_of_a_card_are_edited_through_the_forms_callbacks_and_saved() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "itaú visa");
    model.open_edit();
    let listed: Vec<(String, String)> = item_form(&model, now)
        .custom
        .into_iter()
        .map(|field| (field.name, field.kind_label))
        .collect();
    assert_eq!(
        listed,
        [
            ("PIN".to_owned(), "Hidden".to_owned()),
            ("Contactless".to_owned(), "Checkbox".to_owned()),
            ("Number again".to_owned(), "Linked".to_owned()),
        ],
        "(Itaú Visa): expected its fields with their kinds"
    );

    // The callbacks the window calls, with the item form open.
    model.form_text("custom-value", 0, "1357".into());
    model.form_choose("custom-check", 1, 2);
    model.form_row("custom", None);
    model.form_text("custom-name", 3, "Bank".into());
    model.form_text("custom-value", 3, "Itaú".into());
    model.form_row("custom", Some(2));
    assert_eq!(item_form(&model, now).custom.len(), 4, "(linked field): expected it kept");

    let effects = model.save_form();
    let Job::WriteItem { what, .. } = the_job(&effects) else { panic!("expected a write") };
    let Request::VaultEditCard { changes, .. } = what.request() else {
        panic!("(card edit): expected vault-edit-card | received: {:?}", what.request().name());
    };
    let written: Vec<(&str, &str)> =
        changes.fields.iter().map(|field| (field.name.as_str(), field.value.expose())).collect();
    assert_eq!(written, [("PIN", "1357"), ("Contactless", "false"), ("Bank", "Itaú")]);
    assert!(changes.remove_fields.is_empty(), "(linked field): expected no removal");
    settle(&mut model, &daemon, effects, now);

    select_named(&mut model, "itaú visa");
    model.open_edit();
    let names: Vec<String> =
        item_form(&model, now).custom.into_iter().map(|field| field.name).collect();
    assert_eq!(names, ["PIN", "Contactless", "Number again", "Bank"], "(after save)");
}

#[test]
fn moving_an_identitys_custom_field_saves_the_new_order() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "ana souza");
    model.open_edit();
    let form = item_form(&model, now);
    assert!(
        form.custom.iter().all(|field| field.movable),
        "(agent lists vault-field-order): expected movable fields | received: {:?}",
        form.custom
    );

    model.form_move("custom", 1, false);
    let form = item_form(&model, now);
    assert_eq!(form.summary, "Save changes to: custom field order.");

    let effects = model.save_form();
    let Job::WriteItem { what, .. } = the_job(&effects) else { panic!("expected a write") };
    let Request::VaultEditIdentity { changes, .. } = what.request() else {
        panic!(
            "(identity edit): expected vault-edit-identity | received: {:?}",
            what.request().name()
        );
    };
    assert_eq!(changes.touched(), ["field_order"]);
    assert_eq!(changes.field_order, Some(vec!["Blood type".to_owned(), "CPF".to_owned()]));
    settle(&mut model, &daemon, effects, now);

    select_named(&mut model, "ana souza");
    model.open_edit();
    let names: Vec<String> =
        item_form(&model, now).custom.into_iter().map(|field| field.name).collect();
    assert_eq!(names, ["Blood type", "CPF"], "(after save): expected the new order listed");
}

#[test]
fn the_new_menu_offers_only_the_kinds_the_agent_creates() {
    let daemon = fixture_with(|_| {});
    let (model, now) = writing_model(&daemon);
    assert_eq!(writes(&model, now).can_create_kinds, [true, true, true]);
    assert!(model.view(now).vault.trash_offered);

    let old = fixture_with(|scenario| scenario.without_item_types = true);
    let (mut model, now) = writing_model(&old);
    let view = writes(&model, now);
    assert_eq!(view.can_create_kinds, [false, false, false], "(older agent): {view:?}");
    assert!(!view.can_restore && view.can_create, "(older agent): {view:?}");
    assert!(!model.view(now).vault.trash_offered);
    model.open_new_item(ItemKind::Note);
    assert!(model.view(now).vault.item_editor.is_none(), "(older agent): expected no note form");
    assert!(model.show_trash(true).is_empty(), "(older agent): expected no trash fetched");
    select_named(&mut model, "itaú visa");
    let view = writes(&model, now);
    assert!(!view.can_edit && !view.can_trash, "(older agent, card): {view:?}");
}

#[test]
fn the_trash_lists_its_items_and_a_restore_brings_one_back_selected() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    let in_vault = model.view(now).vault.item_count;
    let effects = model.show_trash(true);
    assert_eq!(effects, [Effect::Run(Job::FetchTrash)]);
    settle(&mut model, &daemon, effects, now);
    let view = model.view(now).vault;
    assert!(view.trash_shown, "(trash): expected it shown");
    assert_eq!(view.item_count, 4, "(standard trash): expected its four items");
    assert_eq!(
        view.vault_item_count, in_vault,
        "(trash shown): expected the sidebar to keep the vault's own count"
    );
    assert!(
        view.detail.as_ref().is_some_and(|detail| detail.fields.is_empty()),
        "(trash): expected no fields offered"
    );
    model.open_new_item(ItemKind::Note);
    assert!(model.view(now).vault.item_editor.is_none(), "(trash): expected no new item");

    // An SSH key comes back the same way as any other item.
    select_named(&mut model, "laptop-2019");
    let effects = model.restore_selected();
    assert!(writes(&model, now).wait_text.contains("to restore laptop-2019"));
    settle(&mut model, &daemon, effects, now);
    let view = model.view(now).vault;
    assert!(!view.trash_shown, "(restored): expected the vault's items back");
    assert_eq!(selected_name(&model, now), "laptop-2019");
    assert!(
        view.notice.as_ref().is_some_and(|(_, text)| text.contains("Restored laptop-2019.")),
        "(restored): expected the notice to say so | received: {:?}",
        view.notice
    );

    // Leaving the trash puts the vault's list back as it was.
    let fetched = model.show_trash(true);
    settle(&mut model, &daemon, fetched, now);
    assert_eq!(model.view(now).vault.item_count, 3);
    assert!(model.show_trash(false).is_empty());
    assert!(!model.view(now).vault.trash_shown);
}

#[test]
fn a_trashed_note_can_be_restored_from_the_folder_choice() {
    let daemon = fixture_with(|_| {});
    let (mut model, now) = writing_model(&daemon);
    select_named(&mut model, "wi-fi");
    assert!(writes(&model, now).can_trash);
    let trashed = model.trash_selected();
    settle(&mut model, &daemon, trashed, now);
    model.set_query("");
    let trash_choice = model.view(now).vault.folder_choices.len() - 1;
    let fetched = model.choose_folder(trash_choice);
    settle(&mut model, &daemon, fetched, now);
    select_named(&mut model, "wi-fi");
    let restored = model.restore_selected();
    settle(&mut model, &daemon, restored, now);
    assert_eq!(selected_name(&model, now), "Wi-Fi at home");
}

/// A model over the `large` fixture's 5,000 items, spread over `folders` folders (none for
/// zero) with a sixth of them in no folder, the way a vault that uses folders looks.
fn large_model(folders: usize) -> (AppModel, Instant) {
    let daemon = fixture("large");
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&daemon), now);
    let Ok(Response::VaultItems { mut items }) =
        daemon.call(&Request::VaultItems { search: None, prompt: false })
    else {
        panic!("(large fixture): expected its items");
    };
    if folders > 0 {
        for (index, item) in items.iter_mut().enumerate() {
            // Mixed case, so the folder sort has to fold it.
            item.folder = (index % 6 != 5).then(|| format!("Folder {}", index % folders));
        }
    }
    model.apply(
        Event::Finished {
            vault: None,
            job: Job::FetchItems,
            outcome: Ok(Response::VaultItems { items }),
        },
        now,
    );
    (model, now)
}

/// Runs `work` `runs` times and prints the mean, in microseconds.
fn mean_micros(label: &str, runs: u32, mut work: impl FnMut()) -> f64 {
    work();
    let started = Instant::now();
    for _ in 0..runs {
        work();
    }
    let micros = started.elapsed().as_secs_f64() * 1e6 / f64::from(runs);
    eprintln!("{label:<58} {micros:>10.1} us");
    micros
}

/// Not a check: prints what the window's refresh asks of the model on a 5,000-item vault.
/// Every keystroke and every countdown tick ends in a refresh, which reads the whole view.
/// Run it in release mode:
/// `cargo test --release -p chaveiro-gui refresh_cost -- --ignored --nocapture`.
#[test]
#[ignore = "a benchmark: it prints timings and asserts none"]
fn refresh_cost_on_a_large_vault() {
    for folders in [0, 40] {
        let (mut model, now) = large_model(folders);
        eprintln!("-- 5000 items, {folders} folders");
        mean_micros("view (one refresh)", 2000, || {
            std::hint::black_box(model.view(now));
        });
        mean_micros("folder choices (part of the view)", 2000, || {
            std::hint::black_box(model.listed_folder_choices());
        });
        // The selected item sits far down the listing, where finding it by id costs most.
        model.move_selection(i32::MAX);
        mean_micros("view, last item selected", 2000, || {
            std::hint::black_box(model.view(now));
        });
        model.move_selection(i32::MIN);
        let mut longer = false;
        mean_micros("keystroke: set_query + view", 500, || {
            longer = !longer;
            model.set_query(if longer { "alpha 1" } else { "alpha" });
            std::hint::black_box(model.view(now));
        });
        model.set_query("");
        mean_micros("countdown tick: tick + view", 2000, || {
            std::hint::black_box(model.tick(now));
            std::hint::black_box(model.view(now));
        });
    }
}

/// Answers `job` of the Settings page as the fixture would.
fn finish_settings_job(
    model: &mut AppModel,
    daemon: &FixtureDaemon,
    job: Job,
    now: Instant,
) -> Vec<Effect> {
    let outcome = job.request().and_then(|request| daemon.call(&request));
    model.apply(Event::Finished { vault: None, job, outcome }, now)
}

#[test]
fn the_settings_page_reads_when_it_opens_and_saves_through_the_agent() {
    use crate::settings_page::{SettingRowKind, SettingsInput, SettingsScreen};
    use chaveiro_proto::{SettingEdit, SettingValue};

    let (mut model, daemon, now) = polled_model();
    assert_eq!(
        model.select_section(Section::Settings),
        [Effect::PollNow, Effect::Run(Job::FetchSettings)],
        "(Settings opened): expected the settings read"
    );
    finish_settings_job(&mut model, &daemon, Job::FetchSettings, now);
    let view = model.view(now).settings;
    assert_eq!(view.screen, SettingsScreen::Ready);
    let Some(capture) =
        view.rows.iter().position(|row| row.kind == SettingRowKind::Toggle && !row.on)
    else {
        panic!("(settings rows): expected a toggle that is off | received: {:?}", view.rows)
    };
    model.edit_setting(capture, SettingsInput::Flag(true));
    let edits = vec![SettingEdit {
        setting: "agent.allow_screen_capture".into(),
        value: Some(SettingValue::Flag(true)),
    }];
    assert_eq!(model.save_settings(), [Effect::Run(Job::SetSettings { edits: edits.clone() })]);
    assert!(model.view(now).settings.saving, "(save sent): expected the page to wait");
    assert_eq!(
        finish_settings_job(&mut model, &daemon, Job::SetSettings { edits }, now),
        [Effect::PollNow]
    );
    let view = model.view(now).settings;
    assert!(view.changes.is_empty(), "(saved): expected nothing left | received: {view:?}");
    assert!(view.rows[capture].on, "(saved): expected the saved value on screen");
}

#[test]
fn a_reload_reads_the_settings_again_only_while_the_page_is_up() {
    let (mut model, daemon, now) = polled_model();
    model.select_section(Section::Settings);
    finish_settings_job(&mut model, &daemon, Job::FetchSettings, now);
    assert_eq!(
        model.apply(Event::Changed(DaemonEvent::Reloaded), now),
        [Effect::PollNow, Effect::Run(Job::FetchSettings)],
        "(reload, page up): expected the settings read again"
    );
    finish_settings_job(&mut model, &daemon, Job::FetchSettings, now);
    model.select_section(Section::Vault);
    assert_eq!(
        model.apply(Event::Changed(DaemonEvent::Reloaded), now),
        [Effect::PollNow],
        "(reload, page hidden): expected no read until it opens"
    );
    assert_eq!(
        model.select_section(Section::Settings),
        [Effect::PollNow, Effect::Run(Job::FetchSettings)],
        "(page opened after a reload): expected the settings read"
    );
}

/// So may the items and the age limit of quick unlock: the poll that follows reads them.
#[test]
fn a_subscription_that_opens_again_reads_the_items_and_quick_unlock_again() {
    let (mut model, _, now) = unlocked_model();
    let daemon = fixture("vault");
    model.apply(Event::Watching { window: false }, now);
    let reads = [Effect::Run(Job::FetchQuickUnlock), Effect::Run(Job::FetchItems)];
    let steady = model.apply(poll_once(&daemon), now);
    assert!(
        reads.iter().all(|read| !steady.contains(read)),
        "(subscribed, nothing changed): expected no read | received: {steady:?}"
    );

    model.apply(Event::WatchEnded, now);
    model.apply(Event::Watching { window: false }, now);
    let effects = model.apply(poll_once(&daemon), now);

    assert!(
        reads.iter().all(|read| effects.contains(read)),
        "(poll after subscribing again): expected {reads:?} | received: {effects:?}"
    );
}

/// The configuration may have changed while the window heard nothing of it.
#[test]
fn a_subscription_that_opens_again_reads_the_settings_again() {
    let (mut model, daemon, now) = polled_model();
    model.apply(Event::Watching { window: false }, now);
    model.select_section(Section::Settings);
    finish_settings_job(&mut model, &daemon, Job::FetchSettings, now);
    model.apply(Event::WatchEnded, now);

    let effects = model.apply(Event::Watching { window: false }, now);

    assert_eq!(
        effects,
        [Effect::PollNow, Effect::Run(Job::FetchSettings)],
        "(subscribed again, page up): expected the settings read again | received: {effects:?}"
    );
}

#[test]
fn a_protected_item_says_it_asks_for_the_master_password() {
    let (mut model, _, now) = unlocked_model();

    select_named(&mut model, "Server rack combination");

    let words = model.view(now).vault.detail.map(|detail| detail.kind_words);
    assert_eq!(
        words.as_deref(),
        Some("Note, asks for the master password"),
        "(detail of a protected item): expected it said | received: {words:?}"
    );
}

#[test]
fn an_ended_session_offers_a_login_that_a_cancel_leaves_in_place() {
    for state in [VaultState::Locked, VaultState::Unlocked] {
        let (mut model, _, now) = new_model();
        // The model saw the vault logged out first, with no email to log in to.
        let Event::Polled { mut status, keys, .. } = poll_once(&fixture("login-required")) else {
            panic!("expected a poll")
        };
        let mut logged_out = status.clone();
        if let Some(vault) = &mut logged_out.vault {
            vault.state = VaultState::LoggedOut;
            vault.account = None;
            vault.configured_email = None;
        }
        model.apply(Event::Polled { status: logged_out, keys: keys.clone(), items: None }, now);
        assert_eq!(model.view(now).footer.relogin, None, "(logged out): it has its own form");
        if let Some(vault) = &mut status.vault {
            vault.state = state;
        }
        model.apply(Event::Polled { status, keys, items: None }, now);

        let offered = model.view(now).footer.relogin;
        assert_eq!(
            offered.as_deref(),
            Some("The server wants a new login before it syncs again."),
            "({state:?}): expected a login offered | received: {offered:?}"
        );
        assert_eq!(model.login(""), [Effect::Run(Job::Login { email: None })], "({state:?})");

        let cancelled = Err(DaemonError::Refused(ControlError::new(
            ErrorCode::NotApproved,
            "(vault login): expected the master password | received: a cancel",
        )));
        model.apply(
            Event::Finished { vault: None, job: Job::Login { email: None }, outcome: cancelled },
            now,
        );
        assert_eq!(model.vault_state(), Some(state), "(after a cancel): expected it as it was");
        assert!(model.view(now).footer.relogin.is_some(), "(after a cancel): still offered");
    }
}

#[test]
fn an_address_is_opened_only_when_it_is_the_selected_items_and_a_web_address() {
    let (mut model, _, now) = unlocked_model();
    select_named(&mut model, "fastmail");
    let shown = model.view(now).vault.detail.map(|detail| detail.addresses.clone());
    assert_eq!(
        shown,
        Some(vec!["https://app.fastmail.com".to_owned()]),
        "(addresses of Fastmail): expected its web address | received: {shown:?}"
    );

    let opened = model.open_address("https://app.fastmail.com");
    assert!(
        matches!(&opened[..], [Effect::OpenAddress(address)] if address.as_str() == "https://app.fastmail.com/"),
        "(open Fastmail's address): expected it opened | received: {opened:?}"
    );
    for other in ["https://gitlab.com", "file:///etc/passwd", ""] {
        let effects = model.open_address(other);
        assert!(effects.is_empty(), "(open {other:?}): expected nothing | received: {effects:?}");
    }
}

#[test]
fn an_address_the_system_cannot_open_says_why() {
    let (mut model, _, now) = unlocked_model();
    model.apply(Event::AddressNotOpened { message: "xdg-open: exit status: 3".into() }, now);
    assert_eq!(
        model.view(now).toast,
        (Tone::Danger, "Could not open the address: xdg-open: exit status: 3".to_owned())
    );
}

/// A model on the screen of an agent without a vault.
fn model_without_vault() -> (AppModel, FixtureDaemon, Instant) {
    let daemon = fixture("no-vault");
    let (mut model, _, now) = new_model();
    model.apply(poll_once(&daemon), now);
    (model, daemon, now)
}

/// Carries out the job `effects` asks for and gives what follows.
fn run_setup_step(
    model: &mut AppModel,
    daemon: &FixtureDaemon,
    effects: &[Effect],
    now: Instant,
) -> Vec<Effect> {
    let [Effect::Run(job)] = effects else {
        panic!("(setup): expected one job to run | received: {effects:?}");
    };
    answer(model, daemon, job, now)
}

#[test]
fn a_new_database_is_made_then_set_up_and_the_unlock_follows_on_the_same_screen() {
    let (mut model, daemon, now) = model_without_vault();
    assert!(model.view(now).vault.setup_offered, "(no vault): expected the form");
    let path = std::env::temp_dir().join("new.kdbx").to_string_lossy().into_owned();

    let creating = model.set_up_vault(2, &path, "");
    assert_eq!(model.view(now).vault.busy, Some(VaultAction::SetUp(true)));
    let adding = run_setup_step(&mut model, &daemon, &creating, now);
    assert_eq!(model.view(now).vault.busy, Some(VaultAction::SetUp(false)), "(made)");
    let after = run_setup_step(&mut model, &daemon, &adding, now);
    assert_eq!(after, [Effect::PollNow], "(set up): expected a poll");
    model.apply(poll_once(&daemon), now);

    let view = model.view(now).vault;
    assert_eq!(view.screen, VaultScreen::Locked, "(database set up): {view:?}");
    assert_eq!((view.busy, view.setup_offered), (None, false), "(form gone)");
}

#[test]
fn a_server_is_set_up_and_its_login_follows() {
    let (mut model, daemon, now) = model_without_vault();
    let adding = model.set_up_vault(0, "https://vault.example.com", "ana@example.com");
    run_setup_step(&mut model, &daemon, &adding, now);
    model.apply(poll_once(&daemon), now);
    assert_eq!(model.view(now).vault.screen, VaultScreen::LoggedOut);
}

#[test]
fn a_form_that_cannot_be_sent_says_why_and_sends_nothing() {
    let (mut model, _, now) = model_without_vault();
    assert!(model.set_up_vault(1, "  ", "").is_empty(), "(empty path): expected nothing sent");
    let notice = model.view(now).vault.notice.map(|(_, words)| words).unwrap_or_default();
    assert!(notice.contains("path"), "(empty path): received: {notice:?}");

    let (mut unlocked, _, _) = unlocked_model();
    assert!(
        unlocked.set_up_vault(0, "https://v.example", "").is_empty(),
        "(agent with a vault): expected nothing sent"
    );
}

#[test]
fn a_setup_that_fails_after_the_database_was_made_says_the_file_is_there() {
    let (mut model, daemon, now) = model_without_vault();
    let path = std::env::temp_dir().join("new.kdbx").to_string_lossy().into_owned();
    let creating = model.set_up_vault(2, &path, "");
    let adding = run_setup_step(&mut model, &daemon, &creating, now);
    let [Effect::Run(job)] = adding.as_slice() else { panic!("(setup job): {adding:?}") };
    let denied = Err(DaemonError::Refused(ControlError::new(
        ErrorCode::NotApproved,
        "(vault setup): expected an approval | received: denied",
    )));
    model.apply(Event::Finished { vault: None, job: job.clone(), outcome: denied }, now);

    let view = model.view(now).vault;
    let (tone, words) = view.notice.unwrap_or_default();
    assert_eq!(tone, Tone::Neutral, "(denied): expected no alarm");
    assert!(words.contains("existing KeePass file"), "(denied): received: {words:?}");
    assert_eq!(view.busy, None);
}

#[test]
fn an_agent_older_than_the_setup_keeps_the_words_to_edit_the_file() {
    let (mut model, daemon, now) = model_without_vault();
    model.apply(poll_without_list(&daemon), now);
    let view = model.view(now).vault;
    assert!(!view.setup_offered, "(older agent): expected no form");
    assert_eq!(view.heading, "No vault configured");
    assert!(model.set_up_vault(0, "https://v.example", "").is_empty());
}

/// A poll of the `vault` fixture by an agent whose configuration names `shortcut`.
fn poll_with_shortcut(daemon: &FixtureDaemon, shortcut: Option<&str>) -> Event {
    let mut event = poll_once(daemon);
    if let Event::Polled { status, .. } = &mut event {
        status.window_shortcut = shortcut.map(str::to_owned);
    }
    event
}

/// The shortcuts `effects` ask the system for.
fn shortcuts_asked(effects: &[Effect]) -> Vec<Option<String>> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::SetShortcut(wanted) => Some(wanted.map(|shortcut| shortcut.to_string())),
            _ => None,
        })
        .collect()
}

#[test]
fn only_the_agents_window_asks_for_the_shortcut_and_asks_again_while_another_holds_it() {
    let daemon = fixture("vault");
    let poll = || poll_with_shortcut(&daemon, Some("ctrl+alt+k"));
    let (mut model, _, now) = new_model();
    let asked = shortcuts_asked(&model.apply(poll(), now));
    assert!(asked.is_empty(), "(a window the agent did not start): received: {asked:?}");

    model.apply(Event::Watching { window: true }, now);
    let shortcut: Shortcut = "Ctrl+Alt+K".parse().unwrap();
    let asked = shortcuts_asked(&model.apply(poll(), now));
    assert!(asked.is_empty(), "(asked once already): received: {asked:?}");

    model.apply(Event::ShortcutHeld { shortcut, outcome: Err(ShortcutError::Taken) }, now);
    let asked = shortcuts_asked(&model.apply(poll(), now));
    assert_eq!(asked, [Some("Ctrl+Alt+K".to_owned())], "(held by another): asked again");

    model.apply(Event::ShortcutHeld { shortcut, outcome: Ok(()) }, now);
    let asked = shortcuts_asked(&model.apply(poll(), now));
    assert!(asked.is_empty(), "(held): received: {asked:?}");

    let asked = shortcuts_asked(&model.apply(poll_with_shortcut(&daemon, None), now));
    assert_eq!(asked, [None], "(turned off): expected it let go");
}

/// The daemon's window over the `vault` fixture, asking for Ctrl+Alt+K, and the shortcut.
fn window_asking_for_a_shortcut() -> (AppModel, FixtureDaemon, Shortcut, Instant) {
    let daemon = fixture("vault");
    let (mut model, _, now) = new_model();
    model.apply(Event::Watching { window: true }, now);
    let effects = model.apply(poll_with_shortcut(&daemon, Some("ctrl+alt+k")), now);
    assert_eq!(shortcuts_asked(&effects), [Some("Ctrl+Alt+K".to_owned())], "(first poll)");
    (model, daemon, "Ctrl+Alt+K".parse().unwrap(), now)
}

#[test]
fn a_taken_shortcut_is_not_asked_for_again_by_its_own_answer() {
    let (mut model, _, shortcut, now) = window_asking_for_a_shortcut();

    let taken = Event::ShortcutHeld { shortcut, outcome: Err(ShortcutError::Taken) };
    let asked = shortcuts_asked(&model.apply(taken, now));

    assert!(asked.is_empty(), "(held by another): expected no ask at once | received: {asked:?}");
    let asked = shortcuts_asked(&model.apply(Event::WatchEnded, now));
    assert_eq!(asked, [None], "(no longer the window): expected it let go");
}

#[test]
fn a_hidden_window_asks_again_for_a_taken_shortcut_a_few_times_on_the_clock() {
    let (mut model, daemon, shortcut, mut now) = window_asking_for_a_shortcut();
    model.hide_to_tray();
    let taken = || Event::ShortcutHeld { shortcut, outcome: Err(ShortcutError::Taken) };

    let waits: Vec<Duration> = (0..).map_while(shortcut_retry_wait).collect();
    let all: Duration = waits.iter().sum();
    assert!(
        all < Duration::from_secs(10),
        "(retries): expected seconds in all | received: {all:?}"
    );
    for (attempt, wait) in waits.into_iter().enumerate() {
        model.apply(taken(), now);
        assert_eq!(model.next_deadline(now), Some(now + wait), "(retry {attempt}): its time");
        let early = shortcuts_asked(&model.tick(now + wait - Duration::from_millis(1)));
        assert!(early.is_empty(), "(retry {attempt}, early): received: {early:?}");
        now += wait;
        let asked = shortcuts_asked(&model.tick(now));
        assert_eq!(asked, [Some("Ctrl+Alt+K".to_owned())], "(retry {attempt}): expected one ask");
    }
    model.apply(taken(), now);
    assert_eq!(model.next_deadline(now), None, "(retries spent): expected no more on the clock");

    // Still reported, and still asked for when the agent's status is read.
    model.show_again();
    model.select_section(Section::Settings);
    finish_settings_job(&mut model, &daemon, Job::FetchSettings, now);
    let rows = format!("{:?}", model.view(now).settings.rows);
    assert!(rows.contains("Another program holds Ctrl+Alt+K"), "(Settings): received: {rows}");
    let asked = shortcuts_asked(&model.apply(poll_with_shortcut(&daemon, Some("ctrl+alt+k")), now));
    assert_eq!(asked, [Some("Ctrl+Alt+K".to_owned())], "(status read): expected an ask");
}

#[test]
fn a_shortcut_due_as_a_code_expires_is_asked_for_beside_the_new_code() {
    let (mut model, now) = unlocked_model_with(|_| {});
    model.apply(Event::Watching { window: true }, now);
    model.apply(poll_with_shortcut(&fixture("vault"), Some("Ctrl+Alt+K")), now);
    let shortcut: Shortcut = "Ctrl+Alt+K".parse().unwrap();
    model.apply(Event::ShortcutHeld { shortcut, outcome: Err(ShortcutError::Taken) }, now);

    let effects = refresh_after_expiry(&mut model, now);

    assert!(
        matches!(
            effects.as_slice(),
            [Effect::SetShortcut(Some(_)), Effect::Run(Job::GetField { .. })]
        ),
        "(both due): expected the shortcut and the code asked for | received: {effects:?}"
    );
}

#[test]
fn a_shortcut_that_was_let_go_and_taken_stops_the_retries() {
    let (mut model, _, shortcut, now) = window_asking_for_a_shortcut();
    model.hide_to_tray();
    model.apply(Event::ShortcutHeld { shortcut, outcome: Err(ShortcutError::Taken) }, now);
    assert!(model.next_deadline(now).is_some(), "(taken): expected a retry due");
    model.tick(now + Duration::from_secs(1));

    model.apply(Event::ShortcutHeld { shortcut, outcome: Ok(()) }, now);

    assert_eq!(model.next_deadline(now), None, "(held): expected nothing more on the clock");
}

#[test]
fn the_agents_window_asks_for_the_shortcut_as_it_learns_what_it_is() {
    let daemon = fixture("vault");
    let (mut model, _, now) = new_model();
    model.apply(Event::Watching { window: true }, now);
    let effects = model.apply(poll_with_shortcut(&daemon, Some("Alt+F5")), now);
    assert_eq!(shortcuts_asked(&effects), [Some("Alt+F5".to_owned())]);
}

#[test]
fn the_shortcut_brings_the_window_to_the_search() {
    let (mut model, _, now) = unlocked_model();
    model.select_section(Section::SshKeys);
    let effects = model.apply(Event::ShortcutPressed { front: None }, now);
    assert_eq!(model.view(now).section, Section::Vault);
    assert!(
        effects.ends_with(&[Effect::Raise, Effect::FocusSearch]),
        "(shortcut): expected the window raised on the search | received: {effects:?}"
    );
}

mod auto_type_tests;
