// SPDX-License-Identifier: GPL-3.0-or-later

//! Renders every screen of the window, on every fixture, at three widths, with no display.
//!
//! The window is built by [`assemble`], as `--fixture` builds it, over the fixture's
//! daemon. Its workers report to a channel the test drains on the window's thread, where
//! `slint::invoke_from_event_loop` would otherwise deliver them. Each screen is reached by
//! invoking the window's own callbacks, the ones its buttons call. A frame fails on a
//! panic, on anything Slint logs (binding loops among it), and on a blank frame.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};

use chaveiro_gui::catalog::FolderFilter;
use chaveiro_gui::daemon::{DaemonError, EventFeed};
use chaveiro_platform::web_address::WebAddress;
use chaveiro_proto::{Request, Response};

use super::headless_display::{HeadlessDisplay, HeldClock, OrPanic};
use super::*;

/// The narrowest the window goes, a middle width and a wide one.
const WIDTHS: [u32; 3] = [800, 1000, 1400];
/// The window's preferred height.
const HEIGHT: u32 = 680;
/// How long a screen may take to come up. The fixtures answer in under three seconds.
const PATIENCE: Duration = Duration::from_secs(10);

thread_local! {
    /// Where the walk is, as fixture, screen and width, to name it when Slint panics.
    static PLACE: RefCell<String> = const { RefCell::new(String::new()) };
}

fn enter(place: String) {
    PLACE.set(place);
}

/// One move through the window: a callback the window's controls call, and how to tell
/// it has taken effect.
#[derive(Clone, Copy)]
struct Step {
    screen: &'static str,
    act: fn(&Actions<'_>, &App<'_>),
    reached: fn(&App<'_>) -> bool,
    /// Off for the steps that only close what the previous one opened.
    render: bool,
}

const fn step(
    screen: &'static str,
    act: fn(&Actions<'_>, &App<'_>),
    reached: fn(&App<'_>) -> bool,
) -> Step {
    Step { screen, act, reached, render: true }
}

const fn close(
    screen: &'static str,
    act: fn(&Actions<'_>, &App<'_>),
    reached: fn(&App<'_>) -> bool,
) -> Step {
    Step { screen, act, reached, render: false }
}

fn nothing(_: &Actions<'_>, _: &App<'_>) {}

/// The visible row of the first item of `kind`, or the first row.
fn first_of(app: &App<'_>, kind: ui::Kind) -> i32 {
    let rows = app.get_rows();
    count(rows.iter().position(|row| row.kind == kind).unwrap_or(0))
}

/// The visible row of the first login, or the first row.
fn first_login(app: &App<'_>) -> i32 {
    first_of(app, ui::Kind::Login)
}

/// The first toggle of the Settings page that is off: allow screen capture, whose turning
/// on loosens.
fn first_toggle_off(app: &App<'_>) -> i32 {
    app.get_settings_rows()
        .iter()
        .position(|row| row.kind == ui::SettingKind::Toggle && !row.on)
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(-1)
}

/// Whether the item form is open on a `kind`, for a new item or an edit (`editing`). The
/// window shows the form's fields and not its kind, which the model knows.
fn item_form_on(app: &App<'_>, kind: ItemKind, editing: bool) -> bool {
    let open = Cell::new(None);
    with_shell(|shell| open.set(shell.model.borrow().item_form_kind()));
    app.get_form_open()
        && app.get_item_form_open()
        && open.get() == Some(kind)
        && app.get_form_editing() == editing
}

/// Whether no form is open.
fn no_form(app: &App<'_>) -> bool {
    !app.get_form_open()
}

/// The visible row of the item `name`, or the first row of `kind`.
fn row_named(app: &App<'_>, kind: ui::Kind, name: &str) -> i32 {
    let rows = app.get_rows();
    rows.iter().position(|row| row.name == name).map_or_else(|| first_of(app, kind), count)
}

/// The steps that create and then edit an item of `kind`; `word` is what `new-item`
/// takes, `item` the vault fixture's item of that kind with custom fields, and `screen`
/// names the steps. The new item's form gets one custom field, so both forms show some.
macro_rules! item_form_steps {
    ($word:literal, $kind:ident, $item:literal, $new:literal, $edit:literal) => {
        [
            step(
                $new,
                |actions, _| {
                    actions.invoke_new_item($word.into());
                    actions.invoke_form_add("custom".into());
                },
                |app| {
                    item_form_on(app, ItemKind::$kind, false)
                        && app.get_form_custom().row_count() == 1
                },
            ),
            close("closing the item form", |actions, _| actions.invoke_form_cancel(), no_form),
            close(
                "selecting the item to edit",
                |actions, app| actions.invoke_select_row(row_named(app, ui::Kind::$kind, $item)),
                |app| app.get_has_detail() && app.get_can_edit(),
            ),
            step(
                $edit,
                |actions, _| actions.invoke_edit_item(),
                |app| {
                    item_form_on(app, ItemKind::$kind, true)
                        && app.get_form_custom().row_count() > 0
                },
            ),
            close("closing the item form", |actions, _| actions.invoke_form_cancel(), no_form),
        ]
    };
}

/// The forms of notes, cards and identities, new and edited, then the trash and a
/// restore from it.
const ITEM_TYPES_WALK: &[Step] = &{
    let note = item_form_steps!("note", Note, "Wi-Fi at home", "new note form", "edit note form");
    let card = item_form_steps!("card", Card, "Itaú Visa", "new card form", "edit card form");
    let identity = item_form_steps!(
        "identity",
        Identity,
        "Ana Souza",
        "new identity form",
        "edit identity form"
    );
    let trash = [
        step(
            "trash",
            |actions, _| actions.invoke_show_trash(true),
            |app| app.get_trash_shown() && app.get_item_count() > 0,
        ),
        step(
            "trash detail",
            |actions, app| actions.invoke_select_row(first_of(app, ui::Kind::Card)),
            |app| app.get_has_detail() && app.get_can_restore(),
        ),
        step(
            "restored",
            |actions, _| actions.invoke_restore_item(),
            |app| !app.get_trash_shown() && app.get_has_detail() && !app.get_write_waiting(),
        ),
    ];
    let mut steps = [note[0]; 18];
    let mut at = 0;
    while at < 5 {
        steps[at] = note[at];
        steps[5 + at] = card[at];
        steps[10 + at] = identity[at];
        at += 1;
    }
    steps[15] = trash[0];
    steps[16] = trash[1];
    steps[17] = trash[2];
    steps
};

/// The row of the SSH key `name` on the keys page, or -1.
fn key_row_named(app: &App<'_>, name: &str) -> i32 {
    app.get_keys().iter().position(|key| key.name == name).map_or(-1, count)
}

/// The policy editor of a security key: its card on the keys page, then the editor with
/// no retention or relock controls and the note that says why.
const SECURITY_KEY_WALK: &[Step] = &[
    close(
        "ssh keys, a security key among them",
        |actions, _| actions.invoke_show_section(ui::Section::Keys),
        |app| app.get_section() == ui::Section::Keys && key_row_named(app, "yubikey") >= 0,
    ),
    step(
        "policy editor of a security key",
        |actions, app| actions.invoke_edit_policy(key_row_named(app, "yubikey")),
        |app| {
            app.get_editor_key() == key_row_named(app, "yubikey")
                && !app.get_editor_retain_shown()
                && !app.get_editor_max_retain_shown()
                && !app.get_editor_relock_shown()
                && !app.get_editor_device_note().is_empty()
                && app.get_editor_gates().row_count() == 2
        },
    ),
    close(
        "closing the policy editor of a security key",
        |actions, _| actions.invoke_editor_cancel(),
        |app| app.get_editor_key() == -1,
    ),
];

/// The unlocked walk, then the screens of notes, cards, identities and the trash, then the
/// policy editor of a security key.
fn typed_walk() -> Vec<Step> {
    UNLOCKED_WALK.iter().chain(ITEM_TYPES_WALK).chain(SECURITY_KEY_WALK).copied().collect()
}

/// Every screen of an unlocked vault, in an order that a user could click through.
const UNLOCKED_WALK: &[Step] = &[
    step("vault list", nothing, |app| {
        app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
    }),
    step(
        "vault detail",
        |actions, app| actions.invoke_select_row(first_login(app)),
        |app| app.get_has_detail(),
    ),
    step(
        "new login form",
        |actions, _| actions.invoke_new_login(),
        |app| app.get_form_open() && !app.get_form_editing(),
    ),
    step(
        "generator",
        |actions, _| actions.invoke_form_toggle("generator".into(), 0, true),
        |app| app.get_generator_open(),
    ),
    close(
        "closing the login form",
        |actions, _| actions.invoke_form_cancel(),
        |app| !app.get_form_open(),
    ),
    step(
        "edit login form",
        |actions, _| actions.invoke_edit_item(),
        |app| app.get_form_open() && app.get_form_editing(),
    ),
    close(
        "closing the login form",
        |actions, _| actions.invoke_form_cancel(),
        |app| !app.get_form_open(),
    ),
    step(
        "ssh keys",
        |actions, _| actions.invoke_show_section(ui::Section::Keys),
        |app| app.get_section() == ui::Section::Keys && app.get_keys().row_count() > 0,
    ),
    step(
        "policy editor",
        |actions, _| actions.invoke_edit_policy(0),
        |app| app.get_editor_key() == 0,
    ),
    close(
        "closing the policy editor",
        |actions, _| actions.invoke_editor_cancel(),
        |app| app.get_editor_key() == -1,
    ),
    step("new key form", |actions, _| actions.invoke_new_key(), |app| app.get_newkey_open()),
    close(
        "closing the new key form",
        |actions, _| actions.invoke_newkey_cancel(),
        |app| !app.get_newkey_open(),
    ),
    step(
        "activity",
        |actions, _| actions.invoke_show_section(ui::Section::Activity),
        |app| {
            app.get_section() == ui::Section::Activity
                && app.get_activity_screen() == ui::ActivityScreen::List
        },
    ),
    step(
        "activity detail",
        |actions, _| actions.invoke_activity_click(0),
        |app| app.get_activity_detail_open(),
    ),
    step(
        "settings",
        |actions, _| actions.invoke_show_section(ui::Section::Settings),
        |app| {
            app.get_section() == ui::Section::Settings
                && app.get_settings_screen() == ui::SettingsScreen::Ready
        },
    ),
    step(
        "settings with a change that loosens",
        |actions, app| actions.invoke_settings_flag(first_toggle_off(app), true),
        |app| app.get_settings_loosens() && app.get_settings_can_save(),
    ),
];

/// The screens an agent older than writes and policy edits still offers, and the Settings
/// page saying it is too old.
fn old_agent_walk() -> Vec<Step> {
    UNLOCKED_WALK
        .iter()
        .filter(|step| {
            matches!(
                step.screen,
                "vault list" | "vault detail" | "ssh keys" | "activity" | "activity detail"
            )
        })
        .copied()
        .chain([step(
            "settings, older agent",
            |actions, _| actions.invoke_show_section(ui::Section::Settings),
            |app| {
                app.get_section() == ui::Section::Settings
                    && app.get_settings_screen() == ui::SettingsScreen::Problem
            },
        )])
        .collect()
}

/// The row of the folders panel for the folder at `path`, in or out of the recycle bin; -1
/// for none.
fn folder_row(app: &App<'_>, path: &str, trashed: bool) -> i32 {
    let rows = app.get_folder_rows();
    rows.iter().position(|row| row.path == path && row.trashed == trashed).map_or(-1, count)
}

/// Whether the folders panel is open and has read its folders.
fn folders_read(app: &App<'_>) -> bool {
    app.get_folders_open() && !app.get_folders_loading() && app.get_folder_rows().row_count() > 0
}

/// The steps through the folders panel of a database the agent writes to: the list, a folder,
/// a folder in the recycle bin, and a change waiting for the agent's dialog, which is then
/// withdrawn.
const FOLDERS_PANEL_WALK: &[Step] = &[
    step("folders panel", |actions, _| actions.invoke_folders_open(true), folders_read),
    step(
        "folders panel, a folder selected",
        |actions, app| actions.invoke_folder_select(folder_row(app, "Work", false)),
        |app| app.get_folder_selected() >= 0 && !app.get_folder_selected_trashed(),
    ),
    step(
        "folders panel, a folder in the recycle bin",
        |actions, app| actions.invoke_folder_select(folder_row(app, "Old projects", true)),
        |app| app.get_folder_selected_trashed() && app.get_folder_can_restore(),
    ),
    step(
        "folders panel, waiting for the dialog",
        |actions, app| {
            actions.invoke_folder_select(folder_row(app, "Archive", false));
            actions.invoke_folder_rename_text("Past".into());
            actions.invoke_folder_change("rename".into());
        },
        |app| app.get_write_waiting(),
    ),
    close(
        "withdrawing the folder change",
        |actions, _| actions.invoke_withdraw_write(),
        |app| !app.get_write_waiting(),
    ),
    close(
        "closing the folders panel",
        |actions, _| actions.invoke_folders_open(false),
        |app| !app.get_folders_open(),
    ),
];

/// Every screen of an unlocked KeePass database an older agent only reads: the list, an
/// item, the folders panel without a way to change them, the keys and the log. The forms, the
/// trash and the new key form are absent, so the walk has none.
fn keepass_walk() -> Vec<Step> {
    vec![
        step("database list", nothing, |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        }),
        step(
            "database detail",
            |actions, app| actions.invoke_select_row(first_login(app)),
            |app| app.get_has_detail(),
        ),
        step(
            "folders panel, read only",
            |actions, _| actions.invoke_folders_open(true),
            folders_read,
        ),
        step(
            "folders panel, read only, a folder selected",
            |actions, app| actions.invoke_folder_select(folder_row(app, "Work", false)),
            |app| app.get_folder_selected() >= 0,
        ),
        close(
            "closing the folders panel",
            |actions, _| actions.invoke_folders_open(false),
            |app| !app.get_folders_open(),
        ),
        step(
            "ssh keys",
            |actions, _| actions.invoke_show_section(ui::Section::Keys),
            |app| app.get_section() == ui::Section::Keys && app.get_keys().row_count() == 2,
        ),
        step(
            "activity",
            |actions, _| actions.invoke_show_section(ui::Section::Activity),
            |app| {
                app.get_section() == ui::Section::Activity
                    && app.get_activity_screen() != ui::ActivityScreen::Loading
            },
        ),
    ]
}

/// Every screen of an unlocked KeePass database the agent writes to: the login forms, the keys
/// with the new key form, and the log. There is no policy editor in the walk (a database
/// key's policy lives in its entry) and the log may be empty.
fn writable_keepass_walk() -> Vec<Step> {
    let from_the_vault_walk = ["vault list", "vault detail", "new login form", "generator"]
        .into_iter()
        .chain(["closing the login form", "edit login form"]);
    let mut steps: Vec<Step> = UNLOCKED_WALK
        .iter()
        .filter(|step| from_the_vault_walk.clone().any(|name| name == step.screen))
        .copied()
        .collect();
    steps.extend_from_slice(FOLDERS_PANEL_WALK);
    steps.extend([
        step(
            "ssh keys",
            |actions, _| actions.invoke_show_section(ui::Section::Keys),
            |app| app.get_section() == ui::Section::Keys && app.get_keys().row_count() == 2,
        ),
        step("new key form", |actions, _| actions.invoke_new_key(), |app| app.get_newkey_open()),
        close(
            "closing the new key form",
            |actions, _| actions.invoke_newkey_cancel(),
            |app| !app.get_newkey_open(),
        ),
        step(
            "activity",
            |actions, _| actions.invoke_show_section(ui::Section::Activity),
            |app| {
                app.get_section() == ui::Section::Activity
                    && app.get_activity_screen() != ui::ActivityScreen::Loading
            },
        ),
    ]);
    steps
}

/// The sections of a vault that is not open: its own screen, then the keys and the log.
fn closed_walk(screen: &'static str, landing: fn(&App<'_>) -> bool) -> Vec<Step> {
    vec![
        step(screen, nothing, landing),
        step(
            "ssh keys",
            |actions, _| actions.invoke_show_section(ui::Section::Keys),
            |app| app.get_section() == ui::Section::Keys,
        ),
        step(
            "activity",
            |actions, _| actions.invoke_show_section(ui::Section::Activity),
            |app| {
                app.get_section() == ui::Section::Activity
                    && app.get_activity_screen() != ui::ActivityScreen::Loading
            },
        ),
    ]
}

/// The walk for the fixture named `name`, or `None` for one this test does not know yet.
fn walk_for(name: &str) -> Option<Vec<Step>> {
    match name {
        "vault" => Some(typed_walk()),
        // The forms of the other kinds are not offered; the login ones are.
        "large" | "policy-denied" | "sync-problem" | "write-denied" | "old-item-types"
        | "certificates" | "update-available" | "login-required" => Some(UNLOCKED_WALK.to_vec()),
        "old-agent" => Some(old_agent_walk()),
        "locked" => Some(closed_walk("locked", |app| app.get_screen() == ui::Screen::Locked)),
        "logged-out" => {
            Some(closed_walk("logged out", |app| app.get_screen() == ui::Screen::LoggedOut))
        }
        "no-vault" => Some(closed_walk("no vault", |app| app.get_screen() == ui::Screen::NoVault)),
        "keepass" => Some(writable_keepass_walk()),
        "keepass-read-only" => Some(keepass_walk()),
        "keepass-locked" => {
            Some(closed_walk("database locked", |app| app.get_screen() == ui::Screen::Locked))
        }
        "keepass-missing" => Some(closed_walk("database unavailable", |app| {
            app.get_screen() == ui::Screen::Unavailable
        })),
        // Locked with quick unlock on: the toggle under Unlock turns it off.
        "quick-unlock" => Some(closed_walk("locked, quick unlock on", |app| {
            app.get_screen() == ui::Screen::Locked
                && app.get_quick_unlock_shown()
                && app.get_quick_unlock_on()
                && app.get_quick_unlock_can_switch()
        })),
        "quick-unlock-unavailable" => {
            Some(vec![step("vault list, quick unlock unavailable", nothing, |app| {
                app.get_screen() == ui::Screen::Unlocked
                    && app.get_item_count() > 0
                    && app.get_quick_unlock_shown()
                    && !app.get_quick_unlock_can_switch()
            })])
        }
        // With no agent there is no log to load: Activity stays on its waiting screen.
        "absent" => {
            let mut walk =
                closed_walk("agent absent", |app| app.get_screen() == ui::Screen::AgentDown);
            walk[2].reached = |app| app.get_section() == ui::Section::Activity;
            Some(walk)
        }
        _ => None,
    }
}

/// The window over one fixture, with the channel its workers report to.
struct FixtureWindow<'display> {
    display: &'display HeadlessDisplay,
    fixture: String,
    window: AppWindow,
    shell: Rc<Shell>,
    events: Receiver<Event>,
}

impl<'display> FixtureWindow<'display> {
    fn open(display: &'display HeadlessDisplay, directory: &Path) -> Result<Self, String> {
        let fixture = directory
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        Self::open_over(display, fixture, Arc::new(FixtureDaemon::open(directory)?))
    }

    /// The window of `fixture` over `daemon`, which may wrap the fixture's own.
    fn open_over(
        display: &'display HeadlessDisplay,
        fixture: String,
        daemon: Arc<dyn Daemon>,
    ) -> Result<Self, String> {
        let (sender, events) = mpsc::channel();
        let sink: EventSink = Arc::new(move |event: Event| {
            let _ = sender.send(event);
        });
        display.forget_windows();
        let model = AppModel::new(Box::new(SystemClipboard::new()));
        let (window, shell) = assemble(daemon, sink, model)?;
        shell.refresh();
        window.show().map_err(|error| {
            format!("(fixture {fixture}): expected the window shown | received: {error}")
        })?;
        Ok(Self { display, fixture, window, shell, events })
    }

    /// Hands the workers' results to the shell until `reached` holds.
    fn settle(&self, screen: &str, reached: fn(&App<'_>) -> bool) -> Result<(), String> {
        let started = Instant::now();
        loop {
            slint::platform::update_timers_and_animations();
            if reached(&self.window.global::<App>()) {
                return Ok(());
            }
            if started.elapsed() > PATIENCE {
                return Err(format!(
                    "(fixture {}, screen {screen}): expected the screen within {PATIENCE:?} \
                     | received: the window still elsewhere",
                    self.fixture
                ));
            }
            match self.events.recv_timeout(Duration::from_millis(5)) {
                Ok(event) => self.shell.apply(event),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!(
                        "(fixture {}, screen {screen}): expected the workers running \
                         | received: their channel closed",
                        self.fixture
                    ));
                }
            }
        }
    }

    /// Hands the workers' results to the shell for `lasting`, whatever the window shows.
    fn pump(&self, lasting: Duration) {
        let until = Instant::now() + lasting;
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            slint::platform::update_timers_and_animations();
            if let Ok(event) = self.events.recv_timeout(left.min(Duration::from_millis(5))) {
                self.shell.apply(event);
            }
        }
    }

    /// Hands the workers' results to the shell until `daemon` has been asked for `wanted`
    /// `times` times, or [`PATIENCE`] is over. A request goes out on a worker thread, which a
    /// loaded machine may start long after the window asked.
    fn pump_until_asked(&self, daemon: &RecordingDaemon, wanted: &str, times: usize) {
        let started = Instant::now();
        while requests_named(daemon, wanted).len() < times && started.elapsed() < PATIENCE {
            self.pump(Duration::from_millis(5));
        }
    }

    /// Draws the window at each width; returns what went wrong.
    fn render_widths(&self, screen: &str) -> Vec<String> {
        let mut failures = Vec::new();
        for width in WIDTHS {
            let place = format!(
                "(fixture {}, {}, screen {screen}, {width} px wide)",
                self.fixture,
                chaveiro_i18n::language().tag()
            );
            enter(place.clone());
            match self.display.render(width, HEIGHT) {
                Ok(frame) if frame.foreground_pixels == 0 => failures.push(format!(
                    "{place}: expected a frame with something drawn | received: a blank frame"
                )),
                Ok(_) => {}
                Err(error) => failures.push(format!("{place}: {error}")),
            }
            for message in self.display.take_log() {
                failures
                    .push(format!("{place}: expected Slint to log nothing | received: {message}"));
            }
        }
        failures
    }

    /// Presses and releases `key` in the window, as the keyboard would.
    fn press(&self, key: slint::platform::Key) {
        let text: SharedString = key.into();
        let window = self.window.window();
        window.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: text.clone() });
        window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text });
        slint::platform::update_timers_and_animations();
    }

    /// The New menu, opened as Ctrl+Shift+N opens it: drawn at each width, closed by
    /// Escape without a choice and with the keyboard back on its arrow, and driven by the
    /// arrows and Enter to a form.
    fn new_menu_by_keyboard(&self) -> Result<Vec<String>, String> {
        use slint::platform::Key;
        let open_menu = || {
            let state = self.window.global::<ui::UiState>();
            state.set_new_menu_requests(state.get_new_menu_requests() + 1);
            slint::platform::update_timers_and_animations();
        };
        let actions = self.window.global::<Actions>();
        actions.invoke_show_section(ui::Section::Vault);
        self.settle("vault list", |app| app.get_section() == ui::Section::Vault)?;
        // The section's parts come to be as it is drawn, and watch the request from then
        // on: a request sent before would go unseen.
        let mut failures = self.render_widths("vault list before the new menu");

        open_menu();
        failures.extend(self.render_widths("new menu open"));
        // Escape closes it; Return then reaches the arrow, which opens it again.
        self.press(Key::Escape);
        self.press(Key::Return);
        if self.window.global::<App>().get_form_open() {
            failures.push(format!(
                "(fixture {}, new menu): expected Escape to close it without a choice \
                 | received: a form open",
                self.fixture
            ));
        }
        // Login, then Secure note, then Card.
        self.press(Key::DownArrow);
        self.press(Key::DownArrow);
        self.press(Key::Return);
        self.settle("card form from the new menu", |app| item_form_on(app, ItemKind::Card, false))?;
        actions.invoke_form_cancel();
        self.settle("closing the item form", no_form)?;
        Ok(failures)
    }

    /// The search box shows what filters the list. Another section, and back, builds the box
    /// anew: it has to come back holding the search, so that what is typed next adds to it
    /// (issue 69).
    fn search_box_holds_what_filters_the_list(&self) -> Result<Vec<String>, String> {
        let place = format!("(fixture {}, search after a section switch)", self.fixture);
        let actions = self.window.global::<Actions>();
        let app = self.window.global::<App>();
        actions.invoke_show_section(ui::Section::Vault);
        self.settle("vault list", |app| app.get_section() == ui::Section::Vault)?;
        self.display.render(800, HEIGHT).map(drop)?;
        self.type_text("git");
        let all = app.get_item_count();
        if app.get_visible_count() >= all {
            return Err(format!(
                "{place}: expected typing \"git\" to narrow the list | received: {} of {all} items",
                app.get_visible_count()
            ));
        }

        actions.invoke_show_section(ui::Section::Keys);
        self.settle("ssh keys", |app| app.get_section() == ui::Section::Keys)?;
        self.display.render(800, HEIGHT).map(drop)?;
        actions.invoke_show_section(ui::Section::Vault);
        self.settle("vault list", |app| app.get_section() == ui::Section::Vault)?;
        self.display.render(800, HEIGHT).map(drop)?;

        // One more letter: "gith" if the box still holds "git", "h" if it came back empty.
        self.type_text("h");
        let expected = self.shell.model.borrow().catalog().search("gith", &FolderFilter::All).len();
        let received = app.get_visible_count();
        let mut failures = Vec::new();
        if usize::try_from(received).ok() != Some(expected) {
            failures.push(format!(
                "{place}: expected \"git\" then \"h\" to list the {expected} items matching \
                 \"gith\" | received: {received} items for the search {:?}",
                app.get_search_text()
            ));
        }
        Ok(failures)
    }

    /// Types `text` in the window, one key at a time, into whatever has the keyboard.
    fn type_text(&self, text: &str) {
        let window = self.window.window();
        for key in text.chars() {
            let text = SharedString::from(key.to_string());
            window.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: text.clone() });
            window.dispatch_event(slint::platform::WindowEvent::KeyReleased { text });
        }
        slint::platform::update_timers_and_animations();
    }

    /// The value the form holds for the custom field at `row`: what the window's input
    /// last sent for it.
    fn custom_value(&self, row: usize) -> Option<String> {
        let rows = self.window.global::<App>().get_form_custom();
        rows.row_data(row).map(|field| field.value.to_string())
    }

    /// A value typed into a hidden custom field, which then moves past a text field, goes
    /// with the field: the text field's input shows nothing typed, so a key typed there
    /// gives it that key alone. The keyboard reaches the inputs as a user's would: a move
    /// leaves it on the moved field's arrow, and Tab goes on from there.
    fn typed_value_moves_with_its_field(&self) -> Result<Vec<String>, String> {
        use slint::platform::Key;
        let place = format!("(fixture {}, custom field moved after typing)", self.fixture);
        let actions = self.window.global::<Actions>();
        let app = self.window.global::<App>();
        actions.invoke_show_section(ui::Section::Vault);
        self.settle("vault list", |app| app.get_section() == ui::Section::Vault)?;
        actions.invoke_select_row(row_named(&app, ui::Kind::Identity, "Ana Souza"));
        self.settle("Ana Souza", |app| app.get_has_detail() && app.get_can_edit())?;
        actions.invoke_edit_item();
        self.settle("edit identity form", |app| {
            item_form_on(app, ItemKind::Identity, true) && app.get_form_custom().row_count() == 2
        })?;
        let shown = |app: &App<'_>| -> Vec<(String, bool)> {
            app.get_form_custom()
                .iter()
                .map(|field| (field.name.to_string(), field.hidden))
                .collect()
        };
        let mut failures = Vec::new();
        let mut expect = |what: &str, received: String, expected: &str| {
            if received != expected {
                failures
                    .push(format!("{place}: {what}: expected {expected} | received: {received}"));
            }
        };

        // The rows take a change of the list as they are drawn, and the arrow takes the
        // keyboard then.
        let second_up = || -> Result<(), String> {
            actions.invoke_form_move("custom".into(), 1, false);
            self.display.render(800, HEIGHT).map(drop)?;
            slint::platform::update_timers_and_animations();
            self.display.render(800, HEIGHT).map(drop)
        };
        // Blood type up: the keyboard stays on row 0's Move down, and two Tabs (Remove, then
        // the next row's value; a field's name is not editable) reach CPF's value.
        self.display.render(800, HEIGHT).map(drop)?;
        second_up()?;
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.press(Key::End);
        self.type_text("4321");
        expect("CPF's value after typing", format!("{:?}", self.custom_value(1)), "Some(\"4321\")");

        // CPF back up: the keyboard goes to row 0's Move down again, and the same two Tabs
        // reach the value of Blood type, now on row 1.
        second_up()?;
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.press(Key::End);
        self.type_text("9");
        expect(
            "rows by name and hidden",
            format!("{:?}", shown(&app)),
            "[(\"CPF\", true), (\"Blood type\", false)]",
        );
        expect("CPF's value", format!("{:?}", self.custom_value(0)), "Some(\"4321\")");
        expect(
            "Blood type's value after one key",
            format!("{:?}", self.custom_value(1)),
            "Some(\"9\")",
        );

        actions.invoke_form_cancel();
        self.settle("closing the item form", no_form)?;
        Ok(failures)
    }

    /// The arrows of the detail pane move a field cursor, and Enter acts on it. Clicking
    /// another item leaves the keyboard in the pane: the cursor then has to fall on one of
    /// the new item's fields, not past them (issue 70).
    fn field_cursor_stays_within_the_shown_item(&self) -> Result<Vec<String>, String> {
        use slint::platform::Key;
        let place =
            format!("(fixture {}, field cursor after another row is clicked)", self.fixture);
        let actions = self.window.global::<Actions>();
        let app = self.window.global::<App>();
        actions.invoke_show_section(ui::Section::Vault);
        self.settle("vault list", |app| app.get_section() == ui::Section::Vault)?;
        actions.invoke_select_row(first_login(&app));
        self.settle("login detail", |app| {
            app.get_has_detail() && app.get_fields().row_count() == 5
        })?;
        // The parts of the vault come to be as the window is drawn.
        self.display.render(800, HEIGHT).map(drop)?;

        // Enter in the search moves the keyboard to the pane; three arrows put the cursor
        // on the fourth of the login's five fields.
        self.press(Key::Return);
        for _ in 0..3 {
            self.press(Key::DownArrow);
        }
        // The note has a single field. Clicking its row does not move the keyboard.
        actions.invoke_select_row(row_named(&app, ui::Kind::Note, "Wi-Fi at home"));
        self.settle("note detail", |app| app.get_fields().row_count() == 1)?;

        let asked = Rc::new(Cell::new(None));
        let heard = Rc::clone(&asked);
        actions.on_field(move |index, _| heard.set(Some(index)));
        self.press(Key::Return);
        let mut failures = Vec::new();
        if asked.get() != Some(0) {
            failures.push(format!(
                "{place}: expected Enter to act on field 0 of the note's 1 field | received: {:?}",
                asked.get()
            ));
        }

        // Between two items with as many fields, a cursor that is in range starts again at
        // the first field too.
        actions.invoke_select_row(row_named(&app, ui::Kind::Login, "GitLab"));
        self.settle("GitLab detail", |app| app.get_fields().row_count() == 5)?;
        self.press(Key::DownArrow);
        self.press(Key::DownArrow);
        actions.invoke_select_row(row_named(&app, ui::Kind::Login, "Google"));
        self.settle("Google detail", |app| app.get_detail_name().as_str() == "Google")?;
        asked.set(None);
        self.press(Key::Return);
        if asked.get() != Some(0) {
            failures.push(format!(
                "{place}: expected Enter to act on field 0 of the next login | received: {:?}",
                asked.get()
            ));
        }

        // The item, not its row, decides. The same item on another row (a sync put an item
        // above it) keeps the cursor; another item on the same row (the shown one was
        // trashed, the next took its place) starts again. Both are written to the window
        // as the shell would write them.
        self.press(Key::DownArrow);
        self.press(Key::DownArrow);
        app.set_selected_row(app.get_selected_row() + 1);
        slint::platform::update_timers_and_animations();
        asked.set(None);
        self.press(Key::Return);
        if asked.get() != Some(2) {
            failures.push(format!(
                "{place}: expected the same item on another row to keep the cursor on field 2 \
                 | received: {:?}",
                asked.get()
            ));
        }
        // Off field 0 first, whatever the case above left.
        self.press(Key::DownArrow);
        self.press(Key::DownArrow);
        app.set_detail_id("an item that took the row of the one trashed".into());
        slint::platform::update_timers_and_animations();
        asked.set(None);
        self.press(Key::Return);
        if asked.get() != Some(0) {
            failures.push(format!(
                "{place}: expected another item on the same row to start at field 0 \
                 | received: {:?}",
                asked.get()
            ));
        }
        Ok(failures)
    }

    fn walk(&self, steps: &[Step]) -> Result<Vec<String>, String> {
        let mut failures = Vec::new();
        for step in steps {
            enter(format!("(fixture {}, screen {})", self.fixture, step.screen));
            (step.act)(&self.window.global::<Actions>(), &self.window.global::<App>());
            self.settle(step.screen, step.reached)?;
            if step.render {
                failures.extend(self.render_widths(step.screen));
            }
        }
        Ok(failures)
    }
}

impl Drop for FixtureWindow<'_> {
    fn drop(&mut self) {
        // The shell holds the poller; dropping it ends the polling thread.
        SHELL.with(|cell| cell.replace(None));
    }
}

fn fixture_directories() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let mut directories: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| {
            panic!("(fixtures): expected {} | received: {error}", root.display())
        })
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.join("fixture.json").is_file())
        .collect();
    directories.sort();
    directories
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_else(|| "a panic without a message".to_owned())
}

/// The `@tr(...)` text of the window comes in the language in use: a text the catalog does
/// not carry stays English, so each language is checked against what it must read.
#[test]
fn the_slint_text_of_the_window_follows_the_language_in_use() {
    HeadlessDisplay::install().or_panic();
    for (language, expected) in [
        (chaveiro_i18n::Language::English, "Connecting to the agent"),
        (chaveiro_i18n::Language::BrazilianPortuguese, "Conectando ao agente"),
    ] {
        let shown = chaveiro_i18n::with_language(language, || {
            let tray = ui::TrayIcon::new().unwrap_or_else(|error| panic!("(tray icon): {error}"));
            chaveiro_gui::select_slint_language();
            tray.get_status().to_string()
        });
        assert_eq!(
            shown,
            expected,
            "(tray status in {}): expected the catalog's text | received: {shown}",
            language.tag()
        );
    }
}

/// Runs `work` once in each language of the catalogs, on this thread: the Rust text comes
/// from the thread's language and the Slint text from the language the window or probe
/// selects, so a probe calls `select_slint_language` after it is made. A failure names the
/// language it failed in.
fn in_each_language(work: fn()) {
    for language in chaveiro_i18n::Language::ALL {
        let outcome =
            catch_unwind(AssertUnwindSafe(|| chaveiro_i18n::with_language(language, work)));
        if let Err(payload) = outcome {
            panic!("(in {}): {}", language.tag(), panic_text(payload.as_ref()));
        }
    }
}

#[test]
fn the_field_cursor_stays_on_a_field_of_the_item_shown() {
    in_each_language(the_field_cursor_stays_on_a_field_of_the_item_shown_in_one_language);
}

fn the_field_cursor_stays_on_a_field_of_the_item_shown_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let window = FixtureWindow::open(&display, &directory).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    let failures = window.field_cursor_stays_within_the_shown_item().or_panic();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The widths of the name and the value input of a custom field's row, `row_width` wide.
fn custom_input_widths(row_width: u32, field: ui::CustomRow) -> Result<(f32, f32), String> {
    let line = ui::CustomLineProbe::new().map_err(|error| format!("(custom row): {error}"))?;
    chaveiro_gui::select_slint_language();
    line.set_field(field);
    line.window().set_size(slint::PhysicalSize::new(row_width, 120));
    slint::platform::update_timers_and_animations();
    Ok((line.get_name_width(), line.get_value_width()))
}

/// The inputs of a custom field's row keep their shares of it whatever they hold: a
/// placeholder, a short word or a long one. A row that took its width from its content
/// moved under the user's hands as they typed.
#[test]
fn custom_field_inputs_keep_their_widths_whatever_they_hold() {
    in_each_language(custom_field_inputs_keep_their_widths_whatever_they_hold_in_one_language);
}

fn custom_field_inputs_keep_their_widths_whatever_they_hold_in_one_language() {
    HeadlessDisplay::install().or_panic();
    let long = "a long value that wants more room than its share of the row ".repeat(3);
    // The shapes a row takes: an item's field with arrows, a new field with none, and a
    // field of the item whose name cannot change.
    for (shape, movable, existing) in
        [("movable", true, false), ("not movable", false, false), ("existing", true, true)]
    {
        for row_width in [560_u32, 760, 1000] {
            let row = |name: &str, value: &str, placeholder: &str| ui::CustomRow {
                name: name.into(),
                value: value.into(),
                placeholder: placeholder.into(),
                movable,
                existing,
                ..ui::CustomRow::default()
            };
            let empty = custom_input_widths(row_width, row("", "", "Value")).or_panic();
            for (what, held) in [
                ("a placeholder", row("", "", "Unchanged")),
                ("short text", row("PIN", "1234", "Unchanged")),
                ("long text", row(&long, &long, "Unchanged")),
            ] {
                let widths = custom_input_widths(row_width, held).or_panic();
                assert_eq!(
                    widths, empty,
                    "(custom row, {shape}, {row_width} px, {what}): expected the input widths \
                     (name, value) of an empty row | received: {widths:?}"
                );
            }
            assert!(
                empty.0 > 0.0 && empty.1 > 0.0,
                "(custom row, {shape}, {row_width} px): expected both inputs to have a width \
                 | received: {empty:?}"
            );
        }
    }
}

/// The window widths the toolbar is measured at: the narrowest, the default, a wide one, and
/// each side of where the sidebar widens and where a button's words come or go.
const WIDTHS_OF_THE_TOOLBAR: [u32; 20] = [
    800, 866, 884, 899, 900, 906, 929, 949, 999, 1009, 1039, 1040, 1049, 1110, 1150, 1230, 1249,
    1270, 1400, 1600,
];

/// Every button a vault of each kind can have at once stays inside the window, from its
/// narrowest width to a wide one. A test for each kind, so that neither runs long.
#[test]
fn the_toolbar_of_an_account_fits_its_pane_with_every_button() {
    in_each_language(|| the_vault_toolbar_fits_its_pane("vault"));
}

#[test]
fn the_toolbar_of_a_database_fits_its_pane_with_every_button() {
    in_each_language(|| the_vault_toolbar_fits_its_pane("keepass"));
}

fn the_vault_toolbar_fits_its_pane(fixture: &str) {
    let display = HeadlessDisplay::install().or_panic();
    let mut failures = Vec::new();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(fixture);
    let window = FixtureWindow::open(&display, &directory).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    let app = window.window.global::<App>();
    let state = window.window.global::<ui::UiState>();
    app.set_folder_choices(ModelRc::new(VecModel::from(vec![SharedString::from("All")])));
    app.set_folders_offered(true);
    app.set_writes_offered(true);
    app.set_quick_unlock_shown(true);
    app.set_sync_offered(true);
    app.set_history_offered(true);
    app.set_history_server(fixture == "vault");
    for (trash, busy) in [(false, false), (false, true), (true, false), (true, true)] {
        app.set_trash_shown(trash);
        app.set_trash_empty_offered(trash);
        app.set_trash_emptying(trash && busy);
        app.set_syncing(busy);
        for width in WIDTHS_OF_THE_TOOLBAR {
            display.render(width, HEIGHT).or_panic();
            slint::platform::update_timers_and_animations();
            let right = state.get_toolbar_right();
            // The toolbar's own padding is kept after its last button.
            if right > width as f32 - 15.5 {
                failures
                    .push(format!("{fixture}, trash {trash}, busy {busy}, {width} px: {right}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(toolbar): expected its last button inside the window | received right edges past \
         it:\n{}",
        failures.join("\n")
    );
}

/// The window with two problems reported, and the keyboard brought to their line by Tab.
fn window_on_the_problems_line(display: &HeadlessDisplay) -> FixtureWindow<'_> {
    let window = unlocked_vault_window(display);
    let problem = |subject: &str| ui::Problem {
        subject: subject.into(),
        message: "(key file): expected a readable file".into(),
    };
    window
        .window
        .global::<App>()
        .set_problems(ModelRc::new(VecModel::from(vec![problem("old"), problem("work")])));
    display.render(800, HEIGHT).or_panic();
    let state = window.window.global::<ui::UiState>();
    for _ in 0..60 {
        if state.get_problems_focused() {
            break;
        }
        window.press(slint::platform::Key::Tab);
    }
    assert!(
        state.get_problems_focused(),
        "(Tab): expected the keyboard on the line of problems | received: never there"
    );
    window
}

/// Presses `key` and draws, so what the key opened has taken the keyboard. Returns the line
/// of the problems list the keyboard is on, and whether their sidebar line has it.
fn press_on_problems(window: &FixtureWindow<'_>, key: slint::platform::Key) -> (i32, bool) {
    window.press(key);
    window.display.render(800, HEIGHT).or_panic();
    slint::platform::update_timers_and_animations();
    let state = window.window.global::<ui::UiState>();
    (state.get_problem_line(), state.get_problems_focused())
}

#[test]
fn the_list_of_problems_opens_from_the_keyboard() {
    let display = HeadlessDisplay::install().or_panic();
    let window = window_on_the_problems_line(&display);
    let received = press_on_problems(&window, slint::platform::Key::Return);
    assert_eq!(received, (0, false), "(Return): expected (first line, list has the keys)");
}

#[test]
fn the_arrows_read_the_list_of_problems_line_by_line() {
    use slint::platform::Key;
    let display = HeadlessDisplay::install().or_panic();
    let window = window_on_the_problems_line(&display);
    press_on_problems(&window, Key::Return);
    let lines: Vec<i32> = [Key::DownArrow, Key::DownArrow, Key::UpArrow, Key::UpArrow]
        .into_iter()
        .map(|key| press_on_problems(&window, key).0)
        .collect();
    assert_eq!(lines, [1, 1, 0, 0], "(arrows): expected the lines, stopping at each end");
}

#[test]
fn escape_closes_the_list_of_problems_and_gives_the_keyboard_back() {
    use slint::platform::Key;
    let display = HeadlessDisplay::install().or_panic();
    let window = window_on_the_problems_line(&display);
    press_on_problems(&window, Key::Return);
    let received = press_on_problems(&window, Key::Escape);
    assert_eq!(received, (-1, true), "(Escape): expected (list closed, keys on its line)");
}

/// The window over the `vault` fixture, unlocked and listing its items, its quick unlock
/// toggle up: a toggle that came up later would change the pictures a test compares.
fn unlocked_vault_window(display: &HeadlessDisplay) -> FixtureWindow<'_> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let window = FixtureWindow::open(display, &directory).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked
                && app.get_item_count() > 0
                && app.get_quick_unlock_shown()
        })
        .or_panic();
    window
}

/// The names of the sidebar's vault entries, the chosen one marked with `*`.
fn vault_entries(app: &App<'_>) -> Vec<String> {
    app.get_vaults()
        .iter()
        .map(|entry| format!("{}{}", entry.name, if entry.chosen { "*" } else { "" }))
        .collect()
}

/// Presses Tab until `reached` holds of the window, as long as the window has stops to try.
fn tab_until(window: &FixtureWindow<'_>, wanted: &str, mut reached: impl FnMut() -> bool) {
    let stops = 60;
    for _ in 0..stops {
        window.press(slint::platform::Key::Tab);
        if reached() {
            return;
        }
    }
    panic!("(Tab): expected {wanted} within {stops} stops | received: none of them");
}

/// Ten vaults, one more than the shortcuts choose: Tab reaches every entry of the sidebar,
/// and Enter or Space choose it.
#[test]
fn a_tenth_vault_and_the_sections_are_chosen_from_the_keyboard() {
    use chaveiro_gui::fixture::several_vaults::SeveralVaultsDaemon;
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let locked = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/locked");
    let vaults = (1..=10)
        .map(|number| (format!("vault-{number}"), FixtureDaemon::open(&locked).or_panic()))
        .collect();
    let daemon = SeveralVaultsDaemon::new(vaults).or_panic();
    let window =
        FixtureWindow::open_over(&display, "several-vaults".into(), Arc::new(daemon)).or_panic();
    window.settle("ten vaults", |app| app.get_vaults().row_count() == 10).or_panic();
    let app = window.window.global::<App>();
    let state = window.window.global::<ui::UiState>();

    tab_until(&window, "the tenth vault", || state.get_entry_focused() == "vault-10");
    window.press(Key::Return);
    window
        .settle("tenth vault", |app| app.get_vaults().row_data(9).is_some_and(|vault| vault.chosen))
        .or_panic();

    tab_until(&window, "the SSH keys entry", || state.get_entry_focused() == "SSH keys");
    window.press(Key::Space);
    let section = app.get_section();
    assert_eq!(section, ui::Section::Keys, "(Space on SSH keys): expected its section");
}

/// A choice of the Settings page made with Space leaves the keyboard on it, also once the
/// window is refreshed: Tab goes on to the next choice of the row.
#[test]
fn a_choice_of_the_settings_page_keeps_the_keyboard() {
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    window.window.global::<Actions>().invoke_show_section(ui::Section::Settings);
    window
        .settle("settings", |app| app.get_settings_screen() == ui::SettingsScreen::Ready)
        .or_panic();
    display.render(1000, HEIGHT).or_panic();
    let app = window.window.global::<App>();
    let state = window.window.global::<ui::UiState>();
    let chosen_language = || {
        let rows = app.get_settings_rows();
        rows.iter().find(|row| row.kind == ui::SettingKind::Choice).map(|row| row.chosen)
    };

    // Space on an entry of the sidebar would leave the page.
    tab_until(&window, "the second language chosen", || {
        if state.get_entry_focused().is_empty() {
            window.press(Key::Space);
        }
        chosen_language() == Some(1)
    });
    window.shell.refresh();
    display.render(1000, HEIGHT).or_panic();
    window.press(Key::Tab);
    window.press(Key::Space);

    let received = chosen_language();
    assert_eq!(
        received,
        Some(2),
        "(Tab, Space after a choice): expected the third language chosen | received: {received:?}"
    );
}

/// What was typed for a website or a field of an item leaves its input with Remove: a key
/// typed next is the whole value, not added to text the form no longer holds.
#[test]
fn an_input_emptied_by_remove_shows_nothing_of_what_was_typed() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let actions = window.window.global::<Actions>();
    let app = window.window.global::<App>();

    // Types a letter into the input that gives it to `value`, in a form opened anew for each
    // stop tried: on a checkbox or a button, a letter goes to the search of the vault.
    let type_a_letter = |open: &dyn Fn(), input: &str, value: &dyn Fn() -> SharedString| {
        for stops in 0..40 {
            actions.invoke_form_cancel();
            actions.invoke_search(SharedString::new());
            // Drawn closed first: the search takes the keyboard as a form closes.
            display.render(1000, HEIGHT).or_panic();
            slint::platform::update_timers_and_animations();
            open();
            display.render(1000, HEIGHT).or_panic();
            for _ in 0..stops {
                window.press(slint::platform::Key::Tab);
            }
            window.type_text("a");
            if value() == "a" {
                return;
            }
        }
        panic!("(Tab): expected {input} within 40 stops | received: none of them");
    };
    let type_the_next = |input: &str, value: &dyn Fn() -> SharedString| {
        display.render(1000, HEIGHT).or_panic();
        // A row takes its new value as it is drawn, and the input follows in the next turn.
        slint::platform::update_timers_and_animations();
        window.type_text("b");
        assert_eq!(value(), "b", "({input}, typed after Remove)");
    };

    // The last website's input stays, emptied.
    let website = || app.get_form_uris().row_data(0).unwrap_or_default();
    type_a_letter(&|| actions.invoke_new_login(), "the website", &website);
    actions.invoke_form_remove("uri".into(), 0);
    type_the_next("the website", &website);

    // A field of one line, and one of several.
    for (kind, item, key, multiline) in [
        (ui::Kind::Identity, "Ana Souza", "ssn", false),
        (ui::Kind::Note, "Wi-Fi at home", "notes", true),
    ] {
        let edit = || {
            actions.invoke_select_row(row_named(&app, kind, item));
            actions.invoke_edit_item();
        };
        let field = || app.get_item_fields().iter().find(|field| field.key == key);
        let value = || field().map(|field| field.value).unwrap_or_default();
        type_a_letter(&edit, key, &value);
        let offered = field().map(|field| (field.multiline, field.can_clear));
        assert_eq!(offered, Some((multiline, true)), "({key}): several lines, Remove offered");
        actions.invoke_item_clear(key.into());
        type_the_next(key, &value);
    }
}

/// The Activity search is built anew with its section: it comes back holding what still
/// filters the list, so Escape clears it.
#[test]
fn the_activity_search_holds_what_filters_the_list_after_a_section_switch() {
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let actions = window.window.global::<Actions>();
    let app = window.window.global::<App>();
    let show = |section: ui::Section| {
        actions.invoke_show_section(section);
        window.pump(Duration::from_millis(100));
        display.render(1000, HEIGHT).or_panic();
    };
    show(ui::Section::Activity);
    window.settle("records", |app| app.get_activity_total() > 0).or_panic();
    display.render(1000, HEIGHT).or_panic();
    window.type_text("nothing holds this");
    assert_eq!(app.get_activity_visible(), 0, "(search): expected no record listed");

    show(ui::Section::Keys);
    show(ui::Section::Activity);
    window.press(Key::Escape);

    let listed = (app.get_activity_visible(), app.get_activity_total());
    assert_eq!(listed.0, listed.1, "(Escape after a section switch): expected every record");
}

/// The email typed for one vault goes with its field: Log in, over a field that came back
/// empty, sends no email.
#[test]
fn an_email_field_that_comes_back_empty_sends_no_earlier_email() {
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    let sent = Rc::new(RefCell::new(None));
    let noted = Rc::clone(&sent);
    window.window.global::<Actions>().on_login(move |email| {
        noted.replace(Some(email.to_string()));
    });
    app.set_screen(ui::Screen::LoggedOut);
    app.set_busy(false);
    let log_in = |field_shown: bool| {
        app.set_ask_email(field_shown);
        display.render(1000, HEIGHT).or_panic();
    };
    log_in(true);
    window.type_text("old@example.com");
    window.press(Key::Return);
    assert_eq!(sent.take().as_deref(), Some("old@example.com"), "(Enter): email sent");

    log_in(false);
    log_in(true);
    window.press(Key::Tab);
    window.press(Key::Return);

    assert_eq!(*sent.borrow(), Some(String::new()), "(Log in, empty field): email sent");
}

/// The list of keys may get shorter under its cursor, which then acts on the last key left.
#[test]
fn the_key_cursor_stays_on_a_key_when_the_list_gets_shorter() {
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    let copied = Rc::new(RefCell::new(Vec::new()));
    let noted = Rc::clone(&copied);
    let actions = window.window.global::<Actions>();
    actions.on_copy_key(move |index, _| noted.borrow_mut().push(index));
    actions.invoke_show_section(ui::Section::Keys);
    display.render(1000, HEIGHT).or_panic();
    slint::platform::update_timers_and_animations();
    let keys: Vec<ui::KeyRow> = app.get_keys().iter().collect();
    assert!(keys.len() > 2, "(vault fixture): expected more than 2 keys");
    for _ in &keys {
        window.press(Key::DownArrow);
    }

    app.set_keys(ModelRc::new(VecModel::from(keys[..2].to_vec())));
    window.press(Key::Return);
    window.press(Key::UpArrow);
    window.press(Key::Return);

    assert_eq!(*copied.borrow(), [1, 0], "(2 keys left, Enter, Up, Enter): keys copied");
}

/// A divider under the keyboard: Right and Left move it by a step, within its bounds, and
/// Enter gives the column its own width back.
#[test]
fn the_dividers_are_moved_and_reset_from_the_keyboard() {
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    display.render(1040, HEIGHT).or_panic();

    // The sidebar's: Right widens it.
    let own = window.window.get_sidebar_width();
    tab_until(&window, "the sidebar's divider", || {
        window.press(Key::RightArrow);
        app.get_sidebar_size() > 0.0
    });
    let received = app.get_sidebar_size();
    assert_eq!(received, own + 16.0, "(Right): expected the sidebar a step wider");
    window.press(Key::LeftArrow);
    assert_eq!(app.get_sidebar_size(), own, "(Left): expected the step undone");
    for _ in 0..5 {
        window.press(Key::LeftArrow);
    }
    assert_eq!(app.get_sidebar_size(), 176.0, "(Left, at the bound): expected it to stop there");
    window.press(Key::Return);
    assert_eq!(app.get_sidebar_size(), 0.0, "(Enter): expected the sidebar's own width");

    // The list's.
    let own = window.window.get_vault_width();
    tab_until(&window, "the list's divider", || {
        window.press(Key::RightArrow);
        app.get_vault_list_size() > 0.0
    });
    let received = app.get_vault_list_size();
    assert_eq!(received, own + 16.0, "(Right): expected the list a step wider");
    window.press(Key::Space);
    assert_eq!(app.get_vault_list_size(), 0.0, "(Space): expected the list's own width");

    // The record's detail is on the divider's right: Right narrows it.
    app.set_section(ui::Section::Activity);
    app.set_activity_screen(ui::ActivityScreen::List);
    app.set_activity_detail_open(true);
    display.render(1040, HEIGHT).or_panic();
    let own = window.window.get_activity_width();
    tab_until(&window, "the detail's divider", || {
        window.press(Key::LeftArrow);
        app.get_activity_detail_size() > 0.0
    });
    let received = app.get_activity_detail_size();
    assert!(received > own, "(Left): expected the detail over {own} px | received: {received}");
    window.press(Key::RightArrow);
    assert_eq!(app.get_activity_detail_size(), own, "(Right): expected the step undone");
}

/// Quick unlock off and not to be turned on: Tab still reaches the toggle, its reason is
/// written under it, above what follows the toolbar, and neither Enter nor Space switch it.
#[test]
fn a_toggle_that_is_off_says_why_when_the_keyboard_is_on_it() {
    use slint::platform::Key;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    let switched = Rc::new(Cell::new(0));
    let counted = Rc::clone(&switched);
    window
        .window
        .global::<Actions>()
        .on_switch_quick_unlock(move || counted.set(counted.get() + 1));
    app.set_quick_unlock_can_switch(false);
    // Held, so that two pictures differ by what changed and not by what still moves.
    let _clock = display.hold_clock();
    let picture = |reason: &str| {
        app.set_quick_unlock_tip(reason.into());
        display.render(1040, HEIGHT).or_panic();
        let snapshot = window.window.window().take_snapshot();
        snapshot.unwrap_or_else(|error| panic!("(snapshot): {error}")).as_slice().to_vec()
    };
    // The same words in another order, too long for one line: both cards have one size, so
    // the pixels that differ are all inside the card.
    let reasons = [
        "Windows Hello is not set up on this device, so quick unlock cannot be turned on.",
        "Quick unlock cannot be turned on, so set up Windows Hello is not on this device.",
    ];
    let mut written = Vec::new();
    tab_until(&window, "the reason written", || {
        let (one, other) = (picture(reasons[0]), picture(reasons[1]));
        written = (0..one.len()).filter(|&at| one[at] != other[at]).collect();
        !written.is_empty()
    });

    // What stands under the toolbar does not show through the card: its words stay as they
    // are when the line of counts below says something long.
    let over_nothing = picture(reasons[0]);
    app.set_notice("Copied the password of the item. ".repeat(6).into());
    let over_a_notice = picture(reasons[0]);
    assert!(over_a_notice != over_nothing, "(a long notice): expected it drawn");
    let through = written.iter().filter(|&&at| over_a_notice[at] != over_nothing[at]).count();
    assert_eq!(through, 0, "(card over a notice): expected none of the notice in its words");

    window.press(Key::Return);
    window.press(Key::Space);
    assert_eq!(switched.get(), 0, "(Enter, Space on an off toggle): expected nothing switched");
}

#[test]
fn two_vaults_render_in_the_sidebar_and_in_the_search() {
    in_each_language(two_vaults_render_in_the_sidebar_and_in_the_search_in_one_language);
}

fn two_vaults_render_in_the_sidebar_and_in_the_search_in_one_language() {
    use chaveiro_gui::fixture::several_vaults::SeveralVaultsDaemon;

    let display = HeadlessDisplay::install().or_panic();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let open = |name: &str| FixtureDaemon::open(&fixtures.join(name)).or_panic();
    // Home's name is long, as a vault named after a client can be: the sidebar elides it.
    let daemon = SeveralVaultsDaemon::new(vec![
        ("work".into(), open("keepass")),
        ("home-and-the-family-accounts".into(), open("vault")),
        ("archive".into(), open("locked")),
    ])
    .or_panic();
    let window =
        FixtureWindow::open_over(&display, "several-vaults".into(), Arc::new(daemon)).or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    window
        .settle("two vaults unlocked, one locked", |app| {
            app.get_vaults().row_count() == 3
                && app.get_screen() == ui::Screen::Unlocked
                && app.get_vaults().iter().all(|entry| !entry.state.is_empty())
        })
        .or_panic();
    assert_eq!(vault_entries(&app), ["work*", "home-and-the-family-accounts", "archive"]);
    let mut failures = window.render_widths("several vaults in the sidebar");

    // A search from work finds home's items too, each row naming its vault.
    window.shell.search("GitHub");
    window
        .settle("search across vaults", |app| app.get_marks_vaults() && app.get_visible_count() > 0)
        .or_panic();
    failures.extend(window.render_widths("search across vaults"));

    // The locked vault, chosen in the sidebar, shows its lock screen.
    actions.invoke_choose_vault(2);
    window.settle("archive chosen", |app| app.get_screen() == ui::Screen::Locked).or_panic();
    assert_eq!(vault_entries(&app), ["work", "home-and-the-family-accounts", "archive*"]);
    failures.extend(window.render_widths("a locked vault chosen beside others"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn move_to_renders_beside_two_unlocked_vaults_and_takes_the_item_away() {
    in_each_language(
        move_to_renders_beside_two_unlocked_vaults_and_takes_the_item_away_in_one_language,
    );
}

fn move_to_renders_beside_two_unlocked_vaults_and_takes_the_item_away_in_one_language() {
    use chaveiro_gui::fixture::several_vaults::SeveralVaultsDaemon;

    let display = HeadlessDisplay::install().or_panic();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let open = |name: &str| FixtureDaemon::open(&fixtures.join(name)).or_panic();
    let daemon = SeveralVaultsDaemon::new(vec![
        ("work".into(), open("keepass")),
        ("home-and-the-family-accounts".into(), open("vault")),
    ])
    .or_panic();
    let window =
        FixtureWindow::open_over(&display, "several-vaults".into(), Arc::new(daemon)).or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    window
        .settle("two vaults unlocked", |app| {
            app.get_vaults().row_count() == 2 && app.get_screen() == ui::Screen::Unlocked
        })
        .or_panic();
    actions.invoke_select_row(first_login(&app));
    window
        .settle("a login selected", |app| {
            app.get_has_detail() && app.get_move_targets().row_count() == 1
        })
        .or_panic();
    let targets: Vec<String> =
        app.get_move_targets().iter().map(|target| target.to_string()).collect();
    assert_eq!(targets, ["home-and-the-family-accounts"]);
    let name = app.get_detail_name().to_string();
    let mut failures = window.render_widths("Move to beside two unlocked vaults");

    let count = app.get_visible_count();
    actions.invoke_move_item("home-and-the-family-accounts".into());
    window.settle("the item moved", |app| !app.get_notice().is_empty()).or_panic();
    assert_eq!(app.get_visible_count(), count - 1, "(after the move): expected one row fewer");
    let notice = app.get_notice().to_string();
    assert!(
        notice.contains(&name) && notice.contains("home-and-the-family-accounts"),
        "(after the move): expected a notice naming {name} and the vault | received: {notice}"
    );
    failures.extend(window.render_widths("an item moved to another vault"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn one_vault_keeps_the_one_vault_entry_and_unmarked_rows() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    window.shell.search("git");
    slint::platform::update_timers_and_animations();
    assert!(
        app.get_vaults().row_count() == 0 && !app.get_marks_vaults(),
        "(one vault): expected the one Vault entry and no row marked | received: {:?}, \
         marked {}",
        vault_entries(&app),
        app.get_marks_vaults()
    );
    let failures = window.render_widths("one vault searched");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_search_box_holds_what_filters_the_list_after_a_section_switch() {
    in_each_language(
        the_search_box_holds_what_filters_the_list_after_a_section_switch_in_one_language,
    );
}

fn the_search_box_holds_what_filters_the_list_after_a_section_switch_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let failures = window.search_box_holds_what_filters_the_list().or_panic();
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // A lock starts clean: the search box is empty, and holds nothing from before when the
    // vault is unlocked again.
    let app = window.window.global::<App>();
    assert_eq!(
        app.get_search_text().as_str(),
        "gith",
        "(before the lock): expected the typed search"
    );
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/locked");
    let locked = FixtureDaemon::open(&directory).or_panic();
    window.shell.apply(worker::poll_once(&locked));
    assert_eq!(
        app.get_search_text().as_str(),
        "",
        "(after a lock): expected the search box cleared | received: {:?}",
        app.get_search_text()
    );
}

/// The password of the login form says when it has the keyboard, and the fields around it
/// do not: Tab walks the form, and the reports come only on reaching the password and on
/// leaving it.
#[test]
fn the_login_password_reports_the_keyboard_and_the_other_fields_do_not() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let actions = window.window.global::<Actions>();
    let reports = Rc::new(RefCell::new(Vec::new()));
    actions.on_secret_typing({
        let reports = Rc::clone(&reports);
        move |focused| reports.borrow_mut().push(focused)
    });
    actions.invoke_new_login();
    window
        .settle("new login form", |app| app.get_form_open() && !app.get_form_editing())
        .or_panic();
    // Past the password and on; the form has fewer stops than this.
    for _ in 0..12 {
        window.press(slint::platform::Key::Tab);
        if reports.borrow().contains(&false) {
            break;
        }
    }
    let reports = reports.borrow().clone();
    assert_eq!(
        reports.first().copied(),
        Some(true),
        "(Tab onto the password): expected true first | received: {reports:?}"
    );
    assert_eq!(
        reports.last().copied(),
        Some(false),
        "(Tab past the password): expected false last | received: {reports:?}"
    );
    assert!(
        reports[1..reports.len() - 1].iter().all(|&focused| focused),
        "(while on the password): expected only beats | received: {reports:?}"
    );
}

/// A one-time code on screen moves once a second, when its seconds change, and is still in
/// between: the easing of the bar under the number has settled within 300 ms of each tick.
/// A 900 ms easing, as the bar once had, keeps an animation running for nine tenths of every
/// second, and the window drawing a frame per refresh of the screen (about a tenth of a core
/// on Windows, measured) for as long as the code is up.
#[test]
fn a_code_counting_down_is_still_between_its_seconds() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = FixtureDaemon::with_scenario(&directory, |scenario| {
        // Gate off, so the code comes without the fixture's dialog.
        scenario.gate = Some("none".into());
        // A code with all 30 of its seconds left, whatever the system's time: the two ticks
        // never reach its last second, where the countdown stays at 0 until the next code
        // comes, and that code would come from a worker thread.
        scenario.totp_unix_seconds = Some(1_800_000_000);
    })
    .or_panic();
    let window =
        FixtureWindow::open_over(&display, "vault".to_owned(), Arc::new(daemon)).or_panic();
    // The model's time is the display's from here on, so the seconds of the code move only
    // when the test moves the display's clock.
    window.shell.set_clock(Rc::new(display.instant_source()));
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    window.shell.search("fastmail");
    let totp = window
        .shell
        .model
        .borrow()
        .view(Instant::now())
        .vault
        .detail
        .and_then(|detail| detail.fields.iter().position(|field| field.name == "totp"))
        .unwrap_or_else(|| panic!("(Fastmail): expected a one-time code field"));
    window.shell.update(|model, now| model.field_action(totp, FieldPurpose::Reveal, now));
    window
        .settle("a code shown", |app| {
            app.get_fields().iter().any(|field| field.shown && field.countdown >= 0)
        })
        .or_panic();

    // Two ticks of the countdown. The bar eases for 150 ms and a row's background for 100 ms
    // after a refresh; what the bar's old 900 ms easing did was to still be moving between
    // the ticks, so nothing may be moving once `SETTLED_AFTER` has passed since the seconds
    // changed.
    //
    // The animations, the shell's timer and the model's time all run on the display's
    // clock, held here and moved a frame at a time, so each frame is drawn at a known time
    // after the change however slowly the machine draws. The shell's timer fires a second
    // after its last refresh, as the held clock passes that time; the tick it runs shows the
    // new seconds. The watch after a change ends before the next tick is due.
    const FRAME: Duration = Duration::from_millis(40);
    const SETTLED_AFTER: Duration = Duration::from_millis(300);
    const WATCHED_FOR: Duration = Duration::from_millis(600);
    const TICK_WITHIN: Duration = Duration::from_secs(2);
    let countdown =
        || window.window.global::<App>().get_fields().iter().map(|field| field.countdown).max();
    let clock = display.hold_clock();
    display.render(1040, 680).or_panic();
    let mut seconds_seen = std::collections::BTreeSet::new();
    seconds_seen.extend(countdown());
    for tick in 1..=2 {
        let before = countdown();
        let waiting_since = clock.now();
        while countdown() == before {
            let waited = clock.now() - waiting_since;
            assert!(
                waited < TICK_WITHIN,
                "(code at {before:?} s, tick {tick}): expected its seconds to change within \
                 {TICK_WITHIN:?} on the display's clock | received: no change after {waited:?}"
            );
            clock.advance(FRAME);
            display.render(1040, 680).or_panic();
        }
        let seconds = countdown();
        seconds_seen.extend(seconds);
        let changed_at = clock.now();
        let mut eased_at_first = None;
        let mut frames_checked = 0;
        while clock.now() - changed_at < WATCHED_FOR {
            clock.advance(FRAME);
            display.render(1040, 680).or_panic();
            let animating = window.window.window().has_active_animations();
            eased_at_first.get_or_insert(animating);
            let since_change = clock.now() - changed_at;
            if since_change >= SETTLED_AFTER {
                frames_checked += 1;
                assert!(
                    !animating,
                    "(code at {seconds:?} s, {since_change:?} after its seconds changed): \
                     expected no animation running | received: one, which keeps the window \
                     drawing every frame"
                );
            }
        }
        // Without it the check above would pass on a window that never drew the change.
        assert_eq!(
            eased_at_first,
            Some(true),
            "(code at {seconds:?} s, first frame after its seconds changed): expected the bar \
             easing to its new width"
        );
        assert!(
            frames_checked >= 5,
            "(code at {seconds:?} s): expected 5 frames or more checked | received: \
             {frames_checked}"
        );
    }
    assert!(
        seconds_seen.len() >= 3,
        "(countdown over two ticks): expected three different seconds | received: \
         {seconds_seen:?}"
    );
}

/// The shell's reading of the window's signals: a minimize sets the state, a restore, the
/// keyboard coming back and a raise from the daemon each clear it, so that a missed restore
/// never leaves the countdowns frozen.
#[test]
fn the_shell_follows_the_minimized_state_and_every_sign_of_the_window_being_up_clears_it() {
    use chaveiro_gui::minimized::WindowSignal;

    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let minimized = || window.shell.model.borrow().minimized();
    let size = WindowSignal::Resized { width: 1040, height: 680 };
    let nothing = WindowSignal::Resized { width: 0, height: 0 };
    assert!(!minimized(), "(window opened): expected not minimized | received: minimized");

    // Windows: the keyboard goes, the size goes to nothing; then the size comes back with
    // winit reading the window as not minimized.
    window.shell.window_signal(WindowSignal::Focused(false), true);
    assert!(!minimized(), "(focus lost): expected no state change | received: minimized");
    window.shell.window_signal(nothing, true);
    assert!(minimized(), "(resized to nothing): expected minimized | received: not minimized");
    window.shell.window_signal(size, false);
    assert!(!minimized(), "(restored size): expected not minimized | received: minimized");

    // A restore that sends no size, only the keyboard back.
    window.shell.window_signal(nothing, true);
    window.shell.window_signal(WindowSignal::Focused(true), true);
    assert!(
        !minimized(),
        "(keyboard back after a minimize): expected not minimized | received: minimized"
    );

    // The daemon raises the window out of the taskbar.
    window.shell.minimized_changed(true);
    assert!(minimized(), "(minimized_changed(true)): expected minimized | received: not minimized");
    window.shell.perform(vec![Effect::Raise]);
    assert!(!minimized(), "(raised): expected not minimized | received: minimized");
}

/// The window's smallest size, from `min-width` and `min-height` in `ui/app.slint`.
const MINIMUM_SIZE: (u32, u32) = (800, 480);

/// The vault pane's width at the minimum window width: the window less the sidebar (184 px
/// below 900 px) and its 1 px divider.
const MINIMUM_PANE_WIDTH: f32 = 615.0;

/// The footer's side padding: `Theme.gap-wide` and 4 px.
const FOOTER_PADDING: f32 = 20.0;

/// How far past an edge a text may measure from rounding.
const SLACK: f32 = 0.5;

/// Where the footer's two texts end, in a footer `width` wide that holds `counts` on the
/// left and `message` on the right.
fn footer_text_ends(width: f32, counts: &str, message: &str, busy: bool) -> (f32, f32) {
    let probe =
        ui::ListFooterProbe::new().unwrap_or_else(|error| panic!("(footer probe): {error}"));
    chaveiro_gui::select_slint_language();
    probe.set_counts(counts.into());
    probe.set_message(message.into());
    probe.set_busy(busy);
    probe.window().set_size(slint::PhysicalSize::new(width as u32, 26));
    slint::platform::update_timers_and_animations();
    (probe.get_counts_right(), probe.get_message_right())
}

/// The size of a toast saying `text` in a place `room` wide.
fn toast_size(text: &str, room: f32) -> (f32, f32) {
    let probe = ui::ToastProbe::new().unwrap_or_else(|error| panic!("(toast probe): {error}"));
    chaveiro_gui::select_slint_language();
    probe.set_text(text.into());
    probe.set_room(room);
    probe.window().set_size(slint::PhysicalSize::new(room as u32, 200));
    slint::platform::update_timers_and_animations();
    (probe.get_toast_width(), probe.get_toast_height())
}

/// A line of `words` words, none very long, so that it wraps wherever it is cut.
fn long_line(words: usize) -> String {
    (0..words).map(|index| format!("word{index}")).collect::<Vec<_>>().join(" ")
}

/// The footer's two texts stay inside the footer, with an ellipsis where they were cut,
/// however long they are, at the narrowest pane.
#[test]
fn the_footer_elides_a_long_text_instead_of_running_past_the_pane() {
    in_each_language(
        the_footer_elides_a_long_text_instead_of_running_past_the_pane_in_one_language,
    );
}

fn the_footer_elides_a_long_text_instead_of_running_past_the_pane_in_one_language() {
    HeadlessDisplay::install().or_panic();
    let right_edge = MINIMUM_PANE_WIDTH - FOOTER_PADDING + SLACK;
    let long = long_line(60);
    for (what, counts, message, busy) in [
        ("short counts, short message", "120 items", "Synced", false),
        ("long counts", long.as_str(), "Synced", false),
        ("long message", "120 items", long.as_str(), false),
        ("long counts and message", long.as_str(), long.as_str(), false),
        ("long counts and message, busy", long.as_str(), long.as_str(), true),
    ] {
        let (counts_right, message_right) =
            footer_text_ends(MINIMUM_PANE_WIDTH, counts, message, busy);
        assert!(
            counts_right <= right_edge && message_right <= right_edge,
            "(footer, {what}, {MINIMUM_PANE_WIDTH} px wide): expected both texts to end by \
             {right_edge} | received: counts end at {counts_right}, message at {message_right}"
        );
    }
    // Short text is not shortened: the counts keep the room they ask for.
    let (counts_right, _) = footer_text_ends(MINIMUM_PANE_WIDTH, "120 items", "", false);
    assert!(
        counts_right > FOOTER_PADDING + 30.0,
        "(footer, short counts): expected them whole | received: ending at {counts_right}"
    );
}

/// A short toast is the pill it always was; a long one wraps inside the room it has.
#[test]
fn a_long_toast_wraps_inside_its_room_and_a_short_one_stays_a_pill() {
    in_each_language(
        a_long_toast_wraps_inside_its_room_and_a_short_one_stays_a_pill_in_one_language,
    );
}

fn a_long_toast_wraps_inside_its_room_and_a_short_one_stays_a_pill_in_one_language() {
    HeadlessDisplay::install().or_panic();
    let short = "Copied password · clears in 20 s";
    let long = long_line(80);
    let wide = toast_size(short, 2000.0);
    let narrow = toast_size(short, 600.0);
    assert_eq!(
        (wide, wide.1),
        (narrow, 34.0),
        "(short toast): expected the same one-line pill, 34 px tall, in any room"
    );
    for room in [600.0_f32, 300.0, 120.0] {
        let (width, height) = toast_size(&long, room);
        assert!(
            width <= room - 32.0 + SLACK,
            "(long toast, room {room}): expected it to leave 16 px on each side | received: {width} wide"
        );
        assert!(
            height > 34.0,
            "(long toast, room {room}): expected it to wrap onto more lines | received: {height} tall"
        );
    }
}

/// A long toast and a long footer, drawn in the window at its smallest size: nothing panics
/// (a text that reads its own width would, at run time), Slint logs nothing, and the frame
/// is not blank.
#[test]
fn a_long_toast_and_footer_render_at_the_minimum_window_size() {
    in_each_language(a_long_toast_and_footer_render_at_the_minimum_window_size_in_one_language);
}

fn a_long_toast_and_footer_render_at_the_minimum_window_size_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    let long = long_line(80);
    // The properties the shell would write for these texts. Nothing refreshes in between.
    app.set_toast(long.as_str().into());
    app.set_notice(long.as_str().into());
    app.set_sync_words(long.as_str().into());
    let (width, height) = MINIMUM_SIZE;
    enter(format!("(long toast and footer, {width} x {height})"));
    let frame = display.render(width, height).or_panic();
    assert!(
        frame.foreground_pixels > 0,
        "(long toast and footer, {width} x {height}): expected something drawn | received: a blank frame"
    );
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(long toast and footer, {width} x {height}): expected Slint to log nothing | received: {logged:?}"
    );
}

/// Moves the pointer to `(x, y)` in the window, moves the held `clock` on by `lasting` and
/// draws. A hover's delay and fades run on that clock, so the picture is the one of exactly
/// that long into the hover, however slowly the machine draws.
fn hover_for(
    display: &HeadlessDisplay,
    window: &FixtureWindow<'_>,
    clock: &HeldClock,
    (x, y): (f32, f32),
    lasting: Duration,
) -> u64 {
    const FRAME: Duration = Duration::from_millis(10);
    window.window.window().dispatch_event(slint::platform::WindowEvent::PointerMoved {
        position: slint::LogicalPosition::new(x, y),
    });
    let until = clock.now() + lasting;
    while clock.now() < until {
        slint::platform::update_timers_and_animations();
        clock.advance(FRAME);
    }
    display.render(1040, 680).or_panic().fingerprint
}

/// On a held clock a picture depends on where the pointer has been and for how long on that
/// clock, not on how long the test takes: a stall between two steps changes nothing.
#[test]
fn a_hover_is_timed_by_the_held_clock_alone() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let clock = display.hold_clock();
    display.render(1040, 680).or_panic();
    let started = clock.now();
    let at = |lasting| hover_for(&display, &window, &clock, (700.0, 600.0), lasting);
    let first = at(Duration::from_millis(250));
    assert_eq!(clock.now() - started, Duration::from_millis(250), "(hover_for, 250 ms)");
    // Longer than a hint's delay and than half a caret's blink.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        at(Duration::from_millis(750)),
        first,
        "(a pointer resting on no button, after a stall): expected the same picture"
    );
}

/// An icon-only button names itself after a short hover, and the hint goes with the pointer.
#[test]
fn an_icon_only_button_names_itself_on_hover_and_the_hint_leaves_with_the_pointer() {
    in_each_language(an_icon_only_button_names_itself_on_hover_and_the_hint_leaves_with_the_pointer_in_one_language);
}

fn an_icon_only_button_names_itself_on_hover_and_the_hint_leaves_with_the_pointer_in_one_language()
{
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    window.window.global::<Actions>().invoke_select_row(first_login(&app));
    window.settle("detail of the first login", |app| app.get_has_detail()).or_panic();
    // Size the window first: a pointer position means nothing before that.
    display.render(1040, 680).or_panic();
    // The copy button of the first field, in the 1040 x 680 window: found in a render of it.
    let button = (939.0, 196.0);
    // Away from every button.
    let away = (700.0, 600.0);
    let clock = display.hold_clock();
    let at =
        |point, millis| hover_for(&display, &window, &clock, point, Duration::from_millis(millis));
    let bare = at(away, 500);
    // The button's own hover wash (120 ms) is settled by 250 ms; the hint, due at 500 ms, is
    // what changes the picture after that.
    let soon = at(button, 250);
    assert_ne!(
        soon, bare,
        "(hover, 250 ms): expected the button's wash to change the picture | received: the bare picture"
    );
    assert_ne!(
        at(button, 500),
        soon,
        "(hint, 750 ms into a hover over \"Copy User name\"): expected a hint added to the \
         picture of 250 ms in | received: the same picture"
    );
    assert_eq!(
        at(away, 500),
        bare,
        "(hint, pointer moved away): expected the bare picture again | received: another one"
    );
    let logged = display.take_log();
    assert!(logged.is_empty(), "(hint): expected Slint to log nothing | received: {logged:?}");
}

/// A hint showing over a button that goes away (the vault locks and the screen is swapped
/// under a resting pointer) leaves nothing behind: the locked screen is drawn as a window
/// that never had a hint draws it.
#[test]
fn a_hover_hint_does_not_outlive_the_button_it_named() {
    in_each_language(a_hover_hint_does_not_outlive_the_button_it_named_in_one_language);
}

fn a_hover_hint_does_not_outlive_the_button_it_named_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    let app = window.window.global::<App>();
    window.window.global::<Actions>().invoke_select_row(first_login(&app));
    window.settle("detail of the first login", |app| app.get_has_detail()).or_panic();
    display.render(1040, 680).or_panic();
    // The copy button of the first field, as in the hover test above.
    let button = (939.0, 196.0);
    let clock = display.hold_clock();
    let soon = hover_for(&display, &window, &clock, button, Duration::from_millis(250));
    let shown = hover_for(&display, &window, &clock, button, Duration::from_millis(500));
    assert_ne!(
        shown, soon,
        "(hint before the lock): expected the hint up 750 ms in | received: the picture of 250 ms in"
    );

    // The vault locks with the pointer still on the button: the screen under it is swapped.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/locked");
    let locked = FixtureDaemon::open(&directory).or_panic();
    window.shell.apply(worker::poll_once(&locked));
    let corner = (2.0, 2.0);
    let after_the_lock = hover_for(&display, &window, &clock, corner, Duration::from_millis(700));
    assert!(
        window.window.global::<App>().get_screen() == ui::Screen::Locked,
        "(after the lock): expected the locked screen"
    );

    // The same screen from a window that never showed a hint.
    let reference = FixtureWindow::open(&display, &directory).or_panic();
    reference
        .settle("locked", |app| {
            app.get_screen() == ui::Screen::Locked && app.get_quick_unlock_shown()
        })
        .or_panic();
    let untouched = hover_for(&display, &reference, &clock, corner, Duration::from_millis(700));
    assert_eq!(
        after_the_lock, untouched,
        "(locked screen after a hint was up): expected the picture of a window without one \
         | received: another, with something left over"
    );
    let logged = display.take_log();
    assert!(logged.is_empty(), "(hint): expected Slint to log nothing | received: {logged:?}");
}

/// Walks every screen of the fixture `name` in `language` and fails with all that went wrong
/// on the way. The Rust text of the window comes from the thread's language and the Slint
/// text from the language `assemble` selects when it builds the window, so the whole walk,
/// window included, runs inside `with_language`.
fn every_screen_renders_on_fixture(name: &str, language: chaveiro_i18n::Language) {
    chaveiro_i18n::with_language(language, || walk_every_screen_of_fixture(name, language));
}

fn walk_every_screen_of_fixture(name: &str, language: chaveiro_i18n::Language) {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
    let steps = walk_for(name).unwrap_or_else(|| {
        panic!("(fixture {name}): expected a walk for it in walk_for | received: none")
    });
    enter(format!("(fixture {name}, {}, opening)", language.tag()));
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let window = FixtureWindow::open(&display, &directory)?;
        let mut found = window.walk(&steps)?;
        if name == "vault" {
            // The typing check follows the New menu on purpose: keys must reach a form
            // this window opens after the menu has been opened and closed, as they do
            // in the real window (checked by hand on the vault fixture).
            found.extend(window.new_menu_by_keyboard()?);
            found.extend(window.typed_value_moves_with_its_field()?);
        }
        Ok::<_, String>(found)
    }));
    let failures = match outcome {
        Ok(Ok(found)) => found,
        Ok(Err(error)) => vec![error],
        Err(payload) => vec![format!(
            "{}: expected no panic | received: {}",
            PLACE.with_borrow(Clone::clone),
            panic_text(payload.as_ref())
        )],
    };
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// One test for each fixture, so nextest runs them side by side, each in a process of its
/// own: one test walking all of them took 16 to over 20 s. The list of names lets a test
/// check that no fixture directory is left without one.
macro_rules! every_screen_renders_on {
    ($($english:ident, $portuguese:ident => $fixture:literal),* $(,)?) => {
        $(
            #[test]
            fn $english() {
                every_screen_renders_on_fixture($fixture, chaveiro_i18n::Language::English);
            }

            // Portuguese runs longer than English: the same walk catches the layouts that
            // overflow, and the texts of the catalog that break a screen.
            #[test]
            fn $portuguese() {
                every_screen_renders_on_fixture(
                    $fixture,
                    chaveiro_i18n::Language::BrazilianPortuguese,
                );
            }
        )*
        const FIXTURES_WITH_A_RENDER_TEST: &[&str] = &[$($fixture),*];
    };
}

every_screen_renders_on! {
    every_screen_renders_on_absent, every_screen_renders_on_absent_in_portuguese => "absent",
    every_screen_renders_on_certificates, every_screen_renders_on_certificates_in_portuguese => "certificates",
    every_screen_renders_on_keepass, every_screen_renders_on_keepass_in_portuguese => "keepass",
    every_screen_renders_on_keepass_locked, every_screen_renders_on_keepass_locked_in_portuguese => "keepass-locked",
    every_screen_renders_on_keepass_missing, every_screen_renders_on_keepass_missing_in_portuguese => "keepass-missing",
    every_screen_renders_on_keepass_read_only, every_screen_renders_on_keepass_read_only_in_portuguese => "keepass-read-only",
    every_screen_renders_on_large, every_screen_renders_on_large_in_portuguese => "large",
    every_screen_renders_on_locked, every_screen_renders_on_locked_in_portuguese => "locked",
    every_screen_renders_on_logged_out, every_screen_renders_on_logged_out_in_portuguese => "logged-out",
    every_screen_renders_on_login_required, every_screen_renders_on_login_required_in_portuguese => "login-required",
    every_screen_renders_on_no_vault, every_screen_renders_on_no_vault_in_portuguese => "no-vault",
    every_screen_renders_on_old_agent, every_screen_renders_on_old_agent_in_portuguese => "old-agent",
    every_screen_renders_on_old_item_types, every_screen_renders_on_old_item_types_in_portuguese => "old-item-types",
    every_screen_renders_on_policy_denied, every_screen_renders_on_policy_denied_in_portuguese => "policy-denied",
    every_screen_renders_on_quick_unlock, every_screen_renders_on_quick_unlock_in_portuguese => "quick-unlock",
    every_screen_renders_on_quick_unlock_unavailable, every_screen_renders_on_quick_unlock_unavailable_in_portuguese => "quick-unlock-unavailable",
    every_screen_renders_on_sync_problem, every_screen_renders_on_sync_problem_in_portuguese => "sync-problem",
    every_screen_renders_on_update_available, every_screen_renders_on_update_available_in_portuguese => "update-available",
    every_screen_renders_on_vault, every_screen_renders_on_vault_in_portuguese => "vault",
    every_screen_renders_on_write_denied, every_screen_renders_on_write_denied_in_portuguese => "write-denied",
}

#[test]
fn every_fixture_has_a_render_test_and_a_walk() {
    let directories: Vec<String> = fixture_directories()
        .iter()
        .map(|directory| directory.file_name().unwrap_or_default().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        directories, FIXTURES_WITH_A_RENDER_TEST,
        "(render tests): expected one per fixture directory, in order | received: the \
         directories on the left, the tests on the right"
    );
    let without_a_walk: Vec<&String> =
        directories.iter().filter(|name| walk_for(name).is_none()).collect();
    assert!(
        without_a_walk.is_empty(),
        "(walks): expected one for every fixture in walk_for | received: none for {without_a_walk:?}"
    );
}

/// The `vault` fixture's daemon behind a link that takes `latency` to answer, noting each
/// request as it is made: when, counted from the daemon's creation, and its name.
struct RecordingDaemon {
    inner: FixtureDaemon,
    started: Instant,
    latency: Duration,
    calls: std::sync::Mutex<Vec<(Duration, &'static str)>>,
    /// Signalled with each request noted.
    noted: std::sync::Condvar,
    /// How long the first `ssh-keys` answer waits for a `vault-items` request, if at all.
    keys_wait_for_items: Option<Duration>,
    /// Whether that answer went out with no `vault-items` request made.
    keys_answered_before_items: std::sync::atomic::AtomicBool,
}

impl RecordingDaemon {
    /// Over the `vault` fixture, holding the first `ssh-keys` answer until the items are
    /// asked for, at most `items_wait`. A window that asks for the keys and the items at
    /// once is answered as usual; one that waits for the keys before it asks for the items
    /// gets them only after `items_wait`, and [`RecordingDaemon::keys_answered_before_items`]
    /// says so, however fast or slow the machine runs.
    fn over_the_vault_fixture_holding_the_keys(
        latency: Duration,
        items_wait: Duration,
    ) -> Arc<Self> {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("vault");
        Arc::new(Self {
            keys_wait_for_items: Some(items_wait),
            ..Self::new(&directory, |_| {}, latency)
        })
    }

    fn new(
        directory: &Path,
        adjust: impl FnOnce(&mut chaveiro_gui::fixture::Scenario),
        latency: Duration,
    ) -> Self {
        Self {
            inner: FixtureDaemon::with_scenario(directory, adjust).or_panic(),
            started: Instant::now(),
            latency,
            calls: std::sync::Mutex::default(),
            noted: std::sync::Condvar::new(),
            keys_wait_for_items: None,
            keys_answered_before_items: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether the first `ssh-keys` answer went out before any `vault-items` request: the
    /// window fetched them one after the other.
    fn keys_answered_before_items(&self) -> bool {
        self.keys_answered_before_items.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Holds the first `ssh-keys` answer as [`RecordingDaemon::keys_wait_for_items`] says.
    fn hold_the_first_keys_answer(&self) {
        let Some(items_wait) = self.keys_wait_for_items else { return };
        let calls = self.calls.lock().unwrap();
        let first_keys = calls.iter().filter(|(_, name)| *name == "ssh-keys").count() == 1;
        if !first_keys {
            return;
        }
        let (calls, _) = self
            .noted
            .wait_timeout_while(calls, items_wait, |calls| {
                !calls.iter().any(|(_, name)| *name == "vault-items")
            })
            .unwrap();
        if !calls.iter().any(|(_, name)| *name == "vault-items") {
            self.keys_answered_before_items.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Over the fixture `name`, as `adjust` changes its scenario.
    fn over_fixture(
        name: &str,
        adjust: impl FnOnce(&mut chaveiro_gui::fixture::Scenario),
        latency: Duration,
    ) -> Arc<Self> {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
        Arc::new(Self::new(&directory, adjust, latency))
    }

    fn note(&self, name: &'static str) {
        self.calls.lock().unwrap().push((self.started.elapsed(), name));
        self.noted.notify_all();
    }

    /// The requests made so far, in order.
    fn requests(&self) -> Vec<(Duration, &'static str)> {
        self.calls.lock().unwrap().clone()
    }
}

impl Daemon for RecordingDaemon {
    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        self.note(request.name());
        std::thread::sleep(self.latency);
        if *request == Request::SshKeys {
            self.hold_the_first_keys_answer();
        }
        self.inner.call(request)
    }

    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        self.note("watch");
        self.inner.watch()
    }
}

/// Opening the window reads the status and the keys, and the items as soon as the status
/// says the vault is unlocked, with nothing asked twice: the subscription opening polls
/// once more (it closes the gap between the first poll and the subscription), not twice.
#[test]
fn opening_the_window_asks_the_daemon_for_what_it_shows_once() {
    let display = HeadlessDisplay::install().or_panic();
    let latency = Duration::from_millis(300);
    // The items are asked for when the first status is answered, alongside the keys. The
    // daemon holds the keys' answer until they are, so a window that asked for them only
    // after the keys (the sequential fetch, a round trip slower) is caught by what it
    // asked, not by a clock that a loaded machine stretches (#343). Under the screen's
    // patience, so the hold names itself before the wait for the list gives up.
    let items_wait = PATIENCE / 2;
    let daemon = RecordingDaemon::over_the_vault_fixture_holding_the_keys(latency, items_wait);
    let window = FixtureWindow::open_over(
        &display,
        "vault, 300 ms away".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    let count_of =
        |wanted: &str| daemon.requests().iter().filter(|(_, name)| *name == wanted).count();
    // The list is up; the subscription's own poll follows. Waited for, then given a few
    // round trips more, for anything asked twice to show.
    let started = Instant::now();
    while (count_of("status") < 2 || count_of("ssh-keys") < 2) && started.elapsed() < PATIENCE {
        window.pump(Duration::from_millis(20));
    }
    window.pump(latency * 2);
    let names: Vec<&str> = daemon.requests().iter().map(|(_, name)| *name).collect();
    assert!(
        !daemon.keys_answered_before_items(),
        "(opening on the vault fixture): expected the items asked for while the keys were \
         ({items_wait:?} held for it) | received: no items request before the keys' answer, \
         in {names:?}"
    );
    assert_eq!(
        (count_of("status"), count_of("ssh-keys"), count_of("vault-items")),
        (2, 2, 1),
        "(opening on the vault fixture): expected two polls (the first, and the one after the \
         subscription opened) and the items once | received: {names:?}"
    );
}

/// Whether the toolbar's quick unlock toggle is up, on or off as `on` says, with nothing in
/// flight.
fn quick_unlock_settled(app: &App<'_>, on: bool) -> bool {
    app.get_screen() == ui::Screen::Unlocked
        && app.get_quick_unlock_shown()
        && app.get_quick_unlock_on() == on
        && app.get_quick_unlock_can_switch()
        && !app.get_busy()
}

/// The toolbar's toggle turns quick unlock on, through the fixture's dialog, and off again,
/// and the toolbar draws at every width in each state.
#[test]
fn the_quick_unlock_toggle_turns_it_on_and_off_in_the_toolbar() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon =
        FixtureDaemon::with_scenario(&directory, |scenario| scenario.dialog_ms = 0).or_panic();
    let window =
        FixtureWindow::open_over(&display, "vault, quick dialogs".to_owned(), Arc::new(daemon))
            .or_panic();
    let actions = window.window.global::<Actions>();
    let off: fn(&App<'_>) -> bool = |app| quick_unlock_settled(app, false);
    let on: fn(&App<'_>) -> bool = |app| quick_unlock_settled(app, true);
    let mut failures = Vec::new();
    for (screen, click, reached) in
        [("quick unlock off", false, off), ("quick unlock on", true, on), ("off again", true, off)]
    {
        if click {
            actions.invoke_switch_quick_unlock();
        }
        window.settle(screen, reached).or_panic();
        failures.extend(window.render_widths(screen));
    }
    let app = window.window.global::<App>();
    assert_eq!(
        app.get_notice().as_str(),
        "Quick unlock is off.",
        "(after turning it off): expected the footer to say so"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A key with a certificate shows one more line, in a caution tone when the certificate
/// cannot be offered; a key without one shows nothing more. Each row is drawn at every
/// width of the window with nothing logged by Slint.
#[test]
fn a_key_card_shows_its_certificate_and_a_key_without_one_shows_no_line() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/certificates");
    let window = FixtureWindow::open(&display, &directory).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    window.window.global::<Actions>().invoke_show_section(ui::Section::Keys);
    window.settle("ssh keys", |app| app.get_keys().row_count() > 0).or_panic();

    let rows = window.window.global::<App>().get_keys();
    let line = |name: &str| {
        (0..rows.row_count())
            .filter_map(|row| rows.row_data(row))
            .find(|key| key.name == name)
            .map(|key| (key.certificate.to_string(), key.certificate_tone))
            .unwrap_or_else(|| panic!("(fixture certificates): expected the key {name}"))
    };
    let (infra, infra_tone) = line("infra");
    assert!(
        infra.starts_with("Certificate · ana, deploy, backup") && infra.ends_with("… · no expiry"),
        "(infra): expected the principals cut with an ellipsis, no expiry | received: {infra:?}"
    );
    assert_eq!(infra_tone, ui::Tone::Neutral, "(infra tone)");
    let (backup, backup_tone) = line("backup");
    assert!(
        backup.starts_with("Certificate · backup · expired ")
            && backup.ends_with(" ago, not offered"),
        "(backup): expected an expired certificate | received: {backup:?}"
    );
    assert_eq!(backup_tone, ui::Tone::Caution, "(backup tone)");
    let (deploy, deploy_tone) = line("deploy");
    assert!(
        deploy.starts_with("Certificate not offered: (certificate): expected"),
        "(deploy): expected the reason | received: {deploy:?}"
    );
    assert_eq!(deploy_tone, ui::Tone::Caution, "(deploy tone)");
    assert_eq!(line("git-signing").0, "", "(key without a certificate): expected no line");

    let failures = window.render_widths("ssh keys with certificates");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// An agent older than quick unlock shows no toggle once everything it was asked has come
/// back.
#[test]
fn an_agent_older_than_quick_unlock_shows_no_toggle() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/old-agent");
    let window = FixtureWindow::open(&display, &directory).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    window.pump(Duration::from_millis(300));
    assert!(
        !window.window.global::<App>().get_quick_unlock_shown(),
        "(old-agent): expected no quick unlock toggle | received: one shown"
    );
}

/// What the window of the fixture `name` says about an update, in `language`: the agent
/// line's detail in the sidebar, and the label and value of every Settings row from the
/// "Updates" heading to the next heading. Read from the window's properties, not measured:
/// how the text wraps depends on the fonts of the machine, and the CI runners' differ.
fn update_words_of_fixture(
    name: &str,
    language: chaveiro_i18n::Language,
) -> (String, Vec<(String, String)>) {
    chaveiro_i18n::with_language(language, || {
        let display = HeadlessDisplay::install().or_panic();
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
        let window = FixtureWindow::open(&display, &directory).or_panic();
        window
            .settle("vault list, status read", |app| {
                app.get_screen() == ui::Screen::Unlocked
                    && app.get_item_count() > 0
                    && !app.get_agent_line().is_empty()
            })
            .or_panic();
        window.window.global::<Actions>().invoke_show_section(ui::Section::Settings);
        window
            .settle("settings", |app| app.get_settings_screen() == ui::SettingsScreen::Ready)
            .or_panic();
        let failures = window.render_widths("settings");
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        let app = window.window.global::<App>();
        let rows: Vec<(String, String)> = app
            .get_settings_rows()
            .iter()
            .skip_while(|row| {
                row.kind != ui::SettingKind::Heading || row.label != updates_heading(language)
            })
            .skip(1)
            .take_while(|row| row.kind != ui::SettingKind::Heading)
            .map(|row| (row.label.to_string(), row.value.to_string()))
            .collect();
        (app.get_agent_detail().to_string(), rows)
    })
}

/// The "Updates" heading of the Settings page in `language`. Spelled out because the test
/// binary has no catalog of its own to ask.
const fn updates_heading(language: chaveiro_i18n::Language) -> &'static str {
    match language {
        chaveiro_i18n::Language::BrazilianPortuguese => "Atualizações",
        _ => "Updates",
    }
}

#[test]
fn an_available_update_is_in_the_footer_and_on_the_settings_page_with_its_command() {
    let (detail, rows) =
        update_words_of_fixture("update-available", chaveiro_i18n::Language::English);
    assert_eq!(detail, "Update 0.2.0 available", "(sidebar agent line detail)");
    assert_eq!(
        rows,
        [
            ("Update available".to_owned(), "0.2.0".to_owned()),
            ("How to install it".to_owned(), "chaveiro update check".to_owned()),
            ("Look for updates".to_owned(), String::new()),
            ("Release channel".to_owned(), String::new()),
            ("Install updates".to_owned(), String::new()),
        ],
        "(Updates group of the Settings page): expected the version, the command, then the \
         settings"
    );
}

#[test]
fn an_available_update_is_said_in_portuguese() {
    let (detail, rows) =
        update_words_of_fixture("update-available", chaveiro_i18n::Language::BrazilianPortuguese);
    assert_eq!(detail, "Atualização 0.2.0 disponível", "(sidebar agent line detail)");
    let commands: Vec<&str> = rows.iter().map(|(_, value)| value.as_str()).collect();
    assert_eq!(
        commands,
        ["0.2.0", "chaveiro update check", "", "", ""],
        "(Updates group, Portuguese): expected the version and the command untranslated"
    );
    assert_eq!(rows[0].0, "Atualização disponível", "(Updates group, Portuguese): label");
}

#[test]
fn no_update_says_nothing_in_the_footer_or_on_the_settings_page() {
    let (detail, rows) = update_words_of_fixture("vault", chaveiro_i18n::Language::English);
    assert_eq!(detail, "", "(sidebar agent line detail): expected nothing without an update");
    let labels: Vec<&str> = rows.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(
        labels,
        ["Look for updates", "Release channel", "Install updates"],
        "(Updates group without an update): expected the settings alone"
    );
}

/// The toggle alone, labelled and icon only, hovered: its hint comes up, long as it is, and
/// Slint neither panics nor logs. A text bound to its own width would panic here.
#[test]
fn the_quick_unlock_hint_shows_on_hover_whether_the_toggle_is_labelled_or_not() {
    let display = HeadlessDisplay::install().or_panic();
    display.forget_windows();
    let probe = ui::QuickUnlockToggleProbe::new()
        .unwrap_or_else(|error| panic!("(quick unlock probe): {error}"));
    let app = probe.global::<App>();
    app.set_quick_unlock_shown(true);
    app.set_quick_unlock_label("Quick unlock: off".into());
    app.set_quick_unlock_tip(
        "Quick unlock cannot be turned on here: Windows Hello is not set up on this device, and \
         the agent says so at length to see the hint wrap."
            .into(),
    );
    app.set_quick_unlock_can_switch(false);
    probe.show().unwrap_or_else(|error| panic!("(quick unlock probe): {error}"));
    let (width, height) = (420, 240);
    for labelled in [true, false] {
        let place = format!("(quick unlock hint, labelled: {labelled})");
        enter(place.clone());
        probe.set_show_label(labelled);
        let render =
            || display.render(width, height).unwrap_or_else(|error| panic!("{place}: {error}"));
        let away = slint::LogicalPosition::new(400.0, 230.0);
        probe
            .window()
            .dispatch_event(slint::platform::WindowEvent::PointerMoved { position: away });
        let bare = render().fingerprint;
        probe.window().dispatch_event(slint::platform::WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(12.0, 15.0),
        });
        let until = Instant::now() + Duration::from_secs(5);
        let mut hinted = bare;
        while hinted == bare && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
            hinted = render().fingerprint;
        }
        assert_ne!(
            hinted, bare,
            "{place}: expected the hint drawn within 5 s of a hover | received: the bare picture"
        );
        let logged = display.take_log();
        assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
        probe
            .window()
            .dispatch_event(slint::platform::WindowEvent::PointerMoved { position: away });
        render();
    }
}

/// The Move to menu alone: a click opens it, the arrows move through the vaults, Enter
/// sends the one chosen and Escape closes it with nothing sent.
#[test]
fn the_move_to_menu_opens_on_a_click_and_chooses_with_the_keyboard() {
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let display = HeadlessDisplay::install().or_panic();
    display.forget_windows();
    let probe =
        ui::MoveToMenuProbe::new().unwrap_or_else(|error| panic!("(move to probe): {error}"));
    let app = probe.global::<App>();
    let targets: Vec<SharedString> = ["work", "home", "archive"].map(SharedString::from).to_vec();
    app.set_move_targets(ModelRc::new(VecModel::from(targets)));
    app.set_detail_name("GitHub".into());
    let chosen = Rc::new(RefCell::new(Vec::<String>::new()));
    let sent = Rc::clone(&chosen);
    probe.global::<Actions>().on_move_item(move |to| sent.borrow_mut().push(to.to_string()));
    probe.show().unwrap_or_else(|error| panic!("(move to probe): {error}"));
    let (width, height) = (420, 240);
    let render = |place: &str| {
        display.render(width, height).unwrap_or_else(|error| panic!("({place}): {error}"))
    };
    let closed = render("closed").fingerprint;
    let click = || {
        let position = slint::LogicalPosition::new(14.0, 16.0);
        let button = PointerEventButton::Left;
        probe.window().dispatch_event(WindowEvent::PointerMoved { position });
        probe.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        probe.window().dispatch_event(WindowEvent::PointerReleased { position, button });
        slint::platform::update_timers_and_animations();
    };
    let press = |key: Key| {
        let text: SharedString = key.into();
        probe.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        probe.window().dispatch_event(WindowEvent::KeyReleased { text });
        slint::platform::update_timers_and_animations();
    };

    click();
    let open = render("open").fingerprint;
    assert_ne!(open, closed, "(move to): expected the menu drawn after a click");
    // Down twice reaches archive, Up comes back to home.
    for key in [Key::DownArrow, Key::DownArrow, Key::UpArrow, Key::Return] {
        press(key);
    }
    assert_eq!(*chosen.borrow(), ["home"], "(arrows, then Enter): expected home sent");
    assert_eq!(render("chosen").fingerprint, closed, "(after Enter): expected the menu closed");

    click();
    let open_again = render("open again").fingerprint;
    assert_ne!(open_again, closed, "(second click): expected the menu");
    press(Key::Escape);
    assert_eq!(*chosen.borrow(), ["home"], "(Escape): expected nothing more sent");
    // Escape gives the focus back to the button, so the picture is not the first one.
    assert_ne!(
        render("escaped").fingerprint,
        open_again,
        "(after Escape): expected the menu closed"
    );
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(move to menu): expected Slint to log nothing | received: {logged:?}"
    );
}

/// The Move to menu where the agent compares items: choosing a vault leads to "As a new
/// item" and "Into an item…", and Escape goes back a step before it closes the menu.
#[test]
fn the_move_to_menu_offers_a_second_step_where_items_merge() {
    use slint::platform::{Key, PointerEventButton, WindowEvent};

    let display = HeadlessDisplay::install().or_panic();
    display.forget_windows();
    let probe =
        ui::MoveToMenuProbe::new().unwrap_or_else(|error| panic!("(move to probe): {error}"));
    let app = probe.global::<App>();
    let targets: Vec<SharedString> = ["work", "home", "archive"].map(SharedString::from).to_vec();
    app.set_move_targets(ModelRc::new(VecModel::from(targets)));
    app.set_detail_name("Intranet".into());
    app.set_merge_offered(true);
    let sent = Rc::new(RefCell::new(Vec::<String>::new()));
    let (moved, merged) = (Rc::clone(&sent), Rc::clone(&sent));
    let actions = probe.global::<Actions>();
    actions.on_move_item(move |to| moved.borrow_mut().push(format!("move {to}")));
    actions.on_merge_open(move |to| merged.borrow_mut().push(format!("merge {to}")));
    probe.show().unwrap_or_else(|error| panic!("(move to probe): {error}"));
    let render =
        |place: &str| display.render(420, 240).unwrap_or_else(|error| panic!("({place}): {error}"));
    let closed = render("closed").fingerprint;
    let click = || {
        let position = slint::LogicalPosition::new(14.0, 16.0);
        let button = PointerEventButton::Left;
        probe.window().dispatch_event(WindowEvent::PointerMoved { position });
        probe.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        probe.window().dispatch_event(WindowEvent::PointerReleased { position, button });
        slint::platform::update_timers_and_animations();
    };
    let press = |key: Key| {
        let text: SharedString = key.into();
        probe.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        probe.window().dispatch_event(WindowEvent::KeyReleased { text });
        slint::platform::update_timers_and_animations();
    };

    // Choosing a vault sends nothing yet: the menu asks how.
    click();
    let vaults = render("vaults").fingerprint;
    press(Key::DownArrow);
    press(Key::Return);
    assert!(
        sent.borrow().is_empty(),
        "(vault chosen): expected nothing sent | {:?}",
        sent.borrow()
    );
    let how = render("how").fingerprint;
    assert_ne!(how, vaults, "(vault chosen): expected the second step drawn");

    // The first line, "As a new item", moves as before.
    press(Key::Return);
    assert_eq!(*sent.borrow(), ["move home"], "(As a new item): expected the plain move");
    assert_eq!(render("moved").fingerprint, closed, "(after the choice): expected the menu closed");

    // The second line opens the merge panel for the vault.
    click();
    press(Key::DownArrow);
    press(Key::Return);
    press(Key::DownArrow);
    press(Key::Return);
    assert_eq!(
        *sent.borrow(),
        ["move home", "merge home"],
        "(Into an item…): expected the merge panel asked for home"
    );

    // Escape goes back to the vaults, and the next one closes the menu with nothing sent.
    click();
    press(Key::DownArrow);
    press(Key::Return);
    assert_eq!(render("again").fingerprint, how, "(second visit): expected the second step");
    press(Key::Escape);
    assert_eq!(render("back").fingerprint, vaults, "(Escape): expected the vaults again");
    press(Key::Escape);
    assert_eq!(sent.borrow().len(), 2, "(Escape twice): expected nothing more sent");
    assert_ne!(render("escaped").fingerprint, vaults, "(Escape twice): expected the menu closed");
    let logged = display.take_log();
    assert!(logged.is_empty(), "(move to menu): expected Slint to log nothing | {logged:?}");
}

/// The password the `home` fixture's Intranet login holds in the merge tests: no property of
/// the window may carry it.
const HOME_INTRANET_PASSWORD: &str = "home-intranet-password";
/// The password of the Intranet login of the `keepass` fixture.
const WORK_INTRANET_PASSWORD: &str = "kp-intranet-Zr4!mQ8w";

/// The merge panel in each language: the picker with the item of the same name selected, the
/// comparison with a pick to make, the pick made, and the notice after the merge; every one
/// draws at every width, and none of the panel's properties holds a password.
#[test]
fn the_merge_panel_shows_in_each_language() {
    in_each_language(the_merge_panel_shows_in_one_language);
}

fn the_merge_panel_shows_in_one_language() {
    use chaveiro_gui::fixture::several_vaults::SeveralVaultsDaemon;
    use chaveiro_proto::{SecretText, VaultLogin};

    let display = HeadlessDisplay::install().or_panic();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let open = |name: &str| FixtureDaemon::open(&fixtures.join(name)).or_panic();
    let home = open("vault")
        .holding_login(VaultLogin {
            name: "Intranet".into(),
            username: Some("ana.souza".into()),
            password: Some(SecretText::new(HOME_INTRANET_PASSWORD.to_owned())),
            notes: Some(SecretText::new("Same account as the VPN.".to_owned())),
            uris: vec!["https://intranet.home.example".into()],
            ..VaultLogin::default()
        })
        .or_panic();
    let daemon = SeveralVaultsDaemon::new(vec![
        ("work".into(), open("keepass")),
        ("home-and-the-family-accounts".into(), home),
    ])
    .or_panic();
    let window =
        FixtureWindow::open_over(&display, "several-vaults".into(), Arc::new(daemon)).or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    window
        .settle("two vaults unlocked", |app| {
            app.get_vaults().row_count() == 2 && app.get_screen() == ui::Screen::Unlocked
        })
        .or_panic();
    actions.invoke_select_row(row_named(&app, ui::Kind::Login, "Intranet"));
    window
        .settle("Intranet selected", |app| app.get_has_detail() && app.get_merge_offered())
        .or_panic();
    assert_eq!(app.get_detail_name(), "Intranet");
    let mut failures = window.render_widths("Move to, where items merge");

    // The words of every property the panel has, to look for a value in.
    let panel_text = |app: &App<'_>| {
        let mut text = vec![
            app.get_merge_item_name().to_string(),
            app.get_merge_to().to_string(),
            app.get_merge_problem().to_string(),
            app.get_merge_empty_text().to_string(),
            app.get_merge_target_name().to_string(),
            app.get_merge_note().to_string(),
        ];
        for candidate in app.get_merge_candidates().iter() {
            text.push(candidate.name.to_string());
            text.push(candidate.subtitle.to_string());
        }
        for row in app.get_merge_rows().iter() {
            text.extend([row.field, row.state, row.outcome].map(|word| word.to_string()));
        }
        text.join("\n")
    };
    let assert_no_secret = |step: &str| {
        let shown = panel_text(&app);
        for secret in [HOME_INTRANET_PASSWORD, WORK_INTRANET_PASSWORD, "intranet-seed"] {
            assert!(
                !shown.contains(secret),
                "({step}, {}): expected no secret in the panel | received: {shown}",
                chaveiro_i18n::language().tag()
            );
        }
    };

    actions.invoke_merge_open("home-and-the-family-accounts".into());
    window
        .settle("merge picker", |app| {
            app.get_merge_open() && !app.get_merge_loading() && app.get_merge_selected() == 0
        })
        .unwrap_or_else(|error| {
            panic!(
                "{error} | open {}, loading {}, selected {}, candidates {}, problem {:?}, \
                 offered {}, targets {}",
                app.get_merge_open(),
                app.get_merge_loading(),
                app.get_merge_selected(),
                app.get_merge_candidates().row_count(),
                app.get_merge_problem(),
                app.get_merge_offered(),
                app.get_move_targets().row_count()
            )
        });
    let names: Vec<String> =
        app.get_merge_candidates().iter().map(|candidate| candidate.name.to_string()).collect();
    assert_eq!(
        names.first().map(String::as_str),
        Some("Intranet"),
        "(picker): expected the item of the same name first and selected | received: {names:?}"
    );
    assert!(
        !names.iter().any(|name| name == "Wi-Fi at home"),
        "(picker): expected logins only | received: {names:?}"
    );
    assert_no_secret("picker");
    failures.extend(window.render_widths("merge picker"));

    // The keyboard: Down and Up move the selection, Enter compares with the one selected.
    window.press(slint::platform::Key::DownArrow);
    window.settle("second item selected", |app| app.get_merge_selected() == 1).or_panic();
    window.press(slint::platform::Key::UpArrow);
    window.settle("first item selected again", |app| app.get_merge_selected() == 0).or_panic();
    window.press(slint::platform::Key::Return);
    window
        .settle("comparison", |app| {
            app.get_merge_comparing()
                && !app.get_merge_loading()
                && app.get_merge_rows().row_count() > 0
        })
        .or_panic();
    let rows: Vec<ui::MergeRow> = app.get_merge_rows().iter().collect();
    let password = rows.iter().position(|row| row.conflict).unwrap_or_else(|| {
        panic!("(comparison): expected a field that differs | received: {rows:?}")
    });
    assert_eq!(rows.iter().filter(|row| row.conflict).count(), 1, "(comparison) {rows:?}");
    assert!(
        rows.iter().all(|row| row.pick == -1) && !app.get_merge_can_merge(),
        "(comparison): expected no pick made and Merge off | received: {rows:?}"
    );
    assert_no_secret("comparison");
    failures.extend(window.render_widths("merge comparison, a pick to make"));

    // Back returns to the picker, and Escape does the same from the keyboard.
    actions.invoke_merge_back();
    window.settle("picker again", |app| !app.get_merge_comparing()).or_panic();
    actions.invoke_merge_compare();
    window
        .settle("comparison again", |app| {
            app.get_merge_comparing()
                && !app.get_merge_loading()
                && app.get_merge_rows().row_count() > 0
        })
        .or_panic();
    window.press(slint::platform::Key::Escape);
    window
        .settle("Escape from the comparison", |app| {
            !app.get_merge_comparing() && app.get_merge_open()
        })
        .or_panic();
    actions.invoke_merge_compare();
    window
        .settle("comparison a third time", |app| {
            app.get_merge_comparing()
                && !app.get_merge_loading()
                && app.get_merge_rows().row_count() > 0
        })
        .or_panic();

    actions.invoke_merge_pick(i32::try_from(password).unwrap_or(0), 2);
    window.settle("a pick made", |app| app.get_merge_can_merge()).or_panic();
    assert_eq!(app.get_merge_rows().row_data(password).map(|row| row.pick), Some(2));
    assert_no_secret("pick made");
    failures.extend(window.render_widths("merge comparison, every pick made"));

    let count = app.get_visible_count();
    actions.invoke_merge_confirm();
    window.settle("merged", |app| !app.get_merge_open() && !app.get_notice().is_empty()).or_panic();
    assert_eq!(app.get_visible_count(), count - 1, "(after the merge): expected one row fewer");
    let notice = app.get_notice().to_string();
    assert!(
        notice.contains("Intranet") && notice.contains("home-and-the-family-accounts"),
        "(after the merge): expected a notice naming the item and the vault | received: {notice}"
    );
    failures.extend(window.render_widths("an item merged into another vault"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The collections of an organization show on the new item form alone, where checking one
/// marks it, and the form draws at every width with them.
#[test]
fn the_new_item_form_offers_the_collections_of_organizations() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        scenario.collections = vec![chaveiro_proto::VaultCollection {
            id: "col-1".into(),
            name: "Shared".into(),
            organization_id: "org-1".into(),
            organization: "Acme".into(),
        }];
    })
    .or_panic();
    let window = FixtureWindow::open_over(&display, "vault".into(), Arc::new(daemon)).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    let actions = window.window.global::<Actions>();

    actions.invoke_new_item("note".into());
    window.settle("the collections", |app| app.get_form_places().row_count() == 1).or_panic();
    actions.invoke_form_toggle("place".into(), 0, true);
    window
        .settle("a collection checked", |app| {
            app.get_form_places()
                .row_data(0)
                .is_some_and(|place| place.selected && place.label == "Acme / Shared")
        })
        .or_panic();
    let failures = window.render_widths("new item in a collection");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_form_cancel();
    window.settle("the form closed", |app| !app.get_form_open()).or_panic();
    let app = window.window.global::<App>();
    actions.invoke_select_row(first_login(&app));
    window.settle("a login selected", |app| app.get_can_edit()).or_panic();
    actions.invoke_edit_item();
    window.settle("an edit", |app| app.get_form_open()).or_panic();
    assert_eq!(
        window.window.global::<App>().get_form_places().row_count(),
        0,
        "(edit): expected no collections offered"
    );
}

/// What a KeePass database cannot do, as the requests that would ask for it.
const DATABASE_REFUSES: [&str; 18] = [
    "vault-collections",
    "vault-create-in-collections",
    "vault-login",
    "vault-login-api-key",
    "vault-logout",
    "vault-sync",
    "vault-quick-unlock-enable",
    "vault-create-login",
    "vault-edit-login",
    "vault-trash",
    "vault-restore",
    "vault-create-note",
    "vault-create-ssh-key",
    "vault-trashed",
    "vault-edit-note",
    "vault-generate-password",
    "vault-history-restore",
    "vault-trash-empty",
];

/// The window over the `keepass` fixture behind a recorder, its gate off so a secret comes
/// without the fixture's dialog.
fn database_window<'display>(
    display: &'display HeadlessDisplay,
    name: &str,
) -> (FixtureWindow<'display>, Arc<RecordingDaemon>) {
    let daemon = RecordingDaemon::over_fixture(
        name,
        |scenario| {
            scenario.gate = Some("none".into());
            scenario.dialog_ms = 0;
        },
        Duration::ZERO,
    );
    let window =
        FixtureWindow::open_over(display, name.to_owned(), Arc::clone(&daemon) as Arc<dyn Daemon>)
            .or_panic();
    (window, daemon)
}

/// An unlocked database the agent writes to shows the controls that write, and none that
/// log in or sync: the New menu, Edit, Trash and the new key form are on, and what a login
/// or a sync would ask never reaches the daemon.
#[test]
fn an_unlocked_database_the_agent_writes_shows_the_write_controls_and_no_login_or_sync() {
    let display = HeadlessDisplay::install().or_panic();
    let (window, daemon) = database_window(&display, "keepass");
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    assert!(
        app.get_writes_offered() && app.get_can_create() && app.get_newkey_offered(),
        "(database the agent writes): expected the New menu and the new key form offered"
    );
    assert!(
        !app.get_sync_offered(),
        "(database the agent writes): expected no sync, as it has no server"
    );
    actions.invoke_select_row(first_login(&app));
    window.settle("database detail", |app| app.get_has_detail()).or_panic();
    assert!(
        app.get_can_edit() && app.get_can_trash(),
        "(database detail): expected Edit and Trash usable on a login"
    );
    let failures = window.render_widths("database detail with writes");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_login("".into());
    actions.invoke_sync();
    window.pump(Duration::from_millis(300));
    let names: Vec<&str> = daemon.requests().iter().map(|(_, name)| *name).collect();
    assert!(
        !names.iter().any(|name| name.starts_with("vault-login") || *name == "vault-sync"),
        "(database the agent writes): expected no login or sync asked of the daemon | \
         received: {names:?}"
    );
}

/// A database with its recycle bin off words its trash button and the line that waits for
/// the dialog as a delete for good, in each language, and both still draw at every width.
#[test]
fn a_database_without_a_recycle_bin_words_its_trash_as_a_delete_for_good() {
    in_each_language(
        a_database_without_a_recycle_bin_words_its_trash_as_a_delete_for_good_in_one_language,
    );
}

fn a_database_without_a_recycle_bin_words_its_trash_as_a_delete_for_good_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let daemon = RecordingDaemon::over_fixture(
        "keepass",
        |scenario| {
            scenario.gate = Some("none".into());
            // Long enough to look at the waiting line; the test withdraws the request.
            scenario.dialog_ms = 60_000;
            scenario.trash_deletes_for_good = true;
        },
        Duration::ZERO,
    );
    let window = FixtureWindow::open_over(
        &display,
        "keepass".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    actions.invoke_select_row(first_login(&app));
    window.settle("database detail", |app| app.get_has_detail()).or_panic();
    assert!(
        app.get_trash_deletes_for_good() && app.get_can_trash(),
        "(database without a recycle bin): expected the trash button on and worded as a delete"
    );
    let failures = window.render_widths("database detail, delete for good");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_trash_item();
    window.settle("waiting for the dialog", |app| app.get_write_waiting()).or_panic();
    let waiting = app.get_write_wait_text().to_string();
    let (says_delete, says_trash) = match chaveiro_i18n::language() {
        chaveiro_i18n::Language::BrazilianPortuguese => ("de vez", "lixeira"),
        _ => ("for good", "trash"),
    };
    assert!(
        waiting.contains(says_delete) && !waiting.contains(says_trash),
        "(waiting line, no recycle bin, {}): expected \"{says_delete}\" and no \"{says_trash}\" \
         | received: {waiting}",
        chaveiro_i18n::language().tag()
    );
    let failures = window.render_widths("waiting for the dialog, delete for good");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_withdraw_write();
    window.settle("withdrawn", |app| !app.get_write_waiting()).or_panic();
}

/// Escape on a side panel: it withdraws the request while the agent's dialog is up, and
/// closes the panel otherwise. The merge panel's step back is covered with the merge.
#[test]
fn escape_withdraws_while_a_side_panel_waits_and_closes_it_otherwise() {
    let display = HeadlessDisplay::install().or_panic();
    let daemon = RecordingDaemon::over_fixture(
        "keepass",
        |scenario| {
            scenario.gate = Some("none".into());
            // Long enough for Escape to be what ends the wait.
            scenario.dialog_ms = 60_000;
        },
        Duration::ZERO,
    );
    let window = FixtureWindow::open_over(
        &display,
        "keepass".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();

    actions.invoke_folders_open(true);
    window.settle("folders panel", folders_read).or_panic();
    let failures = window.render_widths("folders panel");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_folder_select(folder_row(&app, "Archive", false));
    actions.invoke_folder_rename_text("Past".into());
    actions.invoke_folder_change("rename".into());
    window.settle("waiting for the dialog", |app| app.get_write_waiting()).or_panic();
    window.press(slint::platform::Key::Escape);
    window
        .settle("Escape while waiting", |app| !app.get_write_waiting() && app.get_folders_open())
        .or_panic();
    window.press(slint::platform::Key::Escape);
    window.settle("Escape on the folders panel", |app| !app.get_folders_open()).or_panic();

    actions.invoke_select_row(row_named(&app, ui::Kind::Login, "Intranet"));
    window
        .settle("Intranet selected", |app| app.get_has_detail() && app.get_history_offered())
        .or_panic();
    actions.invoke_history_open(true);
    window
        .settle("history panel", |app| app.get_history_open() && !app.get_history_loading())
        .or_panic();
    let failures = window.render_widths("history panel");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    window.press(slint::platform::Key::Escape);
    window.settle("Escape on the history panel", |app| !app.get_history_open()).or_panic();
}

#[test]
fn a_closed_form_leaves_no_typed_text_in_the_window() {
    let display = HeadlessDisplay::install().or_panic();
    let daemon = RecordingDaemon::over_fixture("keepass", |_| {}, Duration::ZERO);
    let window = FixtureWindow::open_over(
        &display,
        "keepass".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window.settle("database list", |app| app.get_screen() == ui::Screen::Unlocked).or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    type Open = fn(&Actions<'_>);
    let forms: [(&str, Open); 2] = [
        ("login", |actions| actions.invoke_new_login()),
        ("card", |actions| actions.invoke_new_item("card".into())),
    ];
    for (form, open) in forms {
        open(&actions);
        window.settle(form, |app| app.get_form_open()).or_panic();
        actions.invoke_form_text("name".into(), 0, "Draft".into());
        actions.invoke_form_text("folder".into(), 0, "Past".into());
        window.settle(form, |app| app.get_form_name() == "Draft").or_panic();
        let typed = (app.get_form_folder(), app.get_form_can_save());
        assert_eq!(typed, ("Past".into(), true), "({form} form, typed): expected it shown");
        actions.invoke_form_cancel();
        window.settle(form, no_form).or_panic();
        let left = (app.get_form_name(), app.get_form_folder(), app.get_form_waiting());
        let empty = (SharedString::new(), SharedString::new(), false);
        assert_eq!(left, empty, "({form} form, closed): expected no typed text left");
    }
}

/// The narrowest the detail pane gets: the list stops 361 px short of the pane, less its
/// 1 px divider, and the panel pads each side by 24 px.
const FOLDER_ACTIONS_ROOM: f32 = 361.0 - 1.0 - 2.0 * 24.0;

/// The folders panel's actions never ask for more room than the detail pane has at the
/// smallest window, in either wording of the remove button.
#[test]
fn the_folder_actions_fit_the_narrowest_detail_pane() {
    in_each_language(the_folder_actions_fit_the_narrowest_detail_pane_in_one_language);
}

fn the_folder_actions_fit_the_narrowest_detail_pane_in_one_language() {
    HeadlessDisplay::install().or_panic();
    for deletes_for_good in [false, true] {
        let probe = ui::FolderLinesProbe::new()
            .unwrap_or_else(|error| panic!("(folder lines probe): {error}"));
        chaveiro_gui::select_slint_language();
        probe.global::<App>().set_trash_deletes_for_good(deletes_for_good);
        probe.window().set_size(slint::PhysicalSize::new(FOLDER_ACTIONS_ROOM as u32, 200));
        slint::platform::update_timers_and_animations();
        let widest = probe.get_widest_minimum();
        assert!(
            widest <= FOLDER_ACTIONS_ROOM,
            "(folder actions, {}, delete for good {deletes_for_good}): expected each line to fit \
             {FOLDER_ACTIONS_ROOM} px | received: one asks for {widest} px",
            chaveiro_i18n::language().tag()
        );
    }
}

/// The folders panel of a database the agent writes to, in each language: the folders as the
/// agent lists them (an empty one and one in the recycle bin among them), what a selected
/// folder offers and why a name is refused, a change that went through with its notice, and a
/// folder in the recycle bin offering Restore alone; every one draws at every width.
#[test]
fn the_folders_panel_shows_its_controls_and_notices_in_each_language() {
    in_each_language(the_folders_panel_shows_its_controls_and_notices_in_one_language);
}

fn the_folders_panel_shows_its_controls_and_notices_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let (window, _daemon) = database_window(&display, "keepass");
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    assert!(app.get_folders_offered(), "(database the agent writes): expected the Folders button");
    let failures = window.render_widths("database list with the Folders button");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_folders_open(true);
    window.settle("folders panel", folders_read).or_panic();
    let names: Vec<String> = app.get_folder_rows().iter().map(|row| row.path.to_string()).collect();
    assert_eq!(
        names,
        ["Archive", "Home", "Work", "Work/Reports", "Old projects"],
        "(folder rows): expected the empty folders and the bin's in the list"
    );
    let failures = window.render_widths("folders panel");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_folder_select(folder_row(&app, "Work", false));
    window.settle("a folder selected", |app| app.get_folder_selected() >= 0).or_panic();
    let (bin_word, delete_word) = match chaveiro_i18n::language() {
        chaveiro_i18n::Language::BrazilianPortuguese => ("lixeira", "apagar de vez"),
        _ => ("recycle bin", "for good"),
    };
    assert!(
        app.get_folder_can_move()
            && app.get_folder_can_remove()
            && !app.get_folder_can_rename()
            && app.get_folder_remove_note().contains(bin_word)
            && !app.get_folder_remove_note().contains(delete_word),
        "(Work selected, {}): expected Move and Remove on, Rename waiting for a name, and the \
         remove note naming the bin | received: {}",
        chaveiro_i18n::language().tag(),
        app.get_folder_remove_note()
    );
    let failures = window.render_widths("folders panel, a folder selected");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_folder_rename_text("a/b".into());
    window
        .settle("a name with a slash", |app| !app.get_folder_rename_problem().is_empty())
        .or_panic();
    assert!(
        !app.get_folder_can_rename(),
        "(name with a slash): expected Rename off | received: on"
    );
    let failures = window.render_widths("folders panel, a name that is refused");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_folder_rename_text("Job".into());
    actions.invoke_folder_change("rename".into());
    window
        .settle("the rename went through", |app| {
            !app.get_write_waiting()
                && !app.get_notice().is_empty()
                && app.get_folder_selected() >= 0
        })
        .or_panic();
    assert!(
        app.get_notice().contains("Job"),
        "(after the rename): expected the notice to name the new path | received: {}",
        app.get_notice()
    );
    let failures = window.render_widths("folders panel, a folder renamed");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_folder_select(folder_row(&app, "Old projects", true));
    window
        // Restore comes on once the lists have been read again after the rename.
        .settle("a folder in the recycle bin", |app| {
            app.get_folder_selected_trashed() && app.get_folder_can_restore()
        })
        .or_panic();
    assert!(
        app.get_folder_can_restore() && !app.get_folder_can_remove() && !app.get_folder_can_move(),
        "(folder in the recycle bin): expected Restore on, Remove and Move off | received: \
         restore {}, remove {}, move {}",
        app.get_folder_can_restore(),
        app.get_folder_can_remove(),
        app.get_folder_can_move()
    );
    let failures = window.render_widths("folders panel, a folder in the recycle bin");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The history panel of a KeePass entry and the emptying of its recycle bin, in each language:
/// the entry's versions with their times and the fields they differ in, a version selected
/// with what Restore does, the restore and the emptying waiting for the agent's dialog and
/// withdrawn, and the notice after the bin was emptied; every one draws at every width.
#[test]
fn the_history_panel_and_the_emptying_of_the_bin_show_in_each_language() {
    in_each_language(the_history_panel_and_the_emptying_of_the_bin_show_in_one_language);
}

fn the_history_panel_and_the_emptying_of_the_bin_show_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let daemon = RecordingDaemon::over_fixture(
        "keepass",
        |scenario| {
            scenario.gate = Some("none".into());
            // Long enough to look at the waiting line; the test withdraws each request.
            scenario.dialog_ms = 60_000;
        },
        Duration::ZERO,
    );
    let window = FixtureWindow::open_over(
        &display,
        "keepass".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    actions.invoke_select_row(row_named(&app, ui::Kind::Login, "Intranet"));
    window
        .settle("Intranet selected", |app| app.get_has_detail() && app.get_history_offered())
        .or_panic();
    let failures = window.render_widths("detail with the History button");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_history_open(true);
    window
        .settle("history panel", |app| {
            app.get_history_open()
                && !app.get_history_loading()
                && app.get_history_rows().row_count() == 2
        })
        .or_panic();
    let (password_word, version_word) = match chaveiro_i18n::language() {
        chaveiro_i18n::Language::BrazilianPortuguese => ("senha", "Versão"),
        _ => ("password", "Version"),
    };
    let rows: Vec<(String, String)> = app
        .get_history_rows()
        .iter()
        .map(|row| (row.label.to_string(), row.differs.to_string()))
        .collect();
    assert!(
        rows.iter()
            .all(|(label, differs)| label.starts_with(version_word)
                && differs.contains(password_word)),
        "(history rows, {}): expected \"{version_word} n\" naming the password | received: {rows:?}",
        chaveiro_i18n::language().tag()
    );
    let failures = window.render_widths("history panel");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_history_select(0);
    window
        .settle("a version selected", |app| {
            app.get_history_selected() == 0 && app.get_history_can_restore()
        })
        .or_panic();
    assert!(
        app.get_history_restore_note().contains(password_word),
        "(version 1 selected, {}): expected the note to name the password | received: {}",
        chaveiro_i18n::language().tag(),
        app.get_history_restore_note()
    );
    let failures = window.render_widths("history panel, a version selected");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_history_restore();
    window.settle("restore waiting for the dialog", |app| app.get_write_waiting()).or_panic();
    assert!(
        app.get_write_wait_text().contains("Intranet") && !app.get_history_can_restore(),
        "(restore waiting): expected the line to name the item and no second restore | received: {}",
        app.get_write_wait_text()
    );
    let failures = window.render_widths("history panel, waiting for the dialog");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_withdraw_write();
    window
        .settle("restore withdrawn", |app| !app.get_write_waiting() && !app.get_notice().is_empty())
        .or_panic();
    let failures = window.render_widths("history panel, restore withdrawn");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_history_open(false);
    window.settle("history closed", |app| !app.get_history_open()).or_panic();

    actions.invoke_show_trash(true);
    window
        .settle("trash", |app| {
            app.get_trash_shown() && app.get_item_count() == 2 && app.get_trash_empty_offered()
        })
        .or_panic();
    assert!(app.get_can_empty_trash(), "(trash read): expected Empty the recycle bin enabled");
    let failures = window.render_widths("trash with Empty the recycle bin");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_empty_trash();
    window
        .settle("emptying waiting for the dialog", |app| {
            app.get_write_waiting() && app.get_trash_emptying()
        })
        .or_panic();
    let failures = window.render_widths("trash, emptying waiting for the dialog");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_withdraw_write();
    window
        .settle("emptying withdrawn", |app| !app.get_write_waiting() && !app.get_trash_emptying())
        .or_panic();
    drop(window);

    // The dialog answers at once: the bin is emptied, and the notice says how much went.
    let (window, daemon) = database_window(&display, "keepass");
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    actions.invoke_show_trash(true);
    window
        .settle("trash", |app| {
            app.get_trash_shown() && app.get_item_count() == 2 && app.get_can_empty_trash()
        })
        .or_panic();
    actions.invoke_empty_trash();
    window
        .settle("bin emptied", |app| {
            app.get_item_count() == 0 && !app.get_notice().is_empty() && !app.get_trash_emptying()
        })
        .or_panic();
    let (items_word, folder_word) = match chaveiro_i18n::language() {
        chaveiro_i18n::Language::BrazilianPortuguese => ("2 itens", "1 pasta"),
        _ => ("2 items", "1 folder"),
    };
    assert!(
        app.get_notice().contains(items_word) && app.get_notice().contains(folder_word),
        "(after emptying, {}): expected \"{items_word}\" and \"{folder_word}\" | received: {}",
        chaveiro_i18n::language().tag(),
        app.get_notice()
    );
    let failures = window.render_widths("trash, bin emptied");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let names: Vec<&str> = daemon.requests().iter().map(|(_, name)| *name).collect();
    assert!(
        names.contains(&"vault-trash-empty"),
        "(emptying): expected the request asked of the daemon | received: {names:?}"
    );
}

/// A database with no recycle bin words the remove button and the line that waits for the
/// agent's dialog as a delete for good, in each language.
#[test]
fn a_database_without_a_recycle_bin_words_a_folder_removal_as_a_delete_for_good() {
    in_each_language(
        a_database_without_a_recycle_bin_words_a_folder_removal_as_a_delete_for_good_in_one_language,
    );
}

fn a_database_without_a_recycle_bin_words_a_folder_removal_as_a_delete_for_good_in_one_language() {
    let display = HeadlessDisplay::install().or_panic();
    let daemon = RecordingDaemon::over_fixture(
        "keepass",
        |scenario| {
            scenario.gate = Some("none".into());
            // Long enough to look at the waiting line; the test withdraws the request.
            scenario.dialog_ms = 60_000;
            scenario.trash_deletes_for_good = true;
        },
        Duration::ZERO,
    );
    let window = FixtureWindow::open_over(
        &display,
        "keepass".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    actions.invoke_folders_open(true);
    window.settle("folders panel", folders_read).or_panic();
    actions.invoke_folder_select(folder_row(&app, "Work", false));
    window.settle("a folder selected", |app| app.get_folder_selected() >= 0).or_panic();
    let (says_delete, says_bin) = match chaveiro_i18n::language() {
        chaveiro_i18n::Language::BrazilianPortuguese => ("de vez", "lixeira"),
        _ => ("for good", "recycle bin"),
    };
    let note = app.get_folder_remove_note().to_string();
    // The note explains itself by saying the database has no recycle bin, so it names the
    // bin; what it must say is that the folder goes for good.
    assert!(
        note.contains(says_delete),
        "(remove note, no recycle bin, {}): expected \"{says_delete}\" | received: {note}",
        chaveiro_i18n::language().tag()
    );
    let failures = window.render_widths("folders panel, delete for good");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    actions.invoke_folder_change("remove".into());
    window.settle("waiting for the dialog", |app| app.get_write_waiting()).or_panic();
    let waiting = app.get_write_wait_text().to_string();
    assert!(
        waiting.contains(says_delete) && !waiting.contains(says_bin),
        "(waiting line, no recycle bin, {}): expected \"{says_delete}\" and no \"{says_bin}\" | \
         received: {waiting}",
        chaveiro_i18n::language().tag()
    );
    let failures = window.render_widths("folders panel, waiting for the dialog, delete for good");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    actions.invoke_withdraw_write();
    window.settle("withdrawn", |app| !app.get_write_waiting()).or_panic();
}

/// A Bitwarden vault shows the Folders button, and an older agent that only reads the database
/// shows the folders without a control that changes them.
#[test]
fn a_bitwarden_vault_has_a_folders_button_and_a_read_only_database_has_no_folder_action() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    assert!(
        window.window.global::<App>().get_folders_offered(),
        "(Bitwarden vault): expected the Folders button"
    );
    drop(window);

    let (window, daemon) = database_window(&display, "keepass-read-only");
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    actions.invoke_folders_open(true);
    window.settle("folders panel", folders_read).or_panic();
    actions.invoke_folder_select(folder_row(&app, "Work", false));
    window.settle("a folder selected", |app| app.get_folder_selected() >= 0).or_panic();
    assert!(
        !app.get_writes_offered()
            && !app.get_folder_can_rename()
            && !app.get_folder_can_move()
            && !app.get_folder_can_remove(),
        "(read-only database): expected no folder action"
    );
    actions.invoke_folder_change("remove".into());
    window.pump(Duration::from_millis(300));
    let names: Vec<&str> = daemon.requests().iter().map(|(_, name)| *name).collect();
    assert!(
        !names.iter().any(|name| name.starts_with("vault-folder-")),
        "(read-only database): expected no folder write asked of the daemon | received: {names:?}"
    );
}

/// An unlocked database an older agent reads shows no way to write, sync, log in or turn
/// quick unlock on, and what the window's controls and keys would call for them reaches the
/// daemon as nothing. What it does offer works: a field is revealed, and the two keys are
/// listed.
#[test]
fn an_unlocked_database_offers_no_write_sync_or_login_and_asks_the_daemon_for_none() {
    let display = HeadlessDisplay::install().or_panic();
    let (window, daemon) = database_window(&display, "keepass-read-only");
    window
        .settle("database list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() == 5
        })
        .or_panic();
    let app = window.window.global::<App>();
    let actions = window.window.global::<Actions>();
    let offered = |app: &App<'_>| {
        [
            ("writes", app.get_writes_offered()),
            ("sync", app.get_sync_offered()),
            ("new key", app.get_newkey_offered()),
            ("trash", app.get_trash_offered()),
            ("quick unlock", app.get_quick_unlock_shown()),
            ("create", app.get_can_create()),
        ]
        .into_iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| name)
        .collect::<Vec<_>>()
    };
    assert_eq!(
        offered(&app),
        Vec::<&str>::new(),
        "(database list): expected nothing offered that a database lacks"
    );
    // The same window draws, at every width, with the toolbar and the detail bare.
    actions.invoke_select_row(first_login(&app));
    window.settle("database detail", |app| app.get_has_detail()).or_panic();
    assert!(
        !app.get_can_edit() && !app.get_can_trash() && !app.get_can_restore(),
        "(database detail): expected neither Edit, Trash nor Restore usable"
    );
    let failures = window.render_widths("database detail without writes");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // Every control a person or a key binding could reach for what is absent.
    actions.invoke_sync();
    actions.invoke_login("".into());
    actions.invoke_new_login();
    actions.invoke_new_item("note".into());
    actions.invoke_edit_item();
    actions.invoke_trash_item();
    actions.invoke_restore_item();
    actions.invoke_show_trash(true);
    actions.invoke_empty_trash();
    actions.invoke_history_restore();
    actions.invoke_switch_quick_unlock();
    actions.invoke_show_section(ui::Section::Keys);
    window.settle("ssh keys", |app| app.get_section() == ui::Section::Keys).or_panic();
    actions.invoke_new_key();
    window.type_text("n");
    window.pump(Duration::from_millis(300));
    assert!(
        !app.get_form_open() && !app.get_trash_shown() && !app.get_newkey_open() && !app.get_busy(),
        "(database, absent controls used): expected nothing opened or started | received: \
         form {}, trash {}, new key {}, busy {}",
        app.get_form_open(),
        app.get_trash_shown(),
        app.get_newkey_open(),
        app.get_busy()
    );
    let names: Vec<&str> = daemon.requests().iter().map(|(_, name)| *name).collect();
    let asked: Vec<&&str> = names.iter().filter(|name| DATABASE_REFUSES.contains(*name)).collect();
    assert!(
        asked.is_empty(),
        "(database): expected none of {DATABASE_REFUSES:?} asked of the daemon | received: {asked:?}"
    );
    assert_eq!(
        app.get_keys().row_count(),
        2,
        "(database keys): expected the two keys of the file listed"
    );

    // What a database does offer: a secret field is revealed.
    actions.invoke_show_section(ui::Section::Vault);
    window.settle("vault section", |app| app.get_section() == ui::Section::Vault).or_panic();
    let password = window
        .shell
        .model
        .borrow()
        .view(Instant::now())
        .vault
        .detail
        .and_then(|detail| detail.fields.iter().position(|field| field.name == "password"))
        .unwrap_or_else(|| panic!("(database detail): expected a password field"));
    window.shell.update(|model, now| model.field_action(password, FieldPurpose::Reveal, now));
    window
        .settle("a password shown", |app| app.get_fields().iter().any(|field| field.shown))
        .or_panic();
}

/// A locked database names itself and its password, offers no login, and unlocks; a file
/// that is missing says why and offers neither a login nor an unlock.
#[test]
fn a_locked_database_names_its_source_and_a_missing_one_says_why_and_offers_no_login() {
    let display = HeadlessDisplay::install().or_panic();
    let (window, daemon) = database_window(&display, "keepass-locked");
    window.settle("database locked", |app| app.get_screen() == ui::Screen::Locked).or_panic();
    let app = window.window.global::<App>();
    assert_eq!(
        (app.get_source().to_string(), app.get_explanation().contains("master password")),
        ("KeePass database ~/work.kdbx".to_owned(), true),
        "(locked database): expected its source and its password named | received: {:?}",
        app.get_explanation()
    );
    assert!(!app.get_quick_unlock_shown(), "(locked database): expected no quick unlock toggle");
    let failures = window.render_widths("database locked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    window.window.global::<Actions>().invoke_unlock();
    window
        .settle("database unlocked", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    drop(daemon);

    let (window, daemon) = database_window(&display, "keepass-missing");
    window
        .settle("database unavailable", |app| app.get_screen() == ui::Screen::Unavailable)
        .or_panic();
    let app = window.window.global::<App>();
    assert!(
        app.get_heading().as_str() == "The database is unavailable"
            && app.get_explanation().contains("The file does not exist"),
        "(missing database): expected its heading and the daemon's reason | received: {:?}, {:?}",
        app.get_heading(),
        app.get_explanation()
    );
    let failures = window.render_widths("database unavailable");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let actions = window.window.global::<Actions>();
    actions.invoke_login("".into());
    actions.invoke_unlock();
    window.pump(Duration::from_millis(300));
    let names: Vec<&str> = daemon.requests().iter().map(|(_, name)| *name).collect();
    assert!(
        !names.iter().any(|name| name.starts_with("vault-login") || *name == "vault-unlock"),
        "(missing database): expected no login or unlock asked | received: {names:?}"
    );
    assert_eq!(app.get_screen(), ui::Screen::Unavailable);
}

/// The control of the test above: where the source takes keys, the plain `n` in the key
/// list opens the form of a new key, so that its absence for a database is the doing of the
/// source and not of a key the window never saw.
#[test]
fn the_n_key_opens_the_new_key_form_where_the_source_takes_keys() {
    let display = HeadlessDisplay::install().or_panic();
    let (window, _) = database_window(&display, "vault");
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    window.window.global::<Actions>().invoke_show_section(ui::Section::Keys);
    window.settle("ssh keys", |app| app.get_section() == ui::Section::Keys).or_panic();
    let app = window.window.global::<App>();
    assert!(app.get_newkey_offered(), "(vault): expected New key offered");
    window.type_text("n");
    window
        .settle("the new key form", |app| app.get_newkey_open())
        .unwrap_or_else(|error| panic!("(plain n in the key list of the vault fixture): {error}"));
}

#[test]
fn dividers_follow_the_pointer_and_recover_after_a_narrow_window() {
    use slint::platform::{PointerEventButton, WindowEvent};

    let display = HeadlessDisplay::install().or_panic();
    display.forget_windows();
    let view = AppWindow::new().unwrap_or_else(|error| panic!("(divider window): {error}"));
    let app = view.global::<App>();
    app.set_screen(ui::Screen::Unlocked);
    view.show().unwrap_or_else(|error| panic!("(divider window): {error}"));
    // The two presses at the end are a double click only if they fall within Slint's click
    // interval on the display's clock. On the wall clock, a slow frame drawn between them
    // under load let the interval run out, so every press here happens at one moment.
    let _clock = display.hold_clock();
    let draw = |width| display.render(width, 680).or_panic();
    let drag = |from, to| {
        let position = slint::LogicalPosition::new(from, 340.0);
        let button = PointerEventButton::Left;
        view.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        let position = slint::LogicalPosition::new(to, 340.0);
        view.window().dispatch_event(WindowEvent::PointerMoved { position });
        view.window().dispatch_event(WindowEvent::PointerReleased { position, button });
        draw(1040);
    };
    draw(1040);
    drag(208.0, 248.0);
    assert_eq!(view.get_sidebar_width().round() as i32, 248, "sidebar after drag");
    let seam = 249.0 + view.get_vault_width();
    drag(seam, 649.0);
    assert_eq!(view.get_vault_width().round() as i32, 400, "vault after drag");
    draw(800);
    assert_eq!(view.get_sidebar_width().round() as i32, 184, "sidebar at minimum");
    assert_eq!(view.get_vault_width().round() as i32, 254, "vault at minimum");
    app.set_section(ui::Section::Activity);
    app.set_activity_screen(ui::ActivityScreen::List);
    app.set_activity_detail_open(true);
    draw(1040);
    drag(1039.0 - view.get_activity_width(), 639.0);
    assert_eq!(view.get_activity_width().round() as i32, 400, "activity after drag");
    app.set_section(ui::Section::Vault);
    draw(1040);
    assert_eq!(view.get_vault_width().round() as i32, 400, "restored vault width");
    drag(649.0, 649.0);
    drag(649.0, 649.0);
    assert_eq!(app.get_vault_list_size().round() as i32, 0, "double click restores auto");
}

#[test]
fn resizing_the_vault_list_keeps_the_toolbar_still() {
    let display = HeadlessDisplay::install().unwrap();
    display.forget_windows();
    let view = AppWindow::new().unwrap();
    let app = view.global::<App>();
    app.set_screen(ui::Screen::Unlocked);
    app.set_writes_offered(true);
    app.set_sync_offered(true);
    view.show().unwrap();
    // Both frames are drawn at the same moment of the display's clock: an animation still
    // running from the window's first frame would otherwise have moved on between them, by
    // as much as a slow machine took to draw the first.
    let _clock = display.hold_clock();
    let snapshot = |width| {
        app.set_vault_list_size(width);
        display.render(1040, 680).unwrap();
        view.window().take_snapshot().unwrap()
    };
    let narrow = snapshot(240.0);
    let wide = snapshot(420.0);
    let first_change = narrow.as_slice().iter().zip(wide.as_slice()).position(|(a, b)| a != b);
    assert!(
        first_change.is_some_and(|pixel| pixel / 1040 >= 52),
        "(vault list 240 to 420 px): expected changes only below toolbar | first changed pixel: {first_change:?}"
    );
}

// The list's scrollbar runs along the left of each seam, so only the right side may start a drag.
#[test]
fn a_press_on_the_list_side_of_a_seam_leaves_the_divider_alone() {
    use slint::platform::{PointerEventButton, WindowEvent};

    let display = HeadlessDisplay::install().or_panic();
    display.forget_windows();
    let view = AppWindow::new().unwrap_or_else(|error| panic!("(seam window): {error}"));
    view.global::<App>().set_screen(ui::Screen::Unlocked);
    view.show().unwrap_or_else(|error| panic!("(seam window): {error}"));
    let draw = || display.render(1040, 680).or_panic();
    let drag = |from: f32, by: f32| {
        let button = PointerEventButton::Left;
        let position = slint::LogicalPosition::new(from, 340.0);
        view.window().dispatch_event(WindowEvent::PointerPressed { position, button });
        let position = slint::LogicalPosition::new(from + by, 340.0);
        view.window().dispatch_event(WindowEvent::PointerMoved { position });
        view.window().dispatch_event(WindowEvent::PointerReleased { position, button });
        draw();
    };
    draw();
    let before = view.get_vault_width().round() as i32;
    let seam = 1.0 + view.get_sidebar_width() + view.get_vault_width();
    drag(seam - 3.0, 40.0);
    let after = view.get_vault_width().round() as i32;
    assert_eq!(
        after, before,
        "(vault seam at x = {seam}, press 3 px left): expected width: {before} | received: {after}"
    );
    drag(seam + 5.0, 40.0);
    let after = view.get_vault_width().round() as i32;
    assert_eq!(
        after,
        before + 40,
        "(vault seam at x = {seam}, press 5 px right): expected width: {} | received: {after}",
        before + 40
    );
}

/// The daemon's own window over the vault fixture, whose daemon replaces windows and takes
/// `latency` to answer each request, with Fastmail selected. The daemon's window reads a
/// field without a dialog, so the latency is what keeps a read in flight.
fn replaceable_window(
    display: &HeadlessDisplay,
    latency: Duration,
) -> (FixtureWindow<'_>, Arc<RecordingDaemon>) {
    let daemon = RecordingDaemon::over_fixture(
        "vault",
        |scenario| {
            scenario.as_window = true;
            scenario.replaces_window = true;
        },
        latency,
    );
    let window = FixtureWindow::open_over(
        display,
        "vault, the daemon's window".to_owned(),
        Arc::clone(&daemon) as Arc<dyn Daemon>,
    )
    .or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    // The subscription says this process is the daemon's window, and the poll that follows
    // it is the second status request (the first came with opening): the window then
    // knows it is the daemon's, however long the subscription took to open.
    window.pump_until_asked(&daemon, "status", 2);
    window.shell.search("fastmail");
    (window, daemon)
}

/// Asks for Fastmail's password to be revealed.
fn reveal_the_password(window: &FixtureWindow<'_>) {
    let password = window
        .shell
        .model
        .borrow()
        .view(Instant::now())
        .vault
        .detail
        .and_then(|detail| detail.fields.iter().position(|field| field.name == "password"))
        .unwrap_or_else(|| panic!("(Fastmail): expected a password field"));
    window.shell.update(|model, now| model.field_action(password, FieldPurpose::Reveal, now));
}

/// When each request named `wanted` was made, counted from the daemon's creation.
fn requests_named(daemon: &RecordingDaemon, wanted: &str) -> Vec<Duration> {
    daemon.requests().into_iter().filter(|(_, name)| *name == wanted).map(|(at, _)| at).collect()
}

/// Shown a secret, the window hidden in the tray asks the daemon once for a new process;
/// one that showed none keeps its own.
#[test]
fn a_window_hidden_after_a_reveal_asks_for_a_new_process_and_one_without_keeps_its_own() {
    let display = HeadlessDisplay::install().or_panic();
    let (window, daemon) = replaceable_window(&display, Duration::ZERO);
    reveal_the_password(&window);
    window
        .settle("the password shown", |app| app.get_fields().iter().any(|field| field.shown))
        .or_panic();

    window.shell.hide_to_tray();
    // Waits for the request, then gives a second one a moment to show: the first assertion
    // fails only if none came within the patience, and the wait cannot hide a second one.
    window.pump_until_asked(&daemon, "replace-window", 1);
    window.pump(Duration::from_millis(200));

    let asked = requests_named(&daemon, "replace-window");
    assert_eq!(asked.len(), 1, "(hidden after a reveal): expected one replace-window | {asked:?}");
    drop(window);

    let (quiet, quiet_daemon) = replaceable_window(&display, Duration::ZERO);
    quiet.shell.hide_to_tray();
    quiet.pump(Duration::from_millis(200));
    let asked = requests_named(&quiet_daemon, "replace-window");
    assert!(asked.is_empty(), "(hidden, nothing revealed): expected no request | {asked:?}");
}

/// A reveal still waiting for the daemon's dialog when the window hides is answered first:
/// a process that ended would withdraw it.
#[test]
fn a_window_asks_for_a_new_process_only_after_its_requests_are_answered() {
    let display = HeadlessDisplay::install().or_panic();
    let dialog = Duration::from_millis(400);
    let (window, daemon) = replaceable_window(&display, dialog);
    reveal_the_password(&window);
    window.shell.hide_to_tray();
    window.pump(dialog * 4);

    let fields = requests_named(&daemon, "vault-get");
    let asked = requests_named(&daemon, "replace-window");
    assert_eq!(
        (fields.len(), asked.len()),
        (1, 1),
        "(reveal in flight, then hidden): expected one read and one replace-window | received: \
         {:?}",
        daemon.requests()
    );
    assert!(
        asked[0] >= fields[0] + dialog,
        "(reveal in flight): expected replace-window after the read, {dialog:?} later | received: \
         read at {:?}, replace-window at {:?}",
        fields[0],
        asked[0]
    );
}

/// A vault whose session the server ended offers a login beside the problem, locked or
/// unlocked: the keyboard reaches it, and the login it starts ends the problem.
#[test]
fn an_ended_session_is_logged_in_to_again_by_keyboard() {
    use chaveiro_proto::VaultState;

    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/login-required");
    for state in [VaultState::Unlocked, VaultState::Locked] {
        let daemon = FixtureDaemon::with_scenario(&directory, |scenario| {
            scenario.vault_state = Some(state);
            scenario.dialog_ms = 0;
        })
        .or_panic();
        let window =
            FixtureWindow::open_over(&display, "login-required".to_owned(), Arc::new(daemon))
                .or_panic();
        window.settle("log in offered", |app| !app.get_relogin().is_empty()).or_panic();
        display.render(800, HEIGHT).or_panic();
        let ui_state = window.window.global::<ui::UiState>();
        for _ in 0..40 {
            if ui_state.get_relogin_focused() {
                break;
            }
            window.press(slint::platform::Key::Tab);
        }
        assert!(
            ui_state.get_relogin_focused(),
            "({state:?}, Tab): expected the keyboard on Log in | received: never there"
        );
        window.press(slint::platform::Key::Return);
        window
            .settle("logged in again", |app| {
                app.get_relogin().is_empty() && app.get_screen() == ui::Screen::Unlocked
            })
            .or_panic();
    }
}

#[test]
fn a_negative_position_is_past_the_end_of_any_list() {
    assert_eq!((position(3), position(-1)), (3, usize::MAX));
}

#[test]
fn a_list_reaches_the_window_only_when_it_changed() {
    let shown = ModelRc::new(VecModel::from(vec![1, 2]));
    for (rows, expected) in [(vec![1, 2], None), (vec![1], Some(vec![1]))] {
        let mut set = None;
        set_changed_list(&shown, rows.clone(), |list| set = Some(list.iter().collect::<Vec<_>>()));
        assert_eq!(set, expected, "([1, 2] shown, {rows:?} wanted)");
    }
}

/// An opener that hands each address to the test.
struct FakeOpener(std::sync::Mutex<mpsc::Sender<String>>);

impl AddressOpener for FakeOpener {
    fn open(&self, address: &WebAddress) -> Result<(), String> {
        let sender = self.0.lock().map_err(|error| error.to_string())?;
        sender.send(address.as_str().to_owned()).map_err(|error| error.to_string())
    }
}

#[test]
fn control_o_opens_the_address_of_a_login_or_the_one_chosen_of_several() {
    use slint::platform::Key;
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    // Two web addresses, and one that is not.
    let addresses =
        ["https://dash.cloudflare.com", "ssh://edge.example", "https://example.com/status"];
    let daemon = AddressesDaemon(
        Arc::new(FixtureDaemon::open(&directory).or_panic()),
        addresses.map(str::to_owned).to_vec(),
    );
    let window = FixtureWindow::open_over(&display, "vault".into(), Arc::new(daemon)).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    let (sender, opened) = mpsc::channel();
    window.shell.set_opener(Arc::new(FakeOpener(std::sync::Mutex::new(sender))));
    display.render(1000, HEIGHT).map(drop).or_panic();

    let control_o = || {
        let control: SharedString = Key::Control.into();
        let surface = window.window.window();
        surface.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: control.clone() });
        surface.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "o".into() });
        surface.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "o".into() });
        surface.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: control });
        slint::platform::update_timers_and_animations();
        window.pump(Duration::from_millis(50));
        display.render(1000, HEIGHT).map(drop).or_panic();
    };
    let next = || opened.recv_timeout(Duration::from_millis(500)).ok();

    window.type_text("fastmail");
    window.settle("Fastmail", |app| app.get_addresses().row_count() == 1).or_panic();
    display.render(1000, HEIGHT).map(drop).or_panic();
    control_o();
    let received = next();
    assert_eq!(
        received.as_deref(),
        Some("https://app.fastmail.com/"),
        "(Ctrl+O on one address): expected it opened | received: {received:?}"
    );

    window.shell.update(|model, _| {
        model.set_query("cloudflare");
        Vec::new()
    });
    window.settle("Cloudflare", |app| app.get_addresses().row_count() == 2).or_panic();
    display.render(1000, HEIGHT).map(drop).or_panic();
    control_o();
    let received = next();
    assert_eq!(received, None, "(Ctrl+O on two addresses): expected a choice first");
    window.press(Key::DownArrow);
    window.press(Key::Return);
    window.pump(Duration::from_millis(50));
    let received = next();
    assert_eq!(
        received.as_deref(),
        Some("https://example.com/status"),
        "(the second choice): expected it opened | received: {received:?}"
    );
}

#[test]
fn the_setup_form_of_an_agent_without_a_vault_goes_on_to_the_login() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("no-vault");
    let window = FixtureWindow::open(&display, &directory).or_panic();
    window.settle("the form", |app| app.get_setup_offered()).or_panic();
    let failures = window.render_widths("setup form");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    window.window.global::<Actions>().invoke_set_up_vault(
        0,
        "https://vault.example.com".into(),
        "".into(),
    );

    window.settle("login", |app| app.get_screen() == ui::Screen::LoggedOut).or_panic();
}

#[test]
fn the_shortcut_leaves_the_keyboard_in_the_search() {
    let display = HeadlessDisplay::install().or_panic();
    let window = unlocked_vault_window(&display);
    window.window.global::<Actions>().invoke_show_section(ui::Section::Keys);
    display.render(1000, HEIGHT).map(drop).or_panic();

    window.shell.apply(Event::ShortcutPressed { front: None });
    slint::platform::update_timers_and_animations();
    display.render(1000, HEIGHT).map(drop).or_panic();
    window.type_text("fastmail");
    window.settle("the search", |app| app.get_visible_count() == 1).or_panic();
}

/// The daemon's window over the `vault` fixture, with Ctrl+Alt+K as the shortcut in effect.
struct ShortcutDaemon(FixtureDaemon);

impl Daemon for ShortcutDaemon {
    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        let mut response = self.0.call(request)?;
        if let Response::Status(status) = &mut response {
            status.window_shortcut = Some("Ctrl+Alt+K".to_owned());
        }
        Ok(response)
    }

    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        self.0.watch()
    }
}

/// A shortcut holder that notes what it is asked to hold.
#[derive(Clone, Default)]
struct NotedShortcut(Rc<RefCell<Option<Shortcut>>>);

impl GlobalShortcut for NotedShortcut {
    fn set(&mut self, wanted: Option<Shortcut>) {
        self.0.replace(wanted);
    }
}

/// Without a tray, a closed window may wait for the clipboard and be opened again. It wipes
/// what was typed and lets the shortcut go meanwhile, and takes it back as it opens.
#[test]
fn a_window_closed_without_a_tray_holds_no_typed_secret_and_takes_the_shortcut_back() {
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = FixtureDaemon::with_scenario(&directory, |scenario| scenario.as_window = true);
    let daemon = Arc::new(ShortcutDaemon(daemon.or_panic()));
    let window = FixtureWindow::open_over(&display, "vault".into(), daemon).or_panic();
    let held = NotedShortcut::default();
    window.shell.set_shortcut(Box::new(held.clone()));
    let wait_for_the_shortcut = |when: &str| {
        let started = Instant::now();
        while held.0.borrow().is_none() {
            assert!(started.elapsed() < PATIENCE, "({when}): expected Ctrl+Alt+K | received: none");
            window.pump(Duration::from_millis(5));
        }
    };
    wait_for_the_shortcut("opened");
    window.settle("vault list", |app| app.get_can_create()).or_panic();
    let actions = window.window.global::<Actions>();
    let app = window.window.global::<App>();
    actions.invoke_new_login();
    actions.invoke_form_text("password".into(), 0, "typed-secret".into());
    assert_eq!(app.get_form_password(), "typed-secret", "(typed): expected it in the form");

    window.shell.close();

    assert_eq!(*held.0.borrow(), None, "(closed): expected the shortcut let go");
    let left = (app.get_form_password(), app.get_form_open());
    assert_eq!(left, (SharedString::new(), false), "(closed): expected the form wiped");

    window.shell.raise();
    wait_for_the_shortcut("opened again");
}

#[test]
fn control_enter_in_the_search_types_the_selected_login_into_the_program_in_front() {
    use slint::platform::Key;
    let display = HeadlessDisplay::install().or_panic();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = Arc::new(FixtureDaemon::open(&directory).or_panic());
    let on = chaveiro_proto::SettingEdit {
        setting: "window.auto_type".to_owned(),
        value: Some(chaveiro_proto::SettingValue::Flag(true)),
    };
    let written = daemon.call(&Request::SettingsSet { settings: vec![on] });
    assert!(
        matches!(written, Ok(Response::SettingsSet { .. })),
        "(auto-type on): expected it written | received: {written:?}"
    );
    let window = FixtureWindow::open_over(&display, "vault".into(), daemon).or_panic();
    window
        .settle("vault list", |app| {
            app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
        })
        .or_panic();
    let browser = TargetWindow {
        id: 7,
        pid: std::process::id().wrapping_add(1),
        started: None,
        program: "firefox".to_owned(),
        title: "Sign in to GitHub · a title long enough to be cut — Mozilla Firefox".to_owned(),
        elevated: false,
    };
    let desktop = Arc::new(chaveiro_autotype::FakeDesktop::with_front(browser.clone()));
    window.shell.set_desktop(Arc::clone(&desktop) as Arc<dyn Desktop>);
    window.shell.apply(Event::ShortcutPressed { front: Some(browser) });
    slint::platform::update_timers_and_animations();
    display.render(800, HEIGHT).map(drop).or_panic();
    window.type_text("github");
    window.settle("the offer", |app| !app.get_type_title().is_empty()).or_panic();
    let failures = window.render_widths("type offer");
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    let control: SharedString = Key::Control.into();
    let surface = window.window.window();
    surface.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: control.clone() });
    window.press(Key::Return);
    surface.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: control });

    let expected = "ana\tcorrect horse battery staple";
    let started = Instant::now();
    while desktop.received() != expected && started.elapsed() < PATIENCE {
        window.pump(Duration::from_millis(20));
    }
    let received = desktop.received();
    assert_eq!(received, expected, "(Ctrl+Enter): received: {received:?}");
    assert_eq!(desktop.brought_forward(), [7], "(Ctrl+Enter): expected the program forward");
}

/// The `vault` fixture, its Cloudflare login holding `.1` as addresses.
struct AddressesDaemon(Arc<FixtureDaemon>, Vec<String>);

impl Daemon for AddressesDaemon {
    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        let mut response = self.0.call(request)?;
        if let Response::VaultItems { items } = &mut response {
            for item in items.iter_mut().filter(|item| item.name == "Cloudflare") {
                item.uris.clone_from(&self.1);
            }
        }
        Ok(response)
    }

    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        self.0.watch()
    }
}

/// The narrowest and lowest window, showing a login with `addresses`.
fn smallest_window_on_addresses(
    display: &HeadlessDisplay,
    addresses: Vec<String>,
) -> FixtureWindow<'_> {
    let count = addresses.len();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
    let daemon = AddressesDaemon(Arc::new(FixtureDaemon::open(&directory).or_panic()), addresses);
    let window = FixtureWindow::open_over(display, "vault".into(), Arc::new(daemon)).or_panic();
    window.settle("vault list", |app| app.get_item_count() > 0).or_panic();
    display.render(800, 480).map(drop).or_panic();
    window.shell.update(|model, _| {
        model.set_query("cloudflare");
        Vec::new()
    });
    window.pump(Duration::from_millis(200));
    assert_eq!(window.window.global::<App>().get_addresses().row_count(), count);
    window
}

/// A name of a host is at its end, so an address cut short there says nothing of where Open
/// goes: two that differ only there have to be drawn differently.
#[test]
fn a_long_address_is_shown_to_its_end() {
    let display = HeadlessDisplay::install().or_panic();
    let drawn = |end: &str| {
        let address = format!("https://accounts.example-bank.com.security-check.{end}/login");
        let window = smallest_window_on_addresses(&display, vec![address]);
        window.pump(Duration::from_millis(300));
        display.render(800, 480).or_panic().fingerprint
    };
    assert_ne!(
        drawn("example.org"),
        drawn("attacker.net"),
        "(addresses that differ near the end): expected them drawn differently"
    );
}

/// The menu of more addresses than the window holds scrolls with the keyboard: what Enter
/// would open is on the screen.
#[test]
fn the_menu_of_many_addresses_follows_the_choice() {
    use slint::platform::Key;
    let display = HeadlessDisplay::install().or_panic();
    let addresses = (10..50).map(|n| format!("https://example.com/session/{n}")).collect();
    let window = smallest_window_on_addresses(&display, addresses);
    let control: SharedString = Key::Control.into();
    let surface = window.window.window();
    surface.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: control.clone() });
    surface.dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "o".into() });
    surface.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: "o".into() });
    surface.dispatch_event(slint::platform::WindowEvent::KeyReleased { text: control });
    window.pump(Duration::from_millis(200));
    let mut before = display.render(800, 480).or_panic().fingerprint;
    for choice in 1..40 {
        window.press(Key::DownArrow);
        window.pump(Duration::from_millis(50));
        let after = display.render(800, 480).or_panic().fingerprint;
        assert_ne!(after, before, "(choice {choice}): expected it highlighted on the screen");
        before = after;
    }
}
