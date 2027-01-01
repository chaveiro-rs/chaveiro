// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-gui` executable: the window over [`chaveiro_gui::model::AppModel`].
//!
//! Everything here runs on the window's thread. Workers report through
//! [`slint::invoke_from_event_loop`]; the model turns each event, click and key into
//! effects, and [`Shell::refresh`] copies the model's view into the window and sets the
//! one timer to the model's next deadline, or stops it when nothing waits.

// A window has no use for a console window.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chaveiro_autotype::{Desktop, Pace, TargetWindow, TypedText, Unavailable, UnavailableDesktop};
use chaveiro_clipboard::SystemClipboard;
use chaveiro_core::policy_change::PolicySetting;
use chaveiro_core::shortcut::Shortcut;
use chaveiro_gui::activity::ActivityFilter;
use chaveiro_gui::arguments::{self, Invocation, Scheme, TrayRequest};
use chaveiro_gui::custom_fields::CustomFieldView;
use chaveiro_gui::daemon::{ControlDaemon, Daemon, Withdrawal};
use chaveiro_gui::fields::FieldLook;
#[cfg(feature = "fixtures")]
use chaveiro_gui::fixture::FixtureDaemon;
use chaveiro_gui::folder_panel::FolderAction;
use chaveiro_gui::global_shortcut::{self, GlobalShortcut, SystemShortcut};
use chaveiro_gui::item_editor::{ItemEdit, ItemEditorView, ItemKind};
use chaveiro_gui::key_creator::{KeyCreatorView, NewKeyEdit};
use chaveiro_gui::login_editor::{LoginEdit, LoginEditorView, SecretSlot};
use chaveiro_gui::minimized::{WindowSignal, minimized_after};
use chaveiro_gui::model::{self, AppModel, Effect, Section};
use chaveiro_gui::place_draft::PlaceChoice;
use chaveiro_gui::policy_editor::{ChoiceView, PolicyEdit, PolicyEditorView};
use chaveiro_gui::rows::FilteredRows;
use chaveiro_gui::settings_page::{
    SettingRowKind, SettingRowView, SettingsInput, SettingsScreen, SettingsView,
};
use chaveiro_gui::tray::{self, TrayPresence};
use chaveiro_gui::view::{
    self, ActivityKind, ActivityRowView, ActivityScreen, ConnectionView, ContentSearchView,
    FoldersView, HistoryView, MergeView, Tone, VaultScreen, View,
};
use chaveiro_gui::worker::{self, Event, EventSink, FieldPurpose, Job, Poller, Watcher};
use chaveiro_platform::memory::{HardeningScope, harden_process};
use chaveiro_platform::paths::Paths;
use chaveiro_platform::secure_input::SecureInput;
use chaveiro_platform::web_address::{AddressOpener, SystemOpener};
use chaveiro_proto::VaultItemType;
use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use slint::{
    CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel,
};

/// The window, generated from `ui/app.slint`.
///
/// The generated code builds its item tables with `unsafe`, so this executable cannot
/// forbid it the way the library does; the workspace still denies it everywhere else.
#[allow(
    unsafe_code,
    missing_docs,
    unreachable_pub,
    unused_qualifications,
    clippy::all,
    clippy::restriction,
    reason = "generated code"
)]
mod ui {
    slint::include_modules!();
}

use ui::{Actions, App, AppWindow};

mod layout;
mod secret_typing;

#[cfg(test)]
mod headless_display;
#[cfg(test)]
mod headless_tests;

const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    // First thing: a library loaded from here on comes from System32, never from the
    // working directory or PATH. Best effort; nothing to report from this program.
    let _ = chaveiro_platform::mitigation::restrict_library_search();
    // Before anything that can panic: the default hook would print the message, and with it
    // whatever value the program was holding.
    chaveiro_platform::panic_report::install();
    // Before the command line is read: `--help` and the usage after a refused argument speak
    // the language too. The daemon says which in the environment; without it, the system's.
    chaveiro_i18n::use_detected_language(None);
    match arguments::parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            print!("{}", arguments::usage());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("chaveiro-gui {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Open { fixture, scheme, tray }) => {
            match open(fixture.as_deref(), scheme, tray) {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("chaveiro-gui: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(message) => {
            eprintln!("chaveiro-gui: {message}\n\n{}", arguments::usage());
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Opens the window on the agent, or on a fixture, with a tray icon if asked, and runs it
/// until it closes.
fn open(fixture: Option<&Path>, scheme: Option<Scheme>, tray: TrayRequest) -> Result<(), String> {
    // Revealed and copied secrets pass through this process: keep them out of dumps and
    // out of the reach of the user's other programs. The daemon starts the window with the
    // process and first thread already restricted; this covers the threads it starts later.
    let _hardening = harden_process(HardeningScope::Leaf);
    // Revealed fields are on screen: screenshots and screen sharing leave the window out,
    // unless the agent says `[agent] allow_screen_capture` lets them show it. Windows and
    // macOS honour this; X11 and Wayland have no such call.
    let protected = !chaveiro_platform::capture::screen_capture_allowed();
    slint::BackendSelector::new()
        .with_winit_window_attributes_hook(move |attributes| {
            attributes.with_content_protected(protected)
        })
        .select()
        .map_err(|error| format!("(window backend): expected winit | received: {error}"))?;

    let layout_file;
    let daemon: Arc<dyn Daemon> = match fixture {
        #[cfg(feature = "fixtures")]
        Some(directory) => {
            layout_file = None;
            Arc::new(FixtureDaemon::open(directory)?)
        }
        // `arguments::parse` already refuses `--fixture` in this build.
        #[cfg(not(feature = "fixtures"))]
        Some(_) => return Err(arguments::FIXTURES_MISSING.to_owned()),
        None => {
            let paths = Paths::from_process_environment().map_err(|error| {
                format!("(paths): expected the agent's paths | received: {error}")
            })?;
            layout_file = Some(chaveiro_platform::config_file::ConfigFile::new(
                &paths.state_dir.join("layout.json"),
            ));
            Arc::new(ControlDaemon::new(paths.control))
        }
    };

    // Results of the workers come back on the window's thread.
    let sink: EventSink = Arc::new(|event: Event| {
        let _ = slint::invoke_from_event_loop(move || with_shell(|shell| shell.apply(event)));
    });
    let mut model = AppModel::new(Box::new(SystemClipboard::new()));
    if global_shortcut::over_portal() {
        model.release_shortcut_before_replacing();
    }
    let start_hidden = tray == TrayRequest::Hidden;
    if start_hidden {
        model.hide_to_tray();
    }
    let desktop = chaveiro_autotype::system_desktop();
    let shortcut = Box::new(SystemShortcut::new(Arc::clone(&sink), Arc::clone(&desktop)));
    let (window, shell) = assemble(daemon, sink, model)?;
    shell.set_shortcut(shortcut);
    shell.set_desktop(desktop);
    shell.layout.replace(layout_file.map(|file| layout::Layout::restore(file, &window)));
    if let Some(scheme) = scheme {
        window.invoke_use_scheme(scheme == Scheme::Dark);
    }
    shell.presence.set(TrayPresence::at_start(tray != TrayRequest::None));
    shell.never_shown.set(start_hidden);
    if tray != TrayRequest::None {
        probe_tray_host()?;
    }

    // macOS secure event input while a password or a passphrase field has the keyboard and
    // the window is the active one.
    let secure_input = Rc::new(RefCell::new(SecureInput::default()));
    window
        .global::<Actions>()
        .on_secret_typing(secret_typing::secret_typing_handler(&secure_input));
    let _gone_field_watch = secret_typing::watch_for_gone_fields(&secure_input);
    let window_activity = secret_typing::window_activity_handler(&secure_input);

    window.window().on_winit_window_event(move |window, event| {
        let signal = match event {
            WindowEvent::Focused(focused) => {
                window_activity(*focused);
                WindowSignal::Focused(*focused)
            }
            WindowEvent::Resized(size) => {
                WindowSignal::Resized { width: size.width, height: size.height }
            }
            WindowEvent::Occluded(_) => WindowSignal::Occluded,
            _ => WindowSignal::Other,
        };
        // Winit's own answer, not `slint::Window::is_minimized`: Slint writes that flag
        // after this callback returns, so here it still holds the state before the event.
        // `None` (Wayland) reads as not minimized. Asked only when a size or visibility
        // event could have changed it, not on every pointer move.
        let winit_minimized =
            matches!(signal, WindowSignal::Resized { .. } | WindowSignal::Occluded)
                && window
                    .with_winit_window(|winit| winit.is_minimized())
                    .flatten()
                    .unwrap_or(false);
        with_shell(|shell| shell.window_signal(signal, winit_minimized));
        EventResult::Propagate
    });
    window.window().on_close_requested(|| {
        with_shell(Shell::close_requested);
        CloseRequestResponse::HideWindow
    });

    shell.refresh();
    if !start_hidden {
        window
            .show()
            .map_err(|error| format!("(window): expected it to show | received: {error}"))?;
    }
    // Not `window.run()`: a window closed while a copied secret waits to be cleared hides,
    // and the process stays until the clipboard is clean; one in the tray stays until it
    // is quit from there, the agent goes, or the agent replaces it after it held a secret.
    slint::run_event_loop_until_quit()
        .map_err(|error| format!("(window): expected it to run | received: {error}"))?;
    secure_input.borrow_mut().release();
    shell.save_layout();
    // The tray icon goes with the shell, before the process ends.
    SHELL.with(|cell| cell.replace(None));
    Ok(())
}

/// Builds the window over `model`, starts polling and watching `daemon`, and connects every
/// callback of the window to the shell, which becomes this thread's. The workers report
/// through `sink`. The headless tests build the window here too, with a sink of their own,
/// so they reach each screen through the same callbacks as a user.
fn assemble(
    daemon: Arc<dyn Daemon>,
    sink: EventSink,
    model: AppModel,
) -> Result<(AppWindow, Rc<Shell>), String> {
    let window = AppWindow::new()
        .map_err(|error| format!("(window): expected it to open | received: {error}"))?;
    chaveiro_gui::select_slint_language();
    window.on_starts_search(|typed| model::starts_search(&typed));
    let poller = Poller::start(Arc::clone(&daemon), Arc::clone(&sink), model.poll_cadence())?;
    // A window started hidden subscribes once its tray icon shows (see
    // `Shell::tray_host_answered`): the daemon that replaces its window takes the
    // subscription for the sign that the new one is up.
    let watcher = if model.hidden() {
        None
    } else {
        Some(Watcher::start(Arc::clone(&daemon), Arc::clone(&sink))?)
    };
    let shell = Rc::new(Shell::new(window.as_weak(), model, daemon, sink, (poller, watcher)));
    shell.install_models(&window);
    SHELL.with(|cell| cell.replace(Some(Rc::clone(&shell))));
    connect_actions(&window);
    Ok((window, shell))
}

/// Asks, off the window's thread, whether the desktop can show a tray icon; the answer
/// comes back to [`Shell::tray_host_answered`].
fn probe_tray_host() -> Result<(), String> {
    std::thread::Builder::new()
        .name("tray-probe".to_owned())
        .spawn(|| {
            let available = tray::tray_host_available();
            let _ = slint::invoke_from_event_loop(move || {
                with_shell(|shell| shell.tray_host_answered(available));
            });
        })
        .map(|_| ())
        .map_err(|error| format!("(tray probe): expected a thread | received: {error}"))
}

fn connect_tray(icon: &ui::TrayIcon) {
    icon.on_open_window(|| with_shell(|shell| shell.update(|_, _| vec![Effect::Raise])));
    icon.on_open_settings(|| {
        with_shell(|shell| {
            shell.update(|model, _| {
                let mut effects = model.select_section(Section::Settings);
                effects.push(Effect::Raise);
                effects
            })
        })
    });
    icon.on_lock_everything(|| {
        with_shell(|shell| shell.update(|model, _| model.lock_everything()))
    });
    icon.on_quit_window(|| with_shell(Shell::quit_window));
}

thread_local! {
    /// The shell, for callbacks that run on the window's thread.
    static SHELL: RefCell<Option<Rc<Shell>>> = const { RefCell::new(None) };
}

fn with_shell(action: impl FnOnce(&Shell)) {
    let shell = SHELL.with(|cell| cell.borrow().clone());
    if let Some(shell) = shell {
        action(&shell);
    }
}

/// What a change to the model leaves to carry out: its effects, or nothing.
trait Outcome {
    fn effects(self) -> Vec<Effect>;
}

impl Outcome for () {
    fn effects(self) -> Vec<Effect> {
        Vec::new()
    }
}

impl Outcome for Vec<Effect> {
    fn effects(self) -> Vec<Effect> {
        self
    }
}

/// Runs `change` on the model, for a callback that needs nothing else of the shell.
fn act<O: Outcome>(change: impl FnOnce(&mut AppModel) -> O) {
    with_shell(|shell| shell.update(|model, _| change(model).effects()));
}

/// The vault's writes, the login form and the item form.
fn connect_login_actions(actions: &Actions<'_>) {
    let edit = |edit: Option<LoginEdit>| {
        if let Some(edit) = edit {
            act(|model| model.edit_login(edit));
        }
    };
    actions.on_new_login(|| act(AppModel::open_new_login));
    actions.on_new_item(|kind| {
        act(|model| {
            ItemKind::named(&kind).map(|kind| model.open_new_item(kind)).unwrap_or_default()
        })
    });
    actions.on_edit_item(|| act(AppModel::open_edit));
    actions.on_trash_item(|| act(AppModel::trash_selected));
    actions.on_move_item(|to| {
        act(|model| model.move_selected_to(to.as_str()));
    });
    actions.on_restore_item(|| act(AppModel::restore_selected));
    actions.on_delete_item(|| act(AppModel::delete_selected));
    actions.on_show_trash(|shown| act(|model| model.show_trash(shown)));
    actions.on_withdraw_write(|| act(AppModel::withdraw_write));
    actions.on_folders_open(|open| {
        with_shell(|shell| {
            shell.update(|model, now| {
                if open {
                    return model.open_folders(now);
                }
                model.close_folders();
                Vec::new()
            })
        });
    });
    actions.on_folder_select(|index| {
        act(|model| model.select_folder(usize::try_from(index).unwrap_or(usize::MAX)));
    });
    actions.on_folder_rename_text(|text| {
        let text = text.to_string();
        act(|model| model.type_folder_name(text));
    });
    actions.on_folder_new_name_text(|text| {
        let text = text.to_string();
        act(|model| model.type_new_folder_name(text));
    });
    actions.on_folder_choose_target(|index| {
        act(|model| model.choose_folder_target(usize::try_from(index).unwrap_or(usize::MAX)));
    });
    actions.on_folder_change(|action| {
        let action = match action.as_str() {
            "rename" => FolderAction::Rename,
            "move" => FolderAction::Move,
            "remove" => FolderAction::Remove,
            "restore" => FolderAction::Restore,
            "create" => FolderAction::Create,
            _ => return,
        };
        act(|model| model.change_folder(action));
    });
    actions.on_history_open(|open| {
        act(|model| {
            if open {
                return model.open_history();
            }
            model.close_history();
            Vec::new()
        });
    });
    actions.on_history_select(|index| {
        act(|model| model.select_history_version(usize::try_from(index).unwrap_or(usize::MAX)));
    });
    actions.on_history_copy(|| {
        act(AppModel::copy_history_password);
    });
    actions.on_history_restore(|| {
        act(AppModel::restore_history_version);
    });
    actions.on_merge_open(|to| {
        act(|model| model.open_merge(to.as_str()));
    });
    actions.on_merge_close(|| {
        act(AppModel::close_merge);
    });
    actions.on_merge_select(|index| {
        act(|model| model.select_merge_target(usize::try_from(index).unwrap_or(usize::MAX)));
    });
    actions.on_merge_compare(|| act(AppModel::compare_merge));
    actions.on_merge_back(|| {
        act(AppModel::back_to_merge_picker);
    });
    actions.on_merge_pick(|row, keep| {
        act(|model| {
            model.pick_merge(
                usize::try_from(row).unwrap_or(usize::MAX),
                usize::try_from(keep).unwrap_or(usize::MAX),
            )
        });
    });
    actions.on_merge_confirm(|| act(AppModel::merge_selected));
    actions.on_empty_trash(|| act(AppModel::empty_trash));
    // The name and the favorite belong to whichever form is open.
    actions.on_form_text(move |what, index, text| {
        let text = text.to_string();
        act(|model| model.form_text(&what, index, text));
    });
    actions.on_form_toggle(move |what, index, on| {
        act(|model| model.form_toggle(&what, index, on));
    });
    actions.on_item_text(move |key, text| {
        let text = text.to_string();
        act(|model| {
            if let Some(edit) =
                model.item_form_kind().and_then(|kind| ItemEdit::typed(kind, &key, text))
            {
                model.edit_item(edit);
            }
        });
    });
    actions.on_item_choose(move |key, choice| {
        act(|model| {
            if let Some(edit) =
                model.item_form_kind().and_then(|kind| ItemEdit::chosen(kind, &key, choice))
            {
                model.edit_item(edit);
            }
        });
    });
    actions.on_item_clear(move |key| {
        act(|model| {
            if let Some(edit) =
                model.item_form_kind().and_then(|kind| ItemEdit::cleared(kind, &key))
            {
                model.edit_item(edit);
            }
        });
    });
    // The custom fields are in both forms: the model sends these to the open one.
    actions.on_form_choose(move |what, index, choice| {
        act(|model| model.form_choose(&what, index, choice));
    });
    actions.on_form_add(move |what| {
        act(|model| model.form_row(&what, None));
    });
    actions.on_form_remove(move |what, index| {
        act(|model| model.form_row(&what, Some(index)));
    });
    actions.on_form_move(move |what, index, down| {
        act(|model| model.form_move(&what, index, down));
    });
    actions.on_form_clear(move |what| edit(SecretSlot::named(&what).map(LoginEdit::ClearSecret)));
    actions.on_generator_length(move |length| {
        edit(u32::try_from(length).ok().map(LoginEdit::GeneratorLength));
    });
    actions.on_regenerate(move || edit(Some(LoginEdit::Regenerate)));
    actions.on_form_save(|| act(AppModel::save_form));
    actions.on_form_cancel(|| {
        act(AppModel::close_form);
    });
}

/// The form of a new SSH key. Its policy goes through the policy editor's callbacks.
fn connect_new_key_actions(actions: &Actions<'_>) {
    let edit = |edit: Option<NewKeyEdit>| {
        if let Some(edit) = edit {
            act(|model| model.edit_new_key(edit));
        }
    };
    actions.on_new_key(|| act(AppModel::open_key_creator));
    actions
        .on_newkey_choose(move |index| edit(usize::try_from(index).ok().map(NewKeyEdit::Source)));
    actions.on_newkey_text(move |what, text| edit(NewKeyEdit::typed(&what, text.to_string())));
    actions.on_newkey_save(|| act(AppModel::save_new_key));
    actions.on_newkey_cancel(|| {
        act(AppModel::close_key_creator);
    });
    actions.on_newkey_copy(|| {
        with_shell(|shell| {
            shell.update(|model, now| {
                model.copy_created_key(now);
                Vec::new()
            })
        })
    });
}

fn connect_actions(window: &AppWindow) {
    let actions = window.global::<Actions>();
    actions.on_search(|text| with_shell(|shell| shell.search(&text)));
    actions.on_search_content(|| act(|model| model.search_content()));
    actions.on_choose_folder(|index| {
        act(|model| {
            usize::try_from(index).map(|index| model.choose_folder(index)).unwrap_or_default()
        })
    });
    actions.on_choose_vault(|index| {
        act(|model| {
            usize::try_from(index).map(|index| model.choose_vault(index)).unwrap_or_default()
        })
    });
    actions.on_search_elsewhere(|text| act(|model| model.search_elsewhere(&text)));
    actions.on_select_row(|row| {
        act(|model| model.select_visible(usize::try_from(row).unwrap_or(usize::MAX)))
    });
    actions.on_move_selection(|delta| act(|model| model.move_selection(delta)));
    actions.on_show_section(|section| {
        act(|model| {
            model.select_section(match section {
                ui::Section::Vault => Section::Vault,
                ui::Section::Keys => Section::SshKeys,
                ui::Section::Activity => Section::Activity,
                ui::Section::Settings => Section::Settings,
            })
        })
    });
    actions.on_login(|email| act(|model| model.login(&email)));
    actions.on_unlock(|| act(AppModel::unlock));
    actions.on_set_up_vault(|kind, location, extra| {
        with_shell(|shell| {
            shell.update(|model, _| {
                model.set_up_vault(usize::try_from(kind).unwrap_or_default(), &location, &extra)
            });
        });
    });
    actions.on_lock(|| act(AppModel::lock));
    actions.on_sync(|| act(AppModel::sync));
    actions.on_switch_quick_unlock(|| act(AppModel::switch_quick_unlock));
    actions.on_field(|index, reveal| {
        with_shell(|shell| {
            shell.update(|model, now| {
                let purpose = if reveal { FieldPurpose::Reveal } else { FieldPurpose::Copy };
                usize::try_from(index)
                    .map_or_else(|_| Vec::new(), |index| model.field_action(index, purpose, now))
            })
        })
    });
    actions.on_type_into(|password_only| {
        with_shell(|shell| shell.update(|model, now| model.type_into(password_only, now)))
    });
    actions.on_copy_named(|name| {
        with_shell(|shell| shell.update(|model, now| model.copy_field_named(&name, now)))
    });
    actions.on_open_address(|address| act(|model| model.open_address(&address)));
    actions.on_lock_key(|index| {
        act(|model| {
            usize::try_from(index).map_or_else(|_| Vec::new(), |index| model.lock_keys(Some(index)))
        })
    });
    actions.on_unlock_key(|index| {
        act(|model| {
            usize::try_from(index).map_or_else(|_| Vec::new(), |index| model.unlock_key(index))
        })
    });
    actions.on_lock_all_keys(|| act(|model| model.lock_keys(None)));
    actions.on_edit_policy(|index| {
        act(|model| {
            if let Ok(index) = usize::try_from(index) {
                model.open_policy_editor(index);
            }
        })
    });
    let edit = |edit: PolicyEdit| {
        act(|model| model.edit_policy(edit));
    };
    actions.on_editor_choose(move |setting, index| {
        let Ok(index) = usize::try_from(index) else { return };
        edit(match setting.as_str() {
            "gate" => PolicyEdit::Gate(index),
            "retain" => PolicyEdit::Retain(index),
            "sign-session" => PolicyEdit::SignSession(index),
            _ => PolicyEdit::MaxRetain(index),
        });
    });
    actions.on_editor_text(move |setting, text| {
        let text = text.to_string();
        edit(match setting.as_str() {
            "retain" => PolicyEdit::RetainText(text),
            "max-retain" => PolicyEdit::MaxRetainText(text),
            _ => PolicyEdit::OriginText(text),
        });
    });
    actions.on_editor_toggle(move |setting, index, on| {
        edit(match setting.as_str() {
            "gui-only" => PolicyEdit::GuiOnly(on),
            "burst" => PolicyEdit::Burst(on),
            _ => PolicyEdit::Relock(usize::try_from(index).unwrap_or(usize::MAX), on),
        });
    });
    actions.on_editor_remove_origin(move |index| {
        if let Ok(index) = usize::try_from(index) {
            edit(PolicyEdit::RemoveOrigin(index));
        }
    });
    actions.on_editor_add_origin(move || edit(PolicyEdit::AddOrigin));
    actions.on_editor_save(|| act(AppModel::save_policy));
    actions.on_editor_cancel(|| {
        act(|model| {
            model.close_policy_editor();
        })
    });
    connect_login_actions(&actions);
    connect_new_key_actions(&actions);
    actions.on_activity_search(|text| act(|model| model.set_activity_query(&text)));
    actions.on_activity_filter(|refused_only| {
        act(|model| {
            model.set_activity_filter(if refused_only {
                ActivityFilter::Refused
            } else {
                ActivityFilter::All
            })
        })
    });
    actions.on_activity_move(|delta| act(|model| model.move_activity_selection(delta)));
    actions.on_activity_open(|| act(AppModel::open_activity_detail));
    actions.on_activity_click(|row| {
        act(|model| model.open_activity_at(usize::try_from(row).unwrap_or(usize::MAX)))
    });
    actions.on_activity_close(|| {
        act(|model| {
            model.close_activity_detail();
        })
    });
    actions.on_refresh_activity(|| act(AppModel::refresh_activity));
    let edit_setting = |row: i32, input: SettingsInput| {
        act(|model| model.edit_setting(usize::try_from(row).unwrap_or(usize::MAX), input));
    };
    actions.on_settings_text(move |row, text| edit_setting(row, SettingsInput::Text(text.into())));
    actions.on_settings_flag(move |row, on| edit_setting(row, SettingsInput::Flag(on)));
    actions.on_settings_choose(move |row, choice| {
        edit_setting(row, SettingsInput::Choose(usize::try_from(choice).unwrap_or(usize::MAX)));
    });
    actions.on_settings_save(|| act(AppModel::save_settings));
    actions.on_settings_revert(|| act(AppModel::revert_settings));
    actions.on_copy_key(|index, fingerprint| {
        with_shell(|shell| {
            shell.update(|model, now| {
                if let Ok(index) = usize::try_from(index) {
                    model.copy_key(index, fingerprint, now);
                }
                Vec::new()
            })
        })
    });
}

/// The model, the workers and the window, tied together on the window's thread.
struct Shell {
    window: slint::Weak<AppWindow>,
    model: RefCell<AppModel>,
    daemon: Arc<dyn Daemon>,
    sink: EventSink,
    /// The writes in flight, by number, so the user can withdraw one while its dialog is up.
    withdrawals: RefCell<HashMap<u64, Withdrawal>>,
    /// Dropped when the window closes, which ends the polling thread.
    poller: RefCell<Option<Poller>>,
    /// Holds the subscription to the daemon's events for as long as the process runs, from
    /// the start or, started hidden, from when the tray icon shows.
    watcher: RefCell<Option<Watcher>>,
    cadence: Cell<Option<Duration>>,
    /// An effect asked for a poll that `settle_polling` has not sent yet.
    poll_wanted: Cell<bool>,
    timer: Timer,
    items: Rc<FilteredRows<ui::ItemRow>>,
    /// The catalog generation `items` was built from.
    /// The listing generation the item rows were built from.
    items_generation: Cell<(u64, u64)>,
    fields: Rc<VecModel<ui::FieldRow>>,
    keys: Rc<VecModel<ui::KeyRow>>,
    problems: Rc<VecModel<ui::Problem>>,
    activity: Rc<FilteredRows<ui::ActivityRow>>,
    /// The Activity records generation, and the half minute of the ages in the rows, that
    /// `activity` was built from.
    activity_built: Cell<(u64, u64)>,
    activity_facts: Rc<VecModel<ui::ActivityFact>>,
    /// The lists of the policy editor, kept from one frame to the next so that the
    /// control with the keyboard keeps it.
    editor: EditorRows,
    /// The lists of the login form, kept for the same reason.
    login_form: LoginFormRows,
    /// The list of the item form, kept for the same reason.
    item_form: ItemFormRows,
    /// The custom fields of whichever form is open, kept for the same reason.
    custom_fields: CustomFieldRows,
    /// The collections the new item form offers, kept from one frame to the next so that
    /// the one with the keyboard keeps it.
    places: Rc<VecModel<ui::Choice>>,
    /// The list of the new key's form, kept for the same reason.
    new_key: NewKeyRows,
    /// The rows of the Settings page, kept for the same reason.
    settings: SettingsRows,
    /// The lists of the folders panel, kept for the same reason.
    folders: FolderRows,
    /// The list of the history panel, kept for the same reason.
    history: HistoryRows,
    /// The lists of the merge panel, kept for the same reason.
    merge: MergeRows,
    /// Whether the window has a tray icon, and so whether closing hides it there.
    presence: Cell<TrayPresence>,
    /// The tray icon, once the desktop said it can show one.
    tray: RefCell<Option<ui::TrayIcon>>,
    /// Started hidden in the tray and not shown since.
    never_shown: Cell<bool>,
    /// The sizes and panes the window restored, saved before a new process is asked for
    /// and as this one ends. `None` for a fixture.
    layout: RefCell<Option<layout::Layout>>,
    /// The jobs started and not finished: the window asks for a new process only when no
    /// request of its own is in flight, so that ending does not withdraw one.
    jobs_in_flight: Cell<usize>,
    /// Where the shell reads the time the model runs on. The window reads the system's
    /// clock; a test puts it on the display's clock, so that a countdown moves only when
    /// the test moves that clock.
    clock: RefCell<ShellClock>,
    /// What opens a login's address: the system, or a test's fake.
    opener: RefCell<Arc<dyn AddressOpener>>,
    /// What holds the system-wide shortcut: the system's, or a test's fake. `None` until
    /// the window opens.
    shortcut: RefCell<Option<Box<dyn GlobalShortcut>>>,
    /// What types into other programs: the system's, or a test's fake. It types nothing
    /// until the window opens.
    desktop: RefCell<Arc<dyn Desktop>>,
}

/// A source of the time, from [`Shell::now`].
type ShellClock = Rc<dyn Fn() -> Instant>;

impl Shell {
    fn new(
        window: slint::Weak<AppWindow>,
        model: AppModel,
        daemon: Arc<dyn Daemon>,
        sink: EventSink,
        (poller, watcher): (Poller, Option<Watcher>),
    ) -> Self {
        Self {
            window,
            cadence: Cell::new(model.poll_cadence()),
            poll_wanted: Cell::new(false),
            model: RefCell::new(model),
            daemon,
            sink,
            withdrawals: RefCell::new(HashMap::new()),
            poller: RefCell::new(Some(poller)),
            watcher: RefCell::new(watcher),
            timer: Timer::default(),
            items: Rc::new(FilteredRows::default()),
            items_generation: Cell::new((u64::MAX, u64::MAX)),
            fields: Rc::new(VecModel::default()),
            keys: Rc::new(VecModel::default()),
            problems: Rc::new(VecModel::default()),
            activity: Rc::new(FilteredRows::default()),
            activity_built: Cell::new((u64::MAX, 0)),
            activity_facts: Rc::new(VecModel::default()),
            editor: EditorRows::default(),
            login_form: LoginFormRows::default(),
            item_form: ItemFormRows::default(),
            custom_fields: CustomFieldRows::default(),
            places: Rc::default(),
            new_key: NewKeyRows::default(),
            settings: SettingsRows::default(),
            folders: FolderRows::default(),
            history: HistoryRows::default(),
            merge: MergeRows::default(),
            presence: Cell::new(TrayPresence::Off),
            tray: RefCell::new(None),
            never_shown: Cell::new(false),
            layout: RefCell::new(None),
            jobs_in_flight: Cell::new(0),
            clock: RefCell::new(Rc::new(Instant::now)),
            opener: RefCell::new(Arc::new(SystemOpener)),
            shortcut: RefCell::new(None),
            desktop: RefCell::new(Arc::new(UnavailableDesktop(Unavailable::System))),
        }
    }

    /// The time the model runs on: the system's clock, or the one a test set.
    fn now(&self) -> Instant {
        let clock = Rc::clone(&self.clock.borrow());
        clock()
    }

    /// Reads the time from `clock` from now on.
    #[cfg(test)]
    fn set_clock(&self, clock: ShellClock) {
        self.clock.replace(clock);
    }

    /// Opens addresses with `opener` from now on.
    #[cfg(test)]
    fn set_opener(&self, opener: Arc<dyn AddressOpener>) {
        self.opener.replace(opener);
    }

    /// Holds the shortcut with `shortcut` from now on.
    fn set_shortcut(&self, shortcut: Box<dyn GlobalShortcut>) {
        self.shortcut.replace(Some(shortcut));
    }

    /// Types into other programs with `desktop` from now on.
    fn set_desktop(&self, desktop: Arc<dyn Desktop>) {
        let unavailable = desktop.unavailable();
        self.desktop.replace(desktop);
        self.update(|model, _| {
            model.set_auto_type_unavailable(unavailable);
            Vec::new()
        });
    }

    /// Gets out of the way of `target` and types `text` into it. The target is brought
    /// forward while this window still has the keyboard, which is what lets it hand the
    /// keyboard over.
    fn type_into(&self, target: TargetWindow, text: TypedText) {
        let desktop = Arc::clone(&self.desktop.borrow());
        // In flight until `Event::Typed`: a new process asked for now would end this one
        // part way through a password.
        self.jobs_in_flight.set(self.jobs_in_flight.get() + 1);
        desktop.bring_forward(&target);
        if self.presence.get().closing_hides() {
            self.hide_to_tray();
        } else if let Some(window) = self.window.upgrade() {
            // Without a tray icon a hidden window could not be brought back.
            window.window().set_minimized(true);
        }
        worker::start_typing(desktop, target, text, Pace::PERSON, &self.sink);
    }

    /// Asks for `wanted` in place of the shortcut held.
    fn hold_shortcut(&self, wanted: Option<Shortcut>) {
        if let Some(shortcut) = self.shortcut.borrow_mut().as_mut() {
            shortcut.set(wanted);
        }
    }

    /// Writes the window's sizes and panes, if it restored them and they changed.
    fn save_layout(&self) {
        if let (Some(layout), Some(window)) =
            (self.layout.borrow_mut().as_mut(), self.window.upgrade())
        {
            layout.save(&window);
        }
    }

    /// The user closed the window: it hides in the tray when there is one, and closes
    /// otherwise.
    fn close_requested(&self) {
        if self.presence.get().closing_hides() {
            self.hide_to_tray();
        } else {
            self.close();
        }
    }

    /// Hides the window in the tray. The model forgets every revealed value first, and the
    /// window's properties are rewritten from it before the window goes, so a hidden
    /// window holds no revealed secret. It then stops redrawing and polling. A window
    /// that held a secret then asks for a new process in its place, since the toolkit's
    /// copies of the old text are freed but not wiped (see `AppModel::replacement_if_due`).
    fn hide_to_tray(&self) {
        self.model.borrow_mut().hide_to_tray();
        self.show_model();
        if let Some(window) = self.window.upgrade() {
            let _ = window.hide();
        }
        self.update(|_, _| Vec::new());
    }

    /// Writes the model into the window's properties, also while the model is hidden, when
    /// [`Self::refresh`] leaves them alone: what it just forgot goes from them too.
    fn show_model(&self) {
        if let Some(window) = self.window.upgrade() {
            self.show(&window, &self.model.borrow().view(self.now()));
        }
    }

    /// The tray's "Quit window": the window's process ends, with any copied secret taken
    /// off the clipboard. The agent keeps running.
    fn quit_window(&self) {
        self.model.borrow_mut().clear_clipboard_now();
        let _ = slint::quit_event_loop();
    }

    /// Whether the desktop can show a tray icon, from [`probe_tray_host`].
    fn tray_host_answered(&self, available: bool) {
        let mut presence = self.presence.get().answered(available);
        if presence == TrayPresence::Shown && self.tray.borrow().is_none() {
            match ui::TrayIcon::new().and_then(|icon| icon.show().map(|()| icon)) {
                Ok(icon) => {
                    connect_tray(&icon);
                    self.tray.replace(Some(icon));
                }
                Err(error) => {
                    eprintln!("chaveiro-gui: (tray): expected an icon | received: {error}");
                    presence = TrayPresence::Unavailable;
                }
            }
        }
        self.presence.set(presence);
        // Started for a tray that is not there: nothing would ever show this window.
        if presence.hidden_start_ends(self.never_shown.get()) {
            self.close();
            return;
        }
        self.start_watching();
        self.refresh();
    }

    /// Subscribes to the daemon's events, if this window has not yet.
    fn start_watching(&self) {
        if self.watcher.borrow().is_some() {
            return;
        }
        match Watcher::start(Arc::clone(&self.daemon), Arc::clone(&self.sink)) {
            Ok(watcher) => drop(self.watcher.replace(Some(watcher))),
            Err(message) => eprintln!("chaveiro-gui: {message}"),
        }
    }

    fn install_models(&self, window: &AppWindow) {
        let app = window.global::<App>();
        app.set_rows(ModelRc::from(Rc::clone(&self.items) as Rc<dyn Model<Data = ui::ItemRow>>));
        app.set_fields(
            ModelRc::from(Rc::clone(&self.fields) as Rc<dyn Model<Data = ui::FieldRow>>),
        );
        app.set_keys(ModelRc::from(Rc::clone(&self.keys) as Rc<dyn Model<Data = ui::KeyRow>>));
        app.set_problems(ModelRc::from(
            Rc::clone(&self.problems) as Rc<dyn Model<Data = ui::Problem>>
        ));
        app.set_activity_rows(ModelRc::from(
            Rc::clone(&self.activity) as Rc<dyn Model<Data = ui::ActivityRow>>
        ));
        app.set_activity_facts(ModelRc::from(
            Rc::clone(&self.activity_facts) as Rc<dyn Model<Data = ui::ActivityFact>>
        ));
        self.editor.attach(&app);
        self.login_form.attach(&app);
        self.item_form.attach(&app);
        self.custom_fields.attach(&app);
        app.set_form_places(ModelRc::from(
            Rc::clone(&self.places) as Rc<dyn Model<Data = ui::Choice>>
        ));
        self.new_key.attach(&app);
        self.settings.attach(&app);
        self.folders.attach(&app);
        self.history.attach(&app);
        self.merge.attach(&app);
    }

    /// Runs `change` on the model, carries out what it asks for, and shows the result.
    fn update(&self, change: impl FnOnce(&mut AppModel, Instant) -> Vec<Effect>) {
        let effects = change(&mut self.model.borrow_mut(), self.now());
        self.perform(effects);
        if self.jobs_in_flight.get() == 0 {
            let replacement = self.model.borrow_mut().replacement_if_due();
            self.perform(replacement);
        }
        self.refresh();
    }

    fn apply(&self, event: Event) {
        if let Event::Finished { job, .. } = &event {
            self.jobs_in_flight.set(self.jobs_in_flight.get().saturating_sub(1));
            // A write that ended has nothing left to withdraw.
            if let Some(write) = job.write_number() {
                self.withdrawals.borrow_mut().remove(&write);
            }
        }
        if matches!(event, Event::Typed { .. }) {
            self.jobs_in_flight.set(self.jobs_in_flight.get().saturating_sub(1));
        }
        self.update(|model, now| model.apply(event, now));
    }

    fn search(&self, text: &str) {
        self.model.borrow_mut().set_query(text);
        self.refresh();
    }

    fn focus_changed(&self, focused: bool) {
        self.update(|model, now| model.focus_changed(focused, now));
    }

    /// What the window's event hook does with `signal`: the keyboard, then the minimized
    /// state it sets, if any. `winit_minimized` is winit's answer, read in the hook.
    fn window_signal(&self, signal: WindowSignal, winit_minimized: bool) {
        if let WindowSignal::Focused(focused) = signal {
            self.focus_changed(focused);
        }
        if let Some(minimized) = minimized_after(signal, winit_minimized) {
            self.minimized_changed(minimized);
        }
    }

    /// The window went to the taskbar or came back. A resize event arrives for every step
    /// of a drag, so a state that did not change costs nothing.
    fn minimized_changed(&self, minimized: bool) {
        if self.model.borrow().minimized() != minimized {
            self.update(|model, _| {
                model.set_minimized(minimized);
                Vec::new()
            });
        }
    }

    fn perform(&self, effects: Vec<Effect>) {
        for effect in effects {
            match effect {
                Effect::Run(job) => {
                    let vault = self.model.borrow().job_vault(&job);
                    self.start_job(vault, job);
                }
                Effect::RunInVault { vault, job } => self.start_job(Some(vault), job),
                Effect::ReplaceProcess => {
                    // The new process reads them as it starts.
                    self.save_layout();
                    self.start_job(None, Job::ReplaceWindow);
                }
                Effect::EndReplaced { raise_new } => {
                    // Nothing this window copied outlives it.
                    self.model.borrow_mut().clear_clipboard_now();
                    if raise_new {
                        // The user asked for the window while the daemon replaced it. The
                        // daemon sends the new window `raise`, as it subscribes if it has
                        // not yet. Best effort: this process ends either way, and the tray
                        // icon still opens it.
                        let _ = self.daemon.call(&chaveiro_proto::Request::OpenWindow);
                    }
                    let _ = slint::quit_event_loop();
                }
                Effect::Withdraw(write) => {
                    if let Some(withdrawal) = self.withdrawals.borrow_mut().remove(&write) {
                        withdrawal.withdraw();
                    }
                }
                // Not sent yet: a change of cadence in the same step polls as well, and one
                // poll serves both (see `settle_polling`).
                Effect::PollNow => self.poll_wanted.set(true),
                // On a thread of its own: the system may take a while to answer.
                Effect::OpenAddress(address) => {
                    let opener = Arc::clone(&self.opener.borrow());
                    let sink = Arc::clone(&self.sink);
                    std::thread::spawn(move || {
                        if let Err(message) = opener.open(&address) {
                            sink(Event::AddressNotOpened { message });
                        }
                    });
                }
                Effect::SetShortcut(wanted) => self.hold_shortcut(wanted),
                Effect::Type { window, text } => self.type_into(window, text),
                Effect::FocusSearch => {
                    if let Some(window) = self.window.upgrade() {
                        let state = window.global::<ui::UiState>();
                        state.set_search_requests(state.get_search_requests() + 1);
                    }
                }

                // Held while the daemon replaces this window; see `AppModel::raise_now`.
                Effect::Raise => {
                    if self.model.borrow_mut().raise_now() {
                        self.raise();
                    }
                }
                Effect::Close => {
                    // Nothing this window copied outlives it: the daemon that would have
                    // started it again is gone.
                    self.model.borrow_mut().clear_clipboard_now();
                    if let Some(window) = self.window.upgrade() {
                        let _ = window.hide();
                    }
                    self.close();
                }
            }
        }
        self.settle_polling();
    }

    /// Starts `job` on a thread of its own; its answer comes back to [`Shell::apply`]. A
    /// write can be withdrawn while it waits for the daemon's dialog. `vault` names the
    /// vault the job is about, beside several.
    fn start_job(&self, vault: Option<String>, job: Job) {
        self.jobs_in_flight.set(self.jobs_in_flight.get() + 1);
        match job.write_number() {
            Some(write) => {
                let withdrawal = Withdrawal::default();
                self.withdrawals.borrow_mut().insert(write, withdrawal.clone());
                worker::start_withdrawable_job(&self.daemon, vault, job, withdrawal, &self.sink);
            }
            None => worker::start_job(&self.daemon, vault, job, &self.sink),
        }
    }

    /// Tells the poller what the model now wants: a new cadence, and a poll at once if an
    /// effect asked for one. A new cadence polls by itself, so asking for both would read the
    /// status, the keys and the items twice; the subscription opening is where that
    /// happened, as it asks for a poll and slows the cadence from 3 s to a minute.
    fn settle_polling(&self) {
        let wanted = self.poll_wanted.take();
        let cadence = self.model.borrow().poll_cadence();
        let changed = cadence != self.cadence.replace(cadence);
        let poller = self.poller.borrow();
        let Some(poller) = poller.as_ref() else { return };
        if changed {
            poller.set_cadence(cadence);
        } else if wanted {
            poller.poll_now();
        }
    }

    /// Brings the window to the front, out of the taskbar or the dock if it was there.
    /// The system may only flash it, when another program has the keyboard.
    fn raise(&self) {
        let Some(window) = self.window.upgrade() else { return };
        // Out of the tray: polling and countdowns resume with the refresh that follows.
        let was_closed = self.model.borrow_mut().show_again();
        // Raised out of the taskbar: whatever the window believed, it is coming back, and
        // a stale "minimized" would freeze its countdowns.
        self.model.borrow_mut().set_minimized(false);
        self.never_shown.set(false);
        // Closed, but kept for a secret on the clipboard: the daemon still counts it as its
        // window, so `chaveiro gui` opens it again rather than a second one. The first poll
        // takes the shortcut back.
        if was_closed {
            let cadence = self.model.borrow().poll_cadence();
            self.cadence.set(cadence);
            match Poller::start(Arc::clone(&self.daemon), Arc::clone(&self.sink), cadence) {
                Ok(poller) => drop(self.poller.replace(Some(poller))),
                Err(message) => eprintln!("chaveiro-gui: {message}"),
            }
        }
        let _ = window.show();
        let _ = window.window().with_winit_window(|winit_window| {
            winit_window.set_minimized(false);
            winit_window.focus_window();
        });
    }

    /// The window was closed. A copied secret still on the clipboard keeps the process,
    /// with no window, until its time is up; revealed and typed values are wiped at once, as
    /// in the tray. The subscription stays meanwhile, so the daemon can raise its window
    /// again.
    fn close(&self) {
        let effects = self.model.borrow_mut().close_window();
        self.show_model();
        self.poller.replace(None);
        self.perform(effects);
        self.refresh();
    }

    fn tick(&self) {
        self.update(AppModel::tick);
    }

    /// Copies the model's view into the window and sets the timer for what is due next.
    fn refresh(&self) {
        let now = self.now();
        let model = self.model.borrow();
        if model.closed() && !model.clipboard_pending() {
            let _ = slint::quit_event_loop();
            return;
        }
        self.settle_polling();
        self.sync_tray(&model);
        // Hidden, the window is not written to: nothing redraws, and it shows the model
        // again from the refresh after it comes back.
        if let Some(window) = self.window.upgrade().filter(|_| !model.hidden()) {
            if model.listing_generation()
                != self.items_generation.replace(model.listing_generation())
            {
                let rows =
                    model.listed_items().map(|(vault, item)| item_row(vault, item)).collect();
                self.items.replace(rows, model.visible().to_vec());
            } else {
                self.items.show(model.visible());
            }
            let wall = SystemTime::now();
            self.sync_activity(&model, wall);
            self.show(&window, &model.view_at(now, wall));
        }
        match model.next_deadline(now) {
            Some(deadline) => self.timer.start(
                TimerMode::SingleShot,
                deadline.saturating_duration_since(now),
                || with_shell(Shell::tick),
            ),
            None => self.timer.stop(),
        }
    }

    /// Brings the tray icon to the model's state, touching only what changed: a changed
    /// property rebuilds the platform's menu.
    fn sync_tray(&self, model: &AppModel) {
        let tray = self.tray.borrow();
        let Some(icon) = tray.as_ref() else { return };
        let view = model.tray_view();
        if icon.get_status() != view.status.as_str() {
            icon.set_status(view.status.into());
        }
        if icon.get_anything_unlocked() != view.anything_unlocked {
            icon.set_anything_unlocked(view.anything_unlocked);
        }
    }

    /// Brings the Activity rows to the model's records. The rows are built again when the
    /// records changed, which resets the list, and rewritten in place when only the ages in
    /// them moved on, so the list keeps its place. Nothing is built while another section
    /// is up and the records did not change.
    fn sync_activity(&self, model: &AppModel, wall: SystemTime) {
        let generation = model.activity_generation();
        let half_minute =
            wall.duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs() / 30);
        let (built_generation, built_half_minute) = self.activity_built.get();
        if generation != built_generation {
            let rows = model.activity_rows(wall).iter().map(activity_row).collect();
            self.activity.replace(rows, model.activity_visible().to_vec());
        } else {
            self.activity.show(model.activity_visible());
            if half_minute != built_half_minute && model.section() == Section::Activity {
                self.activity.rewrite(model.activity_rows(wall).iter().map(activity_row).collect());
            } else {
                return;
            }
        }
        self.activity_built.set((generation, half_minute));
    }

    fn show(&self, window: &AppWindow, view: &View) {
        let app = window.global::<App>();
        app.set_section(match view.section {
            Section::Vault => ui::Section::Vault,
            Section::SshKeys => ui::Section::Keys,
            Section::Activity => ui::Section::Activity,
            Section::Settings => ui::Section::Settings,
        });
        self.settings.show(&app, &view.settings);
        let (down, down_title, down_detail, down_note) = match &view.connection {
            ConnectionView::Down { title, detail, note } => {
                (true, title.as_str(), detail.as_str(), note.as_str())
            }
            ConnectionView::Connecting | ConnectionView::Up => (false, "", "", ""),
        };
        app.set_agent_down(down);
        app.set_down_title(down_title.into());
        app.set_down_detail(down_detail.into());
        app.set_down_note(down_note.into());

        app.set_agent_line(view.footer.agent.text.as_str().into());
        app.set_agent_detail(view.footer.agent.detail.as_str().into());
        app.set_agent_tone(tone(view.footer.agent.tone));
        app.set_vault_line(view.footer.vault.text.as_str().into());
        app.set_vault_detail(view.footer.vault.detail.as_str().into());
        app.set_vault_tone(tone(view.footer.vault.tone));
        let problems: Vec<ui::Problem> = view
            .footer
            .problems
            .iter()
            .map(|(subject, message)| ui::Problem {
                subject: subject.as_str().into(),
                message: message.as_str().into(),
            })
            .collect();
        sync_rows(&self.problems, problems);
        app.set_relogin(view.footer.relogin.as_deref().unwrap_or_default().into());

        let vault = &view.vault;
        app.set_screen(match vault.screen {
            VaultScreen::Connecting => ui::Screen::Connecting,
            VaultScreen::AgentDown => ui::Screen::AgentDown,
            VaultScreen::NoVault => ui::Screen::NoVault,
            VaultScreen::LoggedOut => ui::Screen::LoggedOut,
            VaultScreen::Unavailable => ui::Screen::Unavailable,
            VaultScreen::Locked => ui::Screen::Locked,
            VaultScreen::Loading => ui::Screen::Loading,
            VaultScreen::Unlocked => ui::Screen::Unlocked,
        });
        app.set_heading(vault.heading.as_str().into());
        app.set_explanation(vault.explanation.as_str().into());
        app.set_account(vault.account.as_str().into());
        app.set_server(vault.server.as_str().into());
        app.set_source(vault.source.as_str().into());
        app.set_sync_offered(vault.sync_offered);
        app.set_ask_email(vault.ask_email);
        app.set_setup_offered(vault.setup_offered);
        app.set_busy(vault.busy.is_some());
        app.set_syncing(vault.busy == Some(model::VaultAction::Sync));
        app.set_busy_text(vault.busy_text.as_str().into());
        let (notice_tone, notice) = vault.notice.clone().unwrap_or_default();
        app.set_notice(notice.into());
        app.set_notice_tone(tone(notice_tone));
        app.set_sync_words(vault.sync_words.as_str().into());
        let quick_unlock = &vault.quick_unlock;
        app.set_quick_unlock_shown(quick_unlock.shown);
        app.set_quick_unlock_on(quick_unlock.on);
        app.set_quick_unlock_can_switch(quick_unlock.can_switch);
        app.set_quick_unlock_label(quick_unlock.label.as_str().into());
        app.set_quick_unlock_tip(quick_unlock.tip.as_str().into());
        app.set_item_count(count(vault.item_count));
        app.set_vault_item_count(count(vault.vault_item_count));
        let entries: Vec<ui::VaultEntry> = vault
            .vaults
            .iter()
            .map(|entry| ui::VaultEntry {
                name: entry.name.as_str().into(),
                state: entry.state.as_str().into(),
                unlocked: entry.unlocked,
                chosen: entry.chosen,
            })
            .collect();
        // Set only when changed: a new model rebuilds the sidebar's entries.
        if !app.get_vaults().iter().eq(entries.iter().cloned()) {
            app.set_vaults(ModelRc::new(VecModel::from(entries)));
        }
        app.set_marks_vaults(vault.marks_vaults);
        app.set_search_elsewhere(vault.search_elsewhere);
        app.set_content_search_offered(vault.content_search == ContentSearchView::Offered);
        app.set_content_search_waiting(vault.content_search == ContentSearchView::Waiting);
        app.set_visible_count(count(vault.visible_count));
        // The box writes the same text through its two-way binding as the user types; a
        // write of the model's own text is not a change.
        if app.get_search_text() != vault.search.as_str() {
            app.set_search_text(vault.search.as_str().into());
        }
        app.set_selected_row(vault.selected_position.map_or(-1, count));
        app.set_empty_text(vault.empty_text.as_str().into());
        let choices: Vec<SharedString> =
            vault.folder_choices.iter().map(|choice| choice.as_str().into()).collect();
        if app.get_folder_choices().iter().ne(choices.iter().cloned()) {
            app.set_folder_choices(ModelRc::new(VecModel::from(choices)));
        }
        app.set_folder_choice(count(vault.folder_choice));

        app.set_has_detail(vault.detail.is_some());
        if let Some(detail) = &vault.detail {
            app.set_detail_id(detail.id.as_str().into());
            app.set_detail_name(detail.name.as_str().into());
            app.set_detail_kind(kind(detail.kind));
            app.set_detail_kind_words(detail.kind_words.as_str().into());
            app.set_detail_subtitle(detail.subtitle.as_str().into());
            app.set_detail_attachments(detail.attachments.as_str().into());
            let offer = detail.type_offer.as_ref();
            app.set_type_title(offer.map_or("", |offer| &offer.title).into());
            app.set_type_login(offer.is_some_and(|offer| offer.login));
            sync_rows(&self.fields, detail.fields.iter().map(field_row).collect());
        } else {
            app.set_type_title(SharedString::new());
            sync_rows(&self.fields, Vec::new());
        }
        let addresses = vault.detail.as_ref().map_or(&[][..], |detail| &detail.addresses);
        let addresses: Vec<SharedString> = addresses.iter().map(Into::into).collect();
        if app.get_addresses().iter().ne(addresses.iter().cloned()) {
            app.set_addresses(ModelRc::new(VecModel::from(addresses)));
        }
        let writes = &vault.writes;
        app.set_writes_offered(writes.offered);
        app.set_can_create(writes.can_create);
        let [note, card, identity] = writes.can_create_kinds;
        app.set_can_create_note(note);
        app.set_can_create_card(card);
        app.set_can_create_identity(identity);
        app.set_can_edit(writes.can_edit);
        app.set_can_trash(writes.can_trash);
        let targets: Vec<SharedString> =
            writes.move_targets.iter().map(|target| target.as_str().into()).collect();
        if app.get_move_targets().iter().ne(targets.iter().cloned()) {
            app.set_move_targets(ModelRc::new(VecModel::from(targets)));
        }
        app.set_trash_deletes_for_good(writes.deletes_for_good);
        app.set_can_restore(writes.can_restore);
        app.set_delete_offered(writes.delete_offered);
        app.set_can_delete(writes.can_delete);
        app.set_trash_shown(vault.trash_shown);
        app.set_trash_offered(vault.trash_offered);
        app.set_write_blocked(writes.blocked.as_str().into());
        app.set_write_waiting(writes.waiting);
        app.set_write_wait_text(writes.wait_text.as_str().into());
        self.folders.show(&app, &vault.folders);
        self.history.show(&app, &vault.history);
        self.merge.show(&app, &vault.merge);
        app.set_trash_empty_offered(writes.empty_trash_offered);
        app.set_can_empty_trash(writes.can_empty_trash);
        app.set_trash_emptying(writes.emptying);
        let form = vault.editor.as_ref().map(FormShellView::from);
        show_form_shell(&app, form.or_else(|| vault.item_editor.as_ref().map(FormShellView::from)));
        self.login_form.show(&app, vault.editor.as_ref());
        self.item_form.show(&app, vault.item_editor.as_ref());
        let login_fields = vault.editor.as_ref().map(|form| form.custom.as_slice());
        let item_fields = vault.item_editor.as_ref().map(|form| form.custom.as_slice());
        self.custom_fields.show(login_fields.or(item_fields).unwrap_or_default());
        let login_places = vault.editor.as_ref().map(|form| (&form.places, form.waiting));
        let item_places = vault.item_editor.as_ref().map(|form| (&form.places, form.waiting));
        let places = login_places.or(item_places).map_or_else(Vec::new, |(places, waiting)| {
            places.iter().map(|place| place_row(place, !waiting)).collect()
        });
        sync_rows(&self.places, places);
        app.set_form_open(vault.editor.is_some() || vault.item_editor.is_some());

        let keys = &view.keys;
        sync_rows(&self.keys, keys.rows.iter().map(key_row).collect());
        let (keys_tone, keys_notice) = keys.notice.clone().unwrap_or_default();
        app.set_keys_notice(keys_notice.into());
        app.set_keys_notice_tone(tone(keys_tone));
        app.set_any_key_unlocked(keys.any_unlocked);
        app.set_any_key_unlocking(keys.any_unlocking);
        app.set_any_key_can_unlock(keys.any_can_unlock);
        // The new key's policy shows in the same controls, on no key's card.
        let editor = match (&keys.editor, &keys.creator) {
            (Some((index, view)), _) => Some((count(*index), view)),
            (None, Some(creator)) => Some((-1, &creator.policy)),
            (None, None) => None,
        };
        self.editor.show(&app, editor);
        app.set_newkey_offered(keys.create_offered);
        app.set_newkey_can_open(keys.can_create);
        app.set_newkey_blocked(keys.create_blocked.as_str().into());
        self.new_key.show(&app, keys.creator.as_ref());

        let activity = &view.activity;
        app.set_activity_screen(match activity.screen {
            ActivityScreen::Loading => ui::ActivityScreen::Loading,
            ActivityScreen::Failed => ui::ActivityScreen::Failed,
            ActivityScreen::Empty => ui::ActivityScreen::Empty,
            ActivityScreen::List => ui::ActivityScreen::List,
        });
        app.set_activity_problem(activity.problem.as_str().into());
        app.set_activity_total(count(activity.total));
        app.set_activity_refused(count(activity.refused));
        app.set_activity_visible(count(activity.visible));
        app.set_activity_older(activity.older_exist);
        app.set_activity_selected(activity.selected_position.map_or(-1, count));
        app.set_activity_refused_only(activity.filter == ActivityFilter::Refused);
        app.set_activity_empty_text(activity.empty_text.as_str().into());
        app.set_activity_detail_open(activity.detail.is_some());
        if let Some(detail) = &activity.detail {
            app.set_activity_detail_title(detail.title.as_str().into());
            app.set_activity_detail_tone(tone(detail.tone));
            app.set_activity_detail_kind(activity_kind(detail.kind));
            sync_rows(
                &self.activity_facts,
                detail
                    .facts
                    .iter()
                    .map(|fact| ui::ActivityFact {
                        label: fact.label.as_str().into(),
                        value: fact.value.as_str().into(),
                        note: fact.note.as_str().into(),
                        mono: fact.mono,
                    })
                    .collect(),
            );
        } else {
            sync_rows(&self.activity_facts, Vec::new());
        }

        app.set_toast(view.toast.1.as_str().into());
        app.set_toast_tone(tone(view.toast.0));
    }
}

/// Brings `model` to `rows`, touching only the rows that changed, so the window redraws
/// only those and a list that did not change costs nothing.
fn sync_rows<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    if model.row_count() != rows.len() {
        model.set_vec(rows);
        return;
    }
    for (index, row) in rows.into_iter().enumerate() {
        if model.row_data(index).as_ref() != Some(&row) {
            model.set_row_data(index, row);
        }
    }
}

fn count(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

const fn tone(tone: Tone) -> ui::Tone {
    match tone {
        Tone::Neutral => ui::Tone::Neutral,
        Tone::Good => ui::Tone::Good,
        Tone::Caution => ui::Tone::Caution,
        Tone::Danger => ui::Tone::Danger,
    }
}

const fn activity_kind(kind: ActivityKind) -> ui::ActivityKind {
    match kind {
        ActivityKind::Sign => ui::ActivityKind::Sign,
        ActivityKind::Reveal => ui::ActivityKind::Reveal,
        ActivityKind::Lock => ui::ActivityKind::Lock,
        ActivityKind::Account => ui::ActivityKind::Account,
        ActivityKind::Caution => ui::ActivityKind::Caution,
    }
}

const fn kind(kind: VaultItemType) -> ui::Kind {
    match kind {
        VaultItemType::Login => ui::Kind::Login,
        VaultItemType::SecureNote => ui::Kind::Note,
        VaultItemType::Card => ui::Kind::Card,
        VaultItemType::Identity => ui::Kind::Identity,
        VaultItemType::SshKey => ui::Kind::SshKey,
        VaultItemType::BankAccount => ui::Kind::Bank,
        VaultItemType::DriversLicense => ui::Kind::Licence,
        VaultItemType::Passport => ui::Kind::Passport,
        VaultItemType::Other => ui::Kind::Other,
    }
}

/// The row of a record, built by [`AppModel::activity_rows`].
fn activity_row(row: &ActivityRowView) -> ui::ActivityRow {
    ui::ActivityRow {
        title: row.title.as_str().into(),
        outcome: row.outcome.as_str().into(),
        how: row.how.as_str().into(),
        context: row.context.as_str().into(),
        when: row.when.as_str().into(),
        tone: tone(row.tone),
        kind: activity_kind(row.kind),
    }
}

/// The row of `item`, of the vault called `vault` (empty beside one vault).
fn item_row(vault: &str, item: &chaveiro_proto::VaultItem) -> ui::ItemRow {
    ui::ItemRow {
        vault: vault.into(),
        name: model::display_name(item).into(),
        subtitle: item.subtitle.as_deref().unwrap_or_default().into(),
        kind: kind(item.item_type),
        favorite: item.favorite,
        protected: item.reprompt,
    }
}

fn field_row(field: &view::FieldView) -> ui::FieldRow {
    ui::FieldRow {
        name: field.name.as_str().into(),
        label: field.label.as_str().into(),
        value: SharedString::from(field.value.as_str()),
        look: match field.look {
            FieldLook::Text => ui::Look::Text,
            FieldLook::Code => ui::Look::Code,
            FieldLook::Totp => ui::Look::Totp,
            FieldLook::Notes => ui::Look::Notes,
        },
        secret: field.secret,
        shown: field.shown,
        can_reveal: field.can_reveal,
        can_copy: field.can_copy,
        waiting: field.waiting,
        note: field.note.as_str().into(),
        note_tone: tone(field.note_tone),
        countdown: field.countdown.map_or(-1, |seconds| i32::try_from(seconds).unwrap_or(i32::MAX)),
        shortcut: field.shortcut.as_str().into(),
    }
}

fn key_row(key: &view::KeyView) -> ui::KeyRow {
    ui::KeyRow {
        name: key.name.as_str().into(),
        origin: key.origin.as_str().into(),
        fingerprint: key.fingerprint.as_str().into(),
        unlocked: key.unlocked,
        unlocking: key.unlocking,
        can_unlock: key.can_unlock,
        state: key.state.as_str().into(),
        policy: key.policy.as_str().into(),
        origins: key.origins.as_str().into(),
        editable: key.editable,
        edit_blocked: key.edit_blocked.as_str().into(),
        certificate: key.certificate.as_str().into(),
        certificate_tone: tone(key.certificate_tone),
    }
}

fn choice(choice: &ChoiceView) -> ui::Choice {
    ui::Choice {
        label: choice.label.as_str().into(),
        explanation: choice.explanation.as_str().into(),
        selected: choice.selected,
        enabled: choice.enabled,
    }
}

/// The lists the policy editor shows.
#[derive(Default)]
struct EditorRows {
    gates: Rc<VecModel<ui::Choice>>,
    retain: Rc<VecModel<ui::Choice>>,
    max_retain: Rc<VecModel<ui::Choice>>,
    sign_session: Rc<VecModel<ui::Choice>>,
    relock: Rc<VecModel<ui::Choice>>,
    origins: Rc<VecModel<SharedString>>,
    summary: Rc<VecModel<ui::ChangeLine>>,
}

impl EditorRows {
    fn attach(&self, app: &App<'_>) {
        let rows = |model: &Rc<VecModel<ui::Choice>>| {
            ModelRc::from(Rc::clone(model) as Rc<dyn Model<Data = ui::Choice>>)
        };
        app.set_editor_gates(rows(&self.gates));
        app.set_editor_retain(rows(&self.retain));
        app.set_editor_max_retain(rows(&self.max_retain));
        app.set_editor_sign_session(rows(&self.sign_session));
        app.set_editor_relock(rows(&self.relock));
        app.set_editor_origins(ModelRc::from(
            Rc::clone(&self.origins) as Rc<dyn Model<Data = SharedString>>
        ));
        app.set_editor_summary(ModelRc::from(
            Rc::clone(&self.summary) as Rc<dyn Model<Data = ui::ChangeLine>>
        ));
    }

    /// Shows `editor`, open on the key at its index (-1 for the new key's policy), or no
    /// editor.
    fn show(&self, app: &App<'_>, editor: Option<(i32, &PolicyEditorView)>) {
        let Some((index, view)) = editor else {
            app.set_editor_key(-1);
            // The cards read these: a closed editor waits for nothing.
            app.set_editor_waiting(false);
            app.set_editor_can_save(false);
            return;
        };
        app.set_editor_key(index);
        let choices = |choices: &[ChoiceView]| choices.iter().map(choice).collect();
        sync_rows(&self.gates, choices(&view.gates));
        app.set_editor_gate_note(
            view.gates
                .iter()
                .find(|gate| gate.selected)
                .map(|gate| gate.explanation.as_str())
                .unwrap_or_default()
                .into(),
        );
        sync_rows(&self.retain, choices(&view.retain));
        sync_rows(&self.max_retain, choices(&view.max_retain));
        sync_rows(&self.sign_session, choices(&view.sign_session));
        sync_rows(&self.relock, choices(&view.relock));
        sync_rows(
            &self.origins,
            view.origins.iter().map(|origin| origin.as_str().into()).collect(),
        );
        sync_rows(
            &self.summary,
            view.summary
                .iter()
                .map(|line| ui::ChangeLine {
                    text: line.text.as_str().into(),
                    loosens: line.loosens,
                })
                .collect(),
        );
        // Typed text is written back only when it differs, so the caret stays put.
        if app.get_editor_retain_text() != view.retain_text.as_str() {
            app.set_editor_retain_text(view.retain_text.as_str().into());
        }
        if app.get_editor_max_retain_text() != view.max_retain_text.as_str() {
            app.set_editor_max_retain_text(view.max_retain_text.as_str().into());
        }
        if app.get_editor_origin_text() != view.origin_text.as_str() {
            app.set_editor_origin_text(view.origin_text.as_str().into());
        }
        app.set_editor_origin_problem(view.origin_problem.as_str().into());
        app.set_editor_gui_only(choice(&view.gui_only));
        app.set_editor_burst(choice(&view.burst));
        app.set_editor_loosens(view.loosens);
        app.set_editor_problems(view.problems.as_str().into());
        app.set_editor_ceiling(view.ceiling.as_str().into());
        // Each setting that has a control of its own in the editor. The others (the gate,
        // the origins, the dialog) are always on screen: every key kind takes them.
        app.set_editor_retain_shown(view.offers(PolicySetting::Retain));
        app.set_editor_max_retain_shown(view.offers(PolicySetting::MaxRetain));
        app.set_editor_relock_shown(view.offers(PolicySetting::RelockOn));
        app.set_editor_sign_session_shown(view.offers(PolicySetting::SignSession));
        app.set_editor_device_note(view.device_note.as_str().into());
        app.set_editor_can_save(view.can_save);
        app.set_editor_waiting(view.waiting);
        app.set_editor_failure(view.failure.as_str().into());
    }
}

/// What the login form and the item form show in the same window properties.
struct FormShellView<'a> {
    title: &'a str,
    editing: bool,
    name: &'a str,
    favorite: bool,
    folder: &'a str,
    folder_shown: bool,
    folder_placeholder: &'a str,
    problems: &'a str,
    summary: &'a str,
    can_save: bool,
    waiting: bool,
    outcome: &'a Option<(Tone, String)>,
}

/// Both forms' views name these alike.
macro_rules! form_shell_view_from {
    ($($view:ty),+) => {$(
        impl<'a> From<&'a $view> for FormShellView<'a> {
            fn from(form: &'a $view) -> Self {
                Self {
                    title: &form.title,
                    editing: form.editing,
                    name: &form.name,
                    favorite: form.favorite,
                    folder: &form.folder,
                    folder_shown: form.folder_shown,
                    folder_placeholder: &form.folder_placeholder,
                    problems: &form.problems,
                    summary: &form.summary,
                    can_save: form.can_save,
                    waiting: form.waiting,
                    outcome: &form.outcome,
                }
            }
        }
    )+};
}
form_shell_view_from!(LoginEditorView, ItemEditorView);

/// Writes `shown` back into a typed input only when the model holds something else, so the
/// caret stays put.
fn write_back(shown: SharedString, wanted: &str, set: &dyn Fn(SharedString)) {
    if shown != wanted {
        set(wanted.into());
    }
}

fn place_row(place: &PlaceChoice, enabled: bool) -> ui::Choice {
    ui::Choice {
        label: place.label.as_str().into(),
        explanation: SharedString::new(),
        selected: place.chosen,
        enabled,
    }
}

/// Shows what the open form shares with the other one. With none open, no typed name or
/// folder stays in the window's properties, and no form waits.
fn show_form_shell(app: &App<'_>, form: Option<FormShellView<'_>>) {
    let Some(form) = form else {
        app.set_form_name(SharedString::new());
        app.set_form_folder(SharedString::new());
        app.set_form_waiting(false);
        return;
    };
    app.set_form_title(form.title.into());
    app.set_form_editing(form.editing);
    write_back(app.get_form_name(), form.name, &|text| app.set_form_name(text));
    write_back(app.get_form_folder(), form.folder, &|text| app.set_form_folder(text));
    app.set_form_folder_shown(form.folder_shown);
    app.set_form_folder_placeholder(form.folder_placeholder.into());
    app.set_form_favorite(form.favorite);
    app.set_form_problems(form.problems.into());
    app.set_form_summary(form.summary.into());
    app.set_form_can_save(form.can_save);
    app.set_form_waiting(form.waiting);
    let (outcome_tone, outcome) = form.outcome.clone().unwrap_or_default();
    app.set_form_outcome(outcome.into());
    app.set_form_outcome_tone(tone(outcome_tone));
}

/// The lists of the login form.
#[derive(Default)]
struct LoginFormRows {
    uris: Rc<VecModel<SharedString>>,
    classes: Rc<VecModel<ui::Choice>>,
    /// The form was on screen at the last refresh: its properties are to be emptied once
    /// it closes.
    shown: Cell<bool>,
}

/// The list of the item form.
#[derive(Default)]
struct ItemFormRows {
    fields: Rc<VecModel<ui::ItemField>>,
    /// The labels of each field's choices, by row, kept from one frame to the next as the
    /// login form keeps its segments, so a combo box keeps the keyboard.
    choices: RefCell<Vec<Rc<VecModel<SharedString>>>>,
    /// The form was on screen at the last refresh.
    shown: Cell<bool>,
}

impl ItemFormRows {
    fn attach(&self, app: &App<'_>) {
        app.set_item_fields(ModelRc::from(
            Rc::clone(&self.fields) as Rc<dyn Model<Data = ui::ItemField>>
        ));
    }

    /// Shows `form`'s own part, or none: a closed form leaves no typed value in the
    /// window's properties. [`show_form_shell`] shows the rest.
    fn show(&self, app: &App<'_>, form: Option<&ItemEditorView>) {
        let Some(form) = form else {
            if self.shown.replace(false) {
                app.set_item_form_open(false);
                sync_rows(&self.fields, Vec::new());
            }
            return;
        };
        self.shown.set(true);
        app.set_item_form_open(true);
        app.set_item_form_kind(kind(match form.kind {
            ItemKind::Note => VaultItemType::SecureNote,
            ItemKind::Card => VaultItemType::Card,
            ItemKind::Identity => VaultItemType::Identity,
            ItemKind::SshKey => VaultItemType::SshKey,
        }));
        app.set_form_favorite_shown(form.favorite_shown);
        app.set_form_custom_shown(form.custom_shown);
        let rows = {
            let mut lists = self.choices.borrow_mut();
            lists.resize_with(form.fields.len(), Default::default);
            form.fields
                .iter()
                .zip(lists.iter())
                .map(|(field, choices)| {
                    sync_rows(
                        choices,
                        field.choices.iter().map(|label| label.as_str().into()).collect(),
                    );
                    ui::ItemField {
                        key: field.key.as_str().into(),
                        group: field.group.as_str().into(),
                        label: field.label.as_str().into(),
                        title: field.label.to_uppercase().into(),
                        value: field.value.as_str().into(),
                        placeholder: field.placeholder.as_str().into(),
                        secret: field.secret,
                        multiline: field.multiline,
                        choices: ModelRc::from(
                            Rc::clone(choices) as Rc<dyn Model<Data = SharedString>>
                        ),
                        choice: count(field.choice),
                        can_clear: field.can_clear,
                        hint: field.hint.as_str().into(),
                    }
                })
                .collect()
        };
        sync_rows(&self.fields, rows);
    }
}

type ChoiceRows = Rc<VecModel<ui::Choice>>;

/// The custom fields of the open form, the login form's or the item form's: one list,
/// since one form is open at a time.
#[derive(Default)]
struct CustomFieldRows {
    rows: Rc<VecModel<ui::CustomRow>>,
    /// The kinds and the checkbox states of each field, by row. The same lists stay from
    /// one frame to the next, changed in place, so a row whose choice changed keeps its
    /// segments, and the one with the keyboard keeps it.
    choices: RefCell<Vec<(ChoiceRows, ChoiceRows)>>,
}

impl CustomFieldRows {
    fn attach(&self, app: &App<'_>) {
        app.set_form_custom(ModelRc::from(
            Rc::clone(&self.rows) as Rc<dyn Model<Data = ui::CustomRow>>
        ));
    }

    /// Shows `fields`; none once the form closes, so no typed value stays behind.
    fn show(&self, fields: &[CustomFieldView]) {
        let rows = {
            let mut lists = self.choices.borrow_mut();
            lists.resize_with(fields.len(), Default::default);
            fields
                .iter()
                .zip(lists.iter())
                .map(|(field, (kinds, states))| {
                    sync_rows(kinds, field.kinds.iter().map(choice).collect());
                    sync_rows(states, field.states.iter().map(choice).collect());
                    ui::CustomRow {
                        name: field.name.as_str().into(),
                        value: field.value.as_str().into(),
                        placeholder: field.placeholder.as_str().into(),
                        existing: field.existing,
                        hidden: field.hidden,
                        kind_label: field.kind_label.as_str().into(),
                        kinds: ModelRc::from(
                            Rc::clone(kinds) as Rc<dyn Model<Data = ui::Choice>>
                        ),
                        checkbox: field.checkbox,
                        states: ModelRc::from(
                            Rc::clone(states) as Rc<dyn Model<Data = ui::Choice>>
                        ),
                        read_only: field.read_only,
                        movable: field.movable,
                        can_move_up: field.can_move_up,
                        can_move_down: field.can_move_down,
                        moved: i32::try_from(field.moved).unwrap_or(i32::MAX),
                        moved_down: field.moved_down,
                    }
                })
                .collect()
        };
        sync_rows(&self.rows, rows);
    }
}

/// The lists of the folders panel, kept from one frame to the next so that the list keeps
/// its scroll and the combo box its choice.
#[derive(Default)]
struct FolderRows {
    rows: Rc<VecModel<ui::FolderRow>>,
    targets: Rc<VecModel<SharedString>>,
}

impl FolderRows {
    fn attach(&self, app: &App<'_>) {
        app.set_folder_rows(ModelRc::from(
            Rc::clone(&self.rows) as Rc<dyn Model<Data = ui::FolderRow>>
        ));
        app.set_folder_targets(ModelRc::from(
            Rc::clone(&self.targets) as Rc<dyn Model<Data = SharedString>>
        ));
    }

    fn show(&self, app: &App<'_>, view: &FoldersView) {
        app.set_folders_offered(view.offered);
        app.set_folders_open(view.open);
        app.set_folders_loading(view.loading);
        app.set_folders_problem(view.problem.as_str().into());
        app.set_folders_empty_text(view.empty_text.as_str().into());
        sync_rows(
            &self.rows,
            view.rows
                .iter()
                .map(|row| ui::FolderRow {
                    name: row.name.as_str().into(),
                    path: row.path.as_str().into(),
                    depth: count(row.depth),
                    items: row.items.as_str().into(),
                    trashed: row.trashed,
                })
                .collect(),
        );
        app.set_folder_selected(view.selected.map_or(-1, count));
        app.set_folder_selected_name(view.selected_name.as_str().into());
        app.set_folder_selected_trashed(view.selected_trashed);
        // The box writes the same text through its two-way binding as the user types; a write
        // of the model's own text is not a change.
        if app.get_folder_rename_text() != view.rename_text.as_str() {
            app.set_folder_rename_text(view.rename_text.as_str().into());
        }
        app.set_folder_rename_problem(view.rename_problem.as_str().into());
        app.set_folder_account(view.account);
        if app.get_folder_new_name_text() != view.new_name.as_str() {
            app.set_folder_new_name_text(view.new_name.as_str().into());
        }
        app.set_folder_new_name_problem(view.new_name_problem.as_str().into());
        app.set_folder_can_create(view.can_create);
        app.set_folder_can_rename(view.can_rename);
        sync_rows(
            &self.targets,
            view.targets.iter().map(|target| target.as_str().into()).collect(),
        );
        app.set_folder_target(count(view.target));
        app.set_folder_can_move(view.can_move);
        app.set_folder_move_note(view.move_note.as_str().into());
        app.set_folder_can_remove(view.can_remove);
        app.set_folder_remove_note(view.remove_note.as_str().into());
        app.set_folder_can_restore(view.can_restore);
        app.set_folder_restore_note(view.restore_note.as_str().into());
    }
}

/// The list of the history panel, kept from one frame to the next so that it keeps its
/// scroll.
#[derive(Default)]
struct HistoryRows {
    rows: Rc<VecModel<ui::HistoryRow>>,
}

impl HistoryRows {
    fn attach(&self, app: &App<'_>) {
        app.set_history_rows(ModelRc::from(
            Rc::clone(&self.rows) as Rc<dyn Model<Data = ui::HistoryRow>>
        ));
    }

    fn show(&self, app: &App<'_>, view: &HistoryView) {
        app.set_history_offered(view.offered);
        app.set_history_open(view.open);
        app.set_history_item_name(view.item_name.as_str().into());
        app.set_history_loading(view.loading);
        app.set_history_problem(view.problem.as_str().into());
        app.set_history_empty_text(view.empty_text.as_str().into());
        sync_rows(
            &self.rows,
            view.rows
                .iter()
                .map(|row| ui::HistoryRow {
                    label: row.label.as_str().into(),
                    saved: row.saved.as_str().into(),
                    differs: row.differs.as_str().into(),
                })
                .collect(),
        );
        app.set_history_selected(view.selected.map_or(-1, count));
        app.set_history_restore_offered(view.restore_offered);
        app.set_history_can_restore(view.can_restore);
        app.set_history_restore_note(view.restore_note.as_str().into());
        app.set_history_server(view.server);
        app.set_history_can_copy(view.can_copy);
    }
}

/// The picker and the comparison of the merge panel, kept from one frame to the next so that
/// the picker keeps its scroll.
#[derive(Default)]
struct MergeRows {
    candidates: Rc<VecModel<ui::MergeCandidate>>,
    rows: Rc<VecModel<ui::MergeRow>>,
}

impl MergeRows {
    fn attach(&self, app: &App<'_>) {
        app.set_merge_candidates(ModelRc::from(
            Rc::clone(&self.candidates) as Rc<dyn Model<Data = ui::MergeCandidate>>
        ));
        app.set_merge_rows(ModelRc::from(
            Rc::clone(&self.rows) as Rc<dyn Model<Data = ui::MergeRow>>
        ));
    }

    fn show(&self, app: &App<'_>, view: &MergeView) {
        app.set_merge_offered(view.offered);
        app.set_merge_open(view.open);
        app.set_merge_comparing(view.comparing);
        app.set_merge_item_name(view.item_name.as_str().into());
        app.set_merge_to(view.to.as_str().into());
        app.set_merge_loading(view.loading);
        app.set_merge_problem(view.problem.as_str().into());
        app.set_merge_problem_tone(tone(view.problem_tone));
        app.set_merge_empty_text(view.empty_text.as_str().into());
        sync_rows(
            &self.candidates,
            view.candidates
                .iter()
                .map(|candidate| ui::MergeCandidate {
                    name: candidate.name.as_str().into(),
                    subtitle: candidate.subtitle.as_str().into(),
                })
                .collect(),
        );
        app.set_merge_selected(view.selected.map_or(-1, count));
        app.set_merge_can_compare(view.can_compare);
        app.set_merge_target_name(view.target_name.as_str().into());
        sync_rows(
            &self.rows,
            view.rows
                .iter()
                .map(|row| ui::MergeRow {
                    field: row.field.as_str().into(),
                    state: row.state.as_str().into(),
                    outcome: row.outcome.as_str().into(),
                    conflict: row.conflict,
                    pick: row.pick,
                })
                .collect(),
        );
        app.set_merge_note(view.merge_note.as_str().into());
        app.set_merge_can_merge(view.can_merge);
    }
}

/// The lists of the Settings page.
#[derive(Default)]
struct SettingsRows {
    rows: Rc<VecModel<ui::SettingRow>>,
    changes: Rc<VecModel<ui::ChangeLine>>,
    /// The labels of each row's choices, by row, kept from one frame to the next so that
    /// the choice with the keyboard keeps it.
    choices: RefCell<Vec<Rc<VecModel<SharedString>>>>,
    /// The [`SettingsView::generation`] the rows were built from.
    built: Cell<Option<u64>>,
}

impl SettingsRows {
    fn attach(&self, app: &App<'_>) {
        app.set_settings_rows(ModelRc::from(
            Rc::clone(&self.rows) as Rc<dyn Model<Data = ui::SettingRow>>
        ));
        app.set_settings_changes(ModelRc::from(
            Rc::clone(&self.changes) as Rc<dyn Model<Data = ui::ChangeLine>>
        ));
    }

    fn show(&self, app: &App<'_>, view: &SettingsView) {
        app.set_settings_screen(match view.screen {
            SettingsScreen::Loading => ui::SettingsScreen::Loading,
            SettingsScreen::Problem => ui::SettingsScreen::Problem,
            SettingsScreen::Ready => ui::SettingsScreen::Ready,
        });
        app.set_settings_problem(view.problem.as_str().into());
        let rows: Vec<ui::SettingRow> = {
            let mut lists = self.choices.borrow_mut();
            lists.resize_with(view.rows.len(), Default::default);
            view.rows.iter().zip(lists.iter()).map(|(row, list)| setting_row(row, list)).collect()
        };
        // Values put back rather than typed: a text field the user typed in no longer
        // follows its binding, so the rows are built again.
        if self.built.replace(Some(view.generation)) == Some(view.generation) {
            sync_rows(&self.rows, rows);
        } else {
            self.rows.set_vec(rows);
        }
        sync_rows(
            &self.changes,
            view.changes
                .iter()
                .map(|(text, loosens)| ui::ChangeLine {
                    text: text.as_str().into(),
                    loosens: *loosens,
                })
                .collect(),
        );
        app.set_settings_loosens(view.changes.iter().any(|(_, loosens)| *loosens));
        app.set_settings_notice(view.notice.1.as_str().into());
        app.set_settings_notice_tone(tone(view.notice.0));
        app.set_settings_saving(view.saving);
        app.set_settings_can_save(view.can_save);
    }
}

/// The row that shows `row`, with its choices in `choices`.
fn setting_row(row: &SettingRowView, choices: &Rc<VecModel<SharedString>>) -> ui::SettingRow {
    sync_rows(choices, row.choices.iter().map(|choice| choice.as_str().into()).collect());
    ui::SettingRow {
        kind: match row.kind {
            SettingRowKind::Heading => ui::SettingKind::Heading,
            SettingRowKind::Fact => ui::SettingKind::Fact,
            SettingRowKind::Text => ui::SettingKind::Text,
            SettingRowKind::Toggle => ui::SettingKind::Toggle,
            SettingRowKind::Choice => ui::SettingKind::Choice,
        },
        label: row.label.as_str().into(),
        note: row.note.as_str().into(),
        value: row.value.as_str().into(),
        on: row.on,
        choices: Rc::clone(choices).into(),
        chosen: count(row.chosen),
        changed: row.changed,
        loosens: row.loosens,
        caution: row.caution,
    }
}

/// The list of the new key's form.
#[derive(Default)]
struct NewKeyRows {
    sources: Rc<VecModel<ui::Choice>>,
}

impl NewKeyRows {
    fn attach(&self, app: &App<'_>) {
        app.set_newkey_sources(ModelRc::from(
            Rc::clone(&self.sources) as Rc<dyn Model<Data = ui::Choice>>
        ));
    }

    /// Shows `form`, or none. The passphrase property is emptied as soon as the model
    /// lets go of it: once sent, and when the form closes.
    fn show(&self, app: &App<'_>, form: Option<&KeyCreatorView>) {
        let Some(form) = form else {
            if app.get_newkey_open() {
                app.set_newkey_open(false);
                app.set_newkey_passphrase(SharedString::new());
                app.set_newkey_name(SharedString::new());
                app.set_newkey_path(SharedString::new());
                app.set_newkey_folder(SharedString::new());
                app.set_newkey_created(false);
            }
            app.set_newkey_waiting(false);
            return;
        };
        app.set_newkey_open(true);
        sync_rows(&self.sources, form.sources.iter().map(choice).collect());
        app.set_newkey_import(form.import);
        // Typed text is written back only when it differs, so the caret stays put.
        if app.get_newkey_name() != form.name.as_str() {
            app.set_newkey_name(form.name.as_str().into());
        }
        if app.get_newkey_path() != form.path.as_str() {
            app.set_newkey_path(form.path.as_str().into());
        }
        if app.get_newkey_passphrase() != form.passphrase.as_str() {
            app.set_newkey_passphrase(form.passphrase.as_str().into());
        }
        if app.get_newkey_folder() != form.folder.as_str() {
            app.set_newkey_folder(form.folder.as_str().into());
        }
        app.set_newkey_folder_shown(form.folder_shown);
        app.set_newkey_folder_placeholder(form.folder_placeholder.as_str().into());
        app.set_newkey_name_placeholder(form.name_placeholder.as_str().into());
        app.set_newkey_path_placeholder(form.path_placeholder.as_str().into());
        app.set_newkey_problems(form.problems.as_str().into());
        app.set_newkey_summary(form.summary.as_str().into());
        app.set_newkey_can_save(form.can_save);
        app.set_newkey_waiting(form.waiting);
        let (outcome_tone, outcome) = form.outcome.clone().unwrap_or_default();
        app.set_newkey_outcome(outcome.into());
        app.set_newkey_outcome_tone(tone(outcome_tone));
        app.set_newkey_created(form.created.is_some());
        if let Some(created) = &form.created {
            app.set_newkey_created_title(created.title.as_str().into());
            app.set_newkey_authorized_key(created.authorized_key.as_str().into());
            app.set_newkey_fingerprint(created.fingerprint.as_str().into());
            app.set_newkey_served(created.served.as_str().into());
            app.set_newkey_served_tone(tone(created.served_tone));
        }
    }
}

impl LoginFormRows {
    fn attach(&self, app: &App<'_>) {
        app.set_form_uris(ModelRc::from(
            Rc::clone(&self.uris) as Rc<dyn Model<Data = SharedString>>
        ));
        app.set_generator_classes(ModelRc::from(
            Rc::clone(&self.classes) as Rc<dyn Model<Data = ui::Choice>>
        ));
    }

    /// Shows `form`'s own part, or none: a closed form leaves no typed secret in the
    /// window's properties. [`show_form_shell`] shows the rest.
    fn show(&self, app: &App<'_>, form: Option<&LoginEditorView>) {
        let Some(form) = form else {
            if self.shown.replace(false) {
                app.set_form_password(SharedString::new());
                app.set_form_totp(SharedString::new());
                app.set_form_notes(SharedString::new());
                app.set_form_username(SharedString::new());
                sync_rows(&self.uris, Vec::new());
            }
            return;
        };
        self.shown.set(true);
        let [password, totp, notes] = &form.secrets;
        write_back(app.get_form_username(), &form.username, &|text| app.set_form_username(text));
        write_back(app.get_form_password(), password, &|text| app.set_form_password(text));
        write_back(app.get_form_totp(), totp, &|text| app.set_form_totp(text));
        write_back(app.get_form_notes(), notes, &|text| app.set_form_notes(text));
        sync_rows(&self.uris, form.uris.iter().map(|uri| uri.as_str().into()).collect());
        sync_rows(&self.classes, form.generator_classes.iter().map(choice).collect());
        let [password, totp, notes] = &form.secret_placeholders;
        app.set_form_password_placeholder(password.as_str().into());
        app.set_form_totp_placeholder(totp.as_str().into());
        app.set_form_notes_placeholder(notes.as_str().into());
        let [password, totp, notes] = form.can_clear;
        app.set_form_can_clear_password(password);
        app.set_form_can_clear_totp(totp);
        app.set_form_can_clear_notes(notes);
        app.set_form_password_shown(form.password_shown);
        app.set_generator_open(form.generator_open);
        app.set_generator_length(i32::try_from(form.generator_length).unwrap_or(i32::MAX));
        app.set_generating(form.generating);
        app.set_generator_problem(form.generator_problem.as_str().into());
    }
}
