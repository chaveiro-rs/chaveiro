// SPDX-License-Identifier: GPL-3.0-or-later

//! Renders the dialog for every example request, at its natural size, with no display.
//!
//! Each request is read and shown as `chaveiro-prompt --request` shows it, then drawn
//! once. A request fails on a panic, on anything Slint logs (binding loops among it), and
//! on a blank frame.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use chaveiro_i18n::Language;
use chaveiro_platform::hello::HelloError;
use chaveiro_prompt::deadline;
use chaveiro_prompt_proto::Decision;

use super::banner_window::fake::FakeDesktop;
use super::headless_display::HeadlessDisplay;
use super::hello_fake::FakeHello;
use super::*;

#[path = "banner_tests.rs"]
mod banner_tests;

/// A window with its Slint text in the language the test thread speaks. Slint picks a
/// language of its own from the system when a window is created, so a test that does not say
/// would read the language of the machine it runs on.
fn new_window() -> Result<PromptWindow, slint::PlatformError> {
    let window = PromptWindow::new()?;
    chaveiro_prompt::select_slint_language();
    Ok(window)
}

fn request_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("requests");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| {
            panic!("(requests): expected {} | received: {error}", root.display())
        })
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .collect();
    files.sort();
    files
}

/// A logical length as whole pixels, at the headless display's scale of 1.
fn whole_pixels(length: f32) -> u32 {
    // Lengths here are a few hundred pixels: the cast cannot truncate.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "small length")]
    let pixels = length.ceil().max(0.0) as u32;
    pixels
}

/// The work area of a 1366 x 768 screen at 125 % scale with a 48 px taskbar, in logical
/// pixels: a small laptop screen as it is commonly set up.
const SMALL_SCREEN_WORK_AREA: f32 = 566.0;

/// The example whose list is long enough to scroll on that screen.
const LONG_LIST_REQUEST: &str = "reload-many-keys.json";

/// Opens the dialog on `file`, no taller than `height_limit`, and draws it once; returns
/// what went wrong. An unlock that offers Windows Hello is drawn twice: opened active, on
/// the waiting line, and opened inactive, on the password field and its button.
fn render_request(
    display: &HeadlessDisplay,
    file: &Path,
    name: &str,
    height_limit: f32,
) -> Vec<String> {
    let place = format!("(request {name}, limit {height_limit} px)");
    let request = match read_request(Some(file)) {
        Ok(request) => request,
        Err(error) => return vec![format!("{place}: {error}")],
    };
    let prompt_view = view::describe(&request);
    let openings: &[bool] = if prompt_view.offers_hello { &[true, false] } else { &[true] };
    openings
        .iter()
        .flat_map(|&opened_active| {
            let place = if opened_active { place.clone() } else { format!("{place} inactive") };
            render_view(display, &prompt_view, &place, name, height_limit, opened_active)
        })
        .collect()
}

/// Draws `prompt_view` once, as [`render_request`] describes.
fn render_view(
    display: &HeadlessDisplay,
    prompt_view: &PromptView,
    place: &str,
    name: &str,
    height_limit: f32,
    opened_active: bool,
) -> Vec<String> {
    display.forget_windows();
    let window = match new_window() {
        Ok(window) => window,
        Err(error) => {
            return vec![format!("{place}: expected the window to open | received: {error}")];
        }
    };
    dress(&window, prompt_view, height_limit, opened_active);
    if let Err(error) = window.show() {
        return vec![format!("{place}: expected the window shown | received: {error}")];
    }
    window.invoke_report_list();
    let (width, height) =
        (whole_pixels(window.get_natural_width()), whole_pixels(window.get_natural_height()));
    let place = format!("{place} {width} x {height} px");
    let mut failures = controls_in_view(&window, prompt_view, &place);
    let overflow = window.get_buttons_overflow();
    if overflow > 0.5 {
        failures.push(format!(
            "{place}: expected the buttons to fit the window's width | received: {overflow} px \
             too wide, the burst button reading {:?}",
            window.get_burst_text()
        ));
    }
    // Above the floor every example fits with only its list scrolling: the region above the
    // buttons scrolls on screens shorter than any common one, and cuts the list box when it
    // does.
    if height_limit > view::dialog_height_limit(Some(0.0)) && window.get_upper_scrolls() {
        failures.push(format!(
            "{place}: expected only the list to scroll | received: the region above the \
             buttons scrolls too, by {} px",
            window.get_upper_overflow()
        ));
    }
    if name == LONG_LIST_REQUEST && !window.get_list_overflows() {
        failures.push(format!(
            "{place}: expected its list to scroll, so a list that gives way is covered | \
             received: the whole list in view"
        ));
    }
    match display.render(width, height) {
        Ok(frame) if frame.foreground_pixels == 0 => failures.push(format!(
            "{place}: expected a frame with something drawn | received: a blank frame"
        )),
        Ok(_) => {}
        Err(error) => failures.push(format!("{place}: {error}")),
    }
    for message in display.take_log() {
        failures.push(format!("{place}: expected Slint to log nothing | received: {message}"));
    }
    failures
}

/// Checks the line under the buttons in each state of the hold and with each keys hint
/// (where the keyboard starts on a button, and on the list): it says the right thing,
/// ends inside the window and shows its whole text. A long list must give way to it
/// (issue 17).
fn controls_in_view(window: &PromptWindow, prompt_view: &PromptView, place: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let states = [
        ("during the hold", false, false, view::hold_hint().to_owned(), false),
        ("with only keys held", true, false, view::key_hold_hint().to_owned(), false),
        ("after the hold", true, true, prompt_view.keyboard_hint(false), false),
        ("after the hold, on the list", true, true, prompt_view.keyboard_hint(true), true),
    ];
    for (moment, armed, keys_armed, expected, on_list) in states {
        window.set_keys_hint(prompt_view.keyboard_hint(on_list).into());
        window.set_armed(armed);
        window.set_keys_armed(keys_armed);
        let shown = window.get_keys_line_text();
        if shown != expected {
            failures.push(format!(
                "{place} {moment}: expected the line to read {expected:?} | received: {shown:?}"
            ));
        }
        let (bottom, height) = (window.get_controls_bottom(), window.get_natural_height());
        if bottom > height + 0.5 {
            failures.push(format!(
                "{place} {moment}: expected the line under the buttons to end within the window \
                 height {height} px | received: it ends at {bottom} px"
            ));
        }
        if !window.get_keys_line_fits() {
            failures.push(format!(
                "{place} {moment}: expected the line under the buttons whole | received: \
                 {shown:?} cut short"
            ));
        }
    }
    // As the window shows it: held, from the first frame.
    window.set_keys_hint(prompt_view.keyboard_hint(false).into());
    window.set_armed(false);
    window.set_keys_armed(false);
    failures
}

/// Opens the dialog on the example request `name` at `height_limit`, as the active window,
/// draws it once at the size it takes, and ends the hold, so that only the reading gate can
/// keep the approve button off.
fn open_armed(
    display: &HeadlessDisplay,
    name: &str,
    height_limit: f32,
) -> Result<(PromptWindow, PromptView), String> {
    open_armed_as(display, name, height_limit, true)
        .map(|(window, prompt_view, _)| (window, prompt_view))
}

/// The example request `name`, from the `requests` folder.
fn example_request(name: &str) -> Result<PromptRequest, String> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("requests").join(name);
    read_request(Some(&file)).map_err(|error| format!("(request {name}): {error}"))
}

/// Like [`open_armed`], opened active or not (`opened_active`); also returns the request.
fn open_armed_as(
    display: &HeadlessDisplay,
    name: &str,
    height_limit: f32,
    opened_active: bool,
) -> Result<(PromptWindow, PromptView, PromptRequest), String> {
    let place = format!("(request {name}, limit {height_limit} px)");
    let request = example_request(name)?;
    display.forget_windows();
    let window = new_window()
        .map_err(|error| format!("{place}: expected the window to open | received: {error}"))?;
    let prompt_view = view::describe(&request);
    dress(&window, &prompt_view, height_limit, opened_active);
    window
        .show()
        .map_err(|error| format!("{place}: expected the window shown | received: {error}"))?;
    place_keyboard(&window, &prompt_view);
    redraw(display, &window)?;
    window.set_armed(true);
    window.set_keys_armed(true);
    Ok((window, prompt_view, request))
}

/// Draws `window` again at the size it takes, so that its layout follows what changed.
fn redraw(display: &HeadlessDisplay, window: &PromptWindow) -> Result<(), String> {
    display
        .render(whole_pixels(window.get_natural_width()), whole_pixels(window.get_natural_height()))
        .map(|_| ())
}

/// Presses and releases `key` in `window`, as the keyboard would.
fn press(window: &PromptWindow, key: slint::platform::Key) -> Result<(), String> {
    for event in [
        slint::platform::WindowEvent::KeyPressed { text: key.into() },
        slint::platform::WindowEvent::KeyReleased { text: key.into() },
    ] {
        window
            .window()
            .dispatch_event_with_result(event)
            .map_err(|error| format!("(key {key:?}): expected it delivered | received: {error}"))?;
    }
    Ok(())
}

/// Checks the reading gate of the caution request `name` at the smallest height limit:
/// the approve button stays off until the last line of the list has been on screen, and
/// End on the list brings that line into view (issue 67). `scrolls_in_box` is whether the
/// list is taller than its own box there, so each case covers what it is meant to. Returns
/// what went wrong.
fn reading_gate_at_floor(
    display: &HeadlessDisplay,
    name: &str,
    scrolls_in_box: bool,
) -> Vec<String> {
    let limit = view::dialog_height_limit(Some(0.0));
    let place = format!("(request {name}, limit {limit} px)");
    let (window, prompt_view) = match open_armed(display, name, limit) {
        Ok(opened) => opened,
        Err(error) => return vec![error],
    };
    if !prompt_view.must_read_to_end() {
        return vec![format!("{place}: expected a request with the reading gate | received: none")];
    }
    let mut failures = Vec::new();
    if window.get_facts_scroll() != scrolls_in_box || !window.get_upper_scrolls() {
        failures.push(format!(
            "{place}: expected the list to scroll in its own box: {scrolls_in_box}, and the \
             region above the buttons to scroll | received: {}, {}",
            window.get_facts_scroll(),
            window.get_upper_scrolls()
        ));
    }
    // Once the end has been on screen the list stays read, as `ListReading` keeps it.
    let mut end_seen = false;
    let mut check_gate = |moment: &str| {
        end_seen |= window.get_list_end_on_screen();
        if window.get_approve_enabled() && !end_seen {
            failures.push(format!(
                "{place} {moment}: expected the approve button off while the end of the list \
                 has not been on screen | received: it answers, the end hidden"
            ));
        }
    };
    check_gate("as it opens");
    // Page Down scrolls the list from wherever the keyboard is, the password field
    // included, without moving the focus to the list.
    for press_count in 1..=8 {
        if let Err(error) =
            press(&window, slint::platform::Key::PageDown).and_then(|()| redraw(display, &window))
        {
            return vec![format!("{place}: {error}")];
        }
        check_gate(&format!("after Page Down {press_count}"));
    }
    window.invoke_focus_list();
    if let Err(error) = redraw(display, &window) {
        return vec![format!("{place}: {error}")];
    }
    check_gate("with the keyboard on the list");
    if let Err(error) =
        press(&window, slint::platform::Key::End).and_then(|()| redraw(display, &window))
    {
        return vec![format!("{place}: {error}")];
    }
    check_gate("after End");
    let (shown, enabled) = (window.get_list_end_on_screen(), window.get_approve_enabled());
    if !shown || !enabled {
        failures.push(format!(
            "{place} after End: expected the end of the list on screen and the approve button \
             on | received: end on screen {shown}, button on {enabled}"
        ));
    }
    for message in display.take_log() {
        failures.push(format!("{place}: expected Slint to log nothing | received: {message}"));
    }
    failures
}

/// The `@tr(...)` text of the window comes in the language of the process: the label a
/// window starts with, before the dialog dresses it, is the catalog's.
#[test]
fn the_slint_text_follows_the_language_of_the_process() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    for (language, expected) in
        [(Language::English, "Deny"), (Language::BrazilianPortuguese, "Negar")]
    {
        let shown = chaveiro_i18n::with_language(language, || {
            display.forget_windows();
            let window = new_window().unwrap_or_else(|error| panic!("{error}"));
            chaveiro_prompt::select_slint_language();
            window.get_deny_label().to_string()
        });
        assert_eq!(shown, expected, "(deny label in {})", language.tag());
    }
}

/// A long caution list whose box the region above the buttons hides at the floor, and a
/// short one that fits its own box but is hidden the same way: neither may be approved
/// before its end has been on screen.
#[test]
fn reading_gate_holds_at_the_smallest_height_limit() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let failures = in_each_language(|| {
        [("reload-loosen.json", true), ("policy-loosen-short.json", false)]
            .into_iter()
            .flat_map(|(name, scrolls_in_box)| {
                reading_gate_at_floor(&display, name, scrolls_in_box)
            })
            .collect()
    });
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// Every caution request opens at the smallest height limit with the region above the
/// buttons at its top, so its question and warning are the first thing shown; and with the
/// approve button off while the list's end is out of sight. Where that region scrolls and
/// there is no password field, the keyboard starts on deny, not on the list: focusing the
/// list would scroll the question away. reload-loosen and forwarded-login-long-host, whose
/// list boxes are below the region's first view, must not arm their approve button.
#[test]
fn caution_dialogs_open_on_their_question_at_the_smallest_height_limit() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let failures = in_each_language(|| caution_dialog_failures(&display));
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// What the caution dialogs get wrong at the smallest height limit, in the language of the
/// thread.
fn caution_dialog_failures(display: &HeadlessDisplay) -> Vec<String> {
    let limit = view::dialog_height_limit(Some(0.0));
    let mut failures = Vec::new();
    let mut checked = Vec::new();
    for file in request_files() {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let place = format!("(request {name}, limit {limit} px) as it opens");
        let (window, prompt_view) = match open_armed(display, &name, limit) {
            Ok(opened) => opened,
            Err(error) => {
                failures.push(error);
                continue;
            }
        };
        if !prompt_view.must_read_to_end() {
            continue;
        }
        checked.push(name.clone());
        let scrolled = window.get_upper_scrolled();
        if scrolled.abs() > 0.5 {
            failures.push(format!(
                "{place}: expected the region above the buttons at its top | received: \
                 scrolled {scrolled} px down"
            ));
        }
        let enabled = window.get_approve_enabled();
        let hidden_list = ["reload-loosen.json", "forwarded-login-long-host.json"];
        if enabled && (!window.get_list_end_on_screen() || hidden_list.contains(&name.as_str())) {
            failures.push(format!(
                "{place}: expected the approve button off before the list is read | received: on"
            ));
        }
        if window.get_upper_scrolls() && prompt_view.starts_on_deny() {
            let (on_deny, on_list) = (window.get_deny_focused(), window.get_list_focused());
            let (shown, expected) = (window.get_keys_line_text(), prompt_view.keyboard_hint(false));
            if !on_deny || on_list || shown != expected {
                failures.push(format!(
                    "{place}: expected the keyboard on deny and the line {expected:?} | \
                     received: on deny {on_deny}, on the list {on_list}, line {shown:?}"
                ));
            }
        }
        for message in display.take_log() {
            failures.push(format!("{place}: expected Slint to log nothing | received: {message}"));
        }
    }
    for expected in ["reload-loosen.json", "forwarded-login-long-host.json"] {
        if !checked.iter().any(|name| name == expected) {
            failures.push(format!(
                "(caution requests): expected {expected} among them | received: {checked:?}"
            ));
        }
    }
    failures
}

/// On a screen of common size, a caution request without a password field whose list
/// scrolls in its own box still starts with the keyboard on the list, as before issue 67.
#[test]
fn a_long_caution_list_takes_the_keyboard_on_a_normal_screen() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limit = view::dialog_height_limit(None);
    let place = format!("(request {LONG_LIST_REQUEST}, limit {limit} px) as it opens");
    let (window, prompt_view) =
        open_armed(&display, LONG_LIST_REQUEST, limit).unwrap_or_else(|error| panic!("{error}"));
    let (on_list, region_scrolls) = (window.get_list_focused(), window.get_upper_scrolls());
    let (shown, expected) = (window.get_keys_line_text(), prompt_view.keyboard_hint(true));
    assert!(
        on_list && !region_scrolls && shown == expected,
        "{place}: expected the keyboard on the list, the region still and the line \
         {expected:?} | received: on the list {on_list}, region scrolls {region_scrolls}, \
         line {shown:?}"
    );
}

/// A dialog that takes the password of a vault whose source the user has not approved
/// opens with the keyboard on Cancel, not in the password field, at every height: a
/// password typed out of habit lands nowhere, and the user moves to the field once they
/// read where it goes. Its warning shows above the list.
#[test]
fn an_unapproved_vault_source_starts_the_keyboard_on_cancel() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let failures = in_each_language(|| {
        let mut failures = Vec::new();
        for name in [
            "vault-login-changed-source.json",
            "vault-login-unverified-source.json",
            "keepass-change-key-new-source.json",
        ] {
            for limit in [view::dialog_height_limit(None), view::dialog_height_limit(Some(0.0))] {
                let place = format!("(request {name}, limit {limit} px) as it opens");
                let (window, prompt_view) = match open_armed(&display, name, limit) {
                    Ok(opened) => opened,
                    Err(error) => {
                        failures.push(error);
                        continue;
                    }
                };
                let (on_deny, warning) = (window.get_deny_focused(), window.get_warning());
                if !prompt_view.source_unapproved || !on_deny || warning.is_empty() {
                    failures.push(format!(
                        "{place}: expected an unapproved source, the keyboard on Cancel and a \
                         warning | received: unapproved {}, on Cancel {on_deny}, warning \
                         {warning:?}",
                        prompt_view.source_unapproved
                    ));
                }
                for message in display.take_log() {
                    failures.push(format!(
                        "{place}: expected Slint to log nothing | received: {message}"
                    ));
                }
            }
        }
        failures
    });
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A request like `request`, for a vault reached at `server` with the account `email`,
/// whose source the warning shows as `source` beside `approved`: worded as the agent words
/// them, the headline and subject line included.
fn vault_request_for(
    request: &PromptRequest,
    server: &str,
    email: &str,
    approved: Option<String>,
) -> PromptRequest {
    use chaveiro_core::source_words::{Fit, bitwarden_source_words, email_words, server_words};
    let mut request = request.clone();
    request.subject = chaveiro_prompt_proto::Subject::Vault {
        account: email_words(email, Fit::Cut),
        server: server_words(server, Fit::Cut),
    };
    request.unapproved_source = Some(chaveiro_prompt_proto::UnapprovedVaultSource {
        source: bitwarden_source_words(server, Some(email), Fit::Cut),
        approved,
        ..chaveiro_prompt_proto::UnapprovedVaultSource::default()
    });
    request
}

/// The requests of [`a_long_unapproved_source_stays_whole_above_the_field_at_the_smallest_height`],
/// each worded as the agent words them, with the tallest the list may be with the line that
/// names the source alone: `None` for a source shown whole, which may wrap past the box and
/// is scrolled to by the reading gate.
fn long_unapproved_sources() -> Result<Vec<(String, PromptRequest, Option<f32>)>, String> {
    use chaveiro_core::source_words::{Fit, bitwarden_source_words, database_words};
    let email = format!("ana.{}@mail.example.com", "maria".repeat(12));
    let login = example_request("vault-login-changed-source.json")?;
    let approved =
        Some(bitwarden_source_words("https://vault.example.com", Some(&email), Fit::Cut));
    // A host cut at its left labels, with a port, a long path and a long account.
    let cut = vault_request_for(
        &login,
        &format!(
            "https://vault.eu-west-1.secure.internal.bigcorp-cloud.com:8443/{}/vw",
            "bitwarden".repeat(6)
        ),
        &email,
        approved.clone(),
    );
    // A host whose last three labels do not fit: shown whole, and wrapped.
    let whole = vault_request_for(
        &login,
        &format!("https://vault.example.com.{}.attacker-example.net:8443", "m".repeat(63)),
        &email,
        approved,
    );
    // The widest letters, with a port and a path that make one word of the whole server.
    let widest = vault_request_for(
        &login,
        &format!("https://{}.mw:65535/{}", "wm".repeat(31), "mw".repeat(30)),
        &format!("{}@{}.mw", "wm".repeat(30), "mw".repeat(30)),
        None,
    );
    let path = format!(
        "C:\\Users\\ana\\Documents\\{}\\team-vault-2026.kdbx",
        "Shared with me\\Projects\\".repeat(8)
    );
    let mut database = example_request("keepass-change-key-new-source.json")?;
    database.unapproved_source = Some(chaveiro_prompt_proto::UnapprovedVaultSource {
        source: database_words(&path, Fit::Cut),
        ..chaveiro_prompt_proto::UnapprovedVaultSource::default()
    });
    Ok(vec![
        ("long server cut at its labels".into(), cut, Some(SHORT_LIST_HEIGHT)),
        ("long server shown whole".into(), whole, None),
        ("widest letters".into(), widest, None),
        ("deep database path".into(), database, Some(SHORT_LIST_HEIGHT)),
    ])
}

/// The tallest list the list box shows whole at any window height (its `min-height` in
/// `prompt.slint`): a taller one gives way to 64 px on a short screen.
const SHORT_LIST_HEIGHT: f32 = 80.0;

/// #323 and the review of #339: a long account or database path is cut in its middle, and
/// a long host at its left labels, before it reaches the dialog; a host too long for that
/// is shown whole. At the smallest height the line that says where the password goes has
/// nothing past the list's width, where its telling end would be cut off: a whole host
/// wraps. A cut line shows whole in the list's box without scrolling it, and the password
/// field and the buttons stay in the window, under a headline and subject line that name
/// the server too.
#[test]
fn a_long_unapproved_source_stays_whole_above_the_field_at_the_smallest_height() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limit = view::dialog_height_limit(Some(0.0));
    let requests = long_unapproved_sources().unwrap_or_else(|error| panic!("{error}"));
    let failures = in_each_language(|| {
        let mut failures = Vec::new();
        for (case, request, tallest) in &requests {
            let prompt_view = view::describe(request);
            let place = format!("({case}, limit {limit} px)");
            failures.extend(render_view(&display, &prompt_view, &place, case, limit, true));
            // The whole dialog: the field is there, under the list, and the buttons fit.
            display.forget_windows();
            let window = match new_window() {
                Ok(window) => window,
                Err(error) => {
                    failures.push(format!("{place}: expected the window | received: {error}"));
                    continue;
                }
            };
            dress(&window, &prompt_view, limit, true);
            if let Err(error) = window.show() {
                failures.push(format!("{place}: expected it shown | received: {error}"));
                continue;
            }
            place_keyboard(&window, &prompt_view);
            if let Err(error) = redraw(&display, &window) {
                failures.push(format!("{place}: {error}"));
            }
            if !window.get_secret_entry_shown() {
                failures
                    .push(format!("{place}: expected the password field shown | received: none"));
            }
            // The line that names the source alone.
            let mut first_line = prompt_view.clone();
            first_line.facts.truncate(1);
            dress(&window, &first_line, limit, true);
            if let Err(error) = redraw(&display, &window) {
                failures.push(format!("{place}: {error}"));
            }
            // A host or path holds no space: past the box's width it would be cut at the
            // right, where the telling end of a host is.
            let overflow = window.get_facts_width_overflow();
            if overflow > 0.5 {
                failures.push(format!(
                    "{place}: expected every word of the source line {:?} inside the list's \
                     width | received: {overflow} px past it",
                    first_line.facts.first().map(|fact| fact.value.as_str())
                ));
            }
            let height = window.get_facts_content_height();
            if let Some(tallest) = tallest
                && height > *tallest
            {
                failures.push(format!(
                    "{place}: expected the source line {:?} whole in a list no taller than \
                     {tallest} px | received: {height} px",
                    first_line.facts.first().map(|fact| fact.value.as_str())
                ));
            }
            for message in display.take_log() {
                failures
                    .push(format!("{place}: expected Slint to log nothing | received: {message}"));
            }
        }
        failures
    });
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// An unlock with Windows Hello opens on it: the password field gives way to the waiting
/// line and the line that says to cancel Windows Hello for the password. There is no button
/// that would close Windows Hello's prompt (issue 92), so Enter changes nothing, and Unlock
/// stays off while Windows Hello is up.
#[test]
fn an_unlock_with_windows_hello_opens_on_it_with_the_line_to_cancel_it() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let (window, _) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    let place = format!("(request {name})");
    let state = |window: &PromptWindow| {
        (
            window.get_hello_waiting(),
            window.get_secret_entry_shown(),
            window.get_approve_enabled(),
            window.get_hello_status().to_string(),
            window.get_hello_cancel_hint().to_string(),
            window.get_keys_line_text().to_string(),
        )
    };
    let expected = (
        true,
        false,
        false,
        quick_unlock::waiting().to_owned(),
        quick_unlock::cancel_for_password().to_owned(),
        String::new(),
    );
    assert_eq!(
        state(&window),
        expected,
        "{place} as it opens: (waiting, field, unlock, status, cancel line, keys line)"
    );

    press(&window, slint::platform::Key::Return).unwrap_or_else(|error| panic!("{error}"));
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(state(&window), expected, "{place} after Enter: expected nothing changed");
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// Each line under Windows Hello's waiting one, standing out as it does once the user tried
/// to leave, keeps the buttons inside the window at every height limit, in an unlock and
/// while turning quick unlock on. Above the floor, nothing but the list scrolls for it.
#[test]
fn the_windows_hello_lines_fit_when_they_stand_out() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let failures = in_each_language(|| windows_hello_line_failures(&display));
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// What the Windows Hello lines get wrong in the language of the thread.
fn windows_hello_line_failures(display: &HeadlessDisplay) -> Vec<String> {
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let modes = [
        ("vault-quick-unlock.json", quick_unlock::cancel_for_password()),
        ("vault-enable-quick-unlock.json", quick_unlock::cancel_to_go_back()),
    ];
    let mut failures = Vec::new();
    for (name, first_line) in modes {
        for line in [first_line, quick_unlock::refused_waiting()] {
            for limit in limits {
                let place = format!("(request {name}, limit {limit} px, line {line:?})");
                let (window, _, _) = match open_armed_as(display, name, limit, true) {
                    Ok(opened) => opened,
                    Err(error) => {
                        failures.push(error);
                        continue;
                    }
                };
                window.set_hello_status(quick_unlock::waiting().into());
                window.set_hello_cancel_hint(line.into());
                window.set_hello_cancel_stressed(true);
                window.set_hello_waiting(true);
                window.set_keys_hint(SharedString::new());
                let (width, height) = (
                    whole_pixels(window.get_natural_width()),
                    whole_pixels(window.get_natural_height()),
                );
                match display.render(width, height) {
                    Ok(frame) if frame.foreground_pixels == 0 => failures.push(format!(
                        "{place}: expected a frame with something drawn | received: a blank frame"
                    )),
                    Ok(_) => {}
                    Err(error) => failures.push(format!("{place}: {error}")),
                }
                let (bottom, natural) = (window.get_controls_bottom(), window.get_natural_height());
                if bottom > natural + 0.5 {
                    failures.push(format!(
                        "{place}: expected the buttons inside the window height {natural} px | \
                         received: they end at {bottom} px"
                    ));
                }
                if limit > view::dialog_height_limit(Some(0.0)) && window.get_upper_scrolls() {
                    failures.push(format!(
                        "{place}: expected nothing above the buttons to scroll | received: it \
                         scrolls by {} px",
                        window.get_upper_overflow()
                    ));
                }
                for message in display.take_log() {
                    failures.push(format!(
                        "{place}: expected Slint to log nothing | received: {message}"
                    ));
                }
            }
        }
    }
    failures
}

/// Turning quick unlock on opens on the password field, with the warning, and no
/// Windows Hello line until the password is typed.
#[test]
fn turning_quick_unlock_on_opens_on_the_password_field() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock.json";
    let (window, prompt_view) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(!prompt_view.offers_hello);
    assert!(!prompt_view.opens_on_hello(true) && !prompt_view.offers_hello_button(false));
    let state = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
    );
    assert_eq!(
        state,
        (false, true, false),
        "(request {name}): (waiting, field, button) as it opens"
    );
    // The first point of the warning names what the system gives up.
    let first_point = if cfg!(target_os = "macos") {
        "Any fingerprint enrolled on this Mac unlocks the vault"
    } else {
        "Windows PIN also unlocks the vault"
    };
    assert!(
        window.get_warning().contains(first_point),
        "(request {name}): expected the warning | received: {}",
        window.get_warning()
    );
}

/// The login password variant of Touch ID quick unlock says who else unlocks and that a new
/// fingerprint changes nothing. Windows Hello has no such choice: its dialog is the plain one.
#[test]
fn turning_quick_unlock_on_with_the_login_password_says_what_it_gives_up() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock-login-password.json";
    let (window, _) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    let expected = if cfg!(target_os = "macos") {
        "anyone who knows its login password, unlocks the vault without the master password. \
         A new fingerprint no longer turns quick unlock off."
    } else {
        "Windows PIN also unlocks the vault"
    };
    assert!(
        window.get_warning().contains(expected),
        "(request {name}): expected the warning to contain {expected:?} | received: {}",
        window.get_warning()
    );
}

#[test]
fn the_password_field_reports_when_it_gains_and_loses_the_keyboard() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    // The field also reports `true` every 250 ms while it has the keyboard. With the clock
    // held that heartbeat never comes, however long a loaded machine takes to draw, and
    // only the changes below are reported.
    let _held_clock = display.hold_clock();
    let name = "vault-enable-quick-unlock.json";
    let (window, _) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    let reports = Rc::new(RefCell::new(Vec::new()));
    window.on_secret_typing({
        let reports = Rc::clone(&reports);
        move |focused| reports.borrow_mut().push(focused)
    });
    // The window going to the background takes the keyboard from the field, and coming
    // back gives it back: secure input follows both.
    for active in [false, true] {
        window
            .window()
            .dispatch_event_with_result(slint::platform::WindowEvent::WindowActiveChanged(active))
            .unwrap_or_else(|error| panic!("(active {active}): expected it delivered: {error}"));
        redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    }
    let reports = reports.borrow().clone();
    assert_eq!(
        reports,
        [false, true],
        "(request {name}, window deactivated then activated): expected the field to report \
         false, then true | received: {reports:?}"
    );
}

/// A dialog opened in the background focuses its password field at init, while the user
/// types into another program: secure input waits for the window to become active.
#[test]
fn a_dialog_never_active_keeps_secure_input_off_while_its_field_has_the_keyboard() {
    use chaveiro_platform::secure_input::{HEARTBEAT, SecureInput};

    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock.json";
    let (window, _, _) = open_armed_as(&display, name, view::dialog_height_limit(None), false)
        .unwrap_or_else(|error| panic!("{error}"));
    let system = secret_typing::CountingSecureEventInput::default();
    let secure_input = Rc::new(RefCell::new(SecureInput::new(system.clone())));
    let field_typing = secret_typing::secret_typing_handler(&secure_input);
    let reports = Rc::new(RefCell::new(Vec::new()));
    window.on_secret_typing({
        let reports = Rc::clone(&reports);
        move |focused| {
            reports.borrow_mut().push(focused);
            field_typing(focused);
        }
    });
    // Long enough for the field's heartbeat to report that it has the keyboard.
    thread::sleep(HEARTBEAT + Duration::from_millis(100));
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    let reports = reports.borrow().clone();
    assert!(
        reports.contains(&true),
        "(request {name}, opened inactive): expected the field to report the keyboard | \
         received: {reports:?}"
    );
    let counts = *system.counts.borrow();
    assert_eq!(
        counts,
        (0, 0),
        "(request {name}, field focused, window never active): expected no enable | \
         received (enables, disables): {counts:?}"
    );

    // What the winit hook does on `Focused(true)`, and what Slint gets from it.
    secret_typing::window_activity_handler(&secure_input)(true);
    window
        .window()
        .dispatch_event_with_result(slint::platform::WindowEvent::WindowActiveChanged(true))
        .unwrap_or_else(|error| panic!("(activation): expected it delivered: {error}"));
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    assert!(secure_input.borrow().is_on(), "(window activated, field focused): expected on");
    secure_input.borrow_mut().release();
    let counts = *system.counts.borrow();
    assert_eq!(counts, (1, 1), "(enables, disables): expected (1, 1) | received: {counts:?}");
}

/// A new database password is typed twice. Enter in the first field moves to the second;
/// two passwords that differ send nothing and say so until either field changes; the same
/// password twice goes to the daemon once.
#[test]
fn a_new_password_goes_out_only_once_both_fields_match() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "keepass-create.json";
    let place = format!("(request {name})");
    let opened = open_dialog(&display, name, true, &FakeHello::new(), hold_over());
    let window = &opened.window;
    assert!(window.get_confirm_entry_shown(), "{place}: expected the second field shown");
    let enter =
        || press(window, slint::platform::Key::Return).unwrap_or_else(|error| panic!("{error}"));

    type_text(window, "correct horse");
    enter();
    assert!(
        opened.answers.responses().is_empty(),
        "{place} after Enter in the first field: expected nothing sent, the keyboard moved on"
    );
    type_text(window, "correct hose");
    enter();
    let refused = (window.get_shown_error().to_string(), opened.answers.responses().len());
    assert_eq!(
        refused,
        (view::new_passwords_differ().to_owned(), 0),
        "{place} with two different passwords: (error line, answers sent)"
    );
    for _ in 0.."hose".len() {
        press(window, slint::platform::Key::Backspace).unwrap_or_else(|error| panic!("{error}"));
    }
    assert_eq!(window.get_shown_error(), "", "{place} once the field changed: expected no error");
    type_text(window, "horse");
    enter();
    let sent: Vec<Option<String>> = opened
        .answers
        .responses()
        .iter()
        .map(|response| response.secret.as_ref().map(|secret| secret.expose().to_owned()))
        .collect();
    assert_eq!(sent, [Some("correct horse".to_owned())], "{place}: secrets sent");
}

/// The second field of a new password takes secure input as the first does: it reports the
/// keyboard when it gets it, beats while it has it, and gives it up with the window.
#[test]
fn the_confirmation_field_reports_the_keyboard_as_the_first_field_does() {
    use chaveiro_platform::secure_input::HEARTBEAT;

    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    // The display's clock moves only where this test moves it. The 250 ms heartbeat then
    // comes once, when the test lets that time pass, and never between the activity changes
    // below, however long a loaded machine takes to get from one to the next.
    let clock = display.hold_clock();
    let name = "keepass-create.json";
    let (window, _) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    let reports = Rc::new(RefCell::new(Vec::new()));
    window.on_secret_typing({
        let reports = Rc::clone(&reports);
        move |focused| reports.borrow_mut().push(focused)
    });
    type_text(&window, "correct horse");
    // Enter in the first field moves the keyboard to the second.
    press(&window, slint::platform::Key::Return).unwrap_or_else(|error| panic!("{error}"));
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    reports.borrow_mut().clear();
    clock.advance(HEARTBEAT + Duration::from_millis(100));
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    let beats = reports.borrow().clone();
    assert!(
        !beats.is_empty() && beats.iter().all(|focused| *focused),
        "(request {name}, second field focused): expected heartbeats reporting the keyboard | \
         received: {beats:?}"
    );
    reports.borrow_mut().clear();
    for active in [false, true] {
        window
            .window()
            .dispatch_event_with_result(slint::platform::WindowEvent::WindowActiveChanged(active))
            .unwrap_or_else(|error| panic!("(active {active}): expected it delivered: {error}"));
        redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    }
    let reports = reports.borrow().clone();
    assert_eq!(
        reports.first().copied(),
        Some(false),
        "(request {name}, second field, window deactivated): expected false first | received: \
         {reports:?}"
    );
    assert_eq!(
        reports.last().copied(),
        Some(true),
        "(request {name}, second field, window activated again): expected true last | \
         received: {reports:?}"
    );
}

/// Any other secret has one field, whatever it is typed for.
#[test]
fn only_a_new_password_has_a_second_field() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    for (name, second_field) in [
        ("keepass-create.json", true),
        ("keepass-change-key-new.json", true),
        ("keepass-change-key-current.json", false),
        ("vault-unlock.json", false),
    ] {
        let (window, _) = open_armed(&display, name, view::dialog_height_limit(None))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            (window.get_secret_entry_shown(), window.get_confirm_entry_shown()),
            (true, second_field),
            "(request {name}): (password field, second field)"
        );
    }
}

/// Waits up to five seconds for `condition`, which a Windows Hello thread makes true.
fn wait_for(condition: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        if Instant::now() > deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

/// A moment at which the hold of a window shown then is over.
fn hold_over() -> Instant {
    Instant::now().checked_sub(grace::HOLD).unwrap_or_else(Instant::now)
}

/// A moment at which the hold of a window shown then lasts the rest of the test.
///
/// A test that presses a held button opens the window and draws it first, which on a busy
/// machine can take longer than the hold itself: a window shown now would no longer hold
/// by the time of the press.
fn hold_for_the_test() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

/// The window's event loop for the tests, which run none: a job handed to it from another
/// thread, such as a Windows Hello result, waits in a queue until the test runs it on its
/// own thread, where the window lives.
#[derive(Clone, Default)]
struct QueuedEventLoop(Arc<Mutex<Vec<EventLoopJob>>>);

impl QueuedEventLoop {
    /// What the dialog hands its jobs to.
    fn handle(&self) -> ToEventLoop {
        let queue = self.clone();
        Arc::new(move |job| queue.0.lock().unwrap_or_else(PoisonError::into_inner).push(job))
    }

    /// Waits up to five seconds for a job, then runs every job queued; returns how many ran.
    fn run_when_queued(&self) -> usize {
        let queued = || !self.0.lock().unwrap_or_else(PoisonError::into_inner).is_empty();
        if !wait_for(queued) {
            return 0;
        }
        let jobs = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        let ran = jobs.len();
        for job in jobs {
            job();
        }
        ran
    }
}

/// The daemon's end of the dialog's answers: what the dialog wrote, for the tests to read.
#[derive(Clone, Default)]
struct RecordedAnswers(Arc<Mutex<Vec<u8>>>);

impl RecordedAnswers {
    /// The answers written so far, read as the daemon reads them.
    fn responses(&self) -> Vec<chaveiro_prompt_proto::PromptResponse> {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut source = bytes.as_slice();
        let mut responses = Vec::new();
        while let Ok(Some(response)) = read_message(&mut source) {
            responses.push(response);
        }
        responses
    }
}

impl Write for RecordedAnswers {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The dialog's view of whether a Windows Hello prompt is on screen, for the tests: on
/// screen until the test says the user closed it.
#[derive(Clone)]
struct FakePromptOnScreen(Arc<std::sync::atomic::AtomicBool>);

impl Default for FakePromptOnScreen {
    fn default() -> Self {
        Self(Arc::new(std::sync::atomic::AtomicBool::new(true)))
    }
}

impl FakePromptOnScreen {
    /// What the dialog asks.
    fn lookup(&self) -> PromptLookup {
        let shown = Arc::clone(&self.0);
        Arc::new(move || shown.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// The prompt is gone from the screen, while its call has not returned.
    fn close(&self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A dialog under test and what the tests watch it through.
struct OpenDialog {
    window: PromptWindow,
    prompt_view: PromptView,
    dialog: Arc<Dialog>,
    events: QueuedEventLoop,
    answers: RecordedAnswers,
    prompt: FakePromptOnScreen,
    /// When its time is up, unless Windows Hello holds it.
    times_out_at: Instant,
}

/// The dialog for the example `name`, opened active or not, connected to its window, with
/// `hello` as Windows Hello and its hold and its time starting at `shown_at`, past its
/// first turn of the event loop, on a desktop with one monitor.
fn open_dialog(
    display: &HeadlessDisplay,
    name: &str,
    opened_active: bool,
    hello: &FakeHello,
    shown_at: Instant,
) -> OpenDialog {
    open_dialog_on(display, name, opened_active, hello, shown_at, FakeDesktop::default())
}

/// Like [`open_dialog`], on `desktop`, which the test keeps a handle on to read and change.
fn open_dialog_on(
    display: &HeadlessDisplay,
    name: &str,
    opened_active: bool,
    hello: &FakeHello,
    shown_at: Instant,
    desktop: FakeDesktop,
) -> OpenDialog {
    let (window, prompt_view, request) =
        open_armed_as(display, name, view::dialog_height_limit(None), opened_active)
            .unwrap_or_else(|error| panic!("{error}"));
    let (events, answers) = (QueuedEventLoop::default(), RecordedAnswers::default());
    let prompt = FakePromptOnScreen::default();
    let timeout = Duration::from_millis(request.timeout_ms);
    let dialog = Dialog::new(
        &window,
        &request,
        &prompt_view,
        Session::new(&request, Box::new(answers.clone()), true),
        HelloSetup {
            system: Arc::new(hello.clone()),
            to_event_loop: events.handle(),
            prompt_on_screen: prompt.lookup(),
            desktop: Arc::new(desktop.clone()),
        },
        shown_at,
        Deadline::new(shown_at, timeout, Duration::from_millis(request.quick_unlock_extra_ms())),
        opened_active,
    );
    connect(&window, &dialog);
    dialog.opened();
    let times_out_at = shown_at + timeout;
    OpenDialog { window, prompt_view, dialog, events, answers, prompt, times_out_at }
}

/// The credential of the example `name`'s check.
fn credential_of(name: &str) -> String {
    let request = example_request(name).unwrap_or_else(|error| panic!("{error}"));
    request.quick_unlock.map(|check| check.credential).unwrap_or_default()
}

/// An unlock whose dialog opened inactive does not start Windows Hello: with face
/// recognition that would unlock with no deliberate act. It opens on the password field
/// with a "Use Windows Hello" button, held like the approving buttons; pressing it shows
/// the waiting line and starts the check.
#[test]
fn an_unlock_opened_inactive_starts_windows_hello_only_from_its_button() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let place = format!("(request {name}, opened inactive)");
    let hello = FakeHello::with_key(&credential_of(name));

    // Pressed during the hold: the window disables the button, and a press that gets past
    // it is dropped.
    let held = open_dialog(&display, name, false, &hello, hold_for_the_test());
    let (window, prompt_view) = (held.window, held.prompt_view);
    window.set_armed(false);
    assert!(!window.get_hello_offer_enabled(), "{place} during the hold: expected the button off");
    window.invoke_use_hello();
    let state = (window.get_hello_waiting(), window.get_hello_offer_shown(), hello.counts());
    assert_eq!(
        state,
        (false, true, (0, 0)),
        "{place} pressed during the hold: (waiting, button, (signatures, keys made))"
    );

    let armed = open_dialog(&display, name, false, &hello, hold_over());
    let window = armed.window;
    assert_eq!(prompt_view, armed.prompt_view);
    let opened = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
        window.get_hello_offer_enabled(),
        window.get_keys_line_text().to_string(),
    );
    let expected = (false, true, true, true, prompt_view.keyboard_hint(false));
    assert_eq!(opened, expected, "{place} as it opens: (waiting, field, button, button on, line)");
    // A check starts on the window's first turn, which `open_dialog` ran: its thread asks
    // for a signature within milliseconds.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(hello.counts(), (0, 0), "{place} as it opens: expected no signature asked for");

    window.invoke_use_hello();
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    let pressed = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
        window.get_keys_line_text().to_string(),
    );
    let expected = (true, false, false, String::new());
    assert_eq!(pressed, expected, "{place} after the button: (waiting, field, button, line)");
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "{place} after the button: expected one signature asked for | received: {:?}",
        hello.counts()
    );
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// Starting Windows Hello from its button removes the password field and the button, and
/// the keyboard with them: the dialog takes the keyboard back, so Escape still refuses
/// while Windows Hello is up, and the refusal wins over its answer.
#[test]
fn escape_refuses_while_windows_hello_started_from_its_button_is_up() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let place = format!("(request {name}, opened inactive, Escape after the button)");
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog(&display, name, false, &hello, hold_over());
    opened.window.invoke_use_hello();
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "{place}: expected the check waiting on one signature | received: {:?}",
        hello.counts()
    );

    press(&opened.window, slint::platform::Key::Escape).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        hello_state(&opened),
        (true, true, true, 0),
        "{place}: expected (waiting, line stands out, visible, answers)"
    );
    hello.answer_held(Ok(()));
    let ran = opened.events.run_when_queued();
    let ended = (ran, decisions_sent(&opened), opened.window.window().is_visible());
    assert_eq!(
        ended,
        (1, (vec![Decision::Deny], false), false),
        "{place}, then Windows Hello signs: expected (results run, (decisions, a check sent), \
         visible)"
    );
}

/// An unlock whose dialog opened active starts Windows Hello on its first turn, and offers
/// no button for it.
#[test]
fn an_unlock_opened_active_starts_windows_hello_at_once() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let hello = FakeHello::with_key(&credential_of(name));
    let OpenDialog { window, dialog: _dialog, .. } =
        open_dialog(&display, name, true, &hello, Instant::now());
    let opened = (window.get_hello_waiting(), window.get_hello_offer_shown());
    assert_eq!(opened, (true, false), "(request {name}, opened active): (waiting, button)");
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}, opened active): expected one signature asked for | received: {:?}",
        hello.counts()
    );
}

/// The dialog of a key whose vault is locked does not start Windows Hello, even opened
/// active: the press of its held button approves the signature, as a click on Sign would,
/// and what Windows Hello signs goes to the agent as the answer.
#[test]
fn a_signature_starts_windows_hello_only_from_its_button_even_opened_active() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-quick-unlock.json";
    let place = format!("(request {name}, opened active)");
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();

    let held = open_dialog(&display, name, true, &hello, hold_for_the_test());
    let (window, prompt_view) = (held.window, held.prompt_view);
    window.set_armed(false);
    window.invoke_use_hello();
    assert_eq!(hello.counts(), (0, 0), "{place} pressed during the hold: expected no signature");

    let armed = open_dialog(&display, name, true, &hello, hold_over());
    let window = &armed.window;
    assert_eq!(prompt_view, armed.prompt_view);
    let opened = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
        window.get_hello_offer_enabled(),
        window.get_keys_line_text().to_string(),
    );
    let expected = (false, true, true, true, prompt_view.keyboard_hint(false));
    assert_eq!(opened, expected, "{place} as it opens: (waiting, field, button, button on, line)");
    thread::sleep(Duration::from_millis(100));
    assert_eq!(hello.counts(), (0, 0), "{place} as it opens: expected no signature asked for");

    window.invoke_use_hello();
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "{place} after the button: expected one signature asked for | received: {:?}",
        hello.counts()
    );
    let waiting = (window.get_hello_waiting(), window.get_secret_entry_shown());
    assert_eq!(waiting, (true, false), "{place} after the button: (waiting, field)");

    // The user approves Windows Hello's prompt.
    hello.answer_held(Ok(()));
    let ran = armed.events.run_when_queued();
    let sent = armed.answers.responses();
    let answered = (
        ran,
        sent.iter().map(|response| response.decision).collect::<Vec<_>>(),
        sent.first().is_some_and(|response| {
            matches!(response.quick_unlock, Some(QuickUnlockAnswer::Signed { .. }))
        }),
    );
    assert_eq!(
        answered,
        (1, vec![Decision::Approve], true),
        "{place} after Windows Hello signed: expected (results run, decisions, signature sent)"
    );
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// A press on the window under test, such as a button.
type Press = fn(&PromptWindow);

/// Opens the key dialog of the example `name` past its hold, with a Windows Hello whose
/// prompt waits for the user, starts Windows Hello with `press`, and returns once the
/// dialog asked it for a signature.
fn open_key_dialog_on_waiting_hello(
    display: &HeadlessDisplay,
    name: &str,
    press: Press,
) -> (OpenDialog, FakeHello) {
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog(display, name, true, &hello, hold_over());
    press(&opened.window);
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}, pressed): expected the check waiting on one signature | received: {:?}",
        hello.counts()
    );
    show_strip(&opened);
    (opened, hello)
}

/// In a key's dialog the press that starts Windows Hello is the approval. The burst
/// button, pressed with the password field empty, starts it too, and its answer carries
/// the burst; "Use Windows Hello" sends none.
#[test]
fn the_burst_button_uses_windows_hello_and_its_answer_carries_the_burst() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-quick-unlock.json";
    let presses: [(&str, Press, bool); 2] = [
        ("the burst button", |window| window.invoke_approve(SharedString::new(), true), true),
        ("Use Windows Hello", |window| window.invoke_use_hello(), false),
    ];
    for (button, press, burst) in presses {
        let place = format!("(request {name}, {button} with the field empty)");
        let (opened, hello) = open_key_dialog_on_waiting_hello(&display, name, press);
        hello.answer_held(Ok(()));
        let ran = opened.events.run_when_queued();
        let sent: Vec<_> = opened
            .answers
            .responses()
            .iter()
            .map(|response| {
                (
                    response.burst,
                    matches!(response.quick_unlock, Some(QuickUnlockAnswer::Signed { .. })),
                )
            })
            .collect();
        assert_eq!(
            (ran, sent),
            (1, vec![(burst, true)]),
            "{place}: expected (results run, [(burst, signature sent)])"
        );
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
}

/// The key dialog of a vault whose Touch ID the daemon asks: the dialog opens on the
/// password field with a "Use Touch ID" button, even in front, and nothing starts without
/// it. The press, or the burst button with the field empty, only tells the daemon, and waits
/// for its verdict with the time held. Windows Hello is never asked.
#[test]
fn a_touch_id_press_tells_the_daemon_and_waits_for_its_verdict() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-touch-id.json";
    let presses: [(&str, Press, bool); 2] = [
        ("the burst button", |window| window.invoke_approve(SharedString::new(), true), true),
        ("Use Touch ID", |window| window.invoke_use_hello(), false),
    ];
    for (button, press, burst) in presses {
        let place = format!("(request {name}, {button} with the field empty)");
        let hello = FakeHello::with_key(&credential_of(name));
        let opened = open_dialog(&display, name, true, &hello, hold_over());
        let window = &opened.window;
        let closed = (
            window.get_hello_waiting(),
            window.get_secret_entry_shown(),
            window.get_hello_offer_shown(),
            window.get_hello_offer_label().to_string(),
        );
        assert_eq!(
            closed,
            (false, true, true, quick_unlock::use_touch_id().to_owned()),
            "{place} as it opens: (waiting, field, button, button label)"
        );
        assert_eq!(opened.answers.responses().len(), 0, "{place} as it opens: expected no answer");

        press(window);
        redraw(&display, window).unwrap_or_else(|error| panic!("{error}"));
        let waiting = (
            window.get_hello_waiting(),
            window.get_secret_entry_shown(),
            window.get_hello_status().to_string(),
            window.get_hello_cancel_hint().to_string(),
            window.get_busy(),
        );
        let expected = (
            true,
            false,
            quick_unlock::waiting_for_touch_id().to_owned(),
            quick_unlock::cancel_touch_id_for_password().to_owned(),
            true,
        );
        assert_eq!(
            waiting, expected,
            "{place} after the press: (waiting, field, status, hint, busy)"
        );
        let sent: Vec<_> = opened
            .answers
            .responses()
            .iter()
            .map(|response| (response.decision, response.burst, response.quick_unlock.clone()))
            .collect();
        assert_eq!(
            sent,
            [(Decision::Approve, burst, Some(QuickUnlockAnswer::Pressed))],
            "{place} after the press: expected [(decision, burst, answer)]"
        );
        assert_eq!(hello.counts(), (0, 0), "{place}: expected Windows Hello never asked");

        // The user cancels the sheet: the daemon's line comes over the password field, the
        // press is not offered again, and the password goes alone.
        let cancelled = "Touch ID was cancelled.";
        opened.dialog.verdict(Verdict::Rejected { message: cancelled.into(), reason: None });
        redraw(&display, window).unwrap_or_else(|error| panic!("{error}"));
        let refused = (
            window.get_hello_waiting(),
            window.get_secret_entry_shown(),
            window.get_hello_offer_shown(),
            window.get_error().to_string(),
            window.get_busy(),
        );
        assert_eq!(
            refused,
            (false, true, false, cancelled.to_owned(), false),
            "{place} after Touch ID was cancelled: (waiting, field, button, error line, busy)"
        );
        opened.dialog.approve(&SharedString::from("open sesame"), false);
        let answers: Vec<_> = opened
            .answers
            .responses()
            .iter()
            .map(|response| {
                (
                    response.quick_unlock.is_some(),
                    response.secret.as_ref().map(|secret| secret.expose().to_owned()),
                )
            })
            .collect();
        assert_eq!(
            answers,
            [(true, None), (false, Some("open sesame".to_owned()))],
            "{place}: expected [(check sent, password sent)] for the press, then the password"
        );
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
}

/// A refusal (deny, Escape, closing the window) made while the daemon's Touch ID sheet is up
/// is kept, as for Windows Hello: it goes to the daemon at once, so a sheet that then
/// succeeds approves nothing, and the dialog ends with the daemon's verdict, whatever it is.
#[test]
fn a_refusal_while_the_touch_id_sheet_is_up_reaches_the_daemon_and_ends_the_dialog() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-touch-id.json";
    let verdicts = [
        ("the sheet succeeds", Verdict::Accepted),
        (
            "the sheet is cancelled",
            Verdict::Rejected { message: "Touch ID was cancelled.".into(), reason: None },
        ),
        ("the daemon gives up", Verdict::Cancelled),
    ];
    let mut failures = Vec::new();
    for (attempt, refuse) in refusals() {
        for (outcome, verdict) in verdicts.clone() {
            let place =
                format!("(request {name}, {attempt} while the sheet is up, then {outcome})");
            let hello = FakeHello::with_key(&credential_of(name));
            let opened = open_dialog(&display, name, true, &hello, hold_over());
            opened.window.invoke_use_hello();

            refuse(&opened);
            refuse(&opened);

            let state = (hello_state(&opened), opened.window.get_hello_cancel_hint().to_string());
            let expected =
                ((true, true, true, 2), quick_unlock::refused_waiting_for_touch_id().to_owned());
            if state != expected {
                failures.push(format!(
                    "{place}: expected ((waiting, line stands out, visible, answers), line) = \
                     {expected:?} | received: {state:?}"
                ));
            }
            opened.dialog.verdict(verdict);
            let ended = (decisions_sent(&opened), opened.window.window().is_visible());
            // The press carried the check's answer; the refusal went once, after it.
            let expected = ((vec![Decision::Approve, Decision::Deny], true), false);
            if ended != expected {
                failures.push(format!(
                    "{place}: expected ((decisions, a check answer sent), visible) = \
                     {expected:?} | received: {ended:?}"
                ));
            }
        }
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// While the daemon's Touch ID sheet is up the dialog's time waits, as it does for Windows
/// Hello, and runs again once the daemon answers.
#[test]
fn the_dialogs_time_waits_for_the_daemons_touch_id_sheet() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-touch-id.json";
    let hello = FakeHello::with_key(&credential_of(name));
    let opened = open_dialog(&display, name, true, &hello, hold_over());

    opened.window.invoke_use_hello();
    let after_timeout = opened.times_out_at + Duration::from_secs(1);
    let over = opened.dialog.deadline().is_over(after_timeout);
    let held = opened.dialog.deadline().is_held();
    assert_eq!(
        (over, held),
        (false, true),
        "(sheet up, a second past the timeout): expected (over, held)"
    );

    opened
        .dialog
        .verdict(Verdict::Rejected { message: "Touch ID was cancelled.".into(), reason: None });
    let held = opened.dialog.deadline().is_held();
    assert!(!held, "(after the verdict): expected the time to run again");
}

/// Types `text` into whatever has the keyboard, a key at a time.
fn type_text(window: &PromptWindow, text: &str) {
    for character in text.chars() {
        for event in [
            slint::platform::WindowEvent::KeyPressed { text: character.into() },
            slint::platform::WindowEvent::KeyReleased { text: character.into() },
        ] {
            window.window().dispatch_event_with_result(event).unwrap_or_else(|error| {
                panic!("(key {character:?}): expected it delivered | received: {error}")
            });
        }
    }
}

/// While the burst button would start Windows Hello (it is offered and the password field
/// is empty), it says so; with something typed it reads as usual again. The row of buttons
/// fits either way, at every height limit.
#[test]
fn the_burst_button_says_when_it_uses_windows_hello() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-quick-unlock.json";
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let with_hello = "Windows Hello \u{b7} allow ssh-keygen for 30 s";
    let plain = "Allow ssh-keygen for 30 s";
    let mut failures = Vec::new();
    for limit in limits {
        let place = format!("(request {name}, limit {limit} px)");
        let (window, _, _) = open_armed_as(&display, name, limit, true)
            .unwrap_or_else(|error| panic!("{place}: {error}"));
        let mut look = |moment: &str, expected: &str| {
            redraw(&display, &window).unwrap_or_else(|error| panic!("{place}: {error}"));
            let (shown, overflow) =
                (window.get_burst_text().to_string(), window.get_buttons_overflow());
            if shown != expected || overflow > 0.5 {
                failures.push(format!(
                    "{place} {moment}: expected the burst button to read {expected:?} and the \
                     buttons to fit | received: {shown:?}, {overflow} px too wide"
                ));
            }
        };
        look("as it opens", with_hello);
        type_text(&window, "o");
        look("with a letter typed", plain);
        press(&window, slint::platform::Key::Backspace).unwrap_or_else(|error| panic!("{error}"));
        look("with the field empty again", with_hello);
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// Windows Hello unlocked the vault, and the agent refuses the check alone because the
/// key's gate wants the master password too: its line shows over the password field, the
/// button is gone, and the password typed next is the answer.
#[test]
fn a_key_dialog_whose_windows_hello_the_agent_refuses_asks_for_the_password() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-quick-unlock.json";
    let place = format!("(request {name}, Windows Hello signed, then refused)");
    let (opened, hello) =
        open_key_dialog_on_waiting_hello(&display, name, |window| window.invoke_use_hello());
    hello.answer_held(Ok(()));
    opened.events.run_when_queued();

    let needs_password = "The vault is unlocked. This key also asks for the master password.";
    opened.dialog.verdict(Verdict::Rejected { message: needs_password.into(), reason: None });
    redraw(&display, &opened.window).unwrap_or_else(|error| panic!("{error}"));
    let refused = (
        opened.window.get_hello_waiting(),
        opened.window.get_secret_entry_shown(),
        opened.window.get_hello_offer_shown(),
        opened.window.get_error().to_string(),
    );
    let expected = (false, true, false, needs_password.to_owned());
    assert_eq!(refused, expected, "{place}: (waiting, field, button, error line)");

    opened.dialog.approve(&SharedString::from("open sesame"), false);
    let sent = opened.answers.responses();
    let answers: Vec<_> = sent
        .iter()
        .map(|response| {
            (
                response.quick_unlock.is_some(),
                response.secret.as_ref().map(|s| s.expose().to_owned()),
            )
        })
        .collect();
    assert_eq!(
        answers,
        [(true, None), (false, Some("open sesame".to_owned()))],
        "{place}: expected [(check sent, password sent)] for the check, then the password"
    );
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// A refusal while the Windows Hello of a key's dialog is up wins, as in an unlock: the
/// dialog sends only the refusal, even when Windows Hello then signs, so the agent signs
/// nothing.
#[test]
fn a_refusal_while_a_key_dialogs_windows_hello_is_up_sends_only_the_refusal() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-quick-unlock.json";
    let mut failures = Vec::new();
    for (attempt, refuse) in refusals() {
        let place = format!("(request {name}, {attempt} while Windows Hello is up, then it signs)");
        let (opened, hello) =
            open_key_dialog_on_waiting_hello(&display, name, |window| window.invoke_use_hello());
        refuse(&opened);
        if hello_state(&opened) != (true, true, true, 0) {
            failures.push(format!(
                "{place}: expected (waiting, line stands out, visible, answers) = (true, true, \
                 true, 0) | received: {:?}",
                hello_state(&opened)
            ));
        }
        hello.answer_held(Ok(()));
        let ran = opened.events.run_when_queued();
        let ended = (ran, decisions_sent(&opened), opened.window.window().is_visible());
        let expected = (1, (vec![Decision::Deny], false), false);
        if ended != expected {
            failures.push(format!(
                "{place}: expected (results run, (decisions, a check sent), visible) = \
                 {expected:?} | received: {ended:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// The notice of the example that carries one.
const EXPIRED_NOTICE: &str =
    "Quick unlock turned off after 14 days. Turn it on again once unlocked.";

/// The notice about quick unlock shows above the password field of an unlock, with or
/// without a check, and the agent's first message back replaces it for good.
#[test]
fn the_quick_unlock_notice_shows_until_the_agent_says_something_newer() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-unlock-quick-unlock-expired.json";
    let place = format!("(request {name})");
    let hello = FakeHello::new();
    let OpenDialog { window, dialog, .. } = open_dialog(&display, name, true, &hello, hold_over());
    let opened = (
        window.get_notice_shown(),
        window.get_quick_unlock_notice().to_string(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
    );
    let expected = (true, EXPIRED_NOTICE.to_owned(), true, false);
    assert_eq!(opened, expected, "{place} as it opens: (notice, its text, field, button)");

    dialog.approve(&SharedString::from("wrong"), false);
    assert!(window.get_notice_shown(), "{place} while checked: expected the notice still up");
    dialog.verdict(Verdict::Rejected {
        message: "Wrong master password. Try again.".into(),
        reason: None,
    });
    let refused = (window.get_notice_shown(), window.get_error().to_string());
    let expected = (false, "Wrong master password. Try again.".to_owned());
    assert_eq!(refused, expected, "{place} after a refusal: (notice, error line)");
    dialog.approve(&SharedString::from("right"), false);
    assert!(!window.get_notice_shown(), "{place} checked again: expected the notice gone");

    // The same line over Windows Hello, opened active and inactive.
    let with_check = "vault-quick-unlock.json";
    let mut request = example_request(with_check).unwrap_or_else(|error| panic!("{error}"));
    request.quick_unlock_notice = Some(EXPIRED_NOTICE.to_owned());
    for opened_active in [true, false] {
        let place = format!("(request {with_check} with a notice, opened active {opened_active})");
        display.forget_windows();
        let window = new_window().unwrap_or_else(|error| panic!("{place}: {error}"));
        let prompt_view = view::describe(&request);
        dress(&window, &prompt_view, view::dialog_height_limit(None), opened_active);
        window.show().unwrap_or_else(|error| panic!("{place}: {error}"));
        redraw(&display, &window).unwrap_or_else(|error| panic!("{place}: {error}"));
        let shown = (
            window.get_notice_shown(),
            window.get_hello_waiting(),
            window.get_secret_entry_shown(),
        );
        let expected = (true, opened_active, !opened_active);
        assert_eq!(shown, expected, "{place}: (notice, waiting, field)");
    }
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// One way to try to end a dialog, given the dialog under test.
type Ending = fn(&OpenDialog);

/// Closes the window as its title bar's close button does.
fn request_close(window: &PromptWindow) {
    let close = slint::platform::WindowEvent::CloseRequested;
    window
        .window()
        .dispatch_event_with_result(close)
        .unwrap_or_else(|error| panic!("(close): expected it delivered | received: {error}"));
}

/// Opens the example `name` with a Windows Hello whose prompt waits for the user, and
/// returns once the dialog asked it for a signature.
fn open_on_waiting_hello(display: &HeadlessDisplay, name: &str) -> (OpenDialog, FakeHello) {
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog(display, name, true, &hello, hold_over());
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}): expected the check waiting on one signature | received: {:?}",
        hello.counts()
    );
    show_strip(&opened);
    (opened, hello)
}

/// The Windows Hello prompt is on screen, as the fake desktop has it by default, and the
/// banner's next look turns the dialog into the strip: what the dialog's timer does a
/// moment after the check starts.
fn show_strip(opened: &OpenDialog) {
    opened.dialog.banner.follow(&opened.window, Instant::now());
    assert!(
        opened.dialog.banner.is_shown(),
        "(Windows Hello prompt on screen): expected the dialog to be a strip | received: not"
    );
}

/// What a dialog shows of Windows Hello and of its end: (waiting, cancel line stands out,
/// window visible, answers written).
fn hello_state(opened: &OpenDialog) -> (bool, bool, bool, usize) {
    (
        opened.window.get_hello_waiting(),
        opened.window.get_hello_cancel_stressed(),
        opened.window.window().is_visible(),
        opened.answers.responses().len(),
    )
}

/// The ways the user refuses: the deny button, Escape, and closing the window.
fn refusals() -> [(&'static str, Ending); 3] {
    [
        ("the deny button", |opened| opened.window.invoke_deny()),
        ("Escape", |opened| press(&opened.window, slint::platform::Key::Escape).unwrap()),
        ("closing the window", |opened| request_close(&opened.window)),
    ]
}

/// The decisions a dialog sent, and whether any answer carried a Windows Hello result.
fn decisions_sent(opened: &OpenDialog) -> (Vec<Decision>, bool) {
    let sent = opened.answers.responses();
    let decisions = sent.iter().map(|response| response.decision).collect();
    (decisions, sent.iter().any(|response| response.quick_unlock.is_some()))
}

/// While Windows Hello is up, the dialog does not end on the user's say or on its own time:
/// it cannot be sure to close Windows Hello's prompt (issue 92). A refusal (deny, Escape,
/// closing the window) is kept and the line under the waiting one says so; the time runs
/// past the timeout, counting down only near the end of the hold. Whatever Windows Hello
/// then answers, even a signature, the dialog refuses.
#[test]
fn a_refusal_while_windows_hello_is_up_wins_over_its_answer() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let user_answers = [Ok(()), Err(HelloError::Cancelled)];
    let mut failures = Vec::new();
    for (attempt, refuse) in refusals() {
        for user_answer in user_answers.clone() {
            let place = format!(
                "(request {name}, {attempt} while Windows Hello is up, then it answers \
                 {user_answer:?})"
            );
            let (opened, hello) = open_on_waiting_hello(&display, name);
            refuse(&opened);
            refuse(&opened);
            let state = (hello_state(&opened), opened.window.get_hello_cancel_hint().to_string());
            let expected = ((true, true, true, 0), quick_unlock::refused_waiting().to_owned());
            if state != expected {
                failures.push(format!(
                    "{place}: expected ((waiting, line stands out, visible, answers), line) = \
                     {expected:?} | received: {state:?}"
                ));
            }
            if hello.cancelled_while_held() != 0 {
                failures.push(format!(
                    "{place}: expected Windows Hello left alone | received: cancelled"
                ));
            }
            hello.answer_held(user_answer);
            let ran = opened.events.run_when_queued();
            let ended = (ran, decisions_sent(&opened), opened.window.window().is_visible());
            let expected = (1, (vec![Decision::Deny], false), false);
            if ended != expected {
                failures.push(format!(
                    "{place}: expected (results run, (decisions, a check sent), visible) = \
                     {expected:?} | received: {ended:?}"
                ));
            }
        }
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A refusal whose Windows Hello prompt is gone from the screen, while its call has not
/// returned, goes through once the prompt has been gone for a while: there is nothing left
/// for the user to close. A prompt still on screen keeps the refusal waiting.
#[test]
fn a_refusal_goes_through_once_the_windows_hello_prompt_is_gone() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let mut failures = Vec::new();
    for (attempt, refuse) in refusals() {
        let place = format!("(request {name}, {attempt} while Windows Hello is up)");
        let (opened, hello) = open_on_waiting_hello(&display, name);
        let refused_at = Instant::now();
        refuse(&opened);
        // On screen: the refusal waits, however long.
        let last_seen = refused_at + PROMPT_GONE_AFTER + Duration::from_secs(60);
        opened.dialog.tick(last_seen);
        if !opened.window.window().is_visible() {
            failures.push(format!(
                "{place}, prompt on screen: expected the dialog waiting | received: it ended"
            ));
        }
        // The user closed the prompt; its call has not returned.
        opened.prompt.close();
        let gone_at = last_seen;
        opened.dialog.tick(gone_at + Duration::from_secs(1));
        opened.dialog.tick(gone_at + PROMPT_GONE_AFTER - Duration::from_millis(1));
        if !opened.window.window().is_visible() {
            failures.push(format!(
                "{place}, prompt gone for less than {PROMPT_GONE_AFTER:?}: expected the dialog \
                 waiting | received: it ended"
            ));
        }
        opened.dialog.tick(gone_at + PROMPT_GONE_AFTER);
        let ended = (decisions_sent(&opened), opened.window.window().is_visible());
        let expected = ((vec![Decision::Deny], false), false);
        if ended != expected {
            failures.push(format!(
                "{place}, prompt gone for {PROMPT_GONE_AFTER:?}: expected ((decisions, a check \
                 sent), visible) = {expected:?} | received: {ended:?}"
            ));
        }
        if !wait_for(|| hello.cancelled_while_held() == 1) {
            failures.push(format!(
                "{place}, refused: expected Windows Hello's call cancelled | received: still waiting"
            ));
        }
        // A signature that arrives after it changes nothing.
        opened.events.run_when_queued();
        if opened.answers.responses().len() != 1 {
            failures.push(format!(
                "{place}, refused: expected one answer | received: {:?}",
                opened.answers.responses()
            ));
        }
    }

    // Without a refusal, a prompt that is gone changes nothing: the user may still use it.
    let (opened, _hello) = open_on_waiting_hello(&display, name);
    opened.prompt.close();
    let now = Instant::now();
    opened.dialog.tick(now);
    opened.dialog.tick(now + PROMPT_GONE_AFTER + Duration::from_secs(1));
    let state = hello_state(&opened);
    if state != (true, false, true, 0) {
        failures.push(format!(
            "(request {name}, prompt gone without a refusal): expected (waiting, line stands \
             out, visible, answers) = (true, false, true, 0) | received: {state:?}"
        ));
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// While Windows Hello holds the time, the deny button counts down the end of the hold, as
/// it counts down the timeout otherwise.
#[test]
fn the_deny_button_counts_down_the_end_of_the_hold() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let (opened, _hello) = open_on_waiting_hello(&display, name);
    let decline = opened.prompt_view.decline_label;
    let extra = Duration::from_millis(chaveiro_prompt_proto::QUICK_UNLOCK_EXTRA_MS);
    let hold_ends_at = opened.times_out_at + extra;
    let cases = [
        (opened.times_out_at + Duration::from_secs(1), decline.to_owned()),
        (hold_ends_at - Duration::from_secs(10), view::deny_label(decline, 10)),
    ];
    for (now, expected) in cases {
        opened.dialog.tick(now);
        let label = opened.window.get_deny_label();
        assert_eq!(
            label.as_str(),
            expected,
            "(request {name}, held, {:?} before the hold ends): deny button",
            hold_ends_at.saturating_duration_since(now)
        );
    }
    assert!(opened.window.window().is_visible(), "(request {name}, held): expected it shown");
}

/// The clock wakes a dialog with no Windows Hello for its countdown and its end only: not
/// at all for the first minute of a long dialog, then once a second, and never after the
/// time is up.
#[test]
fn the_clock_wakes_the_dialog_for_its_countdown_and_its_end_and_for_nothing_else() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-confirm.json";
    let shown_at = hold_over();
    let opened = open_dialog(&display, name, true, &FakeHello::new(), shown_at);
    let timeout = opened.times_out_at.saturating_duration_since(shown_at);
    let countdown = Duration::from_secs(view::COUNTDOWN_SECONDS);
    let millis = Duration::from_millis;
    let cases = [
        (Duration::ZERO, Some(timeout - countdown)),
        (millis(250), Some(timeout - countdown - millis(250))),
        (timeout - countdown, Some(millis(1_000))),
        (timeout - countdown + millis(400), Some(millis(600))),
        (timeout - millis(1_500), Some(millis(500))),
        (timeout - millis(1), Some(millis(1))),
        (timeout, None),
        (timeout + Duration::from_secs(60), None),
    ];
    for (after_shown, expected) in cases {
        let woken = opened.dialog.wake_in(shown_at + after_shown);
        assert_eq!(
            woken, expected,
            "(request {name}, {after_shown:?} into a {timeout:?} dialog): expected the next look at the clock in {expected:?} | received: {woken:?}"
        );
    }
}

/// While Windows Hello holds the time, nothing tells the dialog when the prompt leaves or
/// the check returns, so the clock looks four times a second, and the countdown with it.
#[test]
fn the_clock_watches_windows_hello_four_times_a_second_while_it_holds_the_time() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let (opened, _hello) = open_on_waiting_hello(&display, name);
    for after_timeout in [Duration::ZERO, Duration::from_secs(30)] {
        let now = opened.times_out_at + after_timeout;
        let woken = opened.dialog.wake_in(now);
        assert_eq!(
            woken,
            Some(HELLO_WATCH_EVERY),
            "(request {name}, held, {after_timeout:?} past the timeout): expected a look in {HELLO_WATCH_EVERY:?} | received: {woken:?}"
        );
    }
}

/// A dialog whose clock was never started leaves the timer alone, and one whose clock
/// runs sets it for `wake_in`, once, and again from what the timer does.
#[test]
fn the_clock_is_set_once_and_runs_down_to_the_end_of_the_dialog() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-confirm.json";
    // A dialog 1.2 s long: in its countdown from the start, so it wakes once a second.
    let shown_at = Instant::now();
    let (window, prompt_view, request) =
        open_armed_as(&display, name, view::dialog_height_limit(None), true)
            .unwrap_or_else(|error| panic!("{error}"));
    let (events, answers) = (QueuedEventLoop::default(), RecordedAnswers::default());
    let dialog = Dialog::new(
        &window,
        &request,
        &prompt_view,
        Session::new(&request, Box::new(answers.clone()), true),
        HelloSetup {
            system: Arc::new(FakeHello::new()),
            to_event_loop: events.handle(),
            prompt_on_screen: FakePromptOnScreen::default().lookup(),
            desktop: Arc::new(FakeDesktop::default()),
        },
        shown_at,
        Deadline::new(shown_at, Duration::from_millis(1_200), Duration::ZERO),
        true,
    );
    connect(&window, &dialog);
    // The clock is a thread-local that holds the dialog; a test thread that is reused must
    // not inherit it, whether the test passes or fails.
    let _stop_the_clock = StopTheClock;
    dialog.rearm_clock();
    assert!(
        !CLOCK.with(Timer::running),
        "(clock not started): expected rearm_clock to leave the timer stopped | received: running"
    );
    dialog.start_clock();
    assert!(
        CLOCK.with(Timer::running),
        "(clock started): expected the timer set | received: stopped"
    );
    // The timer runs the dialog down by itself: 1.2 s of its time, at most 1 s per step.
    let started = Instant::now();
    while CLOCK.with(Timer::running) && started.elapsed() < Duration::from_secs(5) {
        slint::platform::update_timers_and_animations();
        thread::sleep(Duration::from_millis(5));
    }
    let ended = Instant::now();
    assert!(
        !CLOCK.with(Timer::running),
        "(1.2 s dialog, after {:?}): expected the clock stopped at the end of the time | received: running",
        started.elapsed()
    );
    // The dialog's time counts from `shown_at`, taken before the window was set up, so
    // measuring from the start of this loop would come out short by the setup.
    let shown_for = ended.duration_since(shown_at);
    assert!(
        shown_for >= Duration::from_millis(1_200),
        "(1.2 s dialog): expected the clock to run until its time of 1.2 s after it was shown | received: {shown_for:?}"
    );
    assert!(
        !window.window().is_visible(),
        "(1.2 s dialog, time up): expected the window closed | received: still shown"
    );
    let answered = answers.responses().len();
    assert_eq!(
        answered, 0,
        "(1.2 s dialog, time up): expected no answer, as the daemon reads the end as none | received: {answered}"
    );
}

/// Stops the dialog's clock when dropped.
struct StopTheClock;

impl Drop for StopTheClock {
    fn drop(&mut self) {
        CLOCK.with(Timer::stop);
    }
}

/// While Windows Hello is up, the timeout does not end the dialog. Once the user cancels
/// Windows Hello without having refused, the password field is back, the time runs again,
/// and deny ends the dialog.
#[test]
fn cancelling_windows_hello_brings_the_password_field_back() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let mut failures = Vec::new();
    let place = format!("(request {name}, the timeout while Windows Hello is up)");
    let (opened, hello) = open_on_waiting_hello(&display, name);
    opened.dialog.tick(opened.times_out_at + Duration::from_secs(60));
    let state = hello_state(&opened);
    if state != (true, false, true, 0) {
        failures.push(format!(
            "{place}: expected (waiting, line stands out, visible, answers) = (true, \
                 false, true, 0) | received: {state:?}"
        ));
    }
    // The user cancels Windows Hello's prompt.
    hello.answer_held(Err(HelloError::Cancelled));
    let ran = opened.events.run_when_queued();
    let back = (
        ran,
        opened.window.get_hello_waiting(),
        opened.window.get_secret_entry_shown(),
        opened.window.get_hello_cancel_stressed(),
    );
    if back != (1, false, true, false) {
        failures.push(format!(
            "{place}, then Windows Hello cancelled: expected (results run, waiting, field, \
                 line stands out) = (1, false, true, false) | received: {back:?}"
        ));
    }
    let sent = opened.answers.responses();
    let check = sent.first().and_then(|response| response.quick_unlock.clone());
    if check != Some(QuickUnlockAnswer::Cancelled) {
        failures.push(format!(
            "{place}, then Windows Hello cancelled: expected the check sent as cancelled | \
                 received: {check:?}"
        ));
    }
    // The time runs again, with room to type the password.
    let now = Instant::now();
    opened.dialog.tick(now + deadline::AFTER_HELLO - Duration::from_secs(1));
    if !opened.window.window().is_visible() {
        failures.push(format!(
            "{place}, then Windows Hello cancelled: expected {:?} to type the password | \
                 received: the dialog ended sooner",
            deadline::AFTER_HELLO
        ));
    }
    // The daemon asks for the password, as it does after a cancelled check; deny ends it.
    opened.dialog.verdict(Verdict::Rejected {
        message: "Windows Hello was cancelled.".into(),
        reason: None,
    });
    opened.window.invoke_deny();
    let decisions: Vec<_> = opened.answers.responses().iter().map(|r| r.decision).collect();
    let ended = (decisions.clone(), opened.window.window().is_visible());
    let expected = (vec![Decision::Approve, Decision::Deny], false);
    if ended != expected {
        failures.push(format!(
            "{place}, then deny after the password field is back: expected (decisions, \
                 visible) = {expected:?} | received: {ended:?}"
        ));
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// The daemon's word still ends a dialog while Windows Hello is up: its end closing, a
/// cancelled request, and a hold that used all the time the daemon waits. (On a hang-up or
/// a superseded request the agent kills the dialog instead, which no test here can show.)
/// The dialog cancels the Windows Hello call, a best effort that may leave its prompt on
/// screen (issue 92), and a signature that arrives after it changes nothing.
#[test]
fn the_daemon_ends_the_dialog_while_windows_hello_is_up() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let endings: [(&str, Ending); 3] = [
        ("the daemon closing its end", |opened| opened.dialog.end()),
        ("a cancelled or superseded request", |opened| {
            opened.dialog.verdict(Verdict::Cancelled);
        }),
        ("the time the daemon waits running out", |opened| {
            let extra = Duration::from_millis(chaveiro_prompt_proto::QUICK_UNLOCK_EXTRA_MS);
            opened.dialog.tick(opened.times_out_at + extra);
        }),
    ];
    let mut failures = Vec::new();
    for (ending, end) in endings {
        let place = format!("(request {name}, ended by {ending})");
        let (opened, hello) = open_on_waiting_hello(&display, name);
        end(&opened);
        if opened.window.window().is_visible() {
            failures.push(format!("{place}: expected the dialog closed | received: still shown"));
        }
        if !wait_for(|| hello.cancelled_while_held() == 1) {
            failures.push(format!(
                "{place}: expected Windows Hello asked to close its prompt | received: still waiting"
            ));
        }
        opened.events.run_when_queued();
        if !opened.answers.responses().is_empty() {
            failures.push(format!(
                "{place}: expected no answer | received: {:?}",
                opened.answers.responses()
            ));
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// Opens turning quick unlock on, types the password, and returns once the dialog asked
/// Windows Hello for a signature.
fn open_enrolling(display: &HeadlessDisplay, name: &str) -> (OpenDialog, FakeHello) {
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog(display, name, true, &hello, hold_over());
    opened.dialog.approve(&SharedString::from("open sesame"), false);
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}): expected the check waiting on one signature | received: {:?}",
        hello.counts()
    );
    show_strip(&opened);
    (opened, hello)
}

/// Turning quick unlock on waits for Windows Hello too, once the password is typed: deny
/// waits and is kept, and wins over a signature that arrives afterwards.
#[test]
fn turning_quick_unlock_on_refused_while_windows_hello_is_up_sends_only_the_refusal() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock.json";
    let place = format!("(request {name})");
    let (opened, hello) = open_enrolling(&display, name);
    let line = (
        opened.window.get_hello_cancel_hint().to_string(),
        opened.window.get_hello_cancel_stressed(),
    );
    assert_eq!(
        line,
        (quick_unlock::cancel_to_go_back().to_owned(), false),
        "{place} while Windows Hello is up: (line, stands out)"
    );
    opened.window.invoke_deny();
    let waiting = (
        hello_state(&opened),
        opened.window.get_hello_cancel_hint().to_string(),
        opened.window.get_approve_enabled(),
    );
    let expected = ((true, true, true, 0), quick_unlock::refused_waiting().to_owned(), false);
    assert_eq!(
        waiting, expected,
        "{place} denied while Windows Hello is up: ((waiting, line stands out, visible, \
         answers), line, turn on enabled)"
    );
    // Turning it on signs twice, and the user approves both.
    hello.answer_held(Ok(()));
    assert!(
        wait_for(|| hello.counts() == (2, 0)),
        "{place}: expected the check waiting on its second signature | received: {:?}",
        hello.counts()
    );
    hello.answer_held(Ok(()));
    assert_eq!(opened.events.run_when_queued(), 1, "{place}: expected the check's result run");
    let ended = (decisions_sent(&opened), opened.window.window().is_visible());
    assert_eq!(
        ended,
        ((vec![Decision::Deny], false), false),
        "{place} denied, then Windows Hello signed: ((decisions, a check sent), visible)"
    );
}

/// Once the user cancels Windows Hello while turning quick unlock on, the password and the
/// cancelled check go to the daemon together.
#[test]
fn turning_quick_unlock_on_sends_the_password_with_a_cancelled_check() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock.json";
    let place = format!("(request {name})");
    let (opened, hello) = open_enrolling(&display, name);
    hello.answer_held(Err(HelloError::Cancelled));
    assert_eq!(opened.events.run_when_queued(), 1, "{place}: expected the check's result run");
    let sent = opened.answers.responses();
    let sent: Vec<_> = sent
        .iter()
        .map(|response| {
            (
                response.secret.as_ref().map(|secret| secret.expose().to_owned()),
                response.quick_unlock.clone(),
            )
        })
        .collect();
    assert_eq!(
        sent,
        [(Some("open sesame".to_owned()), Some(QuickUnlockAnswer::Cancelled))],
        "{place} after Windows Hello was cancelled: (password, check) sent"
    );
    assert!(!opened.window.get_hello_waiting(), "{place}: expected the password field back");
}

/// Sets its flag when dropped: shows that a job holding it was dropped, not kept to run
/// later.
struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The dialog's own setup hands Windows Hello's results to Slint's event loop, and drops
/// one that has no event loop left to run it in rather than failing.
#[test]
fn windows_hello_results_go_to_slint_and_are_dropped_without_an_event_loop() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let setup = HelloSetup::windows();
    let (ran, dropped) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (ran_flag, guard) = (Arc::clone(&ran), DropFlag(Arc::clone(&dropped)));
    (setup.to_event_loop)(Box::new(move || {
        let _guard = &guard;
        ran_flag.store(true, Ordering::SeqCst);
    }));
    let state = (ran.load(Ordering::SeqCst), dropped.load(Ordering::SeqCst));
    assert_eq!(
        state,
        (false, true),
        "(headless display, no event loop): expected (job ran, job dropped) = (false, true) | \
         received: {state:?}"
    );
}

#[test]
fn a_drop_flag_is_set_only_once_dropped() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dropped = Arc::new(AtomicBool::new(false));
    let flag = DropFlag(Arc::clone(&dropped));
    assert!(!dropped.load(Ordering::SeqCst), "(drop flag, kept): expected unset");
    drop(flag);
    assert!(dropped.load(Ordering::SeqCst), "(drop flag, dropped): expected set");
}

/// The examples that carry a working directory, which the folder tests walk.
const FOLDER_REQUESTS: [&str; 4] = [
    "git-signature-confirm.json",
    "git-signature-windows-folder.json",
    "git-signature-long-folder.json",
    "git-signature-wide-folder.json",
];

/// The natural height of the dialog for `request` at `height_limit`, and whether its list
/// lines were all drawn, from a window opened as the dialog opens it.
fn natural_height_of(
    display: &HeadlessDisplay,
    request: &PromptRequest,
    height_limit: f32,
) -> Result<f32, String> {
    display.forget_windows();
    let window =
        new_window().map_err(|error| format!("expected the window to open | received: {error}"))?;
    // No home folder: the line reads the same on every machine that runs the tests.
    let prompt_view = view::describe_for_home(request, None);
    dress(&window, &prompt_view, height_limit, true);
    window.show().map_err(|error| format!("expected the window shown | received: {error}"))?;
    window.invoke_report_list();
    redraw(display, &window)?;
    Ok(window.get_natural_height())
}

/// A folder takes one line of the list when short and at most two however long or wide: the
/// text is cut in its middle to a fixed number of columns, so a path of any length or of
/// wide characters cannot push the buttons down. Checked at the default height limit and at
/// the two small-screen limits, down to the 320 px floor, where these dialogs are still
/// shorter than their limit and so show how many lines the folder took.
#[test]
fn a_long_or_wide_folder_takes_at_most_one_line_more_than_a_short_one() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let load = |name: &str| {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("requests").join(name);
        read_request(Some(&file)).unwrap_or_else(|error| panic!("({name}): {error}"))
    };
    let with_folder = |name: &str, folder: Option<&str>| {
        let mut request = load(name);
        if let Some(process) = request.process.as_mut() {
            process.working_directory = folder.map(str::to_owned);
        }
        request
    };
    let height = |request: &PromptRequest, limit: f32| {
        natural_height_of(&display, request, limit).unwrap_or_else(|error| panic!("{error}"))
    };
    let huge_narrow = format!("/srv/{}", "x/".repeat(4000));
    let huge_wide = format!("/srv/{}", "\u{65e5}".repeat(4000));
    for name in ["git-signature-long-folder.json", "git-signature-wide-folder.json"] {
        let folder = load(name).process.and_then(|process| process.working_directory);
        let folder = folder.unwrap_or_default();
        assert!(
            folder.chars().count() > 40,
            "({name}): expected a path far longer than a short one | received: {folder:?}"
        );
        for limit in limits {
            let place = format!("(request {name}, limit {limit} px)");
            let without = height(&with_folder(name, None), limit);
            let short = height(&with_folder(name, Some("/srv/app")), limit);
            assert!(
                short > without + 4.0,
                "{place}: expected the list to grow by a line | received: {without} px \
                 without, {short} px with a short folder"
            );
            // One more line of the list is about 17 px. The heights are not compared with a
            // fixed number: how many lines a text wraps to depends on the machine's font.
            for (what, text) in [
                ("the fixture", folder.as_str()),
                ("8000 narrow characters", huge_narrow.as_str()),
                ("4000 wide characters", huge_wide.as_str()),
            ] {
                let tall = height(&with_folder(name, Some(text)), limit);
                assert!(
                    tall >= short && tall - short < 24.0,
                    "{place}: expected {what} to take at most one line more than a short \
                     folder | received: {short} px short, {tall} px long"
                );
            }
        }
    }
    let log = display.take_log();
    assert!(log.is_empty(), "(folder line): expected Slint to log nothing | received: {log:?}");
}

/// A certificate takes one line of the list when short and at most two however long or wide:
/// the key id and the principals are cut to a fixed number of columns, so a certificate
/// written by someone else cannot push the buttons down. Checked at the default height limit
/// and at the two small-screen limits, as the folder is. The line counts depend on the
/// machine's font, which is why this runs on Linux as well as on Windows.
#[test]
fn a_long_certificate_takes_at_most_one_line_more_than_a_short_one() {
    use chaveiro_prompt_proto::{Action as RequestedAction, LoginCertificate};

    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("requests").join("login-certificate.json");
    let base =
        read_request(Some(&file)).unwrap_or_else(|error| panic!("(login-certificate): {error}"));
    let with_certificate = |certificate: Option<LoginCertificate>| {
        let mut request = base.clone();
        if let RequestedAction::SshLogin { certificate: slot, .. } = &mut request.action {
            *slot = certificate;
        }
        request
    };
    let certificate = |key_id: String, principals: Vec<String>| LoginCertificate {
        key_id,
        principals,
        valid_before: Some(4_107_542_400),
        client_presented: false,
    };
    let height = |request: &PromptRequest, limit: f32| {
        natural_height_of(&display, request, limit).unwrap_or_else(|error| panic!("{error}"))
    };
    for limit in limits {
        let place = format!("(login-certificate, limit {limit} px)");
        let without = height(&with_certificate(None), limit);
        let short =
            height(&with_certificate(Some(certificate("ci".into(), vec!["deploy".into()]))), limit);
        assert!(
            short > without + 4.0,
            "{place}: expected the list to grow by a line | received: {without} px without, \
             {short} px with a short certificate"
        );
        for (what, key_id, principals) in [
            ("a long key id", "k".repeat(8000), vec!["deploy".to_owned()]),
            ("wide characters", "\u{65e5}".repeat(4000), vec!["\u{65e5}".repeat(4000)]),
            ("300 principals", "alice".to_owned(), (0..300).map(|n| format!("user{n}")).collect()),
            ("a key id of words", "word ".repeat(2000), vec!["word ".repeat(2000)]),
        ] {
            let tall = height(&with_certificate(Some(certificate(key_id, principals))), limit);
            assert!(
                tall >= short && tall - short < 24.0,
                "{place}: expected {what} to take at most one line more than a short \
                 certificate | received: {short} px short, {tall} px long"
            );
        }
    }
    let log = display.take_log();
    assert!(
        log.is_empty(),
        "(certificate line): expected Slint to log nothing | received: {log:?}"
    );
}

/// Every example with a folder opens at each height limit with the folder in its list and
/// the buttons inside the window, down to the 320 px floor.
#[test]
fn the_folder_line_is_in_the_list_at_every_height_limit() {
    use slint::Model;

    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let mut failures = Vec::new();
    for name in FOLDER_REQUESTS {
        for limit in limits {
            let place = format!("(request {name}, limit {limit} px)");
            match open_armed(&display, name, limit) {
                Ok((window, prompt_view)) => {
                    let has_folder =
                        prompt_view.facts.iter().any(|fact| fact.label == "Working in");
                    if !has_folder {
                        failures.push(format!(
                            "{place}: expected a Working in line | received: {:?}",
                            prompt_view.facts
                        ));
                    }
                    let shown: Vec<String> =
                        window.get_facts().iter().map(|fact| fact.label.to_string()).collect();
                    if shown.iter().filter(|label| *label == "Working in").count() != 1 {
                        failures.push(format!(
                            "{place}: expected one Working in line in the window | received: {shown:?}"
                        ));
                    }
                    let (bottom, height) =
                        (window.get_controls_bottom(), window.get_natural_height());
                    if bottom > height + 0.5 {
                        failures.push(format!(
                            "{place}: expected the buttons inside the window height {height} px | \
                             received: they end at {bottom} px"
                        ));
                    }
                }
                Err(error) => failures.push(error),
            }
            for message in display.take_log() {
                failures
                    .push(format!("{place}: expected Slint to log nothing | received: {message}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn whole_pixels_rounds_up() {
    assert_eq!(whole_pixels(459.2), 460, "(whole pixels of 459.2): expected 460");
    assert_eq!(whole_pixels(-3.0), 0, "(whole pixels of -3.0): expected 0");
}

/// One test for every request: Slint's platform is set once per thread. Each renders on
/// a screen the system does not describe, on a small laptop screen, and at the smallest
/// height limit.
#[test]
fn every_request_renders() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let failures = in_each_language(|| every_request_failures(&display));
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// What drawing every example request gets wrong, in the language of the thread.
fn every_request_failures(display: &HeadlessDisplay) -> Vec<String> {
    let mut failures = Vec::new();
    // The last is the floor a tiny work area gets: the buttons must still fit (issue 67).
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    'requests: for file in request_files() {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        for limit in limits {
            match catch_unwind(AssertUnwindSafe(|| render_request(display, &file, &name, limit))) {
                Ok(found) => failures.extend(found),
                // Slint's state after a panic cannot be trusted: stop here.
                Err(payload) => {
                    let text = payload
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| payload.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                        .unwrap_or_default();
                    failures
                        .push(format!("(request {name}): expected no panic | received: {text}"));
                    break 'requests;
                }
            }
        }
    }
    failures
}

/// Runs `work` once in each language of the catalogs, with the Slint text and the Rust text
/// in that language, and returns every failure it names, each led by the language.
fn in_each_language(work: impl Fn() -> Vec<String>) -> Vec<String> {
    Language::ALL
        .into_iter()
        .flat_map(|language| {
            chaveiro_i18n::with_language(language, &work)
                .into_iter()
                .map(move |failure| format!("[{}] {failure}", language.tag()))
        })
        .collect()
}

/// Every example is worded differently in pt-BR: its headline, buttons, warning and the
/// label of each line. An entry missing from the catalog falls back to English, and this is
/// the test that notices.
#[test]
fn every_example_request_is_worded_in_portuguese() {
    let mut failures = Vec::new();
    for file in request_files() {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let request = read_request(Some(&file)).unwrap_or_else(|error| panic!("({name}): {error}"));
        let english = chaveiro_i18n::with_language(Language::English, || {
            view::describe_for_home(&request, None)
        });
        let portuguese = chaveiro_i18n::with_language(Language::BrazilianPortuguese, || {
            view::describe_for_home(&request, None)
        });
        let same = |what: &str, english: &str, portuguese: &str| {
            (english == portuguese).then(|| {
                format!(
                    "(request {name}, {what}): expected pt-BR to differ from English | \
                     received: {english:?} in both"
                )
            })
        };
        failures.extend(same("approve button", english.approve_label, portuguese.approve_label));
        failures.extend(same("deny button", english.decline_label, portuguese.decline_label));
        // Most requests carry no warning, in either language.
        if !english.warning.is_empty() {
            failures.extend(same("warning", &english.warning, &portuguese.warning));
        }
        failures.extend(same("headline", &english.headline, &portuguese.headline));
        if english.facts.len() != portuguese.facts.len() {
            failures.push(format!(
                "(request {name}, facts): expected as many lines in pt-BR as in English | \
                 received: {} and {}",
                english.facts.len(),
                portuguese.facts.len()
            ));
        }
        for (fact_english, fact_portuguese) in english.facts.iter().zip(&portuguese.facts) {
            // A label that is a product or a term the same in both languages.
            let identical_label_is_fine = ["PIN", "Email"].contains(&fact_english.label);
            if fact_english.label == fact_portuguese.label && !identical_label_is_fine {
                failures.push(format!(
                    "(request {name}, line {:?}): expected pt-BR to word the label | received: \
                     the English",
                    fact_english.label
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
