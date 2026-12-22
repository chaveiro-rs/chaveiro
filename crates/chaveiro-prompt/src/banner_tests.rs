// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog while Windows Hello is up, with no display: the strip's layout for each action
//! and at both ends of its width, where it is placed, that it keeps itself from taking the
//! keyboard, and that the dialog comes back whatever Windows Hello answers. A refusal made
//! while the strip shows still wins; `a_refusal_while_windows_hello_is_up_wins_over_its_answer`
//! in the parent module covers its three ways, with the strip up on its fake desktop.

use chaveiro_platform::screen::{Monitor, ScreenRect};
use chaveiro_prompt::banner as banner_words;
use chaveiro_prompt::banner::MAX_COLUMNS;
use chaveiro_prompt_proto::{Action, Origin};
use slint::{LogicalPosition, PhysicalPosition};

use super::banner_window::fake::{self, FakeDesktop};
use super::*;

/// What a strip measures once drawn.
#[derive(Debug)]
struct Strip {
    width: f32,
    height: f32,
    /// The line shows whole.
    fits: bool,
    /// How far the controls reach past the width.
    overflow: f32,
}

/// Draws a strip that says `text` and measures it. Slint logs nothing while it does.
fn measure_strip(display: &HeadlessDisplay, text: &str) -> Result<Strip, String> {
    display.forget_windows();
    let window = new_window()
        .map_err(|error| format!("(strip): expected the window to open | received: {error}"))?;
    window.set_banner_text(text.into());
    window.set_banner_shown(true);
    window.show().map_err(|error| format!("(strip): expected it shown | received: {error}"))?;
    redraw(display, &window)?;
    if let Some(message) = display.take_log().first() {
        return Err(format!(
            "(strip {text:?}): expected Slint to log nothing | received: {message}"
        ));
    }
    Ok(Strip {
        width: window.get_natural_width(),
        height: window.get_natural_height(),
        fits: window.get_banner_text_fits(),
        overflow: window.get_banner_overflow(),
    })
}

/// The example `name` with the program that asked renamed to `program`.
fn request_from(name: &str, program: &str) -> PromptRequest {
    let mut request = example_request(name).or_panic();
    if let Some(process) = request.process.as_mut() {
        process.name = program.to_owned();
    }
    request
}

/// Each action Windows Hello can approve, as a request and the mode of its check, with the
/// program named `program`.
fn requests_of_every_action(program: &str) -> Vec<(&'static str, PromptRequest, QuickUnlockMode)> {
    let login = |host: Option<&str>| {
        let mut request = request_from("git-signature-vault-quick-unlock.json", program);
        request.action = Action::SshLogin {
            user: "git".into(),
            host: host.map(str::to_owned),
            host_key_fingerprint: None,
            certificate: None,
        };
        request
    };
    let unlock = QuickUnlockMode::Unlock;
    vec![
        ("unlock", request_from("vault-quick-unlock.json", program), unlock),
        (
            "turning quick unlock on",
            request_from("vault-enable-quick-unlock.json", program),
            QuickUnlockMode::Enrol,
        ),
        ("git signature", request_from("git-signature-vault-quick-unlock.json", program), unlock),
        ("SSH login to a host", login(Some("github.com")), unlock),
        ("SSH login to no known host", login(None), unlock),
        (
            "SSH login to a long host",
            login(Some("a-host-with-a-very-long-name.in.some.cluster.example.com")),
            unlock,
        ),
        ("forwarded login", request_from("forwarded-login-long-host.json", program), unlock),
    ]
}

/// The strip for every action fits its line in one row at the width it takes, with a short
/// program name and with a long one, and the long line of the longest request takes the
/// widest strip without cutting a letter. Never wider than the widest, never narrower than
/// the narrowest.
#[test]
fn the_strip_shows_its_whole_line_for_every_action_within_its_widths() {
    let display = HeadlessDisplay::install().or_panic();
    let long = "a-very-long-program-name-that-keeps-going-and-going.exe";
    let mut failures = Vec::new();
    let mut widths = Vec::new();
    for program in ["ssh-keygen.exe", long] {
        for (action, request, mode) in requests_of_every_action(program) {
            let text = banner_words::text(&request, mode);
            let place = format!("({action}, program {program:?}, line {text:?})");
            match measure_strip(&display, &text) {
                Ok(strip) => {
                    widths.push(strip.width);
                    if !(strip.fits && strip.overflow <= 0.5 && strip.height == 48.0) {
                        failures.push(format!(
                            "{place}: expected the line whole, in a row 48 px high, the controls \
                             inside the strip | received: {strip:?}"
                        ));
                    }
                }
                Err(error) => failures.push(format!("{place}: {error}")),
            }
        }
    }
    let (least, most) = (
        widths.iter().copied().fold(f32::MAX, f32::min),
        widths.iter().copied().fold(0.0_f32, f32::max),
    );
    if least < 420.0 || most > 960.0 {
        failures.push(format!(
            "(strip widths {widths:?}): expected them in 420..=960 px | received: {least} to {most}"
        ));
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A short line takes the narrowest strip, which holds the button and the line; the widest
/// line the host cuts to fits the widest strip; and letters wider than the host counted
/// are cut by the strip itself, never by running past it.
#[test]
fn the_strip_has_a_narrowest_and_a_widest_width() {
    let display = HeadlessDisplay::install().or_panic();
    let short = measure_strip(&display, "chaveiro").or_panic();
    assert!(
        (short.width - 420.0).abs() < 0.5 && short.fits,
        "(strip of one word): expected the narrowest width, 420 px, with the line whole | \
         received: {short:?}"
    );
    // A line of the widest columns, of ordinary letters: the widest the host lets through.
    let ordinary = "abcdefghijklmnopqrstuvwxyz".repeat(5)[..MAX_COLUMNS].to_owned();
    let widest = measure_strip(&display, &ordinary).or_panic();
    assert!(
        widest.fits && widest.width <= 960.0 && widest.overflow <= 0.5,
        "(strip of {MAX_COLUMNS} ordinary letters): expected the line whole within 960 px | \
         received: {widest:?}"
    );
    // The widest letters in as many columns: more than the widest strip holds.
    let wide = "W".repeat(MAX_COLUMNS);
    let cut = measure_strip(&display, &wide).or_panic();
    assert!(
        (cut.width - 960.0).abs() < 0.5 && !cut.fits && cut.overflow <= 0.5,
        "(strip of {MAX_COLUMNS} capital W): expected the widest strip, 960 px, with the line cut \
         inside it | received: {cut:?}"
    );
}

/// The dialog open on the waiting line, on `desktop`, the check waiting on its signature, and
/// the banner watching for the prompt, which is not on screen unless the desktop has it.
fn open_pending_on(
    display: &HeadlessDisplay,
    name: &str,
    desktop: FakeDesktop,
) -> (OpenDialog, FakeHello) {
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog_on(display, name, true, &hello, hold_over(), desktop);
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}): expected the check waiting on one signature | received: {:?}",
        hello.counts()
    );
    (opened, hello)
}

/// Like [`open_pending_on`], with the prompt on screen and the dialog already a strip.
fn open_waiting_on(
    display: &HeadlessDisplay,
    name: &str,
    desktop: FakeDesktop,
) -> (OpenDialog, FakeHello) {
    let (opened, hello) = open_pending_on(display, name, desktop);
    show_strip(&opened);
    (opened, hello)
}

/// Where a banner of `width` logical pixels goes at the top of `monitor`'s work area: the top
/// center, 8 logical pixels down.
fn expected_place(monitor: &Monitor, width: f32) -> PhysicalPosition {
    let scale = monitor.work.scale;
    let left = ((monitor.work.width as f32 - width * scale) / 2.0).max(0.0).round() as i32;
    PhysicalPosition::new(monitor.work.x + left, monitor.work.y + (8.0 * scale).round() as i32)
}

/// The prompt Windows Hello opens in the middle of the screen, as the fake desktop has it.
const CENTERED_PROMPT: ScreenRect = ScreenRect { x: 660, y: 300, width: 600, height: 400 };

/// The dialog of a key, which starts Windows Hello from a button and not as it opens, with
/// the check waiting.
fn open_key_pending_on(
    display: &HeadlessDisplay,
    name: &str,
    desktop: FakeDesktop,
) -> (OpenDialog, FakeHello) {
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog_on(display, name, true, &hello, hold_over(), desktop);
    opened.window.invoke_use_hello();
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}): expected a signature asked | received: {:?}",
        hello.counts()
    );
    (opened, hello)
}

/// The dialog keeps its size and place until Windows Hello's prompt is on screen, because
/// Windows centers the prompt on the window it is asked over and would open it over a strip.
/// Once the prompt shows, the window becomes the strip with the request's words, the system
/// is told not to activate it, and it sits clear of the prompt.
#[test]
fn the_dialog_becomes_a_strip_only_once_the_prompt_is_on_screen() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "git-signature-vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    desktop.state().prompt = None;
    let (opened, _hello) = open_key_pending_on(&display, name, desktop.clone());
    let start = Instant::now();
    let before = {
        let state = desktop.state();
        (
            opened.window.get_banner_shown(),
            opened.window.get_natural_width(),
            state.position,
            state.moves.len(),
            state.no_activate_asks.len(),
        )
    };
    assert_eq!(
        before,
        (false, 460.0, PhysicalPosition::new(700, 300), 0, 0),
        "(request {name}, check started, no prompt yet): expected the dialog as it was, \
         unmoved and unmarked | received: {before:?}"
    );
    let looked = opened.dialog.banner.follow(&opened.window, start);
    assert!(
        looked == Follow::Again && !opened.window.get_banner_shown(),
        "(look with no prompt): expected the dialog unchanged and another look | received: \
         {looked:?}, strip {}",
        opened.window.get_banner_shown()
    );

    desktop.state().prompt = Some(CENTERED_PROMPT);
    opened.dialog.banner.follow(&opened.window, start + Duration::from_millis(300));
    let state = desktop.state();
    let words = banner_words::text(&example_request(name).or_panic(), QuickUnlockMode::Unlock);
    let width = opened.window.get_banner_width();
    let shown = (
        opened.window.get_banner_shown(),
        opened.window.get_banner_text().to_string(),
        opened.window.get_natural_height(),
        state.position,
        state.no_activate,
    );
    let expected = (true, words, 48.0, expected_place(&state.monitors[0], width), true);
    assert_eq!(
        shown, expected,
        "(request {name}, prompt on screen): expected (strip, its line, height, position, not \
         activating) = {expected:?} | received: {shown:?}"
    );
}

/// The strip keeps clear of the prompt's rectangle: at the top when the prompt leaves room
/// above, under the prompt when it does not, and at the top all the same when the prompt
/// covers the whole area, with nowhere clear to go.
#[test]
fn the_strip_keeps_clear_of_the_prompt_when_there_is_room() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let top = |monitor: &Monitor, width: f32| expected_place(monitor, width);
    let cases = [
        ("room above", CENTERED_PROMPT, None),
        ("no room above", ScreenRect { x: 660, y: 30, width: 600, height: 400 }, Some(438)),
        (
            "a prompt that fills the area",
            ScreenRect { x: 0, y: 0, width: 1920, height: 1040 },
            None,
        ),
    ];
    for (case, prompt, below) in cases {
        let desktop = FakeDesktop::default();
        desktop.state().prompt = Some(prompt);
        let (opened, _hello) = open_waiting_on(&display, name, desktop.clone());
        let width = opened.window.get_banner_width();
        let monitor = desktop.state().monitors[0];
        let mut expected = top(&monitor, width);
        if let Some(y) = below {
            expected.y = y;
        }
        let received = desktop.state().position;
        assert_eq!(
            received, expected,
            "({case}, prompt {prompt:?}): expected the strip at {expected:?} | received: \
             {received:?}"
        );
    }
}

/// The strip goes where Windows Hello's prompt is: its monitor, with that monitor's scale,
/// even when the dialog was on another.
#[test]
fn the_strip_goes_to_the_monitor_of_the_prompt() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let second = fake::monitor(1920, 0, 2560, 1440, 1.5);
    {
        let mut state = desktop.state();
        state.monitors.push(second);
        state.prompt = Some(ScreenRect { x: 2500, y: 500, width: 600, height: 400 });
    }
    let (opened, _hello) = open_waiting_on(&display, name, desktop.clone());
    let width = opened.window.get_banner_width();
    let position = desktop.state().position;
    assert_eq!(
        position,
        expected_place(&second, width),
        "(prompt on the second monitor at 150 %): expected the strip at its top center | \
         received: {position:?}"
    );
}

/// A display narrower than the widest strip gets a strip no wider than its work area less a
/// margin on each side, with a line cut to fit, so the strip is on the display and shows its
/// line whole.
#[test]
fn a_strip_on_a_narrow_display_fits_the_display() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "git-signature-vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    // 1024 x 600 at 150 %: 682 logical pixels across, 16 of them margin.
    let small = fake::monitor(0, 0, 1024, 600, 1.5);
    {
        let mut state = desktop.state();
        state.monitors = vec![small];
        state.prompt = Some(ScreenRect { x: 200, y: 150, width: 600, height: 300 });
        state.position = PhysicalPosition::new(280, 100);
    }
    let (opened, _hello) = open_key_pending_on(&display, name, desktop.clone());
    show_strip(&opened);
    redraw(&display, &opened.window).or_panic();
    let (width, fits, overflow) = (
        opened.window.get_natural_width(),
        opened.window.get_banner_text_fits(),
        opened.window.get_banner_overflow(),
    );
    let limit = 1024.0 / 1.5 - 16.0;
    assert!(
        width <= limit + 0.5 && fits && overflow <= 0.5,
        "(1024 x 600 display at 150 %): expected a strip of at most {limit} px with its line \
         whole | received: {width} px, line whole {fits}, controls past the edge by {overflow} px, \
         line {:?}",
        opened.window.get_banner_text()
    );
    let position = desktop.state().position;
    let right_edge = position.x + (width * 1.5).round() as i32;
    assert!(
        position.x >= 0 && right_edge <= 1024,
        "(1024 x 600 display at 150 %): expected the strip inside the display | received: \
         {position:?} and {width} px wide, ending at {right_edge}"
    );
}

/// A refusal made before the prompt shows is said when the strip appears, and one made on
/// the strip is said at once, with the strip centered again for its shorter line and marked
/// again, as the system may have forgotten the mark when the window changed size.
#[test]
fn a_refusal_is_said_on_the_strip_and_the_strip_is_centered_and_marked_again() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";

    // Before the prompt.
    let desktop = FakeDesktop::default();
    desktop.state().prompt = None;
    let (opened, _hello) = open_pending_on(&display, name, desktop.clone());
    opened.window.invoke_deny();
    assert!(
        !opened.window.get_banner_shown(),
        "(refused before the prompt): expected no strip yet"
    );
    desktop.state().prompt = Some(CENTERED_PROMPT);
    opened.dialog.banner.follow(&opened.window, Instant::now());
    let line = opened.window.get_banner_text().to_string();
    assert_eq!(
        (opened.window.get_banner_shown(), line.as_str()),
        (true, quick_unlock::refused_waiting()),
        "(refused before the prompt, then the prompt shows): expected the strip saying so | \
         received: {line:?}"
    );

    // On the strip.
    let desktop = FakeDesktop::default();
    let (opened, _hello) = open_waiting_on(&display, name, desktop.clone());
    let wide = opened.window.get_banner_width();
    desktop.state().no_activate = false;
    let asks = desktop.state().no_activate_asks.len();
    opened.window.invoke_deny();
    let narrow = opened.window.get_banner_width();
    let monitor = desktop.state().monitors[0];
    let state = desktop.state();
    let received = (state.position, state.no_activate, state.no_activate_asks.len() > asks);
    let expected = (expected_place(&monitor, narrow), true, true);
    assert!(
        narrow < wide && received == expected,
        "(refused on the strip, {wide} px then {narrow} px): expected (position, marked, asked \
         again) = {expected:?} | received: {received:?}"
    );
}

/// The banner gives up on a prompt that never shows, and leaves the dialog as it is.
#[test]
fn the_banner_gives_up_waiting_for_a_prompt_that_never_shows() {
    let display = HeadlessDisplay::install().or_panic();
    let desktop = FakeDesktop::default();
    desktop.state().prompt = None;
    let (opened, _hello) = open_pending_on(&display, "vault-quick-unlock.json", desktop.clone());
    let start = Instant::now();
    let looks = [
        (Duration::from_secs(1), Follow::Again),
        (Duration::from_secs(29), Follow::Again),
        (Duration::from_secs(31), Follow::Done),
    ];
    for (after, expected) in looks {
        let said = opened.dialog.banner.follow(&opened.window, start + after);
        assert_eq!(
            said, expected,
            "(look {after:?} after the check started, no prompt): expected {expected:?} | \
             received: {said:?}"
        );
    }
    assert!(
        !opened.window.get_banner_shown() && desktop.state().moves.is_empty(),
        "(prompt never shown): expected the dialog untouched"
    );
}

/// Once the strip is up, the banner keeps the system's mark on it for a moment, then stops
/// looking.
#[test]
fn the_strip_keeps_its_mark_for_a_moment_and_then_stops_looking() {
    let display = HeadlessDisplay::install().or_panic();
    let desktop = FakeDesktop::default();
    desktop.state().prompt = None;
    let (opened, _hello) = open_pending_on(&display, "vault-quick-unlock.json", desktop.clone());
    let start = Instant::now();
    desktop.state().prompt = Some(CENTERED_PROMPT);
    opened.dialog.banner.follow(&opened.window, start);

    // The system took the mark off when the frame went: the next look puts it back.
    desktop.state().no_activate = false;
    let again = opened.dialog.banner.follow(&opened.window, start + Duration::from_millis(300));
    assert!(
        desktop.state().no_activate && again == Follow::Again,
        "(look after the strip showed): expected the mark back and another look | received: \
         marked {}, {again:?}",
        desktop.state().no_activate
    );
    let moves = desktop.state().moves.len();
    let settled = opened.dialog.banner.follow(&opened.window, start + Duration::from_secs(2));
    assert_eq!(
        (desktop.state().moves.len(), settled),
        (moves, Follow::Done),
        "(two seconds after the strip showed): expected no more moves and no more looks | \
         received: {} moves, {settled:?}",
        desktop.state().moves.len()
    );
}

/// Whether the dialog is a strip, and whether the banner watches, at each step of a check.
#[test]
fn the_banner_knows_whether_the_window_is_a_strip() {
    let display = HeadlessDisplay::install().or_panic();
    let desktop = FakeDesktop::default();
    desktop.state().prompt = None;
    let name = "vault-quick-unlock.json";
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog_on(&display, name, true, &hello, hold_over(), desktop.clone());
    let banner = &opened.dialog.banner;
    assert!(wait_for(|| hello.counts() == (1, 0)), "(request {name}): expected a signature asked");
    let waiting = (banner.is_watching(), banner.is_shown());
    desktop.state().prompt = Some(CENTERED_PROMPT);
    banner.follow(&opened.window, Instant::now());
    let strip = (banner.is_watching(), banner.is_shown());
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    let after = (banner.is_watching(), banner.is_shown());
    assert_eq!(
        (waiting, strip, after),
        ((true, false), (true, true), (false, false)),
        "(check waiting for its prompt, strip up, check ended): expected ((watching, strip), \
         ...) = ((true, false), (true, true), (false, false))"
    );
}

/// A banner starts watching once, and only where there is a banner to show.
#[test]
fn a_check_starts_one_banner_and_a_desktop_without_banners_starts_none() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let (opened, _hello) = open_pending_on(&display, name, FakeDesktop::default());
    let request = example_request(name).or_panic();
    let words = || Words::new(&request, QuickUnlockMode::Unlock);
    let twice = opened.dialog.banner.start(&opened.window, words(), Instant::now());
    assert!(!twice, "(a second start while one watches): expected it refused");

    let quiet = FakeDesktop::default();
    quiet.state().shows_banner = false;
    let banner = Banner::new(Arc::new(quiet.clone()));
    assert!(
        !banner.start(&opened.window, words(), Instant::now()) && !banner.is_watching(),
        "(desktop without banners): expected nothing watched"
    );
}

/// The real desktop shows banners on Windows only, and has no keyboard in a process with no
/// window of its own.
#[test]
fn the_system_desktop_shows_banners_only_on_windows_and_has_no_keyboard_without_a_window() {
    let _display = HeadlessDisplay::install().or_panic();
    assert_eq!(
        SystemDesktop.shows_banner(),
        cfg!(windows),
        "(system desktop): expected banners on Windows only"
    );
    assert!(
        !SystemDesktop.has_keyboard(),
        "(system desktop in a test process with no visible window): expected no keyboard"
    );
}

/// Cancelling Windows Hello before its prompt showed leaves the dialog where it was, moves
/// nothing, and still takes the keyboard back for a dialog that had it.
#[test]
fn cancelling_before_the_prompt_showed_changes_nothing_but_the_keyboard() {
    let display = HeadlessDisplay::install().or_panic();
    let desktop = FakeDesktop::default();
    desktop.state().prompt = None;
    let (opened, hello) = open_pending_on(&display, "vault-quick-unlock.json", desktop.clone());
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    let state = desktop.state();
    let seen = (
        opened.window.get_banner_shown(),
        state.position,
        state.moves.len(),
        state.no_activate_asks.len(),
        state.keyboard_taken,
    );
    assert_eq!(
        seen,
        (false, PhysicalPosition::new(700, 300), 0, 0, 1),
        "(cancelled before the prompt showed): expected (strip, position, moves, marks, keyboard \
         taken) = (false, (700, 300), 0, 0, 1) | received: {seen:?}"
    );
}

/// A check that starts right after the last one ended has the window to itself: the looks
/// that were to put the dialog back stop instead of moving it from under the new strip.
#[test]
fn a_new_check_stops_the_looks_that_put_the_last_dialog_back() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let (opened, hello) = open_waiting_on(&display, name, desktop.clone());
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    // The frame coming back has shifted the dialog, and a new check starts before the
    // looks have put it right.
    desktop.state().position = PhysicalPosition::new(692, 269);
    let request = example_request(name).or_panic();
    let started = opened.dialog.banner.start(
        &opened.window,
        Words::new(&request, QuickUnlockMode::Unlock),
        Instant::now(),
    );
    let moves = desktop.state().moves.len();
    let look = opened.dialog.banner.settle(&opened.window, 4);
    // Read under one lock: the fake desktop's lock is not reentrant.
    let (after_moves, position) = {
        let state = desktop.state();
        (state.moves.len(), state.position)
    };
    assert_eq!(
        (started, look, after_moves, position),
        (true, Follow::Done, moves, PhysicalPosition::new(692, 269)),
        "(new check within the settling looks): expected the look to end and move nothing"
    );
}

/// What Windows Hello can answer.
fn outcomes() -> Vec<(&'static str, Result<(), HelloError>)> {
    let reason = || "the system said no".to_owned();
    vec![
        ("approved", Ok(())),
        ("cancelled", Err(HelloError::Cancelled)),
        ("password preferred", Err(HelloError::PrefersPassword)),
        ("credential gone", Err(HelloError::NotFound)),
        ("unavailable", Err(HelloError::Unavailable { reason: reason() })),
        ("failed", Err(HelloError::Failed { reason: reason() })),
    ]
}

/// Whatever Windows Hello answers, the window gets its frame, its size and its place back,
/// the system's mark off it, and the keyboard if the dialog had it. The dialog stays in each
/// case: even an approval waits for the daemon's word, with a password field or without.
#[test]
fn the_dialog_comes_back_for_every_windows_hello_answer() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let mut failures = Vec::new();
    for (outcome, answer) in outcomes() {
        for had_keyboard in [true, false] {
            let place = format!("({outcome}, keyboard before: {had_keyboard})");
            let desktop = FakeDesktop::default();
            desktop.state().keyboard = had_keyboard;
            let (opened, hello) = open_waiting_on(&display, name, desktop.clone());
            let strip = opened.window.get_banner_shown();
            hello.answer_held(answer.clone());
            let ran = opened.events.run_when_queued();
            let state = desktop.state();
            let (visible, banner) =
                (opened.window.window().is_visible(), opened.window.get_banner_shown());
            let restored = (
                (strip, ran, visible, banner),
                state.position,
                state.no_activate,
                state.keyboard_taken,
                opened.window.get_natural_width(),
            );
            let expected = (
                (true, 1, true, false),
                PhysicalPosition::new(700, 300),
                false,
                usize::from(had_keyboard),
                460.0,
            );
            if restored != expected {
                failures.push(format!(
                    "{place}: expected ((strip, results run, visible, strip after), position, \
                     marked, keyboard taken, width) = {expected:?} | received: {restored:?}"
                ));
            }
            if opened.dialog.banner.is_shown() {
                failures.push(format!("{place}: expected the banner done | received: still shown"));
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

/// Turning quick unlock on goes through the same strip, with its own words, and comes back.
#[test]
fn turning_quick_unlock_on_shows_its_strip_and_gets_the_dialog_back() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-enable-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog_on(&display, name, true, &hello, hold_over(), desktop.clone());
    opened.dialog.approve(&SharedString::from("open sesame"), false);
    assert!(wait_for(|| hello.counts() == (1, 0)), "(request {name}): expected a signature asked");
    show_strip(&opened);
    let line = opened.window.get_banner_text().to_string();
    assert!(
        line.contains("turns on quick unlock") && line.ends_with("Cancel it to go back"),
        "(request {name}): expected the strip to say it turns quick unlock on and how to go back \
         | received: {line:?}"
    );
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    let state = (opened.window.get_banner_shown(), desktop.state().position);
    assert_eq!(
        state,
        (false, PhysicalPosition::new(700, 300)),
        "(request {name}, Windows Hello cancelled): expected (strip, position) back | \
         received: {state:?}"
    );
}

/// A refusal made while the strip shows is kept: the strip says so, the button stays, and
/// the window ends with the refusal when Windows Hello returns, whatever it answers.
#[test]
fn a_refusal_made_on_the_strip_wins_and_the_strip_says_so() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let mut failures = Vec::new();
    for (attempt, refuse) in refusals() {
        for (outcome, answer) in outcomes() {
            let place = format!("({attempt} on the strip, then Windows Hello: {outcome})");
            let desktop = FakeDesktop::default();
            let (opened, hello) = open_waiting_on(&display, name, desktop.clone());
            refuse(&opened);
            let kept = (
                opened.window.get_banner_shown(),
                opened.window.get_banner_text().to_string(),
                opened.window.get_banner_deny_enabled(),
                decisions_sent(&opened).0.len(),
            );
            let expected = (true, quick_unlock::refused_waiting().to_owned(), true, 0);
            if kept != expected {
                failures.push(format!(
                    "{place}: expected (strip, its line, deny enabled, answers) = {expected:?} | \
                     received: {kept:?}"
                ));
            }
            hello.answer_held(answer);
            opened.events.run_when_queued();
            let ended = (decisions_sent(&opened), opened.window.window().is_visible());
            let expected = ((vec![Decision::Deny], false), false);
            if ended != expected {
                failures.push(format!(
                    "{place}: expected ((decisions, a check sent), visible) = {expected:?} | \
                     received: {ended:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A click on the strip's deny button reaches it: where the button is drawn, a press and a
/// release refuse. The strip takes no keyboard, so this is the user's way to refuse with
/// the mouse while Windows Hello has the keys.
#[test]
fn a_click_on_the_strips_deny_button_refuses() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let (opened, _hello) = open_waiting_on(&display, name, FakeDesktop::default());
    redraw(&display, &opened.window).or_panic();
    let width = opened.window.get_natural_width();
    // Inside the button: 8 px of padding and half the 120 px button from the right edge,
    // halfway down the 48 px strip.
    let at = LogicalPosition::new(width - 8.0 - 60.0, 24.0);
    for event in [
        slint::platform::WindowEvent::PointerMoved { position: at },
        slint::platform::WindowEvent::PointerPressed {
            position: at,
            button: slint::platform::PointerEventButton::Left,
        },
        slint::platform::WindowEvent::PointerReleased {
            position: at,
            button: slint::platform::PointerEventButton::Left,
        },
    ] {
        opened.window.window().dispatch_event(event);
    }
    let line = opened.window.get_banner_text().to_string();
    assert_eq!(
        line,
        quick_unlock::refused_waiting(),
        "(click at {at:?} on a strip {width} px wide): expected the refusal kept and said | \
         received: {line:?}"
    );
}

/// Off Windows, or wherever the desktop shows no banner, the dialog stays as it is: no
/// strip, no move, no mark, and a refusal while Windows Hello is up still waits.
#[test]
fn without_a_desktop_that_shows_banners_the_dialog_stays_as_it_is() {
    let display = HeadlessDisplay::install().or_panic();
    let name = "vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    desktop.state().shows_banner = false;
    let (opened, hello) = open_pending_on(&display, name, desktop.clone());
    opened.window.invoke_deny();
    let state = desktop.state();
    let seen = (
        opened.window.get_banner_shown(),
        opened.window.get_natural_width(),
        state.moves.len(),
        state.no_activate_asks.len(),
        opened.window.get_hello_cancel_hint().to_string(),
    );
    let expected = (false, 460.0, 0, 0, quick_unlock::refused_waiting().to_owned());
    assert_eq!(
        seen, expected,
        "(request {name}, no banners on this desktop): expected (strip, width, moves, marks, \
         line) = {expected:?} | received: {seen:?}"
    );
    drop(state);
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    assert_eq!(
        decisions_sent(&opened).0,
        vec![Decision::Deny],
        "(request {name}, refused, then Windows Hello cancelled): expected the refusal sent"
    );
}

/// The request's origin and action choose the words, from the same request the dialog shows:
/// a forwarded login names the machine and not the local ssh.
#[test]
fn the_strip_names_the_machine_a_forwarded_login_comes_from() {
    let request = request_from("forwarded-login-long-host.json", "ssh.exe");
    let Origin::Forwarded { .. } = request.origin else {
        panic!(
            "(forwarded-login-long-host.json): expected a forwarded origin | received: {:?}",
            request.origin
        );
    };
    let line = banner_words::text(&request, QuickUnlockMode::Unlock);
    assert!(
        line.contains("forwarded from") && !line.contains("(ssh)"),
        "(forwarded login): expected the line to name where it came from, not the local ssh | \
         received: {line:?}"
    );
}

/// Taking the frame off makes the system keep the window's contents where they are, so the
/// window lands a title bar's height off its place: the strip's next look puts it back, and
/// leaves it alone once it is there.
#[test]
fn the_strip_goes_back_to_its_place_when_the_frame_going_off_shifted_it() {
    let display = HeadlessDisplay::install().or_panic();
    let desktop = FakeDesktop::default();
    let (opened, _hello) = open_waiting_on(&display, "vault-quick-unlock.json", desktop.clone());
    let wanted = desktop.state().position;
    desktop.state().position = PhysicalPosition::new(wanted.x + 8, wanted.y + 31);
    opened.dialog.banner.follow(&opened.window, Instant::now());
    let after_shift = desktop.state().position;
    assert_eq!(
        after_shift, wanted,
        "(strip shifted by the frame's size): expected the next look to put it back | \
         received: {after_shift:?}"
    );
    let moves = desktop.state().moves.len();
    opened.dialog.banner.follow(&opened.window, Instant::now());
    assert_eq!(
        desktop.state().moves.len(),
        moves,
        "(strip in its place): expected the next look to move nothing"
    );
}

/// The frame comes back after the window was moved to where the dialog was, which shifts it
/// the other way: the looks after the dialog came back put it right, a few times, then stop.
#[test]
fn the_dialog_goes_back_to_its_place_when_the_frame_coming_back_shifted_it() {
    let display = HeadlessDisplay::install().or_panic();
    let desktop = FakeDesktop::default();
    let (opened, hello) = open_waiting_on(&display, "vault-quick-unlock.json", desktop.clone());
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    let place = PhysicalPosition::new(700, 300);
    assert_eq!(desktop.state().position, place, "(dialog back): expected its place at once");
    desktop.state().position = PhysicalPosition::new(692, 269);
    let banner = &opened.dialog.banner;
    let first = banner.settle(&opened.window, 4);
    assert_eq!(
        (desktop.state().position, first),
        (place, Follow::Again),
        "(dialog shifted by the returning frame, 4 looks left): expected it back and another \
         look | received: {:?}, {first:?}",
        desktop.state().position
    );
    let moves = desktop.state().moves.len();
    let last = banner.settle(&opened.window, 1);
    assert_eq!(
        (desktop.state().moves.len(), last),
        (moves, Follow::Done),
        "(dialog in its place, last look): expected nothing moved and no more looks | \
         received: {} moves, {last:?}",
        desktop.state().moves.len()
    );
    let after = banner.settle(&opened.window, 4);
    assert_eq!(after, Follow::Done, "(after the last look): expected nothing left to look at");
}
