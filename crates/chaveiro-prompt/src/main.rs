// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-prompt` executable: one request, one window, one answer.

// A dialog has no use for a console window; the daemon reads its pipes either way.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use chaveiro_peercred::ProcessInfo;
use chaveiro_platform::hello;
use chaveiro_platform::memory::{HardeningScope, harden_process};
use chaveiro_platform::screen;
use chaveiro_platform::secure_input::SecureInput;
use chaveiro_prompt::arguments::{self, Invocation};
use chaveiro_prompt::attention;
use chaveiro_prompt::deadline::Deadline;
use chaveiro_prompt::grace::{self, Grace, Input};
use chaveiro_prompt::quick_unlock::{self, Checks, HelloSystem, WindowsHello};
use chaveiro_prompt::session::{Session, Step};
use chaveiro_prompt::timings::{self, Timings};
use chaveiro_prompt::view::{self, PromptView};
use chaveiro_prompt_proto::{
    PROTOCOL_VERSION, PromptRequest, QuickUnlock, QuickUnlockAnswer, QuickUnlockMode, Secret,
    Verdict, read_message,
};
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{
    CloseRequestResponse, ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel,
};

/// The window, generated from `ui/prompt.slint`.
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

use ui::PromptWindow;

mod banner_window;
use banner_window::{Banner, Desktop, FOLLOW_EVERY, Follow, SETTLE_LOOKS, SystemDesktop, Words};

// The window's: both turn macOS secure event input on for their secret fields alike.
#[path = "../../chaveiro-gui/src/secret_typing.rs"]
mod secret_typing;

// The display is chaveiro-gui's: both windows render headless the same way.
#[cfg(test)]
#[path = "../../chaveiro-gui/src/headless_display.rs"]
mod headless_display;
#[cfg(test)]
mod headless_tests;
// The library's fake Windows Hello: its test-only items are not in the library linked here.
#[cfg(test)]
#[allow(dead_code, reason = "the dialog's tests use only part of the fake")]
#[path = "quick_unlock/fake.rs"]
mod hello_fake;
#[cfg(test)]
use chaveiro_prompt::quick_unlock::HelloKey;

const EXIT_USAGE: u8 = 2;

/// How often a dialog that waits for Windows Hello looks at the clock. Nothing tells it
/// when the prompt leaves the screen or the check returns, and a hold that ends moves the
/// deadline earlier, so it asks four times a second, and a deadline that moved is met at
/// most this late. Otherwise the dialog wakes only for the moments in
/// [`view::label_changes_in`].
const HELLO_WATCH_EVERY: Duration = Duration::from_millis(250);

thread_local! {
    /// The dialog's clock, on the window's thread: see [`Dialog::rearm_clock`].
    static CLOCK: Timer = Timer::default();
}

fn main() -> ExitCode {
    // First thing: a library loaded from here on comes from System32, never from the
    // working directory or PATH. Best effort; nothing to report from this program.
    let _ = chaveiro_platform::mitigation::restrict_library_search();
    // Before anything that can panic: the default hook would print the message, and with it
    // whatever value the program was holding.
    chaveiro_platform::panic_report::install();
    match arguments::parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            print!("{}", arguments::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("chaveiro-prompt {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Ask { request_file }) => match ask(request_file.as_deref()) {
            Ok(()) => ExitCode::SUCCESS,
            // Any failure is a non-zero exit, which the daemon counts as a denial.
            Err(message) => {
                eprintln!("chaveiro-prompt: {message}");
                ExitCode::FAILURE
            }
        },
        Err(message) => {
            eprintln!("chaveiro-prompt: {message}\n\n{}", arguments::USAGE);
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Shows one request and sees it through to the end.
fn ask(request_file: Option<&Path>) -> Result<(), String> {
    // The passphrase passes through this process: keep it out of dumps and out of the
    // reach of the user's other programs for as long as it is here. The daemon starts the
    // dialog with the process and first thread already restricted; this covers the
    // threads it starts later.
    let mut timings = startup_timings();
    let mut mark = |phase| {
        if let Some(timings) = timings.as_mut() {
            timings.mark(phase, Instant::now());
        }
    };
    let _hardening = harden_process(HardeningScope::Leaf);
    mark("harden");

    let request = read_request(request_file)?;
    let received = Instant::now();
    mark("request");
    if request.version > PROTOCOL_VERSION {
        return Err(format!(
            "(request version): expected at most {PROTOCOL_VERSION} | received: {}",
            request.version
        ));
    }

    // Decided before the window exists, because it shapes how the window is shown: for a
    // request nobody is waiting for it must open without becoming the active window. The
    // system otherwise activates a new window whenever the user has been idle for a few
    // seconds, and what they type next lands in the dialog. Where the toolkit cannot open
    // a window inactive (X11, Wayland) this changes nothing.
    let takes_keyboard = attention::requester_to_follow(&request).is_some_and(user_is_waiting_for);
    mark("focus decision");
    // What is being approved stays out of screenshots and screen sharing, for this window
    // and the Windows Hello banner alike, unless the agent says `[agent]
    // allow_screen_capture` lets them show it. Windows and macOS honour this; X11 and
    // Wayland have no such call.
    let protected = !chaveiro_platform::capture::screen_capture_allowed();
    slint::BackendSelector::new()
        .with_winit_window_attributes_hook(move |attributes| {
            attributes.with_active(takes_keyboard).with_content_protected(protected)
        })
        .select()
        .map_err(|error| format!("(window backend): expected winit | received: {error}"))?;
    mark("backend");

    // The daemon says which language to speak in the environment; without it, the system's.
    chaveiro_i18n::use_detected_language(None);
    let window = PromptWindow::new()
        .map_err(|error| format!("(window): expected it to open | received: {error}"))?;
    chaveiro_prompt::select_slint_language();
    mark("PromptWindow::new");
    let prompt_view = view::describe(&request);
    let work_area = screen::active_work_area();
    mark("work area");
    dress(
        &window,
        &prompt_view,
        view::dialog_height_limit(work_area.as_ref().map(screen::WorkArea::logical_height)),
        takes_keyboard,
    );
    mark("dress");
    // The lines under `if` and `for` in the window exist only once it is shown: until then
    // its height leaves them out, and the list cannot tell whether it scrolls. The window
    // appears on screen with its first frame, after the position below is set.
    window.show().map_err(|error| format!("(window): expected it to show | received: {error}"))?;
    mark("show");
    place_keyboard(&window, &prompt_view);
    // Open where the user is looking, not where the system stacks new windows.
    if let Some(area) = work_area {
        let (x, y) = area.dialog_position(window.get_natural_width(), window.get_natural_height());
        window.window().set_position(slint::PhysicalPosition::new(x, y));
    }
    mark("position");

    let timeout = Duration::from_millis(request.timeout_ms);
    let from_daemon = request_file.is_none();
    let dialog = Dialog::new(
        &window,
        &request,
        &prompt_view,
        Session::new(&request, Box::new(io::stdout()), from_daemon),
        HelloSetup::windows(),
        Instant::now(),
        Deadline::new(received, timeout, Duration::from_millis(request.quick_unlock_extra_ms())),
        takes_keyboard,
    );
    connect(&window, &dialog);

    // Shows the time left on the deny button and ends the dialog once it is up. The daemon
    // gives up at the same moment; closing here saves it from killing a window nobody can
    // answer any more. While Windows Hello is up the time waits: see `deadline`.
    dialog.start_clock();
    dialog.tick(Instant::now());

    // Approving input is held back for a moment after the window appears, and keys again
    // each time it becomes the active window. One timer shows when the hold ends; starting
    // it again moves that moment.
    let hold_timer = Rc::new(Timer::default());
    // macOS secure event input while the password field has the keyboard and the dialog is
    // the active window: a dialog opened in the background focuses its field all the same.
    let secure_input = Rc::new(RefCell::new(SecureInput::default()));
    window.on_secret_typing(secret_typing::secret_typing_handler(&secure_input));
    let _gone_field_watch = secret_typing::watch_for_gone_fields(&secure_input);
    window.window().on_winit_window_event({
        let dialog = Arc::clone(&dialog);
        let hold_timer = Rc::clone(&hold_timer);
        let window_activity = secret_typing::window_activity_handler(&secure_input);
        move |_, event| {
            if let WindowEvent::Focused(active) = event {
                window_activity(*active);
                if *active {
                    dialog.grace().window_activated(Instant::now());
                    dialog.show_hold(&hold_timer);
                }
            }
            EventResult::Propagate
        }
    });
    window.on_key_seen({
        let dialog = Arc::clone(&dialog);
        let hold_timer = Rc::clone(&hold_timer);
        move |key| {
            // Shown before the window goes on to judge this very key.
            if dialog.grace().key_seen(key.as_str(), Instant::now()) {
                dialog.show_hold(&hold_timer);
            }
        }
    });

    // Runs on the first turn of the event loop, when the window exists and its first frame
    // is about to be drawn: the hold counts from here, not from setting the window up.
    Timer::single_shot(Duration::ZERO, {
        let dialog = Arc::clone(&dialog);
        let hold_timer = Rc::clone(&hold_timer);
        move || {
            if let Some(mut timings) = timings {
                timings.mark("first turn", Instant::now());
                timings.write_report(&mut io::stderr());
            }
            dialog.grace().restart(Instant::now());
            dialog.show_hold(&hold_timer);
            if takes_keyboard {
                // The window stays on top either way; without the keyboard it waits for a click.
                let _ = screen::take_keyboard();
            }
            // After the window took the keyboard.
            dialog.opened();
        }
    });

    if from_daemon {
        listen_for_verdicts(&dialog)?;
    }

    let ran =
        window.run().map_err(|error| format!("(window): expected it to run | received: {error}"));
    // The dialog is answered or gone: the keyboard is the other programs' again.
    secure_input.borrow_mut().release();
    // However the event loop ended, Windows is asked to close Windows Hello's prompt, a
    // best effort (issue 92).
    dialog.abandon_check();
    ran?;
    let failure = dialog.failure.lock().unwrap_or_else(PoisonError::into_inner).take();
    failure.map_or(Ok(()), Err)
}

/// Timings of this run's startup, when [`timings::ENV_VAR`] asks for them.
fn startup_timings() -> Option<Timings> {
    let started = Instant::now();
    let value = std::env::var(timings::ENV_VAR).ok();
    let mut timings = Timings::from_env_value(value.as_deref(), started)?;
    // Read only once asked: a few system calls the dialog otherwise has no use for. Only
    // Windows reports the start of a process as a wall-clock time.
    if cfg!(windows)
        && let Some(created) =
            ProcessInfo::of(std::process::id()).ok().and_then(|process| process.start_time)
    {
        timings.set_process_age(timings::age_of_filetime(created, SystemTime::now()));
    }
    Some(timings)
}

/// Whether the program in front of the user is `requester` or one that started it. A
/// requester that is gone, or cannot be read, counts as nobody waiting.
fn user_is_waiting_for(requester: u32) -> bool {
    // Read only when the requester itself is not in front.
    let ancestors = std::iter::once_with(|| {
        ProcessInfo::of(requester)
            .map(|process| process.ancestors(attention::LINEAGE_LIMIT))
            .unwrap_or_default()
    })
    .flatten()
    .map(|ancestor| ancestor.process_id);
    attention::user_is_waiting(screen::foreground_process_id(), requester, ancestors, || {
        screen::console_is_in_front(requester)
    })
}

fn read_request(request_file: Option<&Path>) -> Result<PromptRequest, String> {
    let request = match request_file {
        Some(path) => {
            let file = File::open(path).map_err(|error| {
                format!(
                    "(request file): expected a readable file at {} | received: {error}",
                    path.display()
                )
            })?;
            read_message(&mut BufReader::new(file))
        }
        None => read_message(&mut io::stdin().lock()),
    };
    match request {
        Ok(Some(request)) => Ok(request),
        Ok(None) => Err("(request): expected one JSON line | received: end of input".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// Tells the host what of the list the shown window has on screen, then puts the keyboard
/// where `prompt_view` starts it: on the list, on the deny button, or on the window's own
/// first control. The headless tests open the window through here too.
fn place_keyboard(window: &PromptWindow, prompt_view: &PromptView) {
    window.invoke_report_list();
    if prompt_view.starts_on_list(window.get_facts_scroll(), window.get_upper_scrolls()) {
        window.invoke_focus_list();
        window.set_keys_hint(prompt_view.keyboard_hint(true).into());
    } else if prompt_view.starts_on_deny() {
        window.invoke_focus_deny();
    }
}

/// Hands what the user does in `window` to `dialog`. The headless tests connect the window
/// here too.
fn connect(window: &PromptWindow, dialog: &Arc<Dialog>) {
    window.on_approve({
        let dialog = Arc::clone(dialog);
        move |secret, burst| dialog.approve(&secret, burst)
    });
    window.on_deny({
        let dialog = Arc::clone(dialog);
        move || dialog.deny()
    });
    window.on_use_hello({
        let dialog = Arc::clone(dialog);
        move || dialog.use_hello()
    });
    window.window().on_close_requested({
        let dialog = Arc::clone(dialog);
        move || {
            if dialog.waits_for_hello() {
                return CloseRequestResponse::KeepWindowShown;
            }
            dialog.deny();
            CloseRequestResponse::HideWindow
        }
    });
}

/// Fills the window with `prompt_view`, no taller than `height_limit`, before it shows.
/// `opened_active` is whether it opens as the active window, which decides whether an
/// unlock starts Windows Hello at once. The headless tests dress the window here too.
fn dress(window: &PromptWindow, prompt_view: &PromptView, height_limit: f32, opened_active: bool) {
    show_view(window, prompt_view, opened_active);
    // Held from the first frame; the first turn of the event loop starts the clock.
    window.set_armed(false);
    window.set_keys_armed(false);
    window.set_height_limit(height_limit);
    let list_reading = Arc::new(Mutex::new(view::ListReading::default()));
    window.on_list_moved({
        let window = window.as_weak();
        move |offset, visible, total| {
            let read = list_reading
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .observe(offset, visible, total);
            if let Some(window) = window.upgrade() {
                window.set_read_to_end(read);
            }
        }
    });
}

fn show_view(window: &PromptWindow, prompt_view: &PromptView, opened_active: bool) {
    window.set_headline(prompt_view.headline.as_str().into());
    window.set_subject(prompt_view.subject.as_str().into());
    window.set_subject_wraps(prompt_view.subject_wraps);
    window.set_emblem(match prompt_view.emblem {
        view::Emblem::Key => ui::Emblem::Key,
        view::Emblem::Vault => ui::Emblem::Vault,
        view::Emblem::Caution => ui::Emblem::Caution,
    });
    let facts: Vec<ui::Fact> = prompt_view
        .facts
        .iter()
        .map(|fact| ui::Fact {
            label: fact.label.into(),
            value: fact.value.as_str().into(),
            caution: fact.caution,
        })
        .collect();
    window.set_facts(ModelRc::new(VecModel::from(facts)));
    window.set_warning(prompt_view.warning.as_str().into());
    window.set_ask_secret(prompt_view.secret_label.is_some());
    window.set_secret_label(prompt_view.secret_label.as_deref().unwrap_or_default().into());
    window.set_secret_shown(prompt_view.secret_shown);
    window.set_confirm_label(prompt_view.confirm_label.as_deref().unwrap_or_default().into());
    window.set_mismatch_error(view::new_passwords_differ().into());
    window.set_quick_unlock_notice(prompt_view.quick_unlock_notice.as_str().into());
    window.set_deny_label(prompt_view.decline_label.into());
    let choices: Vec<SharedString> =
        prompt_view.retention.iter().map(|option| option.label.as_str().into()).collect();
    window.set_retention_choices(ModelRc::new(VecModel::from(choices)));
    window.set_retention_index(i32::try_from(prompt_view.retention_default).unwrap_or(0));
    window.set_approve_label(prompt_view.approve_label.into());
    window.set_burst_label(prompt_view.burst_label.as_deref().unwrap_or_default().into());
    window
        .set_burst_hello_label(prompt_view.burst_hello_label.as_deref().unwrap_or_default().into());
    window.set_session_label(prompt_view.session_label.as_deref().unwrap_or_default().into());
    window.set_must_read_to_end(prompt_view.must_read_to_end());
    window.set_read_to_end_hint(prompt_view.read_to_end_hint().into());
    // Until the window is shown nobody knows whether the list scrolls; see `ask`.
    window.set_keys_hint(prompt_view.keyboard_hint(false).into());
    // An unlock with Windows Hello opens on it when the window opens active, and the first
    // turn of the event loop starts it; otherwise, and always for the use of a key, it
    // opens on the password field, with a button that starts Windows Hello.
    window.set_hello_status(quick_unlock::waiting().into());
    let opens_on_hello = prompt_view.opens_on_hello(opened_active);
    window.set_hello_waiting(opens_on_hello);
    if opens_on_hello {
        window.set_hello_cancel_hint(quick_unlock::cancel_for_password().into());
        // No key does anything while Windows Hello is up; the line above the buttons says
        // what to do.
        window.set_keys_hint(SharedString::new());
    }
    let offer = prompt_view.offers_hello_button(opened_active);
    let offer_label = match (offer, prompt_view.offers_touch_id) {
        (false, _) => "",
        (true, false) => quick_unlock::use_hello(),
        (true, true) => quick_unlock::use_touch_id(),
    };
    window.set_hello_offer_label(offer_label.into());
    window.set_hold_hint(view::hold_hint().into());
    window.set_key_hold_hint(view::key_hold_hint().into());
}

/// Reads the daemon's verdicts on a thread of their own and hands each to the window.
fn listen_for_verdicts(dialog: &Arc<Dialog>) -> Result<(), String> {
    let dialog = Arc::clone(dialog);
    thread::Builder::new()
        .name("verdicts".to_owned())
        .spawn(move || {
            loop {
                let verdict = read_message::<Verdict>(&mut io::stdin().lock());
                let last = !matches!(verdict, Ok(Some(_)));
                let dialog = Arc::clone(&dialog);
                let posted = slint::invoke_from_event_loop(move || match verdict {
                    Ok(Some(verdict)) => dialog.verdict(verdict),
                    // The daemon closed its end: the request needs no answer any more.
                    Ok(None) => dialog.end(),
                    Err(error) => dialog.fail(error.to_string()),
                });
                if last || posted.is_err() {
                    break;
                }
            }
        })
        .map(drop)
        .map_err(|error| format!("(verdict thread): expected it to start | received: {error}"))
}

/// Where the answers go: the daemon's pipe, or a buffer in the tests.
type Answers = Box<dyn Write + Send>;

/// The window and the session behind it.
struct Dialog {
    window: slint::Weak<PromptWindow>,
    session: Mutex<Session<Answers>>,
    /// When approving input starts to count; see [`grace`].
    grace: Mutex<Grace>,
    /// When the dialog ends unanswered; see [`chaveiro_prompt::deadline`].
    deadline: Mutex<Deadline>,
    /// Set once the user refused (deny, Escape, closing the window) while Windows Hello was
    /// up: the refusal waits for the check, and wins over whatever it answers. Holds the
    /// last moment a Windows Hello prompt was seen on screen since; see
    /// [`Dialog::hello_prompt_gone`].
    refusal: Mutex<Option<Instant>>,
    /// The word on the button that refuses, before the countdown is added to it.
    decline_label: &'static str,
    /// What the line under the buttons says once the password field is up.
    keys_hint: String,
    /// True when Windows Hello starts as the window opens; see [`PromptView::opens_on_hello`].
    starts_hello: bool,
    /// Why the prompter failed, when it did.
    failure: Mutex<Option<String>>,
    /// The request's Windows Hello check, when it carries one.
    hello: Option<HelloRun>,
    /// The window as a banner while Windows Hello is up; see [`banner_window`].
    banner: Banner,
    /// True from the press of a Touch ID button until the daemon's verdict: the daemon's
    /// sheet is up, and the dialog's time waits for it as it does for Windows Hello.
    asking_daemon: std::sync::atomic::AtomicBool,
    /// The clock runs: [`Dialog::start_clock`] was called. The tests that drive the dialog
    /// with a clock of their own never start it.
    clock_started: std::sync::atomic::AtomicBool,
}

/// Work for the window's event loop, handed over from another thread.
type EventLoopJob = Box<dyn FnOnce() + Send>;

/// Hands an [`EventLoopJob`] to the window's event loop.
type ToEventLoop = Arc<dyn Fn(EventLoopJob) + Send + Sync>;

/// Says whether a Windows Hello prompt is on screen now, from read-only window queries.
type PromptLookup = Arc<dyn Fn() -> bool + Send + Sync>;

/// How long a refusal waits once no Windows Hello prompt is on screen while the check is
/// still pending: the prompt was closed and the call has not returned yet, or it never
/// showed. Long enough for a prompt that is still opening to appear.
const PROMPT_GONE_AFTER: Duration = Duration::from_secs(3);

/// Where a request's Windows Hello check runs, how its result gets from the check's thread
/// to the window's event loop, how the dialog tells whether its prompt is on screen, and
/// the desktop its banner is placed on. The tests replace all four.
struct HelloSetup {
    system: Arc<dyn HelloSystem>,
    to_event_loop: ToEventLoop,
    prompt_on_screen: PromptLookup,
    desktop: Arc<dyn Desktop>,
}

impl HelloSetup {
    /// Windows Hello, its results handed to Slint's event loop.
    fn windows() -> Self {
        Self {
            system: Arc::new(WindowsHello),
            // An event loop that is gone has no window left to show the result in.
            to_event_loop: Arc::new(|job| {
                let _ = slint::invoke_from_event_loop(job);
            }),
            prompt_on_screen: Arc::new(hello::prompt_on_screen),
            desktop: Arc::new(SystemDesktop),
        }
    }
}

/// A Windows Hello check and the runs of it so far.
struct HelloRun {
    check: QuickUnlock,
    system: Arc<dyn HelloSystem>,
    to_event_loop: ToEventLoop,
    prompt_on_screen: PromptLookup,
    checks: Mutex<Checks>,
    /// What the banner says while this check runs.
    banner_words: Words,
}

impl HelloRun {
    fn checks(&self) -> std::sync::MutexGuard<'_, Checks> {
        self.checks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Puts the waiting line in the password field's place. `cancel_hint` says what Cancel does
/// meanwhile; no key does anything, so the line under the buttons is empty.
fn show_waiting(window: &PromptWindow, cancel_hint: &str) {
    window.set_hello_cancel_hint(cancel_hint.into());
    window.set_hello_waiting(true);
    window.set_keys_hint(SharedString::new());
}

/// The `HWND` of `window`, which Windows Hello puts its prompt over. `None` elsewhere.
fn window_handle(window: &PromptWindow) -> Option<u64> {
    window
        .window()
        .with_winit_window(|winit| match winit.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(handle) => u64::try_from(handle.hwnd.get()).ok(),
            _ => None,
        })
        .flatten()
}

impl Dialog {
    /// The dialog for `request` in `window`, shown as `prompt_view` at `shown_at`, where the
    /// hold starts, and opened active or not (`opened_active`); it ends unanswered at
    /// `deadline`. `session` writes the answers. A Windows Hello check runs as `hello`
    /// says.
    #[expect(clippy::too_many_arguments, reason = "one dialog needs all of it")]
    fn new(
        window: &PromptWindow,
        request: &PromptRequest,
        prompt_view: &PromptView,
        session: Session<Answers>,
        hello: HelloSetup,
        shown_at: Instant,
        deadline: Deadline,
        opened_active: bool,
    ) -> Arc<Self> {
        let desktop = hello.desktop;
        Arc::new(Self {
            window: window.as_weak(),
            session: Mutex::new(session),
            grace: Mutex::new(Grace::new(shown_at)),
            deadline: Mutex::new(deadline),
            refusal: Mutex::new(None),
            decline_label: prompt_view.decline_label,
            keys_hint: prompt_view.keyboard_hint(false),
            starts_hello: prompt_view.opens_on_hello(opened_active),
            failure: Mutex::new(None),
            hello: request.quick_unlock.clone().map(|check| HelloRun {
                banner_words: Words::new(request, check.mode),
                check,
                system: hello.system,
                to_event_loop: hello.to_event_loop,
                prompt_on_screen: hello.prompt_on_screen,
                checks: Mutex::new(Checks::new()),
            }),
            banner: Banner::new(desktop),
            asking_daemon: std::sync::atomic::AtomicBool::new(false),
            clock_started: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn approve(self: &Arc<Self>, secret: &SharedString, burst: bool) {
        let Some(window) = self.window.upgrade() else { return };
        // The window disables its approving buttons and swallows Enter during the hold, so
        // this only catches what gets past them. It cannot tell a click from a key, so it
        // enforces the part of the hold that covers both. The answer is dropped, not kept:
        // the user presses Enter again, and what they typed stays.
        if !self.grace().admits(Input::ApproveByClick, Instant::now()) {
            return;
        }
        // The window disables approving while Windows Hello is up; this catches the rest.
        if self.hello_pending() {
            return;
        }
        // Which button: it goes with the answer, a Windows Hello check's too.
        let session = window.get_session_chosen();
        self.session().choose_sign_session(session);
        // In the dialog of a key, the burst button pressed with the password field empty
        // uses Windows Hello as "Use Windows Hello" would, and its answer carries the burst:
        // the press approves the use of the key either way.
        if (burst || session) && secret.is_empty() && window.get_hello_offer_shown() {
            self.start_unlock_check(burst);
            return;
        }
        if let Some(hello) =
            self.hello.as_ref().filter(|hello| hello.check.mode == QuickUnlockMode::Enrol)
        {
            if !secret.is_empty() {
                self.enrol(&window, hello, Secret::new(secret.as_str().to_owned()));
            }
            return;
        }
        let retention_index = usize::try_from(window.get_retention_index()).unwrap_or(0);
        let step = self.session().approve(secret.as_str().to_owned(), retention_index, burst);
        self.act(step);
    }

    /// Turning quick unlock on: Windows Hello signs once the password is typed, and the two
    /// go to the daemon together. A signature from an earlier try, whose password the daemon
    /// refused, is used again.
    fn enrol(self: &Arc<Self>, window: &PromptWindow, hello: &HelloRun, password: Secret) {
        if let Some(kept) = hello.checks().kept() {
            let step = self.session().approve_checked(password.expose().to_owned(), kept);
            self.act(step);
            return;
        }
        window.set_error(SharedString::new());
        show_waiting(window, quick_unlock::cancel_to_go_back());
        self.run_check(window, hello, move |dialog, answer| {
            let step = dialog.session().approve_checked(password.expose().to_owned(), answer);
            dialog.act(step);
        });
    }

    /// The window is on screen and has the keyboard if it is to: an unlock that opened
    /// active starts Windows Hello now. Its prompt is brought in front of the dialog only
    /// from a window of this process in front.
    fn opened(self: &Arc<Self>) {
        if self.starts_hello {
            self.start_unlock_check(false);
        }
    }

    /// The user pressed "Use Windows Hello", in an unlock that opened inactive or in the
    /// dialog of a key whose vault is locked. For a key the press is the approval of its
    /// use, and the hold below is the one a click on Sign gets.
    fn use_hello(self: &Arc<Self>) {
        // Starting Windows Hello can unlock with no further act (face recognition), so it is
        // held as approving is: the window disables the button during the hold and drops
        // Enter and Space on it, and this catches what gets past, as `approve` does.
        if !self.grace().admits(Input::ApproveByClick, Instant::now()) {
            return;
        }
        self.session().choose_sign_session(false);
        self.start_unlock_check(false);
    }

    /// An unlock with Windows Hello: shows the waiting line and starts the check, as the
    /// window opens active or when the user presses "Use Windows Hello". Offered once: a
    /// check the user cancelled, or that failed, leaves the password field. `burst` goes
    /// with the check's answer: the burst button started it.
    fn start_unlock_check(self: &Arc<Self>, burst: bool) {
        let (Some(window), Some(hello)) = (
            self.window.upgrade(),
            self.hello.as_ref().filter(|hello| {
                matches!(
                    hello.check.mode,
                    QuickUnlockMode::Unlock | QuickUnlockMode::UnlockInDaemon
                )
            }),
        ) else {
            return;
        };
        // A password already with the daemon is answer enough, and one prompt at a time.
        if window.get_busy() || hello.checks().pending() {
            return;
        }
        if hello.check.mode == QuickUnlockMode::UnlockInDaemon {
            self.ask_daemon_to_unlock(&window, burst);
            return;
        }
        window.set_hello_offer_label(SharedString::new());
        show_waiting(&window, quick_unlock::cancel_for_password());
        self.run_check(&window, hello, move |dialog, answer| {
            let step = dialog.session().checked(answer, burst);
            dialog.act(step);
        });
    }

    /// An unlock with Touch ID, which the daemon asks in the system's own sheet: the press
    /// only tells it to. The dialog waits for the verdict with its time held, as it waits for
    /// Windows Hello, and the sheet's own Cancel brings the password field back with the
    /// line the daemon sends. Nothing starts without the press, as the sheet does not say
    /// who asked.
    fn ask_daemon_to_unlock(self: &Arc<Self>, window: &PromptWindow, burst: bool) {
        let step = self.session().checked(QuickUnlockAnswer::Pressed, burst);
        if !matches!(step, Ok(Step::AwaitVerdict)) {
            self.act(step);
            return;
        }
        self.asking_daemon.store(true, std::sync::atomic::Ordering::Relaxed);
        let left = {
            let mut deadline = self.deadline();
            deadline.hold();
            deadline.left(Instant::now())
        };
        window.set_hello_offer_label(SharedString::new());
        window.set_hello_status(quick_unlock::waiting_for_touch_id().into());
        window.set_hello_cancel_stressed(false);
        show_waiting(window, quick_unlock::cancel_touch_id_for_password());
        self.show_time_left(left);
        self.rearm_clock();
        self.act(step);
    }

    /// The daemon answered the press of a Touch ID button: its sheet is gone, so the time
    /// runs again, with room to type, and the password field is back for a refusal.
    fn daemon_answered(self: &Arc<Self>) {
        if !self.asking_daemon.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        self.deadline().release(Instant::now());
        self.rearm_clock();
        self.show_password_field();
    }

    /// Runs the check on a thread of its own, the window's event loop going on meanwhile,
    /// and hands its answer to `then` on the event loop, unless the dialog gave up on it.
    /// The dialog's time waits until the check returns.
    fn run_check(
        self: &Arc<Self>,
        window: &PromptWindow,
        hello: &HelloRun,
        then: impl FnOnce(&Self, QuickUnlockAnswer) + Send + 'static,
    ) {
        let (run, cancel) = hello.checks().start();
        let left = {
            let mut deadline = self.deadline();
            deadline.hold();
            deadline.left(Instant::now())
        };
        window.set_hello_cancel_stressed(false);
        self.show_time_left(left);
        // The clock was set for a deadline that stood still; now it watches Windows Hello.
        self.rearm_clock();
        // Windows Hello's prompt says nothing about who asked or why: the dialog turns into
        // a banner that does, until the check returns.
        self.show_banner(window, hello);
        let owner = window_handle(window);
        let (check, system, to_event_loop, dialog) = (
            hello.check.clone(),
            Arc::clone(&hello.system),
            Arc::clone(&hello.to_event_loop),
            Arc::clone(self),
        );
        // Shared, so a thread that fails to start leaves it here to call.
        let then = Arc::new(Mutex::new(Some(then)));
        let then_on_thread = Arc::clone(&then);
        let spawned = thread::Builder::new().name("windows-hello".to_owned()).spawn(move || {
            let answer = quick_unlock::run(system.as_ref(), &check, owner, &cancel);
            to_event_loop(Box::new(move || {
                let then = then_on_thread.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(then) = then {
                    dialog.check_ended(run, answer, then);
                }
            }));
        });
        if let Err(error) = spawned {
            let reason =
                format!("(Windows Hello thread): expected it to start | received: {error}");
            let then = then.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(then) = then {
                self.check_ended(run, QuickUnlockAnswer::Failed { reason }, then);
            }
        }
    }

    /// Has the banner watch for the Windows Hello prompt of `hello`'s check, which the
    /// window becomes a strip for once it is on screen: see [`Banner`].
    fn show_banner(self: &Arc<Self>, window: &PromptWindow, hello: &HelloRun) {
        if self.banner.start(window, hello.banner_words.clone(), Instant::now()) {
            self.follow_banner();
        }
    }

    /// Looks at the banner again a moment from now, until it has settled: see
    /// [`Banner::follow`]. A one-shot timer each time, so nothing runs once it is settled
    /// or the dialog is gone.
    fn follow_banner(self: &Arc<Self>) {
        let dialog = Arc::downgrade(self);
        Timer::single_shot(FOLLOW_EVERY, move || {
            let Some(dialog) = dialog.upgrade() else { return };
            let Some(window) = dialog.window.upgrade() else { return };
            if dialog.banner.follow(&window, Instant::now()) == Follow::Again {
                dialog.follow_banner();
            }
        });
    }

    /// Looks at the window a moment from now, `looks_left` times, to see it back where it was
    /// before the banner: see [`Banner::settle`].
    fn settle_banner(self: &Arc<Self>, looks_left: u32) {
        let dialog = Arc::downgrade(self);
        Timer::single_shot(FOLLOW_EVERY, move || {
            let Some(dialog) = dialog.upgrade() else { return };
            let Some(window) = dialog.window.upgrade() else { return };
            if dialog.banner.settle(&window, looks_left) == Follow::Again {
                dialog.settle_banner(looks_left - 1);
            }
        });
    }

    fn check_ended(
        self: &Arc<Self>,
        run: u64,
        answer: QuickUnlockAnswer,
        then: impl FnOnce(&Self, QuickUnlockAnswer),
    ) {
        let Some(hello) = &self.hello else { return };
        let (answer, pending) = {
            let mut checks = hello.checks();
            (checks.finished(run, answer), checks.pending())
        };
        // Windows Hello is off the screen: the time runs again, with room to type, and the
        // banner gives the window back, whatever Windows Hello answered and a refusal
        // included. `had_keyboard` is whether the dialog had the keyboard before it.
        let mut had_keyboard = None;
        if !pending {
            self.deadline().release(Instant::now());
            self.rearm_clock();
            let left = self.window.upgrade().and_then(|window| self.banner.leave(&window));
            had_keyboard = left.map(|left| left.had_keyboard);
            if left.is_some_and(|left| left.was_strip) {
                self.settle_banner(SETTLE_LOOKS);
            }
        }
        // The user refused while Windows Hello was up: whatever it answered, even a
        // signature, the answer is no.
        if !pending && self.refused() {
            let step = self.session().deny();
            self.act(step);
            return;
        }
        let Some(answer) = answer else { return };
        self.show_password_field();
        then(self, answer);
        // Closing Windows Hello's prompt hands the keyboard to the program the user was in
        // before, so a dialog that stays, with its password field, takes it back: the
        // password is typed there, not into that program.
        if let (Some(had_keyboard), Some(window)) = (had_keyboard, self.window.upgrade()) {
            self.banner.regain_keyboard(&window, had_keyboard);
        }
    }

    /// True while a Windows Hello check has not returned: its prompt may be on screen.
    fn hello_pending(&self) -> bool {
        self.hello.as_ref().is_some_and(|hello| hello.checks().pending())
    }

    /// Whether the user's refusal (deny, Escape, closing the window) waits for Windows
    /// Hello. It does while its prompt is up: the dialog cannot be sure to close that
    /// prompt (issue 92), and one left behind approves nothing. The refusal is kept, and
    /// the dialog refuses as soon as the check returns; the line under the waiting one
    /// says so and stands out.
    fn waits_for_hello(&self) -> bool {
        if self.asking_daemon.load(std::sync::atomic::Ordering::Relaxed) {
            self.refuse_while_daemon_asks();
            return true;
        }
        if !self.hello_pending() {
            return false;
        }
        self.refusal().get_or_insert_with(Instant::now);
        if let Some(window) = self.window.upgrade() {
            window.set_hello_cancel_hint(quick_unlock::refused_waiting().into());
            window.set_hello_cancel_stressed(true);
            // The same words on the banner, which has no line of its own for them; the strip
            // is centered again for its shorter line.
            self.banner.say(&window, quick_unlock::refused_waiting());
        }
        true
    }

    /// The user refused while the daemon's Touch ID sheet is up. The sheet is the system's
    /// and the dialog cannot close it, so the refusal waits, as for Windows Hello, but it
    /// goes to the daemon now: the sheet may still succeed, and the daemon then signs
    /// nothing. The dialog ends with the daemon's verdict, whatever it is.
    fn refuse_while_daemon_asks(&self) {
        let sent = self.session().refuse_while_daemon_checks();
        if let Err(error) = sent {
            self.fail(format!(
                "(refusal to the daemon): expected it to be written | received: {error}"
            ));
            return;
        }
        self.refusal().get_or_insert_with(Instant::now);
        if let Some(window) = self.window.upgrade() {
            window.set_hello_cancel_hint(quick_unlock::refused_waiting_for_touch_id().into());
            window.set_hello_cancel_stressed(true);
        }
    }

    fn refusal(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.refusal.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True once the user refused while Windows Hello was up.
    fn refused(&self) -> bool {
        self.refusal().is_some()
    }

    /// True when a refusal waits on a check whose prompt has not been on screen for
    /// [`PROMPT_GONE_AFTER`] at `now`: there is nothing left for the user to close, so the
    /// refusal goes through. The lookup runs only while a refusal waits.
    fn hello_prompt_gone(&self, now: Instant) -> bool {
        let Some(hello) = &self.hello else { return false };
        let mut refusal = self.refusal();
        let Some(last_seen) = refusal.as_mut() else { return false };
        if !hello.checks().pending() {
            return false;
        }
        if (hello.prompt_on_screen)() {
            *last_seen = now;
            return false;
        }
        now.saturating_duration_since(*last_seen) >= PROMPT_GONE_AFTER
    }

    fn show_password_field(&self) {
        let Some(window) = self.window.upgrade() else { return };
        window.set_hello_waiting(false);
        window.set_hello_cancel_stressed(false);
        window.set_keys_hint(self.keys_hint.as_str().into());
    }

    fn deadline(&self) -> std::sync::MutexGuard<'_, Deadline> {
        self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Looks at the clock at `now`: refuses once a refusal no longer has a Windows Hello
    /// prompt to wait for, ends the dialog once its time is up, and otherwise shows the
    /// time left.
    fn tick(&self, now: Instant) {
        if self.hello_prompt_gone(now) {
            let step = self.session().deny();
            self.act(step);
            return;
        }
        let (over, left) = {
            let deadline = self.deadline();
            (deadline.is_over(now), deadline.left(now))
        };
        if over {
            self.end();
        } else {
            self.show_time_left(left);
        }
    }

    /// How long until the dialog next has something to look at, from `now`; `None` once its
    /// time is up and nothing holds it, as it ends at its next tick.
    ///
    /// Deadlines come from timestamps, not from counting ticks, so the dialog ends at its
    /// time whatever the timer does in between. The countdown on the deny button shows only
    /// in the last [`view::COUNTDOWN_SECONDS`], so before that the one wake is for the
    /// moment it starts; after it the wakes are those of its whole seconds. While Windows
    /// Hello is up the time is not known ahead, and the clock looks every
    /// [`HELLO_WATCH_EVERY`].
    fn wake_in(&self, now: Instant) -> Option<Duration> {
        let deadline = self.deadline();
        if deadline.is_held() {
            return Some(HELLO_WATCH_EVERY);
        }
        (!deadline.is_over(now)).then(|| view::label_changes_in(deadline.left(now)))
    }

    /// Starts the clock: the deny button's countdown and the end of the time. The window's
    /// thread calls it once.
    fn start_clock(self: &Arc<Self>) {
        self.clock_started.store(true, std::sync::atomic::Ordering::Relaxed);
        self.rearm_clock();
    }

    /// Sets the clock for the next moment the dialog has something to look at, replacing
    /// whatever it was set for. Does nothing before [`Dialog::start_clock`].
    fn rearm_clock(self: &Arc<Self>) {
        if !self.clock_started.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let Some(wait) = self.wake_in(Instant::now()) else { return };
        let dialog = Arc::clone(self);
        CLOCK.with(|clock| {
            clock.start(TimerMode::SingleShot, wait, move || {
                dialog.tick(Instant::now());
                dialog.rearm_clock();
            });
        });
    }

    fn grace(&self) -> std::sync::MutexGuard<'_, Grace> {
        self.grace.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the window the state of the hold now, and again when it ends.
    ///
    /// Call it after starting or moving the hold: `timer` fires when it is over, and is
    /// started again if the hold is.
    fn show_hold(self: &Arc<Self>, timer: &Timer) {
        self.show_armed();
        let dialog = Arc::clone(self);
        timer.start(TimerMode::SingleShot, grace::HOLD, move || dialog.show_armed());
    }

    fn show_armed(&self) {
        let Some(window) = self.window.upgrade() else { return };
        let (now, grace) = (Instant::now(), self.grace());
        window.set_armed(grace.clicks_are_armed(now));
        window.set_keys_armed(grace.keys_are_armed(now));
    }

    /// Cancels a running Windows Hello check as the dialog ends, so a signature that
    /// arrives after it changes nothing. Asking Windows to close the prompt is a best
    /// effort: it may stay on screen (issue 92), which is why the dialog ends while Windows
    /// Hello is up only when it must: the daemon says so, the hold reached its limit, or a
    /// refusal finds no prompt left on screen. A daemon that gives up usually kills the
    /// dialog instead, and then this does not run at all.
    fn abandon_check(&self) {
        if let Some(hello) = &self.hello {
            hello.checks().abandon();
        }
    }

    /// The user refused, by the deny button, Escape or closing the window. While Windows
    /// Hello is up that waits: see [`Dialog::waits_for_hello`].
    fn deny(&self) {
        if self.waits_for_hello() {
            return;
        }
        let step = self.session().deny();
        self.act(step);
    }

    fn verdict(self: &Arc<Self>, verdict: Verdict) {
        self.daemon_answered();
        let step = self.session().verdict(verdict);
        self.act(Ok(step));
    }

    /// Nobody is left to answer: the daemon closed its end, or the time ran out (which
    /// Windows Hello holds up to a limit, see [`Dialog::tick`]). Ends the dialog even while
    /// Windows Hello is up, whose prompt may then stay on screen.
    fn end(&self) {
        self.abandon_check();
        let step = self.session().finish();
        self.act(Ok(step));
    }

    fn fail(&self, message: String) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(message);
        self.end();
    }

    /// Shows the time `left` on the deny button: to the timeout, or while Windows Hello
    /// holds it, to the end of the hold.
    fn show_time_left(&self, left: Duration) {
        if let Some(window) = self.window.upgrade() {
            // Rounded up, so the count reaches zero when the time does.
            let seconds = left.as_millis().div_ceil(1000);
            let seconds = u64::try_from(seconds).unwrap_or(u64::MAX);
            window.set_deny_label(view::deny_label(self.decline_label, seconds).into());
        }
    }

    fn session(&self) -> std::sync::MutexGuard<'_, Session<Answers>> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn act(&self, step: io::Result<Step>) {
        // Whatever ends the dialog ends Windows Hello with it, the window gone or not.
        if matches!(step, Ok(Step::Finish)) {
            self.abandon_check();
        }
        let Some(window) = self.window.upgrade() else { return };
        match step {
            Ok(Step::Stay) => {}
            Ok(Step::AwaitVerdict) => {
                window.set_error(SharedString::new());
                window.set_busy(true);
            }
            Ok(Step::AskAgain { message }) => {
                window.set_busy(false);
                // The agent's message replaces the notice about quick unlock for the rest of
                // the dialog, as it replaces an earlier refusal: it is what is true now (a
                // check that failed, a wrong password), and two lines would compete for one
                // attempt. Cleared rather than hidden while the message shows, so the notice
                // does not come back while the next answer is checked.
                window.set_quick_unlock_notice(SharedString::new());
                window.set_error(view::rejection_words(&message).into());
                // A new attempt clears the field and gives it the keyboard again.
                window.set_attempt(window.get_attempt() + 1);
            }
            Ok(Step::Finish) => close(&window),
            Err(error) => {
                self.fail(format!("(answer): expected the daemon to read it | received: {error}"));
            }
        }
    }
}

fn close(window: &PromptWindow) {
    // Hiding the last window ends the event loop; asking as well covers a window that was
    // never shown.
    let _ = window.hide();
    let _ = slint::quit_event_loop();
}
