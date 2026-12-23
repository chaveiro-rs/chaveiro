// SPDX-License-Identifier: GPL-3.0-or-later

//! A display for tests: Slint draws into memory with its software renderer, so a window
//! renders with no screen, on CI as anywhere else.
//!
//! Both window executables test with this file: `chaveiro-prompt` includes it by path,
//! because a test helper is not worth a crate of its own.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::PhysicalSize;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType, Rgb565Pixel};
use slint::platform::{Platform, WindowAdapter};

/// What the platform keeps for the test: the windows it made and what Slint logged.
#[derive(Default)]
struct DisplayState {
    windows: Vec<Rc<MinimalSoftwareWindow>>,
    log: Vec<String>,
}

/// The clock Slint's timers and animations run on: the time since the display was
/// installed, or a time a test holds and moves itself.
///
/// A test that holds it draws each frame at a moment of its choosing, so what it sees of an
/// animation does not depend on how fast the machine drew the frames before.
struct DisplayClock {
    started: Instant,
    /// Where a test holds the clock; `None` while it follows the wall clock.
    held_at: Cell<Option<Duration>>,
    /// Added to the wall clock's time, so that after a release the clock goes on from where
    /// the test left it and never runs back.
    ahead_by: Cell<Duration>,
}

impl DisplayClock {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            held_at: Cell::new(None),
            ahead_by: Cell::new(Duration::ZERO),
        }
    }

    fn now(&self) -> Duration {
        self.held_at.get().unwrap_or_else(|| self.started.elapsed() + self.ahead_by.get())
    }

    /// The time on the clock as an instant, for code that reads `Instant`s.
    fn instant(&self) -> Instant {
        self.started + self.now()
    }

    fn hold(&self) {
        self.held_at.set(Some(self.now()));
    }

    fn advance(&self, by: Duration) {
        self.held_at.set(Some(self.now() + by));
    }

    fn release(&self) {
        if let Some(held_at) = self.held_at.take() {
            self.ahead_by.set(held_at.saturating_sub(self.started.elapsed()));
        }
    }
}

/// The display's clock while a test holds it, from [`HeadlessDisplay::hold_clock`]. The
/// clock follows the wall clock again when this is dropped, so the next test on the thread
/// finds it running.
pub(crate) struct HeldClock {
    clock: Rc<DisplayClock>,
}

#[allow(
    dead_code,
    reason = "chaveiro-prompt compiles this file too, and its tests never move the clock"
)]
impl HeldClock {
    /// Moves the clock on by `by`, as if that much time had passed.
    pub(crate) fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// The time on the clock, counted from when the display was installed.
    pub(crate) fn now(&self) -> Duration {
        self.clock.now()
    }
}

impl Drop for HeldClock {
    fn drop(&mut self) {
        self.clock.release();
    }
}

/// The Slint platform of a test thread.
struct HeadlessPlatform {
    state: Rc<RefCell<DisplayState>>,
    clock: Rc<DisplayClock>,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        self.state.borrow_mut().windows.push(Rc::clone(&window));
        Ok(window)
    }

    fn duration_since_start(&self) -> Duration {
        self.clock.now()
    }

    // A focused field's caret stays lit: blinking, it would draw two different pictures of
    // one window, by the time it is drawn at.
    fn cursor_flash_cycle(&self) -> Duration {
        Duration::ZERO
    }

    // Slint reports what is not a panic, such as a binding loop it resolved, through here
    // rather than stderr; the tests fail on any of it.
    fn debug_log(&self, arguments: core::fmt::Arguments<'_>) {
        self.state.borrow_mut().log.push(arguments.to_string());
    }
}

/// What a thread keeps of the display it installed.
type InstalledDisplay = (Rc<RefCell<DisplayState>>, Rc<DisplayClock>);

thread_local! {
    /// Slint's platform belongs to a thread and is set once: `cargo test` runs several
    /// tests on one thread pool, nextest one per process. Each thread installs it at most
    /// once and keeps it here.
    static DISPLAY: RefCell<Option<InstalledDisplay>> = const { RefCell::new(None) };
}

/// One frame, as the software renderer drew it.
pub(crate) struct RenderedFrame {
    /// Pixels of another colour than the top left corner's, which is the background.
    pub(crate) foreground_pixels: usize,
    /// A hash of every pixel: two frames with the same fingerprint drew the same picture.
    #[allow(
        dead_code,
        reason = "chaveiro-prompt compiles this file too, and its tests never compare frames"
    )]
    pub(crate) fingerprint: u64,
}

/// The in-memory display of this thread.
pub(crate) struct HeadlessDisplay {
    state: Rc<RefCell<DisplayState>>,
    clock: Rc<DisplayClock>,
}

impl HeadlessDisplay {
    /// Installs the display as this thread's Slint platform, or returns the one already
    /// installed.
    pub(crate) fn install() -> Result<Self, String> {
        let (state, clock) = DISPLAY.with(|cell| -> Result<_, String> {
            if let Some((state, clock)) = cell.borrow().as_ref() {
                return Ok((Rc::clone(state), Rc::clone(clock)));
            }
            let state = Rc::new(RefCell::new(DisplayState::default()));
            let clock = Rc::new(DisplayClock::new());
            let platform = HeadlessPlatform { state: Rc::clone(&state), clock: Rc::clone(&clock) };
            slint::platform::set_platform(Box::new(platform)).map_err(|error| {
                format!("(headless platform): expected it installed | received: {error}")
            })?;
            cell.replace(Some((Rc::clone(&state), Rc::clone(&clock))));
            Ok((state, clock))
        })?;
        Ok(Self { state, clock })
    }

    /// Stops the clock Slint's timers and animations run on where it is, until the
    /// returned guard is dropped; the guard moves it on.
    pub(crate) fn hold_clock(&self) -> HeldClock {
        self.clock.hold();
        HeldClock { clock: Rc::clone(&self.clock) }
    }

    /// Reads the display's clock as an `Instant`: it follows the wall clock, and stands
    /// still while a test holds it. Code that times itself with `Instant`s and runs on
    /// Slint's timers reads the same time as the timers then.
    #[allow(
        dead_code,
        reason = "chaveiro-prompt compiles this file too, and its tests never read the clock"
    )]
    pub(crate) fn instant_source(&self) -> impl Fn() -> Instant + 'static {
        let clock = Rc::clone(&self.clock);
        move || clock.instant()
    }

    /// Takes what Slint logged since the last call.
    pub(crate) fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.state.borrow_mut().log)
    }

    /// Forgets the windows made so far, so the next render draws the next one made.
    pub(crate) fn forget_windows(&self) {
        self.state.borrow_mut().windows.clear();
    }

    /// Resizes the newest window to `width` by `height` and draws a whole frame of it.
    pub(crate) fn render(&self, width: u32, height: u32) -> Result<RenderedFrame, String> {
        let window = self.state.borrow().windows.last().cloned().ok_or_else(|| {
            "(headless display): expected a window to render | received: none made".to_owned()
        })?;
        window.set_size(PhysicalSize::new(width, height));
        slint::platform::update_timers_and_animations();
        window.request_redraw();
        let stride = usize::try_from(width).unwrap_or(usize::MAX);
        let mut pixels = vec![Rgb565Pixel(0); stride * usize::try_from(height).unwrap_or(0)];
        let drawn = window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, stride);
        });
        if !drawn {
            return Err("(headless display): expected a frame drawn | received: none".to_owned());
        }
        let background = pixels.first().map_or(0, |pixel| pixel.0);
        let foreground_pixels = pixels.iter().filter(|pixel| pixel.0 != background).count();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for pixel in &pixels {
            std::hash::Hash::hash(&pixel.0, &mut hasher);
        }
        Ok(RenderedFrame { foreground_pixels, fingerprint: std::hash::Hasher::finish(&hasher) })
    }
}

/// Unwraps in a window test, failing with the error's own words at the line that asked.
pub(crate) trait OrPanic<T> {
    fn or_panic(self) -> T;
}

impl<T, E: std::fmt::Display> OrPanic<T> for Result<T, E> {
    #[track_caller]
    fn or_panic(self) -> T {
        // Not `unwrap_or_else`: a closure does not carry the caller's line to the panic.
        match self {
            Ok(value) => value,
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
fn or_panic_gives_the_value_or_fails_with_the_errors_words() {
    assert_eq!(Ok::<u8, String>(7).or_panic(), 7);
    let words = "(value): expected a number | received: none";
    let failed = std::panic::catch_unwind(|| Err::<(), _>(words).or_panic());
    let said = failed.err().and_then(|payload| payload.downcast_ref::<String>().cloned());
    assert_eq!(said.as_deref(), Some(words), "(failed result): expected its words in the panic");
}

#[test]
fn a_held_display_clock_moves_only_when_told_and_never_runs_back() {
    let clock = Rc::new(DisplayClock::new());
    let held = HeldClock { clock: Rc::clone(&clock) };
    clock.hold();
    let at_hold = held.now();
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(held.now(), at_hold, "(held clock after 20 ms of wall time): expected it still");
    held.advance(Duration::from_secs(10));
    let advanced = held.now();
    assert_eq!(
        advanced,
        at_hold + Duration::from_secs(10),
        "(held clock moved on by 10 s): expected {:?} | received: {advanced:?}",
        at_hold + Duration::from_secs(10)
    );
    drop(held);
    let released = clock.now();
    assert!(
        released >= advanced,
        "(clock released): expected it on from {advanced:?} | received: {released:?}"
    );
    std::thread::sleep(Duration::from_millis(20));
    assert!(clock.now() > released, "(released clock after 20 ms): expected it running again");
}

#[test]
fn the_instant_source_reads_the_display_clock_held_or_running() {
    let display = HeadlessDisplay {
        state: Rc::new(RefCell::new(DisplayState::default())),
        clock: Rc::new(DisplayClock::new()),
    };
    let source = display.instant_source();
    let held = display.hold_clock();
    let at_hold = source();
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(source(), at_hold, "(instant on a held clock after 20 ms): expected it still");
    held.advance(Duration::from_secs(3));
    let advanced = source();
    assert_eq!(
        advanced,
        at_hold + Duration::from_secs(3),
        "(instant after the held clock moved 3 s): expected {:?} | received: {advanced:?}",
        at_hold + Duration::from_secs(3)
    );
    drop(held);
    std::thread::sleep(Duration::from_millis(20));
    let running = source();
    assert!(
        running > advanced,
        "(instant on the released clock after 20 ms): expected later than {advanced:?} \
         | received: {running:?}"
    );
}
