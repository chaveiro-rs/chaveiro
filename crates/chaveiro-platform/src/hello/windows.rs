// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows Hello through WinRT's `KeyCredentialManager`, plus the window-aware signing call
//! the `windows` crate does not generate, and the nudge that brings the prompt forward.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ::windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialOperationResult,
    KeyCredentialRetrievalResult, KeyCredentialStatus,
};
use ::windows::Storage::Streams::{DataReader, DataWriter, IBuffer};
use ::windows::core::{
    GUID, HRESULT, HSTRING, IInspectable_Vtbl, IUnknown, Interface, RuntimeType,
};
use chaveiro_core::secret::SecretBytes;
use chaveiro_peercred::ProcessInfo;
use windows_future::IAsyncOperation;
use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId,
    IsWindowVisible, SM_REMOTESESSION, SetForegroundWindow,
};

use super::{HelloAvailability, HelloCancel, HelloError};
use crate::com::hold_multithreaded_apartment;
use crate::win32::{export, load_system_library, wide};

pub(super) fn in_remote_session() -> bool {
    // SAFETY: the call takes an index and returns a number.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

pub(super) fn availability() -> HelloAvailability {
    if in_remote_session() {
        return HelloAvailability::Unavailable { reason: super::REMOTE_SESSION.to_owned() };
    }
    let supported = hold_multithreaded_apartment()
        .and_then(|()| KeyCredentialManager::IsSupportedAsync())
        .and_then(|operation| operation.join());
    match supported {
        Ok(true) => HelloAvailability::Available,
        Ok(false) => HelloAvailability::Unavailable {
            reason: "Windows Hello is not set up for this account".to_owned(),
        },
        Err(error) => HelloAvailability::Unavailable {
            reason: format!("Windows could not say whether Windows Hello is set up ({error})"),
        },
    }
}

pub(super) fn create(name: &str, cancel: &HelloCancel) -> Result<KeyCredential, HelloError> {
    hold_multithreaded_apartment().map_err(|error| failed("CoIncrementMTAUsage", &error))?;
    let operation = KeyCredentialManager::RequestCreateAsync(
        &HSTRING::from(name),
        // Any credential that already has this name is deleted and a new key pair made, so
        // whatever the old key unlocked cannot be unlocked through it any more.
        KeyCredentialCreationOption::ReplaceExisting,
    )
    .map_err(|error| failed("RequestCreateAsync", &error))?;
    let result = prompting(operation, cancel)?;
    credential_of(&result)
}

pub(super) fn open(name: &str) -> Result<KeyCredential, HelloError> {
    hold_multithreaded_apartment().map_err(|error| failed("CoIncrementMTAUsage", &error))?;
    let result = KeyCredentialManager::OpenAsync(&HSTRING::from(name))
        .and_then(|operation| operation.join())
        .map_err(|error| failed("OpenAsync", &error))?;
    credential_of(&result)
}

pub(super) fn forget(name: &str) -> Result<(), HelloError> {
    hold_multithreaded_apartment().map_err(|error| failed("CoIncrementMTAUsage", &error))?;
    let deleted = KeyCredentialManager::DeleteAsync(&HSTRING::from(name))
        .and_then(|operation| operation.join());
    let Err(error) = deleted else {
        return Ok(());
    };
    // Which error a missing credential gives is not documented; asking whether it is there
    // is. Without Windows Hello there is nothing to forget either.
    match open(name) {
        Err(HelloError::NotFound | HelloError::Unavailable { .. }) => Ok(()),
        _ => Err(failed("DeleteAsync", &error)),
    }
}

pub(super) fn sign(
    credential: &KeyCredential,
    challenge: &[u8],
    window: Option<u64>,
    cancel: &HelloCancel,
) -> Result<SecretBytes, HelloError> {
    // `credential` came from `create` or `open`, which hold the apartment.
    let data = buffer_of(challenge).map_err(|error| failed("DataWriter", &error))?;
    // The window-aware call exists from Windows 11 24H2 on. Before it, or when the window has
    // no `WindowId`, the plain one.
    let attempt = window
        .and_then(window_id_of)
        .map(|window_id| sign_for_window(credential, window_id, &data));
    let operation = match attempt {
        Some(Ok(operation)) => operation,
        Some(Err(_)) | None => credential
            .RequestSignAsync(&data)
            .map_err(|error| failed("RequestSignAsync", &error))?,
    };
    let result = prompting(operation, cancel)?;
    check(result.Status().map_err(|error| failed("RequestSignAsync", &error))?)?;
    let signature = result.Result().map_err(|error| failed("RequestSignAsync", &error))?;
    bytes_of(&signature).map_err(|error| failed("DataReader", &error))
}

/// `IKeyCredentialWithWindow`, from `Windows.Security.Credentials.h` in the Windows SDK
/// 10.0.26100, which the `windows` crate 0.62 does not generate. A `KeyCredential` answers
/// to it on Windows 11 24H2 and later.
const IID_KEY_CREDENTIAL_WITH_WINDOW: GUID =
    GUID::from_u128(0x050d_eb3b_b19c_4635_9df6_5650_d66c_62b1);

/// The vtable of `IKeyCredentialWithWindow`: the six methods of `IInspectable` (three of
/// `IUnknown`, three of its own), then its single method. The order is the ABI.
#[repr(C)]
struct KeyCredentialWithWindowVtbl {
    base: IInspectable_Vtbl,
    /// `RequestSignForWindowAsync(WindowId, IBuffer*, IAsyncOperation<KeyCredentialOperationResult>**)`:
    /// the interface itself, the window by value, the data, and the out-pointer for the
    /// operation, which the caller then owns.
    request_sign_for_window_async:
        unsafe extern "system" fn(*mut c_void, WindowId, *mut c_void, *mut *mut c_void) -> HRESULT,
}

/// `Windows.UI.WindowId` from `Windows.UI.h` in the Windows SDK 10.0.26100: a struct of one
/// `UINT64`. The value is opaque: Windows 11 26300 hands back the `HWND`'s number, but the
/// SDK promises nothing about it, so only [`window_id_of`] makes one.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowId {
    value: u64,
}

/// `GetWindowIdFromWindow(HWND, WindowId*)` from `windows.ui.interop.h` in the Windows SDK
/// 10.0.26100: the system's `HWND` to `WindowId` conversion, without the Windows App SDK.
/// Any error `HRESULT` means no id. It does not check the handle: Windows 11 26300 converts
/// one that names no window too.
type GetWindowIdFromWindow = unsafe extern "system" fn(HWND, *mut WindowId) -> HRESULT;

/// The API set that exports `GetWindowIdFromWindow`, per `OneCoreUAP.lib` in the Windows
/// SDK 10.0.26100. Windows releases before it do not have it, so it is loaded at run time:
/// importing it would stop chaveiro from starting there.
const WINDOWING_API_SET: &str = "ext-ms-win-windowing-external-l1-1-0.dll";

/// The `WindowId` of `window`, an `HWND`; `None` when this Windows cannot say, which leaves
/// the caller with the call that takes no window.
fn window_id_of(window: u64) -> Option<WindowId> {
    static GET_WINDOW_ID: OnceLock<Option<GetWindowIdFromWindow>> = OnceLock::new();
    window_id_with(*GET_WINDOW_ID.get_or_init(load_get_window_id_from_window), window)
}

/// Converts `window` with `get_window_id`, `None` when there is no converter or it fails.
fn window_id_with(get_window_id: Option<GetWindowIdFromWindow>, window: u64) -> Option<WindowId> {
    let get_window_id = get_window_id?;
    // An `HWND` is an opaque number the caller carried as an integer; nothing dereferences it.
    let handle: HWND = std::ptr::with_exposed_provenance_mut(usize::try_from(window).ok()?);
    let mut id = WindowId { value: 0 };
    // SAFETY: the function has the declared signature; it takes the handle as a value and
    // writes only to `id`, which is writable for the call.
    let status = unsafe { get_window_id(handle, &raw mut id) };
    status.is_ok().then_some(id)
}

/// Looks up `GetWindowIdFromWindow`, `None` on a Windows without it. The module stays
/// loaded for the life of the process, as the cached pointer needs.
fn load_get_window_id_from_window() -> Option<GetWindowIdFromWindow> {
    let module = load_system_library(WINDOWING_API_SET).ok()?;
    // `GetWindowIdFromWindow` restates the signature `windows.ui.interop.h` declares.
    export!(module, "GetWindowIdFromWindow", GetWindowIdFromWindow).ok()
}

/// Starts `RequestSignForWindowAsync`, which puts the prompt over the window `window_id`
/// names.
fn sign_for_window(
    credential: &KeyCredential,
    window_id: WindowId,
    data: &IBuffer,
) -> ::windows::core::Result<IAsyncOperation<KeyCredentialOperationResult>> {
    let mut raw = std::ptr::null_mut();
    // `windows` 0.62 has no projection for this interface, so it is asked for by IID and
    // called through its vtable by hand. An older Windows answers E_NOINTERFACE here and the
    // caller falls back to `RequestSignAsync`.
    // SAFETY: `query` is QueryInterface with an IID and an out-pointer; on success `raw` is
    // a reference to the interface that this function now owns.
    unsafe { credential.query(&IID_KEY_CREDENTIAL_WITH_WINDOW, &raw mut raw) }.ok()?;
    // Holds the reference so that it is released on every path out.
    // SAFETY: `raw` is the owned, non-null reference the successful query returned.
    let with_window = unsafe { IUnknown::from_raw(raw) };
    // SAFETY: a COM object's first field is its vtable pointer.
    let vtable = unsafe { *raw.cast::<*const KeyCredentialWithWindowVtbl>() };
    // SAFETY: for this IID the vtable has the layout of `KeyCredentialWithWindowVtbl`, and
    // it lives as long as the object, which `with_window` keeps alive.
    let vtable = unsafe { &*vtable };
    let mut operation = std::ptr::null_mut();
    // SAFETY: the arguments follow the ABI declaration above: `raw` is the interface the
    // method belongs to, `data` stays alive for the call, `operation` is writable.
    unsafe {
        (vtable.request_sign_for_window_async)(raw, window_id, data.as_raw(), &raw mut operation)
    }
    .ok()?;
    drop(with_window);
    // SAFETY: a successful call returned an owned `IAsyncOperation` of this result type.
    Ok(unsafe { IAsyncOperation::from_raw(operation) })
}

/// Waits for an operation that may show the Hello prompt, cancellable through `cancel`,
/// with the prompt brought forward while it runs.
fn prompting<T: RuntimeType + 'static>(
    operation: IAsyncOperation<T>,
    cancel: &HelloCancel,
) -> Result<T, HelloError> {
    let canceller = operation.clone();
    if !cancel.attach(Box::new(move || {
        // A call that finished meanwhile refuses to cancel, which is fine.
        let _ = canceller.Cancel();
    })) {
        let _ = operation.Cancel();
        return Err(HelloError::Cancelled);
    }
    let nudge = Nudge::start();
    let outcome = operation.join();
    drop(nudge);
    cancel.detach();
    if cancel.is_cancelled() {
        return Err(HelloError::Cancelled);
    }
    outcome.map_err(|error| failed("Windows Hello", &error))
}

fn credential_of(result: &KeyCredentialRetrievalResult) -> Result<KeyCredential, HelloError> {
    check(result.Status().map_err(|error| failed("KeyCredentialRetrievalResult", &error))?)?;
    result.Credential().map_err(|error| failed("KeyCredentialRetrievalResult", &error))
}

/// The error a status other than success stands for.
fn check(status: KeyCredentialStatus) -> Result<(), HelloError> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled => Err(HelloError::Cancelled),
        KeyCredentialStatus::UserPrefersPassword => Err(HelloError::PrefersPassword),
        KeyCredentialStatus::NotFound => Err(HelloError::NotFound),
        KeyCredentialStatus::SecurityDeviceLocked => Err(HelloError::Unavailable {
            reason: "the security chip is locked after too many attempts".to_owned(),
        }),
        other => Err(HelloError::Failed {
            reason: format!(
                "(Windows Hello): expected success | received: status {}",
                status_name(other)
            ),
        }),
    }
}

fn status_name(status: KeyCredentialStatus) -> String {
    match status {
        KeyCredentialStatus::UnknownError => "UnknownError".to_owned(),
        KeyCredentialStatus::CredentialAlreadyExists => "CredentialAlreadyExists".to_owned(),
        other => other.0.to_string(),
    }
}

fn failed(call: &str, error: &::windows::core::Error) -> HelloError {
    HelloError::Failed { reason: format!("({call}): expected success | received: {error}") }
}

fn buffer_of(bytes: &[u8]) -> ::windows::core::Result<IBuffer> {
    let writer = DataWriter::new()?;
    writer.WriteBytes(bytes)?;
    writer.DetachBuffer()
}

fn bytes_of(buffer: &IBuffer) -> ::windows::core::Result<SecretBytes> {
    let reader = DataReader::FromBuffer(buffer)?;
    let length = usize::try_from(buffer.Length()?).unwrap_or(0);
    let mut bytes = vec![0_u8; length];
    reader.ReadBytes(&mut bytes)?;
    Ok(SecretBytes::new(bytes))
}

/// Window class of the Windows Hello prompt.
const PROMPT_WINDOW_CLASS: &str = "Credential Dialog Xaml Host";

/// The program that draws the Windows Hello prompt, in `%SystemRoot%\System32`.
const PROMPT_PROGRAM: &str = "CredentialUIBroker.exe";

/// How long the prompt is looked for. It shows within a second; a user who has not
/// answered by then has seen it.
const NUDGE_FOR: Duration = Duration::from_secs(8);

const NUDGE_EVERY: Duration = Duration::from_millis(50);

/// Brings the Windows Hello prompt to the front while it runs.
///
/// Windows opens the prompt behind the window in front for one to three seconds, even
/// with the window-aware call: the user would look at chaveiro's dialog while the prompt
/// waits under it. The nudge looks for the prompt's window (by its class, and only one the
/// system's credential program drew) and gives it the keyboard, but only while the window
/// in front is one of this process: it moves the keyboard from chaveiro's own dialog to
/// the prompt, never from a program the user switched to.
struct Nudge {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Nudge {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("hello-nudge".into())
            .spawn(move || nudge_until(&flag))
            .ok();
        Self { stop, thread }
    }
}

impl Drop for Nudge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn nudge_until(stop: &AtomicBool) {
    // Without the Windows directory no window can be told to be the prompt's.
    let Some(system_root) = system_root() else {
        return;
    };
    // SAFETY: the call takes no arguments.
    let own = unsafe { GetCurrentProcessId() };
    let started = Instant::now();
    // Whether each process seen drawing a prompt-class window is the credential program.
    let mut is_prompt_program = HashMap::new();
    while !stop.load(Ordering::SeqCst) && started.elapsed() < NUDGE_FOR {
        std::thread::sleep(NUDGE_EVERY);
        // SAFETY: the call takes no arguments and returns a window handle or null.
        let foreground = unsafe { GetForegroundWindow() };
        let Some(prompt) = prompt_window(&system_root, &mut is_prompt_program) else {
            continue;
        };
        if prompt == foreground {
            return;
        }
        if process_of(foreground) != Some(own) {
            // The user is somewhere else; leave the keyboard there.
            return;
        }
        // SAFETY: `prompt` is a handle the system just reported; one that closed meanwhile
        // makes the call fail.
        unsafe { SetForegroundWindow(prompt) };
    }
}

/// See [`super::prompt_on_screen`].
pub(super) fn prompt_on_screen() -> bool {
    system_root().is_some_and(|root| prompt_window(&root, &mut HashMap::new()).is_some())
}

/// See [`super::prompt_rect`].
pub(super) fn prompt_rect() -> Option<crate::screen::ScreenRect> {
    let root = system_root()?;
    let window = prompt_window(&root, &mut HashMap::new())?;
    let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    // SAFETY: `window` is a handle the system just reported, and `rect` is writable; a window
    // that closed meanwhile makes the call fail, which leaves the zero rectangle unread.
    if unsafe { GetWindowRect(window, &raw mut rect) } == 0 {
        return None;
    }
    crate::screen::rect_of(rect)
}

/// A visible window of the prompt's class drawn by the credential program.
fn prompt_window(system_root: &Path, is_prompt_program: &mut HashMap<u32, bool>) -> Option<HWND> {
    let class = wide(PROMPT_WINDOW_CLASS);
    let mut after: HWND = std::ptr::null_mut();
    loop {
        // SAFETY: `class` is NUL-terminated and outlives the call; a null parent searches
        // the top-level windows, after `after` (null: from the first).
        after =
            unsafe { FindWindowExW(std::ptr::null_mut(), after, class.as_ptr(), std::ptr::null()) };
        if after.is_null() {
            return None;
        }
        // SAFETY: `after` is a live handle the system just returned.
        if unsafe { IsWindowVisible(after) } == 0 {
            continue;
        }
        let Some(process) = process_of(after) else {
            continue;
        };
        let drawn_by_prompt_program = *is_prompt_program.entry(process).or_insert_with(|| {
            ProcessInfo::of(process).is_ok_and(|info| is_prompt_program_at(&info, system_root))
        });
        if drawn_by_prompt_program {
            return Some(after);
        }
    }
}

/// Whether `info` runs `<system_root>\System32\CredentialUIBroker.exe`. The full path is
/// compared, so a program of the same name elsewhere is not the prompt; without case, as
/// Windows paths are (ASCII only, which can refuse but never wrongly accept).
fn is_prompt_program_at(info: &ProcessInfo, system_root: &Path) -> bool {
    let expected = system_root.join("System32").join(PROMPT_PROGRAM);
    info.executable.as_deref().is_some_and(|executable| {
        executable
            .as_os_str()
            .as_encoded_bytes()
            .eq_ignore_ascii_case(expected.as_os_str().as_encoded_bytes())
    })
}

/// The Windows directory, `%SystemRoot%`, from the system rather than the environment,
/// which the process that started chaveiro chose.
fn system_root() -> Option<PathBuf> {
    let mut buffer = vec![0_u16; 260];
    loop {
        let capacity = u32::try_from(buffer.len()).ok()?;
        // SAFETY: `buffer` is writable for `capacity` UTF-16 units.
        let length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), capacity) };
        let length = usize::try_from(length).ok()?;
        if length == 0 {
            return None;
        }
        // A length over the capacity is the size needed, NUL included; under it, the
        // length written without the NUL.
        if length < buffer.len() {
            buffer.truncate(length);
            return Some(PathBuf::from(OsString::from_wide(&buffer)));
        }
        buffer.resize(length.max(buffer.len() + 1), 0);
    }
}

fn process_of(window: HWND) -> Option<u32> {
    if window.is_null() {
        return None;
    }
    let mut process = 0_u32;
    // SAFETY: `window` came from the system and `process` is a writable u32.
    unsafe { GetWindowThreadProcessId(window, &raw mut process) };
    (process != 0).then_some(process)
}

#[cfg(test)]
mod owner_probe;

#[cfg(test)]
mod tests {
    use ::windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetDesktopWindow;

    use super::*;

    /// The library that implements `KeyCredentialManager`.
    const CREDENTIAL_LIBRARY: &str = "CryptoWinRT.dll";

    fn credential_library_is_loaded() -> bool {
        let name = wide(CREDENTIAL_LIBRARY);
        // SAFETY: `name` ends in a NUL and outlives the call, which takes no reference.
        !unsafe { GetModuleHandleW(name.as_ptr()) }.is_null()
    }

    /// A thread that is in COM only for a while, as the one that reads the BitLocker state
    /// is, asks first, and the next question comes when no thread is in COM any more.
    /// Without the apartment held the library is unloaded in between, within milliseconds,
    /// and the second question crashes the process.
    #[test]
    fn the_library_stays_when_the_thread_that_asked_first_leaves_com() {
        let (first, was_loaded) = std::thread::spawn(|| {
            // SAFETY: the thread is new and joins the multithreaded apartment once.
            unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok().unwrap();
            let answer = (availability(), credential_library_is_loaded());
            // SAFETY: matches the call above; `availability` keeps no COM object.
            unsafe { CoUninitialize() };
            answer
        })
        .join()
        .unwrap();
        // A remote session and a Windows without the class load nothing.
        if was_loaded {
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                credential_library_is_loaded(),
                "({CREDENTIAL_LIBRARY}): expected it loaded for the process | received: unloaded"
            );
        }
        assert_eq!(availability(), first, "(second answer): expected the one of the first");
    }

    #[test]
    fn statuses_map_to_what_the_user_did() {
        assert_eq!(check(KeyCredentialStatus::Success), Ok(()));
        assert_eq!(check(KeyCredentialStatus::UserCanceled), Err(HelloError::Cancelled));
        assert_eq!(
            check(KeyCredentialStatus::UserPrefersPassword),
            Err(HelloError::PrefersPassword)
        );
        assert_eq!(check(KeyCredentialStatus::NotFound), Err(HelloError::NotFound));
        assert!(matches!(
            check(KeyCredentialStatus::SecurityDeviceLocked),
            Err(HelloError::Unavailable { .. })
        ));
        assert_eq!(
            check(KeyCredentialStatus::UnknownError),
            Err(HelloError::Failed {
                reason: "(Windows Hello): expected success | received: status UnknownError".into()
            })
        );
        assert_eq!(
            check(KeyCredentialStatus(42)),
            Err(HelloError::Failed {
                reason: "(Windows Hello): expected success | received: status 42".into()
            })
        );
    }

    #[test]
    fn bytes_round_trip_through_a_buffer() {
        let bytes: Vec<u8> = (0..=255).collect();
        let buffer = buffer_of(&bytes).unwrap();
        assert_eq!(bytes_of(&buffer).unwrap().expose(), bytes.as_slice());
        assert!(bytes_of(&buffer_of(&[]).unwrap()).unwrap().is_empty());
    }

    #[test]
    fn no_prompt_window_is_found_without_a_prompt() {
        // The test drives no prompt; another program's could be on screen, so only the
        // search's safety is checked: it ends, and anything it finds is the credential
        // program's.
        let mut seen = HashMap::new();
        let system_root = system_root().unwrap();
        if let Some(window) = prompt_window(&system_root, &mut seen) {
            let process = process_of(window).unwrap();
            assert_eq!(seen.get(&process), Some(&true));
        }
    }

    #[test]
    fn the_prompt_is_on_screen_only_when_the_search_finds_one() {
        // As above: another program's prompt could be up, so the two answers are compared.
        let found = prompt_window(&system_root().unwrap(), &mut HashMap::new()).is_some();
        assert_eq!(
            prompt_on_screen(),
            found,
            "(prompt on screen): expected the answer of the window search, {found} | \
             received: the opposite"
        );
    }

    #[test]
    fn the_prompt_has_a_rectangle_exactly_when_it_is_on_screen() {
        // Another program's prompt could be up, so the two answers are compared: a prompt
        // gives a rectangle with a size, and none gives nothing.
        let rect = prompt_rect();
        let on_screen = prompt_on_screen();
        // A prompt that opened or closed between the two calls makes them differ; only a
        // rectangle with no size, or one found without a prompt after a stable pair, is wrong.
        if let Some(rect) = rect {
            assert!(
                rect.width > 0 && rect.height > 0,
                "(prompt rectangle): expected a size | received: {rect:?}"
            );
        }
        if rect.is_some() != on_screen {
            let again = (prompt_rect().is_some(), prompt_on_screen());
            assert_eq!(
                again.0, again.1,
                "(prompt rectangle, prompt on screen): expected the same answer twice | \
                 received: {again:?}"
            );
        }
    }

    /// A process snapshot of a program named like the credential program, at `executable`.
    fn fake_credential_broker_at(executable: &str) -> ProcessInfo {
        ProcessInfo {
            process_id: 4242,
            parent_process_id: Some(4),
            name: PROMPT_PROGRAM.to_owned(),
            executable: Some(PathBuf::from(executable)),
            command_line: None,
            start_time: None,
            process_group_id: None,
            session_id: Some(1),
            has_controlling_terminal: None,
        }
    }

    #[test]
    fn only_the_credential_program_in_system32_draws_the_prompt() {
        let system_root = Path::new(r"C:\Windows");
        for (executable, expected) in [
            (r"C:\Windows\System32\CredentialUIBroker.exe", true),
            (r"c:\WINDOWS\system32\credentialuibroker.EXE", true),
            (r"C:\Users\someone\Downloads\CredentialUIBroker.exe", false),
            (r"C:\Windows\SysWOW64\CredentialUIBroker.exe", false),
            (r"C:\Windows\System32\CredentialUIBroker.exe.bak", false),
        ] {
            let info = fake_credential_broker_at(executable);
            assert_eq!(
                is_prompt_program_at(&info, system_root),
                expected,
                "(prompt program {executable}): expected accepted = {expected} | received: the \
                 opposite"
            );
        }
        let unreadable = ProcessInfo { executable: None, ..fake_credential_broker_at("") };
        assert!(
            !is_prompt_program_at(&unreadable, system_root),
            "(prompt program without a path): expected refused | received: accepted"
        );
    }

    #[test]
    fn the_system_root_is_the_windows_directory() {
        let from_system = system_root().unwrap();
        let from_environment = std::env::var_os("SystemRoot").unwrap();
        assert!(
            from_system
                .as_os_str()
                .as_encoded_bytes()
                .eq_ignore_ascii_case(from_environment.as_encoded_bytes()),
            "(system root): expected {from_environment:?} | received: {from_system:?}"
        );
    }

    /// Stands in for `GetWindowIdFromWindow` on a handle it does not know.
    unsafe extern "system" fn fake_get_window_id_refusing(_: HWND, _: *mut WindowId) -> HRESULT {
        // E_INVALIDARG.
        HRESULT(0x8007_0057_u32.cast_signed())
    }

    /// Stands in for `GetWindowIdFromWindow`, numbering each window as its handle plus 1000,
    /// so the result shows that the converter's id is used, not the handle.
    unsafe extern "system" fn fake_get_window_id_numbering(
        window: HWND,
        id: *mut WindowId,
    ) -> HRESULT {
        let value = u64::try_from(window.addr()).unwrap_or(0) + 1000;
        // SAFETY: `window_id_with` passes a writable `WindowId`.
        unsafe { id.write(WindowId { value }) };
        HRESULT(0)
    }

    #[test]
    fn a_window_id_comes_from_the_converter_or_not_at_all() {
        assert_eq!(
            window_id_with(Some(fake_get_window_id_numbering), 0x1234),
            Some(WindowId { value: 0x1234 + 1000 })
        );
        assert_eq!(window_id_with(Some(fake_get_window_id_refusing), 0x1234), None);
        assert_eq!(window_id_with(None, 0x1234), None);
    }

    #[test]
    fn the_system_gives_the_desktop_a_window_id_when_it_can() {
        // Windows before the API set (Windows Server 2022 runners among them) has no
        // converter; the signing call then takes no window, so only consistency is checked.
        // SAFETY: the call takes no arguments and returns the desktop's handle.
        let desktop = unsafe { GetDesktopWindow() };
        let desktop = u64::try_from(desktop.addr()).unwrap();
        let converter = load_get_window_id_from_window();
        let id = window_id_of(desktop);
        assert_eq!(
            id.is_some(),
            converter.is_some(),
            "(desktop WindowId): expected one exactly when {WINDOWING_API_SET} exports \
             GetWindowIdFromWindow | received: {id:?}"
        );
    }

    #[test]
    fn the_nudge_stops_when_asked() {
        let started = Instant::now();
        drop(Nudge::start());
        assert!(
            started.elapsed() < NUDGE_FOR,
            "(nudge stop): expected well under {NUDGE_FOR:?} | received: {:?}",
            started.elapsed()
        );
    }
}
