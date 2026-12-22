// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS 13 and later: the system's side of [`service_management`](super::service_management).
//!
//! [`SystemServiceManagement`] calls `SMAppService` of the ServiceManagement framework
//! through the Objective-C runtime: four messages and a class lookup, so no crate wraps
//! them, as with the Security framework in the credential store. [`SystemCodeSigning`] asks
//! `/usr/bin/codesign` who signed a bundle.
//!
//! Neither can run on CI: `SMAppService` registers only from a signed bundle, and the
//! approval it asks for happens in System Settings. What is decided from their answers is
//! tested in [`service_management`](super::service_management), against fakes.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_void};
use std::io;
use std::mem::transmute;
use std::path::Path;
use std::process::Command;
use std::ptr;

use super::service_management::{CodeSigning, ServiceManagement, ServiceStatus, is_developer_id};
use crate::corefoundation::{CF_STRING_ENCODING_UTF8, string_from_str};

/// An Objective-C object, `id`.
type Id = *mut c_void;
/// A selector, `SEL`.
type Selector = *const c_void;
type NSInteger = isize;
type CFIndex = isize;
type CFStringRef = *const c_void;
/// The C `bool` of `BOOL`, read as nonzero: Intel macOS declares it `signed char`, Apple
/// silicon `bool`, and both fit a byte.
type ObjcBool = u8;

/// The values of `SMAppServiceStatus`.
const STATUS_NOT_REGISTERED: NSInteger = 0;
const STATUS_ENABLED: NSInteger = 1;
const STATUS_REQUIRES_APPROVAL: NSInteger = 2;
const STATUS_NOT_FOUND: NSInteger = 3;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Selector;
    /// Declared without arguments: every call casts it to the type of the message it
    /// sends (see [`Message`]).
    fn objc_msgSend();
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

// Loads the framework, so `SMAppService` is a class the runtime knows. Nothing from it is
// called as a C function.
#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;
}

/// The autorelease pool the messages below put their results in, drained on drop. The
/// calling thread may have none of its own.
struct AutoreleasePool(*mut c_void);

impl AutoreleasePool {
    fn new() -> Self {
        // SAFETY: no preconditions; the token goes back to `objc_autoreleasePoolPop` once.
        Self(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for AutoreleasePool {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `objc_autoreleasePoolPush` on this thread and is popped
        // once; every object in the pool is dead by now, as no result outlives the call
        // that made it.
        unsafe { objc_autoreleasePoolPop(self.0) };
    }
}

/// The text of `string`, an `NSString`, or `None` for nil or text over 1 KiB.
fn text_of(string: Id) -> Option<String> {
    if string.is_null() {
        return None;
    }
    let mut buffer = [0 as c_char; 1024];
    // SAFETY: `string` is a live NSString, which is a CFString; `buffer` is writable for its
    // full size, and on success the function wrote a NUL-terminated UTF-8 string within it.
    let written = unsafe {
        CFStringGetCString(
            string.cast_const(),
            buffer.as_mut_ptr(),
            buffer.len() as CFIndex,
            CF_STRING_ENCODING_UTF8,
        )
    };
    if written == 0 {
        return None;
    }
    // SAFETY: the call above NUL-terminated the buffer.
    Some(unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_string_lossy().into_owned())
}

fn selector(name: &CStr) -> Selector {
    // SAFETY: `name` is NUL-terminated; the runtime copies what it needs of it.
    unsafe { sel_registerName(name.as_ptr()) }
}

/// The messages this module sends, each as the function type `objc_msgSend` takes for it.
/// The runtime's entry point is one symbol for every message; the caller states the
/// signature of the method it reaches, or the call is undefined.
struct Message;

impl Message {
    /// `+[SMAppService agentServiceWithPlistName:]`
    fn object_for_object(receiver: Id, name: &CStr, argument: Id) -> Id {
        let method = selector(name);
        // SAFETY: a function pointer is a function pointer; the call below states the
        // signature of the method the selector names, which takes an object and returns one.
        let send = unsafe {
            transmute::<unsafe extern "C" fn(), unsafe extern "C" fn(Id, Selector, Id) -> Id>(
                objc_msgSend,
            )
        };
        // SAFETY: `receiver` is a class or a live object, `name` the selector of a method
        // with that signature, and `argument` an object it accepts.
        unsafe { send(receiver, method, argument) }
    }

    /// `-[SMAppService status]`, `-[NSError code]`
    fn integer(receiver: Id, name: &CStr) -> NSInteger {
        let method = selector(name);
        // SAFETY: as in `object_for_object`, for a method that takes nothing and returns an
        // integer.
        let send = unsafe {
            transmute::<unsafe extern "C" fn(), unsafe extern "C" fn(Id, Selector) -> NSInteger>(
                objc_msgSend,
            )
        };
        // SAFETY: `receiver` is a live object whose method `name` has that signature.
        unsafe { send(receiver, method) }
    }

    /// `-[NSError localizedDescription]`
    fn object(receiver: Id, name: &CStr) -> Id {
        let method = selector(name);
        // SAFETY: as in `object_for_object`, for a method that takes nothing and returns an
        // object.
        let send = unsafe {
            transmute::<unsafe extern "C" fn(), unsafe extern "C" fn(Id, Selector) -> Id>(
                objc_msgSend,
            )
        };
        // SAFETY: `receiver` is a live object whose method `name` has that signature.
        unsafe { send(receiver, method) }
    }

    /// `-[SMAppService registerAndReturnError:]`, `-[SMAppService unregisterAndReturnError:]`:
    /// whether it succeeded, and in `error` the `NSError` when it did not.
    fn succeeded_or_error(receiver: Id, name: &CStr, error: &mut Id) -> bool {
        let method = selector(name);
        // SAFETY: as in `object_for_object`, for a method that takes the address of an
        // object and returns a BOOL.
        let send = unsafe {
            transmute::<
                unsafe extern "C" fn(),
                unsafe extern "C" fn(Id, Selector, *mut Id) -> ObjcBool,
            >(objc_msgSend)
        };
        // SAFETY: `receiver` is a live object whose method `name` has that signature, and
        // `error` is a writable slot for the object it may return.
        unsafe { send(receiver, method, ptr::from_mut(error)) != 0 }
    }
}

/// The system's `SMAppService`, which exists from macOS 13.
pub(crate) struct SystemServiceManagement;

impl SystemServiceManagement {
    /// The service object for the agent plist named `plist_name` in the running bundle's
    /// `Contents/Library/LaunchAgents`, autoreleased into the current pool.
    fn agent_service(plist_name: &str) -> io::Result<Id> {
        // SAFETY: a NUL-terminated name; null when the class does not exist.
        let class = unsafe { objc_getClass(c"SMAppService".as_ptr()) };
        if class.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "(SMAppService): expected macOS 13 or later | received: no such class",
            ));
        }
        // An `NSString` and a `CFString` are the same object.
        let name = string_from_str(plist_name)?;
        let service =
            Message::object_for_object(class, c"agentServiceWithPlistName:", name.0.cast_mut());
        if service.is_null() {
            return Err(io::Error::other(format!(
                "(SMAppService {plist_name}): expected a service object | received: nil"
            )));
        }
        Ok(service)
    }

    /// Sends `registerAndReturnError:` or `unregisterAndReturnError:` and names a failure.
    fn change(plist_name: &str, message: &CStr, what: &str) -> io::Result<()> {
        let _pool = AutoreleasePool::new();
        let service = Self::agent_service(plist_name)?;
        let mut error: Id = ptr::null_mut();
        if Message::succeeded_or_error(service, message, &mut error) {
            return Ok(());
        }
        let reason = if error.is_null() {
            "no error object".to_owned()
        } else {
            let description = text_of(Message::object(error, c"localizedDescription"))
                .unwrap_or_else(|| "no description".to_owned());
            format!("{description} (code {})", Message::integer(error, c"code"))
        };
        Err(io::Error::other(format!(
            "(SMAppService {what} {plist_name}): expected success | received: {reason}"
        )))
    }
}

impl ServiceManagement for SystemServiceManagement {
    fn is_available(&self) -> bool {
        // SAFETY: a NUL-terminated name; null when the class does not exist.
        !unsafe { objc_getClass(c"SMAppService".as_ptr()) }.is_null()
    }

    fn status(&self, plist_name: &str) -> io::Result<ServiceStatus> {
        let _pool = AutoreleasePool::new();
        let service = Self::agent_service(plist_name)?;
        match Message::integer(service, c"status") {
            STATUS_NOT_REGISTERED => Ok(ServiceStatus::NotRegistered),
            STATUS_ENABLED => Ok(ServiceStatus::Enabled),
            STATUS_REQUIRES_APPROVAL => Ok(ServiceStatus::RequiresApproval),
            STATUS_NOT_FOUND => Ok(ServiceStatus::NotFound),
            other => Err(io::Error::other(format!(
                "(SMAppService status of {plist_name}): expected 0 to 3 | received: {other}"
            ))),
        }
    }

    fn register(&self, plist_name: &str) -> io::Result<()> {
        Self::change(plist_name, c"registerAndReturnError:", "register")
    }

    fn unregister(&self, plist_name: &str) -> io::Result<()> {
        Self::change(plist_name, c"unregisterAndReturnError:", "unregister")
    }
}

/// `/usr/bin/codesign`, which reads a bundle's signature without verifying the chain.
pub(crate) struct SystemCodeSigning;

impl CodeSigning for SystemCodeSigning {
    fn is_developer_id_signed(&self, app: &Path) -> bool {
        // The report is on standard error. A bundle that cannot be read, or a missing
        // `codesign`, is not one this can call Developer ID signed.
        Command::new("/usr/bin/codesign")
            .arg("--display")
            .arg("-vv")
            .arg(app)
            .output()
            .is_ok_and(|output| is_developer_id(&String::from_utf8_lossy(&output.stderr)))
    }
}
