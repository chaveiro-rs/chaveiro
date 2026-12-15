// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS: the `IOHIDManager` and its run loop thread, through the IOKit and CoreFoundation
//! frameworks.
//!
//! No crate wraps the calls: the surface is a manager, a handful of device calls and a run
//! loop source, as with the Security framework in the credential store. The run loop thread
//! is the only one that sets up or takes down an IOKit object, and the callbacks run on it.
//! Other threads post jobs to its mailbox and wake its run loop through a source, and wait
//! for the answer with a timeout.
//!
//! The one call that blocks is the write (`IOHIDDeviceSetReport`, which `hidapi` and
//! `libfido2` use too). It runs on a second thread, so a key that never answers cannot stop
//! the run loop from delivering input reports. That thread uses a device the run loop
//! thread retained for it, and hands the retain back to the run loop thread to release.
//!
//! No key is plugged in on CI, so what runs there is the threads: they start, list nothing,
//! run jobs and end with their owner. The device calls (`attach`, the report callbacks, the
//! write) run only with a real key, and are checked against Apple's documentation and what
//! `libfido2` and `hidapi` do with the same calls.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::links::{Attachment, Links};
use super::mailbox::{Mailbox, PostError};
use super::report_queue::{Closed, ReportQueue, frame_input_report};
use super::write_job::{Abandoned, abandonable_write};
use super::{
    Candidate, DeviceId, FIDO_USAGE_CTAPHID, FIDO_USAGE_PAGE, MAX_ENTRIES_EXAMINED, REPORT_SIZE,
    Report, io_return_error, select_fido_devices,
};

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFSetRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopSourceRef = *mut c_void;
type CFIndex = isize;
type CFTypeID = usize;
type Boolean = u8;
type IOReturn = i32;
type IOHIDManagerRef = *mut c_void;
type IOHIDDeviceRef = *mut c_void;
/// A `mach_port_t`, which is what an `io_service_t` is.
type IoService = u32;

/// `kCFStringEncodingUTF8`.
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
/// `kCFNumberSInt32Type`.
const CF_NUMBER_SINT32_TYPE: CFIndex = 3;
/// What `CFRunLoopRunInMode` returns: `kCFRunLoopRunFinished` and `kCFRunLoopRunHandledSource`.
const RUN_LOOP_FINISHED: i32 = 1;
const RUN_LOOP_HANDLED_SOURCE: i32 = 4;
/// `kIOHIDReportTypeInput` and `kIOHIDReportTypeOutput`.
const REPORT_TYPE_INPUT: u32 = 0;
const REPORT_TYPE_OUTPUT: u32 = 1;
/// `kIOHIDOptionsTypeNone`: shared access, so a browser or another agent can use the key
/// too.
const OPTIONS_NONE: u32 = 0;
/// The report ID of a device that has none, which a FIDO device does not.
const OUTPUT_REPORT_ID: CFIndex = 0;

/// The room IOKit is given for an input report. A FIDO report is 64 bytes; the rest is for
/// a device that says more, whose report is then refused as the wrong size.
const INPUT_BUFFER_SIZE: usize = 256;
/// How long a start waits for the thread to be ready.
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a request waits for the thread to answer. The jobs list and open devices, which
/// take milliseconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How many writes may wait for the write thread, besides the one it is busy with (so five
/// are held at most). A write that finds the room full says the thread is busy instead of
/// waiting behind a key that does not answer.
const WRITE_QUEUE_ROOM: usize = 4;
/// How long the run loop runs before it looks at the mailbox again, when nothing wakes it.
/// Closing the mailbox wakes it, so this only bounds what a lost wake-up could cost.
const LOOP_SLICE_SECONDS: f64 = 30.0;
/// How many times the startup lets the run loop handle what is waiting for it, so that the
/// manager has seen the devices that are plugged in before the first listing.
const STARTUP_TURNS: usize = 64;

#[repr(C)]
struct CFDictionaryCallBacks {
    _opaque: [u8; 0],
}

/// `CFRunLoopSourceContext`, version 0. The members this code leaves out are null.
#[repr(C)]
struct CFRunLoopSourceContext {
    version: CFIndex,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
    equal: *const c_void,
    hash: *const c_void,
    schedule: *const c_void,
    cancel: *const c_void,
    perform: Option<extern "C" fn(*mut c_void)>,
}

/// `IOHIDReportCallback`.
type ReportCallback = extern "C" fn(
    context: *mut c_void,
    result: IOReturn,
    sender: *mut c_void,
    report_type: u32,
    report_id: u32,
    report: *mut u8,
    report_length: CFIndex,
);
/// `IOHIDCallback`.
type RemovalCallback = extern "C" fn(context: *mut c_void, result: IOReturn, sender: *mut c_void);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: CFDictionaryCallBacks;
    static kCFTypeDictionaryValueCallBacks: CFDictionaryCallBacks;
    static kCFRunLoopDefaultMode: CFStringRef;

    fn CFRetain(object: CFTypeRef) -> CFTypeRef;
    fn CFRelease(object: CFTypeRef);
    fn CFGetTypeID(object: CFTypeRef) -> CFTypeID;
    fn CFStringCreateWithBytes(
        allocator: CFAllocatorRef,
        bytes: *const u8,
        length: CFIndex,
        encoding: u32,
        is_external_representation: Boolean,
    ) -> CFStringRef;
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        number_type: CFIndex,
        value: *const c_void,
    ) -> CFTypeRef;
    fn CFNumberGetTypeID() -> CFTypeID;
    fn CFNumberGetValue(number: CFTypeRef, number_type: CFIndex, value: *mut c_void) -> Boolean;
    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: CFIndex,
        key_callbacks: *const CFDictionaryCallBacks,
        value_callbacks: *const CFDictionaryCallBacks,
    ) -> CFDictionaryRef;
    fn CFSetGetCount(set: CFSetRef) -> CFIndex;
    fn CFSetGetValues(set: CFSetRef, values: *mut CFTypeRef);

    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRunInMode(
        mode: CFStringRef,
        seconds: f64,
        return_after_source_handled: Boolean,
    ) -> i32;
    fn CFRunLoopStop(run_loop: CFRunLoopRef);
    fn CFRunLoopWakeUp(run_loop: CFRunLoopRef);
    fn CFRunLoopAddSource(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopRemoveSource(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopSourceCreate(
        allocator: CFAllocatorRef,
        order: CFIndex,
        context: *mut CFRunLoopSourceContext,
    ) -> CFRunLoopSourceRef;
    fn CFRunLoopSourceSignal(source: CFRunLoopSourceRef);
    fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOHIDManagerCreate(allocator: CFAllocatorRef, options: u32) -> IOHIDManagerRef;
    fn IOHIDManagerSetDeviceMatching(manager: IOHIDManagerRef, matching: CFDictionaryRef);
    fn IOHIDManagerScheduleWithRunLoop(
        manager: IOHIDManagerRef,
        run_loop: CFRunLoopRef,
        mode: CFStringRef,
    );
    fn IOHIDManagerUnscheduleFromRunLoop(
        manager: IOHIDManagerRef,
        run_loop: CFRunLoopRef,
        mode: CFStringRef,
    );
    fn IOHIDManagerOpen(manager: IOHIDManagerRef, options: u32) -> IOReturn;
    fn IOHIDManagerClose(manager: IOHIDManagerRef, options: u32) -> IOReturn;
    fn IOHIDManagerCopyDevices(manager: IOHIDManagerRef) -> CFSetRef;

    fn IOHIDDeviceGetProperty(device: IOHIDDeviceRef, key: CFStringRef) -> CFTypeRef;
    fn IOHIDDeviceGetService(device: IOHIDDeviceRef) -> IoService;
    fn IOHIDDeviceRegisterInputReportCallback(
        device: IOHIDDeviceRef,
        report: *mut u8,
        report_length: CFIndex,
        callback: Option<ReportCallback>,
        context: *mut c_void,
    );
    fn IOHIDDeviceRegisterRemovalCallback(
        device: IOHIDDeviceRef,
        callback: Option<RemovalCallback>,
        context: *mut c_void,
    );
    fn IOHIDDeviceSetReport(
        device: IOHIDDeviceRef,
        report_type: u32,
        report_id: CFIndex,
        report: *const u8,
        report_length: CFIndex,
    ) -> IOReturn;
    fn IORegistryEntryGetRegistryEntryID(entry: IoService, entry_id: *mut u64) -> IOReturn;
}

/// The mode every run loop call here uses.
fn default_mode() -> CFStringRef {
    // SAFETY: `kCFRunLoopDefaultMode` is a constant string CoreFoundation defines, set
    // before any code runs and never changed.
    unsafe { kCFRunLoopDefaultMode }
}

/// A CoreFoundation object this code owns one reference to, released on drop.
struct Owned(CFTypeRef);

impl Owned {
    /// Takes ownership of `object`, which a `Create` or `Copy` function returned. Null means
    /// the call failed.
    fn new(object: CFTypeRef, call: &str) -> io::Result<Self> {
        if object.is_null() {
            return Err(io::Error::other(format!(
                "({call}): expected an object | received: null (out of memory)"
            )));
        }
        Ok(Self(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `self.0` is non-null (checked in `new`) and this is the one reference
        // `new` took over, released exactly once.
        unsafe { CFRelease(self.0) };
    }
}

fn cf_string(text: &str) -> io::Result<Owned> {
    let length = CFIndex::try_from(text.len())
        .map_err(|_| io::Error::other("(CFString): expected a string under isize::MAX bytes"))?;
    // SAFETY: `text` is valid for `length` bytes and CoreFoundation copies them; a null
    // allocator means the default one. The result follows the Create rule.
    let string = unsafe {
        CFStringCreateWithBytes(ptr::null(), text.as_ptr(), length, CF_STRING_ENCODING_UTF8, 0)
    };
    Owned::new(string, "CFStringCreateWithBytes")
}

fn cf_number(value: u32) -> io::Result<Owned> {
    let value = i32::try_from(value)
        .map_err(|_| io::Error::other("(CFNumber): expected a value that fits 32 bits"))?;
    // SAFETY: `value` is a live i32, which `kCFNumberSInt32Type` reads and copies. The
    // result follows the Create rule.
    let number = unsafe {
        CFNumberCreate(ptr::null(), CF_NUMBER_SINT32_TYPE, (&raw const value).cast::<c_void>())
    };
    Owned::new(number, "CFNumberCreate")
}

/// The matching dictionary of the manager: usage page `0xF1D0`, usage `0x01`.
fn fido_matching() -> io::Result<Owned> {
    let page_key = cf_string("DeviceUsagePage")?;
    let usage_key = cf_string("DeviceUsage")?;
    let page = cf_number(FIDO_USAGE_PAGE)?;
    let usage = cf_number(FIDO_USAGE_CTAPHID)?;
    let keys = [page_key.0, usage_key.0];
    let values = [page.0, usage.0];
    // SAFETY: `keys` and `values` each hold 2 valid CoreFoundation objects that outlive the
    // call. The two statics are the framework's standard callback tables, which retain and
    // release keys and values as CFTypes; only their addresses are taken. The dictionary
    // retains what it is given. The result follows the Create rule.
    let dictionary = unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            2,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    Owned::new(dictionary, "CFDictionaryCreate")
}

/// What a device's primary usage is read from.
struct PropertyKeys {
    usage_page: Owned,
    usage: Owned,
}

impl PropertyKeys {
    fn new() -> io::Result<Self> {
        Ok(Self { usage_page: cf_string("PrimaryUsagePage")?, usage: cf_string("PrimaryUsage")? })
    }
}

/// The number property `key` of `device`, or `None` when it has none or it is not a number.
fn number_property(device: IOHIDDeviceRef, key: &Owned) -> Option<u32> {
    // SAFETY: `device` is a live IOHIDDevice of the manager's set and `key` a live string.
    // The result is not owned (the Get rule) and is only used within this function.
    let value = unsafe { IOHIDDeviceGetProperty(device, key.0) };
    if value.is_null() {
        return None;
    }
    // SAFETY: `value` is a live CoreFoundation object, whose type ID can be asked.
    let type_id = unsafe { CFGetTypeID(value) };
    // SAFETY: no preconditions.
    let number_id = unsafe { CFNumberGetTypeID() };
    if type_id != number_id {
        return None;
    }
    let mut number = 0i32;
    // SAFETY: `value` is a CFNumber, and `number` is room for an `SInt32`.
    let read = unsafe {
        CFNumberGetValue(value, CF_NUMBER_SINT32_TYPE, (&raw mut number).cast::<c_void>())
    };
    if read == 0 {
        return None;
    }
    u32::try_from(number).ok()
}

/// The registry entry ID of `device`, which IOKit numbers it by while it is plugged in.
fn registry_entry_id(device: IOHIDDeviceRef) -> Option<DeviceId> {
    // SAFETY: `device` is a live IOHIDDevice. The service is not owned (the Get rule) and
    // is only used within this function.
    let service = unsafe { IOHIDDeviceGetService(device) };
    if service == 0 {
        return None;
    }
    let mut id = 0u64;
    // SAFETY: `service` is a live service port and `id` is room for the ID.
    let status = unsafe { IORegistryEntryGetRegistryEntryID(service, &raw mut id) };
    (status == 0).then_some(DeviceId(id))
}

/// A device IOKit listed, with what is known about it.
struct Listed {
    device: IOHIDDeviceRef,
    candidate: Candidate,
}

/// What the manager lists, kept alive for as long as the devices in it are used.
struct Listing {
    /// The set that holds the devices; the devices are valid until it is released.
    _set: Option<Owned>,
    devices: Vec<Listed>,
}

impl Listing {
    fn candidates(&self) -> impl Iterator<Item = Candidate> + '_ {
        self.devices.iter().map(|listed| listed.candidate)
    }

    fn device(&self, id: DeviceId) -> Option<IOHIDDeviceRef> {
        self.devices.iter().find(|listed| listed.candidate.id == id).map(|listed| listed.device)
    }
}

/// A device the run loop thread attached its callbacks to: the room IOKit writes input
/// reports into, the queue they go to, and the device itself. IOKit holds a pointer to the
/// buffer and to the queue (the callbacks' context) for as long as the callbacks are
/// registered, and `Drop` takes them off before either goes.
///
/// It holds raw pointers and so is neither `Send` nor `Sync`: it is made, used and dropped
/// on the run loop thread, which is where the callbacks run, so no callback can be in flight
/// while it is torn down. What leaves that thread is an `Arc` of the queue, whose drop
/// touches nothing of IOKit.
struct Attached {
    device: IOHIDDeviceRef,
    queue: Arc<ReportQueue>,
    /// The buffer IOKit writes each input report into, from `Box::into_raw`.
    buffer: *mut u8,
}

impl Attachment for Attached {
    fn queue(&self) -> &Arc<ReportQueue> {
        &self.queue
    }
}

impl Attached {
    /// Takes `device` (retaining it), and has IOKit deliver its input reports and its
    /// removal to a new queue. Runs on the run loop thread, where the manager has scheduled
    /// the device already.
    fn attach(device: IOHIDDeviceRef) -> Self {
        // SAFETY: `device` is a live IOHIDDevice of the manager's set; the retain is given
        // back in `Drop`.
        unsafe { CFRetain(device) };
        let buffer = Box::into_raw(vec![0u8; INPUT_BUFFER_SIZE].into_boxed_slice()).cast::<u8>();
        let queue = Arc::new(ReportQueue::new());
        let context = Arc::as_ptr(&queue).cast_mut().cast::<c_void>();
        let room = CFIndex::try_from(INPUT_BUFFER_SIZE).unwrap_or(CFIndex::MAX);
        // SAFETY: `device` is live; `buffer` is `INPUT_BUFFER_SIZE` bytes that stay until
        // `Drop`; `context` is the address of the queue, which this value keeps alive, and
        // `Drop` unregisters the callbacks first.
        unsafe {
            IOHIDDeviceRegisterInputReportCallback(
                device,
                buffer,
                room,
                Some(input_report_callback),
                context,
            );
        }
        // SAFETY: as above.
        unsafe { IOHIDDeviceRegisterRemovalCallback(device, Some(removal_callback), context) };
        Self { device, queue, buffer }
    }

    /// The device, with one more retain that the write thread gives back through the run
    /// loop thread (see [`RetainedDevice`]).
    fn retain_for_write(&self, poster: &Arc<Poster>) -> RetainedDevice {
        // SAFETY: `self.device` is live, retained by this value.
        unsafe { CFRetain(self.device) };
        RetainedDevice { device: self.device, poster: Arc::clone(poster) }
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        let room = CFIndex::try_from(INPUT_BUFFER_SIZE).unwrap_or(CFIndex::MAX);
        // SAFETY: `self.device` is still retained by this value. The callbacks are taken off
        // before the buffer and the context go, and this runs on the run loop thread, where
        // they run, so none is in flight.
        unsafe {
            IOHIDDeviceRegisterInputReportCallback(
                self.device,
                self.buffer,
                room,
                None,
                ptr::null_mut(),
            )
        };
        // SAFETY: as above.
        unsafe { IOHIDDeviceRegisterRemovalCallback(self.device, None, ptr::null_mut()) };
        // SAFETY: the retain taken in `attach`, given back once.
        unsafe { CFRelease(self.device) };
        // SAFETY: `buffer` came from `Box::into_raw` of a boxed slice of this length and is
        // freed once, after IOKit was told to stop using it.
        drop(unsafe {
            Box::from_raw(ptr::slice_from_raw_parts_mut(self.buffer, INPUT_BUFFER_SIZE))
        });
    }
}

/// IOKit calls this on the run loop thread for each input report of an attached device.
extern "C" fn input_report_callback(
    context: *mut c_void,
    result: IOReturn,
    _sender: *mut c_void,
    report_type: u32,
    _report_id: u32,
    report: *mut u8,
    report_length: CFIndex,
) {
    // SAFETY: `context` is the address of the `ReportQueue` an `Attached` keeps alive until
    // it has unregistered this callback, on this thread.
    let queue = unsafe { &*context.cast::<ReportQueue>() };
    if result != 0 {
        queue.close(Closed::Failed(io_return_error("input report callback", result).to_string()));
        return;
    }
    if report_type != REPORT_TYPE_INPUT {
        return;
    }
    let length = usize::try_from(report_length).unwrap_or(0);
    let bytes: &[u8] = if report.is_null() || length == 0 {
        &[]
    } else {
        // SAFETY: IOKit passes the report it just wrote into the attached buffer, `length`
        // bytes of it, valid for the length of this call.
        unsafe { slice::from_raw_parts(report, length) }
    };
    queue.push(frame_input_report(bytes));
}

/// IOKit calls this on the run loop thread when an attached device is unplugged.
extern "C" fn removal_callback(context: *mut c_void, _result: IOReturn, _sender: *mut c_void) {
    // SAFETY: as in `input_report_callback`.
    let queue = unsafe { &*context.cast::<ReportQueue>() };
    queue.close(Closed::Unplugged);
}

/// What the run loop thread owns, and gives to each job.
struct LoopContext {
    manager: IOHIDManagerRef,
    /// The devices that were opened, by ID. A device keeps its attachment, and so its
    /// callbacks, until it is gone from the listing or its queue closed while it is still
    /// there (then it is attached anew): IOKit may write into the attachment's buffer as
    /// long as the device is registered, so it is torn down here and nowhere else.
    links: Links<Attached>,
}

impl LoopContext {
    /// What the manager lists now, at most 256 devices read. Attachments of devices that
    /// are no longer listed are torn down.
    fn list(&self) -> io::Result<Listing> {
        // SAFETY: `self.manager` is the live manager of this thread. The result follows the
        // Copy rule; it is null when no device matches.
        let set = unsafe { IOHIDManagerCopyDevices(self.manager) };
        if set.is_null() {
            self.links.forget_unlisted(&[]);
            return Ok(Listing { _set: None, devices: Vec::new() });
        }
        let set = Owned::new(set, "IOHIDManagerCopyDevices")?;
        // SAFETY: `set` is a live CFSet.
        let count = usize::try_from(unsafe { CFSetGetCount(set.0) }).unwrap_or(0);
        let mut values: Vec<CFTypeRef> = vec![ptr::null(); count];
        // SAFETY: `values` has room for the `count` members of the set.
        unsafe { CFSetGetValues(set.0, values.as_mut_ptr()) };
        let keys = PropertyKeys::new()?;
        let devices: Vec<Listed> = values
            .into_iter()
            .take(MAX_ENTRIES_EXAMINED)
            .filter_map(|value| {
                let device = value.cast_mut();
                let id = registry_entry_id(device)?;
                Some(Listed {
                    device,
                    candidate: Candidate {
                        id,
                        usage_page: number_property(device, &keys.usage_page),
                        usage: number_property(device, &keys.usage),
                    },
                })
            })
            .collect();
        let present: Vec<DeviceId> = devices.iter().map(|listed| listed.candidate.id).collect();
        self.links.forget_unlisted(&present);
        Ok(Listing { _set: Some(set), devices })
    }

    /// The IDs of the FIDO devices that are plugged in.
    fn fido_device_ids(&self) -> io::Result<Vec<DeviceId>> {
        Ok(select_fido_devices(self.list()?.candidates()))
    }

    /// The queue of the FIDO device `id`, attached at the first open and kept after, with
    /// the reports of an earlier exchange forgotten. A device whose queue closed while it is
    /// still listed is attached anew (see [`Links::open`]).
    fn open_link(&self, id: DeviceId) -> io::Result<Arc<ReportQueue>> {
        let listing = self.list()?;
        let node = id.node();
        let device = select_fido_devices(listing.candidates())
            .contains(&id)
            .then(|| listing.device(id))
            .flatten()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "({}): expected a FIDO device plugged in | received: none with that ID",
                        node.display()
                    ),
                )
            })?;
        Ok(self.links.open(id, || Attached::attach(device)))
    }

    /// The device `id` with a retain for the write thread. Runs on the run loop thread, so
    /// the device is attached still, and not being torn down, while the retain is taken.
    fn retain_for_write(&self, id: DeviceId, poster: &Arc<Poster>) -> io::Result<RetainedDevice> {
        self.links.with(id, |link| link.retain_for_write(poster)).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "({}): expected an attached device | received: none, it was unplugged",
                    id.node().display()
                ),
            )
        })
    }
}

/// A device retained for the write thread. The retain is given back through the run loop
/// thread, by dropping this wherever that is: the device is released there, as the thread
/// that owns the manager does for every other IOKit object. If that thread has ended, the
/// manager is gone and the one retain is left behind with the process.
struct RetainedDevice {
    device: IOHIDDeviceRef,
    poster: Arc<Poster>,
}

// SAFETY: a retained CoreFoundation object may be used from any thread, and the retain is
// released on the run loop thread by `Drop`.
unsafe impl Send for RetainedDevice {}

impl RetainedDevice {
    /// Sends `report` as an output report with no report ID, and returns once the device
    /// has taken it or failed to. This is the blocking call.
    fn set_report(&self, report: &Report) -> IOReturn {
        // SAFETY: `self.device` is retained by `self`; `report` is `REPORT_SIZE` bytes that
        // IOKit copies before the call returns.
        unsafe {
            IOHIDDeviceSetReport(
                self.device,
                REPORT_TYPE_OUTPUT,
                OUTPUT_REPORT_ID,
                report.as_ptr(),
                CFIndex::try_from(REPORT_SIZE).unwrap_or(CFIndex::MAX),
            )
        }
    }
}

impl Drop for RetainedDevice {
    fn drop(&mut self) {
        let release = DeviceRelease(self.device);
        // A closed mailbox means the run loop thread is gone, and the job is dropped unrun.
        let _ = self.poster.post(move |_context| release.run());
    }
}

/// The retain of a device, to give back on the run loop thread.
struct DeviceRelease(IOHIDDeviceRef);

// SAFETY: the job that holds it releases the retain once, on the run loop thread.
unsafe impl Send for DeviceRelease {}

impl DeviceRelease {
    fn run(self) {
        // SAFETY: the retain taken in `Attached::retain_for_write`, given back once.
        unsafe { CFRelease(self.0.cast_const()) };
    }
}

/// What the run loop source's callback needs. Its address is the source's `info`.
struct PerformState {
    mailbox: Arc<Mailbox<LoopContext>>,
    context: LoopContext,
}

/// Runs the jobs that wait, in order.
fn run_jobs(state: &PerformState) {
    for job in state.mailbox.take() {
        job(&state.context);
    }
}

/// The source's callback: run the jobs, and stop the run loop once the mailbox is closed.
extern "C" fn perform_jobs(info: *mut c_void) {
    // SAFETY: `info` is the address of the `PerformState` the thread made the source with,
    // which outlives the source.
    let state = unsafe { &*info.cast::<PerformState>() };
    run_jobs(state);
    if state.mailbox.is_closed() {
        // SAFETY: no preconditions.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: this callback runs inside that run loop, so it is running.
        unsafe { CFRunLoopStop(run_loop) };
    }
}

/// The source that wakes the run loop for the jobs, in the run loop of the thread.
struct LoopSource {
    run_loop: CFRunLoopRef,
    source: Owned,
}

impl LoopSource {
    fn add(state: &PerformState) -> io::Result<Self> {
        let mut context = CFRunLoopSourceContext {
            version: 0,
            info: ptr::from_ref(state).cast_mut().cast::<c_void>(),
            retain: ptr::null(),
            release: ptr::null(),
            copy_description: ptr::null(),
            equal: ptr::null(),
            hash: ptr::null(),
            schedule: ptr::null(),
            cancel: ptr::null(),
            perform: Some(perform_jobs),
        };
        // SAFETY: `context` is a valid version 0 context, which CoreFoundation copies.
        // The result follows the Create rule.
        let source = unsafe { CFRunLoopSourceCreate(ptr::null(), 0, &raw mut context) };
        let source = Owned::new(source.cast_const(), "CFRunLoopSourceCreate")?;
        // SAFETY: no preconditions.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: `run_loop` is this thread's, `source` a live source, and the mode a
        // CoreFoundation constant.
        unsafe { CFRunLoopAddSource(run_loop, source.0.cast_mut(), default_mode()) };
        Ok(Self { run_loop, source })
    }
}

impl Drop for LoopSource {
    fn drop(&mut self) {
        // SAFETY: the source was added to this run loop in `add`, on this thread.
        unsafe { CFRunLoopRemoveSource(self.run_loop, self.source.0.cast_mut(), default_mode()) };
        // SAFETY: `self.source` is live; after this the run loop never calls it.
        unsafe { CFRunLoopSourceInvalidate(self.source.0.cast_mut()) };
    }
}

/// The manager, scheduled on this thread's run loop and opened; closed and unscheduled on
/// drop.
struct ManagerSession {
    manager: Owned,
    run_loop: CFRunLoopRef,
    scheduled: bool,
    open: bool,
}

impl ManagerSession {
    /// Matches FIDO devices, schedules the manager on the current run loop and opens it.
    fn start(manager: Owned) -> io::Result<Self> {
        let matching = fido_matching()?;
        // SAFETY: `manager` and `matching` are live; the manager keeps its own reference
        // to the dictionary.
        unsafe { IOHIDManagerSetDeviceMatching(manager.0.cast_mut(), matching.0) };
        // SAFETY: no preconditions.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        let mut session = Self { manager, run_loop, scheduled: false, open: false };
        // SAFETY: the manager is live, the run loop is this thread's, and the mode a
        // CoreFoundation constant.
        unsafe {
            IOHIDManagerScheduleWithRunLoop(session.manager.0.cast_mut(), run_loop, default_mode());
        }
        session.scheduled = true;
        // SAFETY: the manager is live and scheduled.
        let status = unsafe { IOHIDManagerOpen(session.manager.0.cast_mut(), OPTIONS_NONE) };
        if status != 0 {
            return Err(io_return_error("IOHIDManagerOpen", status));
        }
        session.open = true;
        Ok(session)
    }
}

impl Drop for ManagerSession {
    fn drop(&mut self) {
        if self.scheduled {
            // SAFETY: scheduled in `start`, on this run loop.
            unsafe {
                IOHIDManagerUnscheduleFromRunLoop(
                    self.manager.0.cast_mut(),
                    self.run_loop,
                    default_mode(),
                );
            }
        }
        if self.open {
            // SAFETY: opened in `start`, closed once.
            unsafe { IOHIDManagerClose(self.manager.0.cast_mut(), OPTIONS_NONE) };
        }
    }
}

/// What a thread other than the loop's needs to wake it: its run loop and its source, each
/// retained for this.
struct LoopWake {
    run_loop: CFRunLoopRef,
    source: CFRunLoopSourceRef,
}

// SAFETY: signalling a source and waking a run loop are the calls CoreFoundation allows
// from any thread, and both objects are retained by this value until it drops.
unsafe impl Send for LoopWake {}
// SAFETY: as above.
unsafe impl Sync for LoopWake {}

impl LoopWake {
    fn retain(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef) -> Self {
        // SAFETY: both are live objects of the thread that calls this.
        unsafe { CFRetain(run_loop.cast_const()) };
        // SAFETY: as above.
        unsafe { CFRetain(source.cast_const()) };
        Self { run_loop, source }
    }

    fn signal(&self) {
        // SAFETY: both are retained by `self`.
        unsafe { CFRunLoopSourceSignal(self.source) };
        // SAFETY: as above.
        unsafe { CFRunLoopWakeUp(self.run_loop) };
    }
}

impl Drop for LoopWake {
    fn drop(&mut self) {
        // SAFETY: the retains taken in `retain`, given back once.
        unsafe { CFRelease(self.source.cast_const()) };
        // SAFETY: as above.
        unsafe { CFRelease(self.run_loop.cast_const()) };
    }
}

/// How to give the run loop thread a job from any thread: its mailbox and what wakes it.
/// The write thread holds one too, to give back the devices it was lent, so it is not part
/// of [`LoopHost`], whose drop waits for that thread.
struct Poster {
    mailbox: Arc<Mailbox<LoopContext>>,
    wake: LoopWake,
}

impl Poster {
    /// Gives `job` to the run loop thread and wakes it.
    fn post(&self, job: impl FnOnce(&LoopContext) + Send + 'static) -> Result<(), PostError> {
        self.mailbox.post(job)?;
        self.wake.signal();
        Ok(())
    }

    /// Closes the mailbox: the jobs that wait still run, and then the thread ends.
    fn close(&self) {
        self.mailbox.close();
        self.wake.signal();
    }
}

/// What the write thread runs: one write, and the answer to whoever waits for it.
type WriteJob = Box<dyn FnOnce() + Send>;

/// The run loop thread: starts the manager, tells `ready` how that went, and serves jobs
/// until the mailbox is closed.
fn serve(mailbox: &Arc<Mailbox<LoopContext>>, ready: &SyncSender<io::Result<LoopWake>>) {
    // SAFETY: no preconditions. The result follows the Create rule.
    let created = unsafe { IOHIDManagerCreate(ptr::null(), OPTIONS_NONE) };
    let manager = match Owned::new(created.cast_const(), "IOHIDManagerCreate") {
        Ok(manager) => manager,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let state = Box::new(PerformState {
        mailbox: Arc::clone(mailbox),
        context: LoopContext { manager: manager.0.cast_mut(), links: Links::new() },
    });
    let source = match LoopSource::add(&state) {
        Ok(source) => source,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let session = match ManagerSession::start(manager) {
        Ok(session) => session,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    // Let the run loop handle what waits for it, so the devices that are plugged in are
    // known to the manager before the first listing asks.
    for _ in 0..STARTUP_TURNS {
        // SAFETY: the mode is a CoreFoundation constant and this is the loop's thread.
        let turn = unsafe { CFRunLoopRunInMode(default_mode(), 0.0, 1) };
        if turn != RUN_LOOP_HANDLED_SOURCE {
            break;
        }
    }
    let wake = LoopWake::retain(source.run_loop, source.source.0.cast_mut());
    if ready.send(Ok(wake)).is_err() {
        // The starter gave up waiting; nobody will use this thread.
        mailbox.close();
    }
    while !mailbox.is_closed() {
        // SAFETY: the mode is a CoreFoundation constant and this is the loop's thread.
        let outcome = unsafe { CFRunLoopRunInMode(default_mode(), LOOP_SLICE_SECONDS, 0) };
        if outcome == RUN_LOOP_FINISHED {
            break;
        }
    }
    // Jobs posted before the close still run, so no request is left without an answer.
    mailbox.close();
    run_jobs(&state);
    // The source goes first, so nothing runs a job any more; then the state, whose links
    // unregister their callbacks and release their devices on this thread; then the manager
    // is unscheduled and closed.
    drop(source);
    drop(state);
    drop(session);
}

fn spawn_error(what: &str, error: &io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("({what}): expected a thread to start | received: {error}"),
    )
}

/// The run loop thread and the write thread, the mailbox of the first and what wakes it.
/// Dropping the last reference ends both threads.
struct LoopHost {
    poster: Arc<Poster>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Where writes go to the write thread; taken away to end it.
    writes: Mutex<Option<SyncSender<WriteJob>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
    exited: Arc<AtomicBool>,
}

impl LoopHost {
    fn start() -> io::Result<Arc<Self>> {
        let mailbox = Arc::new(Mailbox::new());
        let exited = Arc::new(AtomicBool::new(false));
        let (writes_tx, writes_rx) = mpsc::sync_channel::<WriteJob>(WRITE_QUEUE_ROOM);
        // The write thread ends by itself once `writes_tx` is dropped, as it is when the
        // start fails below.
        let writer = thread::Builder::new()
            .name("chaveiro-iohid-write".to_owned())
            .spawn(move || {
                for job in writes_rx {
                    job();
                }
            })
            .map_err(|error| spawn_error("IOHID write thread", &error))?;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("chaveiro-iohid".to_owned())
            .spawn({
                let mailbox = Arc::clone(&mailbox);
                let exited = Arc::clone(&exited);
                move || {
                    serve(&mailbox, &ready_tx);
                    mailbox.close();
                    exited.store(true, Ordering::Release);
                }
            })
            .map_err(|error| spawn_error("IOHID thread", &error))?;
        match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(wake)) => Ok(Arc::new(Self {
                poster: Arc::new(Poster { mailbox, wake }),
                thread: Mutex::new(Some(thread)),
                writes: Mutex::new(Some(writes_tx)),
                writer: Mutex::new(Some(writer)),
                exited,
            })),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                // The thread ends by itself once it finds the mailbox closed.
                mailbox.close();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "(IOHIDManager): expected it to start within {} s | received: no answer",
                        START_TIMEOUT.as_secs()
                    ),
                ))
            }
        }
    }

    /// Gives `job` to the run loop thread and wakes it.
    fn post(&self, job: impl FnOnce(&LoopContext) + Send + 'static) -> Result<(), PostError> {
        self.poster.post(job)
    }

    /// Gives `job`, which may block, to the write thread. It does not wait for it.
    fn run_blocking(&self, job: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(writes) = writes.as_ref() else {
            return Err(io::Error::other(
                "(iohid write): expected the write thread running | received: it has ended",
            ));
        };
        writes.try_send(Box::new(job)).map_err(|error| match error {
            TrySendError::Full(_) => io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!(
                    "(iohid write): expected the write thread free | received: {WRITE_QUEUE_ROOM} writes still waiting behind a key that does not answer"
                ),
            ),
            TrySendError::Disconnected(_) => io::Error::other(
                "(iohid write): expected the write thread running | received: it has ended",
            ),
        })
    }

    /// Runs `job` on the thread and returns what it returns, waiting at most
    /// [`REQUEST_TIMEOUT`].
    fn request<T: Send + 'static>(
        &self,
        job: impl FnOnce(&LoopContext) -> T + Send + 'static,
    ) -> io::Result<T> {
        let (answer_tx, answer_rx) = mpsc::sync_channel(1);
        self.post(move |context| {
            let _ = answer_tx.send(job(context));
        })
        .map_err(|error| io::Error::other(error.to_string()))?;
        answer_rx.recv_timeout(REQUEST_TIMEOUT).map_err(|error| match error {
            RecvTimeoutError::Timeout => io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "(IOHID thread): expected an answer within {} s | received: nothing",
                    REQUEST_TIMEOUT.as_secs()
                ),
            ),
            RecvTimeoutError::Disconnected => io::Error::other(
                "(IOHID thread): expected an answer | received: the thread ended before it ran the job",
            ),
        })
    }
}

impl Drop for LoopHost {
    fn drop(&mut self) {
        // The write thread first: it hands the devices it was lent back to the run loop
        // thread, which has to be there to take them. It ends after the write it is in, which
        // IOKit answers or fails.
        drop(self.writes.lock().unwrap_or_else(PoisonError::into_inner).take());
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        self.poster.close();
        let thread = self.thread.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(thread) = thread {
            // A thread that panicked has nothing more to say here.
            let _ = thread.join();
        }
    }
}

/// A manager that lists and opens the FIDO devices of this Mac. It owns the run loop thread;
/// the thread ends when the manager and every device opened through it are dropped.
#[derive(Clone)]
pub struct IoHidManager {
    host: Arc<LoopHost>,
}

impl fmt::Debug for IoHidManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoHidManager")
            .field("thread_ended", &self.host.exited.load(Ordering::Acquire))
            .finish()
    }
}

impl IoHidManager {
    /// Starts the thread, and the manager on it.
    ///
    /// # Errors
    ///
    /// The system's error naming the call that failed. [`io::ErrorKind::PermissionDenied`]
    /// means macOS does not let this program read HID devices: it needs Input Monitoring
    /// access under System Settings, Privacy & Security.
    pub fn start() -> io::Result<Self> {
        Ok(Self { host: LoopHost::start()? })
    }

    /// The FIDO devices that are plugged in, lowest ID first: at most 16, from at most 256
    /// the manager lists.
    ///
    /// # Errors
    ///
    /// When the thread does not answer or has ended, or IOKit's list cannot be read.
    pub fn devices(&self) -> io::Result<Vec<DeviceId>> {
        self.host.request(LoopContext::fido_device_ids)?
    }

    /// Opens the FIDO device `id`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::NotFound`] when no FIDO device with that ID is plugged in,
    /// and the thread's errors. A device whose input callback failed earlier is attached
    /// again here, not refused.
    pub fn open(&self, id: DeviceId) -> io::Result<IoHidDevice> {
        let queue = self.host.request(move |context| context.open_link(id))??;
        Ok(IoHidDevice { id, queue, host: Arc::clone(&self.host) })
    }

    /// Set once the thread has ended. For the tests of how it ends.
    #[cfg(test)]
    fn exit_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.host.exited)
    }
}

/// An open FIDO device. Reads wait on the queue its input reports go to; a write goes to
/// the write thread and waits for IOKit's answer. Two devices open on the same key share one
/// queue, so one exchange at a time is the use.
///
/// It holds the queue and the ID, and no IOKit object: dropping it, on any thread, tears
/// nothing down. The attachment the callbacks point to is the run loop thread's.
pub struct IoHidDevice {
    id: DeviceId,
    queue: Arc<ReportQueue>,
    /// Keeps the threads alive for as long as the device is used.
    host: Arc<LoopHost>,
}

impl fmt::Debug for IoHidDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoHidDevice").field("unplugged", &self.queue.is_closed()).finish()
    }
}

impl IoHidDevice {
    /// Sends `report` to the device as an output report with no report ID, waiting at most
    /// `timeout` for IOKit to say the device took it.
    ///
    /// The run loop thread lends the device to the write thread, which makes the blocking
    /// call. A call that outlasts `timeout` is not interrupted (IOKit has no way to), but
    /// the caller is told at `timeout` and the write thread, busy until IOKit answers, turns
    /// away the writes that pile up behind it. A write that was still waiting behind it when
    /// its caller gave up is dropped unsent once the call returns, so it cannot reach the key
    /// in the middle of the next exchange.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::TimedOut`] when the device takes nothing for `timeout`, and the
    /// error for IOKit's own: [`io::ErrorKind::NotConnected`] for an unplugged device.
    pub fn write_report(&mut self, report: &Report, timeout: Duration) -> io::Result<()> {
        let id = self.id;
        let poster = Arc::clone(&self.host.poster);
        let device = self.host.request(move |context| context.retain_for_write(id, &poster))??;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let bytes = *report;
        let abandoned = Abandoned::new();
        // The device is dropped once the write is done, or dropped unwritten (see
        // `abandonable_write`), which gives its retain back to the run loop thread.
        self.host.run_blocking(abandonable_write(abandoned.clone(), done_tx, move || {
            device.set_report(&bytes)
        }))?;
        match done_rx.recv_timeout(timeout) {
            Ok(0) => Ok(()),
            Ok(status) => Err(io_return_error("IOHIDDeviceSetReport", status)),
            Err(RecvTimeoutError::Timeout) => {
                // A write still queued behind a stuck call must not go out later, into the
                // next exchange.
                abandoned.set();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "(iohid write): expected the device to take the report within {} ms | received: nothing",
                        timeout.as_millis()
                    ),
                ))
            }
            Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(
                "(iohid write): expected the report to be sent | received: the run loop thread ended first",
            )),
        }
    }

    /// Waits at most `timeout` for the next report, and returns it, or `None` when none
    /// came.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a report that is not 64 bytes and
    /// [`io::ErrorKind::NotConnected`] once the device is unplugged and what it said before
    /// is read.
    pub fn read_report(&mut self, timeout: Duration) -> io::Result<Option<Report>> {
        self.queue.pop(timeout)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// A manager, or the reason it did not start, for a test that says so.
    fn started() -> IoHidManager {
        IoHidManager::start()
            .unwrap_or_else(|error| panic!("(IOHIDManager): expected it to start | {error}"))
    }

    #[test]
    fn the_manager_starts_lists_no_key_on_a_machine_without_one_and_stops_cleanly() {
        let manager = started();

        let devices = manager.devices().unwrap_or_else(|error| {
            panic!("(devices): expected a list, possibly empty | received: {error}")
        });

        // A runner has no key. A developer's Mac may, and then only the shape counts.
        if std::env::var_os("CI").is_some() {
            assert!(devices.is_empty(), "(devices on CI): expected none | received: {devices:?}");
        }
        assert!(devices.len() <= super::super::MAX_DEVICES, "(devices): expected at most 16");
        drop(manager);
    }

    #[test]
    fn the_run_loop_thread_ends_when_its_manager_is_dropped() {
        let manager = started();
        let exited = manager.exit_flag();
        assert!(!exited.load(Ordering::Acquire), "(thread): expected it running before the drop");

        drop(manager);

        assert!(
            exited.load(Ordering::Acquire),
            "(thread): expected it ended once the manager was dropped"
        );
    }

    #[test]
    fn the_thread_outlives_a_clone_of_the_manager_and_ends_with_the_last() {
        let manager = started();
        let clone = manager.clone();
        let exited = manager.exit_flag();

        drop(manager);
        assert!(!exited.load(Ordering::Acquire), "(thread): expected it kept by the clone");
        assert!(clone.devices().is_ok());
        drop(clone);

        assert!(exited.load(Ordering::Acquire), "(thread): expected it ended with the last owner");
    }

    #[test]
    fn starting_and_stopping_repeatedly_leaves_no_thread_behind() {
        for round in 0..10 {
            let manager = started();
            let exited = manager.exit_flag();
            if round % 2 == 0 {
                let _ = manager.devices();
            }
            drop(manager);
            assert!(exited.load(Ordering::Acquire), "(thread of round {round}): expected it ended");
        }
    }

    #[test]
    fn a_job_runs_on_the_named_thread_and_not_on_the_callers() {
        let manager = started();

        let name =
            manager.host.request(|_context| thread::current().name().map(str::to_owned)).unwrap();

        assert_eq!(name.as_deref(), Some("chaveiro-iohid"));
        assert_ne!(thread::current().name(), Some("chaveiro-iohid"));
    }

    #[test]
    fn jobs_posted_one_after_the_other_run_in_that_order() {
        let manager = started();
        let order = Arc::new(Mutex::new(Vec::new()));
        for number in 0..5 {
            let order = Arc::clone(&order);
            manager.host.post(move |_context| order.lock().unwrap().push(number)).unwrap();
        }

        // A request is behind the five, so its answer comes after they ran.
        manager.host.request(|_context| ()).unwrap();

        assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3, 4]);
    }

    #[test]
    fn opening_a_device_that_is_not_plugged_in_names_its_node() {
        let manager = started();
        let id = DeviceId(0x00c0_ffee);

        let error = manager.open(id).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(
            error.to_string().contains("iohid-0000000000c0ffee"),
            "(open error): expected the node | received: {error}"
        );
    }

    #[test]
    fn a_request_to_a_thread_that_ended_fails_at_once_and_says_so() {
        let manager = started();
        manager.host.poster.close();
        let started_at = Instant::now();

        let error = manager.devices().unwrap_err();

        assert!(
            error.to_string().contains("thread has ended"),
            "(error): expected the thread's end | received: {error}"
        );
        assert!(
            started_at.elapsed() < Duration::from_secs(2),
            "(wait): expected an answer at once | received: {:?}",
            started_at.elapsed()
        );
    }

    #[test]
    fn jobs_posted_before_the_close_still_run_and_answer() {
        let manager = started();
        let (answer_tx, answer_rx) = mpsc::sync_channel(1);
        manager
            .host
            .post(move |_context| {
                let _ = answer_tx.send("ran");
            })
            .unwrap();
        manager.host.poster.close();

        let answer = answer_rx.recv_timeout(Duration::from_secs(5));

        assert_eq!(answer, Ok("ran"));
    }

    #[test]
    fn a_blocking_job_runs_on_the_write_thread_and_not_on_the_run_loop_thread() {
        let manager = started();
        let (name_tx, name_rx) = mpsc::sync_channel(1);

        manager
            .host
            .run_blocking(move || {
                let _ = name_tx.send(thread::current().name().map(str::to_owned));
            })
            .unwrap();

        let name = name_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(name.as_deref(), Some("chaveiro-iohid-write"));
    }

    #[test]
    fn a_blocked_write_thread_does_not_stop_the_run_loop_from_answering() {
        let manager = started();
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        manager
            .host
            .run_blocking(move || {
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            })
            .unwrap();

        let answered = manager.host.request(|_context| "answered");

        assert_eq!(answered.unwrap(), "answered");
        release_tx.send(()).unwrap();
    }

    #[test]
    fn writes_piling_up_behind_a_write_that_never_ends_are_turned_away() {
        let manager = started();
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        manager
            .host
            .run_blocking(move || {
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
            })
            .unwrap();
        // The thread is busy with the first; its queue takes four more.
        let mut turned_away = None;
        for _ in 0..=WRITE_QUEUE_ROOM + 1 {
            if let Err(error) = manager.host.run_blocking(|| {}) {
                turned_away = Some(error);
                break;
            }
        }

        let error = turned_away.expect("(write queue): expected a write to be turned away");

        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy, "received: {error}");
        assert!(error.to_string().contains("still waiting"), "received: {error}");
        release_tx.send(()).unwrap();
    }

    #[test]
    fn dropping_the_manager_waits_for_the_write_thread_and_ends_both_threads() {
        let manager = started();
        let exited = manager.exit_flag();
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        manager
            .host
            .run_blocking(move || {
                thread::sleep(Duration::from_millis(100));
                let _ = done_tx.send("finished");
            })
            .unwrap();

        drop(manager);

        assert_eq!(done_rx.try_recv(), Ok("finished"), "(write): expected it to have finished");
        assert!(exited.load(Ordering::Acquire), "(run loop thread): expected it ended");
    }

    #[test]
    fn a_write_to_a_device_that_is_not_attached_says_it_is_not_connected() {
        let manager = started();
        let poster = Arc::clone(&manager.host.poster);
        let id = DeviceId(0x00c0_ffee);

        let retained = manager.host.request(move |context| context.retain_for_write(id, &poster));

        let error = retained.unwrap().err().expect("(retain): expected an error");
        assert_eq!(error.kind(), io::ErrorKind::NotConnected, "received: {error}");
        assert!(
            error.to_string().contains("iohid-0000000000c0ffee"),
            "(error): expected the node | received: {error}"
        );
    }
}
