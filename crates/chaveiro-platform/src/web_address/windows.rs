// SPDX-License-Identifier: GPL-3.0-or-later

//! `ShellExecuteExW` with the address as the file of the `open` verb.

#![allow(unsafe_code)]

use std::io;

use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use super::WebAddress;
use crate::win32::wide;

pub(super) fn open(address: &WebAddress) -> Result<(), String> {
    let verb = wide("open");
    let file = wide(address.as_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).map_err(|error| error.to_string())?,
        // The thread ends after this call, so the launch must finish inside it.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..SHELLEXECUTEINFOW::default()
    };
    // SAFETY: no reserved pointer; the flags are constants the function takes.
    let com = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).cast_unsigned(),
        )
    };
    // SAFETY: `info` is sized and valid for the call, and its strings end in NUL and
    // outlive it.
    let executed = unsafe { ShellExecuteExW(&raw mut info) };
    let opened = if executed == 0 { Err(io::Error::last_os_error().to_string()) } else { Ok(()) };
    if com >= 0 {
        // SAFETY: balances the call above, which entered COM on this thread.
        unsafe { CoUninitialize() };
    }
    opened
}
