// SPDX-License-Identifier: GPL-3.0-or-later

//! COM's multithreaded apartment, held for the life of the process.
//!
//! The `windows` crate keeps the factory of each WinRT class it is asked for in a static, and
//! a factory lives in the library that implements the class. COM unloads those libraries when
//! the last thread that joined COM leaves it, and the next call through the static then runs
//! code that is gone. The crate holds the apartment itself only when it finds none, so a
//! factory first asked for while some other thread was in the apartment for a moment, as the
//! one that reads the BitLocker state is at each status, was left dangling.
//!
//! Whoever calls a WinRT class calls [`hold_multithreaded_apartment`] first.

#![allow(unsafe_code)]

use std::sync::OnceLock;

use windows::Win32::System::Com::CoIncrementMTAUsage;
use windows::core::{HRESULT, Result};

/// Keeps the multithreaded apartment, and with it the libraries of WinRT, until the process
/// ends. Only the first call does anything; it neither joins the calling thread to an
/// apartment nor changes the one it is in.
///
/// # Errors
///
/// The system refused, and no WinRT class may be used. Every later call gives the same error.
pub(crate) fn hold_multithreaded_apartment() -> Result<()> {
    static HELD: OnceLock<std::result::Result<(), HRESULT>> = OnceLock::new();
    HELD.get_or_init(|| {
        // SAFETY: the call takes nothing and returns a cookie. It is dropped, which does not
        // give the apartment back: only `CoDecrementMTAUsage` would.
        unsafe { CoIncrementMTAUsage() }.map(|_cookie| ()).map_err(|error| error.code())
    })
    .map_err(Into::into)
}
