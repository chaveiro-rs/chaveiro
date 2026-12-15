// SPDX-License-Identifier: GPL-3.0-or-later

//! A FIDO security key spoken to directly: CTAP over HID, with no library for it.
//!
//! Linux hands a FIDO device to any program that may open its `/dev/hidraw*` node, and macOS
//! to one that opens it through IOKit's `IOHIDManager`, so the agent can ask it for the
//! assertion itself. What that takes is small enough to write out, and the libraries that do
//! it are a C build and `libudev` (`ctap-hid-fido2`), OpenSSL or NSS (`authenticator-rs`), or
//! a native library (`libfido2`): none of which this project takes for one command.
//!
//! - [`discovery`]: which hidraw nodes are FIDO devices, from the kernel's own listing, and
//!   the [`HidDiscovery`](discovery::HidDiscovery) every system's listing is.
//! - [`iokit`]: the same on macOS, over the manager of `chaveiro-platform`'s `iohid`.
//! - [`ctaphid`]: the 64-byte reports, the channel, keepalives, cancel and every bound.
//! - [`cbor`], [`ctap2`], [`client_pin`], [`u2f`]: the commands and answers, as functions of
//!   bytes; `client_pin` is the PIN/UV auth protocols and the PIN's `pinUvAuthToken`.
//! - [`authenticator`]: asks each device if it holds the key, and the one that does for
//!   the signature, as OpenSSH's `sk-usbhid` does.
//!
//! Only the device itself is the system's: `chaveiro-platform`'s `hidraw` (Linux) or `iohid`
//! (macOS) opens it and bounds every wait. Everything above it runs against a
//! [`ctaphid::HidDevice`], which the tests give a scripted key.

pub mod authenticator;
pub mod cbor;
pub mod client_pin;
pub mod ctap2;
pub mod ctaphid;
pub mod discovery;
pub mod iokit;
#[cfg(target_os = "linux")]
pub mod system;
pub mod u2f;

#[cfg(test)]
pub(crate) mod scripted;
