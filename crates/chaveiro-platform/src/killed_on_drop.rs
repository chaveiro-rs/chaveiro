// SPDX-License-Identifier: GPL-3.0-or-later

//! A test's child process that does not outlive the test.

use std::process::Child;

/// A child that is killed and collected when this is dropped, so a failed assertion leaves
/// no process behind.
pub(crate) struct KilledOnDrop(pub(crate) Child);

impl Drop for KilledOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
