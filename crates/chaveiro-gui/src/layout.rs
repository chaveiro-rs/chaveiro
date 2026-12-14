// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-instance window geometry. Fixture windows never read or write the user's layout.

use chaveiro_platform::config_file::ConfigFile;
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, LogicalSize};

use super::{App, AppWindow};

#[derive(Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
struct Dimensions {
    window: Option<(f32, f32)>,
    // Zero means automatic. Store the request, never a temporarily constrained width.
    sidebar: f32,
    vault: f32,
    activity: f32,
}

pub(super) struct Layout {
    file: ConfigFile,
    original: Dimensions,
}

impl Layout {
    pub(super) fn restore(file: ConfigFile, view: &AppWindow) -> Self {
        let original: Dimensions = file
            .read()
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let app = view.global::<App>();
        if (176.0..=360.0).contains(&original.sidebar) {
            app.set_sidebar_size(original.sidebar);
        }
        if (240.0..=16384.0).contains(&original.vault) {
            app.set_vault_list_size(original.vault);
        }
        if (300.0..=16384.0).contains(&original.activity) {
            app.set_activity_detail_size(original.activity);
        }
        if let Some((width, height)) = original.window
            && (800.0..=16384.0).contains(&width)
            && (480.0..=16384.0).contains(&height)
        {
            view.window().set_size(LogicalSize::new(width, height));
        }
        Self { file, original }
    }

    /// Writes the sizes `view` has now, when they differ from the last ones read or
    /// written. Called as the window ends, and before it asks for a new process, which
    /// reads them as it starts.
    pub(super) fn save(&mut self, view: &AppWindow) {
        let app = view.global::<App>();
        let window = view.window();
        let size = window.size().to_logical(window.scale_factor());
        let normal = !window.is_minimized()
            && !window.is_maximized()
            && size.width >= 800.0
            && size.height >= 480.0;
        let current = Dimensions {
            window: if normal { Some((size.width, size.height)) } else { self.original.window },
            sidebar: app.get_sidebar_size(),
            vault: app.get_vault_list_size(),
            activity: app.get_activity_detail_size(),
        };
        if current != self.original
            && let Ok(text) = serde_json::to_string(&current)
        {
            // A read-only state directory must never prevent the window from quitting.
            let _ = self.file.replace(&text);
            self.original = current;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headless_display::HeadlessDisplay;

    #[test]
    fn a_new_window_recovers_manual_sizes_and_leaves_automatic_columns_alone() {
        let display = HeadlessDisplay::install().unwrap();
        display.forget_windows();
        let path =
            std::env::temp_dir().join(format!("chaveiro-layout-{}.json", std::process::id()));
        use std::io::Write;
        std::fs::File::create_new(&path).unwrap().write_all(b"invalid").unwrap();
        let first = AppWindow::new().unwrap();
        let mut layout = Layout::restore(ConfigFile::new(&path), &first);
        let app = first.global::<App>();
        assert_eq!(app.get_sidebar_size().to_bits(), 0, "invalid layout should use auto");
        first.show().unwrap();
        display.render(1200, 720).unwrap();
        app.set_sidebar_size(270.0);
        app.set_vault_list_size(580.0);
        app.set_activity_detail_size(420.0);
        layout.save(&first);
        // Saved before a new process is asked for, then again as the old one ends: the
        // second save has nothing new to write.
        let written = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        layout.save(&first);
        assert!(!path.exists(), "(second save, nothing changed): expected no write");
        std::fs::write(&path, written).unwrap();
        first.hide().unwrap();
        display.forget_windows();
        let next = AppWindow::new().unwrap();
        let mut layout = Layout::restore(ConfigFile::new(&path), &next);
        let restored = next.global::<App>();
        assert_eq!(restored.get_sidebar_size().to_bits(), 270_f32.to_bits());
        assert_eq!(restored.get_vault_list_size().to_bits(), 580_f32.to_bits());
        assert_eq!(restored.get_activity_detail_size().to_bits(), 420_f32.to_bits());
        restored.set_activity_detail_size(0.0);
        layout.save(&next);
        let saved: Dimensions = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.activity.to_bits(), 0, "reset must persist as automatic");
        assert_eq!(saved.vault.to_bits(), 580_f32.to_bits(), "preserve the unclamped request");
        assert_eq!(next.window().size(), slint::PhysicalSize::new(1200, 720));
        std::fs::remove_file(path).unwrap();
    }
}
