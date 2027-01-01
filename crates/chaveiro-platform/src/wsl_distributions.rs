// SPDX-License-Identifier: GPL-3.0-or-later

//! The WSL distributions the user has registered, read from the registry: asking `wsl.exe`
//! would start WSL.

use crate::registry;

/// Where WSL keeps one subkey for each distribution, under `HKEY_CURRENT_USER`.
const LXSS: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";

/// The names of the current user's distributions, without the ones Docker Desktop keeps
/// for itself. Empty also when there is no WSL or the key cannot be read.
#[must_use]
pub fn registered() -> Vec<String> {
    under(LXSS)
}

fn under(subkey: &str) -> Vec<String> {
    let name_of = |child: String| {
        let child = format!(r"{subkey}\{child}");
        registry::read_text(&child, "DistributionName", registry::EXPANDED).ok().flatten()
    };
    let mut names: Vec<String> = registry::child_keys(subkey)
        .into_iter()
        .filter_map(name_of)
        .map(|(name, _kind)| name)
        .filter(|name| !name.starts_with("docker-desktop"))
        .collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Registry::REG_SZ;

    use super::*;
    use crate::registry::tests::ThrowawayKey;

    #[test]
    fn distributions_are_read_by_name_without_dockers_own() {
        let key = ThrowawayKey::new("lxss");
        assert_eq!(under(&key.0), Vec::<String>::new(), "(missing key): expected none");
        for (child, name) in [("{1}", "Ubuntu"), ("{2}", "docker-desktop-data"), ("{3}", "Debian")]
        {
            let child = format!(r"{}\{child}", key.0);
            registry::write_text(&child, "DistributionName", name, REG_SZ).unwrap();
        }

        assert_eq!(under(&key.0), ["Debian", "Ubuntu"]);
    }
}
