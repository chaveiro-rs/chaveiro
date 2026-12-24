// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro browser setup`: telling the browsers of this user where the program is that
//! the extension speaks to.
//!
//! A browser starts a native messaging host only from a manifest it finds in a place of its
//! own: a file in its data directory, or on Windows a registry key that names the file. Each
//! is written for the current user alone. What was there before is kept in
//! `browser-setup.json` in the state directory, so that undoing puts it back. The manifests
//! of other programs have other names and are never looked at.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chaveiro_i18n::tr;
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_platform::paths::{System, is_absolute_for};
use chaveiro_platform::user_registry::UserRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ssh_setup::Confirm;

/// The name the extension asks its browser for. Browsers take no hyphen in it.
const HOST_NAME: &str = "io.github.chaveiro_rs.chaveiro";

/// The extension's id in Firefox, which its own manifest states.
const FIREFOX_EXTENSION: &str = "chaveiro@chaveiro-rs.github.io";

/// The extension's ids in the browsers built on Chromium. One manifest names them all: Edge
/// reads the first it finds, and falls back to the one of Chrome.
///
/// This one is of the `key` in `extension/src/manifest.json`, for loading it from source. The
/// ids of the Chrome Web Store and of Edge Add-ons take its place before the extension is
/// released.
const CHROMIUM_EXTENSIONS: [&str; 1] = ["ndgonamohpllijkddnkhhamlfaeidbdm"];

/// The host's file name on this system.
const HOST_FILE_NAME: &str =
    if cfg!(windows) { "chaveiro-browser-host.exe" } else { "chaveiro-browser-host" };

/// Which manifest a browser reads: the two name the extensions they let in differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Chromium,
    Firefox,
}

impl Family {
    /// The manifest that names `host` as the program.
    fn manifest(self, host: &Path) -> String {
        let mut manifest = json!({
            "name": HOST_NAME,
            "description": "chaveiro: fills logins from your vault",
            "path": host.display().to_string(),
            "type": "stdio",
        });
        let (field, extensions) = match self {
            Self::Chromium => {
                let origins = CHROMIUM_EXTENSIONS.map(|id| format!("chrome-extension://{id}/"));
                ("allowed_origins", json!(origins))
            }
            Self::Firefox => ("allowed_extensions", json!([FIREFOX_EXTENSION])),
        };
        if let Some(object) = manifest.as_object_mut() {
            object.insert(field.to_owned(), extensions);
        }
        format!("{manifest:#}\n")
    }

    /// The manifest's file name on Windows, where one file serves every browser of a family.
    const fn windows_file(self) -> &'static str {
        match self {
            Self::Chromium => "chromium.json",
            Self::Firefox => "firefox.json",
        }
    }
}

/// Where a registration, or a part of one, is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Place {
    /// A manifest file.
    File(PathBuf),
    /// The default value of a key under `HKEY_CURRENT_USER`: the path of a manifest file.
    RegistryKey(String),
}

impl Place {
    fn label(&self) -> String {
        match self {
            Self::File(path) => path.display().to_string(),
            Self::RegistryKey(key) => format!(r"HKCU\{key}"),
        }
    }
}

/// A browser the user has.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Browser {
    name: &'static str,
    family: Family,
    /// Where it looks for the host.
    place: Place,
}

/// The browsers of this user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Browsers {
    supported: Vec<Browser>,
    /// Ones in a sandbox that keeps them from starting a program, with its kind.
    sandboxed: Vec<(&'static str, &'static str)>,
}

impl Browsers {
    /// The browsers with a data directory, which each makes when it is first opened.
    /// `variable` reads the environment, and `is_directory` looks at the disk.
    #[must_use]
    pub fn find(
        system: System,
        variable: &dyn Fn(&str) -> Option<OsString>,
        is_directory: &dyn Fn(&Path) -> bool,
    ) -> Self {
        let folder = |name: &str| {
            variable(name).map(PathBuf::from).filter(|path| is_absolute_for(system, path))
        };
        let home = || folder("HOME");
        let mut found = Self::default();
        let mut add = |name, family, data: Option<PathBuf>, place: Option<Place>| {
            if let (Some(data), Some(place)) = (data, place)
                && is_directory(&data)
            {
                found.supported.push(Browser { name, family, place });
            }
        };
        // Chrome, Chromium and Edge keep user manifests in their data directory.
        let inside = |data: &Option<PathBuf>| {
            data.as_ref().map(|data| {
                Place::File(data.join("NativeMessagingHosts").join(format!("{HOST_NAME}.json")))
            })
        };
        match system {
            System::Windows => {
                let key = |vendor: &str| {
                    Some(Place::RegistryKey(format!(
                        r"Software\{vendor}\NativeMessagingHosts\{HOST_NAME}"
                    )))
                };
                for (name, directory) in [
                    ("Google Chrome", r"Google\Chrome"),
                    ("Microsoft Edge", r"Microsoft\Edge"),
                    ("Chromium", "Chromium"),
                ] {
                    let data =
                        folder("LOCALAPPDATA").map(|base| base.join(directory).join("User Data"));
                    add(name, Family::Chromium, data, key(directory));
                }
                let firefox = folder("APPDATA").map(|base| base.join(r"Mozilla\Firefox"));
                add("Firefox", Family::Firefox, firefox, key("Mozilla"));
            }
            System::MacOs => {
                let support = || home().map(|home| home.join("Library/Application Support"));
                for (name, directory) in [
                    ("Google Chrome", "Google/Chrome"),
                    ("Microsoft Edge", "Microsoft Edge"),
                    ("Chromium", "Chromium"),
                ] {
                    let data = support().map(|base| base.join(directory));
                    let place = inside(&data);
                    add(name, Family::Chromium, data, place);
                }
                let place = inside(&support().map(|base| base.join("Mozilla")));
                add("Firefox", Family::Firefox, support().map(|base| base.join("Firefox")), place);
            }
            System::Linux => {
                let config = || {
                    folder("XDG_CONFIG_HOME").or_else(|| home().map(|home| home.join(".config")))
                };
                for (name, directory) in [
                    ("Google Chrome", "google-chrome"),
                    ("Microsoft Edge", "microsoft-edge"),
                    ("Chromium", "chromium"),
                ] {
                    let data = config().map(|base| base.join(directory));
                    let place = inside(&data);
                    add(name, Family::Chromium, data, place);
                }
                // Firefox keeps new profiles under the XDG directory since 147, and looks
                // there for manifests since 164 only. Every version reads the old place,
                // and making it does not move the profiles back.
                let legacy = home().map(|home| home.join(".mozilla"));
                let profiles = [legacy.clone(), config().map(|base| base.join("mozilla"))]
                    .into_iter()
                    .flatten()
                    .map(|base| base.join("firefox"))
                    .find(|directory| is_directory(directory));
                let place = legacy.map(|base| {
                    Place::File(
                        base.join("native-messaging-hosts").join(format!("{HOST_NAME}.json")),
                    )
                });
                add("Firefox", Family::Firefox, profiles, place);
                for (name, kind, directory) in [
                    ("Google Chrome", "Flatpak", ".var/app/com.google.Chrome"),
                    ("Microsoft Edge", "Flatpak", ".var/app/com.microsoft.Edge"),
                    ("Chromium", "Flatpak", ".var/app/org.chromium.Chromium"),
                    ("Firefox", "Flatpak", ".var/app/org.mozilla.firefox"),
                    ("Chromium", "Snap", "snap/chromium"),
                    ("Firefox", "Snap", "snap/firefox"),
                ] {
                    if home().is_some_and(|home| is_directory(&home.join(directory))) {
                        found.sandboxed.push((name, kind));
                    }
                }
            }
        }
        found
    }

    /// Everything to write so that each browser starts `host`: with whom it is about, where
    /// it goes and what it says. A file comes before the key that names it.
    fn registrations(&self, host: &Path, state_directory: &Path) -> Vec<(String, Place, String)> {
        let mut all = Vec::new();
        for family in [Family::Chromium, Family::Firefox] {
            let browsers = || self.supported.iter().filter(|browser| browser.family == family);
            let in_registry: Vec<&str> = browsers()
                .filter(|browser| matches!(browser.place, Place::RegistryKey(_)))
                .map(|browser| browser.name)
                .collect();
            let shared = state_directory.join("browser-host").join(family.windows_file());
            if !in_registry.is_empty() {
                let manifest = family.manifest(host);
                all.push((in_registry.join(", "), Place::File(shared.clone()), manifest));
            }
            for browser in browsers() {
                let says = match browser.place {
                    Place::File(_) => family.manifest(host),
                    Place::RegistryKey(_) => shared.display().to_string(),
                };
                all.push((browser.name.to_owned(), browser.place.clone(), says));
            }
        }
        all
    }

    /// What is said of the browsers that cannot be set up, or of there being none.
    fn notes(&self) -> String {
        let mut out = String::new();
        for (name, kind) in &self.sandboxed {
            out.push_str(&tr!(
                "{browser} from {kind} is not supported yet: its sandbox keeps it from starting \
                 chaveiro.\n",
                browser = name,
                kind = kind
            ));
        }
        if self.supported.is_empty() {
            out.push_str(tr!(
                "No supported browser was found. chaveiro looks for Google Chrome, Microsoft \
                 Edge, Chromium and Firefox. Open a new one once, then run this again.\n"
            ));
        }
        out
    }
}

/// The host in the directory of `executable`, the running `chaveiro`.
///
/// # Errors
///
/// A message naming the path where the host was expected.
pub fn host_beside(executable: &Path) -> Result<PathBuf, String> {
    let host = executable.parent().unwrap_or(Path::new(".")).join(HOST_FILE_NAME);
    if host.is_file() {
        return Ok(host);
    }
    Err(format!(
        "(browser host): expected {HOST_FILE_NAME} beside chaveiro | received: no file at {}",
        host.display()
    ))
}

/// What was written in one place, and what was there before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    browser: String,
    place: Place,
    previous: Option<String>,
    /// What this command wrote there. More than one while a run is in progress: until the
    /// last is written, an earlier one may still be there.
    written: Vec<String>,
}

impl Record {
    /// Whether `current` came from this command.
    fn wrote(&self, current: Option<&str>) -> bool {
        current.is_some_and(|current| self.written.iter().any(|written| written == current))
    }

    /// Makes `value` the last one written.
    fn will_write(&mut self, value: String) {
        self.written.retain(|written| *written != value);
        self.written.push(value);
    }
}

/// Where registrations are read and written.
pub struct Targets<'a> {
    /// chaveiro's state directory: the earlier values, and on Windows the manifests.
    pub state_directory: PathBuf,
    /// The user's registry; `None` outside Windows.
    pub registry: Option<&'a dyn UserRegistry>,
}

fn failed<'a>(place: &'a Place, expected: &'a str) -> impl Fn(io::Error) -> String + use<'a> {
    move |error| format!("({}): expected {expected} | received: {error}", place.label())
}

impl Targets<'_> {
    fn state_file(&self) -> PathBuf {
        self.state_directory.join("browser-setup.json")
    }

    fn registry(&self) -> io::Result<&dyn UserRegistry> {
        self.registry.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no registry here"))
    }

    fn read(&self, place: &Place) -> Result<Option<String>, String> {
        match place {
            Place::File(path) => ConfigFile::new(path).read(),
            Place::RegistryKey(key) => self.registry().and_then(|registry| registry.read(key)),
        }
        .map_err(failed(place, "to read it"))
    }

    /// Makes `value` what `place` says; `None` removes it.
    fn write(&self, place: &Place, value: Option<&str>) -> Result<(), String> {
        match (place, value) {
            (Place::File(path), Some(text)) => ConfigFile::new(path).replace(text),
            (Place::File(path), None) => {
                let removed = match fs::remove_file(path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                    done => done,
                };
                // Goes only when it is empty, as when this command made it.
                if let Some(directory) = path.parent() {
                    let _ = fs::remove_dir(directory);
                }
                removed
            }
            (Place::RegistryKey(key), Some(text)) => {
                self.registry().and_then(|registry| registry.write(key, text))
            }
            (Place::RegistryKey(key), None) => {
                self.registry().and_then(|registry| registry.remove(key))
            }
        }
        .map_err(failed(place, "to change it"))
    }

    fn records(&self) -> Result<Vec<Record>, String> {
        let state = Place::File(self.state_file());
        let Some(text) = self.read(&state)? else { return Ok(Vec::new()) };
        serde_json::from_str(&text).map_err(|error| {
            format!("({}): expected what browser setup replaced | received: {error}", state.label())
        })
    }

    fn keep(&self, records: &[Record]) -> Result<(), String> {
        let text = serde_json::to_string_pretty(records).map_err(|error| {
            format!("(browser setup records): expected JSON | received: {error}")
        })?;
        self.write(&Place::File(self.state_file()), Some(&text))
    }
}

/// One place a run changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Change {
    browser: String,
    place: Place,
    current: Option<String>,
    new: Option<String>,
}

/// What a run would do.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    changes: Vec<Change>,
    /// The places someone changed since they were written, which stay.
    left: Vec<Record>,
    records: Vec<Record>,
}

fn plan_apply(browsers: &Browsers, host: &Path, targets: &Targets<'_>) -> Result<Plan, String> {
    let mut plan = Plan { records: targets.records()?, ..Plan::default() };
    for (browser, place, written) in browsers.registrations(host, &targets.state_directory) {
        let current = targets.read(&place)?;
        let earlier = plan.records.iter().position(|record| record.place == place);
        if current.as_deref() == Some(written.as_str()) {
            // A run that failed may have left a record of a value it never wrote.
            if let Some(record) = earlier.and_then(|index| plan.records.get_mut(index))
                && record.wrote(current.as_deref())
            {
                record.will_write(written);
            }
            continue;
        }
        let earlier = earlier.map(|index| plan.records.remove(index));
        // What an earlier run replaced is what to put back, unless someone wrote something
        // else since.
        let mut record = match earlier {
            Some(record) if record.wrote(current.as_deref()) => {
                Record { browser: browser.clone(), ..record }
            }
            _ => Record {
                browser: browser.clone(),
                place: place.clone(),
                previous: current.clone(),
                written: Vec::new(),
            },
        };
        record.will_write(written.clone());
        plan.records.push(record);
        plan.changes.push(Change { browser, place, current, new: Some(written) });
    }
    Ok(plan)
}

fn plan_undo(targets: &Targets<'_>) -> Result<Plan, String> {
    let mut plan = Plan::default();
    // The other way round, so that a key goes before the file it names.
    for record in targets.records()?.into_iter().rev() {
        let current = targets.read(&record.place)?;
        if current == record.previous {
            continue;
        }
        if !record.wrote(current.as_deref()) {
            plan.left.push(record);
            continue;
        }
        let Record { browser, place, previous, .. } = record;
        plan.changes.push(Change { browser, place, current, new: previous });
    }
    Ok(plan)
}

/// `records` once every place holds the last thing written for it.
fn finished(mut records: Vec<Record>) -> Vec<Record> {
    for record in &mut records {
        record.written = record.written.pop().into_iter().collect();
    }
    records
}

fn write_changes(plan: &Plan, targets: &Targets<'_>) -> Result<(), String> {
    plan.changes.iter().try_for_each(|change| targets.write(&change.place, change.new.as_deref()))
}

/// What `value` of `place` comes to, for the preview: the program a manifest starts, or the
/// manifest a key names.
fn meaning(place: &Place, value: &str) -> String {
    let program = match place {
        Place::File(_) => serde_json::from_str::<serde_json::Value>(value)
            .ok()
            .and_then(|manifest| Some(manifest.get("path")?.as_str()?.to_owned())),
        Place::RegistryKey(_) => Some(value.to_owned()),
    };
    program.unwrap_or_else(|| tr!("something chaveiro cannot read").to_owned())
}

/// The plan as the user reads it before being asked.
fn describe(plan: &Plan) -> String {
    let mut out = String::new();
    for Change { browser, place, current, new } in &plan.changes {
        let label = place.label();
        let current = current.as_deref().map(|value| meaning(place, value));
        let new = new.as_deref().map(|value| meaning(place, value));
        out.push_str(&match (current, new) {
            (None, Some(new)) => tr!(
                "  {browser}: write {place}\n      -> {new}\n",
                browser = browser,
                place = label,
                new = new
            ),
            (Some(current), Some(new)) => tr!(
                "  {browser}: write {place}\n      -> {new}\n    replacing\n      -> {current}\n",
                browser = browser,
                place = label,
                new = new,
                current = current
            ),
            (_, None) => {
                tr!("  {browser}: remove {place}\n", browser = browser, place = label)
            }
        });
    }
    for Record { browser, place, .. } in &plan.left {
        out.push_str(&tr!(
            "  {browser}: {place} changed since it was set up, so it stays as it is\n",
            browser = browser,
            place = place.label()
        ));
    }
    out
}

/// `chaveiro browser setup`: how each browser stands, changing nothing.
///
/// # Errors
///
/// A registration that cannot be read.
pub fn status(browsers: &Browsers, host: &Path, targets: &Targets<'_>) -> Result<String, String> {
    let plan = plan_apply(browsers, host, targets)?;
    let mut out = String::new();
    for browser in &browsers.supported {
        let ready = !plan.changes.iter().any(|change| {
            change.place == browser.place
                || change.browser.split(", ").any(|name| name == browser.name)
        });
        out.push_str(&if ready {
            tr!("{browser}: set up\n", browser = browser.name)
        } else {
            tr!("{browser}: not set up\n", browser = browser.name)
        });
    }
    if !plan.changes.is_empty() {
        out.push_str(tr!(
            "\nRun `chaveiro browser setup --apply` to let them start chaveiro for the \
             extension.\n"
        ));
    }
    Ok(out + &browsers.notes())
}

/// `chaveiro browser setup --apply`: shows the changes, asks once through `confirm`, writes
/// them and returns what to print.
///
/// # Errors
///
/// A registration that cannot be read or written.
pub fn run_apply(
    browsers: &Browsers,
    host: &Path,
    targets: &Targets<'_>,
    confirm: Confirm<'_>,
) -> Result<String, String> {
    let plan = plan_apply(browsers, host, targets)?;
    if browsers.supported.is_empty() {
        return Ok(browsers.notes());
    }
    let done = if plan.changes.is_empty() {
        tr!("Everything is already set up.\n")
    } else if confirm(&describe(&plan))? {
        // First, so that a run that fails half way can still be undone.
        targets.keep(&plan.records)?;
        write_changes(&plan, targets)?;
        targets.keep(&finished(plan.records))?;
        tr!("Done. `chaveiro browser setup --undo` takes it back.\n")
    } else {
        tr!("Nothing was changed.\n")
    };
    Ok(done.to_owned() + &browsers.notes())
}

/// `chaveiro browser setup --undo`: shows what goes back, asks once through `confirm` and
/// puts it back.
///
/// # Errors
///
/// A registration that cannot be read or written.
pub fn run_undo(targets: &Targets<'_>, confirm: Confirm<'_>) -> Result<String, String> {
    let plan = plan_undo(targets)?;
    let forget = || match fs::remove_file(targets.state_file()) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(failed(&Place::File(targets.state_file()), "to remove it")(error))
        }
        _ => Ok(()),
    };
    if plan.changes.is_empty() {
        forget()?;
        return Ok(describe(&plan) + tr!("There is nothing to undo.\n"));
    }
    if !confirm(&describe(&plan))? {
        return Ok(tr!("Nothing was changed.\n").to_owned());
    }
    write_changes(&plan, targets)?;
    forget()?;
    Ok(tr!("The browsers are as they were before.\n").to_owned())
}

#[cfg(test)]
mod tests;
