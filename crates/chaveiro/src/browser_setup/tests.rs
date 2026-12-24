// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaveiro_i18n::{Language, with_language};
use chaveiro_platform::scratch_directory::ScratchDirectory;
use sha2::{Digest as _, Sha256};

use super::*;

/// The `key` of the extension's own manifest while it is loaded from its source: the public
/// half of a key whose private half was thrown away. It fixes the id, whatever the folder.
const DEVELOPMENT_KEY: &str = "\
    MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwJg9OhdrO5/YwaydpzeC8kP88rmR4xvQTsNjT9NSx3wR\
    2R5Z7lqKM/nQA0f45AqNR5YKzWYyBhrXDcfyj/DuffVMEAtbxF+gFVSX4bjZnuPsKQAGcsvqxO91Fn77ktPHV4nx\
    pSIGApMIvEoI/7Y5btXpI3GGeA4duSazXe1cck+1iXO/MOjQZ7vl43Lcb5NXmui3c4MSsRH0wlViktKNA1nZXdIX\
    bRTXBkab91iRuhvUkyzsnui/9mgsz85geugbG8RK1lDAyybq9rDvRLEn1jB37PQ2lv4RQMTpVzrc/G+LU4EK6OVB\
    MWN4wpfZFAGDaUMEIJV0W5BF3rMVftlXYQIDAQAB";

/// The user's registry, held in memory.
#[derive(Default)]
struct FakeUserRegistry {
    values: RefCell<BTreeMap<String, String>>,
    /// A key that cannot be written, as a policy may have it.
    read_only: Option<&'static str>,
}

impl FakeUserRegistry {
    fn keys(&self) -> Vec<String> {
        self.values.borrow().keys().cloned().collect()
    }
}

impl UserRegistry for FakeUserRegistry {
    fn read(&self, key: &str) -> io::Result<Option<String>> {
        Ok(self.values.borrow().get(key).cloned())
    }

    fn write(&self, key: &str, value: &str) -> io::Result<()> {
        if self.read_only == Some(key) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.values.borrow_mut().insert(key.into(), value.into());
        Ok(())
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.values.borrow_mut().remove(key);
        Ok(())
    }
}

/// The browsers found on `system` with these directories, `/` between the parts.
fn found(system: System, variables: &[(&str, &str)], directories: &[&str]) -> Browsers {
    Browsers::find(
        system,
        &|name| variables.iter().find(|(key, _)| *key == name).map(|(_, value)| value.into()),
        &|path| directories.contains(&slashed(path).as_str()),
    )
}

/// `path` with `/` between its parts: a join uses the separator of the system the test runs on.
fn slashed(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// Each browser found and where it is registered.
fn places(browsers: &Browsers) -> Vec<(&'static str, String)> {
    browsers
        .supported
        .iter()
        .map(|browser| {
            let place = match &browser.place {
                Place::File(path) => slashed(path),
                Place::RegistryKey(key) => key.clone(),
            };
            (browser.name, place)
        })
        .collect()
}

/// A home with Chrome and Firefox, whose manifests are files.
fn two_browsers(home: &Path) -> Browsers {
    let file = |directory: &str| Place::File(home.join(directory).join("host.json"));
    Browsers {
        supported: vec![
            Browser { name: "Google Chrome", family: Family::Chromium, place: file("chrome") },
            Browser { name: "Firefox", family: Family::Firefox, place: file("firefox") },
        ],
        sandboxed: Vec::new(),
    }
}

/// Two browsers registered through the registry, and one that is not Chromium's.
fn windows_browsers() -> Browsers {
    let key = |vendor: &str| Place::RegistryKey(format!(r"Software\{vendor}"));
    Browsers {
        supported: vec![
            Browser { name: "Google Chrome", family: Family::Chromium, place: key("Chrome") },
            Browser { name: "Microsoft Edge", family: Family::Chromium, place: key("Edge") },
            Browser { name: "Firefox", family: Family::Firefox, place: key("Mozilla") },
        ],
        sandboxed: Vec::new(),
    }
}

fn targets<'a>(home: &Path, registry: Option<&'a dyn UserRegistry>) -> Targets<'a> {
    Targets { state_directory: home.join("state"), registry }
}

fn yes(_: &str) -> Result<bool, String> {
    Ok(true)
}

fn no_question(preview: &str) -> Result<bool, String> {
    panic!("(question): expected none | received:\n{preview}")
}

#[test]
fn the_development_id_is_the_one_of_its_key() {
    // Chromium's rule: the first 16 bytes of the key's SHA-256, a hex digit as a to p.
    let digest = Sha256::digest(BASE64.decode(DEVELOPMENT_KEY).unwrap());
    let id: String = digest[..16]
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|digit| char::from(b'a' + digit))
        .collect();
    assert_eq!([id.as_str()], CHROMIUM_EXTENSIONS);
}

#[test]
fn a_manifest_names_the_program_and_our_extension_alone() {
    let host = Path::new("/usr/lib/chaveiro/chaveiro-browser-host");
    let read =
        |family: Family| serde_json::from_str::<serde_json::Value>(&family.manifest(host)).unwrap();
    let chromium = read(Family::Chromium);
    assert_eq!(chromium["path"], "/usr/lib/chaveiro/chaveiro-browser-host");
    assert_eq!(chromium["type"], "stdio");
    assert_eq!(
        chromium["allowed_origins"],
        json!(["chrome-extension://ndgonamohpllijkddnkhhamlfaeidbdm/"])
    );
    let firefox = read(Family::Firefox);
    assert_eq!(firefox["allowed_extensions"], json!(["chaveiro@chaveiro-rs.github.io"]));
    assert_eq!(firefox.get("allowed_origins"), None);
    // The rule of both kinds: lowercase letters, digits, `_` and single dots.
    let plain = |part: &str| {
        !part.is_empty()
            && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    assert!(HOST_NAME.split('.').all(plain), "received: {HOST_NAME}");
}

#[test]
fn browsers_are_found_by_their_data_directory_on_each_system() {
    let windows = found(
        System::Windows,
        &[("LOCALAPPDATA", "C:/Users/ana/Local"), ("APPDATA", "C:/Users/ana/Roaming")],
        &["C:/Users/ana/Local/Microsoft/Edge/User Data", "C:/Users/ana/Roaming/Mozilla/Firefox"],
    );
    let key = |vendor: &str| {
        format!(r"Software\{vendor}\NativeMessagingHosts\io.github.chaveiro_rs.chaveiro")
    };
    assert_eq!(
        places(&windows),
        [("Microsoft Edge", key(r"Microsoft\Edge")), ("Firefox", key("Mozilla"))]
    );

    let mac = found(
        System::MacOs,
        &[("HOME", "/Users/ana")],
        &[
            "/Users/ana/Library/Application Support/Google/Chrome",
            "/Users/ana/Library/Application Support/Firefox",
        ],
    );
    let support = "/Users/ana/Library/Application Support";
    let file = "NativeMessagingHosts/io.github.chaveiro_rs.chaveiro.json";
    assert_eq!(
        places(&mac),
        [
            ("Google Chrome", format!("{support}/Google/Chrome/{file}")),
            ("Firefox", format!("{support}/Mozilla/{file}")),
        ]
    );

    let linux = found(
        System::Linux,
        &[("HOME", "/home/ana"), ("XDG_CONFIG_HOME", "/home/ana/etc")],
        &["/home/ana/etc/chromium", "/home/ana/etc/mozilla/firefox", "/home/ana/snap/firefox"],
    );
    assert_eq!(
        places(&linux),
        [
            ("Chromium", format!("/home/ana/etc/chromium/{file}")),
            (
                "Firefox",
                "/home/ana/.mozilla/native-messaging-hosts/io.github.chaveiro_rs.chaveiro.json"
                    .to_owned()
            ),
        ]
    );
    assert_eq!(linux.sandboxed, [("Firefox", "Snap")]);
    assert!(linux.notes().starts_with("Firefox from Snap is not supported yet"));
}

#[test]
fn a_relative_directory_in_the_environment_is_not_used() {
    let linux = found(
        System::Linux,
        &[("HOME", "/home/ana"), ("XDG_CONFIG_HOME", "etc")],
        &["etc/chromium", "/home/ana/.config/google-chrome"],
    );
    assert_eq!(places(&linux).first().map(|(name, _)| *name), Some("Google Chrome"));
    assert_eq!(linux.supported.len(), 1, "received: {:?}", linux.supported);
}

#[test]
fn apply_writes_what_it_showed_and_undo_puts_back_what_was_there() {
    let scratch = ScratchDirectory::created("browser-setup-files");
    let home = scratch.path();
    let (browsers, targets) = (two_browsers(home), targets(home, None));
    let host = Path::new("/opt/chaveiro/chaveiro-browser-host");
    // Someone's older registration in Chrome, and another program's beside it.
    let chrome = home.join("chrome");
    fs::create_dir_all(&chrome).unwrap();
    let older = r#"{"path":"/old/chaveiro-browser-host"}"#;
    fs::write(chrome.join("host.json"), older).unwrap();
    fs::write(chrome.join("other.json"), "{}").unwrap();

    assert_eq!(
        status(&browsers, host, &targets).unwrap(),
        "Google Chrome: not set up\nFirefox: not set up\n\n\
         Run `chaveiro browser setup --apply` to let them start chaveiro for the extension.\n"
    );
    let mut shown = String::new();
    let out = run_apply(&browsers, host, &targets, &mut |preview| {
        shown = preview.to_owned();
        Ok(false)
    })
    .unwrap();
    assert_eq!(out, "Nothing was changed.\n");
    assert!(!home.join("firefox").exists(), "expected nothing written after a no");
    for part in [
        "Google Chrome: write ",
        "-> /opt/chaveiro/chaveiro-browser-host\n    replacing\n      -> /old/chaveiro-browser-host",
        "Firefox: write ",
    ] {
        assert!(shown.contains(part), "(preview): expected {part:?} | received:\n{shown}");
    }

    let out = run_apply(&browsers, host, &targets, &mut yes).unwrap();
    assert_eq!(out, "Done. `chaveiro browser setup --undo` takes it back.\n");
    let written = fs::read_to_string(home.join("firefox/host.json")).unwrap();
    assert_eq!(written, Family::Firefox.manifest(host));
    assert_eq!(
        status(&browsers, host, &targets).unwrap(),
        "Google Chrome: set up\nFirefox: set up\n"
    );
    let out = run_apply(&browsers, host, &targets, &mut no_question).unwrap();
    assert_eq!(out, "Everything is already set up.\n");

    // A move of the programs is written over ours, and does not become what undo restores.
    let moved = Path::new("/usr/lib/chaveiro/chaveiro-browser-host");
    run_apply(&browsers, moved, &targets, &mut yes).unwrap();

    let out = run_undo(&targets, &mut yes).unwrap();
    assert_eq!(out, "The browsers are as they were before.\n");
    assert_eq!(fs::read_to_string(chrome.join("host.json")).unwrap(), older);
    assert_eq!(fs::read_to_string(chrome.join("other.json")).unwrap(), "{}");
    assert!(!home.join("firefox").exists(), "expected the directory it made gone");
    let out = run_undo(&targets, &mut no_question).unwrap();
    assert_eq!(out, "There is nothing to undo.\n");
}

#[test]
fn a_registration_changed_since_is_left_alone() {
    let scratch = ScratchDirectory::created("browser-setup-changed");
    let home = scratch.path();
    let (browsers, targets) = (two_browsers(home), targets(home, None));
    run_apply(&browsers, Path::new("/opt/host"), &targets, &mut yes).unwrap();
    let theirs = r#"{"path":"/their/own"}"#;
    fs::write(home.join("firefox/host.json"), theirs).unwrap();
    let mut shown = String::new();
    run_undo(&targets, &mut |preview| {
        shown = preview.to_owned();
        Ok(true)
    })
    .unwrap();
    assert!(shown.contains("changed since it was set up, so it stays"), "received:\n{shown}");
    assert_eq!(fs::read_to_string(home.join("firefox/host.json")).unwrap(), theirs);
    assert!(!home.join("chrome").exists());
}

#[test]
fn on_windows_one_manifest_serves_each_family_and_keys_name_it() {
    let scratch = ScratchDirectory::created("browser-setup-registry");
    let home = scratch.path();
    let registry = FakeUserRegistry::default();
    registry.write(r"Software\Other", "theirs").unwrap();
    let (browsers, targets) = (windows_browsers(), targets(home, Some(&registry)));
    let host = Path::new(r"C:\Program Files\chaveiro\chaveiro-browser-host.exe");

    let mut shown = String::new();
    run_apply(&browsers, host, &targets, &mut |preview| {
        shown = preview.to_owned();
        Ok(true)
    })
    .unwrap();

    assert!(shown.contains("  Google Chrome, Microsoft Edge: write "), "received:\n{shown}");
    assert!(shown.contains(r"  Microsoft Edge: write HKCU\Software\Edge"), "received:\n{shown}");
    let chromium = home.join("state").join("browser-host").join("chromium.json");
    for key in [r"Software\Chrome", r"Software\Edge"] {
        assert_eq!(registry.read(key).unwrap(), Some(chromium.display().to_string()), "({key})");
    }
    assert_eq!(fs::read_to_string(&chromium).unwrap(), Family::Chromium.manifest(host));

    // A manifest that went missing takes every browser that reads it with it.
    fs::remove_file(&chromium).unwrap();
    assert!(
        status(&browsers, host, &targets).unwrap().starts_with(
            "Google Chrome: not set up\nMicrosoft Edge: not set up\nFirefox: set up\n"
        )
    );
    run_apply(&browsers, host, &targets, &mut yes).unwrap();

    run_undo(&targets, &mut yes).unwrap();
    assert_eq!(registry.keys(), [r"Software\Other"]);
    assert!(!home.join("state").join("browser-host").exists());
}

#[test]
fn a_write_that_fails_half_way_can_be_undone() {
    let scratch = ScratchDirectory::created("browser-setup-half");
    let home = scratch.path();
    let registry =
        FakeUserRegistry { read_only: Some(r"Software\Edge"), ..FakeUserRegistry::default() };
    let (browsers, targets) = (windows_browsers(), targets(home, Some(&registry)));
    let error = run_apply(&browsers, Path::new("/opt/host"), &targets, &mut yes).unwrap_err();
    assert!(error.contains(r"HKCU\Software\Edge"), "expected the key named | received: {error}");
    assert_eq!(registry.keys(), [r"Software\Chrome"], "expected a failure half way");

    run_undo(&targets, &mut yes).unwrap();
    assert_eq!(registry.keys(), Vec::<String>::new());
    assert!(!home.join("state").join("browser-host").exists());
}

#[test]
fn a_failed_move_to_other_programs_keeps_what_undo_restores() {
    let scratch = ScratchDirectory::created("browser-setup-moved");
    let home = scratch.path();
    let registry = FakeUserRegistry::default();
    registry.write(r"Software\Edge", "theirs").unwrap();
    let browsers = windows_browsers();
    let host = Path::new("/opt/host");
    let targets = targets(home, Some(&registry));
    run_apply(&browsers, host, &targets, &mut yes).unwrap();
    let ours = registry.read(r"Software\Edge").unwrap().unwrap();

    // As a run leaves it that failed before it wrote Edge's key: the record names the value
    // to come, and the key holds the one of the run before.
    let mut records = targets.records().unwrap();
    for record in &mut records {
        record.written.push("the value to come".into());
    }
    targets.keep(&records).unwrap();
    let plan = plan_undo(&targets).unwrap();
    assert_eq!(plan.left, [], "expected nothing taken for someone else's");
    let edge = |plan: &Plan| {
        plan.changes
            .iter()
            .find(|change| change.place == Place::RegistryKey(r"Software\Edge".into()))
            .map(|change| (change.current.clone(), change.new.clone()))
    };
    assert_eq!(edge(&plan), Some((Some(ours), Some("theirs".into()))));

    // Another try does not take our own value for theirs.
    let moved = Targets { state_directory: home.join("moved"), registry: Some(&registry) };
    moved.keep(&records).unwrap();
    run_apply(&browsers, host, &moved, &mut yes).unwrap();
    assert!(moved.records().unwrap().iter().all(|record| record.written.len() == 1));
    run_undo(&moved, &mut yes).unwrap();
    assert_eq!(registry.read(r"Software\Edge").unwrap().as_deref(), Some("theirs"));
}

#[test]
fn going_back_after_a_failed_move_keeps_what_undo_restores() {
    let scratch = ScratchDirectory::created("browser-setup-back");
    let home = scratch.path();
    let (browsers, targets) = (two_browsers(home), targets(home, None));
    let host = Path::new("/opt/host");
    run_apply(&browsers, host, &targets, &mut yes).unwrap();
    // As a run to other programs leaves it that failed before it wrote anything.
    let mut records = targets.records().unwrap();
    for record in &mut records {
        record.written.push("the value to come".into());
    }
    targets.keep(&records).unwrap();
    // Something to write, so that the run ends with new records.
    fs::remove_file(home.join("firefox").join("host.json")).unwrap();

    run_apply(&browsers, host, &targets, &mut yes).unwrap();
    assert_eq!(plan_undo(&targets).unwrap().left, [], "expected our own values recognized");
    run_undo(&targets, &mut yes).unwrap();
    assert!(!home.join("chrome").join("host.json").exists(), "(Chrome): expected it removed");
}

#[test]
fn without_a_browser_or_a_host_it_says_what_it_looked_for() {
    let scratch = ScratchDirectory::created("browser-setup-none");
    let home = scratch.path();
    let none = Browsers::default();
    let out =
        run_apply(&none, Path::new("/opt/host"), &targets(home, None), &mut no_question).unwrap();
    assert!(out.starts_with("No supported browser was found."), "received: {out}");
    let error = host_beside(&home.join("chaveiro")).unwrap_err();
    assert!(error.contains(HOST_FILE_NAME) && error.contains("beside chaveiro"), "{error}");
    fs::write(home.join(HOST_FILE_NAME), "").unwrap();
    assert_eq!(host_beside(&home.join("chaveiro")).unwrap(), home.join(HOST_FILE_NAME));
}

#[test]
fn a_preview_in_each_language_names_the_places() {
    let place = Place::File(PathBuf::from("/home/ana/host.json"));
    let manifest = Family::Firefox.manifest(Path::new("/opt/host"));
    let change = |current: Option<&str>, new: Option<&str>| Change {
        browser: "Firefox".into(),
        place: place.clone(),
        current: current.map(str::to_owned),
        new: new.map(str::to_owned),
    };
    let plan = Plan {
        changes: vec![
            change(None, Some(&manifest)),
            change(Some("not json"), Some(&manifest)),
            change(Some(&manifest), None),
        ],
        ..Plan::default()
    };
    for language in Language::ALL {
        let text = with_language(language, || describe(&plan));
        assert_eq!(text.matches("/home/ana/host.json").count(), 3, "received:\n{text}");
        assert_eq!(text.matches("-> /opt/host").count(), 2, "received:\n{text}");
        assert!(!text.contains('{'), "expected every placeholder filled | received:\n{text}");
    }
}
