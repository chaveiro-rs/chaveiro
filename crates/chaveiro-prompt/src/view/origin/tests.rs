// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_prompt_proto::{Action, Ask, PromptRequest};

use super::*;
use crate::view::changes::policy_value_words;
use crate::view::tests::{login_request, speaking};
use crate::view::warnings::{container_warning, forwarded_warning, unknown_origin_warning};
use crate::view::{Emblem, describe, describe_for_home};

#[test]
fn forwarded_request_is_marked_and_names_every_hop() {
    let mut request = login_request();
    request.origin = Origin::Forwarded {
        host: Some("bastion.example.com".into()),
        host_key_fingerprint: "SHA256:bastion".into(),
        through: vec!["jump.example.com".into(), "edge".into()],
    };

    let view = describe(&request);

    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.warning, forwarded_warning());
    assert_eq!(
        view.facts.first(),
        Some(&Fact {
            label: "From",
            value: "bastion.example.com, through jump.example.com › edge".into(),
            caution: true
        })
    );
    assert_eq!(view.facts.get(1).map(|fact| fact.label), Some("Carried by"));
}

#[test]
fn forwarded_request_from_an_unnamed_host_shows_its_key_fingerprint() {
    let mut request = login_request();
    request.origin = Origin::Forwarded {
        host: None,
        host_key_fingerprint: "SHA256:who".into(),
        through: Vec::new(),
    };

    let origin = describe(&request).facts.first().cloned();

    assert_eq!(
        origin,
        Some(Fact { label: "From", value: "Unknown host SHA256:who".into(), caution: true })
    );
}

#[test]
fn unknown_origin_is_marked() {
    let mut request = login_request();
    request.origin = Origin::Unknown;

    let view = describe(&request);

    assert_eq!(view.emblem, Emblem::Caution);
    assert_eq!(view.warning, unknown_origin_warning());
}

#[test]
fn wsl_origin_names_the_distribution_when_known() {
    let mut request = login_request();
    request.origin = Origin::Wsl { distribution: Some("Ubuntu".into()) };
    assert_eq!(
        describe(&request).facts.first().map(|f| f.value.clone()),
        Some("WSL · Ubuntu".into())
    );

    request.origin = Origin::Wsl { distribution: None };
    let view = describe(&request);
    assert_eq!(view.facts.first().map(|f| f.value.clone()), Some("WSL".into()));
    assert_eq!(view.emblem, Emblem::Key);
}

#[test]
fn container_origin_names_the_container_and_the_namespace_and_is_marked() {
    let mut request = login_request();
    for (container, namespace, shown) in [
        (
            Some("docker 3f2a9c1d4e5b"),
            Some("user:[4026532456]"),
            "Container \u{b7} docker 3f2a9c1d4e5b \u{b7} user:[4026532456]",
        ),
        (Some("podman 0a1b2c3d4e5f"), None, "Container \u{b7} podman 0a1b2c3d4e5f"),
        (None, Some("pid:[4026532999]"), "Container \u{b7} pid:[4026532999]"),
        (None, None, "Container \u{b7} namespaces unreadable"),
    ] {
        request.origin = Origin::Container {
            container: container.map(Into::into),
            namespace: namespace.map(Into::into),
        };
        let view = describe(&request);
        let from = view.facts.first().expect("expected the origin fact first | received: none");
        assert_eq!((from.label, from.value.as_str(), from.caution), ("From", shown, true));
        assert_eq!(view.emblem, Emblem::Caution, "(origin {shown})");
        assert_eq!(view.warning, container_warning(), "(origin {shown})");
    }
}

#[test]
fn a_container_request_names_no_folder_even_when_the_process_has_one() {
    let mut request = login_request();
    request.action = Action::SshSignature { namespace: "git".into() };
    let mut process = request.process.clone().unwrap();
    process.working_directory = Some("/srv/app".into());
    request.process = Some(process);
    request.origin = Origin::Container { container: None, namespace: None };

    let view = describe(&request);

    assert!(
        view.facts.iter().all(|fact| fact.label != folder_label()),
        "(facts): expected no folder line for a container | received: {:?}",
        view.facts
    );
}

#[test]
fn login_to_a_server_without_a_name_shows_the_server_key() {
    let mut request = login_request();
    request.action = Action::SshLogin {
        user: "deploy".into(),
        host: None,
        host_key_fingerprint: Some("SHA256:host".into()),
        certificate: None,
    };

    let view = describe(&request);

    assert_eq!(view.headline, "Log in to an unknown server as deploy?");
    assert_eq!(
        view.facts.last(),
        Some(&Fact { label: "Server key", value: "SHA256:host".into(), caution: false })
    );
}

#[test]
fn long_process_chain_is_cut_to_the_nearest_programs_without_repeats() {
    let mut request = login_request();
    request.burst_seconds = Some(30);
    request.process = Some(Process {
        pid: 3268,
        name: "ssh-keygen.exe".into(),
        executable: None,
        ancestors: [
            "powershell.exe",
            "powershell.exe",
            "cmd.exe",
            "Code.EXE",
            "WindowsTerminal.exe",
            "explorer.exe",
        ]
        .map(String::from)
        .to_vec(),
        working_directory: None,
    });

    let view = describe(&request);

    assert_eq!(
        view.facts.get(1).map(|fact| fact.value.as_str()),
        Some("ssh-keygen (pid 3268) ← powershell ← cmd ← Code ← …")
    );
    assert_eq!(view.burst_label.as_deref(), Some("Allow ssh-keygen for 30 s"));
}

#[test]
fn program_names_lose_only_a_trailing_exe() {
    let cases = [
        ("ssh.exe", "ssh"),
        ("GIT.EXE", "GIT"),
        ("ssh", "ssh"),
        ("exe", "exe"),
        (".exe", ".exe"),
        ("my.exe.sh", "my.exe.sh"),
        ("", ""),
        // A cut that would fall inside a character leaves the name alone.
        ("é.ex", "é.ex"),
    ];
    for (name, shown) in cases {
        assert_eq!(program_name(name), shown, "(program {name:?})");
    }
}

/// A request to sign in the folder `directory`, from `origin`.
fn signature_in(origin: Origin, directory: Option<&str>) -> PromptRequest {
    PromptRequest {
        ask: Ask::Confirm,
        action: Action::SshSignature { namespace: "git".into() },
        origin,
        retention: None,
        process: Some(Process {
            pid: 4212,
            name: "ssh-keygen.exe".into(),
            executable: None,
            ancestors: vec!["git.exe".into(), "bash.exe".into()],
            working_directory: directory.map(str::to_owned),
        }),
        ..login_request()
    }
}

/// The text of the folder line of `request`, with `home` as the user's home folder.
fn folder_line_of(request: &PromptRequest, home: Option<&str>) -> Option<String> {
    describe_for_home(request, home)
        .facts
        .into_iter()
        .find(|fact| fact.label == folder_label())
        .map(|fact| fact.value)
}

#[test]
fn a_signature_adds_the_folder_line_after_who_asked_and_changes_nothing_else() {
    let request = signature_in(Origin::Local, Some(r"C:\Users\ana\projects\chaveiro"));
    let view = describe_for_home(&request, Some(r"C:\Users\ana"));
    let labels: Vec<&str> = view.facts.iter().map(|fact| fact.label).collect();
    // Under who asked: it describes that process, and it is the line a user glances at.
    assert_eq!(labels, ["From", "Asked by", "Working in"]);
    assert_eq!(
        view.facts[2],
        Fact {
            label: "Working in",
            value: r"chaveiro · ~\projects\chaveiro".into(),
            caution: false
        }
    );
    // A hint changes neither the emblem, the warning nor where the keyboard starts.
    assert_eq!((view.emblem, view.warning.as_str()), (Emblem::Key, ""));
    assert!(!view.starts_on_deny());
    assert!(!folder_label().to_lowercase().contains("repo"), "(label): it is not checked");
}

#[test]
fn a_request_without_a_folder_has_no_folder_line() {
    assert_eq!(folder_line_of(&signature_in(Origin::Local, None), Some("/home/ana")), None);
    assert_eq!(folder_line_of(&signature_in(Origin::Local, Some("")), None), None);
    // Nothing but characters that cannot be shown leaves nothing to show.
    assert_eq!(folder_line_of(&signature_in(Origin::Local, Some("\n\u{202E}")), None), None);
    let mut no_process = signature_in(Origin::Local, Some("/srv/app"));
    no_process.process = None;
    assert_eq!(folder_line_of(&no_process, None), None);
}

#[test]
fn a_folder_is_shown_only_for_a_request_on_this_computer_or_from_wsl() {
    let forwarded = Origin::Forwarded {
        host: Some("bastion".into()),
        host_key_fingerprint: "SHA256:hop".into(),
        through: Vec::new(),
    };
    for origin in [forwarded, Origin::Unknown] {
        let request = signature_in(origin.clone(), Some("/srv/app"));
        assert_eq!(folder_line_of(&request, None), None, "(origin {origin:?})");
    }
    let wsl = signature_in(Origin::Wsl { distribution: None }, Some("/srv/app"));
    assert_eq!(folder_line_of(&wsl, None).as_deref(), Some("app · /srv/app"));
}

#[test]
fn a_folder_under_the_home_folder_starts_with_a_tilde() {
    let cases = [
        ("/home/ana/projects/chaveiro", "/home/ana", "chaveiro · ~/projects/chaveiro"),
        ("/home/ana", "/home/ana", "~"),
        ("/home/ana/", "/home/ana", "~"),
        // The next character has to end the home folder's name.
        ("/home/anabel/app", "/home/ana", "app · /home/anabel/app"),
        ("/srv/app", "/home/ana", "app · /srv/app"),
        ("/home/ana/app", "/home/ana/", "app · ~/app"),
        (r"C:\Users\Ana\app", r"c:\users\ana", r"app · ~\app"),
        (r"D:\work\app", r"C:\Users\ana", r"app · D:\work\app"),
        // Only a Windows path is compared without regard to case.
        ("/home/Ana/app", "/home/ana", "app · /home/Ana/app"),
    ];
    for (directory, home, line) in cases {
        let request = signature_in(Origin::Local, Some(directory));
        assert_eq!(
            folder_line_of(&request, Some(home)).as_deref(),
            Some(line),
            "(folder {directory}, home {home})"
        );
    }
    // Without a home folder nothing is shortened.
    let request = signature_in(Origin::Local, Some("/home/ana/app"));
    assert_eq!(folder_line_of(&request, None).as_deref(), Some("app · /home/ana/app"));
}

#[test]
fn a_wsl_folder_names_its_distribution_and_keeps_its_home_folder() {
    // The home folder inside a distribution is not known here, so the path stays whole.
    let request = signature_in(
        Origin::Wsl { distribution: Some("Ubuntu".into()) },
        Some("/home/ana/projects/chaveiro"),
    );
    assert_eq!(
        folder_line_of(&request, Some("/home/ana")).as_deref(),
        Some("chaveiro · /home/ana/projects/chaveiro (Ubuntu)")
    );
}

#[test]
fn a_long_path_loses_its_middle_and_keeps_its_last_folders_whole() {
    let deep = format!("/srv/{}chaveiro", "very-long-folder-name/".repeat(8));
    let line = folder_line_of(&signature_in(Origin::Local, Some(&deep)), None).unwrap();
    // The name is not said twice: it ends the path.
    assert!(line.starts_with("/srv/"), "(line): expected the path alone | received: {line}");
    assert!(line.ends_with("/chaveiro"), "(line): expected the folder last | received: {line}");
    assert!(line.contains('\u{2026}'), "(line): expected an elision | received: {line}");
    assert!(
        width_of(&line) <= MAX_FOLDER_COLUMNS,
        "(line): expected at most {MAX_FOLDER_COLUMNS} columns | received: {} in {line}",
        width_of(&line)
    );

    // Name, dot and path that just fit keep the name in front: 24 + 3 + 5 + 24 is 56.
    let fits = format!("/srv/{}", "n".repeat(24));
    assert_eq!(MAX_FOLDER_COLUMNS, 56, "(budget): the numbers in this test assume it");
    let line = folder_line_of(&signature_in(Origin::Local, Some(&fits)), None).unwrap();
    assert!(line.contains(" \u{b7} /srv/"), "(line): expected the name first | received: {line}");
    // One character more and the name goes, while the path still fits whole.
    let over = format!("{fits}n");
    let line = folder_line_of(&signature_in(Origin::Local, Some(&over)), None).unwrap();
    assert_eq!(line, over, "(line): expected the path alone");

    // A name longer than the line is cut in its middle, from the path alone.
    let wide = format!("/srv/{}", "n".repeat(300));
    let line = folder_line_of(&signature_in(Origin::Local, Some(&wide)), None).unwrap();
    assert_eq!(width_of(&line), MAX_FOLDER_COLUMNS, "(line): received: {line}");
}

#[test]
fn a_cut_keeps_twice_as_much_of_the_end_as_of_the_start() {
    assert_eq!(elide_keeping_end("0123456789", 10), "0123456789");
    assert_eq!(elide_keeping_end("0123456789ABCDEF", 10), "012\u{2026}ABCDEF");
    assert_eq!(elide_keeping_end("0123456789ABCDEF", 1), "\u{2026}");
    assert_eq!(elide_keeping_end("0123456789ABCDEF", 0), "\u{2026}");
}

#[test]
fn wide_characters_take_two_columns_in_the_budget() {
    for (character, name, expected) in [
        ('a', "latin", 1),
        ('\u{e9}', "latin with accent", 1),
        ('\u{65e5}', "CJK ideograph", 2),
        ('\u{30d7}', "katakana", 2),
        ('\u{d55c}', "Hangul syllable", 2),
        ('\u{ff21}', "fullwidth latin", 2),
        ('\u{1f642}', "emoji", 2),
        ('\u{20bb7}', "CJK extension B", 2),
        ('\u{ff71}', "halfwidth katakana", 1),
    ] {
        assert_eq!(columns(character), expected, "({name}, U+{:04X})", u32::from(character));
    }
    assert_eq!(width_of("ab\u{65e5}\u{1f642}"), 6);
}

#[test]
fn a_cut_of_wide_characters_fits_its_columns_and_never_splits_one() {
    let text = "\u{65e5}".repeat(40);
    for max in [1, 2, 3, 10, 11, 25, 56] {
        let cut = elide_keeping_end(&text, max);
        assert!(
            width_of(&cut) <= max.max(1),
            "(max {max}): expected at most {max} columns | received: {} in {cut}",
            width_of(&cut)
        );
        assert!(cut.contains('\u{2026}'), "(max {max}): expected an elision | received: {cut}");
    }
    // A cut that falls inside a wide character leaves the column empty.
    assert_eq!(elide_keeping_end(&"\u{65e5}".repeat(6), 6), "\u{2026}\u{65e5}\u{65e5}");
}

#[test]
fn a_folder_of_wide_characters_stays_within_the_budget_and_names_its_end() {
    let folder = format!("/home/ana/{}/\u{8a2d}\u{5b9a}", "\u{65e5}\u{672c}\u{8a9e}".repeat(20));
    let request =
        signature_in(Origin::Wsl { distribution: Some("Ubuntu-24.04".into()) }, Some(&folder));
    let line = folder_line_of(&request, None).unwrap();
    assert!(width_of(&line) <= MAX_FOLDER_COLUMNS, "(line): received: {line}");
    assert!(
        line.ends_with("/\u{8a2d}\u{5b9a} (Ubuntu-24.04)"),
        "(line): expected the folder and the distribution last | received: {line}"
    );
    // 56 narrow characters would be 56 columns, but 56 wide ones would be 112.
    assert!(line.chars().count() < MAX_FOLDER_COLUMNS, "(line): received: {line}");
}

#[test]
fn the_longest_lines_stay_within_the_budget_with_a_distribution_too() {
    let wide = format!("/{}/{}", "a".repeat(200), "b".repeat(200));
    let request =
        signature_in(Origin::Wsl { distribution: Some("Ubuntu-24.04".into()) }, Some(&wide));
    let line = folder_line_of(&request, None).unwrap();
    assert!(line.ends_with(" (Ubuntu-24.04)"), "(line): received: {line}");
    assert!(width_of(&line) <= MAX_FOLDER_COLUMNS, "(line): received: {line}");
}

#[test]
fn a_root_or_a_drive_has_no_name_to_put_first() {
    for (directory, line) in [("/", "/"), (r"C:\", r"C:\"), ("~", "~"), ("relative", "relative")] {
        let request = signature_in(Origin::Local, Some(directory));
        assert_eq!(folder_line_of(&request, None).as_deref(), Some(line), "(folder {directory})");
    }
}

#[test]
fn a_folder_cannot_carry_a_line_break_or_a_reordering_mark_into_the_dialog() {
    let request =
        signature_in(Origin::Local, Some("/srv/\u{202E}gpj.exe\nsigned by ana\u{200B}/app"));
    let line = folder_line_of(&request, None).unwrap();
    assert_eq!(line, "app · /srv/gpj.exesigned by ana/app");

    // Not control characters, yet Slint breaks a line on U+2028 and U+2029, and U+061C
    // is a direction mark. Each would add lines to the value column or reorder it.
    let request = signature_in(
        Origin::Wsl { distribution: Some("Ubu\u{2028}ntu\u{2029}".into()) },
        Some("/srv/a\u{2028}b\u{2029}c\u{61C}d\u{ad}/app"),
    );
    let line = folder_line_of(&request, None).unwrap();
    assert_eq!(line, "app · /srv/abcd/app (Ubuntu)");
    assert!(!line.contains(['\u{2028}', '\u{2029}', '\u{61C}', '\u{ad}']), "(line): {line:?}");
}

#[test]
fn a_path_is_split_by_how_it_is_spelled_and_not_by_the_host() {
    for (path, windows) in [
        (r"C:\Users\ana", true),
        ("c:/Users/ana", true),
        (r"\\server\share\dir", true),
        ("/home/ana", false),
        ("~/app", false),
        ("a:", true),
        ("1:\\x", false),
        ("", false),
    ] {
        assert_eq!(is_windows_path(path), windows, "(path {path:?})");
    }
}

/// An offset the test names, so the clock of the machine does not matter.
struct FixedOffset(Option<i32>);

impl UtcOffsets for FixedOffset {
    fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
        self.0
    }
}

/// 2026-12-07 14:00:00 UTC, in seconds.
const NOON_ISH: u64 = 1_796_652_000;
const HOUR: u64 = 3_600;

fn certificate(key_id: &str, principals: &[&str], valid_before: Option<u64>) -> LoginCertificate {
    LoginCertificate {
        key_id: key_id.into(),
        principals: principals.iter().map(|principal| (*principal).into()).collect(),
        valid_before,
        client_presented: false,
    }
}

#[test]
fn a_certificate_the_client_presented_is_marked_as_the_clients_and_not_chaveiros() {
    let presented = LoginCertificate {
        client_presented: true,
        ..certificate("alice@example.com", &["alice"], None)
    };
    let mut request = login_request();
    request.action = Action::SshLogin {
        user: "deploy".into(),
        host: None,
        host_key_fingerprint: None,
        certificate: Some(presented.clone()),
    };

    let view = describe(&request);

    let facts: Vec<(&str, &str, bool)> = view
        .facts
        .iter()
        .filter(|fact| fact.label == "Certificate" || fact.label == "Set up by")
        .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
        .collect();
    assert_eq!(
        facts,
        [
            ("Certificate", "alice@example.com · alice · no expiry", true),
            ("Set up by", "the client, not chaveiro", true),
        ],
        "(facts of a client-presented certificate)"
    );
    // The one chaveiro serves has neither the mark nor the second line.
    let mut served = request.clone();
    served.action = Action::SshLogin {
        user: "deploy".into(),
        host: None,
        host_key_fingerprint: None,
        certificate: Some(LoginCertificate { client_presented: false, ..presented }),
    };
    let served = describe(&served);
    assert!(
        served
            .facts
            .iter()
            .all(|fact| fact.label != "Set up by"
                && (fact.label != "Certificate" || !fact.caution)),
        "(facts of a served certificate): expected no caution | received: {:?}",
        served.facts
    );
}

#[test]
fn a_certificate_ending_today_shows_the_time_and_one_ending_later_the_day_too() {
    let offset = FixedOffset(Some(-3 * 3_600));
    // 14:00 UTC is 11:00 in UTC-03:00; four hours on, 15:00.
    let today = certificate("alice@example.com", &["alice", "deploy"], Some(NOON_ISH + 4 * HOUR));
    let tomorrow = certificate("alice@example.com", &["alice"], Some(NOON_ISH + 30 * HOUR));

    assert_eq!(
        certificate_fact(&today, NOON_ISH, &offset),
        Fact {
            label: "Certificate",
            value: "alice@example.com · alice, deploy · until 15:00".into(),
            caution: false
        }
    );
    assert_eq!(
        certificate_fact(&tomorrow, NOON_ISH, &offset).value,
        "alice@example.com · alice · until 2026-12-08 17:00"
    );
}

#[test]
fn the_day_is_the_users_day_not_utc() {
    // 23:30 UTC on the 7th is 20:30 in UTC-03:00. An hour later it is the 8th in UTC
    // and still the 7th for the user.
    let late = 1_796_652_000 + 9 * HOUR + HOUR / 2;
    let ends_after_utc_midnight = certificate("id", &["a"], Some(late + HOUR));
    let behind = FixedOffset(Some(-3 * 3_600));
    assert_eq!(
        certificate_fact(&ends_after_utc_midnight, late, &behind).value,
        "id · a · until 21:30",
        "(three hours behind UTC)"
    );
    assert_eq!(
        certificate_fact(&ends_after_utc_midnight, late, &FixedOffset(Some(0))).value,
        "id · a · until 2026-12-08 00:30",
        "(UTC)"
    );
}

#[test]
fn without_an_offset_from_the_system_the_time_is_utc_and_says_so() {
    let ends = certificate("id", &["a"], Some(NOON_ISH + HOUR));

    assert_eq!(
        certificate_fact(&ends, NOON_ISH, &FixedOffset(None)).value,
        "id · a · until 15:00 UTC"
    );
}

#[test]
fn a_certificate_that_does_not_end_says_so_and_one_for_any_user_says_that() {
    let forever = certificate("ci", &[], None);

    assert_eq!(
        certificate_fact(&forever, NOON_ISH, &FixedOffset(Some(0))).value,
        "ci · any user · no expiry"
    );
}

#[test]
fn a_key_id_and_principals_cannot_reorder_or_break_the_line() {
    // A right-to-left override, a line break and a zero-width space in each text.
    let spoof = certificate(
        "al\u{202E}ice\nroot\u{200B}",
        &["ro\u{202E}ot", "dep\nloy", "\u{2066}"],
        Some(NOON_ISH + HOUR),
    );

    let value = certificate_fact(&spoof, NOON_ISH, &FixedOffset(Some(0))).value;

    assert_eq!(value, "aliceroot · root, deploy · until 15:00");
    assert!(
        !value.chars().any(chaveiro_core::display_text::is_hidden_in_display),
        "(certificate line): expected no hidden characters | received: {value:?}"
    );
}

#[test]
fn a_long_certificate_line_is_cut_before_its_end_and_never_loses_the_expiry() {
    let offset = FixedOffset(Some(0));
    let cases = [
        ("k".repeat(300), vec!["p".repeat(300)]),
        ("k".repeat(300), vec!["alice".to_owned()]),
        ("alice@example.com".to_owned(), (0..40).map(|n| format!("user{n}")).collect()),
        ("鍵".repeat(100), vec!["鍵".repeat(100)]),
        (String::new(), vec!["p".repeat(300)]),
    ];
    for (key_id, principals) in cases {
        let principals: Vec<&str> = principals.iter().map(String::as_str).collect();
        let fact = certificate_fact(
            &certificate(&key_id, &principals, Some(NOON_ISH + HOUR)),
            NOON_ISH,
            &offset,
        );
        assert!(
            width_of(&fact.value) <= MAX_CERTIFICATE_COLUMNS,
            "(certificate line of {} columns): expected at most {MAX_CERTIFICATE_COLUMNS} | received: {:?}",
            width_of(&fact.value),
            fact.value
        );
        assert!(
            fact.value.ends_with(" · until 15:00"),
            "(certificate line): expected the expiry kept | received: {:?}",
            fact.value
        );
    }
}

#[test]
fn a_short_key_id_gives_the_room_it_does_not_use_to_the_principals() {
    let line = certificate_line("ci", &"p".repeat(100), "until 15:00");

    assert!(line.starts_with("ci · ppp"), "(line): expected the key id whole | received: {line:?}");
    assert!(
        width_of(&line) == MAX_CERTIFICATE_COLUMNS,
        "(line width): expected {MAX_CERTIFICATE_COLUMNS} | received: {} in {line:?}",
        width_of(&line)
    );
    assert!(line.contains('\u{2026}'), "(line): expected the principals cut | received: {line:?}");
}

#[test]
fn elide_end_keeps_the_start_and_never_passes_the_room() {
    assert_eq!(elide_end("abcdef", 6), "abcdef");
    assert_eq!(elide_end("abcdefg", 6), "abcde\u{2026}");
    // A wide character that does not fit is left out.
    assert_eq!(elide_end("ab鍵cd", 4), "ab\u{2026}");
    assert_eq!(elide_end("ab鍵cd", 5), "ab鍵\u{2026}");
    assert_eq!(elide_end("abc", 0), "\u{2026}");
}

#[test]
fn the_certificate_line_is_on_the_dialog_after_who_asked_and_changes_nothing_else() {
    let mut request = login_request();
    request.action = Action::SshLogin {
        user: "deploy".into(),
        host: Some("bastion.example.com".into()),
        host_key_fingerprint: Some("SHA256:host".into()),
        // Far enough ahead that the clock of the machine does not change what it says.
        certificate: Some(certificate("alice@example.com", &["alice"], None)),
    };

    let view = describe(&request);

    let labels: Vec<&str> = view.facts.iter().map(|fact| fact.label).collect();
    assert_eq!(labels, ["From", "Asked by", "Certificate"]);
    assert_eq!(view.facts[2].value, "alice@example.com · alice · no expiry");
    assert!(!view.facts[2].caution);
    assert_eq!(view.emblem, Emblem::Key);
    assert_eq!(view.headline, "Log in to bastion.example.com as deploy?");
    assert_eq!(view.warning, "");
}

#[test]
fn a_login_without_a_certificate_has_no_certificate_line() {
    let view = describe(&login_request());

    assert!(
        view.facts.iter().all(|fact| fact.label != "Certificate"),
        "(facts of a login with no certificate): expected none labelled Certificate | received: {:?}",
        view.facts
    );
}

#[test]
fn a_container_request_is_worded_in_portuguese_and_keeps_its_caution() {
    use chaveiro_i18n::Language::BrazilianPortuguese;
    let mut request = login_request();
    for (container, namespace, shown) in [
        (
            Some("docker 3f2a9c1d4e5b"),
            Some("user:[4026532456]"),
            "Contêiner \u{b7} docker 3f2a9c1d4e5b \u{b7} user:[4026532456]",
        ),
        (Some("podman 0a1b2c3d4e5f"), None, "Contêiner \u{b7} podman 0a1b2c3d4e5f"),
        (None, Some("pid:[4026532999]"), "Contêiner \u{b7} pid:[4026532999]"),
        (None, None, "Contêiner \u{b7} namespaces ilegíveis"),
    ] {
        request.origin = Origin::Container {
            container: container.map(Into::into),
            namespace: namespace.map(Into::into),
        };
        let view = speaking(BrazilianPortuguese, || describe(&request));
        let from = view.facts.first().expect("expected the origin fact first | received: none");
        assert_eq!((from.label, from.value.as_str(), from.caution), ("Origem", shown, true));
        assert_eq!(view.emblem, Emblem::Caution, "(origin {shown})");
        // The warning keeps both halves of the English one: where it comes from, and the
        // condition under which to allow it.
        assert_eq!(
            view.warning,
            "Esta solicitação vem de dentro de um contêiner, não de um programa deste \
             computador. Permita somente se foi você quem a iniciou.",
            "(origin {shown})"
        );
    }
    let answers =
        speaking(BrazilianPortuguese, || policy_value_words("origins", "[local, container]"));
    assert_eq!(answers, "este computador, contêineres");
}
