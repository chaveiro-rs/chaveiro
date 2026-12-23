// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_proto::SecretText;

use super::*;

fn field(variable: &str, item: &str, field: &str) -> VaultRunField {
    VaultRunField { item: item.into(), field: field.into(), variable: variable.into() }
}

fn value(text: &str) -> VaultFieldValue {
    VaultFieldValue {
        item: "GitHub".into(),
        item_id: "item-1".into(),
        field: "password".into(),
        value: SecretText::new(text.into()),
        seconds_remaining: None,
    }
}

#[test]
fn a_request_splits_at_its_first_equals_and_last_slash() {
    let cases = [
        ("GH_TOKEN=GitHub/password", field("GH_TOKEN", "GitHub", "password")),
        ("A = work/GitHub/totp ", field("A", "work/GitHub", "totp")),
        ("_B2=a=b/notes", field("_B2", "a=b", "notes")),
    ];
    for (spec, expected) in cases {
        assert_eq!(parse_env_spec(spec, "--env"), Ok(expected), "({spec})");
    }
}

#[test]
fn a_request_without_its_parts_names_the_shape() {
    for spec in ["GH_TOKEN", "GH_TOKEN=GitHub", "GH_TOKEN=/password", "GH_TOKEN=GitHub/"] {
        let error = parse_env_spec(spec, "--env").unwrap_err();
        assert!(error.contains("NAME=<item>/<field>"), "({spec}): received: {error}");
    }
    for spec in ["=a/b", "1A=a/b", "A-B=a/b", "A B=a/b"] {
        let error = parse_env_spec(spec, "--env").unwrap_err();
        assert!(error.contains("a variable name"), "({spec}): received: {error}");
    }
}

#[test]
fn a_variable_that_changes_what_code_loads_is_refused_in_any_case() {
    for variable in [
        "PATH",
        "Path",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "node_options",
        "BASH_ENV",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "PAGER",
        "Editor",
        "VISUAL",
        "LESSOPEN",
        "LESSCLOSE",
        "PROMPT_COMMAND",
    ] {
        let error = parse_env_spec(&format!("{variable}=a/b"), "--env").unwrap_err();
        assert!(error.contains("what code programs load"), "({variable}): received: {error}");
    }
}

#[test]
fn an_env_file_holds_requests_blank_lines_and_comments() {
    let text =
        "\u{feff}# tokens\r\n\r\nGH_TOKEN=GitHub/password\r\n  # more\nAWS=work/AWS/key id\n";
    assert_eq!(
        parse_env_file(text, "env"),
        Ok(vec![field("GH_TOKEN", "GitHub", "password"), field("AWS", "work/AWS", "key id")])
    );
    let error = parse_env_file("\nnonsense\n", "env").unwrap_err();
    assert!(error.contains("env, line 2"), "received: {error}");
}

#[test]
fn files_and_options_add_up_and_a_variable_is_named_once() {
    let scratch = ScratchDirectory::created("run-env-file");
    let file = scratch.path().join("env");
    fs::write(&file, "A=item/password\n").unwrap();
    let files = [file.to_string_lossy().into_owned()];

    let fields = requested_fields(&["B=item/totp".into()], &files).unwrap();
    assert_eq!(fields, [field("A", "item", "password"), field("B", "item", "totp")]);

    let twice = requested_fields(&["A=other/totp".into()], &files).unwrap_err();
    assert!(twice.contains("A twice"), "received: {twice}");
    let none = requested_fields(&[], &[]).unwrap_err();
    assert!(none.contains("received: 0"), "received: {none}");
    let many: Vec<String> =
        (0..=MAX_RUN_FIELDS).map(|number| format!("V{number}=item/password")).collect();
    let too_many = requested_fields(&many, &[]).unwrap_err();
    assert!(too_many.contains("received: 33"), "received: {too_many}");
    let missing = requested_fields(&[], &["no-such-env-file".into()]).unwrap_err();
    assert!(missing.contains("no-such-env-file"), "received: {missing}");
}

/// A file of the name a program of this system would have, which can be run.
fn program_in(directory: &Path, name: &str) -> PathBuf {
    let file = directory.join(if cfg!(windows) { format!("{name}.exe") } else { name.into() });
    fs::write(&file, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    }
    file
}

#[test]
fn a_program_is_found_in_the_absolute_directories_of_the_path() {
    let scratch = ScratchDirectory::created("run-find-program");
    let bin = scratch.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let tool = program_in(&bin, "tool");
    let here = program_in(scratch.path(), "here");
    let search = std::env::join_paths([Path::new("."), bin.as_path()]).unwrap();

    let found = find_program(OsStr::new("tool"), Some(&search), scratch.path()).unwrap();
    assert_eq!(found, tool);
    // The current directory is not searched, though PATH names it as `.`.
    let hidden = find_program(OsStr::new("here"), Some(&search), scratch.path()).unwrap_err();
    assert!(hidden.contains("received: here"), "received: {hidden}");
    let named = Path::new(".").join(here.file_name().unwrap());
    let found = find_program(named.as_os_str(), None, scratch.path()).unwrap();
    assert_eq!(found.file_name(), here.file_name());
}

#[test]
fn a_dot_in_a_program_name_is_not_taken_for_its_extension() {
    let scratch = ScratchDirectory::created("run-find-dotted-program");
    let versioned = program_in(scratch.path(), "tool-1.2");
    let search = scratch.path().as_os_str();

    let found = find_program(OsStr::new("tool-1.2"), Some(search), scratch.path()).unwrap();
    assert_eq!(found, versioned);
}

#[test]
fn the_values_go_into_the_environment_and_no_argument() {
    let fields = [field("TOKEN", "GitHub", "password")];
    let command = command_for(
        Path::new("tool"),
        OsStr::new("tool"),
        &["list".into()],
        &fields,
        &[value("s3cret")],
    )
    .unwrap();
    assert_eq!(command.get_args().collect::<Vec<_>>(), [OsStr::new("list")]);
    let environment: Vec<_> = command.get_envs().collect();
    assert_eq!(environment, [(OsStr::new("TOKEN"), Some(OsStr::new("s3cret")))]);
    assert!(std::env::var_os("TOKEN").is_none_or(|own| own != "s3cret"));

    let nul = command_for(Path::new("tool"), OsStr::new("tool"), &[], &fields, &[value("a\0b")]);
    assert!(nul.unwrap_err().contains("TOKEN"));
    let short = command_for(Path::new("tool"), OsStr::new("tool"), &[], &fields, &[]);
    assert!(short.unwrap_err().contains("received: 0"));
}

/// On Unix the launch replaces the process, so it is only reached for a program that
/// cannot be started.
#[test]
fn a_program_that_cannot_be_started_gives_126() {
    let scratch = ScratchDirectory::created("run-cannot-start");
    let missing = scratch.path().join("missing");
    let failed = launch(&missing, OsStr::new("missing"), &[], &[], Vec::new()).unwrap_err();
    assert_eq!(failed.status, 126, "received: {}", failed.message);
}

#[cfg(windows)]
#[test]
fn a_launched_program_gets_the_variable_and_its_status_comes_back() {
    let shell =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join("cmd.exe");
    let arguments = ["/d", "/c", "exit", "%TOKEN%"].map(OsString::from);
    let fields = [field("TOKEN", "GitHub", "password")];
    let status = launch(&shell, OsStr::new("cmd"), &arguments, &fields, vec![value("7")]).unwrap();
    assert_eq!(status, 7);
}
