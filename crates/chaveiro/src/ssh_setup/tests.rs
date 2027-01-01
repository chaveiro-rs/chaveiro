// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;

use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_proto::{SshKeyPolicy, SshKeySource, SshKeyState};

use super::*;

/// The user's environment variables, held in memory.
#[derive(Default)]
struct FakeUserEnvironment {
    values: RefCell<BTreeMap<String, EnvironmentValue>>,
    announced: Cell<usize>,
}

impl FakeUserEnvironment {
    fn holding(text: &str) -> Self {
        let fake = Self::default();
        let value = EnvironmentValue { text: text.into(), expands: true };
        fake.values.borrow_mut().insert(AUTH_SOCK.into(), value);
        fake
    }

    fn auth_sock(&self) -> Option<EnvironmentValue> {
        self.values.borrow().get(AUTH_SOCK).cloned()
    }
}

impl UserEnvironment for FakeUserEnvironment {
    fn get(&self, name: &str) -> io::Result<Option<EnvironmentValue>> {
        Ok(self.values.borrow().get(name).cloned())
    }

    fn set(&self, name: &str, value: &EnvironmentValue) -> io::Result<()> {
        self.values.borrow_mut().insert(name.into(), value.clone());
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.values.borrow_mut().remove(name);
        Ok(())
    }

    fn announce(&self) {
        self.announced.set(self.announced.get() + 1);
    }
}

/// A temporary home: `.ssh`, a global git file and the state file.
struct Home {
    scratch: ScratchDirectory,
    git: GitCli,
}

impl Home {
    fn new(label: &str) -> Self {
        let scratch = ScratchDirectory::created(label);
        let git = GitCli::with_global_file(scratch.path().join("gitconfig"));
        Self { scratch, git }
    }

    fn ssh_config(&self) -> PathBuf {
        self.scratch.path().join(".ssh").join("config")
    }

    fn targets<'a>(&'a self, environment: Option<&'a dyn UserEnvironment>) -> Targets<'a> {
        Targets {
            ssh_config: self.ssh_config(),
            state_file: self.scratch.path().join("state").join("ssh-setup.json"),
            git: Some(&self.git),
            environment,
        }
    }

    fn set_git(&self, key: &str, value: &str) {
        self.git.replace(key, &[value.to_owned()]).unwrap();
    }

    fn git_values(&self, key: &str) -> Vec<String> {
        self.git.values(key).unwrap()
    }
}

fn wanted(signing_key: Option<&str>) -> Wanted {
    Wanted {
        identity_agent: "//./pipe/chaveiro-ana-agent".into(),
        auth_sock: r"\\.\pipe\chaveiro-ana-agent".into(),
        openssh: Some(OpenSsh { directory: PathBuf::from("C:/Program Files/OpenSSH") }),
        signing_key: signing_key.map(str::to_owned),
    }
}

/// Git's settings while another program holds the lock of its file: they can only be read.
struct LockedGit<'a>(&'a GitCli);

impl GitConfig for LockedGit<'_> {
    fn values(&self, key: &str) -> Result<Vec<String>, String> {
        self.0.values(key)
    }

    fn replace(&self, key: &str, _: &[String]) -> Result<(), String> {
        Err(format!("(git config {key}): could not lock config file"))
    }
}

/// Plans `wanted` and fails to write its git settings.
fn fails_half_way(wanted: &Wanted, home: &Home, environment: &dyn UserEnvironment) {
    let git = LockedGit(&home.git);
    let targets = Targets { git: Some(&git), ..home.targets(Some(environment)) };
    let error = apply(&plan_apply(wanted, &targets).unwrap(), &targets).unwrap_err();
    assert!(error.contains("could not lock"), "(--apply): expected the lock | received: {error}");
}

fn applied(wanted: &Wanted, targets: &Targets<'_>) -> Plan {
    let plan = plan_apply(wanted, targets).unwrap();
    apply(&plan, targets).unwrap();
    plan
}

fn undone(targets: &Targets<'_>) -> Plan {
    let plan = plan_undo(targets).unwrap();
    undo(&plan, targets).unwrap();
    plan
}

#[test]
fn apply_writes_every_setting_and_undo_puts_the_old_values_back() {
    let home = Home::new("ssh-setup-round");
    let environment = FakeUserEnvironment::holding(r"\\.\pipe\openssh-ssh-agent");
    let original = "# mine\r\nHost web\r\n    User ana\r\n";
    fs::create_dir_all(home.ssh_config().parent().unwrap()).unwrap();
    fs::write(home.ssh_config(), original).unwrap();
    home.set_git("user.signingkey", "ABCD");
    let targets = home.targets(Some(&environment));

    let plan = applied(&wanted(Some("ssh-ed25519 AAAA work")), &targets);

    let said = describe(&plan);
    for part in ["replacing\n      ABCD", r"\\.\pipe\openssh-ssh-agent", "IdentityAgent //./pipe/"]
    {
        assert!(said.contains(part), "(preview): expected {part:?} | received:\n{said}");
    }
    let config = fs::read_to_string(home.ssh_config()).unwrap();
    assert!(
        config.starts_with("# >>> chaveiro >>>\r\n")
            && config.ends_with(&format!("# <<< chaveiro <<<\r\n\r\n{original}")),
        "(~/.ssh/config): expected the block above the rest | received: {config:?}"
    );
    assert_eq!(
        environment.auth_sock().map(|value| value.text),
        Some(r"\\.\pipe\chaveiro-ana-agent".into())
    );
    assert_eq!(environment.announced.get(), 1, "(broadcast): expected one");
    assert_eq!(home.git_values("core.sshCommand"), ["'C:/Program Files/OpenSSH/ssh.exe'"]);
    assert_eq!(home.git_values("gpg.ssh.program"), ["C:/Program Files/OpenSSH/ssh-keygen.exe"]);
    assert_eq!(home.git_values("user.signingkey"), ["key::ssh-ed25519 AAAA work"]);

    // A second run changes nothing and keeps what the first one replaced.
    let again = applied(&wanted(Some("ssh-ed25519 AAAA work")), &targets);
    assert_eq!(again.changes, [], "(second run): expected no change");

    undone(&targets);
    assert_eq!(fs::read_to_string(home.ssh_config()).unwrap(), original);
    assert_eq!(
        environment.auth_sock(),
        Some(EnvironmentValue { text: r"\\.\pipe\openssh-ssh-agent".into(), expands: true })
    );
    assert_eq!(home.git_values("user.signingkey"), ["ABCD"]);
    for key in ["core.sshCommand", "gpg.ssh.program", "gpg.format"] {
        assert_eq!(home.git_values(key), Vec::<String>::new(), "(git {key}): expected unset");
    }
    assert!(!targets.state_file.exists(), "(records): expected them forgotten");
}

#[test]
fn undo_leaves_what_the_user_changed_since() {
    let home = Home::new("ssh-setup-changed");
    let environment = FakeUserEnvironment::default();
    let targets = home.targets(Some(&environment));
    applied(&wanted(Some("ssh-ed25519 AAAA work")), &targets);
    home.set_git("user.signingkey", "mine");
    let other = EnvironmentValue { text: "other".into(), expands: false };
    environment.set(AUTH_SOCK, &other).unwrap();

    let plan = undone(&targets);

    assert_eq!(home.git_values("user.signingkey"), ["mine"]);
    assert_eq!(environment.auth_sock(), Some(other));
    let said = describe(&plan);
    assert!(
        said.contains("git user.signingkey: changed since")
            && said.contains("SSH_AUTH_SOCK: changed since"),
        "(undo): expected both named | received:\n{said}"
    );
    assert!(!fs::read_to_string(home.ssh_config()).unwrap().contains("chaveiro"));
}

/// Git's settings read as unset without git, so the undo took them for the user's own,
/// forgot what was there before and left git pointing at chaveiro.
#[test]
fn undo_without_git_puts_the_rest_back_and_keeps_the_git_values_for_later() {
    let home = Home::new("ssh-setup-undo-no-git");
    let environment = FakeUserEnvironment::holding("before");
    home.set_git("user.signingkey", "ABCD");
    let targets = home.targets(Some(&environment));
    applied(&wanted(Some("ssh-ed25519 AAAA work")), &targets);
    let without_git = Targets { git: None, ..home.targets(Some(&environment)) };
    let mut previews = Vec::new();
    let mut agree = |preview: &str| {
        previews.push(preview.to_owned());
        Ok(true)
    };

    let first = run_undo(&without_git, &mut agree).unwrap();
    // Nothing but git's settings is left, so there is nothing to ask.
    let second = run_undo(&without_git, &mut agree).unwrap();
    let kept = targets.records().unwrap();
    let last = run_undo(&targets, &mut agree).unwrap();

    assert_eq!(fs::read_to_string(home.ssh_config()).unwrap(), "");
    assert_eq!(environment.auth_sock().map(|value| value.text), Some("before".into()));
    for (run, said) in [("first", &first), ("second", &second)] {
        assert!(
            said.contains("git user.signingkey")
                && said.contains("needs git in PATH")
                && said.contains("`chaveiro ssh setup --undo` again"),
            "({run} undo without git): expected what is left and why | received: {said}"
        );
    }
    assert!(
        kept.len() == 4 && kept.iter().all(|record| matches!(record.setting, Setting::Git(_))),
        "(state file): expected the records of the 4 git settings | received: {kept:?}"
    );
    assert_eq!(last, "The old values are back.\n");
    assert_eq!(previews.len(), 2, "(undo): expected the first and last to ask | {previews:?}");
    assert_eq!(home.git_values("user.signingkey"), ["ABCD"]);
    assert!(!targets.state_file.exists(), "(state file): expected it gone once all is back");
}

#[test]
fn undo_after_a_second_run_that_failed_puts_the_old_values_back() {
    let home = Home::new("ssh-setup-half-way");
    let environment = FakeUserEnvironment::holding("before");
    home.set_git("user.signingkey", "ABCD");
    let targets = home.targets(Some(&environment));
    let (first, second) = (wanted(Some("ssh-ed25519 AAAA a")), wanted(Some("ssh-ed25519 AAAA b")));
    let second = Wanted { auth_sock: "moved".into(), ..second };
    applied(&first, &targets);

    fails_half_way(&second, &home, &environment);
    // Failing again, or going back to what is there, forgets nothing either.
    fails_half_way(&second, &home, &environment);
    applied(&first, &targets);
    let plan = undone(&targets);

    assert_eq!(plan.left, [], "(undo): expected no setting left as it is");
    assert_eq!(home.git_values("user.signingkey"), ["ABCD"]);
    assert_eq!(environment.auth_sock().map(|value| value.text), Some("before".into()));
}

#[test]
fn undo_after_a_failed_run_takes_the_earlier_block_away() {
    let home = Home::new("ssh-setup-half-way-block");
    let targets = home.targets(None);
    let first = wanted(None);
    applied(&first, &targets);
    // The records of a second run that ended before it wrote anything.
    let second = Wanted { identity_agent: "/run/moved.sock".into(), ..first };
    targets.keep(&plan_apply(&second, &targets).unwrap().records).unwrap();

    let plan = undone(&targets);

    assert_eq!(plan.left, [], "(undo): expected no setting left as it is");
    let config = fs::read_to_string(home.ssh_config()).unwrap();
    assert_eq!(config, "", "(~/.ssh/config): expected no block");
}

#[test]
fn a_value_of_an_earlier_run_is_the_users_once_the_next_one_is_done() {
    let home = Home::new("ssh-setup-done");
    let targets = home.targets(None);
    applied(&wanted(Some("ssh-ed25519 AAAA a")), &targets);
    applied(&wanted(Some("ssh-ed25519 AAAA b")), &targets);
    home.set_git("user.signingkey", "key::ssh-ed25519 AAAA a");

    let plan = undone(&targets);

    assert_eq!(plan.left, [Setting::Git("user.signingkey".into())]);
    assert_eq!(home.git_values("user.signingkey"), ["key::ssh-ed25519 AAAA a"]);
}

#[test]
fn records_of_the_first_release_are_read() {
    let text = r#"[{"setting":{"git":"gpg.format"},"previous":["x509"],"written":"ssh"}]"#;
    let records: Vec<Record> = serde_json::from_str(text).unwrap();
    assert!(records[0].wrote(&["ssh".into()]) && records[0].earlier.is_empty());
    assert_eq!(serde_json::to_value(finished(&records)).unwrap()[0].get("earlier"), None);
}

#[test]
fn git_values_are_replaced_and_removed_together() {
    let home = Home::new("ssh-setup-git-values");
    for values in [vec!["one".to_owned(), "two".into()], vec!["three".into()], Vec::new()] {
        home.git.replace("chaveiro.test", &values).unwrap();
        assert_eq!(home.git_values("chaveiro.test"), values);
    }
}

#[test]
fn a_new_block_replaces_the_old_one_and_a_block_without_an_end_is_refused() {
    let first = with_block("Host a\n", Some(&block("/run/one.sock"))).unwrap();
    let second = with_block(&first, Some(&block("/home/a b/two.sock"))).unwrap();
    assert!(
        second.contains("IdentityAgent \"/home/a b/two.sock\"") && !second.contains("one.sock"),
        "received: {second}"
    );
    assert_eq!(with_block(&second, None).unwrap(), "Host a\n");
    let refused = with_block("# >>> chaveiro >>>\nHost *\n", None).unwrap_err();
    assert!(refused.contains("received: none"), "received: {refused}");
}

#[test]
fn openssh_in_program_files_comes_before_the_one_of_windows() {
    let scratch = ScratchDirectory::created("ssh-setup-openssh");
    let place = |name: &str| {
        let directory = scratch.path().join(name);
        let openssh =
            directory.join(if name == "Windows" { "System32/OpenSSH" } else { "OpenSSH" });
        fs::create_dir_all(&openssh).unwrap();
        fs::write(openssh.join("ssh.exe"), "").unwrap();
        fs::write(openssh.join("ssh-keygen.exe"), "").unwrap();
        directory
    };
    let (program_files, windows) = (place("Program Files"), place("Windows"));
    let variables = |with_program_files: bool| {
        let (program_files, windows) = (program_files.clone(), windows.clone());
        move |name: &str| match name {
            "ProgramFiles" if with_program_files => Some(program_files.clone().into_os_string()),
            "SystemRoot" => Some(windows.clone().into_os_string()),
            _ => None,
        }
    };

    let newer = OpenSsh::detect(&variables(true)).unwrap();
    assert!(newer.ssh().ends_with("/Program Files/OpenSSH/ssh.exe"), "received: {}", newer.ssh());
    let windows_own = OpenSsh::detect(&variables(false)).unwrap();
    assert!(windows_own.keygen().ends_with("/System32/OpenSSH/ssh-keygen.exe"));
    assert_eq!(OpenSsh::detect(&|_| None), None);
}

#[test]
fn a_path_a_shell_would_split_is_quoted() {
    assert_eq!(
        shell_word("C:/Windows/System32/OpenSSH/ssh.exe"),
        "C:/Windows/System32/OpenSSH/ssh.exe"
    );
    assert_eq!(
        shell_word("C:/Program Files/OpenSSH/ssh.exe"),
        "'C:/Program Files/OpenSSH/ssh.exe'"
    );
    assert_eq!(shell_word("a'b"), r"'a'\''b'");
}

fn served(name: &str) -> SshKey {
    SshKey {
        name: name.into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        public_key: format!("ssh-ed25519 AAAA {name}"),
        source: SshKeySource::File,
        state: SshKeyState::Locked,
        passphrase: Some(true),
        policy: SshKeyPolicy {
            gate: "confirm".into(),
            retain: "8h".into(),
            max_retain: "session".into(),
            relock_on: Vec::new(),
            origins: vec!["local".into()],
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: None,
        certificate: None,
    }
}

fn apply_run<'a>(home: &'a Home, served_keys: Option<Vec<SshKey>>) -> Apply<'a> {
    Apply {
        targets: home.targets(None),
        wanted: Wanted { openssh: None, ..wanted(None) },
        served: served_keys,
        signing_key: None,
        shell_line: Some("export SSH_AUTH_SOCK=/run/agent.sock".into()),
        notes: String::new(),
    }
}

#[test]
fn apply_ends_with_the_wsl_steps_also_after_a_no() {
    let home = Home::new("ssh-setup-wsl");
    let notes = crate::render::wsl_steps(crate::render::Style::PLAIN, &["Ubuntu".into()]);
    for answer in [false, true, true] {
        let run = Apply { notes: notes.clone(), ..apply_run(&home, None) };
        let out = run_apply(run, &mut |_| Ok(answer)).unwrap();
        assert!(out.ends_with(&notes), "(--apply): expected the WSL steps last | received: {out}");
    }
}

#[test]
fn apply_asks_once_writes_nothing_on_a_no_and_uses_the_only_served_key() {
    let home = Home::new("ssh-setup-ask");
    let mut shown = Vec::new();
    let out = run_apply(apply_run(&home, Some(vec![served("work")])), &mut |preview| {
        shown.push(preview.to_owned());
        Ok(false)
    })
    .unwrap();
    assert_eq!(out, "Nothing was changed.\n");
    assert_eq!(shown.len(), 1, "(questions): expected one | received: {shown:?}");
    assert!(shown[0].contains("key::ssh-ed25519 AAAA work"), "received: {}", shown[0]);
    assert!(!home.ssh_config().exists(), "(~/.ssh/config): expected nothing written");

    let out = run_apply(apply_run(&home, Some(vec![served("work")])), &mut |_| Ok(true)).unwrap();
    assert!(
        out.starts_with("Done.") && out.contains("export SSH_AUTH_SOCK=/run/agent.sock"),
        "received: {out}"
    );
    assert_eq!(home.git_values("user.signingkey"), ["key::ssh-ed25519 AAAA work"]);
    let out = run_apply(apply_run(&home, Some(vec![served("work")])), &mut |_| {
        panic!("(second run): expected no question")
    })
    .unwrap();
    assert!(out.starts_with("Everything is already set up."), "received: {out}");

    let out = run_undo(&home.targets(None), &mut |_| Ok(true)).unwrap();
    assert_eq!(out, "The old values are back.\n");
    let out =
        run_undo(&home.targets(None), &mut |_| panic!("(undo): expected no question")).unwrap();
    assert_eq!(out, "There is nothing to undo.\n");
}

#[test]
fn apply_without_a_served_key_leaves_signing_alone_and_says_how() {
    let home = Home::new("ssh-setup-unsigned");
    let out = run_apply(apply_run(&home, None), &mut |_| Ok(true)).unwrap();
    assert!(out.contains("the agent does not run"), "received: {out}");
    assert_eq!(home.git_values("gpg.format"), Vec::<String>::new());
}

#[test]
fn the_signing_key_is_the_one_named_or_the_only_one() {
    let (one, two) = (vec![served("work")], vec![served("work"), served("home")]);
    assert_eq!(signing_key(Some(&one), None).unwrap().unwrap().name, "work");
    assert_eq!(signing_key(Some(&two), Some("home")).unwrap().unwrap().name, "home");
    let cases = [
        (Some(two.as_slice()), NoSigningKey::Several(vec!["work".into(), "home".into()])),
        (Some([].as_slice()), NoSigningKey::NoneServed),
        (None, NoSigningKey::AgentNotRunning),
    ];
    for (keys, why) in cases {
        assert_eq!(signing_key(keys, None).unwrap(), Err(why.clone()));
        assert!(signing_left_alone(&why).starts_with("Commit signing is left as it is"));
    }
    let refused = signing_key(Some(&two), Some("nobody")).unwrap_err();
    assert!(refused.contains("\"nobody\"") && refused.contains("work, home"), "{refused}");
}

#[test]
fn a_key_name_cannot_steer_the_terminal_and_is_still_found_as_it_is() {
    let hostile = "work\u{1b}[2J\u{202E}\nDone.";
    let keys = [served(hostile), served("home")];
    let why = signing_key(Some(&keys), None).unwrap().unwrap_err();
    let refused = signing_key(Some(&keys), Some("nobody")).unwrap_err();
    assert_eq!(signing_key(Some(&keys), Some(hostile)).unwrap().unwrap().name, hostile);

    let home = Home::new("ssh-setup-hostile-name");
    let comment = format!("ssh-ed25519 AAAA {}", hostile.replace('\n', ""));
    let preview = describe(&plan_apply(&wanted(Some(&comment)), &home.targets(None)).unwrap());

    for (place, text) in
        [("note", signing_left_alone(&why)), ("refusal", refused), ("preview", preview)]
    {
        assert!(
            text.contains("work[2JDone.") && !text.contains(['\u{1b}', '\u{202E}']),
            "({place}): expected the name without its controls | received: {text:?}"
        );
    }
}

#[test]
fn identity_agents_outside_the_block_are_found_with_their_section() {
    let text = format!(
        "{}\n\nidentityagent=/run/a.sock\n# IdentityAgent /commented\nHost web\n    \
         IdentityAgent = none\nMATCH host db\n\tIDENTITYAGENT /run/b.sock\n",
        block("/run/chaveiro.sock")
    );
    let found: Vec<(Option<String>, String)> = identity_agents_elsewhere(&text)
        .unwrap()
        .into_iter()
        .map(|other| (other.section, other.line))
        .collect();
    let expected = [
        (None, "identityagent=/run/a.sock"),
        (Some("Host web"), "IdentityAgent = none"),
        (Some("MATCH host db"), "IDENTITYAGENT /run/b.sock"),
    ]
    .map(|(section, line)| (section.map(str::to_owned), line.to_owned()));
    assert_eq!(found, expected);
}

#[test]
fn apply_says_which_identity_agents_it_overrides_also_when_nothing_is_left_to_write() {
    let home = Home::new("ssh-setup-overridden");
    fs::create_dir_all(home.ssh_config().parent().unwrap()).unwrap();
    fs::write(home.ssh_config(), "Host web\n    IdentityAgent none\n").unwrap();
    let said = "under Host web: ssh will use chaveiro there instead of\n      IdentityAgent none";
    let mut shown = String::new();
    run_apply(apply_run(&home, None), &mut |preview| {
        shown = preview.to_owned();
        Ok(true)
    })
    .unwrap();
    assert!(shown.contains(said), "(preview): expected the override | received:\n{shown}");
    let out =
        run_apply(apply_run(&home, None), &mut |_| panic!("(second run): no question")).unwrap();
    assert!(
        out.contains(said) && out.contains("Everything is already set up."),
        "(second run): expected the override | received:\n{out}"
    );
}
