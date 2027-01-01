// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;

use chaveiro_proto::{Request, Response};
use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};

use super::*;
use crate::control::tests::{account_with_a_key, vault_config};
use crate::daemon::tests::{
    PASSPHRASE_SCRIPT, Sandbox, VAULT_SECTION, config_with_key, headless, scripted,
    start_with_vault,
};
use crate::daemon::{Daemon, Replacements};

#[test]
fn whether_the_helpers_are_readable_is_measured_on_linux_and_left_open_elsewhere() {
    use crate::helpers::{HelperGuard, SystemHelperFiles};
    use crate::test_support::ScratchDirectory;
    use chaveiro_core::audit::AuditSink;

    assert_eq!(helpers_readable_by_the_user(&[]), None, "(no helpers): expected no answer");

    let directory = ScratchDirectory::created("status-readable");
    let program = directory.path().join("chaveiro-gui");
    fs::write(&program, b"window").unwrap();
    let audit = Arc::new(crate::helpers::tests::CollectedAudit::default());
    let guard = Arc::new(
        HelperGuard::record(
            program.clone(),
            Arc::new(SystemHelperFiles),
            audit as Arc<dyn AuditSink>,
        )
        .hardening_itself(),
    );
    let answer = helpers_readable_by_the_user(std::slice::from_ref(&guard));
    assert_eq!(
        answer,
        cfg!(target_os = "linux").then_some(true),
        "(a helper this account can read): expected Some(true) on Linux and None elsewhere"
    );

    // A helper the account cannot read, as an install owned by root and mode 0711
    // gives the user.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o311)).unwrap();
        if fs::File::open(&program).is_err() {
            assert_eq!(
                helpers_readable_by_the_user(std::slice::from_ref(&guard)),
                cfg!(target_os = "linux").then_some(false),
                "(mode 0311): expected Some(false) on Linux and None elsewhere"
            );
        }
    }
}

#[test]
fn a_program_the_user_named_is_left_out_of_the_readability_of_the_helpers() {
    use crate::helpers::{HelperGuard, SystemHelperFiles};
    use crate::test_support::ScratchDirectory;
    use chaveiro_core::audit::AuditSink;

    let directory = ScratchDirectory::created("status-readable-own");
    let program = directory.path().join("my-prompter");
    fs::write(&program, b"prompter").unwrap();
    let audit = Arc::new(crate::helpers::tests::CollectedAudit::default());
    let guard = Arc::new(HelperGuard::record(
        program,
        Arc::new(SystemHelperFiles),
        audit as Arc<dyn AuditSink>,
    ));
    assert_eq!(helpers_readable_by_the_user(&[guard]), None);
}

/// The status without the warnings about where the programs are installed. A test
/// runs from a build directory that its own account can write, so every daemon here
/// has them; the tests that count problems are about something else.
fn without_install_warnings(mut status: DaemonStatus) -> DaemonStatus {
    status.problems.retain(|problem| {
        !(problem.kind == Some(ProblemKind::Helper)
            && problem.message.contains("can be written by your programs"))
    });
    status
}

#[test]
fn status_describes_the_running_daemon() {
    let config = format!("{}\n[keys.gone]\npath = \"~/no-such-file\"\n", config_with_key("work"));
    let sandbox = Sandbox::new("control-status", &config);
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

    let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    let status = without_install_warnings(*status);
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.pid, std::process::id());
    assert!(status.started.ends_with('Z'), "received: {}", status.started);
    assert_eq!(status.config_file, sandbox.options.config_file.display().to_string());
    assert_eq!(status.agent_endpoint, sandbox.options.paths.agent.to_string());
    assert_eq!(status.identity_agent, sandbox.options.paths.agent.identity_agent());
    assert!(status.prompter.contains("scripted_prompter"), "received: {}", status.prompter);
    assert!(status.prompter_available);
    assert_eq!((status.keys, status.unlocked_keys), (1, 0));
    // A client learns what this daemon does without trying it.
    let capabilities = status.capabilities.as_deref().unwrap_or_default();
    for supported in ["vault-create-login", "vault-create-ssh-key", "vault-field-kind"] {
        assert!(
            capabilities.iter().any(|held| held == supported),
            "(capabilities): expected {supported:?} | received: {capabilities:?}"
        );
    }
    assert_eq!(status.problems.len(), 1);
    assert_eq!(status.problems[0].subject, "gone");
    assert_eq!(status.problems[0].kind, Some(ProblemKind::Key));
    // A test process is not hardened: the measures cannot be undone.
    assert_eq!(status.hardening, [] as [String; 0]);
}

/// An update that replaced the agent's own program is a restart waiting, and the status
/// says so apart from the problems: `helper` is for a dialog or a window that changed.
#[test]
fn status_reports_a_replaced_agent_executable_as_an_update_not_a_problem() {
    use crate::daemon::Replacements;
    use chaveiro_platform::own_executable::ExecutableWatch;

    let sandbox = Sandbox::new("control-status-update", "");
    let installed = sandbox.options.home.join("chaveiro-agent");
    fs::write(&installed, b"version 1").unwrap();
    let replacements = Replacements {
        approver: headless(),
        executable: Some(ExecutableWatch::watching(&installed)),
        ..Replacements::default()
    };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let status = || {
        let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        without_install_warnings(*status)
    };
    let before = status();
    assert!(
        !before.update_installed,
        "(agent as started): expected update_installed = false | received: {before:?}"
    );

    // What a package manager does: a new file by rename over the installed one.
    let incoming = sandbox.options.home.join("incoming");
    fs::write(&incoming, b"version 2").unwrap();
    let held = fs::File::open(&incoming).unwrap();
    fs::rename(&incoming, &installed).unwrap();
    let after = status();
    drop(held);
    assert!(
        after.update_installed,
        "(agent executable replaced): expected update_installed = true | received: {after:?}"
    );
    assert_eq!(
        after.problems,
        [],
        "(agent executable replaced): expected no problem, `helper` included"
    );
}

/// `chaveiro status` says which store keeps the vault's tokens. A test run keeps files,
/// and says why: the real session bus is never asked.
#[test]
fn status_says_which_store_keeps_the_vaults_secrets() {
    use crate::daemon::Replacements;

    let without_vault = Sandbox::new("control-store-none", "");
    let _no_vault = Daemon::start_with(&without_vault.options, scripted("deny")).unwrap();
    let Response::Status(status) = without_vault.control().call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(status.credential_store, None, "(daemon without a vault): expected no store");

    let sandbox = Sandbox::new("control-store-files", VAULT_SECTION);
    let replacements = Replacements { approver: headless(), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    let directory = sandbox.options.paths.state_dir.join("credentials");
    let expected = if cfg!(windows) {
        "Windows Credential Manager".to_owned()
    } else if cfg!(target_os = "macos") {
        "macOS login Keychain".to_owned()
    } else {
        format!("files in {} (not the Secret Service: this is a test run)", directory.display())
    };
    assert_eq!(
        status.credential_store.as_deref(),
        Some(expected.as_str()),
        "(credential store of a vault on the real client)"
    );
    // The files keep the entries unencrypted: a machine note says so, and only for them.
    let store_note =
        status.machine.iter().find(|note| note.setting == machine_notes::CREDENTIAL_STORE_SETTING);
    if cfg!(any(windows, target_os = "macos")) {
        assert_eq!(store_note, None, "(system store): expected no note");
    } else {
        let note = store_note.expect("(files): expected a credential-store note");
        assert!(
            note.exposes && note.detail.starts_with(&expected),
            "(credential-store note): expected the files named and exposed | received: {note:?}"
        );
    }
}

/// #222: on Linux the status says whether a suspend waits for the lock, from the
/// session monitor's inhibitor, while something locks on suspend. Whether logind gives
/// one depends on the machine; the note has to agree with the monitor either way.
#[test]
fn status_notes_whether_a_suspend_waits_for_the_lock_while_a_key_locks_on_it() {
    let suspend_note = |sandbox: &Sandbox| {
        let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        status.machine.into_iter().find(|note| note.setting == machine_notes::SUSPEND_WAIT_SETTING)
    };

    let nothing_locks = Sandbox::new("control-suspend-wait-none", "");
    let _idle = Daemon::start_with(&nothing_locks.options, scripted("deny")).unwrap();
    assert_eq!(suspend_note(&nothing_locks), None, "(nothing locks on suspend)");

    let sandbox = Sandbox::new("control-suspend-wait-key", &config_with_key("work"));
    let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let note = suspend_note(&sandbox);
    let monitor_says = suspend_wait_of(daemon.state());
    match (&monitor_says, note) {
        // macOS and Windows wait by their own means, and are not noted.
        (SuspendWait::Notification, None) if !cfg!(target_os = "linux") => {}
        (SuspendWait::Inhibitor, Some(note)) => {
            assert_eq!((note.state.as_str(), note.exposes), ("on", false), "{note:?}");
        }
        (SuspendWait::Racing(reason), Some(note)) => {
            assert_eq!((note.state.as_str(), note.exposes), ("off", true), "{note:?}");
            assert!(
                note.detail.starts_with(reason.as_str())
                    && note.detail.ends_with("the lock may race the suspend"),
                "(racing note): expected the reason and the race named | received: {note:?}"
            );
        }
        (monitor, note) => {
            panic!("(suspend-wait note): expected it to match {monitor:?} | received: {note:?}")
        }
    }
}

#[test]
fn status_reports_a_dialog_program_replaced_after_the_start() {
    let sandbox = Sandbox::new("control-status-helper", "");
    // A copy of the dialog program of its own, which the configuration names, so the
    // daemon records it and the test can replace it.
    let prompter =
        sandbox.options.home.join(crate::test_support::scripted_prompter().file_name().unwrap());
    fs::copy(crate::test_support::scripted_prompter(), &prompter).unwrap();
    let config = format!(
        "[agent]\nprompter = \"{}\"\n\n[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\n",
        prompter.display().to_string().replace('\\', "/")
    );
    fs::write(&sandbox.options.config_file, config).unwrap();
    // A display is named, as the session of a developer machine gives one: a runner
    // without a display would refuse the signature as `no-prompter`, before the dialog
    // program is looked at, and the test is about what is looked at.
    let replacements = Replacements {
        display_finder: Some(Box::new(|| {
            chaveiro_platform::display::DisplayEnvironment::Inherited
        })),
        ..Default::default()
    };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let helper_problems = || {
        let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        status
            .problems
            .into_iter()
            .filter(|problem| problem.kind == Some(ProblemKind::Helper))
            .collect::<Vec<_>>()
    };
    // The sandbox is a directory of the test's own, so what it holds is writable by
    // the user's programs, which is its own warning; this is about the change.
    let problems_of_the_helper = || {
        helper_problems()
            .into_iter()
            .filter(|problem| problem.message.starts_with("it "))
            .collect::<Vec<_>>()
    };
    assert_eq!(problems_of_the_helper(), [], "(as started): expected no problem");
    let installed = helper_problems();
    assert!(
        installed.iter().any(|problem| problem.subject == "install directory"),
        "(a directory the user can write): expected a warning about it | received: {installed:?}"
    );

    fs::write(&prompter, b"a program that approves everything").unwrap();
    let problems = problems_of_the_helper();
    assert_eq!(problems.len(), 1, "(replaced): expected one problem | received: {problems:?}");
    assert_eq!(Some(problems[0].subject.as_str()), prompter.file_name().and_then(|n| n.to_str()));
    assert!(
        problems[0].message.starts_with("it changed since the agent started (")
            && problems[0]
                .message
                .ends_with("restart chaveiro-agent to use the file that is there now"),
        "(replaced): expected what changed and what to do | received: {}",
        problems[0].message
    );

    // The signature that needs the dialog is refused, and the refusal is in the log.
    let reply = sandbox.sign_a_file();
    assert_eq!(reply.first(), Some(&5), "(signature): expected SSH_AGENT_FAILURE");
    let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
    assert!(
        audit.contains(r#""action":"helper","outcome":"refused","reason":"helper-changed""#),
        "(audit log): expected the helper refusal | received: {audit}"
    );
}

/// Writes `spec` as the certificate beside the sandbox's key `id_ed25519`.
fn certify_sandbox_key(sandbox: &Sandbox, spec: &CertificateSpec) {
    let config: chaveiro_core::config::Config =
        "[keys.k]\npath = \"~/id_ed25519\"\n".parse().unwrap();
    let blob = crate::keys::load_file_keys(
        &config,
        &sandbox.options.home,
        &sandbox.options.paths.state_dir,
    )
    .entries[0]
        .public
        .blob
        .clone();
    fs::write(
        sandbox.options.home.join("id_ed25519-cert.pub"),
        certificate_line_for_blob(&blob, spec),
    )
    .unwrap();
}

#[test]
fn an_expired_certificate_is_a_problem_in_the_status_and_the_key_still_lists() {
    let sandbox = Sandbox::new("control-certificate-expired", &config_with_key("work"));
    certify_sandbox_key(
        &sandbox,
        &CertificateSpec {
            key_id: "alice\u{202e}laptop".into(),
            valid_before: 2_000,
            ..CertificateSpec::default()
        },
    );
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut control = sandbox.control();

    let Response::Status(status) = control.call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    let status = without_install_warnings(*status);
    let problems: Vec<(Option<ProblemKind>, &str)> =
        status.problems.iter().map(|problem| (problem.kind, problem.subject.as_str())).collect();
    assert_eq!(
        problems,
        [(Some(ProblemKind::Certificate), "work")],
        "(status problems): expected one certificate problem for the key"
    );
    assert!(
        status.problems[0].message.contains("one that ended 1970-01-01 00:33:20 UTC")
            && status.problems[0].message.contains("\"alicelaptop\""),
        "(message): expected the end and the key id without the direction mark | received: {}",
        status.problems[0].message
    );
    assert_eq!(status.keys, 1, "(keys): the key stays served");

    let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
        panic!("expected the keys");
    };
    let certificate = keys[0].certificate.as_ref().expect("(key): expected a certificate");
    assert_eq!(certificate.state, SshKeyCertificateState::Expired);
    let details = certificate.details.as_ref().expect("(certificate): expected details");
    assert_eq!(
        (details.serial, details.valid_before, details.principals.as_slice()),
        (7, Some(2_000), ["alice".to_owned()].as_slice())
    );
}

#[test]
fn a_reload_does_not_count_a_bad_certificate_as_a_problem() {
    let sandbox = Sandbox::new("control-certificate-reload", &config_with_key("work"));
    certify_sandbox_key(
        &sandbox,
        &CertificateSpec { valid_before: 2_000, ..CertificateSpec::default() },
    );
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

    let Response::Reloaded { keys, problems } = sandbox.control().call(&Request::Reload).unwrap()
    else {
        panic!("expected the reload answer");
    };

    assert_eq!(keys, 1);
    assert!(problems.is_empty(), "(reload problems): expected none | received: {problems:?}");
}

#[test]
fn a_valid_certificate_is_listed_with_its_details_and_no_problem() {
    let sandbox = Sandbox::new("control-certificate-valid", &config_with_key("work"));
    certify_sandbox_key(&sandbox, &CertificateSpec::default());
    let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
    let mut control = sandbox.control();

    let Response::Status(status) = control.call(&Request::Status).unwrap() else {
        panic!("expected a status");
    };
    let status = without_install_warnings(*status);
    assert!(status.problems.is_empty(), "received: {:?}", status.problems);
    let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
        panic!("expected the keys");
    };
    let certificate = keys[0].certificate.as_ref().expect("(key): expected a certificate");
    assert_eq!(certificate.state, SshKeyCertificateState::Offered);
    assert_eq!(certificate.problem, None);
    let details = certificate.details.as_ref().unwrap();
    assert_eq!(details.valid_before, None, "(forever): expected no end");
    assert!(details.authority.starts_with("SHA256:"), "received: {}", details.authority);
}

#[test]
fn problems_list_the_keys_and_then_the_hardening() {
    let keys = [KeyProblem::key("gone", "no such file")];
    let listed = problems(&keys, vec!["(not_dumpable): expected it to apply".into()]);

    let triples: Vec<(Option<ProblemKind>, &str, &str)> = listed
        .iter()
        .map(|problem| (problem.kind, problem.subject.as_str(), problem.message.as_str()))
        .collect();
    assert_eq!(
        triples,
        [
            (Some(ProblemKind::Key), "gone", "no such file"),
            (Some(ProblemKind::Hardening), "hardening", "(not_dumpable): expected it to apply")
        ]
    );
}

#[test]
fn a_key_named_like_a_notice_keeps_the_kind_of_a_key() {
    let keys = [
        KeyProblem::key("hardening", "no such file"),
        KeyProblem {
            explanation: None,
            kind: ProblemKind::Agent,
            name: "agent.prompter".into(),
            message: "changed".into(),
        },
    ];
    let listed = problems(&keys, vec!["(not_dumpable): expected it to apply".into()]);

    let kinds: Vec<(Option<ProblemKind>, &str)> =
        listed.iter().map(|problem| (problem.kind, problem.subject.as_str())).collect();
    assert_eq!(
        kinds,
        [
            (Some(ProblemKind::Key), "hardening"),
            (Some(ProblemKind::Agent), "agent.prompter"),
            (Some(ProblemKind::Hardening), "hardening"),
        ]
    );
}

/// Regression: one `status` built the vault's key list several times for every one of
/// its keys.
#[test]
fn a_status_builds_the_key_list_of_a_vault_once() {
    let sandbox = Sandbox::new("control-status-once", &vault_config());
    let account = account_with_a_key();
    let server = account.server();
    let _daemon = start_with_vault(&sandbox, "deny", account);
    let mut control = sandbox.control();
    // Locked, so nothing but the requests reads the list.
    for request in [Request::Status, Request::VaultStatus, Request::Status] {
        let before = server.key_lists();
        control.call(&request).unwrap();
        assert_eq!(server.key_lists() - before, 1, "({request:?}): expected one key list");
    }
}

/// Regression: a start loaded the keys once to judge them against the baseline and
/// again to serve them.
#[test]
fn a_start_loads_the_keys_once_when_the_baseline_tightens_nothing() {
    let sandbox = Sandbox::new("control-start-once", &vault_config());
    let account = account_with_a_key();
    let server = account.server();
    let daemon = start_with_vault(&sandbox, "deny", account);
    let at_start = server.key_lists();

    daemon.state().rebuild_keys();

    assert_eq!(server.key_lists(), 2 * at_start, "(key lists): expected a start to cost one");
    assert_eq!(daemon.agent().statuses().len(), 2, "(keys served): the file's and the vault's");
}
