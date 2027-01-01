// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;

use super::*;
use crate::render::test_support::assert_translated_around;
use crate::render::{NoKeys, no_keys_served};

#[test]
fn a_missing_agent_on_linux_names_systemd_the_journal_and_the_log_file() {
    let control = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/control.sock"));
    let log = Path::new("/home/ana/.local/state/chaveiro/agent.log");
    assert_eq!(
        agent_not_running(System::Linux, &control, log, None),
        "the agent is not running (nothing listens on /run/user/1000/chaveiro/control.sock).\n\
         Start it with `chaveiro-agent`, or with `systemctl --user start chaveiro-agent` once \
         `chaveiro autostart enable` has installed its service.\n\
         If it stops at once, its errors are in /home/ana/.local/state/chaveiro/agent.log and \
         in `journalctl --user -u chaveiro-agent`. `chaveiro-agent --check` validates the \
         configuration without starting it."
    );
}

#[test]
fn a_missing_agent_on_windows_and_macos_names_the_log_file_and_no_systemd() {
    let pipe = Endpoint::NamedPipe("chaveiro-ana-control".into());
    let log = Path::new("C:/Users/ana/AppData/Local/chaveiro/agent.log");
    let text = agent_not_running(System::Windows, &pipe, log, None);
    assert_eq!(
        text,
        "the agent is not running (nothing listens on \\\\.\\pipe\\chaveiro-ana-control).\n\
         Start it with `chaveiro-agent`.\n\
         If it stops at once, its errors are in C:/Users/ana/AppData/Local/chaveiro/agent.log. \
         `chaveiro-agent --check` validates the configuration without starting it."
    );
    let socket = Endpoint::UnixSocket(PathBuf::from("/Users/ana/.chaveiro/control.sock"));
    let text = agent_not_running(System::MacOs, &socket, Path::new("/log/agent.log"), None);
    assert!(!text.contains("systemctl") && !text.contains("journalctl"), "{text}");
    assert!(text.contains("errors are in /log/agent.log."), "{text}");
}

#[test]
fn a_missing_agent_names_an_endpoint_variable_set_in_this_shell() {
    let pipe = Endpoint::NamedPipe("sandbox-control".into());
    let text = agent_not_running(
        System::Windows,
        &pipe,
        Path::new("agent.log"),
        Some(("CHAVEIRO_PIPE_PREFIX", "sandbox")),
    );
    assert!(
        text.ends_with(
            "\nCHAVEIRO_PIPE_PREFIX is set in this shell (sandbox), so this looked for the \
             agent started with it. Unset it to reach an agent started without."
        ),
        "{text}"
    );
    assert_eq!(endpoint_variable(System::Windows), "CHAVEIRO_PIPE_PREFIX");
    assert_eq!(endpoint_variable(System::Linux), "CHAVEIRO_RUNTIME_DIR");
    assert_eq!(endpoint_variable(System::MacOs), "CHAVEIRO_RUNTIME_DIR");
}

#[test]
fn setup_gives_the_lines_to_paste_for_each_kind_of_endpoint() {
    let socket = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock"));
    let text = ssh_setup(Style::PLAIN, &socket, None);
    assert!(text.contains("        IdentityAgent /run/user/1000/chaveiro/agent.sock\n"), "{text}");
    assert!(
        text.contains("    export SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock\n"),
        "{text}"
    );
    // The Windows-only settings are not for a system whose git reaches a socket.
    assert!(!text.contains("core.sshCommand") && !text.contains("gpg.ssh.program"), "{text}");

    let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
    let text = ssh_setup(Style::PLAIN, &pipe, None);
    // Forward slashes: the OpenSSH configuration parser eats a backslash.
    assert!(text.contains("        IdentityAgent //./pipe/chaveiro-ana-agent\n"), "{text}");
    assert!(text.contains("    setx SSH_AUTH_SOCK \\\\.\\pipe\\chaveiro-ana-agent\n"), "{text}");
    assert!(text.contains("git config --global core.sshCommand"), "{text}");
}

#[test]
fn setup_says_ssh_add_reads_only_the_environment() {
    for agent in [
        Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock")),
        Endpoint::NamedPipe("chaveiro-ana-agent".into()),
    ] {
        let text = ssh_setup(Style::PLAIN, &agent, None);
        assert!(
            text.contains(
                "ssh-add and other programs that only read the environment ignore IdentityAgent. For them:\n"
            ),
            "(environment paragraph): expected it to name ssh-add and IdentityAgent | received:\n{text}"
        );
        assert!(
            text.ends_with(
                "Then, with SSH_AUTH_SOCK set, `ssh-add -l` lists the keys the agent serves.\n"
            ),
            "(last line): expected the check to need SSH_AUTH_SOCK | received:\n{text}"
        );
    }
    let pipe = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("p".into()), None);
    assert!(
        pipe.contains("setx only reaches terminals opened after it: open a new one.\n"),
        "(setx): expected the new-terminal note | received:\n{pipe}"
    );
}

#[test]
fn setup_gives_the_git_settings_to_sign_commits_with_the_agent() {
    for agent in [
        Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock")),
        Endpoint::NamedPipe("chaveiro-ana-agent".into()),
    ] {
        let text = ssh_setup(Style::PLAIN, &agent, None);
        for line in [
            // Regression: signatures made as printed did not verify.
            "    git config --global gpg.ssh.allowedSignersFile \"~/.ssh/allowed_signers\"\n",
            "    git config --global gpg.format ssh\n",
            "    git config --global user.signingkey \"key::ssh-ed25519 AAAA...\"\n",
        ] {
            assert!(text.contains(line), "expected {line:?} | received:\n{text}");
        }
        assert!(
            text.contains("with one line of `chaveiro ssh keys --public`"),
            "(signing key): expected where the key comes from | received:\n{text}"
        );
    }
}

#[test]
fn setup_notes_say_the_openssh_pipe_and_wsl_only_when_they_apply() {
    assert_eq!(ssh_setup_notes(Style::PLAIN, false, &[]), "");
    let text = ssh_setup_notes(Style::PLAIN, true, &["Ubuntu".into()]);
    for part in ["needs no IdentityAgent", "chaveiro wsl install"] {
        assert!(text.contains(part), "(notes): expected {part:?} | received: {text}");
    }
}

#[test]
fn wsl_steps_name_the_install_command_and_the_setting() {
    let text = wsl_steps(Style::PLAIN, &["Debian".into(), "Ubuntu".into()]);
    for part in ["(Debian, Ubuntu)", "chaveiro wsl install", "chaveiro.origins"] {
        assert!(text.contains(part), "(steps): expected {part:?} | received: {text}");
    }
}

#[test]
fn setup_names_the_openssh_it_found_quoted_as_git_needs_it() {
    let scratch = chaveiro_platform::scratch_directory::ScratchDirectory::created("render-ssh");
    let directory = scratch.path().join("Program Files");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("ssh.exe"), "").unwrap();
    std::fs::write(directory.join("ssh-keygen.exe"), "").unwrap();
    let openssh = OpenSsh::first_of(&[directory]).unwrap();

    let text = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("p".into()), Some(&openssh));

    let ssh = format!("core.sshCommand \"'{}'\"\n", openssh.ssh());
    let keygen = format!("gpg.ssh.program \"{}\"\n", openssh.keygen());
    assert!(text.contains(&ssh) && text.contains(&keygen), "received: {text}");
}

#[test]
fn setup_on_windows_covers_commit_signing_too() {
    // git signs with ssh-keygen, and the one it ships cannot reach a pipe either.
    let text = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("chaveiro-ana-agent".into()), None);
    assert!(
        text.contains(
            "    git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe\n"
        ),
        "expected the gpg.ssh.program setting | received:\n{text}"
    );
}

#[test]
fn what_the_agent_missing_says_in_each_language_keeps_the_commands() {
    let control = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/control.sock"));
    let log = Path::new("/home/ana/agent.log");
    assert_translated_around(
        "agent not running",
        &["/run/user/1000/chaveiro/control.sock", "/home/ana/agent.log", "chaveiro-agent --check"],
        || agent_not_running(System::Linux, &control, log, None),
    );
    let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
    assert_translated_around(
        "ssh setup",
        &["IdentityAgent //./pipe/chaveiro-ana-agent", "git config --global gpg.format ssh"],
        || ssh_setup(Style::PLAIN, &pipe, None),
    );
    assert_translated_around("no keys", &["chaveiro ssh add"], || {
        no_keys_served(&NoKeys::NothingConfigured)
    });
    for (what, why) in [
        ("no keys, failed", NoKeys::Failed(2)),
        ("no keys, locked vault", NoKeys::VaultLocked(None)),
        ("no keys, logged out vault", NoKeys::VaultLoggedOut(None)),
        ("no keys, unavailable vault", NoKeys::VaultUnavailable(None)),
    ] {
        assert_translated_around(what, &["chaveiro"], || no_keys_served(&why));
    }
}
