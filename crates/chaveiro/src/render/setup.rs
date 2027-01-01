// SPDX-License-Identifier: GPL-3.0-or-later

//! Reaching the agent: `ssh setup`, the WSL steps and the advice when no agent answers.

use std::fmt::Write as _;
use std::path::Path;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_platform::paths::{Endpoint, System};

use super::{Style, Tone};
use crate::ssh_setup::{OpenSsh, shell_word};

/// The variable that moves the agent's endpoints on `system`: the pipe prefix on Windows,
/// the runtime directory elsewhere.
#[must_use]
pub const fn endpoint_variable(system: System) -> &'static str {
    match system {
        System::Windows => "CHAVEIRO_PIPE_PREFIX",
        System::Linux | System::MacOs => "CHAVEIRO_RUNTIME_DIR",
    }
}

/// What a command says when nothing listens on `control`: how to start the agent, where
/// it wrote why it stopped, and how to check its configuration without starting it.
/// `endpoint_override` is the name and value of [`endpoint_variable`] when this shell
/// sets it, which moves the endpoint this command looks at away from the default one.
#[must_use]
pub fn agent_not_running(
    system: System,
    control: &Endpoint,
    log_file: &Path,
    endpoint_override: Option<(&str, &str)>,
) -> String {
    let mut out =
        tr!("the agent is not running (nothing listens on {control}).\n", control = control);
    // The Linux sentences differ from the others in a clause, so each has its own message:
    // a translation can then order its words as the language wants.
    if system == System::Linux {
        out.push_str(tr!(
            "Start it with `chaveiro-agent`, or with `systemctl --user start chaveiro-agent` \
             once `chaveiro autostart enable` has installed its service.\n"
        ));
        out.push_str(&tr!(
            "If it stops at once, its errors are in {log_file} and in `journalctl --user -u \
             chaveiro-agent`. `chaveiro-agent --check` validates the configuration without \
             starting it.",
            log_file = log_file.display()
        ));
    } else {
        out.push_str(tr!("Start it with `chaveiro-agent`.\n"));
        out.push_str(&tr!(
            "If it stops at once, its errors are in {log_file}. `chaveiro-agent --check` \
             validates the configuration without starting it.",
            log_file = log_file.display()
        ));
    }
    if let Some((name, value)) = endpoint_override {
        out.push_str(&tr!(
            "\n{name} is set in this shell ({value}), so this looked for the agent started with \
             it. Unset it to reach an agent started without.",
            name = name,
            value = value
        ));
    }
    out
}

/// How to let WSL use a key: said by `ssh setup` and after a refusal in `status`.
pub(super) fn allow_wsl_words() -> &'static str {
    tr!(
        "Allow it for each key with `origins = [\"local\", \"wsl\"]` under [keys.<name>] in the configuration and `chaveiro reload`, or with a `chaveiro.origins` field holding `local,wsl` on a vault item."
    )
}

/// What `chaveiro ssh setup`, printed or applied, ends with: that `[agent] openssh_pipe`
/// is on, and the steps for the registered WSL distributions.
#[must_use]
pub fn ssh_setup_notes(style: Style, openssh_pipe: bool, distributions: &[String]) -> String {
    let mut out = String::new();
    if openssh_pipe {
        out.push_str(&format!(
            "\n{}\n",
            tr!(
                "`[agent] openssh_pipe` is on: the agent also serves the pipe Windows OpenSSH reads by default, which needs no IdentityAgent (`chaveiro status` says when another program holds it)."
            )
        ));
    }
    if !distributions.is_empty() {
        out.push_str(&wsl_steps(style, distributions));
    }
    out
}

/// What `chaveiro ssh setup` ends with where WSL distributions are registered.
#[must_use]
pub fn wsl_steps(style: Style, distributions: &[String]) -> String {
    format!(
        "\n{}\n\n    chaveiro wsl install [<distribution>]\n\n{}\n",
        style.paint(
            Tone::Strong,
            &tr!(
                "To sign from WSL ({names}), install the listener there:",
                names = without_disguises(&distributions.join(", "))
            )
        ),
        allow_wsl_words()
    )
}

/// `chaveiro ssh setup`: how to point `ssh` at `agent`.
#[must_use]
pub fn ssh_setup(style: Style, agent: &Endpoint, openssh: Option<&OpenSsh>) -> String {
    let identity_agent = agent.identity_agent();
    // Quoted where the path has a space, as `ssh_config` wants it.
    let identity_agent = if identity_agent.contains(char::is_whitespace) {
        format!("\"{identity_agent}\"")
    } else {
        identity_agent
    };
    let mut out = format!(
        "{}\n\n    Host *\n        IdentityAgent {identity_agent}\n\n",
        style.paint(Tone::Strong, tr!("Add to ~/.ssh/config, above any other Host block:")),
    );
    // `ssh-add` and every program built on its library read SSH_AUTH_SOCK alone: for
    // them IdentityAgent does not exist, and `ssh-add -l` lists another agent's keys.
    let environment = style.paint(
        Tone::Strong,
        tr!(
            "ssh-add and other programs that only read the environment ignore IdentityAgent. For them:"
        ),
    );
    match agent {
        Endpoint::UnixSocket(path) => {
            let socket = shell_word(&path.display().to_string());
            let _ = write!(out, "{environment}\n\n    export SSH_AUTH_SOCK={socket}\n");
        }
        Endpoint::NamedPipe(name) => {
            // With no OpenSSH found, the one Windows installs as a feature.
            let system32 = "C:/Windows/System32/OpenSSH";
            let ssh = openssh.map_or_else(|| format!("{system32}/ssh.exe"), OpenSsh::ssh);
            let keygen =
                openssh.map_or_else(|| format!("{system32}/ssh-keygen.exe"), OpenSsh::keygen);
            // Double quotes for the terminal; inside them, for `core.sshCommand`, the
            // single quotes git's shell reads.
            let command = shell_word(&ssh);
            let ssh = if command == ssh { ssh } else { format!("\"{command}\"") };
            let keygen =
                if shell_word(&keygen) == keygen { keygen } else { format!("\"{keygen}\"") };
            let _ = write!(
                out,
                "{environment}\n\n    setx SSH_AUTH_SOCK \\\\.\\pipe\\{name}\n\n{}\n\n{}\n\n    git config --global core.sshCommand {ssh}\n    git config --global gpg.ssh.program {keygen}\n",
                tr!("setx only reaches terminals opened after it: open a new one."),
                // Two settings: git signs commits with ssh-keygen, which the first one
                // does not cover.
                style.paint(
                    Tone::Strong,
                    tr!(
                        "Git for Windows ships its own ssh and ssh-keygen, which cannot open a pipe. Make git use the Windows ones:"
                    )
                ),
            );
        }
    }
    // `user.signingkey` takes the public key itself, which `ssh-keygen -Y sign` hands to
    // the agent. The key is the user's to pick, so the command that lists them is named
    // instead of one filled in: this command needs no agent to run.
    let _ = write!(
        out,
        "\n{}\n\n    git config --global gpg.format ssh\n    git config --global user.signingkey \"key::ssh-ed25519 AAAA...\"\n\n{}\n",
        style.paint(Tone::Strong, tr!("To sign git commits with a key the agent serves:")),
        tr!(
            "with one line of `chaveiro ssh keys --public` instead of the example. `git commit -S` then signs with the agent."
        ),
    );
    // Without this file `git log --show-signature` reports every signature as none.
    let _ = write!(
        out,
        "\n{}\n\n    git config --global gpg.ssh.allowedSignersFile \"~/.ssh/allowed_signers\"\n",
        tr!(
            "To verify signed commits, list each signer in a file, one line of `<email> <public key>` each, and name it:"
        ),
    );
    out.push('\n');
    out.push_str(tr!(
        "Then, with SSH_AUTH_SOCK set, `ssh-add -l` lists the keys the agent serves.\n"
    ));
    out
}

#[cfg(test)]
mod tests;
