# WSL

`ssh`, `git` and `ssh-keygen` inside WSL 2 can use the agent running on Windows, with the
same dialog and audit log. Nothing inside WSL holds a key.

## What runs where

| Where | Program | Does |
| --- | --- | --- |
| Windows | `chaveiro-agent.exe` | Holds the keys. Besides its own pipe, it listens on `\\.\pipe\chaveiro-<user>-wsl` for requests from WSL. |
| Windows | `chaveiro-wsl.exe` | The relay. It carries requests from the listener to that pipe. |
| WSL | `chaveiro-wsl` | The listener. It owns a socket for `ssh` and starts the relay. |

The relay and the listener are the same program, built for Windows and for Linux. The
listener starts one relay through WSL interop and keeps it for every connection, since
starting a Windows program from WSL takes tens of milliseconds. It starts the relay as soon
as it starts, so the first `ssh` does not wait, and starts a new one if that relay ends.

The agent sees the relay on its pipe, not the program that asked. The listener reads the
real client from its socket (process, executable, parents) and sends that ahead of the
first request, with the name of the distribution and the client's current directory, which
the dialog shows on a signature as a hint (the listener reads it for every client, since
the hello comes before it knows what will be asked). The dialog then reads `From: WSL ·
Ubuntu` and names the program, and the audit log records the origin as `wsl:Ubuntu`.

## Set it up

On Windows, [install](install.md) chaveiro and run, in a terminal of your own account:

```powershell
chaveiro wsl install                  # the default distribution
chaveiro wsl install Ubuntu-24.04     # or one that `wsl --list` names
```

The MSI and the zip hold the listener for Linux, `chaveiro-wsl-linux`, beside the programs.
The command copies it to `~/.local/bin/chaveiro-wsl` in the home directory of the
distribution's default user and runs `chaveiro-wsl install` there, with the relay of this
install. That program is linked statically, so it runs on any distribution of the same
processor, Alpine included, as long as systemd runs in it. Do not start a Linux
`chaveiro-agent` in the same distribution as well: both would listen on the same socket.

After an update of chaveiro, run it again in each distribution. `chaveiro status` says when a
listener is older than the agent.

Allow WSL for each key that should sign there. It is not in the default `origins`:

```toml
[keys.git]
path = "~/.ssh/id_ed25519_git"
origins = ["local", "wsl"]
```

A key of a vault carries its own policy: give its item a text field named
`chaveiro.origins` with the value `local,wsl`
([Vault keys](configuration.md#vault-keys)). A `[keys.<name>]` entry cannot add `wsl` to it.

On a machine with a registered distribution, `chaveiro ssh setup` ends with these two steps,
and `chaveiro status` names the keys that refused a request from WSL in the last day and do
not allow it yet. The list of distributions comes from the registry, so neither command
starts WSL.

The install writes the systemd user service `chaveiro-wsl.service`, starts it now and with the
distribution from then on, and prints the lines to point `ssh` at its socket:

```
Host *
    IdentityAgent /run/user/1000/chaveiro/agent.sock
```

in `~/.ssh/config`, or for every program of the shell, in `~/.bashrc`:

```sh
export SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock
```

`ssh-add` reads only `SSH_AUTH_SOCK` and ignores `IdentityAgent`, so `ssh-add -l` lists the
agent's keys only in a shell that has the variable. With just the `~/.ssh/config` block,
`ssh` works and a bare `ssh-add -l` fails to connect; check with the variable in front:

```sh
SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock ssh-add -l
```

Signing commits with `git commit -S` needs the `export` in `~/.bashrc` for the same reason:
git runs `ssh-keygen`, which reads `SSH_AUTH_SOCK` alone. Set `gpg.format ssh` and
`user.signingkey` as `chaveiro ssh setup` prints them, with a line of `ssh-add -L` (with the
variable set) or of `chaveiro ssh keys --public` on the Windows side.

`install` needs systemd in the distribution (`[boot] systemd=true` in `/etc/wsl.conf`) and
WSL 2.5.7 or later (`wsl.exe --version`), the first release that lets a systemd unit start a
Windows program. It refuses, saying what to change, outside WSL or with interop turned off.

It finds the relay in `--relay <path>`, then `CHAVEIRO_WSL_RELAY`, then on `PATH`: WSL
appends the Windows `PATH`, so a `chaveiro-wsl.exe` in a directory listed there is found
without naming it. The service gets the absolute path it found. The listener takes the
socket the Linux agent would use, `$XDG_RUNTIME_DIR/chaveiro/agent.sock`; `--socket <path>`
picks another. `--pipe-prefix <name>` reaches an agent started with `CHAVEIRO_PIPE_PREFIX`:
Windows variables do not cross into WSL, so the listener passes it to the relay.

Run `install` again to change any of these, or after moving either program: it replaces
the service and restarts the listener.

```sh
chaveiro-wsl status      # the service, what it runs, and whether the agent answers
chaveiro-wsl uninstall   # stops the listener and removes the service
journalctl --user -u chaveiro-wsl     # what the listener and the relay report
```

From Windows, `chaveiro wsl status [<distribution>]` and `chaveiro wsl uninstall
[<distribution>]` run the first two in the distribution, with their exit status. The
uninstall also deletes the copy in `~/.local/bin`; a listener from a Linux package stays for
the package manager to remove.

## Install the listener inside WSL instead

The Linux files of the release hold the same program
([checking them](install.md#download-and-verify)). On Debian, Ubuntu and Fedora the package
puts it in `/usr/bin`; from the archive, take the one program:

```sh
sudo apt install ./chaveiro-<version>-x86_64-unknown-linux-gnu.deb    # dnf and the .rpm on Fedora

tar -xzf chaveiro-<version>-x86_64-unknown-linux-gnu.tar.gz
install -D -m 0755 chaveiro-<version>-x86_64-unknown-linux-gnu/chaveiro-wsl ~/.local/bin/chaveiro-wsl
```

Then run `chaveiro-wsl install`. It needs the relay, which it finds as described above.

To build from source, run `cargo build --release -p chaveiro-agent -p chaveiro-wsl` on Windows
and `cargo build --release -p chaveiro-wsl` inside WSL, and put the two results in the same
places.

## The rest of chaveiro from WSL

The listener carries signatures only. For everything else, run the Windows command: WSL
starts it like any Windows program, by its name with `.exe` when its directory is on the
Windows `PATH`, and it talks to the Windows agent.

```sh
chaveiro.exe status
git config --global user.signingkey "key::$(chaveiro.exe ssh keys --public | head -n 1)"
GH_TOKEN=$(chaveiro.exe vault get GitHub token) gh pr list
```

What it prints ends its lines with LF alone, so it can be used in a pipe or in `$(...)`. To the
agent this is a program on Windows: the dialog and the audit log name `chaveiro.exe` and not
the shell in WSL, and the `wsl` origin has no part in it.

## What install writes

`~/.config/systemd/user/chaveiro-wsl.service` (`$XDG_CONFIG_HOME` when set), with the
paths it found:

```ini
[Unit]
Description=chaveiro WSL relay
Documentation=https://github.com/chaveiro-rs/chaveiro
StartLimitIntervalSec=120
StartLimitBurst=12

[Service]
ExecStart="/home/you/.local/bin/chaveiro-wsl" "--relay" "/mnt/c/Users/you/chaveiro/chaveiro-wsl.exe" "--socket" "/run/user/1000/chaveiro/agent.sock"
Environment="WSL_DISTRO_NAME=Ubuntu"
Restart=on-failure
RestartSec=5
# 2: the command line was not understood. 3: something already listens on the socket.
RestartPreventExitStatus=2 3

[Install]
WantedBy=default.target
```

then runs `systemctl --user daemon-reload`, `enable` and `restart`. Every word of
`ExecStart=` is quoted, with `%` and `$` doubled where systemd would expand them.

A listener that fails is started again 5 seconds later. At boot that covers the moment
before WSL lets programs inside it start Windows programs, which it does only once systemd
runs. After 12 starts in 2 minutes, about a minute of failures, systemd gives up and the
service stays failed until `chaveiro-wsl install` or `systemctl --user restart
chaveiro-wsl`. Statuses 2 and 3 are not retried: a restart would fail the same way.

The user manager does not get WSL's variables, so `install` copies `WSL_DISTRO_NAME` into
the unit for the dialog. Without it, `install` warns, the dialog says `WSL` without a name
and the audit log records `wsl`.

You can write the same unit by hand, or run the listener in a terminal with the same
options: `chaveiro-wsl --relay /mnt/c/Users/you/chaveiro/chaveiro-wsl.exe`. A listener
started from a shell, rather than by systemd, works only while that terminal's `wsl.exe`
session stays open: when it ends, the relay exits and every relay the listener starts after
that exits at once.

## Versions

The agent and the Linux `chaveiro-wsl` are installed apart: an update replaces the agent, and
the listener in each distribution is replaced by the next `chaveiro wsl install` or by that
distribution's package. While an update rolls out, one of them is older. They tolerate one release of difference and refuse
two.

A *release* is the `major.minor` of a version; the patch never counts. Two versions are:

| Versions | Result |
| --- | --- |
| Equal (`0.4.2` and `0.4.2`) | The same. |
| Same `major.minor`, other patch (`0.4.0` and `0.4.7`) | Work together. |
| Same major, minors one apart (`0.3.5` and `0.4.0`), either one older | Work together. |
| Same major, minors two or more apart (`0.3.0` and `0.5.0`) | Refused. |
| Another major (`0.9.0` and `1.0.0`) | Refused. |

Before 1.0 the rule is the same: `0.3` and `0.4` are adjacent, `0.3` and `0.5` are not. A 0.x
release may change anything, so nothing looser is allowed. Across a major the minor starts
over, so there is no telling which releases are adjacent, and nothing is tolerated. A
pre-release or build suffix (`0.4.0-beta.1`) does not count for the distance, but it does for
being the same: `0.4.2-beta.1` against `0.4.2` works, and `chaveiro status` shows that they
differ.

Every hello carries the version of the listener that wrote it (`listener_version`). The agent
holds it against its own. A listener two releases apart gets no service: the agent answers the
first request of each connection with the reason, naming both versions, and closes it. The
relay passes the reason to the listener, which logs it (`journalctl --user -u chaveiro-wsl`),
and `ssh` sees a failed connection:

```
(wsl listener version): expected the agent's release 0.6.0 or one next to it | received: chaveiro-wsl 0.4.1; update chaveiro-wsl inside WSL
```

The reason says which side is the older one to update. The agent also writes it to its own log,
once a minute for each distribution and version, and at most 20 lines a minute in all, so a
client that retries or makes up names cannot fill the log.

A listener from before this check sends no version. The agent serves it, since refusing it
would break every distribution on the day the agent updates, and marks it unknown. The same
holds for an agent from before the check: it ignores the field, so nothing is refused on
that side. The refusal works only when both programs are from a release that has it.

`chaveiro status` shows a `listener` row for each distribution whose listener differs from
the agent, whether it still works, refused, or reports no version. `chaveiro status --json`
lists every listener the agent saw since it started in `wsl_listeners`, with its
`distribution`, `version` and `compatibility` (`same`, `compatible`, `refused` or `unknown`).
Only a listener that connected shows up, and a restart of the agent clears the list.

The list shows what clients claim, not verified identities: the hello is written by whoever
opens the pipe, so a program of yours can name any distribution, and a claim can replace the
entry of the real one. The list keeps at most 16 names and drops the one seen longest ago, and
a refusal is logged whether or not its entry was kept. It never changes whom the agent serves:
that is decided by the version rule alone, and the checks on who may sign are the same as
for any WSL client.
A version that is not `major.minor.patch` is served and shown as unreadable.

## When something is off

- The agent on Windows is not running: `ssh` says the agent refused or failed, and the
  listener logs why, once, until a request gets through again. Once the agent is back, the
  next request works; nothing inside WSL needs a restart.
- The relay ends, at a Windows logoff for instance: the connections it carried fail, and
  the next one starts a new relay.
- `chaveiro-wsl` exits with status 3 when something already listens on its socket: another
  listener, or a Linux `chaveiro-agent` in the same distribution. Give one of them another
  socket.
- It exits with status 4 when the relay cannot be found or run, after it was moved or
  deleted for instance. The service retries it as above; run `install` again once the relay
  is back where the service expects it, or with its new place.

`chaveiro-wsl status` prints what it found and says it in its exit status too, for scripts:

| Status | Meaning |
| --- | --- |
| 0 | The service runs and the agent answers through the socket. |
| 1 | The status could not be read: no user manager, or a unit file it cannot read. |
| 3 | The service is not installed. |
| 4 | The service is installed but does not run: stopped, or failed and out of restarts. |
| 5 | The service runs, but nothing answers through the socket: the relay cannot reach the agent on Windows, or the socket is not the one it listens on. |
- A request from WSL to a key whose `origins` do not list `wsl` is refused without a
  dialog, and the audit log says `origin-not-allowed`.

Other relays that reach the agent's WSL pipe, such as `npiperelay` behind `socat`, keep
working. They send no hello, so the dialog cannot name the program that asked.

What the `wsl` origin is worth is in [Security](security.md#wsl).
