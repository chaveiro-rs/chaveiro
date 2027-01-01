# chaveiro

An SSH agent that asks before it signs, and a desktop client for servers that speak the
Bitwarden client API. Written in Rust for Linux and Windows, with experimental builds for
macOS.

> chaveiro is an independent project. It is not affiliated with, endorsed by, or sponsored
> by Bitwarden, Inc. "Bitwarden" is a trademark of Bitwarden, Inc.

**Status:** early development. The SSH agent works end to end with key files, the SSH keys
of a server vault and those of a KeePass database; the password manager window reads both
kinds of vault and edits their logins, notes, cards and identities, and the name, notes,
folder and policy of the SSH keys in a KeePass database. Do not trust it with keys you
cannot replace, or with the only copy of a database.

## Why

A stock `ssh-agent` signs for any process that can reach its socket. A script, a build
dependency or a coding agent running as you can log in to your servers and sign commits
without you noticing. chaveiro puts a policy in front of every signature:

- each key has its own rule: how long it stays unlocked, what every use requires (nothing,
  one click, or the passphrase), and where requests may come from (this machine, or a named
  host through agent forwarding);
- the approval dialog names the program that asked, the host it is logging in to, and
  whether it is a login or a signature over a file;
- every decision is written to an audit log you can read with `chaveiro log`.

![The approval dialog asking whether ssh-keygen, started by git inside WSL, may sign a Git commit](docs/images/approval-dialog.png)

## Try it

Download the archive for your system from the
[releases](https://github.com/chaveiro-rs/chaveiro/releases) and put the programs on
your `PATH` ([Installing](docs/install.md)), install the `.deb` or `.rpm` on Linux, or
build them as in [Development](#development).

Add a key file. This creates `config.toml` and its folder, and works before the agent
runs:

```sh
chaveiro ssh add ~/.ssh/id_ed25519
```

The entry it writes can be edited by hand, for example to keep the key unlocked for a
working day and serve it on this machine only:

```toml
[keys.id_ed25519]
path = "~/.ssh/id_ed25519"
gate = "confirm"                  # one click per use
retain = "8h"                     # passphrase once per working day
origins = ["local"]
```

The file is `~/.config/chaveiro/config.toml` on Linux,
`~/Library/Application Support/chaveiro/config.toml` on macOS and
`%APPDATA%\chaveiro\config.toml` on Windows ([Configuration](docs/configuration.md)).
Start the agent and point `ssh` at it:

```sh
chaveiro-agent &
chaveiro ssh setup --apply  # shows the ssh and git settings, asks, writes them
export SSH_AUTH_SOCK=...    # the line it printed; on Windows open a new terminal instead
ssh-add -l                  # the keys the agent serves
chaveiro autostart enable   # start it at every login
```

`ssh` follows `IdentityAgent` from `~/.ssh/config`, but `ssh-add` reads only
`SSH_AUTH_SOCK` and ignores it: without the variable, `ssh-add -l` asks another agent
(on Windows, the OpenSSH service's) and does not list chaveiro's keys. `setx` changes the
environment of terminals opened afterwards, not the one you ran it in.

The next `ssh` opens the dialog. To sign commits, `chaveiro ssh setup` prints the git
settings as well: `gpg.format ssh` and `user.signingkey` set to a line of
`chaveiro ssh keys --public`. With them, `git commit -S` opens the dialog.

If the agent exits at once or `chaveiro status` says it is not running, the reason is in
`agent.log` in the state directory, and in `journalctl --user -u chaveiro-agent` on Linux
([Where the agent logs](docs/command-line.md#where-the-agent-logs)).

To serve the SSH keys of a vault as well, name the server and log in once:

```toml
[vault]
server = "https://vault.example.com"
```

```sh
chaveiro vault login you@example.com   # the password goes in the dialog
```

Or name a KeePass database (KDBX 4 or 3.1), which the agent reads and writes to
([configuration](docs/configuration.md#a-keepass-database)):

```toml
[vault]
kind = "keepass"
path = "~/work.kdbx"
```

Each key follows the policy its vault item carries, and asks for the master password when
the vault is locked. The other items are read one field at a time, after a click in the
dialog:

```sh
chaveiro vault list git
chaveiro vault get GitHub totp --copy
chaveiro run --env GH_TOKEN=GitHub/password -- gh pr list
```

`chaveiro git-credential` gives Git a token from the vault the same way, as its
[credential helper](docs/command-line.md#giving-git-a-token).

The window shows the same items, with search as you type, and the SSH keys beside them. It
also creates and edits items:

```sh
chaveiro-gui
```

![The window's SSH keys page: each key with its state, its policy and the origins it accepts](docs/images/window-ssh-keys.png)

![The window's vault page: the list of items and the fields of one, secrets hidden](docs/images/window-vault.png)

The pictures show the sample data in `crates/chaveiro-gui/fixtures` and
`crates/chaveiro-prompt/requests`. To run the window on that data, build it with the
`fixtures` feature:
`cargo run -p chaveiro-gui --features fixtures -- --fixture crates/chaveiro-gui/fixtures/vault`.

## Documentation

- [Installing](docs/install.md): the release archives, checking them, first run, start at
  login, removal.
- [Configuration](docs/configuration.md): keys, gates, retention, origins, the vault, file
  locations.
- [Command line](docs/command-line.md): `chaveiro-agent`, `chaveiro`, the audit log.
- [The approval dialog](docs/approval-dialog.md): what it shows, how it behaves, how to
  replace it.
- [The password manager window](docs/window.md): what it shows, its keys, what it does with
  the clipboard.
- [WSL](docs/wsl.md): using the Windows agent from `ssh` inside WSL 2, set up with
  `chaveiro wsl install`.
- [Security](docs/security.md): what chaveiro protects against at two levels, malware
  running as you and root or an administrator, how the agent protects itself on each
  system, and what is out of scope.
- [Signing the macOS release](docs/macos-signing.md): for the maintainer; the Developer ID,
  the notarization and the secrets they need.
- [Signing a release](docs/release-signing.md): for the maintainer; the signed update
  manifest, the update feed and the keys.
- [Publishing to Homebrew, the AUR and winget](docs/packaging.md): for the maintainer; the
  rendered cask, PKGBUILD and manifests, and how each is published.

## What works

| | Linux | Windows |
| --- | --- | --- |
| Agent for OpenSSH: login, `ssh -A`, `ssh-keygen -Y sign` | yes | yes |
| Ed25519, ECDSA P-256/384/521, RSA with SHA-2 | yes | yes |
| Approval dialog | yes | yes |
| No graphical session: passphrase and master password in the terminal, `chaveiro ssh unlock` | yes | yes |
| Lock on screen lock, suspend, logout | logind | yes |
| Start at login | systemd | yes |
| SSH keys of a vault: login, offline unlock, sync, idle lock | yes | yes |
| A KeePass database as the vault (KDBX 4 and 3.1, read and written): SSH keys of KeePassXC and KeeAgent entries, items, TOTP; add, edit, trash and restore logins, notes, cards and identities, create and import SSH keys | yes | yes |
| Import a Bitwarden JSON export or a CSV file, approved once | yes | yes |
| Export to a password-protected Bitwarden JSON file or a new KeePass database | yes | yes |
| SSH user certificates: next to a key file or in a vault field, checked for validity, renewed without a reload | yes | yes |
| Items of a vault on the command line: list, one field at a time | yes | yes |
| WSL relay: `ssh` inside WSL 2 through the Windows agent | n/a | yes |
| Browser extension for Chrome, Edge and Firefox (tested in Chromium and Firefox): fills the user name and password of a login. Not in the stores yet, [loaded from its source](extension/README.md) | yes | yes |
| Password manager window: vault items, new and edited items, SSH keys, clipboard clearing | X11, Wayland (the clipboard through XWayland) | yes |

**macOS** is experimental: it builds and passes the test suite in CI, and the release workflow
builds archives and a disk image for Apple silicon and Intel with the programs in an app bundle,
`Chaveiro.app`, signed ad hoc, or with a Developer ID and notarized once the maintainer has
added the account's secrets ([how](docs/macos-signing.md)).
What runs there today: the agent and its dialog, the command, and the window, with peer
identification pinned by the audit token (`LOCAL_PEERTOKEN`, `getpeereid`,
`proc_pidinfo`), the vault's API key and refresh token in the login Keychain (the data
protection keychain for a Developer ID build), `PT_DENY_ATTACH` and `mlock`, and
locking on sleep, on switching users and on a screen lock (the last through an
undocumented system notification), and start at login as a LaunchAgent in
`~/Library/LaunchAgents` (`SMAppService`, from a Developer ID build). The Developer ID path
is written and tested against fakes and a test certificate, and has not run on a Mac. It
has only run on CI runners so far, not on a Mac in daily use.

The vault client is tested against Vaultwarden. Logins use the master password, with an
authenticator code, an emailed code, a YubiKey one-time password or a security key (WebAuthn)
as the second step. Neither the YubiKey nor the security key step has been tried with a real
key.

On Windows, `ssh` is the one that ships with the system (OpenSSH for Windows). Git for
Windows brings its own, which cannot reach an agent on a named pipe; `chaveiro ssh setup`
prints the setting that makes git use the system one.

## Development

The toolchain is pinned in `rust-toolchain.toml`, rust-analyzer included. Tests run with
[cargo-nextest](https://nexte.st), licences and advisories with
[cargo-deny](https://embarkstudios.github.io/cargo-deny/), and the changelog comes from
[git-cliff](https://git-cliff.org). [`CHANGELOG.md`](CHANGELOG.md) is generated and not
edited by hand: the version bump regenerates it whole
([release steps](docs/release-signing.md)), and the pull request title must be a
Conventional Commits subject (`feat(scope): ...`), since the squash commit takes its
subject from it. On Linux the dialog needs the fontconfig headers (`libfontconfig1-dev` on
Debian and Ubuntu).

```sh
cargo build --release             # the programs, in target/release
cargo nextest run --workspace     # unit and integration tests
cargo test --workspace --doc      # doctests, which nextest does not run
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
git cliff --unreleased            # preview the next changelog section
```

The browser extension is in [`extension/`](extension/README.md), with its own tests.

Two suites need a server and skip without one: logins through the agent to a local
`sshd` ([how to run them](crates/chaveiro-agent/tests/sshd/README.md)) and the vault
against Vaultwarden ([how to run them](crates/chaveiro-vault/tests/vaultwarden/README.md)).
The Linux TPM key tests run against a software TPM and skip without one: install `swtpm`
and set `CHAVEIRO_TEST_SWTPM=1` (the sshd logins also need `CHAVEIRO_TEST_SSHD=1`).

Tests never touch the credentials of a real install. A test that starts a daemon builds
its paths with `Paths::sandboxed`, which names the credentials `chaveiro-test-<label>`
(Credential Manager targets `chaveiro-test-<label>/<name>`). In a debug build under
`cargo nextest` (which sets `NEXTEST_RUN_ID`, and the daemons the tests start inherit it),
or with `CHAVEIRO_TEST_RUN=1` for a plain `cargo test`, every credential store and Windows
Hello key refuses a name that does not start with `chaveiro-test-`. Release builds ignore
both variables, so the `test-release` job relies on `Paths::sandboxed` alone. The first
test namespace a process makes also deletes the entries a killed run left behind (Windows,
an hour old at least), so any `chaveiro-test-*` entry in Credential Manager is a test
leftover and safe to delete.

| Crate | What it holds |
| --- | --- |
| `chaveiro-agent` | The daemon: connections, prompter, audit log, control channel. |
| `chaveiro` | The command. |
| `chaveiro-prompt` | The approval dialog. |
| `chaveiro-gui` | The password manager window. |
| `chaveiro-browser-host` | What a browser starts for the extension: it carries its messages to the agent. |
| `chaveiro-wsl` | The WSL relay: a listener inside WSL and a relay to the Windows agent. |
| `chaveiro-core` | Policy, configuration, audit records. No I/O. |
| `chaveiro-i18n` | The language catalogs: choosing the language, looking up text, and the test that keeps `locales/` current. |
| `chaveiro-ssh` | The agent logic: keys, signing, origin classification, `known_hosts`. |
| `chaveiro-vault` | The vault client: API, cryptography, item model, account state. |
| `chaveiro-kdbx` | Reading and editing KeePass databases. No I/O. |
| `chaveiro-update` | Finding, verifying and installing a newer release. |
| `chaveiro-platform` | Paths, local IPC, memory pinning, process hardening, credentials. |
| `chaveiro-clipboard` | Copying a secret with the sensitive-content hints, and clearing it. |
| `chaveiro-autotype` | Typing a login into another program's window. |
| `chaveiro-proto` | The control channel between the daemon and its clients. |
| `chaveiro-test-alloc` | Tests only: the allocator of the tests that look for secrets left in freed memory. |
| `chaveiro-ssh-parse`, `chaveiro-peercred`, `chaveiro-session`, `chaveiro-prompt-proto`, `chaveiro-passgen`, `chaveiro-totp` | Reusable libraries: the ssh-agent wire format, the identity of a socket peer, session lock events, the prompter contract, the password generator, TOTP codes. |

The text the dialog, the window and the command line show comes from gettext catalogs in
`locales/`: one template (`<program>.pot`) and one `.po` file per language
(`pt-BR/LC_MESSAGES/<program>.po`) for each of `chaveiro-prompt`, `chaveiro-gui` and `chaveiro`.
English is the source text in the code (`tr!("…")` in Rust, `@tr("…")` in Slint) and the
fallback. A test (`cargo test -p chaveiro-i18n --test catalogs`, part of the normal test
run) fails when a template is out of date, a message is missing from a catalog, or a
translation drops a placeholder. After changing text, run it with
`CHAVEIRO_UPDATE_CATALOGS=1`: it rewrites the templates and adds the new messages, empty,
to each `.po` for you to translate. A new language is a `Language` variant in
`chaveiro-i18n`, with its plural rule, and a directory under `locales/`.

Commits follow [Conventional Commits](https://www.conventionalcommits.org). One that
fixes something users of a release were exposed to ends with a `Security:` footer saying
what; the changelog lists it under Security.

## License

Copyright (c) 2026 Julio Polycarpo and Chaveiro contributors. Each contributor keeps the
copyright in their contributions.

The application is licensed under [GPL-3.0-or-later](LICENSE). The reusable library crates
carry their own licence files and are licensed under MIT OR Apache-2.0.

The dialog and the window are built with [Slint](https://slint.dev) under its GPL-3.0-only
option, so the `chaveiro-prompt` and `chaveiro-gui` binaries as distributed are
GPL-3.0-only.
