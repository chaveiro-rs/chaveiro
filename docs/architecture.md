# Architecture

For someone about to change the code. [Security](security.md) describes the protections and
their limits; this page says where things are.

## Processes

| Program | Runs | Does |
| --- | --- | --- |
| `chaveiro-agent` | For the whole login session, once per user | Holds the keys and the vault, judges every request and writes the audit log. |
| `chaveiro-prompt` | For one question; the agent starts it | Draws the approval dialog and takes the typed password. |
| `chaveiro-gui` | While you use it; the agent starts it, or you do | Draws the password manager window. |
| `chaveiro` | For one command | Talks to the agent, edits the setup, checks for updates. |
| `chaveiro-browser-host` | While the browser extension has a port open; the browser starts it | Passes six kinds of request from the extension to the agent. |
| `chaveiro-wsl` | As a listener inside WSL, and as a relay on Windows that the listener starts | Carries `ssh` requests from WSL to the agent on Windows. |

The decisions are the agent's. The dialog, the window, the command and the browser host show
or carry what it says.

## Channels

| Between | Over | Format |
| --- | --- | --- |
| `ssh`, `git`, `ssh-keygen` and the agent | A Unix socket, or a named pipe on Windows | The ssh-agent protocol (`chaveiro-ssh-parse`) |
| The command, the window, the browser host and the agent | A second socket or pipe, the control channel | One JSON object per line (`chaveiro-proto`) |
| The agent and the dialog | The standard input and output of the dialog | One JSON object per line (`chaveiro-prompt-proto`) |
| The browser and `chaveiro-browser-host` | The standard input and output of the host | Native messaging: a length, then JSON |
| The WSL listener and its relay | The standard input and output of the relay | Frames that carry several connections (`chaveiro-wsl`) |
| The WSL relay and the agent | A third pipe, `...-wsl` | A JSON message naming the client, then the ssh-agent protocol |

The sockets are in a directory only the user can enter, and the pipes admit only the user's
account. [Locations](configuration.md#locations) has their names. The agent asks the kernel
which process is at the other end (`chaveiro-peercred`).

## Who holds secrets

- **The agent** holds the unlocked keys and the vault key, encrypted in memory between uses.
- **The dialog** holds what is typed until it has answered.
- **The window** holds the fields it reveals or copies, and what is typed in its forms.
- **The command** holds what is typed in the terminal, the fields `vault get` prints or `run`
  hands to a program, and the key file `ssh import` decrypts.
- **The browser host** holds a password for the one answer that carries it.
- **`chaveiro-wsl`** holds none. Requests and signatures pass through it.

## Who reaches the network

- **The agent** talks to the vault server (`chaveiro-vault`). During a single sign-on it also
  listens on a loopback port for the browser to come back to.
- **The command** downloads the update manifest and releases. `chaveiro-update` has that code
  behind its `network` feature, which only the command turns on. For the daily check the
  agent starts `chaveiro update check` and verifies what it left on disk.

No other program opens a network connection.

## Which crates read untrusted input

A change to one of these parsers needs a test with malformed input.

| Crate | Reads |
| --- | --- |
| `chaveiro-ssh-parse` | ssh-agent requests, from any program that reaches the socket |
| `chaveiro-ssh` | Key files, certificates, `known_hosts`, the answers of security keys |
| `chaveiro-proto`, `chaveiro-prompt-proto` | Lines of the control channel and of the dialog |
| `chaveiro-browser-host` | Messages of the browser extension |
| `chaveiro-wsl` | The frames between the listener and the relay |
| `chaveiro-vault` | Answers of the vault server |
| `chaveiro-kdbx` | KeePass databases and key files. `crates/chaveiro-kdbx/fuzz` has fuzz targets. |
| `chaveiro-agent` | CSV and Bitwarden exports to import, and the browser's request after a single sign-on |
| `chaveiro-totp` | One-time code secrets and `otpauth:` addresses |
| `chaveiro-update` | The update manifest and release archives |
| `chaveiro-core` | The configuration file, and the message that names a WSL client |
| `chaveiro-platform` | Answers of the TPM |
| `chaveiro-session` | D-Bus messages |

`unsafe` is denied in the whole workspace. Only modules that call the operating system allow
it again, each with the reason at every block.

## Licences

The programs and the crates written for them are GPL-3.0-or-later. Six crates are useful
outside chaveiro and are MIT OR Apache-2.0, so that programs under other licences can use
them: the permissive ones in the table below, except `chaveiro-test-alloc`.
`chaveiro-prompt-proto` is among them so that anyone can write
[another dialog](approval-dialog.md). `chaveiro-test-alloc` is permissive because the tests
of `chaveiro-prompt-proto` use it.

A permissive crate must not depend on a GPL one. `cargo deny check` refuses a GPL licence in
any crate that `deny.toml` does not name.

The dialog and the window link [Slint](https://slint.dev) under its GPL-3.0-only option, so
those two programs are distributed as GPL-3.0-only.

## Crates

| Crate | Licence | What it holds |
| --- | --- | --- |
| `chaveiro` | GPL | The command. |
| `chaveiro-agent` | GPL | The agent: connections, starting the dialog and the window, the audit log, the control channel, the vaults. |
| `chaveiro-autotype` | GPL | Typing a login into another program's window. |
| `chaveiro-browser-host` | GPL | The program a browser starts for the extension. |
| `chaveiro-clipboard` | GPL | Copying a secret with the hints that keep it out of clipboard history, and clearing it. |
| `chaveiro-core` | GPL | Policy, configuration, audit records. No I/O. |
| `chaveiro-gui` | GPL | The password manager window. |
| `chaveiro-i18n` | GPL | Choosing the language and looking up text. Its tests keep `locales/` current. |
| `chaveiro-kdbx` | GPL | Reading and editing KeePass databases. No I/O. |
| `chaveiro-passgen` | MIT OR Apache-2.0 | The password generator. |
| `chaveiro-peercred` | MIT OR Apache-2.0 | Which process is at the other end of a socket or pipe. |
| `chaveiro-platform` | GPL | Paths, sockets and pipes, pinned memory, process hardening, credential stores, TPM and Secure Enclave. |
| `chaveiro-prompt` | GPL | The approval dialog. |
| `chaveiro-prompt-proto` | MIT OR Apache-2.0 | The contract between the agent and the dialog. |
| `chaveiro-proto` | GPL | The control channel. |
| `chaveiro-session` | MIT OR Apache-2.0 | Screen lock, sleep and logout events. |
| `chaveiro-ssh` | GPL | Keys, signing, where a request came from, `known_hosts`. |
| `chaveiro-ssh-parse` | MIT OR Apache-2.0 | The ssh-agent wire format. |
| `chaveiro-test-alloc` | MIT OR Apache-2.0 | Tests only: an allocator that finds secrets left in freed memory. |
| `chaveiro-totp` | MIT OR Apache-2.0 | One-time codes. |
| `chaveiro-update` | GPL | Finding, verifying and installing a newer release. |
| `chaveiro-vault` | GPL | The client of the vault server: API, cryptography, items, account state. |
| `chaveiro-wsl` | GPL | The WSL listener and relay. |

The browser extension is in [`extension/`](../extension/README.md), in JavaScript. `ui/` and
`shared/` hold the theme, icons and source files that more than one program includes, and
`packaging/` what builds the installers.
