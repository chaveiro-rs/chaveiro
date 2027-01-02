# Configuration

One TOML file, read at start and again on `chaveiro reload`.

| System | File |
| --- | --- |
| Linux | `~/.config/chaveiro/config.toml` |
| macOS | `~/Library/Application Support/chaveiro/config.toml` |
| Windows | `%APPDATA%\chaveiro\config.toml` |

`chaveiro-agent --config <file>` reads another file, which must exist: a path that names
nothing is an error, so a typo cannot start an agent with no keys. Without `--config`, a
missing file is an empty configuration: the agent runs and serves no key from files.

On a first run, [`chaveiro ssh add <file>`](command-line.md#chaveiro) creates both with an
entry for a key file. To write them yourself, make them and start from the
[example](#example) below:

```sh
# Linux
mkdir -p ~/.config/chaveiro
$EDITOR ~/.config/chaveiro/config.toml

# macOS
mkdir -p ~/Library/Application\ Support/chaveiro
$EDITOR ~/Library/Application\ Support/chaveiro/config.toml
```

```powershell
# Windows
New-Item -ItemType Directory -Force $env:APPDATA\chaveiro
notepad $env:APPDATA\chaveiro\config.toml
```

`chaveiro-agent --check` reads the file and the key files it names and prints what is
wrong, without starting the agent ([how](command-line.md#checking-the-configuration)). Run
it after every edit you are unsure of; `chaveiro reload` does the same on a running agent.

A file with a problem is refused whole, and every problem is reported with the place it was
found (`keys.infra.gate: expected none | confirm | passphrase ...`). At start the agent
exits; on reload it keeps running with the configuration it had. Unknown tables and fields
are problems too, so a typo never turns into a silent default.

A reload that loosens a key's policy or a setting such as `[vault].cli_gate` is asked
first, in one dialog that lists everything it loosens, with the passphrase or master
password a policy edit would take. Tightening, adding a key with the defaults or stricter,
and removing one load without a dialog. Changing a gate from `none` to `confirm` is
tightening even though the `burst` default turns on with it: a burst only skips an approval
that would otherwise be asked. A refused reload keeps the configuration in force
and leaves the file as you wrote it. A restart serves the stricter of the file and what you
last approved, which the agent keeps in `config-baseline.json` in its state directory
(Linux: `~/.local/state/chaveiro`), until the first unlock checks that record; then it
asks about what the file loosens, as a reload does. Do not edit or delete that file. See
[Reloading the configuration](security.md#reloading-the-configuration) and
[Restarting](security.md#restarting).

## `[update]`

How chaveiro looks for a newer release. The feed is a manifest signed by the maintainer
([How updates are verified](security.md#how-updates-are-verified)); nothing here makes the
programs install anything without your command.

| Field | Default | Meaning |
| --- | --- | --- |
| `check` | `true` | Whether chaveiro asks the feed at all. The agent runs `chaveiro update check` once a day, the first time ten minutes after it starts, and `chaveiro status` says when a newer release is waiting. `false` makes no request: the agent starts no check, `chaveiro update check` and `chaveiro update stage` print that checks are off, and `status` reports nothing. |
| `channel` | that of the installed version | A pre-release such as `0.2.0-beta.1` follows `"beta"` and any other version `"stable"`, so the default moves back to `"stable"` with the release that ends the series. `"stable"` offers stable releases only. `"beta"` offers the newest release of either channel, so a beta user is also offered the stable release that ends the series. |
| `install` | `"ask"` | When an update may be installed: `"ask"` only when you run the command; `"when-locked"` also when every key is locked and no vault is unlocked. Read by `chaveiro update apply`, from the running agent and not from the file: the agent reports the value you approved, so a program that edits `config.toml` cannot turn the question off. `"ask"` asks before installing (`--yes` answers for you); `"when-locked"` does not ask and refuses while a key or vault is unlocked or the agent does not answer. With no agent running, or one too old to report it, `apply` asks, as with `"ask"`. Nothing installs on its own: the agent never runs `apply`. |

The `chaveiro` command reads the file each time it runs; the agent follows a change
after `chaveiro reload`. Turning `check` on, moving `channel` to `"beta"` and moving
`install` to `"when-locked"` [ask you first](security.md#restarting), as the settings of
the agent and the vault do, so a program that can write the file cannot make the agent ask
the feed or offer pre-releases on its own. The agent starts the daily check with the
channel it has in effect (`chaveiro update check --channel`), not the one the file says
now. A value that is not one of those listed is an error that names the file, the key and
the allowed values.

## Example

```toml
[agent]
prompt_timeout = "90s"
burst = "30s"

[keys.infra]                      # asks once a day, then one click per use
path = "~/.ssh/id_ed25519_infra"
gate = "confirm"
retain = "8h"
relock_on = ["screen-lock", "suspend"]
origins = ["local", "forwarded:*.example.com"]

[keys.git]                        # passphrase once, then free until logout
path = "~/.ssh/id_ed25519_git"
gate = "none"

[keys.legacy]                     # passphrase on every use
path = "~/.ssh/id_rsa_legacy"
gate = "passphrase"
```

Keys are offered to `ssh` in the order they appear in the file. Servers count every key
offered against their attempt limit, so put the ones you use most first.

## `[agent]`

| Field | Default | Meaning |
| --- | --- | --- |
| `prompt_timeout` | `90s` | How long a dialog, or a question in the terminal, waits before it denies. Between `5s` and `110s`: `sshd` gives a login 120 s. A Windows Hello prompt holds it, for two minutes more at most, and for an SSH login only until 110 s in all, so the login still ends within those 120 s. |
| `burst` | `30s` | How long "allow this process" lasts, in the dialog of a key and of a [vault field](command-line.md#items). At most `5m`. |
| `prompter` | the bundled `chaveiro-prompt` | A program to run instead: an absolute path, or one starting with `~/`. It has to speak the [prompter contract](../crates/chaveiro-prompt-proto/README.md). Read at start only. Once the agent keeps a [record of what you approved](security.md#restarting), a program is used only after an unlock has checked that the record names it; until then the bundled dialog asks. That check needs a vault or a key file with a passphrase: without either, a program is used on the first run only, and the bundled dialog asks from the next start on. A reload that names a program you did not approve asks first. |
| `language` | the system's | The language of the approval dialog, the window and the command line: `en` or `pt-BR`. Applies to the next dialog or window the agent starts; see [Language](#language). |
| `allow_screen_capture` | `false` | Whether screenshots, screen recording and screen sharing may show the approval dialog and the window. Off, Windows and macOS leave both out of every capture: Windows 10 version 2004 and later show what is behind them, older versions show black, and macOS shows nothing. Linux has no way to ask for this and captures them either way. Turn it on to share your screen while you use them, or to report a bug with a screenshot. Turning it on [asks you first](security.md#restarting). Applies to the next dialog or window the agent starts. |
| `openssh_pipe` | `false` | Windows only: also serve `\\.\pipe\openssh-ssh-agent`, the pipe of OpenSSH's agent, for programs that read neither `SSH_AUTH_SOCK` nor `IdentityAgent`. Same access list, same policies, same audit log. If another agent holds the name (the Windows `ssh-agent` service, a password manager), chaveiro keeps serving its own pipe, and `chaveiro status` names the program as a problem: stop that agent, then run `chaveiro reload`. With `CHAVEIRO_PIPE_PREFIX` set the name is `<prefix>-openssh-ssh-agent`, so a second instance never takes the real one. Applied by a reload. Accepted on other systems, where it does nothing. [Why it asks no approval](security.md#the-agent-process). |

### Language

The dialog, the window and the command line come in English and Brazilian Portuguese. Without `language`, each program follows the system: `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and `LANG` on Linux, and the user's display language on Windows and macOS. A system language without a translation gets English, and so does any text a translation lacks. `pt` and `pt_PT` also give Brazilian Portuguese until there is a catalog of its own.

`language` takes the same names (`pt-BR`, `pt_BR` and `en` all work) and wins over the system. The agent passes its choice to the dialog and the window it starts in the `CHAVEIRO_LANGUAGE` environment variable, so they speak the language the agent chose even when their own environment has no `LANG`, as under a systemd user service or the WSL bridge. A window that is already open keeps its language until it is closed. The `chaveiro` command cannot ask the agent, which may not run, so it reads `[agent] language` from the configuration file at the default location before it parses its arguments: `--help`, `--version` and usage errors come out in that language. Without it the command follows `CHAVEIRO_LANGUAGE` when it is set, then the system. A file that is missing, unreadable or invalid, or a `language` it does not know, is ignored without a message, and a problem elsewhere in the file does not hide `language`. An agent started with `--config` on another file has its own `language`, which the command does not read.

What stays in English whatever the language: `--json` output, the audit log, the protocol, and the diagnostic messages of the form `(context): expected … | received: …`. Scripts and bug reports do not depend on the reader's language.

## `[window]`

How the agent runs its [window](window.md#the-tray).

| Field | Default | Meaning |
| --- | --- | --- |
| `tray` | `true` | The window the agent starts gets a tray icon, and closing the window hides it there. Without a tray on the desktop, closing it closes it either way. Applies to the next window the agent starts. |
| `start_in_tray` | `false` | The agent starts its window when it starts, hidden in the tray, so `chaveiro gui` shows it at once. It costs a process from login on: on Windows about 17 MB of working set, 3 MB of it private, until the window first shows, and no CPU while hidden. Needs `tray`. Read at start only. |
| `shortcut` | off | A system-wide [shortcut](window.md#a-shortcut-from-any-program) that opens the window on its search, such as `"Ctrl+Alt+K"`: `Ctrl`, `Alt` or `Super`, optionally `Shift`, and one of `A`-`Z`, `0`-`9`, `F1`-`F12` or `Space`. It works while the window runs. |
| `auto_type` | `false` | After the shortcut, the window offers to [type a login](window.md#typing-into-the-program-in-front) into the program that was in front. Turning it on is asked about first. |

## `[keys.<name>]`

The name is yours: it is what the dialog, `chaveiro ssh keys` and the audit log show.

| Field | Default | Meaning |
| --- | --- | --- |
| `path` | required | An OpenSSH private key file: an absolute path, or one starting with `~/`, your home directory. |
| `gate` | `confirm` | What every signature requires: `none`, `confirm` (one click) or `passphrase` (typed again every time). |
| `retain` | by gate | How long the decrypted key stays in memory after the passphrase: `never`, a duration, or `session` (until the agent stops, which happens at logout). |
| `max_retain` | `retain` | The longest time the dialog may offer. The dialog lets you pick less, never more. |
| `relock_on` | `["screen-lock", "suspend", "logout"]` | Events that lock the key again: `screen-lock`, `suspend`, `logout`. Left out, the key locks on all three (on macOS, on `screen-lock` and `suspend`); `relock_on = []` keeps it unlocked through them, and a reload that turns an event off is asked first. On Windows, `screen-lock` also covers a Remote Desktop disconnect and switching to another user. On macOS, `screen-lock` also covers switching to another user or to the login window; a plain screen lock is seen through an undocumented system notification, so a macOS update could break it. There is no `logout` event on macOS. |
| `origins` | `["local"]` | Where requests may come from. See below. |
| `burst` | `true` for `confirm` | Whether the dialog offers "allow this process for 30 s". |
| `sign_session` | `off` | The longest [signing session](#signing-sessions) the dialog of a file signature offers: `off` or a duration up to `8h`. Only with `gate = "confirm"`: it has no effect with `none`, which asks nothing, and a duration is refused with `passphrase`. |
| `prompt` | `any` | Where the passphrase may be typed. `any`: the dialog, or the terminal of [`chaveiro ssh unlock`](command-line.md#unlocking-a-key-ahead) when no dialog can open. `gui-only`: the dialog only, and a request is refused when no graphical session can show it. |
| `allow_unencrypted` | `false` | Load a key file that has no passphrase. Logged as a warning; cannot be combined with `gate = "passphrase"`. |
| `certificate` | `<path>-cert.pub` | The SSH user certificate of the key: an absolute path, or one starting with `~/`. Without it the agent uses `<path>-cert.pub` beside the key file, if that exists. See [Certificates](#certificates). A vault key takes none here. |

The gate decides the default retention, and the three combinations are the profiles the
defaults are built around:

| Gate | Default `retain` | What you live with |
| --- | --- | --- |
| `confirm` | `8h` | Passphrase on the first use of the day, one click on the next ones. |
| `none` | `session` | Passphrase once, nothing after that until logout. Without a graphical session, the passphrase goes in with [`chaveiro ssh unlock`](command-line.md#unlocking-a-key-ahead). |
| `passphrase` | `never` (the only value accepted) | Passphrase on every use. The key exists decrypted only while it signs, and typing the passphrase is the approval. |

Durations are written `30s`, `15m`, `8h`, `90d`, or combined as `1h30m`.

### Security keys

An entry with `source = "security-key"` serves a FIDO security key made with
`ssh-keygen -t ed25519-sk` or `-t ecdsa-sk`, from its `id_*_sk` file. The file holds the
public key and the handle the device derives its key from, not the key: the device keeps
that, and signs when you touch it.

```toml
[keys.fido]
source = "security-key"
path = "~/.ssh/id_ed25519_sk"
gate = "confirm"                  # none | confirm; the default is confirm
origins = ["local"]
```

| Field | Default | Meaning |
| --- | --- | --- |
| `path` | required | The `id_ed25519_sk` or `id_ecdsa_sk` file: an absolute path, or one starting with `~/`, your home directory. |
| `gate` | `confirm` | `none` or `confirm`. The device asks for its own touch, and its PIN or biometric check when the key was made with `verify-required`, whatever the gate. `passphrase` and `master` are refused: the key has neither. |
| `origins`, `burst`, `prompt` | as for a key file | |

A security key is never unlocked, retained or locked, so `retain`, `max_retain`,
`relock_on`, `allow_unencrypted`, `certificate` and the vault fields are refused on its
entry. It appears in `chaveiro ssh keys` as `on device`, and `chaveiro ssh unlock`
refuses it. A reload that adds one is compared with a key file's defaults, so a `gate` of
`none` or a `forwarded:` origin on a new entry is asked first, as for any key.

A file with a passphrase is refused: it holds nothing to protect, and the agent has nowhere
to ask for it. Remove the passphrase with `ssh-keygen -p -N "" -f <path>`; the key on the
device is unchanged. `chaveiro ssh import` does not take a security key file, since the
vault stores private keys and this one has none.

Windows, Linux and macOS serve security keys. Windows asks the system's WebAuthn service,
which shows its own touch prompt. Linux speaks CTAP to the key over its `/dev/hidraw*` node,
which needs [a rule that lets your user open it](security.md#security-keys-on-linux), and
the key blinks for the touch. macOS speaks the same CTAP through IOKit's HID manager, which
may need the agent [allowed under Input Monitoring](security.md#security-keys-on-macos);
that, and signing with a real key, have not been checked on a Mac yet. On any other system
the entry is reported under `problems` with the reason, and the other keys are served. A key
made with `verify-required` signs on Linux and macOS on a device that checks you itself, or
after you type its PIN in the approval dialog; with no display to show it, the key is
refused. See [Keys a device keeps](security.md#keys-a-device-keeps) for what is checked, and
the recipes for [Windows](security.md#trying-a-security-key-on-windows),
[Linux](security.md#trying-a-security-key-on-linux) and
[macOS](security.md#trying-a-security-key-on-macos) to try one.

### TPM keys

An entry with `source = "tpm"` serves an ECDSA P-256 key that lives in the computer's TPM
2.0, made by [`chaveiro ssh new <name> --source tpm`](command-line.md#tpm-keys), which
writes the entry. The TPM signs; the private half is not exportable, and the entry holds
nothing secret: the key's name (in the Microsoft Platform Crypto Provider on Windows; on
Linux, the name of its wrapped-key file) and its public key.

```toml
[keys.laptop]
source = "tpm"
key_name = "chaveiro-ssh-ana-laptop"
public_key = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABB... laptop"
gate = "confirm"                  # none | confirm; the default is confirm
origins = ["local"]
```

| Field | Default | Meaning |
| --- | --- | --- |
| `key_name` | required | The key's name in the provider, or on Linux its file's name under `tpm-keys` in the agent's state directory: `chaveiro-ssh-<account>-<entry>`, in letters, digits, `-` and `_`. Two entries may not name one key (the comparison ignores case): the file is refused, since removing either would delete the other's key. |
| `public_key` | required | The public key as one `authorized_keys` line, which the agent lists and compares with the TPM's. |
| `gate`, `origins`, `burst`, `prompt` | as for a security key | `gate` is `none` or `confirm`. `passphrase` and `master` are refused: the key has neither. |

`path`, `retain`, `max_retain`, `relock_on`, `allow_unencrypted`, `certificate` and the
vault fields are refused on the entry, as for a [security key](#security-keys), and
`ssh unlock` refuses the key. It appears in `chaveiro ssh keys` as `on device`.

A key made with `--pin` asks for its PIN in the agent's dialog. The agent hands it to the
provider, which keeps it for the life of the agent's process; a restart asks again.

Windows and Linux serve TPM keys. On Linux the agent reaches the TPM through `/dev/tpmrm0`,
which a user in the `tss` group opens, and keeps each key as a file the TPM wrapped under
`tpm-keys` in the state directory: it loads into the TPM that made it and no other, and is no
secret. On macOS, and on a computer where the TPM does not open (no TPM 2.0, no access to the
device, or one that is off or disabled), the entry is reported under `problems` with the
reason, and the other keys are served. The agent also refuses a key the TPM reports as
another algorithm, as missing, or with an export policy that is not none, and one whose
public key differs from the entry's. See
[Keys the TPM keeps](security.md#keys-the-tpm-keeps) for what that protects.

### Secure Enclave keys

An entry with `source = "secure-enclave"` serves an ECDSA P-256 key made in the Secure Enclave
of a Mac, by [`chaveiro ssh new <name> --source secure-enclave`](command-line.md#secure-enclave-keys),
which writes the entry. The chip signs; the private half never leaves it. The entry holds a
wrapped copy of the key, a blob only this Mac's chip can open, and the public key.

```toml
[keys.mac]
source = "secure-enclave"
blob = "AAECAwQF..."
public_key = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABB... mac"
gate = "confirm"                  # none | confirm; the default is confirm
origins = ["local"]
```

| Field | Default | Meaning |
| --- | --- | --- |
| `blob` | required | The key wrapped by the chip, in base64, at most 4096 bytes. The command writes it; do not edit it. What each signature asks of you (Touch ID or the login password, or Touch ID alone) is fixed inside it when the key is made. |
| `public_key` | required | The public key as one `authorized_keys` line, which the agent lists and compares with the chip's. |
| `gate`, `origins`, `burst`, `prompt` | as for a security key | `gate` is `none` or `confirm`. `passphrase` and `master` are refused: the key has neither. |

`path`, `key_name`, `retain`, `max_retain`, `relock_on`, `allow_unencrypted`, `certificate`
and the vault fields are refused on the entry, as for a [security key](#security-keys), and
`ssh unlock` refuses the key. It appears in `chaveiro ssh keys` as `on device`. `blob` goes
only with this source, and `key_name` only with `tpm`.

Only a Mac with a Secure Enclave (Apple silicon, or an Intel Mac with a T2 chip) serves these
keys. Elsewhere, and for a blob this Mac's chip does not accept, the entry is reported under
`problems` with the reason, and the other keys are served. The agent also refuses a blob that
loads as another key than the entry's `public_key`. See
[Keys the Secure Enclave keeps](security.md#keys-the-secure-enclave-keeps) for what that
protects, and what the blob is worth to someone who copies it.

### Certificates

A key can carry an OpenSSH user certificate, the way `ssh-keygen -s` issues one. The agent
then lists the certificate next to the key, and a server that trusts the authority
(`TrustedUserCAKeys`) lets you in with no line for the key in `authorized_keys`.

- **A key file** uses `<path>-cert.pub` beside it when that file exists, as `ssh` does for
  an identity file: `~/.ssh/id_ed25519` gets `~/.ssh/id_ed25519-cert.pub`. The `certificate`
  setting names another file, and then a missing file is reported.
- **A vault key** takes the certificate line from a custom field of the item named
  `chaveiro.certificate`, in the same place as its [policy](#vault-keys). Paste the
  contents of the `-cert.pub` file. The field is read while the vault is unlocked, and the
  agent keeps what it read across a lock, so the certificate stays on offer until a logout.
  A second `chaveiro.certificate` field is ignored and warned about.

```toml
[keys.work]
path = "~/.ssh/id_ed25519"
certificate = "~/.ssh/work-cert.pub"   # optional: the default is ~/.ssh/id_ed25519-cert.pub
```

What the agent offers, and when:

- A certificate is offered after its key in the list of identities, with the key's comment
  and ` [cert]` added. Order is stable: each key, then its certificate.
- It must be for this key, of type user (not host), and valid now: from five minutes
  before `valid after` (so a certificate from an authority whose clock runs a little ahead
  of yours works at once) up to but not including `valid before`, which is exact: the
  server enforces it, and offering one that just expired only spends a try. The agent does not check the authority's
  signature or whether the server trusts the authority: the server does, and refuses a
  certificate it does not trust. See [security](security.md#certificates).
- One that is expired, not valid yet, for another key, a host certificate or unreadable is
  not offered. The key itself is served as before: a bad certificate never takes the key
  away. `chaveiro status` lists it under `problems` with the kind `certificate`,
  `chaveiro ssh keys` and the window show it, and `chaveiro-agent --check` reports it.
- A file that changes is read again: the agent looks at it when identities or a signature
  are requested, at most once every 2 seconds per key, and reads it when its identity
  (device and inode, or volume and file index on Windows), modification time or size
  changed, or when the last reading is more than 5 minutes old. A certificate renewed over
  the old file, even by a rename that keeps its size and time, is therefore offered within
  about 2 seconds, with no `chaveiro reload` and no restart. A file on a mount that hangs
  stalls the one request that looks at it, and the requests meanwhile use the last
  reading. A
  certificate renewed in a vault item arrives with the next sync.
- A client can bring a certificate of its own for the key (`CertificateFile` of `ssh`).
  The agent signs for it, since the signature is the key's, but its dialog shows it as
  set up by the client and not by chaveiro, and the audit record says `configured: false`.
- A signature made with a certificate is the signature of its key, under the same gate,
  `origins`, retention, burst and audit rules: a certificate adds no permission. The audit
  record also holds the certificate's key id, serial and the authority's fingerprint.

With a certificate the agent lists two identities for the key, and `ssh` offers them in
that order: the plain key, then the certificate. A server counts each offer against its
`MaxAuthTries` (6 by default), so a client with many keys and certificates in the agent can
run out of tries before it reaches the one that works, and a server that does not know the
plain key spends a try on it before the certificate. To offer the certificate alone, name
the certificate file as the identity and set `IdentitiesOnly`: `ssh` then offers only the
agent identities that match the files it was given.

```text
Host build.example.com
    IdentityAgent /run/user/1000/chaveiro/agent.sock
    IdentityFile ~/.ssh/id_ed25519-cert.pub
    IdentitiesOnly yes
```

A `.pub` file that holds the plain key matches the key only. The certificate is read from
its own file here, so it has to be where `ssh` can read it; the agent holds the private
key. The agent does not choose identities by host: that is up to the `Host` blocks of the
client's configuration. A request to sign for a host certificate, or for a certificate
outside its validity, is refused.

### Origins

A request from an origin that is not listed is refused before any dialog opens.

| Value | Matches |
| --- | --- |
| `local` | A program on this machine. |
| `forwarded:<host>` | A program on a remote host you reached with `ssh -A`, where `<host>` is the name that host's key has in `known_hosts`. `*` and `?` are wildcards. A host on a port other than 22 is written as `known_hosts` writes it: `forwarded:[bastion.example.com]:2222`. |
| `forwarded:SHA256:<fingerprint>` | The same, by the fingerprint of the host key. |
| `unknown` | A client that does not say which connection it signs for: OpenSSH older than 8.9, or another SSH implementation. Local cannot be told from forwarded for these. |
| `wsl` | A program inside WSL, through the [relay](wsl.md). Weaker than `local`: see [Security](security.md#wsl). |
| `container` | On Linux, a program in another user, PID or mount namespace than the agent's, such as a container that was handed the agent's socket. See [Security](security.md#containers). |

A key that lists `local` does not answer a container: it has to list `container` as well, or
instead. The same holds for a request that reaches the agent through a container and was
forwarded from a remote host: the key needs the host's `forwarded:` rule and `container`. A
program whose namespaces the agent cannot read (it exited before they were read, `/proc`
hides the process, or the program is not dumpable) counts as a container, since nothing then
shows it to be on this machine.

The agent learns the origin from what `ssh` itself tells it (`session-bind@openssh.com`), not
from the request. A forwarded request names the host key of the server it came through; the
agent looks that key up in `~/.ssh/known_hosts`. For hashed entries it tries the host names
found in `~/.ssh/config` and in your exact `forwarded:<host>` rules. A host key it cannot
name matches no host pattern, only a fingerprint rule.

A host certificate gives the host the names it lists, where an `@cert-authority` line accepts
them, and only if `ssh` would accept it when the session starts: signed by that authority, a
host certificate, inside its validity window and without critical options. The other lines,
`@revoked` ones included, are matched with the plain key the certificate is for.

### Signing sessions

A [burst](approval-dialog.md) lasts minutes and covers one run of a tool. It does not cover
two `git commit` typed one after the other: they share nothing but the shell. A signing
session does. With `sign_session = "1h"` on a key, the dialog of a file signature (SSHSIG,
such as Git's `git` namespace) also offers to let the program that asked sign for that long.

The program is the nearest ancestor of the signing process that is not `git`: the shell of a
terminal, a script, or the editor that runs `git`. A session covers one key, one origin, one
namespace and everything that program starts. It never covers a login. It ends at its time,
on the key's `relock_on` events, on `chaveiro ssh lock`, when the program exits and when the
key's policy changes. No session is offered for a program whose parents the agent cannot
read, one started straight from the desktop or the service manager, or a commit that a
terminal or `tmux` runs in a pane without a shell. Nor is one offered for an editor that
starts `git` in a terminal session of its own, as Emacs does: commit from a shell to get one.
In WSL the shell is found through the listener, so two commits from one WSL shell share a
session and another shell does not. In Git Bash each command has a short-lived copy of the
shell above it, which the agent steps over; a commit run in a subshell or a pipeline there
asks again.

A local `[keys.<name>]` entry of a vault key can only shorten the item's
`chaveiro.sign_session`, or set it `off`. Items of an organization cannot turn it on. Read
[what a session allows](security.md#signing-sessions) before turning it on.

## `[vault]`

With this section the agent serves the SSH keys of one vault, beside the key files
([several vaults](#several-vaults) take a table each). The
vault is an account on a server that speaks the Bitwarden client API, or a
[KeePass database file](#a-keepass-database). [`chaveiro vault login`](command-line.md#the-vault)
puts an account on the device; a database needs no login.

| Field | Default | Meaning |
| --- | --- | --- |
| `kind` | `bitwarden` | What the vault is: `bitwarden` or `keepass`. |
| `server` | required | Base URL of the server. `http` is accepted for a loopback address only: `localhost`, `[::1]` or an IPv4 address in 127.0.0.0/8. An IPv4 address must be four plain decimal parts (`127.0.0.1`); shorthands such as `127.1`, `2130706433` or `0x7f.1`, parts with a leading zero, a host with `%`, `\` or another character a URL host cannot hold, and an IPv6 literal that is not an address, has a zone id or has text after its `]` other than `:port` are refused, since a resolver and a dialog would not read them alike. An internationalized host name may be written as it reads; the agent connects to its ASCII form (`xn--…`), and its dialogs show that form. The agent opens the vault when it starts: after changing the server, restart it. |
| `email` | none | The account `chaveiro vault login` logs in to when it names none. |
| `lock_after` | `15m` | How long an unlocked vault may go unused before it locks: a duration, or `never`. A use is an unlock, a typed master password that was right, a signature with one of its keys (not a request for one that you refuse or leave unanswered), a field released to `chaveiro vault get`, `chaveiro vault history show` or `chaveiro git-credential`, or the values a `chaveiro run` got. |
| `relock_on` | `["screen-lock", "suspend", "logout"]` | Events that lock the vault: `screen-lock`, `suspend`, `logout`. Left out, the vault locks on all three (on macOS, on `screen-lock` and `suspend`); `relock_on = []` keeps it open through them, as long as none of its keys locks on an event either, and an organization's key always does (see [Vault keys](#vault-keys)). Turning an event off is a loosening, asked first on a reload. On Windows, `screen-lock` also covers a Remote Desktop disconnect and switching to another user. On macOS, `screen-lock` also covers switching to another user or to the login window; a plain screen lock is seen through an undocumented system notification, so a macOS update could break it. There is no `logout` event on macOS. |
| `sync_interval` | `30m` | How often an unlocked vault is brought from the server again. At least `1m`. It also syncs after each unlock. |
| `cli_gate` | `confirm` | What a secret field read by [`chaveiro vault get`](command-line.md#items) requires: `none`, `confirm` (one click in the dialog for each), or `master` (the master password each time). A locked vault asks for the master password whatever the gate, and so does a secret of an item with the [master password re-prompt](security.md#the-vault). |
| `quick_unlock_max_age` | `14d` | How long [quick unlock](security.md#quick-unlock) works after the master password was last typed, from `1h` to `90d`. Then quick unlock turns off until you turn it on again. |
| `quick_unlock_after_restart` | `true` | Whether quick unlock works right after the agent starts. `false` needs the master password once after each start first. |
| `quick_unlock_login_password` | `false` | macOS only: whether Touch ID quick unlock also opens with the Mac's login password. Anyone who knows that password can then unlock the vault without the master password, and a new fingerprint no longer turns quick unlock off. The key's access control is fixed when it is made, so changing this makes a new key (see below). Elsewhere `true` is refused. |

Quick unlock itself is turned on with [`chaveiro vault quick-unlock enable`](command-line.md#quick-unlock)
or the window's toggle, not in this file: it needs the master password and Windows Hello,
Touch ID or, on Linux, a PIN that the TPM checks.
A longer `quick_unlock_max_age`, and `quick_unlock_after_restart` or
`quick_unlock_login_password` turned on, loosen the vault, so a reload that brings any of
them is asked first, like any other loosening.

Changing `quick_unlock_login_password` from the window's Settings page, with quick unlock on
and the vault unlocked, opens the dialog that turns quick unlock on: it takes the master
password and makes a new Touch ID key with the new access control. The new envelope is written
before the old key is dropped, so a dialog you cancel leaves the old key working. When the
setting was turned off and no new key is made (the dialog was cancelled, or the vault is
locked), quick unlock is turned off instead of leaving a key that still opens with the
password you just refused. After a change in the file, `chaveiro vault quick-unlock` shows
the setting and the key's own, and says when they differ; turn quick unlock on again to
apply it.

The vault also locks with `chaveiro vault lock` and when the agent stops. Every lock is
in the audit log with its reason: `user`, `idle`, or the event.

`clipboard_clear` (`30s`) is how long a client keeps a copied secret on the clipboard. The
agent copies nothing itself: it reports the setting in `vault-status`, and the
[password manager window](window.md#the-clipboard) and
[`chaveiro vault get --copy`](command-line.md#copying-to-the-clipboard) clear a copied
secret after that long.

### A KeePass database

```toml
[vault]
kind = "keepass"
path = "~/work.kdbx"
```

The agent reads the file, and writes to it when you add, edit, trash or restore an item or
create or import an SSH key ([command line](command-line.md#a-keepass-database)), and
re-keys it on `chaveiro vault keepass change-key`;
[`vault keepass create`](command-line.md#a-new-database-or-a-new-master-key) makes a new
database to point `path` at. With no vault configured, the
[window](window.md) and `vault keepass create --save` write the table for you. A KDBX 3.1 file stays KDBX 3.1. A file you made read-only is
not written: the
status reports no writes, the window hides its write controls and a command that writes is
refused until you make the file writable. Each save keeps what chaveiro does not use, and is
checked before it replaces the file ([security](security.md#saving-a-keepass-database)).
`server`, `email` and `sync_interval` belong to an account and are refused here; the other
fields above work as for an account.

| Field | Default | Meaning |
| --- | --- | --- |
| `path` | required | The database: a KDBX 4 or KDBX 3.1 file. `~` is your home directory. After changing it, restart the agent. |
| `key_file` | none | The key file of the database, when it has one. A database opened by a key file alone takes an empty answer in the password dialog. After changing it, restart the agent. |
| `accept_weak_kdf` | `false` | Open a database whose key derivation is below the minimum: fewer than 60000 rounds of AES-KDF, or Argon2 over less than 1 MiB. After changing it, restart the agent. |
| `backups` | `10` | How many copies of the database from before a change to keep, up to 1000. `0` makes none. After changing it, restart the agent. |

The agent copies the database, as it is on disk, before the first save after an unlock, again
before a save more than a day after the last copy, and before every change of the master key.
The copies are in `keepass-backups/<name>-<id>` in the
[state directory](#locations), named by their time in UTC; the oldest go first. To restore
one, lock the vault and copy it over the database, or open it in any KeePass client. It opens
with the master password and key file the database had when it was made. A save whose copy
cannot be written is refused.

The key derivation settings are read from the file's header before the password is used.
Settings above the maximum (1024 MiB or 1024 passes of Argon2, or the two together beyond
what a client would pick) never open, with or without `accept_weak_kdf`: they would only
keep the agent busy. Settings under the recommendation (AES-KDF, or Argon2 over less than
16 MiB) open with a warning in `chaveiro vault` and the window. So do settings weaker
than at the last unlock, once: if you did not change them, someone else wrote the file.
[`chaveiro-agent --check`](command-line.md) reads the header and says whether the database would
open.

While the vault is unlocked the agent reads the file again within a few seconds of a
change. A database saved under another password stays as it was read until you lock and
unlock, and no write goes to it meanwhile. A challenge-response key (YubiKey) is not supported.

What the entries are to the agent:

- An entry is an item, its group path the folder. Entries in the recycle bin are the trash.
  Trashing an entry moves it to the recycle bin when the database has one turned on, and
  deletes it (recording it among the deleted objects) when not; the agent asks "Delete for
  good?" then, and `restore` cannot bring the entry back. A new entry goes in the group
  its folder names, made when missing, and in the root group without one. So does a new SSH
  key, with `--folder`.
- An entry is named by its UUID. One that several entries have, or several without one, names
  none of them: each is listed by name, and nothing in it is read, filled, signed with,
  exported or changed. Duplicate it in a KeePass program, which gives the copy a UUID of its
  own, and delete the original there. A single entry without a UUID is read and not changed.
- A group without a UUID of its own is listed and not changed, and nothing is put in it. It
  goes with a group above it that is moved or removed.
- An entry with a `chaveiro.type` string of `card` or `identity` is a card or an
  identity, its fields in strings named as
  [the command line lists them](command-line.md#a-keepass-database). An entry that is
  none of these and no SSH key (below) is a login, or a secure note when it has no user
  name, password, one-time code or URL.
- A write keeps the key derivation (Argon2d, Argon2id or AES-KDF, at the file's own
  cost), the cipher (AES-256, ChaCha20 or Twofish) and the inner stream cipher, and
  draws new seeds and IVs every time. An edit adds the entry as it was to its history,
  within the database's `HistoryMaxItems` and `HistoryMaxSize`.
- `Password` and `Notes` are secrets, shown one at a time. Other strings are custom
  fields, hidden when the database protects them.
- A TOTP code is read in the order KeePassXC reads it, so both show the same code for an
  entry: `TOTP Settings` (with `TOTP Seed`, or holding a URI), then `otp`, then KeePass 2's
  `TimeOtp-*` strings. The first that holds a value wins, and a lone `TOTP Seed` counts
  last. `otp` is an `otpauth://` URI, a bare base32 seed, or the KeeOtp plugin's
  `key=...&size=...&step=...&otpHashMode=...` (`%3d` for the padding of the key); a KeeOtp
  `type=Hotp` has no clock and is an error.
- KeePass 2 keeps its seed in one of four strings and reads them in its own order, whatever
  the order in the file: `TimeOtp-Secret` (the seed as UTF-8 text), `TimeOtp-Secret-Hex`,
  `TimeOtp-Secret-Base32`, `TimeOtp-Secret-Base64`. The first that is not empty is the seed,
  and one that cannot be decoded is an error, not a reason to try the next, as in KeePass 2.
  Hex needs an even number of digits and no spaces; base64 needs the standard alphabet and
  its `=` padding; base32 takes the letters `A-Z` and the digits `2-7` in either case, with
  `=` padding, and not a space, a line break or a `0`, `1`, `8` or `9`. KeePass 2 shows a
  code for hex with a character that is not a digit, made from something no other program
  reproduces, so chaveiro refuses that one with an error instead. `TimeOtp-Length` and
  `TimeOtp-Period` are read as numbers: text that is not a number, `0` or a value past 32
  bits is 6 digits and 30 seconds, as in KeePass 2, and more than 8 digits is an error,
  since KeePass 2 shows no code for it. `TimeOtp-Algorithm` is `HMAC-SHA-1`, `HMAC-SHA-256`
  or `HMAC-SHA-512`, written exactly so, or empty for SHA-1: KeePass 2 shows no code for any
  other name, so neither does chaveiro (KeePassXC would read it as SHA-1 and show a code
  that KeePass 2 does not). KeePassXC reads only the base32 seed.
- A step (period) longer than a day, 86400 seconds, is an error when read and is refused
  when an edit writes it. KeePassXC cuts such a step to a day, while KeePass 2 and Bitwarden
  use it as it is, so any code shown for it would be wrong in one of them.
- A TOTP that cannot be read is an error that names its string. The seed is never shown.
  Steam's codes are read from an `otp` URI with `encoder=steam` or from `TOTP Settings`
  set to `30;S`, as KeePassXC writes them.
- An edit that changes a login's TOTP leaves one definition: `otp` is written, and
  `TOTP Settings` and `TOTP Seed` are removed, since they would win over it. When the entry
  has `TimeOtp-*` strings they are rewritten to the new TOTP, because KeePass 2 reads only
  those, or removed when KeePass 2 cannot generate the code (Steam, more than 8 digits).
  A removed TOTP removes all of them. An edit that does not touch the TOTP leaves every
  string as it was. A KeeOtp `otp` that an edit changes becomes an `otpauth://` URI.
- A one-time code written to an entry is stored as KeePassXC reads it. A bare base32 seed
  becomes `otpauth://totp/<item name>?secret=<seed>`, with spaces, case and characters
  outside the alphabet dropped as Bitwarden does, and `steam://<seed>` becomes an
  `otpauth://` URI with `encoder=steam`. An `otpauth://` URI is stored as it is. Read
  back for an edit or a move, KeePassXC's Steam URI is `steam://<seed>` again.
- An entry is an SSH key when it has the SSH agent settings of KeePassXC or KeeAgent, with
  the key allowed for use and stored as an attachment in OpenSSH format. A passphrase of
  the key is the entry's password, as in those clients. A key kept in a file outside the
  database, or in the older PEM or PuTTY formats, is listed as a problem with the reason
  and not served. The clients' own "add to agent" and confirmation settings are not read:
  the policy is the one below.
- The policy of a key is in the entry's strings named `chaveiro.gate`, `chaveiro.origins`
  and so on, as [for an item of an account](#vault-keys). Add them under the entry's
  additional attributes.

### Several vaults

To open more than one vault, give each a table of its own named after it, with the fields
of `[vault]`:

```toml
[vaults.default]
server = "https://vault.example.com"
email = "ana@example.com"

[vaults.work]
kind = "keepass"
path = "~/work.kdbx"
lock_after = "5m"
```

A name is made of letters, digits, `_`, `-` and `.`, and names a directory of the vault's
own, so it neither starts nor ends with `.`, is not a Windows device name (`CON`, `PRN`,
`AUX`, `NUL`, `COM0` to `COM9`, `LPT0` to `LPT9`, with or without an extension), and is
not another vault's name in other letter case. `[vault]` is the vault called
`default`, and nothing changes for a file that keeps it. A file has either one `[vault]`
table or `[vaults.<name>]` tables, never both: move the settings of `[vault]` under
`[vaults.default]` to add a second vault.

Each vault has its own state: its copy, its session or database, its lock, its timers and
its quick unlock. Unlocking, locking, a wrong password, `lock_after` and the events of
`relock_on` concern one vault and leave the others as they are. `chaveiro vault` commands
act on the vault [`--vault <name>`](command-line.md#the-vault) names, and `chaveiro status`
has a row for each vault. Without `--vault`, the commands act on the vault called
`default`, or on the only one, and refuse to guess when there are several and none is
called `default`. Which one that is follows the file, so when it does not open they say so
and never act on another one. The window lists every vault in its sidebar and acts on the
one chosen there; see [Several vaults](window.md#what-it-shows). The other vaults serve
their keys, whose dialogs unlock them, and lock on their own. `chaveiro vault lock` locks
them all, and `chaveiro ssh lock` locks each vault that serves a key. Two vaults cannot
open the same database, or the same account (`email`) on one server: each would lock and
unlock apart from the other. A database written two ways, say `~/work.kdbx` and its full
path, is refused when the agent starts, and logging a vault in to an account another
vault holds is refused, since both would share the account's session and Windows Hello
key.

The vault called `default` keeps the cache directory and the Credential Manager, Keychain
or Secret Service entries a `[vault]` table used, so renaming `[vault]` to
`[vaults.default]` keeps its session and copy. Any other vault has its own under the cache
directory's `vaults/<name>`, and a vault renamed in the file is a new vault: log in again,
or turn quick unlock on again. The vaults are opened when the agent starts; one added,
removed or pointed elsewhere takes a restart, and until then `chaveiro status` says so.

A reload that adds a vault, or points a name at another database or account, is a
loosening, asked first like any other: a vault serves its SSH keys and takes a master
password in the agent's dialogs. The record of what you approved keeps each vault's
settings and source by name, and only the default vault, or the first one
without it, authenticates that record.

A `[keys.<name>]` entry with `source = "vault"` names its vault with `vault = "<name>"`.
Beside one vault it may leave it out; beside several it must name one.

```toml
[keys.build]
source = "vault"
vault = "work"
item = "build server"
```

### Vault keys

Every SSH key item of the vault is served, under the item's name. `ssh` is offered the keys
in the order of `[keys.*]` in this file, then each vault's other keys by name, the vaults in
the order of the file. A key that two vaults hold is served from the one whose entry
selects it, else from the first one, with that vault's lock, events and count in
`chaveiro vault status`.

The policy of a vault key travels with the item, as custom fields named after the fields
above: `chaveiro.gate`, `chaveiro.retain`, `chaveiro.max_retain`, `chaveiro.relock_on`,
`chaveiro.origins`, `chaveiro.prompt`, `chaveiro.burst`, `chaveiro.sign_session`. An item with none of them asks
for one click per use, signs for local requests only, and locks on the same events as a
vault that leaves out `relock_on`. An empty `chaveiro.relock_on` turns those events off;
a `[keys.<name>]` entry cannot, since it only tightens what the item carries. Its
strictest gate is `master`: the master password on every use.

`chaveiro.certificate` shares the prefix and is not a setting: it holds the key's
[certificate](#certificates) and changes no policy. Any other `chaveiro.*` field that is
not a setting makes the policy strict.

Each field is a text field holding the value as this file writes it, with a list
comma-separated: `chaveiro.origins` = `local,wsl`. Add them in the web vault, or let
[`chaveiro ssh new` and `ssh import`](command-line.md#new-ssh-keys) write them from
`--gate`, `--origins` and the other policy options when they save a key.

A vault key has no passphrase of its own. It is at hand exactly while the vault is
unlocked, so `retain` does not keep it past a lock, and locking it means locking the
vault: an event in an item's `chaveiro.relock_on` locks the whole vault, as if
`relock_on` of `[vault]` named it. A vault with `relock_on = []` therefore stays open
through a screen lock only when each of its key items sets an empty `chaveiro.relock_on`
as well. An item an organization owns cannot: anyone holding the organization's key can
write its fields, so it never loosens the default, and it always locks on the default
events. While the vault serves an organization's SSH key, `relock_on = []` does not keep
the vault open.

While the vault is locked the agent knows the keys from a copy on disk that nothing
vouches for. It lists them, and asks for the master password before the first signature;
it does not believe that copy about what a key may do. Until the unlock every vault key
has the cautious default, and what a dialog granted is cut back to the item's real policy
once the vault opens.

A request from anywhere but this machine, such as one forwarded from a remote host, is
refused by that default without a dialog. To be offered the unlock for it instead, give
the key an entry whose `origins` name that place, as the item's `chaveiro.origins` do.
The dialog then asks for the master password, with the path the request took, and the
signature is judged by the item's own policy once the vault is open. When that refuses it,
the vault stays unlocked.

An entry with `source = "vault"` gives a vault key a name and a place in the order, and
can only tighten the policy the item carries: a stricter gate, a shorter retention, fewer
origins. It names the item by `item_id`, `fingerprint` or `item` (its name):

```toml
[keys.deploy]
source = "vault"
fingerprint = "SHA256:ZanicJayWZmrKTySGA+rZVt8YOuq4TJc4IYi2SW99sc"
gate = "master"
origins = ["local"]
```

An `item` name is matched exactly, and several items can share one. An entry that names
more than one item is reported, gives none of them its name, and tightens every one of
them as it would its own: an item that took the name later cannot make the key the entry
meant looser. Name the item by `item_id` or `fingerprint` to single it out.
`chaveiro ssh new` and `ssh import` refuse a name such an entry uses.

## Changing a policy from the window

The [window](window.md#editing-a-keys-policy) can change a key's policy. The agent asks in
its dialog, then writes this file and loads what it wrote, without asking a second time.
Comments,
order, blank lines, quoting and line endings stay as they are. Only the values of the
settings that change are replaced, each keeping the comment beside it, and a setting the
entry did not have is added at the end of the entry. When a new gate would move a default the
entry relies on (`passphrase` needs `retain = "never"`), that setting is written out too.

A vault key without an entry gets one at the end of the file, `source = "vault"` with the
item's `item_id`, and the vault's name when it comes from a `[vaults.<name>]` table. An
entry that names its item by `item` is switched to `item_id`, keeping the comment beside
it: a name can later be given to another item, an id cannot. One that names it by
`fingerprint` stays as it is.

The agent writes only a file that still holds what it loaded. After an edit by hand, run
`chaveiro reload` before you edit from the window again; until then the window's edit is
refused with `config-changed` and the file is left alone. A file that is a symbolic link is
written through it, and the link stays. On Linux a file another user owns is not written.

## Changing settings from the window

The window's [Settings page](window.md#settings) changes the settings outside the keys, in
the same way: the window sends the change, and the agent writes this file and loads it.
Comments, order and the settings it did not touch stay as they are; a setting set back to
its default leaves the file. The page can change:

- `[agent]`: `prompt_timeout`, `burst`, `language` and `allow_screen_capture`;
- `[window]`: `tray`, `start_in_tray`, `shortcut` and `auto_type`, adding the table at the end of the file when it
  has none;
- `[update]`: `check`, `channel` and `install`, adding the table in the same way. A
  `channel` chosen on the page is written even when it is the one the installed version
  follows today, so it stays after an update; the page's "This version's" takes it out;
- each vault, in its `[vault]` or `[vaults.<name>]` table: `lock_after`, `relock_on`,
  `cli_gate`, `clipboard_clear`, `sync_interval`, `quick_unlock_max_age`,
  `quick_unlock_after_restart` and, on a Mac, `quick_unlock_login_password`.

The rest is changed here only, `openssh_pipe` among it. `prompter` names a program that answers
the agent's questions, and a vault's `kind`, `server`, `path`, `email`, `key_file`,
`accept_weak_kdf` and `backups` are read when the agent starts. A reload that finds one of them
changed, `email` aside, reports it as a problem until then.

A change that loosens anything (a longer `lock_after`, an event taken out of `relock_on`, a
weaker `cli_gate`, and the rest of those listed under
[Reloading the configuration](security.md#reloading-the-configuration)) opens the same
dialog as a reload that loosens, with the same proof, before anything is written. Denied,
the file and the settings in force stay as they were. A change that loosens nothing is
written at once. Both are in the audit log as `policy`, with a purpose that starts with
`settings:`. As for a policy edit, the agent writes only a file that still holds what it
loaded, and refuses with `config-changed` after an edit by hand until `chaveiro reload`.

## Locations

| What | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Configuration | `~/.config/chaveiro/` | `~/Library/Application Support/chaveiro/` | `%APPDATA%\chaveiro\` |
| Audit log | `~/.local/state/chaveiro/audit.jsonl` | `~/Library/Logs/chaveiro/audit.jsonl` | `%LOCALAPPDATA%\chaveiro\audit.jsonl` |
| Agent's own log | `~/.local/state/chaveiro/agent.log`, and the journal under systemd | `~/Library/Logs/chaveiro/agent.log` | `%LOCALAPPDATA%\chaveiro\agent.log` |
| Vault cache | `~/.cache/chaveiro/` | `~/Library/Caches/chaveiro/` | `%LOCALAPPDATA%\chaveiro\cache\` |
| Agent endpoint | `$XDG_RUNTIME_DIR/chaveiro/agent.sock`, or `/tmp/chaveiro-<uid>/agent.sock` when `XDG_RUNTIME_DIR` is unset | `~/.chaveiro/agent.sock` | `\\.\pipe\chaveiro-<user>-agent` |
| Control endpoint | `$XDG_RUNTIME_DIR/chaveiro/control.sock`, or `/tmp/chaveiro-<uid>/control.sock` | `~/.chaveiro/control.sock` | `\\.\pipe\chaveiro-<user>-control` |
| WSL endpoint | | | `\\.\pipe\chaveiro-<user>-wsl` |

The XDG variables are honoured on Linux. Each location can also be moved by itself, which is
how a second instance runs beside the real one:

| Variable | Moves | Also names the credentials apart |
| --- | --- | --- |
| `CHAVEIRO_CONFIG_DIR` | `config.toml` | no |
| `CHAVEIRO_STATE_DIR` | the audit log | yes, on Windows and macOS |
| `CHAVEIRO_CACHE_DIR` | the vault cache | no |
| `CHAVEIRO_RUNTIME_DIR` | the sockets (Linux, macOS) | no |
| `CHAVEIRO_PIPE_PREFIX` | the pipe names (Windows) | yes |

A directory override must be an absolute path. A relative one is refused, and the program
that read it stops without touching any file:

```text
(CHAVEIRO_CONFIG_DIR): expected an absolute path | received: "sandbox"
```

On Linux and macOS an absolute path starts with `/`; `~` is not expanded here, so `~/x` is
refused. On Windows it needs a drive root (`C:\`) or a UNC root (`\\`); `\sandbox` and `C:sandbox`
are refused.

The override is not skipped in favour of the real directories, because a second instance
with a mistyped path would then read and write your real configuration, cache and keys. An
empty value is refused too, with `received: ""`: `CHAVEIRO_CONFIG_DIR="$SANDBOX"` with
`$SANDBOX` unset is more likely a typo than a request for the default. Leave the variable
unset to get the usual location. `CHAVEIRO_PIPE_PREFIX` must be non-empty text, and
`chaveiro-wsl --pipe-prefix ""` is refused as well.

The system variables (`HOME`, `APPDATA`, `LOCALAPPDATA`, `XDG_*`) are more lenient: an empty
or relative value is skipped and the next source is used.

### Credentials of a second instance

The session tokens, the personal API key and the quick unlock envelope do not live in the
directories above on Windows and macOS, nor on Linux when the Secret Service keeps them
(`chaveiro status` shows which store is in use, on its `secrets` row). Credential Manager,
the login Keychain and the Secret Service's default collection belong to your user, so every
instance you run would share them, and a `chaveiro vault logout` in a sandbox would delete
the real account's tokens. Windows Hello keys are shared the same way. So these names
depend on the overrides:

| What | No override | `CHAVEIRO_STATE_DIR` or `CHAVEIRO_PIPE_PREFIX` set |
| --- | --- | --- |
| Credential Manager (Windows) | `chaveiro/<name>` | `chaveiro-<16 hex>/<name>` |
| Keychain service (macOS) | `chaveiro` | `chaveiro-<16 hex>` |
| Secret Service attribute `namespace` (Linux) | `chaveiro` | `chaveiro-<16 hex>` |
| Windows Hello key (Windows) | `chaveiro-quick-unlock-<id>` | `chaveiro-<16 hex>-quick-unlock-<id>` |
| Files (Linux, without a Secret Service) | `<state dir>/credentials/` | `<state dir>/credentials/`, in the overridden state directory |

With neither variable set the names are the ones earlier versions used, so an existing
install keeps its credentials and nothing moves. The 16 hex digits are a SHA-256 of the two
overrides, so the same sandbox finds its credentials again on the next start, and two
sandboxes with different state directories or prefixes never meet. The state directory is
compared after dropping `.` parts and repeated or trailing separators, folding `a/../b` to
`b`, and on Windows ignoring case, the kind of slash and a `\\?\` prefix (`\\?\UNC\` is
`\\`). macOS ignores case too, as its default volumes do; Linux does not. No symbolic link
is followed and the directory does not need to exist. `CHAVEIRO_PIPE_PREFIX` counts on
Windows only. An override that names what the system would pick anyway (the default state
directory, or the default pipe prefix `chaveiro-<user>`) is no override: the credentials
keep the names above. A sandbox that sets
only `CHAVEIRO_CONFIG_DIR`, `CHAVEIRO_CACHE_DIR` or `CHAVEIRO_RUNTIME_DIR` still shares the
real install's credentials on Windows and macOS, and on Linux with a Secret Service: set
`CHAVEIRO_STATE_DIR` too.

A sandbox starts with no credentials of its own: `chaveiro vault login` in it creates
them, and `chaveiro vault logout` removes only those, the Windows Hello key included (even
when no quick unlock envelope exists).

An install that already exported `CHAVEIRO_STATE_DIR` or `CHAVEIRO_PIPE_PREFIX` with a
value other than the default, and ran a version before the credentials were named apart,
stored its session under `chaveiro`. After the upgrade its agent looks under
`chaveiro-<16 hex>`, finds nothing, and logs one line saying so (`vault <server>: no session
under the credential namespace ...`). Nothing was deleted: `chaveiro vault login` starts a
session in the new namespace, and unsetting the variables brings the old one back.

To clean up a sandbox you are done with, run `chaveiro vault quick-unlock disable` (or
`chaveiro vault logout`) in it before deleting its directories: both delete the sandbox's
Windows Hello key, `chaveiro-<16 hex>-quick-unlock-<id>`, which no other tool lists. What
stays after you delete the directories without that are the Credential Manager entries
`chaveiro-<16 hex>/...`, the Keychain items of service `chaveiro-<16 hex>` and the Secret
Service items with `namespace` `chaveiro-<16 hex>`; remove them by hand (`cmdkey
/list:chaveiro-*` then `cmdkey /delete:<target>` on Windows, Keychain Access or `security
delete-generic-password -s chaveiro-<16 hex>` on macOS, Seahorse or `secret-tool clear
application chaveiro namespace chaveiro-<16 hex> name <name>` on Linux).

The test suite names its own credentials `chaveiro-test-<label>/<name>`, never `chaveiro/...`
and never `chaveiro-<16 hex>/...`. An entry with the `chaveiro-test-` marker is a leftover
of a killed test run (the next test run that makes a test namespace, on Windows, deletes
the ones an hour old or more) and is safe to delete. Earlier versions of the suite also
left entries the marker does not cover, and nothing deletes those:

- `chaveiro/vault.<16 hex>.session.0`, from test runs before the credentials were named
  per instance;
- `chaveiro-<16 hex>/vault.<16 hex>.session.0`, from test runs between that change and the
  test namespace.

An install keeps one session entry per vault cache directory, so a long list of them with
different hashes is not your install's. Check which one is yours before deleting any.

On Linux, where `XDG_RUNTIME_DIR` is not set, as in a session that logind did not start (a
cron job, `sudo -u`, a container, WSL without systemd), the sockets go to `/tmp/chaveiro-<uid>/`. The
agent creates that directory with mode 0700 and refuses one that someone else owns.
`chaveiro ssh setup` prints the path in use, which differs
between a shell with the variable and one without it: a command that finds no agent may be
looking in the other place (`chaveiro status` names the endpoint it tried).
