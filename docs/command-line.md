# Command line

Six programs:

| Program | What it is |
| --- | --- |
| `chaveiro-agent` | The daemon. It holds the keys, serves the ssh-agent protocol and asks before it signs. One per user. |
| `chaveiro` | Talks to the daemon. |
| `chaveiro-prompt` | The approval dialog. The daemon starts it for each question; you never run it yourself. |
| `chaveiro-gui` | The password manager [window](window.md). `chaveiro gui` has the daemon start it. |
| `chaveiro-browser-host` | Carries the messages of the browser extension to the daemon. A browser starts it; you never run it yourself. |
| `chaveiro-wsl` | Lets `ssh` inside WSL use the agent on Windows. Its commands are in [WSL](wsl.md). |

## `chaveiro-agent`

```text
chaveiro-agent [--config <file>] [--check]
```

It stays in the foreground and logs to standard error. A second copy exits with status 3
and leaves the first one alone. `chaveiro stop`, `SIGTERM` and Ctrl+C all end it the same
way: keys wiped, sockets removed, exit status 0.

On Windows any program can create a pipe with the agent's name. The agent then does not
start, exits with status 1 and names the program and its PID. It calls it another agent,
with status 3, only when a chaveiro agent holds that pipe or the control pipe. To find out
it connects and hangs up, and sends nothing.

On Windows the agent starts its own program again, with no console, and serves from that
second process, out of reach of the program that launched it
([why](security.md#the-agent-process)). The process you started exits once the second one
serves, with status 0, or with the second one's status if that one ends first. So a
terminal gets its prompt back, and neither Ctrl+C nor closing the terminal ends the agent:
`chaveiro stop` does. A debug build started from a terminal does not restart, so Ctrl+C
still ends it while you develop; `chaveiro status` then reports `launcher_handle_dropped`
as a hardening problem.

Until it serves, the second process writes to the standard streams you gave the first one,
so a startup error reaches a file or pipe you redirected it to. Once it serves it lets go
of all three, and a script that reads the output gets to its end. From then on the lines
are in [`agent.log`](#where-the-agent-logs) alone.

Programs that know only the OpenSSH agent's pipe can reach the agent too, with
[`[agent] openssh_pipe`](configuration.md#agent).

`--config <file>` reads that file instead of the default one, and the file must exist: a
typo in the path is an error (exit status 1), not a start with no keys. Without
`--config`, a missing default file is an empty configuration, as on a first run.

### Where the agent logs

Every line also goes to `agent.log` in the state directory, which is where to look when
the agent stops at once or `chaveiro status` says it is not running:

| System | Log |
| --- | --- |
| Linux | `~/.local/state/chaveiro/agent.log`, and the journal: `journalctl --user -u chaveiro-agent` when systemd started it |
| macOS | `~/Library/Logs/chaveiro/agent.log` |
| Windows | `%LOCALAPPDATA%\chaveiro\agent.log` |

A file over 1 MiB is moved to `agent.log.old` and a new one started. The release build for
Windows has no console, so a failure to start reaches only that file. The log is for
diagnosis: it never holds a secret, and the [audit log](#the-audit-log) is the record of what
was signed.

With `CHAVEIRO_LOG=debug` in its environment the agent also logs `debug` lines: how long
each signature took, how long opening a [sealed](security.md#the-agent-process) retained
key took, and how long each `vault get` took to decrypt its field. They name the key or
the item id, never a value.

A command that finds no agent exits with status 3 and says where to look: this file, the
journal on Linux, `chaveiro-agent --check`, and on Linux `systemctl --user start
chaveiro-agent` for an agent installed by `chaveiro autostart enable`. When
`CHAVEIRO_PIPE_PREFIX` (Windows) or `CHAVEIRO_RUNTIME_DIR` (elsewhere) is set in the shell
that ran the command, it says that too, because it then looked for a different agent from
the one your other shells use.

### Checking the configuration

```text
chaveiro-agent --check [--config <file>]
```

Reads the configuration and opens the key files the way a start does, prints what a start
would refuse or skip to standard output, and ends: nothing is served, no endpoint is
opened, and an agent that runs is not touched. Exit status 0 when there is nothing to
report, 1 when the agent would start but a key file or a database has a problem, and 4 when
it would not start, because it refuses the configuration. Of a refused configuration it
prints only why, without the blocks below.

It lists the [certificate](configuration.md#certificates) of each key file that has one, or
a certificate file that cannot be used, under `Certificates:`, with whether the agent would
offer it now. That changes neither the verdict nor the exit status, since the agent serves a
key whose certificate it cannot offer.

It also looks at where the programs the agent starts are installed (`chaveiro-prompt`,
`chaveiro-gui` and the configured `prompter`), and lists under `Install:` a directory or a
program that your own programs can write, since one of them could replace it. That is a
warning: it changes neither the verdict nor the exit status.
[Replacing a program after the start](security.md#replacing-a-program-after-the-start)
says what the agent does about it.

A `Memory:` line says whether the agent would
[seal](security.md#the-agent-process) the secrets it holds and under what, or why it
would only pin them. That is information too, outside the verdict.

Last, under `Machine`, it notes the settings of the machine the protections depend on: disk
and swap encryption, hibernation, Yama, kernel lockdown, System Integrity Protection. These are notes too,
never part of the verdict; [The settings of the
machine](security.md#the-settings-of-the-machine) lists them. `chaveiro status` shows the
same under `machine`, and also the credential store when it is the files of the state
directory, and on Linux whether a suspend waits for the lock (`suspend-wait`).

It checks the configuration, the key files and that install, and nothing else: not whether the endpoint
can be created, not whether another agent already runs (a start would then exit with
status 3), not whether the audit log can be written, and not the vault, which it does not
contact, so vault keys are not checked.

```console
$ chaveiro-agent --check
The configuration /home/ana/.config/chaveiro/config.toml is valid, but 1 key did not load; 1 key would be served:
  old  (key file): expected a readable file at /home/ana/.ssh/id_old | received: No such file or directory (os error 2)
Memory: unlocked secrets would be sealed under AF_ALG.

$ echo $?
1
```

On Windows the release build has no console of its own. It takes the console of the
terminal that started it, which `cmd.exe` and PowerShell do not wait for: the prompt can
come back before the output, and `$LASTEXITCODE` is not set yet. Make the shell wait for
it to end: pipe it in PowerShell, and use `start /wait` in `cmd.exe`.

```powershell
chaveiro-agent --check | Out-Host
$LASTEXITCODE
```

```bat
start "" /wait chaveiro-agent --check
echo %errorlevel%
```

`--help`, `--version` and a command line it does not understand reach the terminal the
same way.

## `chaveiro`

```text
chaveiro status              How the agent is doing: endpoints, keys, problems
chaveiro ssh keys            The SSH keys with their state and policy
chaveiro ssh status          The same as ssh keys
chaveiro ssh lock [<key>]    Lock one SSH key, or all of them
chaveiro ssh unlock <key> [--for <time>]
                             Unlock an SSH key now and keep it as its policy allows
chaveiro ssh new <name>      Make a new Ed25519 key in the vault and serve it
chaveiro ssh import <file>   Save a private key file in the vault and serve it
chaveiro ssh new <name> --source tpm [--pin]
                             Make an ECDSA P-256 key in the TPM (Windows, Linux) and serve it
chaveiro ssh new <name> --source secure-enclave [--access presence|biometry]
                             Make an ECDSA P-256 key in the Secure Enclave (macOS) and
                             serve it
chaveiro ssh add <file> [--name <name>] [--gate <gate>] [--retain <time>]
                [--origins <list>] [--allow-unencrypted]
                             Serve a key file: write its entry into the configuration
chaveiro ssh rm <name>       Delete a TPM key, or remove a Secure Enclave key or a key
                             file's entry
chaveiro ssh setup           How to point ssh at the agent
chaveiro ssh setup --apply [--signing-key <name>] [--yes]
                             Write those settings, after showing them and asking once
chaveiro ssh setup --undo [--yes]
                             Put back what --apply replaced
chaveiro vault               How the vault is doing: account, state, keys
chaveiro vault status        The same as vault
chaveiro vault unlock        Unlock the vault; the agent asks for the master password
chaveiro vault lock          Lock the vault and every key it holds
chaveiro vault sync          Bring the vault from the server now
chaveiro vault approve [<vault>]
                             Approve a changed vault source at a terminal, on a device
                             without a display; asks for the master password
chaveiro vault list [<search>]
                             The items of the vault, without their secrets; --trash
                             lists the trash, --folder one folder, --in-notes searches
                             notes and text fields too
chaveiro vault get <item> [<field>]
                             Print one field of an item: password unless named. A secret
                             goes to a pipe or a file, and to a terminal only with --show;
                             --copy puts it on the clipboard instead
chaveiro run --env NAME=<item>/<field> -- <program>
                             Start a program with fields of vault items in its environment
chaveiro git-credential get|store|erase
                             Git's credential helper: get hands Git the login that matches
                             the address; store and erase do nothing
chaveiro vault add <name>    Save a new login, or with --type a note, card or identity;
                             the agent asks you to approve it
chaveiro vault edit <item>   Change the fields given and keep the rest
chaveiro vault rm <item>     Move an item to the trash
chaveiro vault move <item> --to <vault>
                             Move an item to another vault, approved once; the original
                             goes to its vault's trash once the copy reads back. With
                             --into, merge it into an item there instead
chaveiro vault restore <item>
                             Bring an item back from the trash
chaveiro vault export <file> [--format bitwarden-json|keepass] [--unencrypted]
                             Write the items to a new file; the agent asks for the master
                             password, see below
chaveiro vault import <file> [--format bitwarden-json|csv] [--column <field=header>] [--duplicates] [--dry-run]
                             Add the items of a Bitwarden JSON export or a CSV file,
                             approved once; see below
chaveiro vault folder list [--trash]
                             The folders of the vault and what each holds
chaveiro vault folder create <name> [--into <folder>]
                             Make a folder
chaveiro vault folder rename <folder> <name>
                             Rename a folder
chaveiro vault folder move <folder> (--into <folder> | --top-level)
                             Move a folder into another one, or to the top level
chaveiro vault folder remove <folder>
                             Remove a folder: a Bitwarden account keeps its items
chaveiro vault folder restore <folder>
                             Bring a folder back from the recycle bin
chaveiro vault trash empty   Delete everything in the trash for good
chaveiro vault trash delete <item>
                             Delete a trashed item of a Bitwarden account for good
chaveiro vault history <item>
                             List the earlier versions of an item
chaveiro vault history show <item> <number>
                             Release a password a server item had before
chaveiro vault attachment get <item> <name> --output <file>
                             Save a file attached to an item
chaveiro vault history restore <item> <number>
                             Bring an earlier version back
chaveiro vault history remove <item> [<number>]
                             Delete one earlier version, or all of them, for good
chaveiro vault generate      Print a new random password; needs no agent
chaveiro vault login [<email>]
                             Log in on this device; the agent asks for the master password
chaveiro vault login --sso [<identifier>]
                             Log in with single sign-on in the web browser
chaveiro vault login --api-key
                             Log in with the account's personal API key instead
chaveiro vault logout        Remove the account, its session and API key from this device
chaveiro vault quick-unlock [status]
                             Whether the vault unlocks with Windows Hello, and why not
chaveiro vault quick-unlock enable [--yes]
                             Unlock it with Windows Hello from now on (Windows only)
chaveiro vault quick-unlock disable
                             Stop that and delete the Windows Hello key
chaveiro vault keepass create <file> [--key-file <file>] [--save]
                             Make a new KeePass database; the agent asks for its password
chaveiro vault keepass change-key [--key-file <file> | --no-key-file] [--keep-password]
                             Change the master key of the KeePass database of the vault
chaveiro vault keepass settings [--name <text>] [--cipher <name>] [--kdf <name>] [--recycle-bin-group <path>] [--history-max-items <n>] ...
                             Show the database's settings, or change them; see below
chaveiro browser list        The browser profiles paired with the vault
chaveiro browser revoke <name>
                             End the pairing of one
chaveiro browser setup       Which of your browsers can start chaveiro for the extension
chaveiro browser setup --apply [--yes]
                             Register chaveiro with them, after showing it and asking
chaveiro browser setup --undo [--yes]
                             Take that back
chaveiro gui                 Open the agent's password manager window, or bring it forward
chaveiro log                 The latest entries of the audit log, and a check of its hash chain
chaveiro reload              Read the configuration and the keys again
chaveiro stop                Lock every key and stop the agent
chaveiro stop --force        The same, and end the agent's process if it does not stop
chaveiro autostart           Whether the agent starts at login
chaveiro autostart enable    Start the agent at login, and now
chaveiro autostart disable   Stop starting it at login (a running agent keeps running)
chaveiro wsl install [<distribution>]
                             Put the listener of this release into a WSL distribution and
                             start it (Windows only)
chaveiro wsl status [<distribution>]
                             How that listener is doing
chaveiro wsl uninstall [<distribution>]
                             Stop it and remove it
chaveiro update check        Look for a newer release in the signed feed
                             (--channel stable|beta: look in that channel, not config.toml's)
chaveiro update stage        Check, then download the newer release of this install,
                             verified against the signed manifest, without installing it
chaveiro update apply        Install the downloaded release: check it again, stop the agent,
                             replace the programs, start the agent again, which comes up
                             locked (--yes installs without asking)
```

`--vault <name>` picks one of [several vaults](#the-vault) for the `vault` commands but
`vault generate` and `vault keepass create`, and for `ssh new`, `ssh import`, `run`,
`git-credential`, `browser list` and `browser revoke`.

A [KeePass database](#a-keepass-database) has no account: `vault login`, `logout` and
`sync` do not apply to it. `add`, `edit`, `rm`, `restore`, `import`, `folder rename`, `folder move`,
`folder remove`, `folder restore`, `trash empty`, `history restore`, `history remove`,
`keepass settings` with an option, `ssh new`
and `ssh import` write to the file.

`--json` prints machine-readable output for `status`, `ssh keys`, `ssh status`, `ssh new`,
`ssh import`, `ssh add`, `ssh rm`, `vault`, `vault status`, `vault list`, `vault get`,
`vault add`, `vault edit`, `vault rm`, `vault import`, `vault export`, `vault move`,
`vault restore`, `vault folder`, `vault trash`, `vault history`, `vault quick-unlock`,
`vault keepass`, `browser list`, `browser revoke`, `log` and `update`. Colour is used on a terminal only, and never when `NO_COLOR` is set.
A command the running agent does not know yet says so: the agent is older than `chaveiro`,
and restarting it fixes that. `status --json` lists what the agent knows under
`capabilities`: the names of the requests it answers, and features such as
`vault-field-kind` (custom field kinds in `vault list --json` and on new fields),
`vault-field-order` (`--field-order`), `vault-folder` (`--folder`),
`vault-new-key-folder` (`--folder` of `ssh new` and `ssh import`) and `vault-names` (a
request may name one of [several vaults](configuration.md#several-vaults)). An agent older
than that list leaves it out.
Each entry of `problems` has a `kind`: `key` (a configured key or vault key that is not
served), `vault` (the vault did not open), `agent` (a setting a reload could not apply),
`certificate` (a key's [SSH certificate](configuration.md#certificates) that the agent does
not offer: expired, not yet valid, for another key, a host certificate or unreadable; the
subject is the key, which is still served), `hardening` or `helper` (a program the agent
starts, the dialog or the window, that it will not start because it changed since the agent
started, or a warning that the install directory or a program in it can be written by
your programs; the subject is the program's file name or `install directory`),
`configuration` (the record of what you approved fails its check or cannot be read, or the
file loosens it and was not loaded; the subject is `configuration`), besides its
`subject` and `message`. A key can be named like any subject, so count by `kind`. Certificate problems
come from the keys as they stand, not from a reload, so `chaveiro reload` does not list
them and does not exit with 1 for one. The `problems` of the agent's answer to `reload`, which `chaveiro reload`
prints as text, carry the same `kind`. `status --json`
prints the status after parsing it, so a `chaveiro` older than a kind prints `"kind":
"other"` for it. An agent older than the field leaves `kind` out, and so does a `chaveiro`
older than the field when it prints the status.
The `baseline` row (`configuration` in `status --json`, with `verified` and `detail`) says
whether the configuration in force was checked against the [record of what you
approved](security.md#restarting): `verified` against the last record this device kept (not
necessarily the newest you approved: see [what this still does not
stop](security.md#restarting)), or not and why (no record yet, waiting for the
first unlock of a named key or the vault, nothing to check one with, a record that cannot be
read or that fails its check, or a file you refused to load). A record that fails or is
refused is also a `configuration` problem. An agent older than the field leaves it out.
Each vault has a `vault` row: its name, whether it is locked, its account and server or its
database file, how long it stays unlocked unused (`lock_after`), the session events that
lock it (`relock_on` of its table and of the keys it serves) and, where the source has it,
whether quick unlock is on. In `status --json` these are the `vaults` array, in the order
of the configuration: each entry has the fields of `vault status --json` plus `name`,
`lock_after` (`15m`, or `never`), `relock_on` (`screen-lock`, `suspend`, `logout`) and
`quick_unlock` (`true` or `false`, left out where the source has none). The `vault` object
stays as it was, for the vault called `default` or else the first one, so scripts that
read it keep working. An agent older than the array leaves it out, and `chaveiro status`
then shows its one vault's row as before.
With a vault, the `secrets` row (`credential_store` in `status --json`) says where its
tokens and API key are kept: Windows Credential Manager, the macOS login Keychain or, in
a Developer ID build, the macOS data protection Keychain, a Secret
Service collection on Linux, or the files under the state directory with the reason the
Secret Service was not used. An agent older than the field leaves it out.

The `sealed` row (`sealing` in `status --json`) says how the agent
[seals](security.md#the-agent-process) the secrets it holds between requests: `yes, under
CryptProtectMemory` on Windows, `yes, under AF_ALG` on Linux, `yes, under Secure Enclave`
on a Mac that has one, or `no, only pinned` when the key that seals them stays in the
agent's memory (`in-process` in JSON), as on a Mac without one and wherever the backend
failed its check at start: a Linux kernel without AF_ALG, or a seccomp filter that refuses
it. In that case `problems` also has a `hardening` entry whose message starts with
`(secret memory)` and gives the reason, and so does a session that could not use the
backend the agent started with. An agent older than the
field leaves it out.

On Linux `status` has a `helpers` line, and `status --json` a `helpers_readable` field,
that say whether your programs can read the dialog and the window the agent starts: `true`
when any of them can, `false` when none can. An older agent, and any other system, leave it
out. See [Installing the programs where you cannot
read them](security.md#installing-the-programs-where-you-cannot-read-them).

When the agent's own program was replaced after it started, as an upgrade from a package
manager does, `status` has an `update` row at the top, and `status --json` an
`update_installed` field set to `true`. It means that the agent still runs the old version
and needs a restart (`chaveiro stop`, then start `chaveiro-agent`); it is not a problem, is
not in `problems`, and does not change the exit status. An agent that was not replaced, and
one older than the field, leave it out. See [An update that waits for a
restart](security.md#an-update-that-waits-for-a-restart).

When the `chaveiro-wsl` inside a WSL distribution is not the agent's version, `status` has a
`listener` row for it, saying whether it still works (one release apart) or its connections are
refused (two or more); `status --json` lists the listeners in `wsl_listeners`. See
[Versions](wsl.md#versions).

While a [signing session](configuration.md#signing-sessions) is in force, `status` lists it
with its key, namespace, program and time left; `status --json` lists them in
`sign_sessions`.

```console
$ chaveiro status
chaveiro-agent 0.1.0 · pid 79497 · up 2h 14m
  keys      2 served, 1 unlocked
  vault     unlocked · ana@example.com at https://vault.example.com
  secrets   Secret Service, collection "Login"
  agent     /run/user/1000/chaveiro/agent.sock
  config    /home/ana/.config/chaveiro/config.toml
  baseline  verified against the last baseline this device kept, at an unlock
  prompter  /usr/bin/chaveiro-prompt
  hardened  2 measures in effect
  sealed    yes, under AF_ALG
  helpers   readable by your programs (open to attach to until they harden themselves)

problems
  old  (key file): expected a readable file at /home/ana/.ssh/id_old | received: No such file or directory (os error 2)
  infra  (certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id "ana@example.com", serial 7)

$ chaveiro ssh keys
NAME    TYPE      STATE            GATE        RETAIN  ORIGINS
infra   ED25519   unlocked 7h 59m  confirm     8h      local, forwarded:*.example.com
legacy  RSA 3072  locked           passphrase  never   local

$ chaveiro log -n 2
TIME                      RESULT   WHAT  KEY    FOR                               FROM   HOW         BY
12-07 18:02:17 UTC-03:00  allowed  sign  infra  login deploy at web1.example.com  local  passphrase  ssh (79510)
12-07 18:04:40 UTC-03:00  denied   sign  infra  signature git                     local  confirm     ssh-keygen (79733)
```

`chaveiro log` shows times in local time, each with the offset from UTC it had at that
moment, so records from before and after a change to summer time read correctly. Where the
system cannot give an offset, the time is in UTC and ends in `UTC`. `chaveiro log --json`
and the log file keep UTC.

Besides the last entries, `chaveiro log` asks the agent to check the hash chain of the whole
audit log, every file it keeps, so that an entry edited or removed by a program of yours
shows ([why and how far](security.md#the-audit-log)). When the chain breaks, the entries are
printed as usual and the report goes to standard error, so that `--json` stays a stream of
entries, and the status is 1:

```text
$ chaveiro log -n 2
...
The audit log was changed after it was written: its hash chain breaks in 2 places.
  audit.jsonl line 41: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: 99be01aa77665544... (the line before it was edited, or lines between them were removed)
  audit.jsonl end: expected the newest line to hash to 7c0de1a29b4f6a13..., the one the agent wrote last | received: 3fa1c2d4e5f60718... (lines were cut off the end of the log, or it was replaced)
```

Each place names the file (`audit.jsonl`, or a rotated `audit.jsonl.1`), the line, the first
16 hex digits of the hash that line should carry and the one it carries; the system log has
the whole hash. A line that carries no hash after the chain began is reported as cut out, and
an end that is not the line the agent wrote last as cut off. An agent started before the
chain existed cannot check it, and `chaveiro log` says so and lists the entries. The check
reads the whole log, so it takes a moment on a log near its 10 MiB per file.

When a key has a certificate, `chaveiro ssh keys` adds a CERTIFICATE column (with `-` for a
key that has none): its principals (`any user` for none) and `until <time>` (`no end` for one that does not
end), `expired <time>`, `from <time>` for one not yet valid, or `unusable`, with times in
UTC. No key with a certificate, no column. `ssh keys --json`
carries the same as a `certificate` object on the key: `state` (`offered`, `expired`,
`not-yet-valid` or `unusable`), `problem`, and `details` with `key_id`, `serial`,
`principals`, `valid_after`, `valid_before` (absent for one that does not end) and the
authority's `authority` fingerprint. The texts the authority wrote have control and
direction-changing characters removed.

`chaveiro ssh keys --public` prints the public keys as `authorized_keys` lines. When no key
is served, `ssh keys` asks the agent why: when configured keys failed to load it says how
many and points at `chaveiro status` (the agent's notices about its protection or a
setting that needs a restart are not counted); when the vault is locked or logged out it
says to run `chaveiro vault unlock` or `chaveiro vault login`; otherwise it says to add a
key. `chaveiro status` ends with the same next step when no key is served, and leaves keys
that failed to load to its `problems` section.

`chaveiro ssh add <file>` serves an OpenSSH private key file. It writes a `[keys.<name>]`
table, named after the file unless `--name` gives a name, with `path` under your home
written as `~/…`, and `gate`, `retain` and `origins` only when you give them. It creates
the configuration and its folder when there are none, and keeps the rest of the file,
comments and line endings included. It prints what it wrote.

A file without a passphrase needs `--allow-unencrypted`: any program that reads it can use
the key. A public key, a missing file, a name another entry has, a key another entry serves
and a key type the agent does not sign with are refused, and nothing is written. A security
key file takes an entry with `source = "security-key"`, which you write yourself.

With the agent running, it does the write, under the rules of a
[reload](security.md#adding-a-key-file): an entry looser than the defaults opens the dialog.
With no agent running, the command writes the file itself and says how to start the agent.

`chaveiro ssh setup` prints the lines that point `ssh` at the agent: `IdentityAgent` for
`ssh`, and `SSH_AUTH_SOCK` for `ssh-add` and other programs that read only the
environment, which ignore `IdentityAgent`. Without `SSH_AUTH_SOCK`, `ssh-add -l` asks
another agent (on Windows, the OpenSSH service's) and does not list chaveiro's keys. `setx`
reaches terminals opened after it. It prints the git settings too, to sign commits with a
key the agent serves:

```sh
git config --global gpg.format ssh
git config --global user.signingkey "key::ssh-ed25519 AAAA..."   # a line of ssh keys --public
git commit -S
```

Printing needs no agent, so it cannot fill in the key.

To verify signatures, Git needs a file that says whose each key is. Without one,
`git log --show-signature` prints "gpg.ssh.allowedSignersFile needs to be configured" and "No
signature", for commits that are signed. Put one line per signer in it, the email address and
then the public key, and name it:

```sh
# ~/.ssh/allowed_signers holds lines such as:
# ana@example.com ssh-ed25519 AAAA...
git config --global gpg.ssh.allowedSignersFile "~/.ssh/allowed_signers"
git log --show-signature -1     # Good "git" signature for ana@example.com
```

The address is the one you trust the key for; Git shows it beside a good signature. `chaveiro
ssh setup --apply` does not write this file or the setting.

`chaveiro ssh setup --apply` shows what it would change, including every value it would
replace, asks once at the terminal (`--yes` answers) and then writes:

- a block between `# >>> chaveiro >>>` and `# <<< chaveiro <<<` at the top of
  `~/.ssh/config`, with `IdentityAgent` for every host. The next run replaces the block; the
  rest of the file, its permissions and its line endings stay. `ssh` uses the first value it
  finds, so this one wins over every `IdentityAgent` further down, also one under a `Host`
  or `Match`, or `none`. The command lists those lines. Files named with `Include` are not
  looked at;
- on Windows, your user's `SSH_AUTH_SOCK`, announced to running programs as `setx` does.
  Elsewhere it prints the line for your shell profile;
- git's global `gpg.format` and `user.signingkey`, when the agent serves one key or
  `--signing-key <name>` picks one;
- on Windows, git's `core.sshCommand` and `gpg.ssh.program`, naming the OpenSSH in
  `Program Files` when there is one and the one in `System32` otherwise.

The values it replaced are kept in `ssh-setup.json` in the state directory.
`chaveiro ssh setup --undo` puts them back and removes the block. A setting you changed
since is left as it is and named. Git's settings need git in `PATH`: without it the command
puts the rest back, names the ones it leaves and keeps their old values, so running it again
once git is there finishes the undo.

On Windows, both forms end by saying that [`[agent] openssh_pipe`](configuration.md#agent) is
on when it is, and with the [WSL steps](wsl.md#set-it-up) when a distribution is registered.

`chaveiro gui` asks the agent to open its [window](window.md). The agent starts
`chaveiro-gui` from beside its own executable, one at a time; a second `chaveiro gui`
brings the open one forward. In that window a field behind `cli_gate = "confirm"` needs no
dialog: the click is the confirmation ([why that is safe enough](security.md#the-agents-window)).

`chaveiro reload` applies a changed configuration without stopping: settings, keys and
policies. A file with a problem changes nothing and the problems are printed. A key that is
unlocked stays unlocked, unless its new policy forbids that. When the file loads but a key
or the vault it names did not, the report lists them and the command exits with 1, so a
script can tell a clean reload from one that dropped keys.

When the file loosens a key or a setting, the agent asks first, in its dialog only, with
one dialog for everything that loosens. The command says so before it waits, unless the
file does not read or parse, where no dialog can open and the agent's error is the whole
answer. It prints the refusal when the answer is no or does not come; the agent then keeps
the configuration in force, and the file keeps the edit. What counts as loosening, and what
the dialog asks for, is in [Reloading the configuration](security.md#reloading-the-configuration).

```console
$ chaveiro reload
If the edit loosens a key or a setting, approve it in the chaveiro dialog.
chaveiro: (reload): expected an approval of what it loosens in the dialog | received: the dialog was denied
The agent keeps the configuration in force. C:\Users\ana\AppData\Roaming\chaveiro\config.toml still holds the edit: run `chaveiro reload` to be asked again, or undo it.
```

### Stopping an agent that hangs

A command gives up on an agent that hangs instead of waiting with it. It waits 10 seconds
for the agent to take the connection, then 10 seconds for the answer; `vault sync` waits 20
minutes, enough for the agent's own limits on the server. A command that may open a dialog
or ask in the terminal (`ssh unlock`, `vault unlock`, `vault login`, `vault list`,
`vault get`, `reload`) has no limit once its request is sent: the dialog waits for you, and
each question ends after `agent.prompt_timeout`. Ctrl+C ends such a wait.

```console
$ chaveiro status
chaveiro: (agent at \\.\pipe\chaveiro-control): expected an answer within 10s | received: none; if it hangs, `chaveiro stop --force` ends it
```

On Windows, each command that gave up keeps one of the agent's four pipe instances taken
until the agent disconnects it, which a hung agent never does. After four, the next command
finds no free instance and says so after 10 seconds. Only ending the agent frees them. An
open [window](window.md#when-the-agent-does-not-answer) takes one of them at most: once its
request goes unanswered, it waits on that connection instead of asking again.

`chaveiro stop` needs the agent to answer. `chaveiro stop --force` asks the same way, and
ends the agent's process when the agent does not answer within 5 seconds, or says it is
stopping and still runs 10 seconds later. An agent that stops on request stops as usual,
keys locked first.

```console
$ chaveiro stop --force
The agent did not answer within 5s: ended its process, pid 25204. Its keys went with it.
```

The process is the one the kernel names as the listener of the control connection
(`GetNamedPipeServerProcessId` on Windows, `SO_PEERCRED` on Linux), held open from that
moment so its id cannot pass to another process. Nothing the agent writes, such as a pid
file, is trusted. Before ending it, the command reads the process's program name and ends
nothing unless it is `chaveiro-agent`: whatever created the pipe or socket may have exited
and left its id to an unrelated process. The kernel completes a connection even for an
agent that hangs, as long as the agent has a free pipe instance (Windows) or room in its
socket's queue (Linux).

- **Windows:** the process is ended with `TerminateProcess`, through a handle opened with
  `PROCESS_TERMINATE | SYNCHRONIZE` only, which is what the agent's
  [access list](security.md#the-agent-process) allows. When no pipe instance is free
  (clients of the hung agent took them all), the command looks among your processes for
  one running the `chaveiro-agent.exe` beside `chaveiro.exe`, by its full path. It ends
  that process only when exactly one runs; with none or several it ends nothing and says
  so.
- **Linux:** `SIGTERM` first, which gives the agent the chance to lock its keys and remove
  its sockets, then `SIGKILL` when it still runs 5 seconds later. Without a connection
  nothing is ended: the agent hides its program from your other processes, so only its
  name would be left to go by. The message says how to find and end it by hand.

`stop --force` prints no JSON, as `stop` does not. It exits with 0 when the agent is
gone or was not running, and with 1 when nothing could be ended.

`stop --force --ansi-code-page` prints what `stop --force` prints, result and failure, in
the Windows ANSI code page (the one `GetACP` gives, 1252 on a Western European system)
instead of UTF-8, and a letter that code page lacks becomes the nearest one it has or `?`.
It is for the one reader that decodes a pipe that way: the installer, whose log would show
`nÃ£o` for `não`. A terminal needs no option, and nothing else does either: a pipe carries
UTF-8, which `--json`, `vault get` and the tools that read them expect, and PowerShell and
`cmd` decode it with the console's OEM code page, not the ANSI one, so one setting could
not serve both readers. Off Windows the option changes nothing.

A forced end skips the agent's own shutdown. Its keys were in its memory and go with the
process. What it leaves:

- **The window** the agent started takes any secret it copied off the clipboard and closes
  within a few seconds, tray icon included; `chaveiro gui` on the next agent opens a new
  one. A window you started yourself stays and says the agent is not running. The dialog,
  if one was open, closes by itself.
- **The sockets** on Linux stay in place, and the next agent replaces them when it starts.
  Pipes on Windows go with the process.
- **The WSL relay** keeps running; its connections fail until an agent runs again.
- **The systemd unit** on Linux restarts an agent that `SIGKILL` ended (`Restart=on-failure`).
  To keep it stopped, run `systemctl --user stop chaveiro-agent` instead.
- **The audit log** has no `agent-stopped` lock for keys that were unlocked.

### Unlocking a key ahead

`chaveiro ssh unlock <key>` asks for the passphrase of a key file now, so that later
signatures find the key unlocked. The key is kept as its first signature would keep it:
for [`retain`](configuration.md#keysname), in the dialog for what you pick there, and never
longer than `max_retain`. `--for 1h` keeps it for less. It locks again on the events of
`relock_on`, and `chaveiro ssh lock` locks it at once.

```console
$ chaveiro ssh unlock work --for 2h
Passphrase for SSH key work (ED25519 SHA256:Xk3…): 
Unlocked work for 2h.
```

Unlocking is not signing: the key's `origins` still apply to every signature, and its
`gate` still asks before each one. With `gate = "none"` an unlocked key signs without
asking, which is what a machine without a graphical session needs.

`ssh unlock` refuses, and says why:

- a vault key: `chaveiro vault unlock` unlocks the vault and its keys;
- a key file without a passphrase: there is nothing to unlock;
- a [security key](configuration.md#security-keys), which its device signs for after a
  touch: it shows as `on device`;
- a [TPM key](#tpm-keys), which the TPM signs with and the agent never holds: it shows
  as `on device` too, and so does a [Secure Enclave key](#secure-enclave-keys);
- a key kept for no time, `gate = "passphrase"` or `max_retain = "never"`: each signature
  asks for the passphrase anyway;
- a `prompt = "gui-only"` key when only the terminal could ask.

Every unlock and refusal is an entry of the audit log, with `unlock` as the action.

### Without a graphical session

On a server over SSH, in a container or on a console, no dialog can open. Then the agent
asks in the terminal of the `chaveiro` command instead, for what has to be typed: the
passphrase for `ssh unlock`, the master password for `vault unlock`, `vault login`,
`vault list` and `vault get`, a login code, and the passwords of
[`vault keepass create` and `change-key`](#a-new-database-or-a-new-master-key). A new
password is typed twice; when the two differ, both are asked again. A question with a
yes or no answer is never asked there: a `vault get` under `cli_gate = "confirm"` asks
for the master password instead.

```console
$ chaveiro vault unlock
Master password for ana@example.com on https://vault.example.com: 
Wrong master password. Try again.
Master password for ana@example.com on https://vault.example.com: 
Vault unlocked: ana@example.com, 2 SSH keys at hand.
```

- A graphical session always wins: when a dialog can open, the agent asks there.
- The answer is read from the terminal itself (`/dev/tty`, or the Windows console), not
  from standard input, which may be a pipe. Nothing typed shows, except a login code.
- A wrong answer is asked again, three times in all, as in the dialog, and the same
  [`prompt_timeout`](configuration.md#agent) applies. When it runs out, the prompt ends by
  itself: echo comes back, nothing typed is sent, and the command exits with status 1 and
  the agent's reason.
- Ctrl+D refuses the question. Ctrl+C ends the command, with status 130, and leaves the
  terminal as it was.
- Without a terminal (a cron job, a pipeline with no terminal at all) nothing is asked,
  and the command fails as before with "no way to ask".
- A vault whose source no baseline you approved names, such as a server or a database
  you just pointed it at, prints the dialog's warning first and then asks you to type a
  word before it asks for the secret: the vault's name beside several vaults, `yes`
  otherwise. Enter, or anything else, ends the question and nothing more is read. The
  word is a pause to read the warning, not an approval: the password you type after it
  still approves nothing, and the vault's syncs stay refused
  ([why](security.md#reloading-the-configuration)).

```console
$ chaveiro vault unlock
Warning: no configuration you approved names this vault, which reads https://vault.example.net.
Type the secret only if you added this vault yourself.
Type yes to go on, or press Enter to stop: yes
Master password for ana@example.com on https://vault.example.net:
```

  A `chaveiro` older than the step cannot take it. The agent asks it nothing and the
  command fails, saying to update chaveiro or to answer in the agent's dialog.
- `chaveiro vault approve [<vault>]` is what does approve such a source without a
  dialog. It lists each vault and the source it would approve, then asks for the master
  password of the vault that sealed the baseline, and approves only when that password
  matches the key that verified the baseline. It works only after this run has unlocked
  that vault. Otherwise it refuses and says why: the baseline is not checked yet, was
  sealed by a key file, or the sealing vault's own source changed. A wrong password
  approves nothing, and a display that can open a dialog gets the dialog instead.
  [Security](security.md#reloading-the-configuration) has the reasoning.

Signatures are not asked for in a terminal: `ssh` and `git` talk to the agent, not to a
terminal of yours. With no dialog they are refused; `chaveiro status`, `chaveiro log` and
the agent's own log say so and point to `chaveiro ssh unlock`.

### The vault

These commands need a [`[vault]` section](configuration.md#vault) that names the server
(or, [for a database file](#a-keepass-database), the file). With
[several vaults](configuration.md#several-vaults), `--vault <name>` picks the one a command
acts on, by the name of its `[vaults.<name>]` table (`default` for a `[vault]` table).
Without it they act on the one called `default`, or on the only one, except
`chaveiro vault lock`, which locks them all. When that vault did not open at start, they
fail with the reason rather than act on another vault. `--vault` goes with every `vault`
command that acts on a vault, `vault keepass change-key`, `vault keepass settings` and `vault quick-unlock`
included, and with `ssh new` and `ssh import`, which write to the vault it names. It does
not go with `vault generate` and `vault keepass create`, which need no open vault, nor
with `status`, which lists every vault. `vault list` lists the items of one vault: the one
`--vault` names, or the default one; run it once per vault to see them all.

```console
$ chaveiro vault unlock --vault work
Type the master password in the chaveiro dialog.
Vault unlocked: ~/work.kdbx, 1 SSH key at hand.

$ chaveiro vault list --vault work
```

An agent older than names (one whose `status --json` does not list `vault-names` under
`capabilities`) serves one vault, called `default`. `--vault default` works with it;
another name is refused before the command's request is sent, since that agent would act
on its one vault instead.
The master password goes to the agent, never through the command's arguments: the agent
opens its dialog, or asks in the terminal when no dialog can open, and the command waits
for the outcome. Ctrl+C closes the dialog. Beside several vaults, the terminal prompt names
the vault on a line of its own first (`Vault: work`), as the dialog does; with one vault it
does not.

```console
$ chaveiro vault login ana@example.com
Type the master password in the chaveiro dialog. It asks for a code next if the account needs one.
Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.

$ chaveiro vault lock
The vault is locked.

$ chaveiro vault
vault https://vault.example.com
  state     locked
  account   ana@example.com
  ssh keys  2 SSH keys served

$ chaveiro vault unlock
Type the master password in the chaveiro dialog.
Vault unlocked: ana@example.com, 2 SSH keys at hand.
```

`vault login` downloads the vault and keeps an encrypted copy on this device, so later
unlocks work offline. The email can come from `email` in `[vault]` instead. A second step
is asked for in a dialog of its own: the code of an authenticator app, a code the server
emails, the one-time password of a YubiKey, or the code it emails to confirm a device it has
not seen. For a YubiKey, touch the key while the dialog is up: it types the password and
presses Enter. An account with several of these is asked for the first of them in that order.
Duo is not supported.

An account whose only second step is a security key (WebAuthn: FIDO2, or a key registered
with `webauthn` in the web vault) logs in too. After the master password the dialog names
the server's relying party and says to touch the key; press Log in and touch it. It needs a
display, and a key that signs with a touch alone. chaveiro asks a key only for the host of
the configured server, so a server behind another name than its web vault is refused. A key
registered through the old U2F standard does not work: register it again. The web vault and
the server have to be on the same origin, which they are with the official cloud and with
Vaultwarden. With an authenticator app, an email code or a YubiKey password on the account as
well, chaveiro asks for that instead.

A login is refused before anything is sent when the server offers weaker key derivation
settings than this device knows for the account: a server that lies about them would get
a password hash that is cheap to guess. A first login on this device, with nothing to
compare with, is refused the same way when the server offers PBKDF2 below the recommended
600,000 iterations. `--accept-kdf-change` goes on, for the case where the account uses
those settings because you set them in the web vault.

### A KeePass database

When `[vault]` names a KeePass database file, the vault has no account. `chaveiro vault`
says so, and shows the file where it shows a server otherwise:

```console
$ chaveiro vault
vault ~/work.kdbx
  state     locked
  source    KeePass database
  ssh keys  2 SSH keys served
```

An agent older than the writes names the source `KeePass database, read only` and refuses
them.

`vault unlock`, `lock`, `list`, `get`, `ssh keys` and `ssh unlock` work as for an account.
In place of `synced`, a `read` line says when the file was last read: the agent reads it
again by itself when it changes, and a `reload` line says why when that failed. There is
no login to renew. A file that is missing or cannot be read shows as
`unavailable`, with the reason on a `why` line, not as `logged out`.

The commands that need an account on a server are refused, in the same words as the
agent's own refusal, with status 1 and before anything is typed: `vault login` (also
`--api-key`), `logout` and `sync`. [Quick unlock](#quick-unlock) works as for an account.

```console
$ chaveiro vault login
chaveiro: (vault ~/work.kdbx): expected a vault with an account on a server to log in | received: a KeePass database file
```

`vault add`, `edit`, `rm`, `restore`, `ssh new` and `ssh import` change the file, after
the dialog every write asks, and so do the [folder commands](#folders-of-a-keepass-database).
What the first ones do there:

- `add` and `edit` take logins and secure notes. The name is the entry's title, the
  user name, password and notes its own strings, the first address its `URL` and the
  others `KP2A_URL`, `KP2A_URL_1` and so on, a one-time code its `otp` string (an edit
  of it also fixes the other strings that define a code, as
  [configuration](configuration.md#a-keepass-database) says), and a
  custom field a string, protected when it is hidden. Everything else on the entry
  (attachments, history, icons, custom data, settings of other clients) is left as it was.
  An edit adds the entry as it was to its history, within the database's
  `HistoryMaxItems` and `HistoryMaxSize`, and sets its modification time.
- They take cards and identities too. KeePass has no such types, so the entry gets a
  string `chaveiro.type` set to `card` or `identity`, and one string per field, named as
  below; KeePassXC and KeePass 2 show them as the entry's attributes and keep them through
  their own edits. The card number, the security code and the identity's social security,
  passport and licence numbers are protected strings. An empty field has no string, and
  an edit that empties one removes it. An entry without `chaveiro.type`, whatever strings
  it has, stays a login or a note.

  | Card field | String | Identity field | String |
  |---|---|---|---|
  | cardholder | `Cardholder` | title | `Personal title` |
  | brand | `Brand` | first, middle, last name | `First name`, `Middle name`, `Last name` |
  | number | `Card number` | user name | `UserName`, the entry's own |
  | expiry month, year | `Expiry month`, `Expiry year` | address | `Address 1`, `Address 2`, `Address 3` |
  | security code | `Security code` | city, state, postal code, country | `City`, `State`, `Postal code`, `Country` |
  | | | company, email, phone | `Company`, `Email`, `Phone` |
  | | | SSN, passport, licence | `Social security number`, `Passport number`, `License number` |

  A custom field of a card or an identity cannot take one of its kind's string names.
- A folder is the entry's group, named by its path below the root group with `/` between
  the names, as `vault list` shows it: `--folder Work/Servers`. At each level the first
  group of that name is taken, and the groups the path lacks are made, so a new folder
  needs no step of its own. `edit --folder` moves the entry to that group, and
  `--no-folder` to the root group. As in KeePassXC's command line, a `/` always separates
  two names, so a group whose own name holds a `/` cannot be named; a path into the
  recycle bin is refused. A program that saved meanwhile and made the same group keeps it:
  the write puts the entry there rather than making a second one.
- `rm` moves the entry to the recycle bin when the database has one turned on. Without
  one, it deletes the entry and records it as deleted, and `restore` cannot bring it back.
  The agent knows which before it asks: the dialog and the terminal prompt then say
  "Delete for good" instead of "Move to trash", the answer says the entry cannot be
  restored, and `--json` has `"deleted_for_good": true`. `vault status --json` has
  `"trash_deletes_for_good": true` while the database is unlocked, which is how the window
  words its trash button and its waiting line before the dialog opens. `restore` takes an
  entry out of the bin. An entry already in the bin cannot be trashed again.
- `ssh new` and `ssh import` store the key as an attachment named after its algorithm
  (`id_ed25519`), with a `KeeAgent.settings` attachment that allows its use and leaves it
  out of the clients' own "add at open" and "remove at close" handling, which the
  agent's policy replaces. The key is stored in OpenSSH format without a passphrase, since
  the database is what encrypts it: an imported key file is decrypted with its passphrase
  first, and the passphrase is not kept. It goes in the database's root group, or in the
  group `--folder Work/Servers` names, made with its parents when missing.
  `vault edit <entry> --type ssh-key` changes its title, notes, group
  (`--folder Work/Servers` moves it) and the policy it carries (see
  [Editing an SSH key item](#editing-an-ssh-key-item)); the key and
  `KeeAgent.settings` attachments stay byte for byte as they were.
- Refused, naming the reason, with the file untouched: a favorite, a
  checkbox or linked custom field, a field name that is empty, repeated or one of the
  entry's own (`Title`, `UserName`, `Password`, `URL`, `Notes`, `otp`, `chaveiro.type`),
  an edit of an entry in the recycle bin (restore it first), a file that reads but cannot
  be written back as it was (an attachment reference to no attachment, say), and a file
  you made read-only (no write permission, or the read-only attribute on Windows): make it
  writable and run the command again. A KDBX 3.1 file is written as KDBX 3.1, with the
  attachments it keeps in its XML, and never turned into KDBX 4.
- Not done here: making a group on its own (a group is made only when an entry's folder
  path needs it). Do that in KeePassXC or KeePass 2; the agent reads the file again after
  it saves. The [settings](#settings-of-a-keepass-database) have their own command.

Each save is atomic and checked, and meets another program's save the way
[the security notes](security.md#saving-a-keepass-database) describe: it keeps both changes, or it
stops, writes nothing and names the fields both touched. The agent reads the file again
by itself, so look at the entry and run the command again.

#### Folders of a Bitwarden account

An account's folder is only a name, and has no folder above it and no trash. A `/` in a
name (`Work/Mail`) is how clients show one folder under another; the two stay separate
folders, and renaming `Work` leaves `Work/Mail` as it is. `vault folder list`, `create`,
`rename` and `remove` work as below; `move`, `restore`, `--trash` and `--into` are refused,
`not-a-keepass-database`.

```console
$ chaveiro vault folder create Work/Mail
Approve the change in the chaveiro dialog.
Made the folder Work/Mail.

$ chaveiro vault folder remove Work/Mail
Approve the change in the chaveiro dialog.
Deleted the folder Work/Mail; its 3 items are kept, in no folder.
```

`remove` deletes the folder and no item: the server takes the items out of it. The folder
cannot be brought back, so the dialog says that and starts on Deny. A new name is refused
when it is empty, starts or ends with a `/`, or is one a folder already has. `--json` has
`"items_kept": true` for a removal.

#### Folders of a KeePass database

A folder is a group. `vault folder list` shows the groups below the root group, with the
number of entries each holds, the ones in the groups below it included, and `--trash` shows
the groups in the recycle bin instead. Empty groups are listed too, which `vault list`,
that shows folders only through the entries in them, cannot do. `--json` prints `path`,
`items` and, for a group in the bin, `"trashed": true`.

```console
$ chaveiro vault folder list
FOLDER        ITEMS
Home          1
Work          3
Work/Servers  1
```

`create <name>` makes a group at the top level, or in the group `--into` names. It and the
other four change the file, after the dialog every write asks (one click with
`cli_gate` at `confirm` or `none`, the master password with `master`; the dialog names the
folder and what the change does to it and to what it holds). Each is recorded in the audit
log as a write, with the folder's path as its subject and the group's id as its subject id.

```console
$ chaveiro vault folder rename Work/Servers Racks
Approve the change in the chaveiro dialog.
Renamed the folder Work/Servers to Work/Racks.

$ chaveiro vault folder move Work/Racks --into Home
Approve the change in the chaveiro dialog.
Moved the folder Work/Racks to Home/Racks.

$ chaveiro vault folder move Home/Racks --top-level
Approve the change in the chaveiro dialog.
Moved the folder Home/Racks to Racks.

$ chaveiro vault folder remove Racks
Approve the change in the chaveiro dialog.
Moved the folder Racks and its 1 item to the recycle bin; `chaveiro vault folder restore Racks` brings it back.

$ chaveiro vault folder restore Racks
Approve the change in the chaveiro dialog.
Brought the folder Racks back from the recycle bin; it is now Racks.
```

- A folder is named by its path below the root group, as `vault folder list` and an item's
  folder show it, or by its id. A slash at either end is ignored, and a path that matches
  no group exactly matches one that differs in letter case. A path that two groups have
  (another program can make them) is refused, with the groups' ids: name one by its id.
  As in an item's folder, a `/` always separates two names, so a group whose own name
  holds a `/` is named by its id only. `restore` names a group in the recycle bin by its
  path below the bin, which the bin's own name does not belong to.
- `rename` takes the new name, one name and not a path. It is refused when the name is
  empty, holds a `/`, is the folder's own name, or is one a group beside it has.
- `move` takes `--into <folder>` or `--top-level`, one of them. It is refused into the
  folder itself or a folder below it, when the folder is already there, and when a group
  of that name is there already. `--to` stays with `vault move`, which names a vault; its
  `--into` there names an item, not a folder.
- `remove` moves the group and everything in it to the recycle bin when the database has
  one turned on, as KeePassXC does. Without one it deletes them for good and records the
  deletion, so that other programs delete them too when they merge. The agent knows which
  before it asks: the dialog then reads "Delete the folder ... and its items for good?"
  instead of "Move the folder ... and its items to the trash?", the answer says it cannot
  be restored, and `--json` has `"deleted_for_good": true`. A group that holds the
  recycle bin itself is refused. So is a group that holds an SSH key item a `[keys.<name>]`
  entry names, `named-by-entry`: removing it would take the key out of service, so change
  the entry first, as for `vault rm`. Renaming or moving a folder cannot break an entry,
  since an entry names its item by id, fingerprint or item name, never by folder.
- `restore` takes a group out of the recycle bin, back to the group it was in when the
  file records that (KDBX 4.1 and later, when the group was removed here or in a program
  that records it), and to the top level otherwise or when that group is gone.
- The write meets another program's save as [every write does](security.md#saving-a-keepass-database):
  it applies to the file as it is now, and stops, writing nothing, when the other program
  changed what this change also touches. A rename stops when the group's name was changed
  meanwhile to another one, a move when the group was moved elsewhere, binned or
  deleted, or the group it goes into was binned or deleted, a removal when the group was
  binned or deleted, and a removal for good also when what the group holds changed.

The reasons a refused folder command gives: `not-a-keepass-database`, `folder-not-found`,
`folder-not-trashed` (a restore of a group that is not in the bin), `folder-trashed` (a
change of a group in the bin; restore it first), `ambiguous-folder`, `invalid-folder-name`,
`invalid-folder` (a move into the group itself or one in it, or a group without a UUID of
its own), `nothing-to-change`, `name-taken`, `named-by-entry` and `unavailable`.
An agent older than the folder commands answers that it does not know the request,
before it opens a dialog; restarting it fixes that. `status --json` lists
`vault-folders`, `vault-folder-rename`, `vault-folder-move`, `vault-folder-remove` and
`vault-folder-restore` under `capabilities`.

#### Emptying the trash
`vault trash empty` deletes everything in the trash for good. `vault trash delete <item>`
deletes one trashed item of a Bitwarden account. The agent's dialog opens first and says
what goes, with no way to bring it back. It starts on Deny, and the master password is
asked as for any write where the vault's CLI gate says so.

```
$ chaveiro vault trash empty
Emptied the recycle bin: deleted 3 items and 1 folder for good; nothing can restore them.
```

In a KeePass database the entries and groups in the recycle bin go, and what they hold. The
group that is the bin stays, empty. The file records each deletion, as KeePassXC does when
it empties its bin, so a program that syncs the file deletes them too instead of bringing
them back.

In a Bitwarden account the personal items in the trash go. An organization's items stay,
and the answer counts them. An item with the master password re-prompt makes the dialog ask
for the password. The vault syncs once you answer, and if an item was restored or removed
meanwhile nothing is sent. Above 500 items the delete goes in several requests; an error
says how many were deleted before it.

- A trash with nothing to delete, or a database without a recycle bin, is refused before
  any dialog: `nothing-to-empty`.
- On a KeePass database the write meets another program's save as
  [every write does](security.md#saving-a-keepass-database), and stops, writing nothing,
  when entries or groups were moved to the bin or changed in it after the file was read:
  look at the bin again, then empty it.
- It deletes what the dialog counted and nothing else. A bin that holds other items or
  folders than the ones counted, or an item that left the trash, is refused with the reason
  `conflict` and nothing is deleted.
- It is recorded in the audit log as a write with the purpose `empty trash` and the vault,
  or `delete` and the item for `trash delete`.
- `trash delete` is refused for a KeePass database with `not-a-server-account`.
  An agent older than a command answers that it does not know the request; `status --json`
  lists `vault-trash-empty` and `vault-delete` under `capabilities`, and a Bitwarden account
  needs both.

#### Earlier versions of an entry
An entry of a KeePass database keeps the versions it had before each edit, as its history.
`vault history <item>` lists them, oldest first, with the time each was saved (local time,
with its offset from UTC) and the fields it differs from the entry in. It never prints a
value: a version holds old passwords, and the list says only that the password differs, not
what it was. `--json` has the same, with `"differs": [{"field": "password"}]`; a custom field
or an attachment also has its `name`.

```
$ chaveiro vault history build-server
VERSION  SAVED                          DIFFERS IN
1        2026-11-02 09:41:07 UTC-03:00  password
2        2026-11-20 16:12:55 UTC-03:00  user name, password
```

`vault history restore <item> <number>` brings version `<number>` back: the entry takes its
fields, and the entry as it is now goes into its history first, as the last version, so
restoring that one undoes the restore. `vault history remove <item> <number>` deletes that
version for good; without a number, it deletes every version. Numbers count from 1, the
oldest, as the list shows them, and change when a version is deleted.

The agent's dialog opens first, as for any write. A restore names the item, the version and
which fields change, never their values. A removal says how many versions go, for good, and
with the passwords in them; it starts on Deny.

- An item literally named `restore` or `remove` is given by its id (or the start of it).
- A restore of a version that equals the entry, an item with no versions, and a number
  outside the list are refused before any dialog: `nothing-to-change`, `no-history`,
  `unknown-version`. The message names how many versions the item has.
- The write meets another program's save as [every write does](security.md#saving-a-keepass-database).
  A restore stops, writing nothing, when the entry was edited, binned or deleted meanwhile,
  or the version is no longer there; a removal when the entry was deleted or the version
  is no longer there. What the other program changed elsewhere stays.
- The agent reads the item's versions again once you answer. When they are not the ones the
  dialog named (another save pushed the oldest one out, or another removal came first, so
  the number would name a different version), it refuses with the reason `conflict` and
  changes nothing: list the versions again.
- It is recorded in the audit log as a write with the purpose `restore history`,
  `delete history version` or `delete history`, naming the item and no value.
- A Bitwarden account has no such command: the agent refuses with `not-a-keepass-database`.
  An agent older than the commands answers that it does not know the request; `status
  --json` lists `vault-history`, `vault-history-restore` and `vault-history-remove` under
  `capabilities`.

#### Settings of a KeePass database

`vault keepass settings` with no option shows the database's key derivation, cipher,
compression, name, description, recycle bin and history limits. It prints no secret, and
`--json` has the same with the numbers apart: the memory is `kdf_memory_kib`, exact to the KiB, and the same field takes it back. With an option it changes them, in one
write:

```
$ chaveiro vault keepass settings
Database:       /home/ana/vault.kdbx
Format:         KDBX 4.0
Name:           Home
Description:
Cipher:         aes256
Compression:    gzip
Key derivation: Argon2id, 64 MiB, 10 passes, 2 lanes
Recycle bin:    on, in Recycle Bin
Versions kept:  10
History size:   6 MiB
$ chaveiro vault keepass settings --kdf-memory 128 --history-max-items 20
Changed key-derivation, history-max-items of /home/ana/vault.kdbx.
```

| Option | Sets | Accepted |
| --- | --- | --- |
| `--name <text>`, `--description <text>` | the database's name and description | any text |
| `--cipher <name>` | the cipher | `aes256`, `chacha20`, `twofish` (stock KeePass 2 opens a Twofish file only with its TwofishCipher plugin) |
| `--compression <name>` | the compression | `gzip`, `none` |
| `--kdf <name>` | the key derivation function | `argon2id`, `argon2d`, `aes-kdf` |
| `--kdf-memory <size>` | Argon2 memory | 1 to 1024 MiB; `64` is MiB, `1536KiB` is KiB |
| `--kdf-iterations <n>` | Argon2 passes | 1 to 1024; memory in MiB times passes is at most 32768 |
| `--kdf-parallelism <n>` | Argon2 lanes | 1 to 64 |
| `--kdf-rounds <n>` | AES-KDF rounds | 60000 to 1000000000 |
| `--kdf-defaults` | start from KeePassXC's defaults: Argon2id, 64 MiB, 10 passes, 2 lanes | |
| `--recycle-bin on\|off` | whether deleting moves an entry to the recycle bin | `on`, `off` |
| `--recycle-bin-group <path>` | the folder that is the recycle bin | a folder of the database, below the top level and outside the current bin; see below |
| `--history-max-items <n>` | versions an entry keeps | 0 to 100000, or `none` |
| `--history-max-size <MiB>` | MiB of versions an entry keeps | 0 to 1024, or `none` |

A key derivation option changes the one the file has: `--kdf-memory 128` on an Argon2id
file keeps its passes and lanes. Moving from AES-KDF to Argon2 starts from KeePassXC's
Argon2 defaults, plus the numbers given; moving to AES-KDF needs `--kdf-rounds`. A number
the function does not use (`--kdf-rounds` on Argon2, `--kdf-memory` on AES-KDF) is
refused. Anything outside the table is refused before any
dialog with the reason `invalid-setting`, naming the value and what is accepted. These are
the limits chaveiro opens a file with, so a database it writes always opens again. A file
that already has a weaker key derivation than the limits allow keeps it unless you change
it. This change has no window; it is the command line only.

- **Loosening asks for the master password.** A change that lowers the memory, the passes,
  the lanes or the AES-KDF rounds, that moves Argon2id to Argon2d or Argon2 to AES-KDF,
  or that moves from AES-KDF to Argon2 with any value under KeePassXC's defaults (10
  passes, 64 MiB, 2 lanes), makes the database cheaper to guess a password for: the
  numbers of the two functions do not compare, so only the defaults count as a raise
  across them. The dialog says so and asks for the master password, whatever the vault's
  CLI gate says; the agent derives the key
  again from what you type and compares it in constant time, and never keeps it. Raising
  the key derivation, and every other setting, is a click on Save. A program that can click
  the dialog cannot weaken the file.
- **The dialog shows each change** as `setting: from -> to`, and says `(loosens)` on those
  that ask for the password. It starts on Cancel.
- A request that changes nothing is refused before any dialog: `nothing-to-change`.
- The agent reads the settings again once you answer. When they are not the ones the dialog
  showed, or another program saved a setting meanwhile, it refuses with the reason
  `conflict` and writes nothing; show the settings again. A save by another program of
  something else is kept, as for [every write](security.md#saving-a-keepass-database).
- A lower history limit deletes the older versions of an entry the next time that entry is
  saved, not at once; the answer says so.
- A KDBX 3.1 file keeps AES-KDF: Argon2 needs KDBX 4, and the agent refuses it with
  `invalid-setting`. The file stays KDBX 3.1.
- **`--recycle-bin-group <path>` makes another folder the recycle bin.** The path is the
  one `vault folder list` prints (`Archive/Bin`; the folder's id works too), and the
  settings show it as `Recycle bin: on, in Archive/Bin`, so what is shown goes back
  unchanged. The folder has to exist: no folder is made, and a database that names none
  still makes `Recycle Bin` when something is first deleted. It is a click, not a
  loosening: it makes no password cheaper to guess. What the old bin holds stays where it
  is, as KeePassXC leaves it: nothing is moved or deleted, the old group is an ordinary
  folder from then on, and its items are no longer in the recycle bin, so `vault trash
  empty` does not touch them. The dialog and the answer say so. Refused before any dialog:
  the top level, which is the root group (`invalid-setting`); a folder inside the current
  bin (`folder-trashed`), because the old bin would then hold the new one and could not be
  taken out of the database, so `vault folder restore` it first; a name no folder has
  (`folder-not-found`) or that several have (`ambiguous-folder`, name one by its id). A
  folder that already is the bin is `nothing-to-change`; one above it is accepted. If
  another program renames, moves, deletes or puts the folder in the bin
  while the dialog is open, or changes the bin itself, the write is refused as a
  `conflict`. `--recycle-bin off` stops using the bin without choosing another.
- It is recorded in the audit log as a write with the purpose `change database settings`
  and the names of the settings, never a value.
- A Bitwarden account has no such command: the agent refuses with
  `not-a-keepass-database`. An agent older than the command answers that it does not know
  the request; `status --json` lists `vault-keepass-settings` and
  `vault-keepass-settings-set` under `capabilities`.

#### A new database or a new master key

`vault keepass create <file>` makes a new, empty database. It needs no `[vault]` section
and no unlocked vault. It prints the `[vault]` table that serves the database, or a
`[vaults.<name>]` one when the agent already has a vault ([several
vaults](configuration.md#several-vaults)); with
`--save`, the agent adds that table itself and opens the database at once, after you
approve it in its dialog ([Setting up the first vault](security.md#setting-up-the-first-vault)).
`--save` is refused, before anything is made, when the agent already has a vault. If you
deny the dialog or none can open, the database stays and the lines to add are printed. The agent's dialog asks for the new master password twice and
sends it only once both match; the file is KDBX 4 with KeePassXC's settings (AES-256,
Argon2id with 64 MiB, 10 passes and 2 lanes), opens in KeePassXC and KeePassXC opens it.
With `--key-file <file>` the database also needs that key file: a file that exists is
used as it is, and a missing one is made, a random key in KeePassXC's XML format. Keep a
copy of a key file made this way: the database does not open without it.

```console
$ chaveiro vault keepass create ~/work.kdbx --key-file ~/work.keyx
Type the new database's master password twice in the chaveiro dialog.
Created the KeePass database /home/ana/work.kdbx (Argon2id with 10 iterations, 64 MiB and parallelism 2).
Made the key file /home/ana/work.keyx. Keep a copy somewhere safe: without it the database does not open.
For the agent to serve it, put these lines in the configuration and restart the agent:
[vault]
kind = "keepass"
path = "/home/ana/work.kdbx"
key_file = "/home/ana/work.keyx"
```

A file that is already there is never replaced, and the folder has to exist. Relative
names are taken from the directory the command runs in.

`vault keepass change-key` changes the master key of the database the vault is. The
vault has to be unlocked. The dialog asks for the current master password, then for the
new one twice. `--keep-password` keeps the password, and with it `--key-file <file>` or
`--no-key-file` has to say what changes: `--key-file` names the key file the database
needs from now on (made when missing, as above), `--no-key-file` drops the one it has.
The file is saved under the new key the way every save is, and is opened again with the
new key before it replaces the old one. A database another program saved since the
unlock is the one that gets the new key, with what that program wrote.

Afterwards the agent holds the new key: the vault stays unlocked, and the next unlock asks
for the new password. [Quick unlock](#quick-unlock) turns off, since it sealed the old
key; turn it on again. When the key file is another than the configuration's `key_file`,
the command says how to change `key_file` in the database's table: until you do, a restarted
agent opens the database with the old key file, which no longer opens it.

```console
$ chaveiro vault keepass change-key
Type the current master password in the chaveiro dialog, then the new one twice.
Changed the master password of ~/work.kdbx.
Quick unlock is off: it held the old key. `chaveiro vault quick-unlock enable` turns it on again.
```

### Quick unlock

On Windows, the vault can unlock with Windows Hello (face, fingerprint or PIN) instead of
the master password. It turns off after 14 days by default (`quick_unlock_max_age` in
[`[vault]`](configuration.md#vault)), counted from the last time you typed the master
password, and when you log out; then you turn it on again. The unlock dialog starts Windows
Hello as it opens; cancel the Windows Hello prompt to type the master password instead.
Read [what quick unlock gives up](security.md#quick-unlock) before you turn it on.

On a Mac it is Touch ID, asked by the agent in the system's own sheet, with a Secure Enclave
key made per vault ([how](security.md#quick-unlock-with-touch-id)). `enable` there says the
Touch ID words instead, asks for the master password in the dialog, and then asks for Touch
ID once to check the key; the rest is as below with "Touch ID" for "Windows Hello".

With `quick_unlock_login_password = true` ([`[vault]`](configuration.md#vault), Touch ID
only) the key also opens with the Mac's login password. The words `enable` and the dialog
say then are "Any fingerprint enrolled on this Mac, and anyone who knows its login
password, unlocks the vault without the master password. A new fingerprint no longer turns
quick unlock off." The status gets a `login password` row, which also says when the key held
was made with the other setting; turn quick unlock on again to make a new key:

```console
$ chaveiro vault quick-unlock
quick unlock
  state           on
  expires         in 13d 23h; then it is off until turned on
  max age         14d
  login password  set to on, but the key held is off; turn quick unlock on again to apply it
  here            Touch ID is ready
```

```console
$ chaveiro vault quick-unlock enable
Quick unlock opens the vault with Windows Hello.
  - Your Windows PIN also unlocks the vault.
  - Any program you run can ask Windows Hello for the key; a face needs no click. Approve only while chaveiro's banner shows.
  - It turns off after 14 days and at logout until turned on again.
Turn quick unlock on? [y/N] y
Type the master password in the chaveiro dialog, then pass Windows Hello.
Quick unlock is on: the vault unlocks with Windows Hello. It turns off in 14d; turn it on again with the master password.

$ chaveiro vault quick-unlock
quick unlock
  state     on
  expires   in 13d 23h; then it is off until turned on
  max age   14d
  here      Windows Hello is ready

$ chaveiro vault quick-unlock disable
Quick unlock is off and its Windows Hello key is deleted.
```

`enable` needs an unlocked vault. It asks at the terminal first; `--yes` skips that
question and still prints the warning. The agent's dialog then shows the warning again,
takes the master password and has Windows Hello make its key, which can take up to three
Windows Hello prompts. It never asks in a
terminal, and needs chaveiro's own dialog in a graphical session. `status` (the default)
says why quick unlock cannot run here: Windows Hello not set up, a remote desktop session,
or "not supported on this system yet" on other systems than Windows, macOS and Linux. `disable`
works locked or unlocked.

On Linux the mechanism is [a PIN that the TPM checks](security.md#quick-unlock-with-a-tpm-pin):
`enable` has the agent's dialog ask for a new PIN twice and then for the master password,
and an unlock asks for the PIN, falling back to the master password when the dialog is
closed. It needs a TPM 2.0 and access to `/dev/tpmrm0` (the `tss` group).

### Logging in with a personal API key

Where the second step cannot be answered, on a server with no mailbox at hand or for an
account with a second factor chaveiro does not support, log in with the account's personal
API key. The web vault shows it under Account settings, Security, Keys. It stands in for the
email and the second step; the master password is still asked, as for any login.

```console
$ chaveiro vault login --api-key
API key client_id: 
API key client_secret: 
Master password for ana@example.com on https://vault.example.com: 
Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.
```

- At a terminal both halves are typed, or pasted, without echo. Otherwise standard input
  gives them as two lines, `client_id` first: `chaveiro vault login --api-key < key.txt`
  for a file only you can read. The key is never a command argument, where other users
  could see it in the process list.
- Nothing is read while the session holds: the command says you are logged in.
- The server checks the key before the master password is asked, so a wrong key costs
  nothing to type. A key of an organization is refused, and so is a key of another account
  than the one on the device: log out first.
- The agent keeps the key [beside the session](security.md#the-vault) and uses it to log in
  again when the session runs out, so the device does not need a new login every few
  weeks. `chaveiro vault` shows `login  personal API key` then. `vault logout` deletes it.

### Logging in with single sign-on

For an account that signs in through its organization's identity provider and also has a
master password:

```console
$ chaveiro vault login --sso
Sign in in the web browser the agent opens, then type the master password in the chaveiro dialog.
Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.
```

- The agent opens the server's sign-in page and waits five minutes on loopback for the
  browser to come back. Then it asks for the code of the second step, if the server wants
  one, and for the master password.
- The official server needs the organization's SSO identifier:
  `chaveiro vault login --sso acme`. Vaultwarden ignores it. chaveiro is tested against
  Vaultwarden only.
- The browser runs where the agent runs, on the same desktop: there is no single sign-on
  over SSH. The ports are 8065 to 8070, the ones the server registers, so one of them has
  to be free.
- A second step by authenticator app, YubiKey or security key works; one by email does not yet.
- An account with no master password (trusted devices, Key Connector) cannot be opened.
- When the session ends, log in again the same way. `chaveiro vault` shows
  `login  email and master password`.

A signature with a key of a locked vault asks for the master password the same way, so
unlocking ahead is a convenience, not a requirement. A vault key is at hand exactly while
the vault is unlocked: `chaveiro vault lock` locks all of them, and so does
`chaveiro ssh lock` when it names one. `chaveiro vault logout` removes the offline copy
and the session; the keys of the vault are no longer served.

The agent brings the vault from the server after each unlock and every
[`sync_interval`](configuration.md#vault) while it stays unlocked, so a key added in the
web vault shows up by itself. `chaveiro vault sync` does it now and waits for the result.
Signatures go on while the server answers. A locked vault is not synced: the answer is
checked against the vault's own keys, which a locked vault does not have. When a sync
fails the copy on the device stays in use, and `chaveiro vault` says how old it is and
what went wrong:

```console
$ chaveiro vault
vault https://vault.example.com
  state     unlocked
  account   ana@example.com
  ssh keys  2 SSH keys served
  synced    2h 5m ago
  sync      failed: (server connection): expected an answer in time | received: a timeout
```

`chaveiro vault` also warns about the account's key derivation. PBKDF2 with fewer
iterations than recommended gets a `warning` line after each unlock, login and sync, until
you raise the iterations in the web vault's security settings. When a login or sync takes
new key derivation settings from the server, a second `warning` line says so until the
vault is next locked. A logout clears both.

```console
  warning   the master password is stretched with PBKDF2 at 5000 iterations, fewer than recommended; raise them in the web vault's security settings
  warning   the server's key derivation settings changed, and this device now uses them
```

#### Items

`chaveiro vault list` shows the items of the vault, without the ones in the trash and
without any secret. A search after it keeps the items that hold every word of it in their
name, subtitle or URIs, in any order and any case. A locked vault is unlocked first, as `vault unlock` does.
`vault list --trash` shows the items in the trash instead, the ones `vault restore` takes.
`--folder <folder>` keeps the items of that folder and of the folders under it, by the
`/` in their names (`--folder Work` keeps `Work/Servers`), and `--no-folder` keeps the
items in no folder.

`--in-notes` looks for the words in notes and in custom fields shown as text too, not in
hidden fields or other secrets. It lists the matching items, never the text that matched.
It asks as `vault get` does, once for the whole search, and the dialog shows the words
([why](security.md#the-vault)). It takes a search, and not `--trash`. The notes and fields
of an item with the master password re-prompt are not searched.

```console
$ chaveiro vault list git
NAME    TYPE   SUBTITLE          ID
GitHub  login  ana               0b9c1a6e
github  login  ana@work.example  7f1e2d3c

$ chaveiro vault get 0b9c1a6e
chaveiro: (vault get): expected --show to print "password" on this terminal, or --copy to put it on the clipboard | received: neither, with standard output on a terminal; piped or redirected it prints without them

$ chaveiro vault get 0b9c1a6e --show
correct horse battery staple

$ chaveiro vault get 0b9c1a6e | wl-copy   # a pipe needs neither flag

$ chaveiro vault get GitHub totp --copy
chaveiro: (vault item "GitHub"): expected one item | received: 2 of them; name one by its id:
  GitHub  ana  0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10
  github  ana@work.example  7f1e2d3c-91aa-4c55-8e0f-62d1c0b7a3f4

$ chaveiro vault get 0b9c1a6e totp --copy
The code is good for 17 more seconds.
Copied the totp of GitHub. It leaves the clipboard in 30 s: this command waits until then, and Ctrl+C takes it off now.
Cleared the clipboard.
```

`chaveiro vault get <item> [<field>]` prints one field and a newline on standard output,
and nothing else, so it pipes. The item is its id, the first eight or more characters of
the id, or its name in any case. A name several items share is refused with each of them
listed. The field is `password` unless named:

| Item | Fields |
| --- | --- |
| login | `username`, `uri`, `password`, `totp` |
| card | `card-number`, `card-code` |
| identity | `ssn`, `passport-number`, `license-number` |
| bank account | `account-number`, `pin` |
| driver's licence | `license-number` |
| passport | `passport-number` |
| SSH key | `public-key`, `fingerprint` |

An item with files also has `attachments`, which is no secret: a line per file with its name
and size. See [Attachments](#attachments) to save one.

Every item also has `notes`, and its custom fields go by their own names; a linked field
has no value of its own. `totp` is the current code, not the secret behind it; how long the
code lasts goes to standard error, or into the output of `--json`. `uri` prints one URI per
line. An unknown field is refused with the list of the fields the item has.

`username`, `uri`, `public-key` and `fingerprint` are not secret and print as they are. The
other fields follow [`cli_gate`](configuration.md#vault): `confirm` opens the dialog for
each one, `master` asks for the master password each time, `none` prints them. With
`confirm`, the dialog also offers to allow the same field again for
[`[agent] burst`](configuration.md#agent) (30 seconds unless changed): the button names the
program that runs `chaveiro`, and what runs under it reads that field without a click until
the time ends or the vault locks. A locked
vault asks for the master password instead, once: typing it is the approval. That dialog
names the item and the field as you typed them, since the vault is not open yet to look
them up.

An item with Bitwarden's master password re-prompt asks for the master password for each
secret field and for each change, whatever `cli_gate` says, and `vault list` marks it
`(protected)` ([why](security.md#the-vault)).

A collection can share a login with hidden passwords. Its password, hidden custom fields and
password history are then refused with the reason `password-hidden`, before any dialog
([why](security.md#the-vault)); the user name, addresses, notes and one-time codes are not.

The private key of an SSH key item is never printed: it is used through `ssh`, under the
key's own gate. `private-key` is refused before any dialog opens. Each `vault get` is one
entry of the audit log, printed or not, and one that printed counts as a use of the vault
for [`lock_after`](configuration.md#vault).

A secret printed on a terminal stays in its scrollback and in whatever records the session,
so with standard output on a terminal `vault get` asks for `--show` before it prints one,
and refuses with status 2 without it, before the agent is asked anything: no dialog opens
and nothing is logged as read. `--show` also covers `--json`, which holds the value. The
fields that are not secret, and any output that is piped or redirected, print as before.
The check goes by the field's name, so a custom field called `username` on an item that has
no user name counts as plain.

##### Giving a program its secrets

Programs such as `gh`, `aws` or `terraform` take a token from the environment.
`chaveiro run` starts one with vault fields in its environment, so that the value is never
in a file, an argument or your shell:

```sh
chaveiro run --env GH_TOKEN=GitHub/password -- gh pr list
chaveiro run --env-file .env.chaveiro -- terraform plan
```

```sh
# .env.chaveiro holds names, no secrets, so it can be committed.
AWS_ACCESS_KEY_ID=AWS deploy/key id
AWS_SECRET_ACCESS_KEY=AWS deploy/password
```

A request is `NAME=<item>/<field>`, split at the last `/`: the item is named as for `vault
get` and may hold slashes, the field may not. In a file, one request per line; blank lines
and lines starting with `#` are skipped, and nothing is quoted or expanded. `--env` and
`--env-file` repeat and add up, to at most 32 variables, each named once. `--vault` picks
the vault for all of them.

The agent asks once: its dialog names the program and every field with the variable it
goes to. Secret fields are approved as `cli_gate` says (no dialog with `none`), an item
with the master password re-prompt asks for the password, and a locked vault is unlocked
as for `vault get`. The fields are released all together or not at all, and each is one
entry of the audit log with the program.

The program is found in the absolute directories of `PATH` (on Windows with the
extensions `.exe`, `.com`, `.bat` and `.cmd`), or named with a path such as `./tool`. Its
arguments after `--` are its own. On Linux and macOS `chaveiro` becomes the program, so
the exit status and signals are the program's; on Windows it waits and returns the
program's status, and Ctrl+C goes to the program. A program that is not found is status
127, one that cannot be started 126.

Variables that change which code a program loads or which command it runs are refused:
`PATH`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, `GIT_SSH_COMMAND`,
`GIT_CONFIG_*`, `EDITOR`, `PAGER` and the like
([why](security.md#the-chaveiro-command)).

##### Giving Git a token

`chaveiro git-credential` is a [credential helper](https://git-scm.com/docs/gitcredentials):
Git over HTTPS asks it for the user name and password of an address, and it answers with a
login of the vault. Configure it with `git config --global --edit`:

```ini
[credential]
    helper =
    helper = !chaveiro git-credential
```

The empty line drops the helpers configured before this one, such as Git Credential Manager
or `store`. Keep it: after a successful request Git hands the password to every helper in the
list to save, and those would write it down. `!chaveiro git-credential --vault work` picks a
vault, and a `[credential "https://forge.example"]` section limits the helper to one server.

`get` looks for a login with a password whose URI has the protocol, host and port Git asks
for. Nothing is matched as text, so `github.com.example.net` is not `github.com`:

- A URI without a protocol counts as `https`. Plain `http` gets a password only from an item
  whose URI says `http://`.
- A subdomain is another host. A base domain match setting is read as a host match, "starts
  with" and "exact" also compare the path (which Git sends only with
  `credential.useHttpPath`), and a regular expression or "never" matches nothing.
- With several matches, the user name Git already has picks one, from the address
  (`https://ana@github.com/...`) or `credential.username`. Otherwise the helper answers
  nothing and lists the candidates.

The release is approved as for `vault get`: `cli_gate` applies, a re-prompt item asks for the
master password, and a locked vault is unlocked by the same dialog, which names Git, the item
and the address. Unlike that of `vault get`, it offers no [allowance for a
while](security.md#the-vault). The audit log records it. `store` and `erase` do nothing, so a
token the server rejects has to be changed in the item. With no match, Git goes on to ask
you as it would without a helper.

For GitHub, make a login with the URI `https://github.com`, your user name, and a
[personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
as the password; the account's password does not work over Git. The `gh` command does not
use Git's helpers for its own requests: give it the same token with
`chaveiro run --env GH_TOKEN=GitHub/password -- gh pr list`. `gh auth setup-git` and
`gh auth login` can configure `gh` as the helper for `github.com`; remove those
`[credential "https://github.com"]` sections for Git to ask chaveiro.

##### Copying to the clipboard

`--copy` puts the field on the clipboard instead of printing it, with the formats the
[window](window.md#the-clipboard) uses and the same time: the secret leaves the clipboard
after [`clipboard_clear`](configuration.md#vault) (30 seconds unless the configuration
says otherwise), unless something else was copied since. It takes neither `--show` nor
`--json`, and prints nothing on standard output. A field that is not secret is copied as it
is and stays.

The command is the one that clears the clipboard, so after a secret is copied it **stays
running until the time is up**, says so on standard error, takes the secret off and ends.
Ctrl+C, a closed terminal or `kill` take it off at once and end it with status 130. Put
`&` after the command to get the shell back. That holds the same on every system. What
differs is what the system does with the copy:

- **Windows.** The copy carries the formats that keep it out of clipboard history (`Win+V`),
  cloud clipboard sync and clipboard monitors that honour them. Whether the clipboard still
  holds the secret is told by the system's sequence number.
- **Linux.** The copy goes through X11, or XWayland under Wayland, and carries the hint
  `x-kde-passwordManagerHint`, which KDE's Klipper honours; other clipboard managers may
  keep it. An X11 selection lives in the process that owns it, so it is served only while
  the command runs. A command that ends or is killed leaves a clipboard manager, if there
  is one, with whatever it took; without one nothing is left.
- **WSL.** As for the window: WSLg mirrors the copy to the Windows clipboard without the
  hints, so it can land in `Win+V` history, and it clears there too. See
  [the window's notes](window.md#the-clipboard).
- **macOS.** The copy carries `org.nspasteboard.ConcealedType`, which clipboard history
  managers that follow [nspasteboard.org](http://nspasteboard.org) skip, and is kept to
  this Mac: Universal Clipboard does not hand it to your other devices. Whether the
  clipboard still holds the secret is told by comparing a keyed hash of its text.

A command that is killed without a chance to clean up (`kill -9`, `taskkill /f`, a power
cut) clears nothing: on Windows and WSL the secret stays on the clipboard until something
else is copied, on X11 it goes with the process. Without a clipboard to copy to (no
display), the command stops before it asks the agent for the field, so nothing is released
that has nowhere to go.

#### Writing items

`chaveiro vault add`, `edit`, `rm` and `restore` change the vault through the agent, then
sync. They need an unlocked vault (`vault unlock` first) and work on personal items and on
[items of an organization](#items-of-an-organization): logins by
default, secure notes, cards and identities with `--type`. `rm` also moves an
SSH key item to the trash, and the agent stops serving its key; `restore` brings any of
them back, and a restored SSH key is served again. The agent asks before each one, in
its dialog, naming the item and what changes: one click with `cli_gate` at `confirm` or
`none`, the master password with `master` or in a terminal
([why](security.md#the-vault)).

```console
$ chaveiro vault add Mail --username ana --uri https://mail.example.com
Password for Mail:
The same password again:
Approve the change in the chaveiro dialog.
Saved the new login Mail (3f1c2a9e).

$ chaveiro vault edit 0b9c1a6e --generate=32,no-symbols
Approve the change in the chaveiro dialog.
Saved the changes to GitHub (0b9c1a6e). Its password was generated: `chaveiro vault get 0b9c1a6e` prints it.

$ chaveiro vault rm 0b9c1a6e
Approve the change in the chaveiro dialog.
Moved GitHub (0b9c1a6e) to the trash; `chaveiro vault restore 0b9c1a6e` brings it back.

$ chaveiro vault restore 0b9c1a6e
Approve the change in the chaveiro dialog.
Brought GitHub (0b9c1a6e) back from the trash.
```

On a KeePass database whose recycle bin is turned off, `rm` deletes the entry for good, and
says so in the dialog ("Delete “GitHub” for good?", with the button **Delete for good**)
and in the answer:

```console
$ chaveiro vault rm 0b9c1a6e
Approve the change in the chaveiro dialog.
Deleted GitHub (0b9c1a6e) for good; it cannot be restored.
```

##### Items of an organization

`vault edit`, `vault rm` and `vault restore` change an item your organization owns when the server says your
collections allow it. The dialog names the organization and says that the change reaches its
other members.

| Your access to the collection | `edit` | `rm` | `restore` |
| --- | --- | --- | --- |
| Can edit, or can manage | yes | yes | yes |
| Can edit, except passwords | no | yes | yes |
| Can view, with or without passwords | no | no | no |

An organization that limits deletion to managers is followed too. What is not allowed is
refused before any dialog. `vault move` still refuses an organization's item: use the web
vault for that.

`vault add --organization <name> --collection <name>` saves a new login, note, card or
identity in one or more of the organization's collections, encrypted under the
organization's key. Everybody with access to those collections sees it. `--collection` is
given once per collection, and both take a name or an id. A name that two organizations or
collections have is refused with their ids. A collection takes a new item when you can edit
or manage it, with or without seeing passwords; one you can only view, or whose access the
server did not say, is refused before any dialog. The folder and favorite mark stay your own.

```console
$ chaveiro vault add Router --organization Acme --collection Ops --collection Office
Password for Router:
The same password again:
Approve the change in the chaveiro dialog.
Saved the new login Router (7d20b4c1).
```

The dialog names the organization and the collections and says that everybody with access to
them will see the item.

#### Attachments

`vault get <item> attachments` lists an item's files with their sizes, and

```
chaveiro vault attachment get <item> <name> --output <file> [--force]
```

saves one, named by its name or id. It is behind the same gate as a password, the master
password re-prompt included, and each release is in the audit log with the file's name.
Only `--output` says where the file goes: the attachment's name, which comes from the server
or the database, is never used as a path. An existing file is refused unless `--force` is
given. The file is made readable by you only, with `--force` too: mode 0600 on Linux and
macOS, an access list naming you alone on Windows.

A file of more than 10 MiB is refused. A server vault downloads it each time (nothing is
cached), so it needs the server. For an SSH key kept in a KeePass entry, the attachment that
holds the key and its `KeeAgent.settings` are not listed or saved. Adding and removing
attachments is not supported.

#### Moving an item to another vault

`chaveiro vault move <item> --to <vault>` moves an item of the vault `--vault` names (or
the default one) into another vault of the configuration, Bitwarden or KeePass either
way. Both vaults must be unlocked. The agent reads the item, secrets included, writes it
into the other vault as a new item, reads it back, and only then moves the original to
its vault's trash, or deletes it for good on a KeePass database without a recycle bin.
One dialog asks for the whole move, naming both vaults, the item and what it holds, with
secrets named only. It asks as the stricter vault's `cli_gate` wants a write asked, and
marks a target that asks less than the source.

```console
$ chaveiro vault move GitHub --vault home --to work
Approve the change in the chaveiro dialog.
Moved GitHub to the vault work (5d0e7c41). The original is in the trash of home (0b9c1a6e).
```

A move carries the name, every field of the item, its notes, custom fields, URIs, TOTP
secret and favorite mark, and the folder of the same name in the other vault, which has
to exist there. The dialog names what stays with the original: the item's earlier
versions (the password history), a KeePass entry's tags, expiry date and auto-type
settings, icon, colours and plugin data, a protected flag on its title, user name, URL or
notes, its password quality check turned off, a Bitwarden login's autofill on page load
and the date its password last changed, the passphrase a KeePass SSH key entry keeps in its password (the key arrives decrypted,
without one), and the folder of an SSH key item, which goes in none. It refuses, before
the dialog: attachments, passkeys (a KeePassXC `KPEX_PASSKEY_*` string too), the master
password re-prompt, linked custom fields, and organization items and accounts at
security version 2 or more. It also refuses what a KeePass database cannot store (a
favorite, a checkbox field, a URI match type), and an SSH key item a `[keys.<name>]`
entry names. For that one, point the entry at the other vault after the move, or remove
it, then move.

A KeePass entry moves only when the agent knows every part of it. Each string and setting
is checked against what the agent reads for the entry's type. Anything else that holds a
value refuses the move, by name. A TOTP kept in the strings of another program (KeePass 2's
`TimeOtp-*`, `TOTP Settings` and `TOTP Seed`, the KeeOtp form of `otp`) moves, and the new
entry holds it in `otp`, when every string of it gives the same codes. Examples: a TOTP
whose strings disagree or cannot be read (a KeeOtp counter, `TimeOtp-Secret-Hex`), a
password, URL or TOTP on a card or an identity, a user name
on a card or a note, an override URL, a string that appears twice, a field reference
(`{REF:...}`), KeeAgent settings other than the ones a new key entry gets (destination
constraints and the temporary-file option included), a password on an SSH key entry whose
key has no passphrase, and settings the agent does not know. When other entries refer to
the moved one, by its UUID or by a search (`{REF:P@T:Bank}` looks for "Bank" in the
titles) that its strings match, the dialog says their references will point at the
original in the recycle bin; a database without one refuses the move instead. A move into
a KeePass database refuses text that holds `{REF:`, from any vault, since KeePass would
show another entry's value in its place.

A Bitwarden item moves only when the agent models every key it holds: a key a newer
client added (inside `login`, `card`, `identity` or `sshKey`, or at the top level, such
as `archivedDate` on an archived item) refuses the move, by name.

When something fails half way, nothing is lost. If the new item cannot be written or
does not read back as written, the original stays where it was; a write that got no
answer says the other vault may hold a copy even so. Just before the trash the agent
syncs the source vault and reads the original again, and keeps it when it changed
meanwhile: in a part the agent reads, or, in a Bitwarden vault, in its revision date. No
other write of the agent to that vault runs between that check and the trash. The trash
also has to go where the dialog said, and with what it said stays behind. When the
original is kept that way or cannot be trashed, the answer says the item is in both
vaults, with both ids. When it is already gone (another move or a trash elsewhere), the
answer says the item is in the other vault only. While a move runs, a second move of its
item is refused, and so is any move of or into the item it merges into.

##### Merging into an item of the other vault

`chaveiro vault move <item> --to <vault> --into <target item>` merges the item into an
item that vault already holds, instead of making a new one. `--into` takes the target's
name or id, as `<item>` does. Both items are of one kind: logins, secure notes, cards,
identities or SSH key items (see below for the last). Two items of different kinds are
refused with `not-mergeable`, as is a pair that holds two fields of one name, a field
with no name, or a target field that shows another field of the item. The target keeps its name, folder and favorite mark. What only the moved item
holds comes over (its TOTP secret, its URIs the target lacks, its custom fields the
target lacks), and a field only the target holds stays. A field both hold with the same
value stays as it is. A field both hold with different values is a conflict, and
`--keep <field>=<source|target|both>` settles each one:

| Pick | The target ends up with |
| --- | --- |
| `source` | The moved item's value in place of its own. |
| `target` | Its own value. What the moved item held there is kept or named, see below. |
| `both` | Its own value, and the moved item's in a custom field named `<field> (from <vault>)`, hidden for a password or TOTP secret. |

The fields are named `username`, `password`, `totp`, `notes` and `field:<name>` for a
custom field, and for a card `cardholder`, `brand`, `number`, `expiry` (the month and the
year, picked together), `code`; for an identity `title`, `firstName`, `middleName`,
`lastName`, `address1`, `address2`, `address3`, `city`, `state`, `postalCode`, `country`,
`company`, `email`, `phone`, `ssn`, `passportNumber` and `licenseNumber` (an identity's
user name is `username`). A URI never conflicts, since the target takes the ones it lacks, so it
takes no pick. A conflict with no pick, a pick for a field that is not in conflict or that
no item holds, a field picked twice, and `--keep` without `--into` are refused with
`invalid-pick` before the dialog, the first naming the fields still to settle and no
value.

```console
$ chaveiro vault move GitHub --vault home --to work --into GitHub \
    --keep password=source --keep notes=both
Approve the change in the chaveiro dialog.
Merged GitHub into the item 5d0e7c41 of the vault work. The original is in the trash of home (0b9c1a6e).
```

The original goes to the trash, or is deleted for good from a KeePass database without a
recycle bin, so what a pick of `target` does with each value of the moved item that loses
is fixed:

| The moved item's | With `target` |
| --- | --- |
| password | Goes to the target's history, as the old password does with `source`. Where a KeePass database's history limits have no room for it beside the entry as it was, it is kept in the target as a hidden field named `password (from <vault>)`. |
| TOTP secret, hidden custom field | Kept in the target as a hidden field named `<field> (from <vault>)`, as `both` does. |
| card number, card security code, social security, passport or licence number | Kept the same way, as a hidden field named `card number (from <vault>)`, `card security code (from <vault>)`, `social security number (from <vault>)` and so on. A secret is never left out. |
| a card's expiry and cardholder, when its number or code is kept this way | Kept beside them, as shown fields named `expiry date (from <vault>)` and `cardholder name (from <vault>)`, so that the saved number stays usable. Only a value that differs from the target's is kept, and a value the pick leaves out is not "Not moved" then. |
| user name, notes, text field, checkbox, and any other card or identity field (cardholder, brand, expiry, name, address, email, phone and the like) | Left out. The dialog names each as "Not moved" and the audit record as `<name> left out`, never the value. |

With `source` the target's old password goes to its history, as an edit does; the target's
other old values are overwritten. A KeePass database keeps them in the entry's history, as
any edit does (up to the history limits of the database: with its history turned off, or
shortened, an old value may not survive). A Bitwarden item keeps no history for a card
number, an identity's numbers, a TOTP secret or a hidden custom field, so a `source` pick on
one replaces the target's value for good. That is the pick, and the dialog names each
such field on a line of its own, "Replaced", as one whose old value is not kept anywhere
(the audit record writes `<name> replaced, old value not kept`, never the value), so the
loss is approved by name. The dialog says the same, of the old password too, for a KeePass
database that keeps no history items, and for an entry that is larger on its own than the
database's `HistoryMaxSize`. With `both` nothing is lost. A merge whose set-aside field would take
the name of a field either item already has, such as `password (from home)` left by an
earlier merge, is refused as `not-mergeable` before the dialog, naming the field: rename
that field first.

KeePass has no card or identity type (see `vault add` above): in a KeePass database such an
item is an entry marked with the string `chaveiro.type`, and its fields are custom strings,
the secrets protected. A merge into one merges those strings, which a pick names as above,
and the entry's notes and custom fields.

Two SSH key items merge only when they hold the same private key, which the agent checks
by comparing the public keys derived from both (the format of the files does not matter).
Two different keys are refused with `not-mergeable` before the dialog: the merged item
keeps one key, and neither can be chosen for the user without losing the other, so move
the item as a new one, or delete the one you do not want. What merges is the notes and
the custom fields; the target keeps its key, its name, its policy and its folder. The
`chaveiro.*` policy fields (how long the key stays unlocked, the approval it needs and the
like) must be equal on both items: a difference is refused as `not-mergeable`, naming the
field, because a merge must not loosen or tighten what a key does without anybody asking.
The target must be an item the vault lets chaveiro edit: a Bitwarden account does not
edit SSH key items, so one of them cannot be a target and the merge is refused with
`not-mergeable`. An SSH key item that a `[keys.<name>]` entry of the configuration names
in the source vault is refused as `named-by-entry`, as a move is, since the original goes
to the trash; an entry that names the target stays as it is.

The dialog names the item it merges into and what changes in it, secrets by name only. The
merge is exactly what the dialog describes: after you approve, and while holding the target
vault's write turn after syncing both vaults, the agent reads both items again and refuses with `conflict`
if either changed, in a field or in its Bitwarden revision date, since the picks were made
against the earlier contents. The original goes to the trash only after the merged item
reads back as written. A failure after the target was written leaves the original where
it is and says so: the item is in both vaults, the merged one being the target item named
in the answer.

The agent needs to list `vault-merge-preview`. A client checks it first, since an agent
without it would move the item as a new one and ignore `--into`; `chaveiro` refuses
before sending anything.

The reasons a refused or failed move gives: `same-vault`, `no-vault`, `not-carried`,
`not-storable`, `named-by-entry`, `invalid-folder`, `ambiguous-folder` (the item's folder
name is shared by two folders of the other vault), `move-in-progress`,
`changed-while-asked`, `target-unanswered` (the other vault may hold a copy),
`read-back-mismatch`, `source-changed`, `source-gone` and `source-not-removed`. A merge
adds `not-mergeable`, `invalid-pick` and `conflict`.

#### Earlier passwords of a server item

On a Bitwarden account, `vault history <item>` lists the item's password history: the
passwords an edit replaced, oldest first, with when each was replaced. The servers and
clients keep the five newest. A value of a hidden custom field that was replaced is in the
same history, as `name: value`.

`vault history show <item> <number>` releases one, behind the same gate as
`vault get <item> password`, with the same `--copy` and `--show`, and the audit log records
it as `previous password <number>`. An item with the master password re-prompt asks for the
password. `restore` and `remove` are for KeePass databases only, and `show` is for a server
vault only: a KeePass version is a whole entry, and restoring it is the way to read it.

The password is never an option's value. `vault add` asks for it twice without echo,
`--secrets-stdin` reads it from standard input with the other secrets (see below),
`--password-stdin` takes the first line of standard input instead, and `--generate` makes
one. An empty password saves a login without one. `vault edit` changes the password only
with `--password`, `--password-stdin` or `--generate`, and the old one goes to the item's
password history, as in the official clients.

| Option | For |
| --- | --- |
| `--username <name>`, `--notes <text>` | The field. In an edit, an empty value clears it. |
| `--totp` | The TOTP secret, base32 or an `otpauth://` URI, typed without echo. |
| `--uri <uri>` | A URI; repeats. In an edit the URIs given replace the list, and a URI the item had keeps how it is matched. |
| `--field <name=value>`, `--hidden-field <name>` | A custom field, shown or hidden; repeats. The value of a hidden field is typed without echo. Each `--hidden-field` names a different field, with no blank at either end of its name, so that its prompt and its line under `--secrets-stdin` name it alone. In an edit a field of that name takes the value in its place and keeps its kind: a hidden field stays hidden, and a checkbox takes `true` or `false`. |
| `--remove-field <name>` | Remove a custom field (edit). |
| `--field-order <name>` | The custom fields in their new order, one option per field (edit). |
| `--name <name>` | Rename the item (edit). |
| `--favorite`, `--no-favorite` | Mark the item as a favorite, or not. |
| `--folder <folder>`, `--no-folder` | Put the item in a folder, or take it out of its folder (edit). |
| `--secrets-stdin` | Read every secret the command would type from standard input, one `name=value` per line ([below](#secrets-from-standard-input)). |

`--type note`, `--type card` and `--type identity` write the other kinds. `--notes`,
`--field`, `--hidden-field`, `--remove-field`, `--field-order`, `--name`, the favorite
and folder flags and `--secrets-stdin` go with every kind; the login's options go with
logins only, and each kind has its own:

| Option | For |
| --- | --- |
| `--cardholder <name>`, `--brand <brand>`, `--exp-month <month>`, `--exp-year <year>` | The card's fields, saved as given, as the web vault does. |
| `--number`, `--code` | The card number and security code, typed without echo. |
| `--identity <field=value>` | A field of the identity; repeats. The fields are `title`, `first-name`, `middle-name`, `last-name`, `address1`, `address2`, `address3`, `city`, `state`, `postal-code`, `country`, `company`, `email`, `phone`, `ssn`, `username`, `passport-number` and `license-number`. `ssn`, `passport-number` and `license-number` take no value: given alone, they are typed without echo. |

`--folder` names a folder of the account by its exact name, as the web vault shows it; a
name the account has no folder for is refused before the dialog, so make the folder in the
web vault first. Bitwarden lets several folders share a name, and the server's order
would decide which one the item lands in, so a name two or more folders have is refused
too, before the dialog, with the reason `ambiguous-folder` and how many folders have the
name; rename all but one in the web vault, then run the command again. The same goes for
the folder a move looks for in the other vault. For a [KeePass database](#a-keepass-database)
the folder is a group path.
The dialog shows the folder the item goes to. An agent that does not list `vault-folder`
in its capabilities would save the item where it was, so the command refuses to send a
folder to it, before anything is typed.

An edit names the kind of the item too: `vault edit Visa --type card --exp-year 2031`.
An option of another kind is refused, naming the kind that takes it, and so is an edit
whose `--type` is not the item's.

Custom fields work the same on every kind. `--field-order` puts them in a new order: it
names each field the item has once the edit is made, the new ones and linked ones
included, and two fields of one name take two options. An order that leaves one out, or
names one the item does not have, is refused before the dialog with the list of the
fields. An agent older than the option would save the rest of the edit and keep the old
order, so the command refuses to send it there; restart the agent.

`--field`, `--hidden-field` and `--remove-field` name a field by its name, so a name two
fields of the item share does not say which one: such an edit is refused before the
dialog, with the name and how many fields have it. Change those fields in the web vault.
`--field-order` still places them, in the order they have among themselves.

```console
$ chaveiro vault edit Visa --type card --field bank=Example --field-order bank --field-order PIN
Approve the change in the chaveiro dialog.
Saved the changes to Visa (5d02e7a1).
```

```console
$ chaveiro vault add Visa --type card --brand Visa --number --code --exp-month 3 --exp-year 2031
Card number for Visa:
Security code for Visa:
Approve the change in the chaveiro dialog.
Saved the new card Visa (5d02e7a1).

$ chaveiro vault add Ana --type identity --identity first-name=Ana --identity email=ana@example.com
Approve the change in the chaveiro dialog.
Saved the new identity Ana (91c4be20).
```

Values given as options show in the process list and the shell's history, so a secret is
never one: `--totp`, `--number`, `--code`, `--hidden-field <name>` and `--identity` with a
secret field's name take no value and ask for it at the terminal, once each, and so does
the password. `--totp=<secret>`, `--hidden-field pin=1234` and the like are refused, and
the error does not repeat the value. `--notes` with nothing after it or another option
right after it asks too, since a secure note's text is its secret; `--notes <text>` and
`--notes=<text>` still take the text. A word right after any of these given bare is
refused without being shown, since it is most likely the secret. Without a terminal, the
error names the line `--secrets-stdin` reads the value from instead.

#### Importing items

`chaveiro vault import <file>` adds the items of a file to the vault `--vault` names (or
the default one), which must be unlocked. It reads a Bitwarden JSON export, plain or
protected with a password, and a CSV file with a header row, at most 10 MiB and 5000
items. The extension says which; `--format` says it for a file named otherwise. The agent
reads the file, so the path must be one it can open, and no value of it is passed as an
argument or written to the audit log.

The command prints what would be created and what the vault does not get, and then the
agent's dialog asks once for the whole import, with the count of each kind, the new folders
and the target vault. `--dry-run` stops after the report. An SSH key among the items asks
for the master password, since the agent then serves that key.

```console
$ chaveiro vault import logins.csv
Vault default: an import would add:
  logins: 2
  new folders: Work/Mail
Left out, as the vault has them already (1): Forum. --duplicates adds them as well.
Not carried, CSV columns (1): last_modified
Approve the change in the chaveiro dialog.
Imported 2 items into the vault default.
```

A protected export asks for its password in the agent's dialog. It is asked once, so the
dialog shows the counts and the report follows.

A CSV column is taken for a field by its header, without case: `name` or `title`;
`username`, `login_username`, `user`, `user name` or `login`; `password` or
`login_password`; `url`, `uri`, `login_uri` or `website`; `totp`, `login_totp`, `otpauth`
or `otp`; `notes`, `note`, `extra` or `comments`; `folder`, `group` or `grouping`;
`favorite` or `fav`; `type`; `reprompt`. For another header, `--column field=header` maps
it, once per field (`--column name=Account`). A column mapped this way still fills the
field its own header stands for, unless that field is mapped too: `--column name=url` uses
the address as the name and keeps it as the address. A column mapped to `password` or
`totp` fills nothing else, and a `type` column mapped to another field no longer says what
a row is. The report names the columns that map to no field.

A row whose `type` says nothing is a secure note when it has no user name, password, TOTP
secret or address. So is one that has only the address `http://sn`, which LastPass exports
for its notes; that address is left out. A row typed as a note that has any of the four is
imported as a login, so none is lost.

A Bitwarden CSV export joins the addresses of a login with commas in its `login_uri`
column, and an import splits them again. An address can hold commas too, and splitting one
could give the login a site it was never for, so an unclear comma stays in the address. A
comma splits before a scheme such as `https://`, unless the address before it has a `?` or
a `#`, and between two plain hosts (`a.example,b.example:8443/login`, with no `@`). None
splits after an address without a host, such as `mailto:` or `data:`. So
`https://a.example/?q=1,https://b.example` stays one address: split it in the item. A
column with another header holds one address.

What an import does not carry:

- From any export: attachments, passkeys, items in the trash and items
  of a type chaveiro does not know. An organization's item becomes your own, in no
  organization.
- The `chaveiro.*` settings of an SSH key when they ask for less than the default, such as
  `chaveiro.gate = none`. Set them again with `vault edit --type ssh-key` if you meant
  them.
- Into a KeePass database, also: the master password re-prompt, the favorite mark, URI
  match types and linked custom fields. A checkbox field becomes a text field, and an
  item whose text holds a field reference (`{REF:...}`) is left out.
- A Bitwarden export restricted to its account cannot be read: export with a password, or
  unencrypted.

Each item's password history is carried over. An account takes the five newest entries;
a KeePass database takes ten, as history items of the entry, and none that holds a field
reference (`{REF:...}`).

An item is one the vault already has when its type and name match, and for a login its
user name and URIs, for an SSH key its fingerprint. Such items are left out, so running an
import a second time creates nothing twice; `--duplicates` creates them anyway. Folders
are made as needed, and one of the same name is used.

The agent writes the whole import at once. A KeePass database is saved once, so it holds
all of the items or none. Bitwarden's server stores an import in one transaction.
Vaultwarden checks the request first and then stores item by item, so a server that fails
half way may keep part of it, and a connection lost after the request was sent leaves the
answer unknown. In both cases run `chaveiro vault sync` and then the same import again:
what arrived is left out, and the rest is added.

An export holds your secrets in a file. Delete it once imported.

#### Exporting items

`chaveiro vault export <file>` writes the items of the vault `--vault` names (or the default
one), which must be unlocked, to a new file. A `.json` name makes a Bitwarden JSON export
protected with a password, and a `.kdbx` name a new KeePass database; `--format
bitwarden-json|keepass` says it for a file named otherwise. The file is private to your
user, and an existing file is never replaced.

The agent's dialog shows the file, the count of each kind and what the file does not get,
and asks for the master password, whatever `cli_gate` says. It then asks for the password
of the file, twice. Neither is read by `chaveiro`, so neither is in its arguments.

```console
$ chaveiro vault export vault.json
Approve the export in the chaveiro dialog, then choose a password for the file there.
Wrote 3 items of the vault default to /home/ana/vault.json.
  logins: 2
  SSH keys: 1
```

A protected export is opened by `vault import` and by the official clients, under a key
derived from the file's password (PBKDF2-SHA256, 600 000 iterations). `--unencrypted` writes
the JSON in plain text instead: the dialog warns, starts on Deny, and every password, key
and card is readable to whoever and whatever can read the file. Use it only for a program
that reads nothing else, and delete the file afterwards.

As the official clients do, an export holds your own items outside the trash, the ones with
the master password re-prompt among them, with the re-prompt kept in a JSON export.
Organization items stay out: they belong to the organization, and this also keeps out the
passwords a collection hides from you. An account's password history is carried; the
history of a KeePass database's entries, which are whole earlier versions, is not. Also not
carried: attachments, passkeys and items of a kind chaveiro does not read. A KeePass
database also loses the
re-prompt, favorites, URI match types and linked custom fields, keeps checkbox fields as
text, and leaves out an entry holding a field reference (`{REF:...}`). An entry of a KeePass
database with the id of another entry is left out of an export.

`chaveiro vault import` of a JSON export into an empty vault gives back the items as they
were, except for what is listed above. It does not read a `.kdbx` file: the agent serves a
KeePass export as a [KeePass database](#a-keepass-database), and KeePass and KeePassXC open
it. A folder or a sync client that copies files elsewhere copies an export too.

### Paired browsers

The [browser extension](../extension/README.md) that fills logins is not in the stores yet and is
loaded from its source. The agent keeps one [pairing](security.md#filling-a-login-in-a-browser)
for each browser profile and vault:

```console
$ chaveiro browser list
BROWSER             PAIRED                         KEY
Firefox (Personal)  2026-12-24 09:12:40 UTC-03:00  SHA256:m9CxrISaicgWAC5Nc4o75o3g/rmrx7QtVK7faAssSac
$ chaveiro browser revoke "Firefox (Personal)"
Revoked Firefox (Personal). Its extension gets nothing from the vault until you pair it again.
```

`revoke` takes the name in any case and ends at once what that browser was allowed to fill.
It asks for the master password when the vault is locked, whose key authenticates the list.
`list` asks nothing; while the vault is locked it says the list is not checked yet.

### Setting up the browsers

The extension reaches the agent through `chaveiro-browser-host`, which a browser starts only
when it is registered. `chaveiro browser setup` lists the browsers it found and changes
nothing. With `--apply` it shows what it would write, asks once at the terminal (`--yes`
answers) and registers the host for your user only:

| | Chrome, Edge, Chromium | Firefox |
| --- | --- | --- |
| Windows | a key under `HKCU\Software\<browser>\NativeMessagingHosts` | the same under `HKCU\Software\Mozilla` |
| macOS | `NativeMessagingHosts` in the browser's data directory | `~/Library/Application Support/Mozilla/NativeMessagingHosts` |
| Linux | `NativeMessagingHosts` in the browser's data directory | `~/.mozilla/native-messaging-hosts` |

The key or file is called `io.github.chaveiro_rs.chaveiro`; those of other programs are not
touched. On Windows the keys name manifests in `browser-host` in the
[state directory](configuration.md#locations).

- A browser is found by its data directory, which it makes when it is first opened.
- A Flatpak or Snap browser is named and left out: its sandbox does not let it start the host.
- Run `--apply` again after moving the programs to another directory.
- `--undo` removes what was written, or puts back what was there before. What changed since
  is left as it is and named. The earlier values are in `browser-setup.json` in the state
  directory.

### Secrets from standard input

A script has no terminal to type in. With `--secrets-stdin`, `vault add` and `vault edit`
read every secret they would ask for from standard input instead, one `name=value` per
line, in any order. The name is the option that asks for the secret, without its dashes:

| Line | Asked for by |
| --- | --- |
| `password=<value>` | `vault add` without `--generate`, or `--password` |
| `totp=<value>` | `--totp` |
| `notes=<value>` | `--notes` alone |
| `number=<value>`, `code=<value>` | `--number`, `--code` |
| `hidden-field <name>=<value>` | `--hidden-field <name>` |
| `identity <field>=<value>` | `--identity ssn`, `--identity passport-number`, `--identity license-number` |

Only the first `=` ends the name, so a value may hold one; a line ending in CRLF loses the
CR, and blank lines are skipped. Every line is read before the agent is asked anything. A
line the command did not ask for, a name given twice, a line without `=` or a secret with
no line is refused, naming the line by its number and never by what it holds. A value is
one line, so notes that span lines are typed or written in the window.

```console
$ printf 'password=%s\ntotp=%s\nhidden-field pin=%s\n' "$PASSWORD" "$TOTP" "$PIN" |
    chaveiro vault add Mail --username ana --totp --hidden-field pin --secrets-stdin
Approve the change in the chaveiro dialog.
Saved the new login Mail (0b9c1a6e).
```

`printf` is a shell builtin in bash and zsh, so the values do not reach the process list
there either. `--password-stdin` still reads the password alone from the first line, for
scripts that already use it; it cannot be given with `--secrets-stdin`, which reads the
same input.

The dialog shows what a save writes: the new name, the user name and each URI added or
removed; for a card its brand, the last four digits of its number and its expiry; for an
identity its name and email. The other secrets, such as the security code or the social
security number, are named only, and so is each custom field, with its kind and a caution
when a hidden one turns shown, and a new order of them. Restoring an SSH key shows the key and the policy the
agent serves it with again, marked where it is looser than the default, as a new key
does; a key named as a live one, or the same key under another item or in a key file, is
not restored. An item the agent would not write is refused before the
dialog: a change to an organization's item your access does not allow, one in a format this client does not write, one of
another kind than the `--type` given, or one whose content does not read back as stored.

The item of `edit`, `rm` and `restore` is named as for `vault get`: id, start of the id,
or name, with a name several items share refused. `restore` looks among the items in the
trash only. chaveiro does not delete an item of an account for good; the web vault's trash
does that. (A KeePass database with its recycle bin off is the exception: `rm` there deletes, as
[described above](#a-keepass-database).) A write the server refuses says why and what to
run: an item changed elsewhere since the last sync is not overwritten, and `chaveiro vault
sync` then brings the newer one to edit. A write the server took whose sync did not go
through says so; `chaveiro vault sync` shows it.

#### New SSH keys

`chaveiro ssh new <name>` makes a key in the vault, and `chaveiro ssh import <file>` saves
one you have. Either way the key is an SSH key item, as the web vault and the official
clients make, and the agent serves it as soon as the write and its sync are done. Both
need an unlocked vault and ask in the dialog as `vault add` does, showing the key type,
its fingerprint and every setting of the policy it will be served with, defaults
included. A setting that asks for less or answers more places than a vault key's default
(`--gate none`, `--origins local,wsl`) is marked, and the dialog then starts on Deny. In
a terminal the same policy is printed on one line before the master password prompt.

```console
$ chaveiro ssh new laptop --gate none --origins local,wsl
Approve the new key in the chaveiro dialog.
Saved the new ED25519 key laptop (5d0e8f21), SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8.
The agent serves it now. Its public key:
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtN3knaqS2yUOzTVnplbwOSc3uUmzcPBhy63wrecRcE

$ chaveiro ssh import ~/.ssh/id_ecdsa --name work
Passphrase for /home/ana/.ssh/id_ecdsa:
Approve the new key in the chaveiro dialog.
Saved the new ECDSA P-256 key work (8a41c0d7), SHA256:...
The agent serves it now. Its public key:
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAI... ana@laptop
```

The last line is the public key, ready for `authorized_keys`; `--json` prints the item,
its id, the public key, the fingerprint, the key type and `served` instead. "The agent
serves it now" is printed only when it does. When the sync after the write fails, the
item is on the server but not on this device yet, and `chaveiro vault sync` brings it;
the output says so, and says why in any other case the key is not served.

When a write to the server gets no answer (a timeout, a lost connection, a server error),
the agent syncs and looks. A new item that is there is reported as saved; one that is not, and
any other change, fails with the error. If the sync fails too, the error says the change may
have been saved: run `chaveiro vault sync` and look before trying again, since a create sent
twice makes two items.

`--folder <folder>` puts the key in a folder, named as `vault add --folder` does: the exact
name of a folder of the account, or a group path in a
[KeePass database](#a-keepass-database). A folder the account lacks, or a name two or more
of its folders share (`ambiguous-folder`, naming how many), is refused before the dialog,
which shows the folder otherwise. Without it the key goes in no folder. An agent
that does not list `vault-new-key-folder` in its capabilities would save the key in no
folder, so the command refuses to send a folder to it, before a key file is read or a
passphrase asked. `--no-folder` is not taken: a new key has no folder to leave.

```console
$ chaveiro ssh new laptop --folder Work/Servers
```

`ssh new` makes Ed25519 keys only (`--type ed25519`, the default). RSA and ECDSA keys are
imported, not generated: make one with `ssh-keygen` and import it. The agent makes the
key after you approve, so a denied dialog leaves nothing behind.

`ssh import` reads an OpenSSH private key file, the format of `ssh-keygen` since
OpenSSH 7.8. An older PEM file (`BEGIN RSA PRIVATE KEY`, `BEGIN EC PRIVATE KEY` or
PKCS#8) is refused with the command that converts it in place: `ssh-keygen -p -f <file>`.
A file with a passphrase is decrypted here, after you type the passphrase without echo,
and the vault keeps the key without it, encrypted with the vault's keys
([why](security.md#the-vault)). The public key and fingerprint come from the private key;
a `.pub` file beside it is not read. The item takes the key's comment as its name unless
`--name` gives one, and the file's name when the key has no comment. A FIDO security key
file (`id_ed25519_sk`) is refused: it holds no private key to store. It is served from its
file by a [`source = "security-key"` entry](configuration.md#security-keys).

Refused before the dialog, and checked again once you approve:

- a key the vault already holds, or one the agent serves from a key file, naming which;
- a name another SSH key item has, or one an `item = "<name>"` entry of the configuration
  names (choose another, with `--name` for an import). A second item of that name would
  leave the entry naming two keys.

| Option | For |
| --- | --- |
| `--gate`, `--retain`, `--max-retain`, `--origins`, `--relock-on`, `--prompt` | The key's [policy](configuration.md#vault-keys), saved in the item as `chaveiro.*` fields. A list is comma-separated: `--origins local,wsl`. |
| `--burst`, `--no-burst` | The policy's `burst`. |
| `--sign-session <time>` | The policy's [`sign_session`](configuration.md#signing-sessions): `off` or up to `8h`. |
| `--notes <text>`, `--favorite` | The item's notes, and whether it is a favorite. |
| `--name <name>` | The item's name (import). |
| `--type <type>` | The key type (new). |

A policy is checked by the agent with the same reader a sync uses, and one that would not
read back as given, such as `--gate mastr`, is refused before the dialog. Policy options
left out are not saved, so the item gets the defaults of a vault key.

#### Editing an SSH key item

`chaveiro vault edit <item> --type ssh-key` changes the name, notes, folder and policy of
an SSH key item of a [KeePass database](#a-keepass-database). It takes `--name`, `--notes`
(alone, to type them without echo, or to read them with `--secrets-stdin`), `--folder`, `--no-folder`, the policy options of
`ssh new`, and `--reset-policy <setting>`, which takes the `chaveiro.<setting>` field off
the item so the key gets the default for that setting. `--reset-policy` repeats or takes
a comma-separated list, with the settings named as the options name them:
`--reset-policy max-retain,relock-on`. The key itself is never changed.

```console
$ chaveiro vault edit deploy --type ssh-key --gate confirm --reset-policy retain --folder Work/Servers
Approve the change in the chaveiro dialog.
Saved the changes to deploy (6e1a0c04).
```

A policy option sets the field that carries the setting, keeping its name and kind when
the item has one, and adds a `chaveiro.<setting>` field otherwise; a second field of the
same setting is removed, so the item carries the value given and no other. Every other
string of the entry stays as it was. The dialog lists each setting that changes, worded as
for an [edit of a key's policy](window.md#editing-a-keys-policy) in the window, marks a
change that asks for less or answers more places, and then starts on Deny. A change that
asks for less needs the master password, as that edit does. Once saved, the agent reads the
database again and serves the key under its new policy, from its new group too.

Refused before the dialog: a policy value the reader would not read back as given, an
unknown setting, a setting both set and reset, a reset of a setting the item does not
carry, and a rename away from or to a name that a `source = "vault"` entry gives with
`item = "<name>"`, which would leave the entry without its item or give it another. An agent that does not list `vault-edit-ssh-key` in its capabilities does not know
the edit, and the command refuses to send it there, before anything is typed.

An account's SSH key item is not edited: the agent refuses it with `(vault write): expected
a login, secure note, card or identity item (type 1, 2, 3 or 4) | received: a type 5
item`. Change it in the web vault, or make its policy stricter on this device with the
window's [policy editor](window.md#editing-a-keys-policy).

`chaveiro vault generate` prints a new password and needs no agent: 20 characters of
lower and upper case, digits and symbols, unless told otherwise with `--length <n>`,
`--no-lowercase`, `--no-uppercase`, `--no-digits`, `--no-symbols` and `--avoid-ambiguous`
(no `l`, `I`, `O`, `0`, `1`). The same words, comma-separated and without the dashes, are
the rules of `--generate`: `--generate=32,no-symbols`.

### TPM keys

`chaveiro ssh new <name> --source tpm` makes an ECDSA P-256 SSH key inside the computer's
TPM 2.0 and serves it. The private half never leaves the TPM: the key is made non-exportable
and the agent reads that policy back before it serves the key. It works on Windows and Linux
(on Linux the user needs access to `/dev/tpmrm0`: the `tss` group); on macOS, and on a
computer without a TPM 2.0 the agent may use, the command is refused with the reason. How the key is
configured and what it protects is in [Configuration](configuration.md#tpm-keys) and
[Security](security.md#keys-the-tpm-keeps).

```console
$ chaveiro ssh new laptop --source tpm
Confirm the new TPM key in the chaveiro dialog.
Made the ECDSA P-256 key laptop in the TPM, SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8. It cannot leave the TPM.
The agent serves it now. Its public key:
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABB... laptop
```

The agent asks for the creation in its own dialog and nowhere else. With `--pin` the dialog
asks for a PIN of at least 6 characters twice, and the TPM asks the agent for it at each signature; the PIN is typed
there, never on the command line or in the configuration file, and nothing can read it back.
**Each wrong PIN counts toward the TPM's own lockout**, which blocks the PINs of every
program on the computer for a while: the dialog warns of it when the key is made.

The command writes a `[keys.<name>]` entry with `source = "tpm"`, the key's name in the
provider (on Linux, the name of the key's file under the agent's `tpm-keys` state
directory) and its public key, and nothing secret, then reads the file again, so the key is
served as soon as the answer comes. A name an entry already has, a name with characters
outside letters, digits, `-` and `_`, a provider key already there under the name, and a
file edited since the agent read it are refused before the dialog. The last line is the
public key, ready for `authorized_keys`; `--json` prints `key`, the entry as
`ssh keys --json` lists it, and `pin`, whether the key wants a PIN.

`chaveiro ssh rm <name>` deletes a TPM key, after you confirm in the dialog: the key goes
from the TPM first, then its entry from the file, comments and other entries as they were.
It cannot be made again, and a server that lets its public key in stops letting you in. An
entry whose key is already gone from the TPM can still be removed. So can one whose name the
TPM now gives to another key (one made again under the same name): the entry goes, the key
in the TPM is left alone, and the dialog and the output say so. The key is compared with the
entry's public key when the dialog opens and again once you approve; one that changed in
between is not deleted. For the entry of a key file or a security key, `ssh rm` removes the
entry without a dialog, as a reload that removes a key does, and leaves the file. Remove a
vault key with `vault rm`.

`--source vault` is the default and means what `ssh new` always did; `--pin` goes only with
`--source tpm`, and the options of a vault key (`--type`, `--gate`, `--origins`, `--folder`
and the others) are refused with it. A TPM key is served under the defaults of a key
file with `gate = "confirm"`; change its policy in the entry, or in the window's
[policy editor](window.md#editing-a-keys-policy).

### Secure Enclave keys

`chaveiro ssh new <name> --source secure-enclave` makes an ECDSA P-256 SSH key inside the
Secure Enclave of a Mac and serves it. The private half never leaves the chip. The chip
hands back a wrapped copy of the key, which only this Mac's chip can open, and the command
keeps that in the configuration entry; it needs no keychain entitlement, so a build signed
ad hoc makes and uses these keys. A Mac without a Secure Enclave (an Intel Mac without a T2
chip) and every other system refuse the command with the reason. How the entry looks and what
the key protects is in [Configuration](configuration.md#secure-enclave-keys) and
[Security](security.md#keys-the-secure-enclave-keeps).

```console
$ chaveiro ssh new mac --source secure-enclave
Confirm the new Secure Enclave key in the chaveiro dialog.
Made the ECDSA P-256 key mac in the Secure Enclave, SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8. It cannot leave the chip.
Each signature asks for Touch ID or the login password.
The agent serves it now. Its public key:
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABB... mac
```

`--access` chooses what each signature asks, and cannot be changed afterwards, because it is
part of the wrapped key: `presence` (the default) is Touch ID or the login password, and
`biometry` is Touch ID alone, from the fingers enrolled when the key was made. **Enrolling
another finger, or removing all of them, makes a `biometry` key unusable for good**; make a
new key and list its public key again. `--access` goes only with `--source secure-enclave`,
and so do the refusals of the vault key's options and of `--pin`.

The agent asks for the creation in its own dialog and nowhere else. A name an entry
already has, a name with characters outside letters, digits, `-` and `_`, and a file edited
since the agent read it are refused before the dialog. The last line is the public key,
ready for `authorized_keys`; `--json` prints `key`, the entry as `ssh keys --json` lists it,
and `access`, `presence` or `biometry`.

`chaveiro ssh rm <name>` takes a Secure Enclave key too, after you confirm in the dialog.
The chip keeps nothing of its own: the wrapped copy is in the entry, so removing the entry
is deleting the key. It cannot be made again, and a server that lets its public key in stops
letting you in. An entry that this Mac's chip no longer accepts can still be removed. The
output says `Removed the Secure Enclave key`, and `--json` prints `name` and `fingerprint`.

### Starting at login

`chaveiro autostart enable` registers the `chaveiro-agent` next to `chaveiro` and starts
it. Run it again after moving the programs: `chaveiro autostart` says when the registered
agent is not the one beside it. These commands work whether or not the agent runs.

- **Linux:** a systemd user unit, `~/.config/systemd/user/chaveiro-agent.service`
  (`$XDG_CONFIG_HOME` when set). It starts with `default.target`, so it runs on a desktop,
  under a plain window manager, in WSL and on a machine you only reach over SSH. The agent
  then is older than the graphical session; it finds the display when a dialog is due.
- **macOS:** a LaunchAgent,
  `~/Library/LaunchAgents/io.github.chaveiro-rs.chaveiro.agent.plist`, loaded into your
  login session with `launchctl bootstrap gui/<uid>`. `enable` does not restart an agent
  that already runs, so its unlocked keys stay; a moved agent's new path takes effect at the
  next login, or right away if the old one is stopped. `disable` deletes the file and leaves
  a running agent alone until logout. launchd restarts the agent only after a crash signal
  (`SIGSEGV`, a panic's `SIGABRT` and the like), not after `chaveiro stop`, `kill` or an
  exit of its own; on Linux, systemd also restarts it after other failures. A
  `launchctl disable` override makes `chaveiro autostart` report it as not starting, and
  `enable` turns it back on. Over SSH with nobody logged in at the screen there is no
  session to load the agent into: `enable` keeps the file and says the agent starts at the
  next login. The agent it registers is the one beside the `chaveiro` you run, with a link
  such as `~/.local/bin/chaveiro` followed to the real file first: from `Chaveiro.app`
  that is `Chaveiro.app/Contents/MacOS/chaveiro-agent` ([the bundle](install.md#put-the-programs-in-place)).
  From a Developer ID signed `Chaveiro.app` on macOS 13 or later, `enable` registers the
  agent with `SMAppService` instead: a property list inside the bundle
  (`Contents/Library/LaunchAgents/io.github.chaveiro-rs.chaveiro.bundled-agent.plist`)
  that names the bundle's `chaveiro-agent`, and a switch under Chaveiro in System Settings >
  General > Login Items. macOS does not start the agent until you turn it on:
  `enable` and `chaveiro autostart` then say the agent needs approval there, and
  `chaveiro autostart` reports it as starting at login once you have. `enable` removes a
  LaunchAgent an earlier version wrote, after the registration took; `disable` removes
  both. `enable` on a registration that already exists starts the agent if it is not
  running, and leaves a running one alone. A bundle signed ad hoc, a build from source
  and macOS 12 or earlier keep the LaunchAgent. macOS shows a registration only to the
  app that made it, so a `chaveiro` outside the bundle (a build from source, a copy on the
  `PATH` that is not a link into the app) cannot read or remove it: with
  `Chaveiro.app` in `/Applications` or `~/Applications`, its `status`, `enable` and
  `disable` output says so and names the `chaveiro` inside the app to run instead. The approval is a step CI cannot take, so this path has not run on a Mac
  ([checklist](macos-signing.md)). The agent writes its own log to the file above, so the
  property list sets none. Start at login has run only on CI runners so far, not on a Mac
  in daily use (#51). A runner loads the real agent through launchd and checks `enable` (twice),
  a moved agent, `disable`, `launchctl disable`, a crash and `chaveiro stop`, a second agent and
  an idle minute; logging out and in, Login Items and a quarantined binary need a Mac. A
  `kill -SEGV` from a shell must be sent twice: Rust's runtime absorbs the first, since it
  did not come from a fault, and restores the default action.
- **Windows:** the value `chaveiro-agent` under
  `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`. No administrator
  rights are needed. Uninstalling the [MSI](install.md#windows-installer-msi) cannot clean
  the `Run` value of every user, so one can outlive the programs.

On every system, a registration whose program no longer exists starts nothing at login.
`chaveiro autostart` says so and names the program; `enable` says that the registration it
replaced named a program that was gone; and the agent logs the same warning in `agent.log`
when it starts.

### The listener in WSL

`chaveiro wsl install`, `wsl status` and `wsl uninstall` manage the
[WSL](wsl.md#set-it-up) listener of a distribution from Windows, the default one unless you name
another. They run a short script with that distribution's `/bin/sh`, as its default user, and
exit with the status of the program they ran there: for `status`, the ones [listed for
`chaveiro-wsl status`](wsl.md#when-something-is-off). They need no agent. On other systems they
are refused.

### Updates

`chaveiro update check` asks the signed feed whether a newer release exists and says so; it
needs no agent, and with `--json` prints `state` (`disabled`, `up-to-date`, `no-release` or `available`)
beside `installed`, `channel` and, when it found one, `latest`, `published_at`, `expires` (when the
signatures it read run out: the earliest of the manifests, so a beta install hears of the
stable feed running out too) and `signer`; `expires_soon: true` is added in the last seven
days of it, and the text then ends with a warning.
A release that cannot be installed over the running version says so: the text names the
release to install first and its page, `--json` adds `install_first` and `install_first_url`,
and `chaveiro update stage` stops with that message instead of downloading. Install that
release by hand, and `stage` then works from it.
A `beta` install reads both feeds and is offered the newer of the two by version, so the
stable release that follows its last beta is its update.
`chaveiro update check --channel stable|beta` looks in that channel and does not read the
`[update]` table of the file: it is how the agent runs its daily check with the settings it
has in effect. `chaveiro update stage` does the same and then downloads the release asset for this
machine into the `update/staged` directory under the state directory ([locations](configuration.md#locations)),
and prints its path, size and SHA-256 (`state` is `staged`). It installs nothing.
`chaveiro update apply` installs what `stage` downloaded (below).

A feed with no file for the channel (HTTP 404 on `stable.json`, or on both `beta.json` and
`stable.json` for a beta install) means nothing is published there yet: the command says so
plainly and exits 0, so the agent's daily check logs nothing. A missing `.sig` beside a
manifest that is there, and any other HTTP error, are errors.

Only one `chaveiro update` runs at a time on a machine: the state directory holds a lock
(`update/lock`) for the whole run, `apply` included from the receipt check until its answer,
and a second command, or the agent's daily check, finds it taken and stops with a message
that names the lock file; run it again when the first ends. Two applies can not replace the
programs at once.

What is checked, in this order:

1. The manifest (`stable.json` or `beta.json`, with its `.sig`) is verified with the SSH
   public keys built into the program before any of it is read, and only up to a fixed
   size. A manifest of another channel than its file is refused.
2. A manifest whose `expires` has passed is refused: `(update manifest): expected one valid
   until after <now> | received: expired at <time>`. A manifest without `expires` is
   refused too. The maintainer signs the feed again before it runs out, so an expired one
   means the feed has not been looked after, and nothing is offered from it until it is.
   `<now>` is this machine's clock, or the newest publication time it has seen signed when
   that is later, so a clock that runs behind does not accept it; for a beta install, an
   expired `stable.json` is refused as well as an expired `beta.json`. In the last seven
   days the check still works and prints a warning.
3. A manifest older than the newest one seen on that channel, or for a lower version, is
   refused with an error that names both. The feed serving an old, validly signed manifest
   again is how an update is rolled back to a release with a known flaw. What was seen is
   kept in `update-state.json` in the state directory; a file that cannot be read is an error that names it,
   and deleting it forgets what was seen. A manifest signed again with a later `expires`
   keeps its publication time, so it is the same manifest and not an older one.
4. A release that is not newer than the installed one is "up to date", whatever the feed
   says. A newer one whose manifest has a `minimum_installed` above the installed version
   is reported with the release to install first, and `stage` refuses it.
5. `stage` accepts only the asset URL the release is published at, never one the manifest
   invents, stops reading at the size the manifest states, and keeps the file only when
   its SHA-256 and size match.

`stage` and `apply` work only on an install that has an `install-receipt.json` next to the
programs (in `Contents/Resources` of the macOS bundle): `{"schema": 1, "kind": "tar.gz",
"version": "0.2.0", "target": "x86_64-unknown-linux-gnu"}`, where `kind` is the asset the
install came from (`tar.gz`, `zip`, `msi` or `app.tar.gz`) and `target` must be the
program's own. The release archives, the macOS app and the MSI carry one. Without it, an
install made from source or by `apt` or `dnf` says so and requests nothing: those are
updated the way they were installed. A receipt that is there and damaged is an error, not
"no receipt".

The macOS app of the Homebrew cask carries the receipt too (it is the disk image's own app,
and a signed bundle is not changed afterwards), so the receipt alone cannot tell it from an
app dragged to `/Applications`. `stage` and `apply` look in the Caskroom
(`HOMEBREW_CASKROOM`, `$HOMEBREW_PREFIX/Caskroom`, `/opt/homebrew/Caskroom` and
`/usr/local/Caskroom`) for `chaveiro/<version>/Chaveiro.app`, the link brew leaves to the
app it moved into the applications directory, or `<prefix>/bin/chaveiro`, the command the
cask links; when either leads to the app or program this `chaveiro` runs from, they stop before any request, question or change and say to run `brew upgrade
--cask chaveiro-rs/tap/chaveiro`. `update check` still reports the release.

When a release is available, `update check` ends with the step that fits the install, and
`--json` names it in `route`: `stage` (`update stage`, then `update apply`), `zip` (the
Windows zip: install the MSI, or unpack the new zip), `homebrew` (`brew upgrade`) or
`as-installed` (no receipt: the package manager, the new `.deb` or `.rpm`, or a build from
source). `update stage` refuses a zip install before it requests anything, since `apply`
could not install the download.

`chaveiro update apply [--yes] [--json]` installs the release `stage` downloaded. It does
not touch the network. In this order:

1. It reads the receipt, and verifies the staged manifest (the signature, a version newer
   than the installed one) and the staged file (size and SHA-256) again: the staging
   directory is yours, so nothing in it is trusted because `stage` put it there. A file that
   no longer matches is deleted. What is installed is what was hashed: an archive is held in
   memory from the hash to the unpacking, and an MSI stays open (on Windows, closed to
   writes, renames and deletes by other programs) until `msiexec` has finished, so a swap
   of the staged file after the check changes nothing.
2. `[update] install = "ask"` asks `Install it? [y/N]` at the terminal, naming how many keys
   and vaults stopping the agent locks; `--yes` skips the question, and with no terminal and
   no `--yes` the command stops. `"when-locked"` does not ask, and refuses unless no agent is
   running or it holds nothing unlocked (an agent that does not answer counts as holding
   something). The setting is the one the running agent has approved (it reports it in
   `chaveiro status --json` as `update_install`), never what `config.toml` says now; when no
   agent answers, `apply` asks as `"ask"` does.
   Run it as yourself, not from an elevated shell: a process that is elevated would start
   the agent elevated too, so when an agent is running and `apply` is elevated it stops
   before it asks or stops anything, and says to run it from a normal terminal. The MSI
   asks for its own elevation (step 5).
3. It unpacks a Linux archive or the macOS app into a private directory beside the install,
   entry by entry (regular files and directories only, nothing outside the archive's top
   directory, bounded entries and size). If an agent is running, it then runs the new
   `chaveiro-agent --check` from there, with the `--config <file>` of the running agent if it
   has one, and gives it 15 seconds. An agent that does not answer cannot say its file, and
   the default one is taken. When the new version refuses the configuration, `apply` says why
   and stops: the old agent keeps running and the unpacked files are removed. A key file or a
   database with a problem does not stop the update. Neither does a check that cannot run or
   gives no answer, since the update may be what repairs the agent, and `apply` says what
   happened. With `"when-locked"` it makes sure again that nothing is unlocked. An MSI has no
   such check, because its programs are not on the disk before they are installed: when the
   new agent refuses the configuration, you learn it in step 6.
4. It stops the agent as `chaveiro stop --force` does, after stopping the systemd user
   service on Linux (its `Restart=on-failure` would otherwise start a killed agent again in
   the middle of the swap; the service stays enabled), and checks that nothing answers on the
   control endpoint any more. A running agent is never replaced: if it is still there, the
   command stops and nothing is changed.
5. It replaces the programs. Each program of a Linux archive is swapped with the
   old one in a single step where the system has one (Linux and macOS on most file systems),
   or renamed over the old one, which a second name keeps, so no program is ever missing.
   Only a file system that has neither an exchange nor hard links has the old program moved
   aside first. If any step fails, the old files are put back. `chaveiro` is replaced last,
   so after a run that was killed the command is still the old one and `update apply` can be
   run again. Such a run leaves its directory (`.chaveiro-update-*`) beside the install: the
   next one puts back a program the install lacks from the old files in its `previous`, and
   removes it when its own files are in place. If putting one back fails too,
   the work directory is kept with the old files in it, the error names it, and the agent is
   not started again over a half install. The macOS app is swapped as a
   whole, so a program the new release dropped does not stay. On Windows the MSI is run with
   `msiexec /i <file> /passive /norestart MSIRMSHUTDOWN=2`, no shell and no log file of its own. The last
   word keeps Windows Installer from closing the programs of the install that run, this command among
   them. The package installs per machine, so Windows shows its elevation prompt (a quiet `/qn` install from a normal
   process fails with error 1925, and a cancelled prompt is reported as such); only
   `msiexec` is elevated, and `chaveiro` and the agent it starts again keep running as you.
   When the install fails, the error points at the MsiInstaller events in the Windows
   Application log (Event Viewer, Windows Logs, Application), where Windows Installer says
   why; `chaveiro` asks for no log file, because one written by the elevated installer into
   a directory your own programs can write could be redirected. If this step fails the agent that was running is started again.
6. It looks for the agent once more: one that came back by itself during the swap runs files
   that were replaced under it, so it is stopped and counts as one that was running. If one
   was running, it starts the agent again, with the configuration file the old one had. The
   systemd user unit or the macOS registration starts it when that runs this program on the
   same file (no `--config` means the default one) and there is a login session to start it in;
   `apply` starts it itself otherwise, and
   the registration takes over at the next login. A unit you wrote is not changed. The update
   is reported as done only when the agent answers with every key and vault locked. The
   staged files are deleted either way. When the agent does not answer, such as when the new
   version refuses your configuration, the error names `agent.log` and `chaveiro-agent
   --check`.

With `--json` it prints `state` (`applied`), `version`, `previous`, `kind`,
`agent_restarted`, `publisher_checked`, `restart_required`, `configuration_checked` (the new
agent loads the configuration it was then started with; false without an agent to stop and
for an MSI) and `configuration_check_failure` (why it was not checked, or `null`).
`restart_required` is true when Windows Installer finished and asked for a restart of the machine (exit code 3010): the files are in
place and the agent runs from them, and the answer says so. The Windows `.zip` is refused before anything is
stopped; the other kinds are described above.

With `[update] check = false` ([configuration](configuration.md#update)) both commands say
checks are off and make no request. The agent runs `chaveiro update check` once a day
itself (the agent has no network code; it starts the command beside it and verifies what it
left), and `chaveiro status` then has an `update` row, and `status --json` an
`update_available` field with the version, when a newer release is waiting. It is not a
problem and does not change the exit status.

Verifying who published the program (the Developer ID Team ID on macOS, the publisher of the
Authenticode signature on Windows) is written and tested but not enforced: the releases are
not code-signed, so there is nothing to compare, and `apply` says `publisher_checked` is
false. It is switched on with the signing of the releases
([#48](https://github.com/chaveiro-rs/chaveiro/issues/48),
[#192](https://github.com/chaveiro-rs/chaveiro/issues/192)); until then the manifest
signature and the hash are what an update is trusted by.

### Language

The help, the messages and the prompts of `chaveiro` come in English or Brazilian Portuguese, as [Language](configuration.md#language) says. `--json` output, the audit log and the diagnostics of the form `(context): expected … | received: …` stay in English. What the agent explains in a sentence (the `baseline` row, the machine settings, the warnings about the install directory, a change that waits for a restart) and the reason of a refusal are worded by `chaveiro` and the window in their own language: the agent sends a code beside the English sentence, and a code this version does not know is shown as that sentence. The lines the agent asks you to read before it asks in the terminal (what a move or a merge changes, leaves behind or replaces, the policy of a new key, the warning about a vault source you did not approve) and the reason the last answer failed (a wrong passphrase, a missing code) are the exception: `chaveiro` words them in its own language. Custom field names stay as you wrote them. The examples in this document are in English.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | Done. `stop` is 0 when the agent is not running too: it is stopped, as asked, and says "The agent is not running." |
| 1 | The agent answered with an error, did not answer in time, or the answer could not be printed. A field `vault get` was refused leaves standard output empty. A question nobody could answer, with no dialog and no terminal, is this status too. `reload` is 1 when it loaded the file but problems remain; the report is on standard output. `log` is 1 when the hash chain of the audit log breaks; the entries are on standard output and the report is on standard error. |
| 2 | The command line was not understood, or `vault get` would print a secret on a terminal without `--show` or `--copy`. |
| 3 | The agent is not running (every command but `stop`, and the ones that need no agent). |
| 130 | Ended by Ctrl+C, or by another request to end, during a command that may ask in the terminal, or while `vault get --copy` waited to clear the clipboard. |

## The audit log

Every signature, field read, vault write, refusal, lock and unlock is one JSON line in `audit.jsonl`
([where](configuration.md#locations)). Entries carry names, fingerprints and hosts, never a
secret. The file is rotated at 10 MiB; four files and 90 days are kept. The agent does not
start when it cannot write the log. Each line also goes to the system log, where the
programs you run cannot change it, and carries the hash of the line before it: see
[The audit log](security.md#the-audit-log) for what that does and does not cover, and
[`chaveiro log`](#chaveiro) for the check.

```json
{"time":"2026-12-07T21:02:17.131Z","action":"sign","outcome":"allowed","subject":"infra","subject_id":"SHA256:ZanicJayWZmrKTySGA+rZVt8YOuq4TJc4IYi2SW99sc","purpose":"login deploy","host":"web1.example.com","origin":"local","approval":"passphrase","process":{"pid":79510,"name":"ssh","executable":"/usr/bin/ssh","ancestors":["git","bash"]},"prev":"3fa1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"}
```

| Field | Values |
| --- | --- |
| `prev` | The SHA-256 of the line before this one, 64 lowercase hex digits; zeros on the first line of a new log. Absent from lines written before the chain existed. Readers that do not know it ignore it. |
| `action` | What was attempted: see [Actions](#actions). |
| `outcome` | `allowed`, `denied` (you said no or did not answer), `refused` (a rule said no before you were asked), `failed` |
| `reason` | Why, for anything but a plain success: see [Reasons](#reasons). |
| `detail` | What lies behind `reason` when the identifier alone cannot say: the message of a device that did not sign, such as `(security key): expected a touch within 30 s \| received: none`. Absent from other entries. |
| `approval` | `none`, `confirm`, `passphrase`, `master-password`, `master-password+code` (a login with a second step), `master-password+security-key` (one with a security key), `api-key+master-password` (a login with a personal API key), `sso+master-password`, `sso+master-password+code` and `sso+master-password+security-key` (a single sign-on), `quick-unlock` (an unlock by [quick unlock](#quick-unlock): Windows Hello, Touch ID or the TPM's PIN), `burst`, `sign-session` (a file signature under a [signing session](security.md#signing-sessions)), `window` (a field read in the agent's own window, where the click was the confirmation) |
| `origin` | `local`, `wsl:<distribution>` (`wsl` from a relay that names none), `container:<runtime>-<id>` (the first 12 characters of the container id, as `container:docker-3f2a9c1d4e5b`; `container:user:[4026532456]` when the control group names no container, `container:unreadable` when the namespaces could not be read), `unknown`, `forwarded:<host>` |
| `vault` | The vault an entry is about, by the name of its `[vaults.<name>]` table, when the file has [several vaults](configuration.md#several-vaults): entries of `chaveiro vault` commands and the window's vault actions, a vault locked on request, by a timer or by a session event, and a vault key's Windows Hello unlock. Entries about one SSH key, such as a signature or `chaveiro ssh unlock`, name the key and not its vault. Absent for the vault of a `[vault]` table, as in a log written before a file could name several. |

### Actions

| Action | Meaning |
| --- | --- |
| `helper` | The agent refused to start the dialog or window program, or did not trust its answer. `subject` is the file name. |
| `lock` | A key or a vault was locked. `reason` always says why. |
| `login` | A login to the vault's account. |
| `logout` | The vault's account, its session and its offline copy were removed from this device. |
| `mutate` | An `ssh-add` tried to change the agent. Always refused. |
| `policy` | The configuration, or what you approved, was changed or was to be changed. `purpose` says how. |
| `reveal` | A field of a vault item was given out (`chaveiro vault get`, `run`, `git-credential`, the browser extension, the window), or the notes and text fields of a vault were searched (`vault list --in-notes`). |
| `sign` | A signature with an SSH key. |
| `sync` | A sync of the vault with its server. Recorded only when refused. |
| `unlock` | A key or a vault was unlocked. |
| `write` | A change to the vault or to a KeePass database, an import or an export. `purpose` says which. |

### Reasons

The codes do not change, so a script can rely on them. `chaveiro log` prints them, and the window says them in words.

#### Asking you

| Reason | Meaning |
| --- | --- |
| `cancelled` | The program that asked went away before you answered, or you cancelled the Windows Hello, Touch ID or PIN prompt of a quick unlock. |
| `gui-only` | The key asks only in the dialog (`prompt = "gui-only"`), and only a terminal was available. |
| `no-prompter` | Nothing could ask: no dialog and no terminal. |
| `not-asked` | A client read a field on its own, such as the window's next TOTP code, and the gate or a locked vault would have opened a dialog. |
| `prompter-failed` | The dialog program did not start, crashed or broke off. |
| `prompter-protocol` | The dialog program gave an answer the agent does not accept. |
| `recently-denied` | Refused without a dialog: you said no to the same request from the same process a few seconds before. A loop of retries leaves one such record per refusal. |
| `secret-required` | The key needs a passphrase, and the dialog had asked only for a click. |
| `terminal-needs-secret` | Only a terminal was available. A terminal approves with a typed secret, and this key has none. |
| `timeout` | You did not answer in time. |
| `too-many-attempts` | The passphrase, password or code was wrong too many times. |
| `user-denied` | You said no. |
| `wrong-secret` | The secret did not open the key. |

#### Signatures and keys

| Reason | Meaning |
| --- | --- |
| `agent-is-read-only` | `ssh-add` tried to add or remove a key, or to lock the agent. |
| `certificate-expired` | The SSH certificate the request names is past its validity. |
| `certificate-not-yet-valid` | The SSH certificate the request names is not valid yet. |
| `corrupt-key` | The private key could not be read once decrypted. |
| `gate-tightened` | You approved with a click or a quick unlock, and a sync had meanwhile made the key's gate ask for the master password. |
| `host-key-mismatch` | The login names another server key than the one the connection was opened to. An honest client does not send this. |
| `key-changed` | The key behind the entry is no longer the one the agent listed, such as a key file replaced by another. |
| `key-mismatch` | The data to sign names another key than the request. An honest client does not send this. |
| `key-unavailable` | The key could not be read, such as a deleted key file; or a `chaveiro ssh unlock` was approved and the key was not kept, because a reload removed it or changed its policy. |
| `locked-meanwhile` | The key was locked while the request waited for a click, a touch or a PIN, or while a typed passphrase was being checked. Nothing was signed or kept unlocked. Run the command again. |
| `on-device` | `chaveiro ssh unlock` named a key that signs on its device, so there is nothing to unlock. |
| `origin-not-allowed` | The key's `origins` do not list where the request came from. |
| `retains-nothing` | `chaveiro ssh unlock` named a key whose policy keeps nothing unlocked. |
| `session-mismatch` | The login is for another session than the one the connection was opened for. An honest client does not send this. |
| `sha1-refused` | The client asked for an RSA signature with SHA-1. |
| `sign-failed` | The key was at hand and the signature could not be made. |
| `unknown-key` | The agent serves no such key, or a reload removed it while the request waited. |
| `unprotected` | `chaveiro ssh unlock` named a key file with no passphrase, so there is nothing to unlock. |
| `unsupported-key-type` | The request used an SSH host certificate, which no login signs with. |
| `vault-key` | `chaveiro ssh unlock` named a vault key: `chaveiro vault unlock` opens it. |

#### Keys a device keeps

[Keys a device keeps](security.md#keys-a-device-keeps), [the TPM](security.md#keys-the-tpm-keeps) and [the Secure Enclave](security.md#keys-the-secure-enclave-keeps) say more.

| Reason | Meaning |
| --- | --- |
| `device-failed` | The device answered with an error, or with something the agent cannot read. |
| `device-missing` | No device that holds the key was found. |
| `device-refused` | You cancelled the system's prompt, or the device refused. |
| `device-timeout` | Nobody touched the device in time. |
| `enclave-failed` | The Secure Enclave answered with an error. |
| `enclave-key-refused` | The Secure Enclave did not take the key, or gave one the agent cannot read. |
| `enclave-refused` | You cancelled the system's prompt, or it did not accept your fingerprint or password. |
| `no-enclave` | This computer has no Secure Enclave the agent can use. |
| `no-tpm` | This computer has no TPM 2.0 the agent can use. |
| `not-ssh-data` | A security key made for a web site signs only SSH logins and `ssh-keygen -Y` signatures, and this was neither. |
| `tpm-failed` | The TPM answered with an error. |
| `tpm-key-changed` | The TPM's key became another one while you were asked about deleting it. Nothing was deleted. |
| `tpm-key-exists` | The TPM already has a key of that name. |
| `tpm-key-missing` | The TPM no longer has the key. |
| `tpm-key-refused` | The TPM gave a key the agent cannot read. |

#### Login and the vault's state

| Reason | Meaning |
| --- | --- |
| `api-key-refused` | The server did not accept the personal API key. |
| `browser-unavailable` | The browser for a single sign-on could not be opened. |
| `invalidated` | What quick unlock had stored could not be used and was deleted. Unlock with the master password, then turn quick unlock on again. |
| `keyring-unavailable` | The write needs a session, and the system's keyring that may hold it could not be used. |
| `locked` | A browser asked for a password and the vault was locked. |
| `logged-out` | The vault has no account on this device, or its database cannot be read. |
| `login-required` | The server no longer accepts the session: log in again. |
| `no-vault` | The agent has no such vault open. |
| `read-only-vault` | The vault can only be read. |
| `second-factor-unsupported` | The server wants a code sent by email, which single sign-on cannot use here. |
| `sso-not-completed` | The single sign-on in the browser did not finish. |
| `sso-refused` | The server refused the single sign-on. |
| `superseded` | The vault was locked, logged out or unlocked another way while the quick unlock prompt was open, so its answer was not used. |
| `unapproved-source` | No configuration you approved names the vault's source, its server and account or its database. On an `unlock` it is a warning, written once per run at the first unlock. A `login` with an API key or single sign-on is refused before anything is sent. A `sync` or `write` is refused, and the session stays on the device. See [Reloading the configuration](security.md#reloading-the-configuration). |
| `vault-locked` | The vault was locked, or was locked while you were asked. |

#### Reading items

| Reason | Meaning |
| --- | --- |
| `ambiguous-attachment` | Several attachments of the item have that name. |
| `ambiguous-field` | Several custom fields of the item have that name. |
| `ambiguous-item` | Several items have that name. |
| `ambiguous-login` | Several logins match the address Git asked about. |
| `field-absent` | The item has nothing stored in that field. |
| `no-login` | No login with a password matches the address. |
| `password-hidden` | The item's organization hides its password from you. |
| `ssh-private-key` | A private key was asked for. The agent does not release one. |
| `unknown-attachment` | The item has no such attachment. |
| `unknown-field` | The item has no such field. |
| `unknown-item` | The vault has no such item. |
| `unknown-version` | The item's history has no such entry. |
| `unreadable-item` | The entry of a KeePass database has the id of another entry. |
| `unsupported-source` | An earlier password was asked for, and a KeePass database keeps whole versions of an item instead. |

#### The browser extension

| Reason | Meaning |
| --- | --- |
| `bad-proof` | The browser did not prove that it holds the key it was paired with. |
| `browser-name-taken` | Another paired browser has that name. |
| `browser-not-paired` | The browser profile is not paired with the vault. |
| `browser-pairings-changed` | The list of paired browsers is not the one the agent wrote. Pair the browsers again. |
| `browser-pairings-unusable` | The list of paired browsers could not be read, or a newer agent wrote it. |
| `browser-pairings-unwritten` | The list of paired browsers could not be written. |
| `no-challenge` | The browser asked for a password without the handshake that starts a connection. |
| `no-master-password` | Only a key file opens the vault, and the list of paired browsers needs a master password to protect it. |
| `not-a-web-page` | The page's address is not `http` or `https`. |
| `too-many-browsers` | The vault is paired with as many browsers as it can be. |

#### Changing the vault

| Reason | Meaning |
| --- | --- |
| `ambiguous-collection` | Several collections have that name. |
| `ambiguous-folder` | Several folders have that name. |
| `ambiguous-organization` | Several organizations have that name. |
| `conflict` | What was to be changed had changed meanwhile. Nothing was written. |
| `duplicate-key` | The vault holds the SSH key already, or the agent serves it from a file. |
| `folder-not-found` | There is no such folder. |
| `folder-not-trashed` | The folder to restore is not in the recycle bin. |
| `folder-trashed` | The folder is in the recycle bin. |
| `invalid-collection` | The organization has no such collection, or none was named. |
| `invalid-folder` | The folder cannot be used for this. |
| `invalid-folder-name` | A folder cannot have that name. |
| `invalid-item` | The new or changed item is not one that can be saved, such as one without a name. |
| `invalid-key` | The SSH key could not be read, or is of a kind the agent does not sign with. |
| `invalid-organization` | The account is in no such organization. |
| `invalid-setting` | A KeePass database cannot have that setting. |
| `io` | The export file could not be written. |
| `item-missing` | The item is no longer in the vault. |
| `name-taken` | The name is in use, or a `[keys.<name>]` entry refers to the item by it. |
| `named-by-entry` | A `[keys.<name>]` entry names an SSH key item that would be moved or deleted. |
| `no-history` | The item has no earlier versions. |
| `not-a-keepass-database` | Only a KeePass database can do this. |
| `not-a-login` | The item to edit is not a login. |
| `not-a-server-account` | Only an account on a server can do this. |
| `nothing-to-change` | The change would leave everything as it is. |
| `nothing-to-empty` | The trash holds nothing that can be deleted from here. |
| `outcome-unknown` | The server did not say whether it took the write. Sync and look before you try again. |
| `read-only-collection` | You may not add items to the collection. |
| `unsupported-algorithm` | The agent does not make SSH keys of that type. |
| `wrong-passphrase` | The passphrase of the key file to import is wrong or missing. |
| `wrong-type` | The edit is for another kind of item. |

#### Moving an item to another vault

| Reason | Meaning |
| --- | --- |
| `changed-while-asked` | The item or a vault changed while you were asked. Nothing was written. |
| `invalid-pick` | The choices for a merge do not fit the two items. |
| `move-in-progress` | Another move of the item is running. |
| `not-carried` | The item has something a move does not carry. |
| `not-mergeable` | The two items cannot become one. |
| `not-storable` | The other vault cannot hold the item as it is. |
| `read-back-mismatch` | The other vault does not hold what was written to it. The original stays. |
| `same-vault` | The item is in that vault already. |
| `source-changed` | The original changed after it was copied, so it was not removed: the item is in both vaults. |
| `source-gone` | Something else removed the original after it was copied. The item is in the other vault. |
| `source-not-removed` | The original could not be moved to the trash, or the server did not say: the item may be in both vaults. |
| `target-unanswered` | The other vault did not answer. It may hold a copy; the original stays. |

#### The configuration and its baseline

The baseline is the agent's sealed record of the configuration you approved: see [Reloading the configuration](security.md#reloading-the-configuration).

| Reason | Meaning |
| --- | --- |
| `baseline-mac` | The baseline does not match its authentication code: something other than the agent changed it, or its key. The stricter of the file and the baseline is served until `chaveiro reload` loads what you approve. |
| `baseline-not-verified` | `chaveiro vault approve` needs a baseline that an unlock of this run verified, and there is none. |
| `baseline-unreadable` | The baseline could not be read. It is not replaced until you approve something. |
| `beyond-item` | The edit would loosen what the vault's items with the key, or another entry that names it, allow. |
| `config-changed` | The configuration file was edited after the agent loaded it. `chaveiro reload` loads it. |
| `config-not-approved` | The configuration file loosens what you approved, and you have not approved that. `chaveiro reload` asks. |
| `config-unreadable` | The configuration file could not be read, or is not one the agent may rewrite. |
| `config-unwritable` | The configuration file could not be written. |
| `entry-exists` | The configuration has an entry of that name. |
| `invalid-name` | An entry cannot have that name. |
| `invalid-policy` | The configuration does not accept the policy. |
| `invalid-public-key` | The entry's `public_key` could not be read. |
| `key-gone` | The configuration was written, and the agent does not serve the key after it. |
| `key-unusable` | The key file to add could not be loaded. |
| `no-entry` | The configuration has no such entry. |
| `relative-path` | The path of a key file is neither absolute nor starts with `~/`. |
| `reload-failed` | The configuration was written and the agent could not load it. |
| `sealing-source-changed` | `chaveiro vault approve` asks for the password of the vault that verified the baseline, and that vault now reads another source. |
| `sources-unapproved` | The window's Settings page would approve a vault source no configuration you approved names, and only a click was at hand to prove it was you. Refused before its dialog. |

#### The dialog and window programs

| Reason | Meaning |
| --- | --- |
| `helper-changed` | The program changed since the agent started, so it was not started. `purpose` says what differs: content, size, modification time or file. |
| `helper-traced` | Another program was attached to it, so its answer was not trusted. `purpose` names the other one. Linux only. |
| `helper-unchecked` | The agent could not read whether another program was attached to it, so its answer was not trusted. Linux only. |

#### Locks and logout

Every `lock` and `logout` says why. One lock is one record: it names the key when it locked one, and no key when it locked several. A lock that found nothing unlocked is not recorded.

| Reason | Meaning |
| --- | --- |
| `agent-stopped` | The agent stopped. |
| `expired` | The time to stay unlocked ran out. On a failed `unlock`: the master password was typed too long ago for quick unlock, which is now off. |
| `idle` | The vault went unused. |
| `logout` | You logged out of the system. |
| `screen-lock` | The screen was locked. |
| `suspend` | The computer was suspended. |
| `user` | You asked: `chaveiro ssh lock`, `vault lock`, `vault logout`, or the window's Lock. |

#### Any action

The command that failed prints more than the code says.

| Reason | Meaning |
| --- | --- |
| `internal` | An error in the agent itself. |
| `refused` | The vault, the server or the agent does not allow this change or approval. |
| `unavailable` | Something the action needed failed: the vault or its server, a file, or a step of an open dialog. |

### Details of some entries

A `sign` entry for a login made with an SSH certificate has `certificate`: its `key_id`
and `serial`, the `authority` fingerprint, and `configured`, which is false when the client
brought a certificate chaveiro does not serve for the key. The agent did not check the
authority's signature, and `key_id` is text the authority wrote.

A `reveal` entry names the item in `subject`, its id in `subject_id` and the field in
`purpose`; the value is never written.

A `write` entry names the item in `subject` and its id in `subject_id`, when known;
no value is written. `purpose` is one of:

- for an item, `create` (a login), `create note`, `create card`, `create identity`,
  `create ssh-key` and the key's fingerprint, `trash`, `delete` (for good), `restore`, or
  `edit` and the names of the fields it changes: `edit username, password`, with
  `field_order` for a new order of the custom fields;
- for an item's earlier versions, `restore history`, `delete history version` or
  `delete history`;
- for a folder, `create folder`, `rename folder`, `move folder`, `trash folder`,
  `delete folder` or `restore folder`;
- for the whole vault, `empty trash`, `import` or `export`, the last two with the file as
  `subject`;
- for a move to another vault, `move to` and that vault, then what came of it. Once the
  move starts, each record is written once for each of the two vaults;
- for a KeePass database, `create database`, `change master key`, or
  `change database settings:` and the names of the settings, with the database file as
  `subject`. The `approval` of the first is `new-password`.

A `policy` entry names the key in `subject` and its fingerprint in `subject_id`; `purpose`
lists each changed setting, old value then new: `gate confirm → none; retain 8h → session`.
Every attempt is recorded, approved or not. Other changes have the same action:

- a `reload` that loosens: `subject` names the loosened keys, and `settings` for loosened
  settings, and `purpose` starts with `reload: `;
- a save of the window's Settings page: `subject` is `settings`, and `purpose` starts with
  `settings: ` and lists every change and every vault source the save approved;
- quick unlock turned on or off: `purpose` is `quick-unlock on` or `quick-unlock off`;
- `chaveiro vault approve`: `purpose` starts with `approve vault sources` and names them;
- a key added to the configuration or removed from it, and a browser paired or revoked:
  `purpose` says so in words.
