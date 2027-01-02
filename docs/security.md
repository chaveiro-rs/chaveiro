# Security

chaveiro keeps the other programs running as you from using your keys without you noticing.
It is built against two attackers on your machine, and the answer differs for each:

- **Malware running as you** (a script, a dependency, a coding agent, a browser exploit).
  It cannot read the agent's memory or take a secret out of it. It can ask for a signature
  or a field, and the gate and the dialog decide.
- **Root or an administrator.** It controls the kernel, so it can use whatever is
  unlocked. What it cannot do is carry away a key that lives in hardware, or open a
  locked vault without the master password.

A third case, a [full memory image](#a-full-memory-image) (a hibernation file, a VM
snapshot), needs root or the disk, and is covered by locking. Each measure the agent takes
is listed in [What protects the agent](#what-protects-the-agent) with the attacker it is
for, and [Out of scope](#out-of-scope) lists what none of them covers.

## Malware running as you

A program running as you has your files, your network and your display. Against it:

- It cannot read the agent's memory, attach a debugger to it, or recover a secret from a
  dump of the process, from swap or from a crash report.
  [What protects the agent](#what-protects-the-agent) lists the measures on each system and
  what each needs.
- It cannot sign without the key's gate. A script, a dependency or a coding agent that finds
  `SSH_AUTH_SOCK` can ask, and every signature passes the gate, with a dialog that names
  the program that asked. The same goes for a field of the vault read through `chaveiro`
  (`cli_gate`).
- It cannot have a key sign for a remote host or a container the key does not allow. A
  forwarded request signs only when the key's `origins` name that host, and a request from
  a container or another user namespace that was handed the socket (a dev container with
  `SSH_AUTH_SOCK` bind-mounted in) is a `container` request on Linux, which no key allows
  unless its `origins` say so: see [Containers](#containers). This also keeps root on a
  remote host from using your forwarded agent beyond what you allowed.
- It cannot wait for a key or a vault left open for days. Retention has a ceiling, a vault
  locks after going unused, and screen lock, suspend and logout lock both again unless
  their `relock_on` turns them off.
- It cannot use a private key it reads on disk: a key file without a passphrase is refused
  unless its entry says `allow_unencrypted = true`, and a file key never leaves the device,
  so a leaked vault does not reach it.
- It cannot erase or edit its own entries in the audit log unseen: the hash chain breaks at
  the next line, and each entry is also in the system log, which your programs cannot
  rewrite ([how far that goes](#the-audit-log)).

What it can still do:

- Drive the user interface where the system allows it. On X11 any program of yours can read
  the keyboard and click; accessibility interfaces on every system can read and press
  buttons. Wayland, Windows and macOS make that harder, not impossible. The dialog's
  defences are in [The dialog and the keyboard](#the-dialog-and-the-keyboard).
- Get a click given without reading. A confirmation is worth less than a passphrase: use
  `gate = "passphrase"` for the keys that matter most.
- See the screen on Linux. On Windows and macOS the dialog, the Windows Hello banner and
  the window ask the system to leave them out of screenshots, screen recording and screen
  sharing: `SetWindowDisplayAffinity` with `WDA_EXCLUDEFROMCAPTURE` on Windows (Windows
  before 10 version 2004 applies it as `WDA_MONITOR`, so they come out black), a window
  `sharingType` of none on macOS. That keeps a revealed password and the question out of a
  shared screen or a screenshot tool's capture, not out of reach of a program that reads
  the keyboard or the accessibility tree. Only the window's own process can change the
  setting. Known limit: macOS 15 is reported to ignore a `sharingType` of none in some
  ScreenCaptureKit capture paths, and no ScreenCaptureKit recorder has been checked against
  these windows yet, so on macOS 15 and later a recorder may still capture them. X11 and
  Wayland have no such request: any X11 client can read the screen, and a Wayland
  screencast is the portal's to allow. `allow_screen_capture` under `[agent]` turns the
  exclusion off; turning it on is [asked about first](#reloading-the-configuration).
- Rewrite the autostart entry or the agent's program in a place you can write, so that the
  next start runs something else ([Installing the programs where you cannot read them](#installing-the-programs-where-you-cannot-read-them)).

The vault server is a third party of this kind: one that lies about key derivation to get a
password hash that is cheap to guess is refused. A login with weaker settings than this
device knows is refused before anything is sent, and so is a first login on this device with
PBKDF2 below the recommended 600,000 iterations, which has nothing to compare with. Settings
a sync or an accepted login takes, and PBKDF2 below the recommended iterations, are shown as
warnings in `chaveiro vault` and the window.

## Root or an administrator

Root controls the kernel. It can read the keyboard, inject code into the agent, read its
memory, and ask it to sign while a key or a vault is unlocked; it can rewrite the audit log
and the system log copy alike. No program can keep root from using what is unlocked, so the
goal against root is narrower: no key leaves the machine with lasting value.

- **A locked vault** stays as strong as its master password and its key derivation. On disk
  there is only the encrypted copy of the vault and, for an account, tokens that decrypt
  nothing on their own.
- **A key file** stays as strong as its passphrase until it is unlocked.
- **The quick unlock key** is made by Windows Hello, which keeps it in the TPM when the
  machine has one: root can ask Windows Hello for a signature, which still shows its own
  prompt, but cannot copy the key elsewhere.
- **What is unlocked** is in the agent's memory and root can take it. On Windows and Linux
  what the agent holds between requests is [sealed](#the-agent-process) under a key the
  kernel keeps, so a dump of the agent's process alone opens nothing; root can still run
  code inside the agent, or read the kernel, and open it. On Linux root reads the kernel's
  memory unless kernel lockdown is in its `confidentiality` mode. On a Mac with a Secure
  Enclave the key that opens them never leaves the chip: root can ask the enclave to open
  them from inside the agent while it runs, but cannot carry that key away. Every SSH key
  is in plain bytes at the moment it signs. Keys kept in hardware, which root could use but
  not carry away, are being worked out (#207).

How far root gets into the agent differs by system:

- **Windows.** The agent's access list grants SYSTEM and the Administrators group full
  access, so an elevated program opens it, reads its memory and runs code in it. The
  mitigation policies keep out code that arrives through the extension points they name,
  not code an administrator writes into the process.
- **Linux.** Root reads `/proc/<pid>/mem` and attaches with `ptrace`, whatever
  `PR_SET_DUMPABLE` says, unless Yama's `ptrace_scope` is 3. Kernel lockdown in its
  `confidentiality` mode keeps root from reading the kernel's own memory, where the AF_ALG
  key lies, but not from attaching to the agent. `chaveiro status` shows the mode under
  `kernel-lockdown` ([The settings of the machine](#the-settings-of-the-machine)).
- **macOS.** While System Integrity Protection is on, the hardened runtime keeps root from
  the agent's task port as well, so root cannot read its memory or start a thread in it
  through that port. Root can still turn SIP off with a restart into recovery, or replace
  the agent's program for its next start. `chaveiro status` shows SIP under
  `integrity-protection`.

## A full memory image

A hibernation file, a VM snapshot, a crash dump of the whole system or a cold boot attack
holds everything in memory at that moment, pinned pages included: pinning keeps a page out
of swap, not out of a hibernation file. It takes root or the disk to get one. Anything
unlocked when the image was taken can be read from it, on every system: on Windows and
Linux the key that seals the agent's secrets is in the kernel's memory, which the image
holds beside the sealed values. Only the Secure Enclave of a Mac keeps that key out: the
image holds the session keys wrapped by an enclave key, which stays in the chip and is gone
when the agent releases it. What the image catches in the clear is the one value open for a
request at that moment, and its session key. A `vault export` has every item of the vault
open, but only while it reads them: no vault command holds a secret it read from the vault
while its dialog waits for you. What you gave the request itself does stay until it is
answered: the values of a new or edited item, and the key of an `ssh import`. The master
password of a login that waits for its code and a new quick unlock PIN are
[sealed](#the-agent-process) while the next dialog is open. A lock ends the PIN, and turning
quick unlock on stops there; it does not end the password, as a login has no open vault to
lock. The master password that turns Touch ID on is wiped once the key is worked out from it,
before the sheet opens, and the new secret that sheet protects is sealed until you answer.

What keeps a vault out of it is locking first. A vault or key locks on `suspend` unless
its `relock_on` turns that off, and is then wiped before the system sleeps, so it is not in
the hibernation file written after that. A signature that waits for your click holds no
opened key ([When a lock comes during a request](#when-a-lock-comes-during-a-request)).
What you typed just before the lock can still be there: a passphrase, and the key it opens,
stay in memory until the check under way ends. Each system waits for the lock in its own way:
macOS until the agent acknowledges the sleep, which it does after locking; Windows for the
short time it gives a suspend notification. On Linux the agent holds a logind `delay`
inhibitor for sleep and shutdown, which `systemd-inhibit --list` shows as `chaveiro`, and
closes it only after the lock has run, so a suspend waits for the lock, up to logind's
`InhibitDelayMaxSec` (5 seconds by default). It takes a new one on resume. Without logind,
or when logind refuses the inhibitor, the lock races the suspend, and `chaveiro status`
says so under `suspend-wait`. When the system bus hangs up, no suspend or `loginctl
lock-session` locks until the agent has connected again, which it tries after 1 second and
then up to 30 seconds apart; `suspend-wait` says that too. A bus that is missing when the
agent starts is tried in the same way while the other one, system or session, works. A logout does not wait: logind has no inhibitor for it.
Full-disk encryption (BitLocker, FileVault, LUKS) keeps the hibernation file and swap
unreadable to someone who takes the disk while the machine is off.

## Out of scope

No measure below closes these, at either level:

- **Root using what is unlocked**, or reading what you type, as above. The only key root
  cannot carry away today is the [quick unlock](#quick-unlock) key, which Windows Hello
  keeps in the TPM when the machine has one. SSH keys are served from files and vaults, on
  Windows, Linux and macOS from [a FIDO security key](#keys-a-device-keeps), and on Windows
  from [a key made in the TPM](#keys-the-tpm-keeps), and on macOS from
  [a key made in the Secure Enclave](#keys-the-secure-enclave-keeps): root cannot copy the
  private key of any of them. Root can still ask for signatures while it is there.
- **Someone at your unlocked session.** The agent cannot tell them from you. A click
  approves for whoever clicks; a passphrase gate or `cli_gate = "master"` asks for
  something they would have to know. With quick unlock on, your Windows PIN also opens the
  vault.
- **What a program does with what you approved.** A signature or a field you allow is the
  program's from then on, and a key's `burst` lets the same process sign again without a
  dialog for a short time.
- **The clipboard while a secret is on it.** Any program running as you can read it until
  `clipboard_clear` takes it off; the sensitive markers are requests that clipboard
  managers may ignore ([how](#the-chaveiro-command)).
- **The screen on Linux**: X11 and Wayland have no request to keep a window out of a
  capture.
- **A remote host you forward the agent to.** Its root can use your forwarded agent while
  you are connected, for what the keys' `origins` allow for that host.
- **A kernel, firmware or hypervisor that is not yours.** A compromised kernel is root; the
  host of a virtual machine can take a snapshot of it at any time. Side channels between
  processes on the same processor are left to the system.
- **A vault server that deletes.** It cannot read the vault, and one that lies about key
  derivation is refused, but it can delete items or replace them with garbage. A backup of
  your own covers that.

## What protects the agent

Each measure is listed with the attacker it is for and what it needs. "Malware as you" is
the first level above, "root" the second. "A dump" is a copy of one process's memory: root
can always take one, malware as you only where the measures against it fail. The sections
after these tables say how each measure works and where it stops.

| Every system | Against | Needs |
| --- | --- | --- |
| Every signature and field passes the key's gate and the dialog ([How requests are judged](#how-requests-are-judged)) | malware as you | |
| Sealed secrets: what the agent holds between requests is encrypted under a key of its session, opened for one operation ([The agent process](#the-agent-process)) | a dump | a working system sealer, per system below |
| Stack wiped after each request, after each rebuild of the key list and after each dialog answer | a dump | |
| The dialog lives for one question; the window ends and starts afresh once it held a secret ([The agent's window](#the-agents-window)) | a dump of the window or the dialog | |
| The dialog and the window compared with their record before each start ([Replacing a program after the start](#replacing-a-program-after-the-start)) | malware as you that replaces them | an install directory you cannot write to close the gap fully |
| Locking on screen lock, suspend and logout (`relock_on`), and after `lock_after` | malware as you that waits; a full memory image | |
| Audit log with a hash chain and a copy in the system log ([The audit log](#the-audit-log)) | malware as you that edits it | a system log (none on macOS) |

| Windows | Against | Needs |
| --- | --- | --- |
| Pipes for your account only, no remote clients | malware as you, other users | |
| Access list on the agent, the window and the dialog: query, wait and end only for your account | malware as you | |
| Agent restarted so that no launcher keeps a full handle to it | malware as you that finds the launcher's handle later, not one waiting for the start | |
| Mitigation policies from creation: no AppInit DLLs, global hooks, Winsock LSPs or legacy IMEs, only Microsoft-signed images, no dynamic code; libraries from System32 | malware as you that loads code through those | |
| Heap left out of crash reports (`WER_FAULT_REPORTING_FLAG_NOHEAP`), no crash dialogs | malware as you | |
| Secrets pinned out of swap (`VirtualLock`) and wiped when released | the disk | |
| Session keys under `CryptProtectMemory` | a dump, by anyone | |
| Dialog and window left out of screen capture (`WDA_EXCLUDEFROMCAPTURE`) | malware as you that records the screen | Windows 10 version 2004 for exclusion; before it they come out black |
| A copied secret kept out of clipboard history and cloud clipboard | the history and other devices | clipboard tools that honour the formats |
| Lock on suspend from `PBT_APMSUSPEND` | a full memory image (hibernation) | the lock finishing in the time Windows gives |
| Quick unlock key in Windows Hello | root (cannot copy it) | a TPM for hardware |

| Linux | Against | Needs |
| --- | --- | --- |
| Socket in a directory only you can enter, peer read from the kernel | malware as you, other users | a pidfd (Linux 6.5) to pin the peer beyond its start time |
| Request from another namespace classed as `container` | a container handed the socket | `/proc` |
| Not dumpable, no core (`PR_SET_DUMPABLE`, `RLIMIT_CORE`) | malware as you | |
| Agent started again without loader variables (`LD_PRELOAD` and the rest); dialog and window started with an allow-list of variables | malware as you that sets the agent's environment | |
| `PR_SET_NO_NEW_PRIVS` on the agent, the dialog and the window | privileges gained through a program they start | |
| Dialog and window started from the file the agent recorded (`execveat`), and refused when traced (`TracerPid`) | malware as you that replaces or attaches to them | |
| Dialog and window installed unreadable to you (`0711`, owned by root) | malware as you that attaches before they harden themselves | the `.deb` or `.rpm`, or such an install; otherwise Yama's `ptrace_scope` at 1 or more narrows it |
| Secrets pinned out of swap (`mlock`) and wiped when released | the disk | enough `RLIMIT_MEMLOCK` |
| Session keys in a kernel crypto transform (AF_ALG) | a dump, by anyone; root reading kernel memory, only under kernel lockdown `confidentiality` | `CONFIG_CRYPTO_USER_API_AEAD`, AF_ALG sockets not refused by seccomp |
| A copied secret marked `x-kde-passwordManagerHint` | clipboard history | clipboard managers that honour it |
| Lock on suspend, with a logind `delay` inhibitor | a full memory image (hibernation) | logind |

| macOS | Against | Needs |
| --- | --- | --- |
| Socket in a directory only you can enter, peer read from the audit token | malware as you, other users | |
| No debugger (`PT_DENY_ATTACH`), no core | malware as you | |
| Hardened runtime: task port closed, `DYLD_*` variables ignored | malware as you; root too while SIP is on | a release bundle (Developer ID or ad hoc), or a build from source signed with it |
| Dialog and window started with an allow-list of variables | malware as you that sets the agent's environment | |
| Secure event input while a secret field has the keyboard | malware as you reading the keyboard through event taps | |
| Dialog and window left out of screen capture (`sharingType` none) | malware as you that records the screen | not certain on macOS 15 and later |
| Secrets pinned out of swap (`mlock`) and wiped when released | the disk | |
| Session keys wrapped by an ephemeral Secure Enclave key | a dump, by anyone; a full memory image | Apple silicon or a T2 chip |
| A copied secret marked concealed and kept on this Mac | clipboard history, Universal Clipboard | history managers that follow nspasteboard.org |
| Lock on suspend, the sleep acknowledged after it | a full memory image (hibernation) | |
| Tokens in the data protection keychain, this device only | backups and other devices | a Developer ID build with a provisioning profile |

## The settings of the machine

Some of these protections hold only if the machine is set a certain way. `chaveiro status`
lists the settings under `machine`, and `chaveiro-agent --check` under `Machine`, each as
`on`, `off` or `unknown`. They are notes: the agent runs the same either way, and none of
them fails `--check`. Each is read without elevation and without starting a program; one
that cannot be read that way is `unknown`.

| Row | Read from | The protection that depends on it |
| --- | --- | --- |
| `disk-encryption` | The volumes holding the state directory and the cache directory, which may differ: `off` when either is off, else `unknown` when either cannot be read. Windows: the shell's `System.Volume.BitLockerProtection` of the volume each directory's real path is on, through junctions and mounted folders. Linux: whether that volume stands on dm-crypt (`/sys/dev/block`, a device mapper uuid of a type that encrypts: `CRYPT-LUKS1-`, `CRYPT-LUKS2-`, `CRYPT-PLAIN-`, `CRYPT-LOOPAES-`, `CRYPT-TCRYPT-`, `CRYPT-BITLK-`, `CRYPT-FVAULT2-`; dm-verity and dm-integrity do not count). macOS: not read, so `unknown` | What the agent keeps on disk (the vault's cache, the quick unlock envelope, the audit log, the files of the credential store) against someone who takes the disk, and the hibernation file and swap with it ([A full memory image](#a-full-memory-image)) |
| `swap-encryption` | Linux: each area of `/proc/swaps` on dm-crypt or in memory (zram). A swap file on a file system without a block device of its own, such as btrfs, is `unknown`: its device number does not tell what lies under it | A secret swapped out before it was pinned, or by a process that could not pin it, and a hibernation image written to swap |
| `hibernation` | Windows: the power capabilities (`GetPwrCapabilities`): the machine can hibernate and `hiberfil.sys` is there. Listed only while the vault or a key does not lock on `suspend` | A vault or key that stays unlocked through a suspend is written to `hiberfil.sys` ([A full memory image](#a-full-memory-image)) |
| `ptrace-restriction` | Linux: Yama's `/proc/sys/kernel/yama/ptrace_scope`, on above 0; a kernel without Yama is off | Keeping your other programs from attaching to the window or the dialog before they harden themselves ([Get in before the hardening](#the-agents-window)) |
| `kernel-lockdown` | Linux: the mode selected in brackets in `/sys/kernel/security/lockdown`, on for `confidentiality`; `off` for `none` or `integrity`, naming the mode; `unknown` when the file is missing (securityfs not mounted, no lockdown LSM), cannot be read or lists no known mode. Listed only while the sealer in use is AF_ALG | The AF_ALG session keys in kernel memory, which root can read unless the kernel is in `confidentiality` lockdown ([Root or an administrator](#root-or-an-administrator)) |
| `integrity-protection` | macOS: System Integrity Protection, from `csr_get_active_config`, the call `csrutil status` makes. Off when it allows debugging (`task_for_pid`, the kernel debugger, DTrace) or writing the system's files | The task port the hardened runtime closes, which root can open while SIP is off |
| `credential-store` | The store the agent chose at start. Listed when it is the files under the state directory: `chaveiro status` only, since choosing a store may move entries | The vault's tokens, API key and quick unlock envelope, which those files keep unencrypted, readable by anything running as you and by anyone with the disk unless `disk-encryption` is on |
| `suspend-wait` | Linux: whether the running agent holds logind's `delay` inhibitor; `off` names why not (no system bus, a dropped connection to it, no logind, logind refused). Listed while the vault or a key locks on `suspend`: `chaveiro status` only, since the inhibitor is the running agent's | A lock on `suspend` that finishes before the system sleeps and writes its hibernation image ([A full memory image](#a-full-memory-image)) |

FileVault is not read: the one reader that needs no administrator is the `fdesetup`
program, and the agent does not start a program to fill in its status. For the same reason
macOS hibernation (`hibernatemode`, which `pmset` reads) is not listed. Hibernation on
Linux writes to swap, which `swap-encryption` covers.

## How requests are judged

1. `ssh` asks for the identities and gets every public key, locked or not.
2. `ssh` asks for a signature. The agent works out where the request came from and refuses
   it when the key's `origins` do not allow that. A key of a locked vault is the exception:
   its entry may name an origin that gets the master password dialog first (see
   [The vault](#the-vault)).
3. An unlocked key with `gate = "none"` signs. Anything else opens the dialog, and is
   refused when no dialog can open.
4. The decision goes to the audit log, whatever it was.

The agent parses what it is asked to sign. A login is shown with its user and host; a
signature made by `ssh-keygen -Y sign` with its namespace. Data it does not recognize is
shown as such, with a warning.

### The folder in a signature dialog

A signature dialog from this computer or from WSL has a **Working in** line with the
current directory of the signing process (`ssh-keygen`, which Git starts in the repository's
folder). It exists so that approving many commit signatures a day does not mean approving
blind.

It is a hint and nothing more:

- The program that connects controls its own current directory. Another program of yours
  can sign from a folder named like a project it is not working on. The line does not tell
  you the repository is the one you meant.
- It is never an input to a decision. No policy, `origins` list, burst allowance, "allow
  this process" scope or audit entry reads it. A request in any folder is judged the same.
- The agent reads it only for a signature (any namespace), only after the request has
  passed the key's origin check and only when it opens the dialog, so an SSH login costs
  nothing. It uses the signing process itself and not a parent, since a parent shell or
  editor may sit in another folder and would present a guess as the repository.
- On Windows the read needs `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`, more than the
  command-line read needs. A process it cannot open (a higher integrity level, another
  account) has no line, and neither has a 32-bit process on 64-bit Windows. The shipped
  agent is a 64-bit program; a 32-bit build could not read the directory at all.
- From WSL the path is what the listener reports, bounded and cleaned like the rest of its
  hello, and shown with the distribution. A forwarded request has none: the folder is
  on a machine this agent cannot see.
- The agent and the dialog both drop control characters, line and paragraph separators
  (U+2028, U+2029) and invisible or direction-changing formatting characters (the Unicode
  categories Cc, Cf, Zl and Zp, as far as a table-free filter lists them), then shorten the
  path to a fixed width where a wide character counts as two. A folder name cannot add
  lines or reorder text, and cannot take more than two lines. The same filter cleans the
  program names and the distribution that the relay reports.
- The agent sends the folder only to the `chaveiro-prompt` that ships with it. A program
  set in `agent.prompter` does not get the field: its request parser may reject fields it
  does not know, which would turn the request into a denial. Its requests are as before.
  For the same reason the agent and the bundled `chaveiro-prompt` must be updated together:
  a prompter from before this field refuses a signature request that carries it, and the
  request is denied.

Refused always:

- RSA signatures with SHA-1 (`ssh-rsa`).
- Changing the agent through the protocol: `ssh-add`, `ssh-add -d`, `ssh-add -x`. Keys come
  from the configuration only.
- A fourth passphrase attempt in one dialog, or in one question in a terminal.

### Certificates

An SSH user certificate is a public key signed by an authority that a server trusts
(`TrustedUserCAKeys`). The agent serves the certificate of a key
([where it comes from](configuration.md#certificates)) and signs a login that names it, with
the key's own signature and under the key's own policy. A certificate adds no permission:
the gate, `origins`, retention, burst and the audit log judge the request as they would for
the plain key, and the audit record also holds the certificate's key id, serial and the
authority's fingerprint.

- The agent trusts the files you give it. It does not check the authority's signature,
  does not know which authorities a server trusts, and does not read a revocation list.
  Whatever is in `<key>-cert.pub`, in the `certificate` setting or in the vault item's
  `chaveiro.certificate` field is offered if it is for this key, a user certificate and
  valid now. The server is what accepts or refuses the authority. Someone who can write
  these files can make the agent offer a certificate, but cannot make it sign for a key it
  does not hold, and cannot widen the policy of the key: the agent signs with the same key
  whether a certificate is in the data or not.
- A client can name a certificate the agent does not serve for the key. The agent does not
  refuse it, because the signature is the key's own and a certificate adds no permission,
  but the key id and principals are the client's words: the dialog marks them as set up by
  the client, and the audit record says `configured: false`.
- A certificate that is expired, not yet valid (more than 5 minutes before it opens), for
  another key or a host certificate is not offered, and a request that names one is refused (`certificate-expired`,
  `certificate-not-yet-valid`, `unsupported-key-type`, `key-mismatch`) without a dialog.
  The plain key is served all the same: a bad certificate is a problem reported in
  `chaveiro status` and the window, never a reason to refuse the key.
- The certificate file has to be a regular file of at most 64 KiB, and a certificate that
  does not parse, or has bytes after it, is unusable. Its key id and its principals are
  text an authority wrote, so every place that shows them (the dialog, `chaveiro status`
  and the window) drops control, line-separator and direction-changing characters first,
  and the dialog cuts them to a fixed width.
- The key id, principals and end of validity are sent to the dialog only for the bundled
  `chaveiro-prompt`, the same as the folder. A program set in `agent.prompter` gets the
  request without them.

### The dialog and the keyboard

On Windows the dialog takes the keyboard only for a request you are waiting for: the
window in front belongs to the program that asked, to one that started it, or shows its
console. Otherwise it opens on top without becoming the active window and waits for a
click, so a request from the background cannot catch what you are typing elsewhere. The
window is created that way, not just left alone: Windows activates a new window by itself
once you have been idle for a few seconds. A key or click that arrives while the dialog
is taking the keyboard could still land on its approving button, so for 400 ms after the
window appears, anything that approves is dropped: the approving button (Log in, Sign,
Save and the others), the burst button, `Enter` on them and `Enter` in the password field. Each time the window is activated again,
`Enter` and `Space` are held for another 400 ms; clicks are not, since a click on a window
you can see is your answer. Deny, Cancel and `Esc` work at once, and typing is never
swallowed. An `Enter` that comes during the hold is dropped, not kept for when it ends: a
kept one would answer the question the moment the hold ran out, with nothing to show the
user had seen it. A key held down since before the dialog opened does not repeat into an
answer. In a dialog without a password field, text typed into it holds `Enter` and `Space`
for another 400 ms, and so does each one the hold dropped: someone caught in the middle
of a sentence has to stop typing before a key answers. A pause of that length followed by
`Enter` still answers, so this narrows the mistake and does not rule it out. To take the keyboard it presses no key: it sends one empty mouse event, which moves nothing and
clicks nothing, and asks for the foreground. It never changes the system's foreground
lock time-out.

On macOS, while the password field of the dialog, or a password, passphrase or hidden
field of the window, has the keyboard and its window is the active one, the program turns
on secure event input (`EnableSecureEventInput`): other programs' event taps, the way a key
logger running as you reads the keyboard, get nothing of what is typed. A dialog that opens
in the background has its field focused but leaves secure input off until you click it, so
the program you are typing into keeps working. It goes off when the field loses the
keyboard, when the window stops being the active one, and when the dialog closes, whether
it was answered, refused or timed out. A field that goes away while it has the keyboard (a
form that closes, the dialog switching to Windows Hello) is noticed within a second. macOS
turns it off for a process that ends. Each program keeps the system's count balanced, one
disable for every enable, so it never leaves secure input on for the rest of the session.
While it is on, tools that watch the keyboard, such as text expanders and global
shortcuts, see nothing. It does not stop a program with
accessibility access from reading the window's contents. Windows and Linux have no such
switch.

### What a burst covers

"Allow this process for 30 s" lasts for `[agent] burst` and covers one key and one origin, or
one field of a vault. Within them it covers the process that asked, and another process of the
same system (the agent's own, or one WSL distribution) when one of these holds:

- **Both belong to one job of a terminal.** They have a controlling terminal and are in the
  same process group, and its leader is the process itself or one above it, in both. A group
  led by a desktop, by the leader of a terminal session, or by a process that is not above them
  does not count: programs a file manager or a desktop shortcut starts stay in such a group and
  share nothing else.
- **Both run under the same `git` command.** That is the first `git` in a row above the process.
  The grant does not go on to the shell or the editor that ran it.
- **Both run under the same parent in one terminal**: the shell you typed in, or a script. The
  parent has to be in the terminal session of the process, so a terminal emulator or the
  `tmux` server does not count, and the later process at most three levels below it.

On Linux and macOS neither the job nor the parent counts without a controlling terminal: a
desktop looks the same as a script there, and a panel can put an editor and all it starts in
one process group. Only the same `git` command counts then. What the agent could not read
counts against the request, so a process with an unread session covers only itself. A WSL
listener older than the agent does not send the sessions: bursts there cover one process, and
no signing session is offered, until the listener is updated.

Two cases go by name. Windows has neither process groups nor terminal sessions, so there the
parent counts unless it is a program known to start unrelated ones: Explorer, a launcher, a
terminal. A desktop started by hand from a Linux console has that console's terminal, so the
common ones are known by name too. A program that is not on the list and starts others lets a
grant for one reach the next.

A grant given to a forwarded connection covers whatever the remote host sends over it until the
time ends. The process the agent sees is the `ssh` on your side, whatever asked on the other.

### Signing sessions

A key with [`sign_session`](configuration.md#signing-sessions) lets one approval stand for
hours of file signatures. The setting is off by default, bounded at 8 h so an approval does
not carry into the next day, and turning it on or making it longer is a loosening that
`chaveiro reload` and the policy editor ask about.

While a session is in force, any program running as you that can run under the approved
program can sign files of that namespace with that key, without a dialog: a command typed
in that shell, a script or build it runs, a Git hook, and for an editor every extension and
terminal of it. Malware running as you can also get code under that program, for instance
by changing a shell's startup files or a hook before the next command runs. So a session
means: for that long, commits and tags can be signed in your name by what runs there. It
allows no login, no other namespace and no other key, and nothing from another origin. A
session for a forwarded origin covers whatever the remote host sends over that connection.
Use a separate key for commits, and end a session early with `chaveiro ssh lock`.

The audit log records such a signature with the approval `sign-session`.

### When a lock comes during a request

Whether a key is at hand is decided without opening it. A retained key or a vault's key is
opened after your click, for that one signature, and a request that you refuse or leave
unanswered never opens it. A lock that reaches the key meanwhile, from `relock_on`, the
window, `chaveiro ssh lock` or a vault that locks, does this:

- **A dialog that asks for a click** closes, and the signature is refused. A click that was
  already on its way is refused too. This also holds for a key file without a passphrase
  and for a key a device keeps.
- **A device that waits for a touch or a PIN** is told to stop, and a signature it makes all
  the same is thrown away.
- **A passphrase being checked** comes too late: nothing is signed, the key is not kept, and
  no burst or signing session starts. The same goes for `chaveiro ssh unlock`, in the dialog
  and in a terminal.
- **A dialog that asks for a passphrase or the master password** stays open, since the key
  needs it after the lock as before. What you type after the lock unlocks the key again.

The first three are in the audit log with the reason `locked-meanwhile`. A master password
whose check a lock of the vault ends is there as `key-unavailable`. A key whose time to stay
unlocked runs out while its dialog waits for a click was not locked by anyone: after your
click the agent asks for the passphrase. A lock of another key changes nothing. A key that a
reload drops and another brings back during a request counts as locked.

### After you say no

One dialog is open at a time, and every other request waits behind it. A program that asks
again after each Deny could keep you facing dialogs and hold up the signatures you want.
So after you deny a dialog, one that asks for a PIN included, the same process is refused
the same request for 5 seconds without a dialog: a signature with the same key, or the
same question (a vault unlock, a field, a login, a policy edit, a reload) about the same
key, item, account or file. The audit log records the first of those refusals as
`recently-denied`, and stays quiet about the rest, so a loop leaves one record per Deny
rather than thousands.

- The process is told apart by its id and its start time. One whose start time cannot be
  read is not paused, since nothing would tell it from the next process to get its id.
- Running the command again starts a new process, which is asked as usual. So does `ssh`
  trying its next key: another key is another request. If you denied by mistake, run the
  command again.
- Only a Deny counts, or a system prompt that ends as `device-refused`, such as the one
  Windows shows for a security key when you close it. A dialog that timed out, a client that
  hung up, or a wrong passphrase three times does not pause anything.
- The agent's own window is never paused: each of its requests is a click of yours.

## Asking in a terminal

With no graphical session the agent asks in the terminal of the `chaveiro` command that
made the request ([how](command-line.md#without-a-graphical-session)). That changes less
than it may seem:

- Only typed secrets are asked there: a passphrase, the master password, a login code. A
  terminal never answers yes or no. The program at the other end of the control channel
  could be any program of yours, and only a secret shows that you are there. Signatures
  are never asked in a terminal; with no dialog they are refused. The one thing typed
  before a secret is a word the agent names, for a vault source no approved baseline
  names ([why](#reloading-the-configuration)); that is a pause to read, not an answer,
  and the agent never sees it.
- A graphical session always wins: when a dialog can open, the terminal is not asked.
- `prompt = "gui-only"` keeps a key file's passphrase out of terminals: `chaveiro ssh unlock`
  refuses such a key. It cannot do the same for a vault key, whose policy is unknown until
  the vault is unlocked: the master password unlocks the vault whatever its keys say, so a
  `gui-only` vault key can be used after `chaveiro vault unlock` in a terminal.
- `chaveiro` reads the answer from the terminal device with echo off, never from standard
  input, and turns echo back on whatever happens, Ctrl+C included.
- Whoever shares an item with you names it. The question, and what `chaveiro` prints without
  `--json`, shows the names of items, folders, vaults and programs and the words of a server
  through the filter that [folder names](#the-folder-in-a-signature-dialog) go through, so
  none can move the cursor, start a line of its own or reverse the text around it. A field
  from `chaveiro vault get` and everything in `--json` are printed as they are, because
  another program may read them.
- The answer goes to the agent as one line on the control channel, which only your account
  can open. Both ends hold it in buffers that are wiped, `Debug` output shows it as
  redacted, and it is never logged. What is left is described under
  [The control channel](#the-control-channel).

A program of yours can drive this path as well: open the control channel, offer a terminal,
and answer the questions itself. That gives it nothing it could not already get. It has to
know the secret to unlock anything, and a program that runs as you can read your key files
and the copy of the vault, and test guesses against them offline at full speed. What the
agent adds to that is bounded:

- Each answer that is not accepted costs a one-second pause, and the agent asks one
  question at a time across all its connections. Guesses through it run at about one per
  second, however many connections are open. Three wrong answers end a question; a new
  request gets three more, after the same pauses.
- Every question that ends without the secret is in the audit log (`too-many-attempts`,
  `user-denied`), so a run of guesses shows there.
- The master password of a login goes to the server, which applies its own limits.

While a question waits in a terminal, other questions wait behind it, dialogs included,
until it is answered or times out. A program of yours can hold the agent up that way; it
could also stop the agent outright.

## The control channel

Master passwords and passphrases typed in a terminal, the halves of a personal API key, the
fields `vault get` releases, the secrets of an item `vault add` or `vault edit` writes, and
a generated password cross the control channel as JSON lines. On both ends:

- Each line is read through a buffer that wipes the bytes it hands on, and the line is
  collected in a buffer that is wiped when dropped. When a line outgrows that buffer, the
  bytes move to a larger one and the old one is wiped before it is freed, so growth leaves
  no copy behind.
- Each line is serialized into a buffer that grows the same way and is wiped once written.
- The secret itself is held in a value that is wiped when dropped. A secret without a
  character JSON escapes is copied straight from the wiped line. One with such a character
  (`"`, `\`, a control character) is decoded into a buffer that is wiped once the value has
  its copy, not in the JSON parser's own buffer, which is freed without being wiped.

Some copies remain out of reach:

- The bytes of the next line that were read along with the current one stay in the read
  buffer until that line is read.
- The operating system keeps its own copy in the socket or pipe buffer until it is read,
  and the allocator may keep freed memory around until it is reused. Memory of the window
  is not pinned out of swap; the [`chaveiro` command](#the-chaveiro-command) pins its own.

## The agent process

- The sockets live in a directory only you can enter and are created for you alone. On
  Windows the pipes admit your account only and reject remote clients.
- With [`[agent] openssh_pipe`](configuration.md#agent), off by default, the agent also
  serves `\\.\pipe\openssh-ssh-agent` on Windows. The pipe has the same access list, and
  its requests are judged and logged like those of the agent's own pipe. Turning it on is
  not a [loosening](#reloading-the-configuration) and asks nothing: no key asks for less,
  and any program that can open this pipe could already open the other. What changes is who
  finds the agent without being told. A program that only knows OpenSSH's name can now ask
  for signatures, a key whose `gate` is `none` signs for it, and an `ssh` with
  `ForwardAgent` on may forward the agent to a server although you never pointed it at
  chaveiro. Whoever creates a pipe first owns its name, so a program that started before
  the agent can hold this one and answer in its place; `chaveiro status` then names it.
- The agent identifies the program on the other end from the kernel (`SO_PEERCRED` and a
  pidfd on Linux, the pipe's client process on Windows) and guards against a recycled
  process id.
- On Unix the agent closes a connection whose client has another user id than its own, and
  logs a warning. The directory keeps other users out, but not root and not a process that
  was handed the socket. This does not catch a rootless container, which runs as your own
  user id: see [Containers](#containers). On Windows nothing more is needed, as the pipe's
  access list names your account alone and it rejects remote clients, so a client of another
  user cannot open it. The agent's control socket was not changed.
- Decrypted keys and passphrases sit in memory that is pinned out of swap and wiped when
  released.
- Secrets the agent holds between requests are also sealed: encrypted in memory with
  AES-256-GCM under a key of their own session, a nonce of their own (the session counts
  its values, and a new session draws a new key, so a nonce never repeats under a key), and
  the session's id bound in as associated data. Each is opened for one operation and the clear copy is
  wiped after it. When a session ends (the vault locks, a retention runs out) its key is
  wiped, and what it sealed can no longer be opened: trying gives an error, not the old
  value. What is sealed is listed under [The vault](#the-vault) and [Quick
  unlock](#quick-unlock), plus SSH keys retained after a signature (`retain`).
  - On Windows the session keys are themselves kept encrypted with `CryptProtectMemory`
    (`CRYPTPROTECTMEMORY_SAME_PROCESS`), which the agent checks at start with a real seal
    and open. A key lies in the clear only while a value is sealed or opened under it, or
    while a read seals a batch of values: at most 256 values or 64 KiB, after which the
    key is encrypted again and the stack the cipher used is wiped.
    A minidump or a memory scan from user mode finds ciphertext and the encrypted key;
    neither opens anything outside the agent's process. It does not protect against code
    running inside the agent, nor against a [full memory image](#a-full-memory-image) of
    the machine, which holds the kernel's own key for that call.
  - On Linux each session key goes into the kernel: the agent opens an AF_ALG socket bound
    to `gcm(aes)`, sets the key on it with `ALG_SET_KEY` and wipes its own copy. Each seal
    and open is a request on that socket, and closing it ends the session and frees the
    key. The agent's memory holds two file descriptors and no key; a test reads every
    readable mapping of a child through `/proc/<pid>/mem`, as root could, and finds no
    trace of a known key handed to AF_ALG, where it finds the same key held in the child's
    own memory. The kernel bounds one
    request by the socket's send buffer, so a value longer than 32 KiB, or than the send
    buffer holds where `net.core.wmem_default` is small, is sealed in parts, each with its
    own nonce and its place bound in. A request that still does not fit fails rather than
    waits. This needs the kernel's AEAD interface
    (`CONFIG_CRYPTO_USER_API_AEAD`, the `algif_aead` module) and a process allowed to
    open AF_ALG sockets: a container's or sandbox's seccomp filter can refuse them. The
    agent checks this at start with a real seal and open. Root can read the key from the
    kernel's memory unless kernel lockdown is in its `confidentiality` mode, and a [full
    memory image](#a-full-memory-image) holds it.

  - On macOS each session asks the Secure Enclave for a new P-256 key that is not
    permanent: no keychain item, so no entitlement is needed and a build from source or
    the ad hoc bundle gets one too, and no access control, so nothing asks you. The
    session's AES key is encrypted to that key's public half
    (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`) and wiped; each
    seal and open asks the enclave to decrypt it for that one operation, a median of 0.9 to
    1.4 ms on an Apple silicon CI runner, and wipes it after, with the stack the operation
    used (AES's key schedule begins with the key). A read that seals a database's values
    asks once per batch of at most 256 values or 64 KiB. A test searches the readable memory of
    a process holding a session and finds no copy of its key. Ending the session releases the
    enclave key, after which the wrapped key opens nothing. A dump of the agent, and a
    full memory image, hold wrapped keys and sealed values; code running inside the agent
    can still ask the enclave to open them while the session lasts. A Mac without a
    Secure Enclave (Intel without a T2 chip), or one whose enclave refuses, falls back as
    below, and the agent checks this at start with a real seal and open.
  - Where one of these checks fails, and on other systems, the session keys are pinned
    and wiped like any other secret but kept in the clear in the agent's memory: whoever
    can read that memory can open what they seal. The stack is wiped after each operation
    here too. `chaveiro status` names the backend on
    its `sealed` row and lists the fallback as a problem, with the reason;
    `chaveiro-agent --check` gives the reason on its `Memory:` line.
  - After each request, and after each rebuild of the key list that a vault unlock, sync
    or lock sets off, the agent wipes 128 KiB of its stack below the loop that did the
    work. Crypto code leaves copies there that no drop reaches, such as an AES key schedule:
    a memory dump taken after a vault read found the user key in that dead stack, and
    after a lock too, until this wipe. It wipes as much the same way inside a request before
    a sync, a write or the download of an attachment waits for the server, and before a
    dialog opens or waits for its turn, since each can take minutes, and again after each
    answer is checked. The thread of each sync nobody asked for wipes its own after it. The
    thread that reads the dialog's answers, master passwords and passphrases included, wipes
    its stack the same way after each answer. It reads them through a buffer that wipes each
    answer as it is consumed, into a line buffer that never grows and is wiped after
    decoding. The secret is decoded from that line straight into a value wiped when dropped,
    escapes included, so the JSON parser keeps no copy of its own.
  - Argon2's lanes, for a Bitwarden-compatible account or a KeePass database, run on
    threads started for that one derivation, which wipe their stacks the same way before
    they go.
- On Linux the agent cannot be dumped or traced by your other programs
  (`PR_SET_DUMPABLE`), and its core size is zero. On Windows its process and threads carry
  an access list that keeps your other programs from reading its memory. A crash shows no
  dialog (`SetErrorMode`), and the report Windows Error Reporting makes leaves out the heap,
  where the secrets live (`WerSetFlags` with `WER_FAULT_REPORTING_FLAG_NOHEAP`). The crash
  itself is still reported, and full dumps an administrator configures under `LocalDumps`
  are not affected. These slow a same-user attacker down; they do not stop one with
  administrator rights.
- A crash writes one line to standard error: the thread, the source file and line, and a
  fixed text saying the message was left out. The message of a panic can hold what the
  program was working on (the error an `unwrap` met, both sides of a failed comparison), and
  wherever standard error goes keeps it: the journal for an agent systemd starts, the
  terminal and its scrollback for `chaveiro`. A release build then aborts, as it does on
  every panic. A debug build writes the message too, and a backtrace when `RUST_BACKTRACE`
  asks for one. This holds for every program: the agent, `chaveiro`, the window, the dialog
  and the WSL relay.
- On Linux the agent, the dialog and the window set `PR_SET_NO_NEW_PRIVS`: a program they
  start gains no privileges from a set-user-ID bit or file capabilities. `chaveiro status`
  counts it with the other measures (`no_new_privileges` in `--json`), and lists a failure
  as a problem.
- On Linux the loader reads a few variables before the agent's `main` and loads code from
  them: `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `LD_ORIGIN_PATH`, `GCONV_PATH` and
  `GLIBC_TUNABLES`. When one is set, the agent starts itself again from `/proc/self/exe`,
  with the same process id and arguments and without them, and logs which ones it removed.
  Nothing is read or held before that. The library still ran in the first start, where it
  can do whatever a program of yours can; it just has no place in the process that holds
  the keys. The second start has a marker, `CHAVEIRO_REMOVED_LOADER_VARIABLES`, and none of
  those variables, since the first passes it an environment without them. A start with both
  the marker and a loader variable did not come from the agent: it exits with an error
  naming the variables, before it reads its arguments, rather than run with them or start
  a third time.
- The bundled dialog and window start with an allow-list of the agent's environment: the
  display and session (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, `XDG_*`,
  `DBUS_SESSION_BUS_ADDRESS`, `WSL*`), the locale (`LANG`, `LANGUAGE`, `LC_*`), `HOME`,
  `USER`, `TMPDIR`, `TZ`, a few keyboard, cursor and scale settings, the paths to font,
  keyboard and cursor data that NixOS and Guix set (`FONTCONFIG_FILE`, `FONTCONFIG_PATH`,
  `XLOCALEDIR`, `XCOMPOSEFILE`, `XKB_CONFIG_ROOT`, `XCURSOR_PATH`), and chaveiro's own
  `CHAVEIRO_*`. Graphics variables such as `LIBGL_DRIVERS_PATH`, `VK_ICD_FILENAMES` and
  `__EGL_VENDOR_LIBRARY_FILENAMES` load code into the process where the master password is
  typed, and they do not reach it; neither does `PATH`. macOS uses the same list, so the
  helpers get no `DYLD_*` variable. The agent itself does not start again on macOS: it
  relies on the hardened runtime, under which the loader ignores `DYLD_INSERT_LIBRARIES`,
  `DYLD_LIBRARY_PATH` and the rest. Every bundle a release makes has it, the ad-hoc one
  included. A build from source does not unless it is signed as
  [Installing](install.md#macos-gatekeeper) shows, and such an agent loads the library
  `DYLD_INSERT_LIBRARIES` names. A prompter you name in `agent.prompter` keeps the whole environment. Windows has no
  loader variables and passes the environment as it is.
- What that leaves open: a program that can set the agent's environment
  (`environment.d`, a shell profile, `systemctl --user set-environment`) can usually
  rewrite the autostart entry or the agent itself too, and then runs what it likes at your
  next login. The measures above close the environment route alone.
- macOS (built and tested in CI, packaged as an app bundle signed ad hoc, or with a
  Developer ID when the release has the Apple secrets): the agent
  identifies its peer with
  `getpeereid`, `LOCAL_PEERPID` and the peer's audit token (`LOCAL_PEERTOKEN`), and refuses
  a peer whose token names another process id or user than the other two. It pins the peer
  by the token's pid-version, which every fork and exec advances, and compares it with the
  live token of that process (`task_name_for_pid`, `task_info`) on every later read, besides
  the start time from `proc_pidinfo`. That closes a process id reused after the agent
  identified the peer, and a peer that runs another program after it is identified (it is
  refused). Where the kernel refuses the task name port, `proc_pidinfo`
  (`PROC_PIDUNIQIDENTIFIERINFO`, no permission needed) stands in for it: the process's
  unique id, which the kernel never reuses, is pinned when its pid-version matches the token
  and the token read again shows the same process still holds the id, and every later read
  compares both. A peer that fails either check counts as exited. Only if that call fails
  too does the start time alone pin, as on Linux before 6.5. Still open: the kernel does not record the
  token at `connect`; it reads the token of whichever process holds the id the socket last
  used, so a peer that exited and whose id went to another process of the same user before
  the agent's first read is taken for that process, a peer that ran another program between
  `connect` and that read is accepted as the new image, and when a descriptor is shared
  (fork, `SCM_RIGHTS`) the token names the holder that used it last. `ptrace(PT_DENY_ATTACH)` keeps debuggers from
  attaching with `ptrace`, the
  core size is zero, and secrets are pinned with `mlock`. Reading the agent's memory through
  its Mach task port is governed by code signing (the hardened runtime, no
  `get-task-allow`). Every bundle a release makes has the hardened runtime, the ad-hoc one
  included, and needs no exception from it. Builds from source do not, unless signed as
  [Installing](install.md#macos-gatekeeper) shows: a same-user program is still refused by
  the system's own `task_for_pid` rules, but one holding the debugger entitlement is not.
  Not covered either: a root process, a debugger attached before the agent starts (the
  agent then exits). On macOS, `suspend`
  comes from IOKit's system sleep message. `screen-lock` comes from two sources: the
  console user in the SystemConfiguration dynamic store, so switching to another user or
  to the login window locks, and the Darwin notify name
  `com.apple.sessionagent.screenIsLocked`, which loginwindow posts when the screen locks.
  That name is undocumented and could change in a macOS update; if it stops being posted, a
  plain screen lock no longer relocks, and `suspend` still covers a Mac that asks for the
  password after sleep. Any process of the user can post the lock and unlock names too. A
  forged post can force a relock but cannot suppress one: every lock from either source is
  acted on, even after another lock with no unlock in between (as on Linux and Windows), and
  an unlock never unlocks anything. There is no `logout` event: a logout shows as losing the console. What
  CI shows: a probe saw loginwindow post the lock name after `pmset displaysleepnow`
  locked a runner's session, and tests show that posting the names reaches the monitor.
  That command locks a runner only some of the time, so no CI run so far records the
  monitor receiving a real lock. The unlock name has never been seen posted, and a real
  Mac has not checked any of these paths yet (#51).
- On macOS, `chaveiro autostart enable` writes
  `~/Library/LaunchAgents/io.github.chaveiro-rs.chaveiro.agent.plist`, mode 0644, owned
  by you, through a temporary file renamed into place. It holds the label, the absolute path
  of the agent as the program (`ProgramArguments`, with no arguments after it),
  `RunAtLoad`, `KeepAlive` with `Crashed` (a restart only after a crash signal such as
  `SIGSEGV`, `SIGILL` or a panic's `SIGABRT`; not after `SIGTERM`, `SIGKILL` or any exit of
  its own, which is narrower than `Restart=on-failure` on Linux) and `ProcessType`
  `Interactive`; no environment and no other program. Anything running as you, and root, can rewrite that file or the agent it
  points at and have it run at your next login, as with the systemd unit on Linux and the
  `Run` key on Windows; the file adds no path that was not open before.
  From a Developer ID signed `Chaveiro.app` on macOS 13 or later, `enable` registers the
  agent with `SMAppService` instead, from a property list inside the bundle
  (`Contents/Library/LaunchAgents`, label `io.github.chaveiro-rs.chaveiro.bundled-agent`,
  the program named relative to the bundle). The signature protects that file: changing it
  breaks the bundle's seal. macOS lists the item under Chaveiro in System Settings >
  General > Login Items and starts it only once you allow it, which `chaveiro autostart`
  reports. The decision (bundle layout, the property list, `codesign` naming a Developer
  ID Application authority and a team, `SMAppService` present) is unit-tested; the
  registration itself and its approval need a signed bundle on a Mac and have not run on
  CI ([checklist](macos-signing.md)). A LaunchAgent an earlier version wrote is removed when
  the registration succeeds, and its job keeps running until you log out.
- On macOS the few named secrets kept across restarts (the API key and the refresh token)
  are generic passwords in the Keychain, service `chaveiro`, and no longer files.
  An instance run with its own `CHAVEIRO_STATE_DIR` uses the service
  `chaveiro-<16 hex>` instead ([how](configuration.md#credentials-of-a-second-instance)), so
  a sandbox never reads, overwrites or deletes the real install's items.
  Each item asks for `AfterFirstUnlockThisDeviceOnly` and is marked not synchronizable.
  Which keychain holds it depends on the binary: the login keychain ignores the
  accessibility class, and only the data protection keychain honours it, which needs a
  keychain access group entitlement. A Developer ID build with an embedded provisioning
  profile carries `keychain-access-groups` (`<TeamID>.io.github.chaveiro-rs.chaveiro`);
  the agent asks the system for it (`SecTaskCopyValueForEntitlement` on its own task) and
  stores in the data protection keychain when it is there. Any other binary, such as a
  build from source or the ad-hoc bundle, stays in the login keychain, where the class
  states intent and protects nothing. `chaveiro status` names which one is in use. Login
  keychain items are encrypted with your login password, are included in Time Machine
  backups and move to another Mac with Migration Assistant; a data protection item with
  the this-device-only class does not move to another device in a backup. Items an
  earlier version left in the login keychain move into the data
  protection keychain, and files into the login keychain on the way, when each is first
  read, by the same steps: the entry is added without overwriting one that is there, read
  back and compared, and only then is the old one deleted; if any step fails the old
  entry stays, the error names the entry, and the next read of that entry in a new process
  tries again. When an item is in both keychains, the login one wins: a build without
  the entitlement keeps writing to the login keychain after an entitled build moved the
  items, so that copy is the newer, and it replaces the data protection one the same
  way. The reverse mix has a limit: a build without the entitlement cannot reach the data
  protection keychain, so logging out from it cannot clear a copy an entitled build made,
  and the entitled build serves that copy again. Log out with the build that logged in.
  The new signature may be asked by the system for permission to read a
  login keychain item the old build made (the Keychain binds items to the program that
  created them); denying it makes that read fail until the item is allowed or removed. The
  entitlement path cannot run on CI, whose binaries are unsigned: tests cover the choice
  and the migration against fakes, and that the data protection flag reaches the system, not
  that a signed binary can use it ([checklist](macos-signing.md)).
- On Windows that access list lets your other programs query the agent's basic state,
  wait for it and end it, nothing more. `Stop-Process` and `taskkill /F` ask for more
  than the right to end a process, so without elevation they fail with "access denied"
  on the agent, the window and the dialog. The list is not widened for them: full query
  access would open the agent's token and its working set to every program you run.
  To end an agent that hangs, run `chaveiro stop --force`, which asks for that right
  alone ([how it finds the process](command-line.md#stopping-an-agent-that-hangs)), or
  end it from an elevated shell.
- On Windows the access list does not bind the program that starts a process:
  `CreateProcess` hands it a handle with full access, and any program of yours can copy that
  handle out of it and read the agent's memory through the copy. Explorer starts the `Run`
  key entry at login; PowerShell's `Start-Process`, `cmd`'s `start` and
  `chaveiro autostart enable` close their handle at once, but a script that keeps the
  process object (`[Diagnostics.Process]::Start`) keeps a handle with all access for as long
  as it runs. So the agent does not serve from the process its launcher started. That first
  process restricts its own access list, starts the agent's program again with the
  restricted list from the start and no console, and turns the full handle it got back
  into one that can only query and wait (about 10 µs later in tests). It exits once the
  second process serves, with status 0, or with the second process's status if that one
  ends first, so a launcher sees the exit codes it saw before. The two talk over a named
  pipe with a random name that only you can open; the first process answers only a client
  whose process id is the second process's, and tells it whether restricting its own access
  list worked. The second reports `launcher_handle_dropped` as applied only after it heard
  that it did: the option on its command line alone proves nothing.

  The first process is not protected while it runs, which took 80 to 350 ms in these runs,
  elevated or not. Until it restricts its access list, any program of yours can open it with
  full access, and a launcher that keeps its handle keeps full access to it for that whole
  time. A program of yours that is already running and watching for the agent to start can
  use either way in: write into the first process or start a thread in it, and make the
  second process whatever it wants, before any key is loaded. The restart closes the gap
  for good only once the second process exists. It protects against a program that shows
  up later and finds a launcher's handle lying around, not against one that was waiting
  for the start.

  `chaveiro status --json` lists `launcher_handle_dropped` among the measures once the
  agent runs that way; if the restart fails, the agent serves from the first process and
  reports the measure as failed. A test enumerates every handle in the system
  (`NtQuerySystemInformation`) and checks that no program of yours holds more than query,
  wait and end on the restarted process, and that the same check catches a launcher that
  keeps its handle. Not checked: Explorer at a real login, since the check needs a
  session that starts the agent from the `Run` key.
- On Windows the restarted agent is born with mitigation policies, set at creation
  (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`) because an AppInit DLL loads with `user32`,
  before `main` could set them: no AppInit DLLs, Winsock LSPs, global window hooks or
  legacy IMEs (`extension_points_disabled`); no images from a network share or with a low
  integrity label, and System32 first (`remote_images_blocked`,
  `low_label_images_blocked`, `system32_images_preferred`); a stale handle ends the process
  instead of reaching whatever reused it (`strict_handle_checks`); only images Microsoft
  signed and no code generated at run time (`microsoft_signed_only`,
  `dynamic_code_prohibited`). The window and the dialog are born with the same seven: Slint
  draws them with its software renderer, so no graphics driver needs loading. The cost is
  that an input method Microsoft did not sign does not load into the window or the dialog
  either; such an input method would otherwise see every key of a passphrase. Microsoft's
  own input methods are signed by Microsoft and still load; this was not tried with one,
  for lack of one installed on the test machine. Screen readers that read through UI
  Automation from their own process, as Narrator does, still read the window and the
  dialog: the dialog's whole tree (title, fields, buttons) read back from another
  process with the policies on. Screen readers that also load a helper library into the
  programs they read, as NVDA and JAWS do, cannot load it into these three, so they fall
  back to what UI Automation gives them. Every
  program first limits the libraries it loads after its start to System32
  (`library_search_system32`), so none comes from the working directory or `PATH`.
  The agent reads each policy back from the system (`GetProcessMitigationPolicy`):
  `chaveiro status` counts the ones in effect and `--json` names them, and one that is off
  is listed under problems. When the agent serves without the restart (it failed, or a
  debug build runs in a terminal), it turns each policy on at run time with
  `SetProcessMitigationPolicy` and logs each one it set; Windows accepts all seven that
  way. A policy set that late does not undo a library that loaded before it, such as an
  AppInit DLL. A test sets a global
  `SetWindowsHookEx` hook from another process and shows its DLL loaded into a process
  without the policies and not into one with them. AppInit DLLs were not tried: they need
  an administrator to set them in `HKLM` and Secure Boot turns them off; the readback of
  `extension_points_disabled` is what covers them. `chaveiro-agent --check` does not run
  as the restarted agent, so it has no policies to read back and does not list them.
- The dialog is a separate program that lives for one question. A UI toolkit cannot promise
  to wipe the text you typed, so the process ending is what clears it.
- At most 128 connections are served at once on the agent's socket, and 16 on the control
  channel, 4 of which may be event subscriptions. A request whose client hangs up closes
  its dialog. A subscriber whose connection stays full for 3 seconds because it stopped
  reading is disconnected, so it cannot hold a thread.

## The chaveiro command

A `chaveiro` command that handles a secret hardens itself as the agent, the dialog and the
window do, once it has understood the command line: the master password or a passphrase
typed in the terminal, the key `ssh import` decrypts here, the password `vault generate`
makes and the fields `vault get` releases pass through it. These are `ssh unlock`,
`ssh new`, `ssh import`, and `vault` with `unlock`, `login`, `list`, `get`, `add`, `edit`,
`rm`, `restore` or `generate`, and `run`. No core dump is written (on Windows, a crash report leaves
out the heap), and on Linux your other programs can
neither trace the process nor read `/proc/<pid>/mem`; on Windows an access list on the
process and its threads lets them only query, wait for and end it. The buffers that
hold typed secrets are pinned out of swap and wiped when released, on a best effort basis:
a pin the system refuses (a low `RLIMIT_MEMLOCK` on Linux) is not reported, and the secret is
used all the same. A field `vault get` receives moves into such a buffer as soon as it
is read, and stays there while `--copy` waits to take it off the clipboard. The line
printed to standard output, or the JSON of `--json`, is a second copy that is wiped
after it is written but not pinned. Each is built in one buffer sized for the longest
text the field could make, so no reallocation leaves an unwiped copy behind; that holds
up to the write to standard output, not for what the terminal or the program reading the
output does with it.

The commands that hold no secret (`status`, `ssh keys`, `ssh lock`, `ssh setup`, `vault
status`, `lock`, `sync`, `logout`, `quick-unlock`, `gui`, `log`, `reload`, `stop`, and
`autostart`) run as they are. `autostart enable` starts the agent, which would inherit the
restricted access list the command sets for itself on Windows.

On a terminal, `chaveiro vault get` does not print a secret field unless you pass `--show`:
what a terminal shows stays in its scrollback and in whatever records the session. The
refusal comes before the agent is asked, so no dialog opens and no read is logged.
`--copy` puts the field on the clipboard instead, marked as sensitive, and clears it after
`clipboard_clear` as the [window](#the-agents-window) does; the command stays running to
do that. A `kill -9` leaves what was copied where it was. Piped or redirected output is
printed as before: the program on the other end is yours to trust.

Marked as sensitive means, for the command and the window alike: on Windows, the formats
that keep the copy out of clipboard history, cloud clipboard sync and the clipboard
monitors that honour them; on Linux, `x-kde-passwordManagerHint`; on macOS,
`org.nspasteboard.ConcealedType`, which history managers that follow nspasteboard.org
skip, and a copy for this Mac only (`NSPasteboardContentsCurrentHostOnly`), which keeps it
off Universal Clipboard and the user's other devices. Each is a request: a clipboard
manager that ignores it keeps the secret, and any program running as you can read the
clipboard while the secret is on it.

The command line is in the process list before the command can harden itself, and in the
shell's history, so no option takes a secret as its value. `--totp=<secret>`, `--number=`,
`--code=`, `--hidden-field name=value` and `--identity ssn=` are refused without repeating
the value; the bare option types the secret without echo, and `--secrets-stdin` reads it
from standard input for a script ([how](command-line.md#secrets-from-standard-input)).
A secret from standard input, with `--secrets-stdin`, `--password-stdin` or a piped API
key, is read a byte at a time into a buffer that is wiped, not through the buffer the
Rust standard library keeps for standard input, which nothing wipes. When standard input
is a Windows console, it is read as UTF-16 and decoded one line at a time into wiped
buffers, so a character typed there reaches the agent as typed, not in the console's code
page.
`--field name=value` and the other fields that are not secrets still take their value.

`chaveiro run` puts fields into the environment of a program it starts. One approval names
the program and every field; after it the values are the program's, which can write them
anywhere and passes them to its own children, and on Linux your other programs can read
them in `/proc/<pid>/environ`. The program's name in the dialog and the audit log is what
the command sends: a program of yours that talks to the agent itself can claim another
one, and gets no more than it could read with `vault get`. Read the process line of the
dialog as for any request. The variables that change which code a program loads or which
command it runs (`PATH`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`,
`GIT_SSH_COMMAND`, `GIT_CONFIG_*`, `EDITOR`, `PAGER` and others) are refused, because a vault item can be written by another device or an organization. The
list cannot cover every program's own variables, so name a variable your program treats as
data. `run` leaves what the program would inherit alone: unlike the other commands it
does not turn off core dumps or new privileges on Linux and macOS. `chaveiro` wipes the
values it holds once the program has its environment, but not the copies the Rust
standard library makes to build it; on Linux and macOS the program replaces the process,
and on Windows those copies stay in the hardened process until the program ends.

`chaveiro git-credential get` releases a password to Git, which sends it to the server it
asked for. The address is what the command was told: a program of yours can ask for any
host, as it can with `vault get`, and the approval is what stands in its way. The dialog
names the item and the address, and the process line shows what ran Git. A prompter of your
own is told only that a field is wanted. The dialog offers no allowance for a while here: Git
runs the helper in a shell that ends with the request, so one bound to it would be worth
nothing, and one bound to the shell above Git would reach further than the
allowance of a `cli_gate = "confirm"` read does. A login is
chosen by comparing protocol, host and port, never by text, and a password goes to `http`
only when the item's URI says `http`. A base domain match setting is narrowed to the host and
a regular expression matches nothing. A value with a control character is not handed over,
since a line end would add lines of its own to Git's input. Nothing is saved: keep other
credential helpers out of the list, or Git passes them the password to save.

One thing stays open. On Linux a process that is not dumpable hides its `/proc/<pid>/exe`
and working directory from the rest of your programs, the agent included: the dialog and
the audit record then name the command by its process name, without its path.

`chaveiro ssh setup --apply` changes files and settings outside chaveiro: `~/.ssh/config`,
git's global settings and, on Windows, your `SSH_AUTH_SOCK`. It writes nothing before it has
shown every value it would set and replace and you answered yes at the controlling
terminal; only `--yes` skips the question. Its `Host *` block comes first in
`~/.ssh/config`, so it also overrides an `IdentityAgent` you set for one host: the preview
lists each such line of that file, not of the files it includes. It needs no privilege and gives a program running
as you nothing it could not write itself. `--undo` restores only the settings that still hold
what `--apply` wrote.

## Keys a device keeps

A FIDO security key (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`)
keeps its private key on the device. Its `id_*_sk` file holds only the public key, the
handle the device derives the key from, the application the key was made for and its
flags. The agent reads that file and nothing secret: no key is decrypted, held, sealed or
retained, and `chaveiro ssh unlock` refuses such a key (`on-device`). The key's gate and
origin rules apply as for any other key, before the device is asked; a request they refuse
never reaches the device.

What each signature is checked against:

- The file is read again for each signature and has to say what it said when the key was
  listed. Another public key, handle, application or flags is refused (`key-changed`), so
  rewriting the file cannot clear the touch flag or point the request at another
  credential. A file that cannot be read is refused as `key-unavailable`.
- The device's answer has to be for the key's application, show a touch unless the key was
  made with `no-touch-required`, show the PIN or biometric check when it was made with
  `verify-required`, and carry no extensions, which an SSH signature has no room for. The
  signature is then verified with the listed public key; one from another credential is
  refused as `key-changed`.
- A key made for an application other than `ssh:` may be one a web site also uses. As
  `ssh-agent` does by default, the agent has it sign only an SSH login or an
  `ssh-keygen -Y` signature, and refuses anything else (`not-ssh-data`) without asking
  the device, so a web site's challenge cannot be passed through the agent.
- When the client goes away while the device waits for a touch, the request is cancelled.
  A signature that arrives after that is discarded and recorded as `cancelled`.

When the device does not sign, the request fails with one of `device-missing` (no device
holds the key), `device-refused` (the touch prompt was cancelled), `device-timeout` (no
touch in time) or `device-failed` (anything else). A PIN dialog you decline is `user-denied`,
as any other dialog. The record's `detail` field holds the device's own message, which also
goes to the agent's log.

What a program of yours, or root, can do with such a key: copy the file, which is not a
secret, and ask the agent or the device for signatures. Each signature still takes a touch
on the device, unless the key was made with `no-touch-required`, and what the agent
forwards is still held to the key's gate. Nobody can copy the private key off the device.

The file is not a secret, so it does not take the agent to ask the device: any program
running as you can read the file and put its handle to the system's WebAuthn service itself
(on Linux, to the device's hidraw node, which your user may open for the agent to work; on
macOS, through IOKit's HID manager, which the agent needs the same access to).
What stops such a program is the touch, and the PIN of a `verify-required` key, which
Windows asks for in its own prompt. The agent's gate and `origins` hold clients of the
agent only. Root can do no more than that program: it cannot sign without the touch, and it
cannot read the key, which was never in the computer's memory or on its disk.

### On Windows

Windows keeps the channels to a security key for itself, so the agent asks its WebAuthn
service (`webauthn.dll` from System32, loaded when the first security key entry is
loaded, and not at all without one) and Windows shows the touch and PIN prompt. The agent
runs without elevation, as the service allows.

- The request is an assertion for the key's application with the key handle as the one
  allowed credential. The bytes the client asked to sign go in as the client data, which
  Windows hashes with SHA-256: the hash OpenSSH gives a security key middleware, so the
  signature is the one `sshd` checks.
- A `verify-required` key asks Windows to require the PIN or biometric check; any other asks
  it to discourage it. A key made with `no-touch-required` may still get a touch prompt,
  since Windows asks for one; the agent does not depend on the touch it sees.
- The prompt belongs to the foreground window, or to the console's. It cannot be restyled
  or translated by the agent.
- When the client goes away, the request is cancelled through the service's cancellation
  identifier and the prompt closes. A request that ends neither by touch nor by its 30 s
  timeout is cancelled 10 s after it. A client that is gone before the request reaches
  Windows starts nothing, since a cancel sent early would find no request to end.
- Windows answers one request at a time. If the service is slow to end one the client left,
  the next gets `device-failed` with "a previous security key request is still open", and
  works once Windows has ended the first.
- Windows' answers are mapped to the reasons above: no key plugged in is `device-missing`,
  a closed prompt `device-refused`, no touch `device-timeout`; a key the device does not
  know and any other error are `device-failed`, with Windows' error code and name in
  `detail`.
- The agent's own hardening (code signed by Microsoft only, no dynamic code) stays on when
  the library is loaded: the agent loads it, lists a security key and reaches the wait for
  the touch with every mitigation in effect, from a shell that is not elevated. What the
  hardening cannot check is what the Windows service does with the request, which is
  Windows' to protect.

### Trying a security key on Windows

Without a key none of this can be tested, and CI has none, so the signing path is covered by
tests against a scripted service and a scripted device. With a key, this checks the whole
path, in a throwaway directory that touches neither your agent nor your configuration.

1. Make a key for the test, without a passphrase. Windows' `ssh-keygen` asks the service,
   and the key is made for the application `ssh:`:

   ```powershell
   $trial = Join-Path $env:TEMP 'chaveiro-security-key-trial'
   New-Item -ItemType Directory -Force $trial | Out-Null
   ssh-keygen -t ed25519-sk -N '""' -f "$trial\id_ed25519_sk"
   ```

2. Run the library test, which signs once and checks the signature as `sshd` does:

   ```powershell
   $env:CHAVEIRO_TEST_SECURITY_KEY = "$trial\id_ed25519_sk"
   cargo test -p chaveiro-ssh --lib -- --ignored a_real_security_key_signs
   ```

   Touch the key when Windows asks, and type its PIN if it asks that.

3. Run the agent on the key, with its own pipes and directories:

   ```powershell
   @"
   [keys.fido]
   source = "security-key"
   path = "$($trial.Replace('\', '/'))/id_ed25519_sk"
   gate = "none"
   "@ | Out-File -Encoding ascii "$trial\config.toml"
   $env:CHAVEIRO_CONFIG_DIR = $trial; $env:CHAVEIRO_STATE_DIR = "$trial\state"
   $env:CHAVEIRO_CACHE_DIR = "$trial\cache"; $env:CHAVEIRO_PIPE_PREFIX = 'chaveiro-security-key-trial'
   Start-Process chaveiro-agent -WindowStyle Hidden
   chaveiro ssh keys                         # fido: on device
   $env:SSH_AUTH_SOCK = '\\.\pipe\chaveiro-security-key-trial-agent'
   'hello' | Out-File -Encoding ascii "$trial\data.txt"
   ssh-keygen -Y sign -f "$trial\id_ed25519_sk.pub" -n file -U "$trial\data.txt"
   cmd /c "ssh-keygen -Y check-novalidate -n file -s $trial\data.txt.sig < $trial\data.txt"
   ```

4. What to look for: the Windows prompt appears, and a touch signs; closing the prompt gives
   `device-refused` in `chaveiro log`; unplugging the key first gives `device-missing`;
   ending `ssh-keygen` while the prompt waits closes the prompt (`cancelled`); a PIN is asked
   for a key made with `-O verify-required` and not for one made without; and the same
   steps work from a shell that is not elevated.

5. Stop the agent you started (`chaveiro stop` with the same environment) and delete
   `$trial`; the key's file holds no secret.

### Security keys on Linux

Linux hands a FIDO device to any program that may open its `/dev/hidraw*` node, so the agent
speaks CTAP to the key itself, with no library for it: the HID report framing (CTAPHID),
CTAP2's `authenticatorGetAssertion` and, for a key that speaks only U2F, CTAP1's
authenticate command. Nothing is linked but the standard library and `libc`, and nothing
runs as root.

- The devices are the entries of `/sys/class/hidraw/` whose report descriptor names usage
  page 0xF1D0, usage 0x01: the kernel's own listing, with no `udev` library. The
  descriptors of at most 256 entries are read, lowest number first, whatever their number, and
  at most 16 devices are asked; a descriptor over 4 KiB is skipped.
- Each device is asked, in node order, whether it holds the key: a request without a touch
  (a CTAP2 assertion with `up` false and a hash of zeros, or U2F's check-only
  authenticate), as OpenSSH's `sk-usbhid` does. The first that holds it is asked for the
  signature, with the touch the key's flags require, and no other device is. A second key
  that does not hold the credential never blinks, and one that does but comes later is left
  alone.
  - This trusts every FIDO device that is plugged in to say truthfully whether it holds the
    key, as OpenSSH does. A device that answers "yes" to every check and comes first in node
    order gets the real request, and so the touch prompt; it cannot sign for the key, so
    `sshd` refuses what it returns. That is a denial of service a plugged-in device can cause
    (the request fails, and so does every one after it until the device is removed), not a
    bypass: the signature that is accepted can only come from the key.
- The request is the same as on Windows: the key's application, the key handle as the one
  allowed credential, and the SHA-256 of the bytes to sign as the client data hash, so the
  signature is the one `sshd` checks. It waits up to 30 s for the touch, while the key
  blinks; the agent shows no prompt of its own for it.
- When the client goes away, or the 30 s end, the agent sends `CTAPHID_CANCEL` and the key
  stops waiting for the touch. A signature that still arrives is discarded.
- Every read and write on the node waits at most a bounded time, and every length the key
  announces is checked against the 7609 bytes CTAPHID allows before anything is allocated,
  so a key that sends nonsense, or none, cannot hang or grow the agent. Reports for other
  channels, which every program that has the node open receives, are ignored.
- One request is served at a time, for all security key entries: a second gets
  `device-failed` with "a previous security key request is still open", and works once the
  first has ended.
- A key made with `verify-required` signs on a device that checks the user itself, such as a
  fingerprint reader, and on one with a PIN, which the agent asks for in its approval dialog
  (a field named for the key, with the same timeout as any other question).
  - `ssh-keygen` makes such a key so that its device denies holding it until the user is
    verified (`credProtect`), and the check above gets a no. When no device says yes, every
    device could be asked, and exactly one may be hiding a key (it lists `credProtect`, and has
    a PIN set or its own check), the agent goes on with that one. If it is not the key's
    device, the PIN you type is still checked by it, and a wrong one costs a try. The dialog
    says so before you type, and again after a wrong PIN.
  - With two or more such devices plugged in, the agent does not guess whose PIN you would
    type. It refuses with `device-failed` and asks you to leave only the key's device plugged
    in. OpenSSH has you touch the device to use; the agent does not do that yet.
  - This was tested with a scripted key, not yet with a real one.
  - The agent runs the PIN protocol of CTAP 2 (`authenticatorClientPIN`), version 2 when the
    key lists it and version 1 otherwise: an ephemeral P-256 key agreement with the device,
    the PIN's hash encrypted under it with AES-256-CBC, and a `pinUvAuthToken` in return,
    with the `ga` permission and this key's application when the device has that command.
    The token's HMAC over the request goes with the assertion, which the device then takes
    as verified. The token is used once and dropped.
  - A wrong PIN is told to the dialog with the tries left, and the field stays open; the
    device's key is renewed after each, so every try starts a new agreement. A PIN shorter
    than 4 characters or longer than 63 bytes is not sent, since the device counts a wrong
    one against its tries. Three wrong PINs in a row make the device refuse more until it
    is unplugged and plugged in again (`CTAP2_ERR_PIN_AUTH_BLOCKED`), and a key with no tries
    left or no PIN set is refused with the status named; the request fails with
    `device-failed` and the reason in `detail`, before any touch is asked for.
  - The PIN is held in memory that is wiped after use, is never part of the audit log, an
    error message or a debug string, and is not kept: every signature asks again. A test
    checks that no freed block still holds it after the exchange.
  - With no display, the agent has no way to ask and refuses the key as before, with the
    reason (`device-failed`). A terminal does not stand in for the dialog on a signature.
  - A device that speaks only U2F cannot check the user at all, and is refused before any
    touch is asked for.
- No FIDO device plugged in is `device-missing`, and so are devices that answer and do not
  hold the key (with that reason); a touch that does not come is `device-timeout`; a key
  that goes away mid-request is `device-missing`; a device that is busy, silent or refuses
  the request, or a node the user may not open, is `device-failed` with the reason in
  `detail`.

The agent needs your user to be allowed to open the node. Most distributions give a
logged-in user the hidraw nodes of FIDO keys through `udev`'s `uaccess` tag. Where yours
does not, the request fails with `device-failed`:

```text
(security key): expected permission to use /dev/hidraw3 | received: permission denied. Give your user access to the security key with a udev rule ...
```

Add a rule, then unplug the key and plug it in again:

```text
# /etc/udev/rules.d/70-fido-uaccess.rules
SUBSYSTEM=="hidraw", ENV{ID_FIDO_TOKEN}=="1", TAG+="uaccess"
```

`ID_FIDO_TOKEN` is set by systemd's own rules from version 249. Without it, tag the key by
vendor instead (`ATTRS{idVendor}=="1050"` is Yubico's; `lsusb` shows yours), or install the
`libu2f-udev` package on Debian and Ubuntu, which carries rules for the common keys.
`sudo udevadm control --reload` and `sudo udevadm trigger --subsystem-match=hidraw` apply
it to a key that is already plugged in.

What this access means: any program running as you can then open the node, as it can on
Windows ask the WebAuthn service. It still needs the touch to get a signature, and a
program that has the node open at the same time sees the reports the agent exchanges. They
hold no secret: the request is the key handle and a hash, and the answer is the assertion
that goes to the SSH client anyway. Inside WSL
the keys of the Windows machine are not hidraw nodes; use the Windows agent through the
[WSL relay](wsl.md).

### Trying a security key on Linux

Without a key none of this can be tested end to end, and CI has none, so the signing path is
covered by tests against a scripted device that speaks CTAPHID from the device's side, over
a fake `sysfs`. The real node code, which opens, polls, reads and writes a descriptor, is
tested over a socket pair, because a virtual device (`uhid`) needs a kernel module that WSL's
kernel does not have. With a key, this checks the whole path, in a throwaway directory that
touches neither your agent nor your configuration:

1. Make a key for the test, without a passphrase. The key is made for the application
   `ssh:`; touch it when it blinks:

   ```sh
   trial=$(mktemp -d)
   ssh-keygen -t ed25519-sk -N '' -f "$trial/id_ed25519_sk"
   ```

2. Run the library test, which signs once and checks the signature as `sshd` does:

   ```sh
   CHAVEIRO_TEST_SECURITY_KEY="$trial/id_ed25519_sk" \
     cargo test -p chaveiro-ssh --lib -- --ignored a_real_security_key_signs
   ```

   Touch the key when it blinks.

3. Run the agent on the key, with its own sockets and directories, and sign through a socket
   you made, not your own agent's:

   ```sh
   mkdir -p "$trial/run" && chmod 700 "$trial/run"
   cat > "$trial/config.toml" <<EOF
   [keys.fido]
   source = "security-key"
   path = "$trial/id_ed25519_sk"
   gate = "none"
   EOF
   export CHAVEIRO_CONFIG_DIR="$trial" CHAVEIRO_STATE_DIR="$trial/state"
   export CHAVEIRO_CACHE_DIR="$trial/cache" CHAVEIRO_RUNTIME_DIR="$trial/run"
   chaveiro-agent &
   chaveiro ssh keys                          # fido: on device
   export SSH_AUTH_SOCK="$trial/run/agent.sock"
   echo hello > "$trial/data.txt"
   ssh-keygen -Y sign -f "$trial/id_ed25519_sk.pub" -n file -U "$trial/data.txt"
   ssh-keygen -Y check-novalidate -n file -s "$trial/data.txt.sig" < "$trial/data.txt"
   ```

4. What to look for: the key blinks and a touch signs; with a second key plugged in that
   does not hold this credential, only the right one blinks; unplugging the key first gives
   `device-missing` in `chaveiro log`; ending `ssh-keygen` while the key blinks stops the
   blinking (`cancelled`); a key made with `-O verify-required` shows the PIN dialog, takes
   the right PIN and then blinks for the touch (a wrong PIN shows the tries left, and a
   declined dialog is `user-denied` with no blink); and, without the udev rule, the
   permission message above.

5. Stop the agent you started (`chaveiro stop` with the same environment) and delete
   `$trial`; the key's file holds no secret.

### Security keys on macOS

macOS has no hidraw nodes. A program reaches a FIDO device through IOKit's `IOHIDManager`,
so the agent speaks the same CTAP as on Linux (the CTAPHID framing, `authenticatorGetAssertion`,
U2F's authenticate, the PIN protocol) over that manager's 64-byte reports. Nothing is linked
but the system's own IOKit and CoreFoundation frameworks.

**What has not been checked.** CI has macOS runners and no key, and no one has run this
against a real key yet. What runs on the runner is the manager's thread: it starts, lists
no device, runs jobs and ends with the agent. Everything above that is tested against a
scripted key and a scripted manager, as on Linux. Two things need a person with a key and a
Mac: that a key signs, and whether macOS asks for Input Monitoring access before it lets
the agent read the device (below). The recipe at the end of this section reports both.

- The manager matches usage page 0xF1D0 and usage 0x01, and the agent checks each device's
  primary usage again. At most 256 devices are read and 16 asked, lowest IOKit registry
  entry ID first. In messages a device is `iohid-` and its 16-digit ID in hex, which is not
  a file.
- Each device is asked in turn whether it holds the key, and the first that does is asked
  for the signature, with the same request, the same 30 s touch, the same cancel and the
  same PIN dialog as [on Linux](#security-keys-on-linux). One request is served at a time.
- One thread owns the manager and its run loop. IOKit can keep a callback, and the address
  of the report buffer, until it frees the device, whatever the agent asks for. So a
  callback carries a number that the thread looks up, and ignores once the agent has let
  the device go, and the buffer is never freed. The agent's other threads give it jobs and
  wait for the answer with a timeout. The thread starts with the first security key entry
  the agent loads and ends with the agent. Input reports go from IOKit's callback into a
  queue of at most 64 reports (the oldest is dropped when it is full), which the read
  waits on with a timeout. A key that is unplugged ends the waiting read with an error,
  which is `device-missing`. If IOKit reports a failed read, the next request attaches the
  key again instead of refusing it until it is plugged in again.
- A write is the one call that blocks (`IOHIDDeviceSetReport`, as in `libfido2` and
  `hidapi`), so it runs on a second thread. A key that never answers cannot stop the run
  loop, and the request gives up at its time; IOKit's own call is not interrupted, so a
  write behind one that is stuck is turned away with an error saying so, and one that was
  already waiting when its request gave up is dropped unsent once the stuck call returns,
  so it never reaches the key in the middle of the next exchange.
- The manager opens the FIDO devices in shared mode while the agent runs, so a browser or
  another program can use the key at the same time. A program that has the key open sees
  the reports the agent exchanges; they hold no secret (see Linux above).
- A report that is not 64 bytes is refused with its size, and every length the key announces
  is bounded before anything is allocated, as on Linux.

macOS may refuse the agent access to the device until you allow it under System Settings,
Privacy & Security, Input Monitoring. Whether it does for a FIDO device is the second thing
above that has not been checked. When it does, the security key entry is reported under
`problems` with the reason, and the other keys are served:

```text
(security key): expected the IOKit HID manager to start | received: (IOHIDManagerOpen): expected success | received: not permitted: allow the program under System Settings, Privacy & Security, Input Monitoring (0xe00002e2); see "Security keys on macOS" in docs/security.md
```

Allow `chaveiro-agent` there and reload the configuration or restart the agent: a manager
that did not start is tried again when the next security key entry is loaded. The manager
opens every matching device when it starts, so this is where a refusal shows; a device that
fails later (a read or a write that IOKit reports as failed) is `device-failed` with
IOKit's error code and name.

### Trying a security key on macOS

CI has no key, so the signing path is covered by tests against a scripted device and a
scripted manager, and the manager's thread by a test on the macOS runner. With a key and a
Mac, this checks the whole path in a throwaway directory that touches neither your agent
nor your configuration. The `ssh-keygen` of macOS may refuse `-t ed25519-sk`; use one built
with security key support (`brew install openssh`).

1. Make a key for the test, without a passphrase. Touch it when it blinks:

   ```sh
   trial=$(mktemp -d)
   ssh-keygen -t ed25519-sk -N '' -f "$trial/id_ed25519_sk"
   ```

2. Run the library test, which signs once and checks the signature as `sshd` does:

   ```sh
   CHAVEIRO_TEST_SECURITY_KEY="$trial/id_ed25519_sk" \
     cargo test -p chaveiro-ssh --lib -- --ignored a_real_security_key_signs
   ```

   Touch the key when it blinks. If macOS asks for Input Monitoring for your terminal (the
   test runs in it), allow it and run the test again.

3. Run the agent on the key, with its own socket and directories, and sign through a
   socket you made, not your own agent's:

   ```sh
   mkdir -p "$trial/run" && chmod 700 "$trial/run"
   cat > "$trial/config.toml" <<EOF
   [keys.fido]
   source = "security-key"
   path = "$trial/id_ed25519_sk"
   gate = "none"
   EOF
   export CHAVEIRO_CONFIG_DIR="$trial" CHAVEIRO_STATE_DIR="$trial/state"
   export CHAVEIRO_CACHE_DIR="$trial/cache" CHAVEIRO_RUNTIME_DIR="$trial/run"
   chaveiro-agent &
   chaveiro ssh keys                          # fido: on device
   export SSH_AUTH_SOCK="$trial/run/agent.sock"
   echo hello > "$trial/data.txt"
   ssh-keygen -Y sign -f "$trial/id_ed25519_sk.pub" -n file -U "$trial/data.txt"
   ssh-keygen -Y check-novalidate -n file -s "$trial/data.txt.sig" < "$trial/data.txt"
   ```

4. What to look for, and what to report back: whether the key was found (not
   `device-missing`) and blinks, and a touch signs; whether macOS asked for Input Monitoring,
   for which program and at which step; with a second key plugged in that does not hold
   this credential, only the right one blinks; unplugging the key first gives
   `device-missing` in `chaveiro log`; ending `ssh-keygen` while the key blinks stops the
   blinking (`cancelled`); a key made with `-O verify-required` shows the PIN dialog.

5. Stop the agent you started (`chaveiro stop` with the same environment) and delete
   `$trial`; the key's file holds no secret.

## Keys the TPM keeps

A `source = "tpm"` key is an ECDSA P-256 key made in the computer's TPM 2.0: through the
Microsoft Platform Crypto Provider on Windows, and through the kernel's TPM device on Linux
([below](#on-linux)). The private half is made with export policy none and is used only
inside the TPM: the agent hands the SHA-256 of the data to the TPM (on Windows,
`NCryptSignHash`) and gets `r || s` back, which it writes as the two `mpint`s of an
`ecdsa-sha2-nistp256` signature. The configuration holds the key's name and its public key,
nothing secret. The gate, the origins, the burst and the audit record are
those of any other key, applied before the TPM is asked.

**What it protects against.** Copying the key. A program running as you, root, an
administrator, a memory dump, a stolen disk or a stolen backup find no private key to read:
it was never in the agent's memory or on a disk, and the TPM does not export it. Taking the
agent's configuration file to another computer gets a key name that computer's TPM does not
hold. Of the keys chaveiro serves, only a [security key](#keys-a-device-keeps) shares this.

**What it does not protect against.** Use of the key while it is usable here. A program
running as you can call the provider itself, with the key's name from the configuration
file, and have the TPM sign; the agent's gate and `origins` hold clients of the agent only,
as with a security key's file. Nothing in the TPM asks for a touch or a presence check.
Without a PIN, then, root or malware on the computer can sign for as long as it is there,
without ever holding the key, and what it signs is accepted by every server that lists the
public key. The signatures stop with the access: take the public key off the servers if the
computer was compromised, since the key cannot be recalled from a computer you cannot
trust. A PIN narrows this: the provider asks for it, and a program that does not know it
cannot sign. But the provider keeps a PIN once it has it for the life of the process that
gave it, so a program that reads the PIN you typed, or runs inside the agent, signs
without being asked again. The PIN is typed in the agent's dialog; it never goes through
the control channel or the command line, and the agent keeps no copy after handing it on.
A new PIN has at least 6 characters; a key made with a shorter one keeps it. With the usual
32 tries and one more every 10 minutes, trying all 4-digit PINs takes about 70 days and all
6-digit ones about 19 years, and the TPM's owner may have set other numbers.

**The PIN and the TPM's lockout.** Every wrong PIN counts toward the TPM's own
dictionary-attack lockout, which is shared with everything else the TPM guards on the
computer, such as Windows Hello and BitLocker. Enough wrong PINs lock them all for a time
that the TPM decides, and a program that tries PINs can cause that. The agent's dialog
shows the warning when a key with a PIN is made, and each wrong PIN is a
failed attempt against that count.

**What is checked.** The key is read back from the provider when it is made and again
before each signature, and the agent refuses it, as a key it does not serve, unless it is:

- there, as `key-unavailable`, with the reason that it was deleted or made by another Windows
  account (the provider keeps each account's keys apart), or on Linux that its file is gone;
- an ECDSA P-256 key, with export policy none: a key the provider could export is not the
  protection this source promises, and a new key that reads back as exportable is deleted
  again and refused (`key-changed`);
- the key that was listed: a public key other than the entry's is refused, so a key
  deleted and made again under the same name cannot be signed with in its place;
- the signer of what comes back: the signature is checked against the listed public key
  before it is returned, as for a security key.

A machine where the provider does not open, because it has no TPM 2.0 or has it off or
disabled, serves none of its TPM keys and says why under `problems`:
`(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: the provider does not
open (HRESULT 0x80090030); this machine has no TPM, or it is off or disabled`. Making a
key there is refused before any dialog. The provider opens without elevation, and so does
the agent's use of it, so a key works the same from an elevated and an unelevated shell.

When the TPM does not sign, the request fails as for a security key: `device-missing`
(no TPM), `device-refused` (a prompt of Windows' own was closed), `user-denied` (you declined
the PIN dialog), `cancelled` (the client left), `device-timeout` (no PIN in time) or
`device-failed`, and `key-unavailable` or `key-changed` for a key that is gone or not the
listed one. The record's `detail` holds the message.

**Creating and deleting.** `chaveiro ssh new --source tpm` and `chaveiro ssh rm` are
approved in the agent's dialog only, never in a terminal, and on the agent's own say: the
dialog names the key, its place (the TPM), and for a key with a PIN, the lockout above. A
dialog that is declined, or an agent without a graphical session, leaves nothing made or
deleted. Both change the configuration file as [an edit of a policy](#editing-a-policy)
does: the file has to be the one the agent loaded, nothing else in it is touched, and the
change is a `policy` record in the audit log. A new key is deleted from the TPM again if
writing its entry fails; a deleted key is removed from the TPM before its entry, so that
no key is left in the TPM with nothing that lists it. Only the key the entry lists is
deleted: the TPM's key under the entry's name is compared with the entry's public key when
the dialog opens and again after you approve, and a key that is another one (made again
under the name, or named by a copied entry) stays, with only the entry removed. Two entries
naming one key are refused when the file loads.

**Not verified on a hardware TPM.** The machine this was written on has none. What the
tests cover is the whole of the agent against a named fake of the provider, the signature
encoding against `ssh-keygen -Y verify` (an `r` with the top bit set, a short `s` and a
leading-zero `s`), and the refusal of a machine without a TPM, for real; and on Linux the
whole of it against a software TPM (see [On Linux](#on-linux)). What they cannot cover is
Windows' provider with a TPM present, and that remains to be shown on one:

- that a key with a PIN has to get the PIN before the key is finalized, as the code orders
  it, and how the provider reports a wrong PIN and a lockout;
- the fallback that reads the export policy through the provider's own property when the
  generic one is missing;
- a signature from a real TPM, and an OpenSSH login with it;
- that all of this holds from a shell that is not elevated.

### On Linux

The agent speaks TPM 2.0 to `/dev/tpmrm0`, the kernel's resource-managed device, which a user
in the `tss` group opens: no root, no daemon, and no `tpm2-tss` library.

**The key and where it lives.** A key is made by `TPM2_Create` under a storage key, an ECC
P-256 primary key the TPM derives from its owner seed (the TCG's SRK template, so the same
key each time, on that TPM only). The TPM returns the new key as a public area and a private
part encrypted under the storage key. The agent keeps both in a file, one per key, named
after the key: `<state dir>/tpm-keys/<key_name>.tpmkey`, in a directory only you can enter
(mode 0700) and a file only you can read (0600). Both are checked each time: the agent opens
a file without following a symlink, and refuses a directory or file that another account owns
or that group or others can write, naming the path, the owner and the mode. Whoever can
replace the file chooses the storage key Name that the TPM's answer is held to (see
the PIN paragraph below), so a file like that is not trusted. The key is made with `fixedTPM`,
`fixedParent` and `sensitiveDataOrigin`, so its private half was made inside the TPM and
cannot be duplicated to another; the agent refuses a key that lacks any of them. Each
signature creates the storage key, loads the key, signs and flushes both, so nothing stays
loaded in the TPM between requests.

**What the file is.** Not a secret, and not a key: the private part in it is encrypted under
a key that exists only in this TPM. Copying the file to another computer, or to a backup,
gives an object that no other TPM can load: the file records the Name of the storage key it was
made under, and another TPM's storage key has another Name, so the agent refuses it before it
sends anything (a file changed after it was written, under the same storage key, is refused by
the TPM with `TPM_RC_INTEGRITY`). It is also not
the key's deletion: `chaveiro ssh rm` removes the file, and a copy of the file made before
still signs on this TPM, until the TPM is cleared or its owner seed changed. Take the
public key off the servers when the key must stop working, as on Windows. Back the file up
only if you want the key to survive its removal, and know that it is useless after a
motherboard replacement, which changes the TPM.

**The PIN.** A key made with `--pin` has the SHA-256 of the PIN as its authorization value.
The agent never sends it to the TPM in the clear: the TPM is reached over a bus (LPC, SPI)
that a hardware probe or a faulty driver can read, and over a process boundary that the
kernel's interface does not hide. A command that needs the PIN runs in an HMAC session the
TPM and the agent salted with an ECDH exchange against the storage key's public point; the
authorization is `HMAC-SHA-256(sessionKey || authValue, commandHash || nonces)`, which proves
the PIN without revealing it, and the key's PIN is also hidden at creation with the session's
parameter encryption (XOR). The tests record every command the agent sends to the software
TPM and check that neither the PIN, nor its hash, appears in any. What a passive reader of the
bus sees is the public part and the signatures, which are public.

What the session does not cover alone is a reader that also writes: something on the bus
that answers `TPM2_CreatePrimary` with a public key of its own would learn the session key,
and with it the hash of the PIN (from `TPM2_Create`, which carries it under the session's
mask) or enough to try PINs offline against the signature HMACs. The salt of the session
comes from the storage key's public point, so that point has to be the TPM's. It is held to
the Name of the storage key (the digest of its public area) that the key file records when the
key is made. Every later use makes the storage key again and refuses an answer whose Name is
not the recorded one (`(TPM storage key): expected the key this TPM made when the key file was
written | received: another public key`), before the session is started or any secret is sent.
Because the storage key comes from the TPM's owner seed, the same TPM gives the same Name
every time.

That check starts from the moment the key is made, and no earlier: **the first creation
trusts the TPM it reaches** (trust on first use). Something that answers in the TPM's place
while `chaveiro ssh create` runs, and keeps answering, can get the PIN of that key and any key
made while it is there. Make PIN-protected keys on a machine whose bus you trust, as you set
a disk passphrase, and know that a TPM that is cleared or replaced makes the Name differ: the
keys of its old owner seed are refused, as they would not load there anyway. A key file made
by an earlier version of the agent holds no Name, is refused with a message that says so, and
has to be made again.

A key with a PIN is not tried without one: the file says it has one, and the agent asks for it
before it sends a command, so no failed authorization is spent. A wrong PIN counts toward
the TPM's dictionary-attack lockout, which the TPM shares with everything else that uses it,
such as `systemd-cryptenroll` with a TPM and full-disk encryption. Enough wrong PINs and
the TPM answers `TPM_RC_LOCKOUT` to every authorization, until its lockout time runs out
or `tpm2_dictionarylockout --clear-lockout` is given the lockout password. The agent names
`TPM_RC_LOCKOUT` and that command in the message, and does not retry.

**Refusals.** No `/dev/tpmrm0` (no TPM 2.0, or no driver) is `(/dev/tpmrm0): expected a TPM
2.0 resource manager device | received: none`, and a device the user may not open is
`expected read and write access to the TPM | received: permission denied`, with the `tss`
group named. A TPM that is not started, in failure mode or disabled is reported with its
response code. The TPM's owner must have no password, which is how Linux distributions leave
it: with one, making or using a TPM key, or quick unlock with a PIN, fails with a message that
says so. Each leaves the other keys served, and `problems` holds the reason.

**Why not `tpm2-tss`.** The agent holds your keys, and links no C library to reach the TPM:
`libtss2` is a native dependency with a build-time `bindgen` and `libclang`, a package per
distribution, and a larger surface than the seven commands this needs (`TPM2_CreatePrimary`,
`TPM2_StartAuthSession`, `TPM2_Create`, `TPM2_Load`, `TPM2_Sign`, `TPM2_ReadPublic` and
`TPM2_FlushContext`). They are written against the TCG specification (TPM 2.0 Library, parts 1
to 4: the command and response encodings, the SRK template, the session HMAC and the KDFa and
KDFe derivations) and the Linux documentation of the resource manager (`tpm_tis.rst`,
`tpmrm-dev.c`), with `p256`, `hmac` and `sha2` as the only crates, which the agent uses
already. The code is checked against `swtpm`, IBM's `libtpms`, which implements the same
specification: the command layer, the sessions, the lockout, and the refusal of a blob wrapped
by another TPM all run against it, in CI and locally (`CHAVEIRO_TEST_SWTPM=1`, with the
`swtpm` package installed). A session that failed to match the TPM's own HMAC would not sign,
so the hardware's mismatch would show there as a failing test, not a silently weaker key.

## Keys the Secure Enclave keeps

A `source = "secure-enclave"` key is an ECDSA P-256 key made in the Secure Enclave of a Mac,
through the Security framework (`SecKeyCreateRandomKey` with the Secure Enclave token). The
private half is made inside the chip and is used only there: the agent hands the data to
`SecKeyCreateSignature` with `ecdsaSignatureMessageX962SHA256`, gets a DER signature back,
and writes its two integers as the `mpint`s of an `ecdsa-sha2-nistp256` signature. Each
signature is also checked against the listed public key before it is returned, as for a
security key.

**What is kept, and where.** The Secure Enclave stores no key of its own for this: the chip
returns a blob, the private key wrapped under a key that never leaves this Mac's chip, and the
configuration entry keeps it. This is the way age-plugin-se keeps CryptoKit keys. It is why
a build signed ad hoc, with no keychain entitlement, can make and use the key: nothing goes
to the data protection keychain. The agent loads the blob again by naming the key's token
object, and compares the public key it gets with the entry's, because a call that left the
object out would make a new, different key without an error.

**What it protects against.** Copying the key. A program running as you, root, a memory dump,
a stolen disk or a stolen backup find no private key: it was never in the agent's memory or on
a disk, and the blob is no key: only this Mac's chip opens it, so copying the configuration
to another Mac gets an entry that Mac refuses (`key-unavailable`). Of the keys chaveiro
serves, only a [security key](#keys-a-device-keeps) and a [TPM key](#keys-the-tpm-keeps) share
this.

**What it does not protect against.** Use of the key while it is usable here. A program
running as you can read the blob from the file and ask the chip to sign with it; the agent's
gate and `origins` hold clients of the agent only. What stops it is the access control inside
the blob, which every use of the key goes through, the agent's or not. With `--access
presence`, the system asks for Touch ID or the login password at each signature; with
`biometry`, for Touch ID alone, from the fingers enrolled when the key was made, and the key
stops working for good if that set changes. A program that signs after you approve a prompt
you did not expect gets one signature. Without a person at the Mac, such a program gets none.
The prompt is the system's own and the agent cannot cancel one that is open: when the client
that asked has gone, a signature approved afterwards is dropped and the client gets none.

The system, and not chaveiro, keeps the Touch ID and password check; chaveiro's own dialog
asks first for the gate, as for any key, so a `confirm` gate means a click and then the
system's prompt.

**What is checked.** Each key is loaded from its blob when the agent reads the file, and
refused, as a key it does not serve, unless it is:

- accepted by this Mac's chip (`key-unavailable` otherwise, with the system's reason: a blob
  made on another Mac, or after the fingers changed);
- the key that was listed: a blob that loads as another public key than the entry's is
  refused;
- a point OpenSSH reads: the uncompressed form only;
- the signer of what comes back: the signature is checked against the listed public key.

When the chip does not sign, the request fails as for a security key: `device-missing` (no
Secure Enclave), `device-refused` (the prompt was cancelled, or Touch ID or the password was
not accepted, or the client left), `device-failed`, and `key-unavailable` for a blob the chip
rejects. A machine that is not a Mac, or an Intel Mac without a T2 chip, serves none of its
Secure Enclave keys and says why under `problems`; making a key there is refused.

**Creating and deleting.** `chaveiro ssh new --source secure-enclave` and `chaveiro ssh rm`
are approved in the agent's dialog only, never in a terminal. Both change the configuration
file as [an edit of a policy](#editing-a-policy) does: the file has to be the one the agent
loaded, nothing else in it is touched, and the change is a `policy` record in the audit log.
The dialog for a deletion says that the entry holds the only wrapped copy: removing it is
deleting the key. A key whose entry cannot be written is not left behind, since the chip
keeps none.

**Not verified on a Mac with a person at it.** CI makes a key on a macOS runner with an
ad-hoc signed binary and no entitlement, reloads it from the blob, signs, and checks the
signature the way sshd does (`ssh-keygen -Y verify`); the daemon is tested against a named
fake of the chip, and the refusals (no Secure Enclave, a blob the chip rejects, another key's
blob, a bad signature) for real where they can be. A runner has nobody to touch the sensor,
so what a Mac has to confirm is in [Signing the macOS release](macos-signing.md#what-ci-checks-and-what-only-a-mac-can):

- the Touch ID or password prompt for each signature, with `presence` and with `biometry`;
- that a `biometry` key stops working when a finger is enrolled;
- what a cancelled prompt does to the waiting `ssh`;
- that the entry copied to another Mac is refused;
- a real OpenSSH login with the key.

## The audit log

`audit.jsonl` is a file in your state directory, so any program running as you can edit it
or delete lines from it: one that got a signature it should not have, or that loosened the
configuration, could remove its own traces. Two measures make that show.

**A hash chain.** Each line ends in `prev`, the SHA-256 of the line before it in lowercase
hex, taken over the bytes of the line as written, `prev` of that line included. A line
edited or removed breaks the next one. The chain goes on across rotated files. The first
line of a new log carries a hash of zeros. A log written before the chain existed starts it
at the first new line; from there on, a line without `prev` is a break. `chaveiro log` asks
the agent to read every file it keeps and says where the chain breaks, with the file, the
line and the hash it expected ([the command](command-line.md#the-audit-log)). The agent
also keeps the hash of the line it wrote last, so lines cut off the end of the file show at
the next entry it writes, and `chaveiro log` compares the end of the file with that hash.

**A copy in the system log.** Each entry is also sent, as the line it is in the file and
its hash, to a log that only an administrator can edit:

| System | Where | How to read it |
| --- | --- | --- |
| Linux with systemd | The journal, identifier `chaveiro-audit`, through datagrams to `/run/systemd/journal/socket` in its native protocol. The fields `CHAVEIRO_ENTRY` and `CHAVEIRO_ENTRY_HASH` hold the line and its hash. Refused and failed entries have priority `warning`. | `journalctl -t chaveiro-audit` |
| Windows | The Application event log, source `chaveiro-audit`, event 1000, as an information or a warning event. The source is not registered, which takes an administrator, so the Event Viewer says it cannot find the description and shows the text below: the summary, then the fields. | Event Viewer, Windows Logs, Application |
| macOS | None. | |
| Linux without the journal (WSL without systemd, a container) | None. | |

Where there is no system log the agent says so once in its own log and goes on; the hash
chain is all there is. A system log that stops taking entries is reported once, and does not
stop a signature. The entries hold what the audit line holds: names, reasons, hosts and
hashes, never a secret.

**A file that fails.** When the file does not take a line, on a full disk for example, the
system log still gets its copy, and a line written in part is cut off again. A log that
cannot be rotated, because another program holds it open or something is in the way, keeps
every record and grows past its limit until it can be. The agent reports both in its own log
and goes on signing.

What this covers: a program of yours that edits or deletes lines of the file is found by the
chain, and the entries it removed are still in the system log. What it does not cover:

- The hashes are not keyed, so a program that can write the file can also write every line
  after the one it changed with a chain that holds. The system log is what catches that: its
  copy of each hash does not change. `chaveiro log` does not read the system log yet; the
  comparison is by hand.
- The start of the log cannot be checked: nothing is left to compare its first line with,
  and a rotation drops the oldest file the same way. Lines cut off the end are found only
  while the agent that wrote them runs, or against the system log.
- Root, an administrator, and a program of yours that has become one can rewrite the audit
  file and the system log together, or clear the log. The journal also drops old entries on
  its own, by the size and age limits in `journald.conf`.
- A program of yours can write entries of its own into the journal under the same
  identifier. journald records the sender's process and user from the kernel, so the
  entries the agent wrote can be told from those (`journalctl -t chaveiro-audit -o verbose`
  shows `_EXE`). On Windows any program of yours can report an event under the same source,
  and nothing tells it from the agent's.
- The window does not check the chain; `chaveiro log` does.

## The agent's window

`chaveiro gui` asks the agent to open its window: the agent starts `chaveiro-gui` from
beside its own executable, the way it starts the dialog, and keeps one at a time. It notes
the process it started by what the kernel says, its process id and start time, and keeps
the process unreaped until it ends, so the id cannot pass to another process meanwhile. A
control connection whose peer is that process is the window. Nothing the client says about
itself counts, nor its path: a `chaveiro-gui` you start yourself is a client like any other,
and its Show and Copy open the dialog as `chaveiro vault get` does.

The standing ends with the agent's process. A new agent trusts only a window it started
itself, so a window left by an agent that ended without its shutdown (`chaveiro stop
--force`, a crash) is an ordinary client to it, and nothing that window sends changes that.
Such a window does not stay: once its subscription breaks and the agent is gone, or the
agent that answers no longer takes it for its window, it takes any secret it copied off the
clipboard and ends, tray icon included. Revealed fields go before that, as soon as the
agent stops answering.

What the window may do that other clients may not is one thing. With `cli_gate =
"confirm"`, a field it reads needs no dialog: the click on Show or Copy is the confirmation,
and a dialog would ask the same person the same question a second time. The audit log
records such a read with the approval `window`. Everything else is as for any client: a
locked vault asks for the master password, `cli_gate = "master"` asks for it at every
read, and the private key of an SSH key item is never read.

The window hardens itself on start, as the dialog does: no core dumps, and no ptrace or
`/proc/<pid>/mem` by your other programs on Linux; on Windows an access list on its process
and threads that lets your other programs only query, wait for and end it. On Windows the
agent creates it with that list on its process and its first thread, so from the first
instant your other programs can do no more than that to either. The rest of the window
starts the way any program of yours does: its token carries your normal default access
list, which is what the dialog toolkit needs to start when the agent runs without
elevation. The window replaces that default list with the same restricted one in its first
lines, so the threads and objects it makes from then on carry it, and it sweeps the threads
that exist. That is the only part restricted after creation, and it happens before the
window reads anything. The dialog is started and hardened the same way.

A program running as you can still:

- **Drive it.** On X11 any program can send the window keystrokes and clicks. On Windows
  and on Linux desktops, the accessibility interfaces (UI Automation, AT-SPI) can press
  its buttons. The same is true of the dialog's Approve button, which any program can make
  appear with `chaveiro vault get`, so the window does not lower that bar. Wayland refuses
  synthetic input to other programs; the accessibility bus remains.
- **Ask for the window.** Any client may send `open-window`. What starts is the program
  beside the agent. If that directory is writable by you, as `~/.cargo/bin` is, a program
  running as you can put another `chaveiro-gui` there before the agent starts, and the
  agent will trust it as the window. It could put another `chaveiro-prompt` there as well,
  which approves everything, or another `chaveiro-agent`: the trust in the window adds
  nothing to what a writable install directory already gives away. Install to a directory
  only an administrator can write when this matters. `chaveiro-agent --check` and
  `chaveiro status` say when the directory, or one of the programs in it, is writable by
  you; on Windows that is an access list that grants your account the right to write, and
  on Linux and macOS the mode and owner, as the kernel applies them to the agent's own
  process. See [Replacing a program after the start](#replacing-a-program-after-the-start)
  for what the agent does about a swap after it has started.
- **Get in before the hardening**, on Linux. Between the `exec` of `chaveiro-gui` and its
  first lines, its process can be dumped and traced like any of yours: `exec` resets the
  flag `PR_SET_DUMPABLE` cleared in the agent, so the child does not inherit it. A program
  that wins that race can read its memory and then read fields as the window. The dialog
  has the same gap. With Yama's `ptrace_scope` at 1, the default on Ubuntu and Fedora,
  only the agent could attach in that moment; with 0, any of your programs could.
  [Not letting you read the programs](#installing-the-programs-where-you-cannot-read-them)
  closes it, and the agent refuses what a program attached in that moment says. On
  Windows there is no such moment for the process or its first thread: the agent creates
  both with the restricted access list, and the handle it keeps from that creation is the
  only one with more access. The objects the loader and the system make for the child
  before its `main` restricts its default list carry your normal one, and none of them
  holds a secret yet. Only the three standard handles reach the window and the dialog; no
  other handle the agent has open is inherited.

The agent opens the window by itself only when `start_in_tray` under `[window]` says so,
when it starts, and then hidden in the tray. It is the same process as one opened by
`chaveiro gui`, started and trusted the same way.

The tray icon belongs to the window's process; it is not a separate program, and nothing
about it is trusted that the window is not. Its menu shows the state of the vault and the
keys, never a secret, and "Lock all" is a request any client may send. Closing the window
into the tray takes every revealed value off the screen and out of the window's state, as
a lock does, and a value asked for before it went is dropped when it arrives. A secret it
copied is taken off the clipboard on time, as when the window is open. The list of items
stays: names, user names and websites, which the window holds whenever the vault is
unlocked. Hidden, the window holds the vault no longer than any client does: it forgets the
items when the vault locks. A window closed where there is no tray forgets revealed and
typed values in the same way, and its process ends at once, or when a secret it copied is
cleared from the clipboard.

What the window wipes is its own state. The toolkit that draws it keeps copies of the text
it showed, which it frees without wiping, so a revealed value can stay in the heap of the
process after the window forgot it. A window that held a secret therefore does not stay in
the tray: once hidden, it asks the agent (`replace-window`) to start a new window, hidden in
the tray, and ends. Holding a secret means a field revealed or copied, a secret typed or
generated in a form (a password, a TOTP secret, notes, a card's number or code, an
identity's numbers, the value of a custom field, a key file's passphrase), or a key file
imported, which the window reads and sends as it is, with its passphrase, for the agent to
decrypt. The new process never held any of it; the agent takes it for its window from then
on, by its own process id and start time, and the old one is a client like any other until
it ends. A window that held no secret keeps its process. The replacement waits for three
things: a secret on the clipboard is cleared first, when `clipboard_clear` says, so the
copy keeps its time; a request of the window still waiting for a dialog is answered first,
since ending the process would withdraw it; and a form left open, by a save that was denied
or failed, waits until you close it, and the next hide asks. The window saves its size and
panes before it asks, and the new one restores them. An agent older than the request, or a
window it does not take for its own, leaves the process as it was.

The agent answers once the new window is up in the tray, which it tells by its
subscription to the agent's events. A new window that ends first, or is not up within 5
seconds, is ended, and the old one stays the window, with two exceptions. If the old
window has ended by then, a new one that still runs stays the window, late. If another
window opened meanwhile, that one stays, and the old one's subscription is closed. From
the switch on, the agent's requests to come up go to the new window. The old window's
subscription is closed once the new one subscribes; a request it had already received
then, it passes on as it ends. A `chaveiro gui` while the new window starts brings it up
as soon as it is. Opening the
window from the old tray icon while the agent is asked waits for the answer, and then
brings up whichever process stays. When the answer is lost, the old window asks the agent
whether it is still the window, and ends if it is not.

### Replacing a program after the start

When the agent starts it records `chaveiro-prompt`, `chaveiro-gui` and the `prompter` the
configuration names, if one: which file each is (device and inode, or volume and file
index), its size, its modification time and its SHA-256. Before each launch it compares
the program with that record. A program that changed, that was not there at the start or
that is gone is not started. The launch fails with the reason, the audit log gets an entry
with the action `helper`, the outcome `refused` and the reason `helper-changed`, and
`chaveiro status` lists a problem of the kind `helper` until the agent restarts.

The content is hashed at every launch. The modification time is not trusted on its own:
whoever can write a file can set it back.

A configured `prompter` is checked the same way. It is your own choice of program, and the
agent starts what you named without a second opinion about which program that is. What the
check protects is the content of the program you chose: a prompter that something else
replaced would approve whatever it was asked, so a swap is as harmful there as for
`chaveiro-prompt`.

**On Linux the agent starts the program it recorded.** It opens each program once, when it
starts, keeps that descriptor, and starts the program from it with `execveat`. A package
manager such as dpkg or rpm replaces a file by renaming a new one over its path. That
leaves the old file alive while the descriptor is open, so after an `apt upgrade` the
dialog and the window still start, from the program that was checked, and neither the audit
log nor `chaveiro status` reports a problem for them. Editing your own `prompter` with an
editor that saves by rename is the same: the agent keeps starting the one it recorded until
it restarts. What replaced the programs takes effect when you restart the agent, which
records them again; see [An update that waits for a
restart](#an-update-that-waits-for-a-restart). The check at each launch reads the held
file, not the path, so new content written into the recorded file in place is still found
and refused.

What this does not cover: a program written in place between the hash and the start. The
descriptor is the same file, which now has other content, and a directory that only an
administrator can write closes it. A script (a file that begins with `#!`) cannot be
started from a descriptor: the kernel gives its interpreter the path `/dev/fd/N`, the
descriptor is closed on `exec`, and the kernel answers that the file is not found. A
`prompter` that is a script is therefore not held. It is opened by its path at each launch,
compared and started by its path, with the gap that leaves, and a rename over it is refused
as before.

The same goes for a `prompter` that the kernel does not load itself. Only an ELF file built
for this machine is loaded by the kernel: its own architecture, and the 32-bit one it runs
beside it (i386 on x86-64, 32-bit ARM on aarch64). Any other file runs only through
`binfmt_misc`: a Windows `.exe` under WSL, or an ELF file for another architecture that
`qemu-user` runs (aarch64 on an x86-64 machine, say). That interpreter opens the file by
the path it is given, which is again `/dev/fd/N`. The agent decides this when it records
the program, from the first bytes of the file: the ELF magic, and the class, byte order and
`e_machine` of the header against the pairs the kernel of this build loads. A header cut
short, or a pair that is not listed, is not taken for loaded by the kernel. For a program of
your choosing that is not, it is not held. At each launch
it opens the program by its path and compares it with the record (file identity, size,
modification time and the SHA-256 of the content, the check any program gets), refuses a
change, and then starts it by its path. What that check does not cover is the time between
the comparison and the start: another file that takes the path in that time is started. It
is the gap a script has, and a directory that only an administrator can write closes it. The
agent does not check the owner or the mode of such a program; `chaveiro-agent --check` and
`chaveiro status` warn when you can write the file or its directory. `chaveiro-prompt` and
`chaveiro-gui` are always started from the held descriptor, whatever they begin with, and
so is a `prompter` that is an ELF file for this machine. A registration with the `O` flag,
which opens the file for the interpreter, would work from a descriptor too, but the agent
cannot tell it from here and starts such a program by its path.

A program you cannot read, as in [the install
below](#installing-the-programs-where-you-cannot-read-them) (`0711`, owned by root), cannot
be opened for reading, so the agent holds a bare reference to the file (`O_PATH`). The
kernel starts a program from that reference, which only needs the right to run it, and a
rename over the path does not change what it refers to. It was started that way on a WSL 2
kernel (`6.18.58.1-microsoft-standard-WSL2`) from a file at mode `0111` that another file
then replaced by rename, and from a copy of `/bin/sh` owned by root at `0711` that an
unprivileged user cannot read; only that kernel was tried. The reference has no content to
hash, so for such a program the launch compares the file's identity, size and modification
time.

That comparison is only worth something for a file that nobody who runs as you can write.
The owner of a file can `chmod u+w` it, write the same number of bytes, set the
modification time back and `chmod` it closed again, and the identity, size and time are
as they were. So the agent takes a program you cannot read by its stamp only when all of
this holds:

- it is owned by root (uid 0);
- its mode gives no write to group or others;
- its directory can only be written by root, so that no one renames another file over it.
  The agent does not check this one: `chaveiro-agent --check` and `chaveiro status` warn
  when the directory is writable by you.

A program you cannot read that does not meet the first two, such as a `0111` copy that you
own, is not recorded and is not started. The log, `chaveiro status` (a problem of the kind
`helper` that names the file, its owner and its mode) and the failed launch say what was
expected: a file you can read, or one owned by root that group and others cannot write.
Fix the owner and mode, or make it readable, and restart the agent.

On Windows and macOS there is no descriptor to start from. The agent opens the program by
its path at each launch, compares it with the record and starts it by its path, so a
replacement in the short time between the two is not caught, and a program replaced by an
update is refused as a change until the agent restarts. Their updaters stop the agent
before they replace anything. A directory that only an administrator can write closes the
gap, and the warnings above say when yours is not. On Windows the
[MSI](install.md#windows-installer-msi) installs to `%ProgramFiles%\chaveiro`, which only
an administrator can write, so an install made with it has no such gap: the agent finds the
dialog and the window beside its own executable there like anywhere else. The gap remains
for the zip unpacked into a directory of your own, and for an MSI installed with
`INSTALLFOLDER` set to one.

#### An update that waits for a restart

When the file the agent itself runs was replaced since it started, the agent says that an
update is installed and that it needs a restart. It is not a problem and does not count as
one: `chaveiro status` shows an `update` row (`update_installed` in `status --json`), the
window's footer says "Update installed, restart needed" under the agent's line, and the
tray's line ends with it. On Linux the kernel tells: the link `/proc/self/exe` of the
running agent then ends in ` (deleted)`. On macOS and Windows the agent compares the file
at its path with the one it started from. The agent keeps running as it was, with the keys
as they were; a restart loads the new program and the keys come back locked.

### Installing the programs where you cannot read them

On Linux a program that the user cannot read starts non-dumpable from its `exec`, so
`chaveiro-prompt` and `chaveiro-gui` are closed to `ptrace` and to `/proc/<pid>/mem` and
`environ` from the first instant and not from their first lines. The way to get it is an
install that is executable but not readable by you, owned by root:

```sh
sudo install -o root -g root -m 0711 chaveiro-prompt chaveiro-gui /usr/local/libexec/chaveiro/
```

The `.deb` and `.rpm` packages ([Install a Linux
package](install.md#install-a-linux-package)) are this install, in `/usr/lib/chaveiro`.

The agent finds the programs beside its own executable, so `chaveiro-agent` goes in the
same directory; it and `chaveiro` stay at 0755, and only the two helpers are 0711. The
directory must not be writable by you: `chaveiro-agent --check` warns when it is. A binary
runs with the execute bit alone.

What was verified, and how. On one machine, a WSL 2 kernel
(`6.18.58.1-microsoft-standard-WSL2`) with `fs.suid_dumpable` at 0, a copy of `sleep` owned
by root was started by an unprivileged user in two modes. At mode 0755 that user could read
`/proc/<pid>/environ` and `/proc/<pid>/maps` of the process, and `gdb -p` attached to it
with Yama's `ptrace_scope` set to 0. At mode 0711 it could read neither, and `gdb -p` could
not attach. The mechanism is believed to be `would_dump` in `fs/exec.c`, which marks the
process of a file its user cannot read as not dumpable; only the test above was run, on
that kernel. With `fs.suid_dumpable` other than 0 the effect on this case is untested and
not claimed.

On Linux `chaveiro status` has a `helpers` line that says whether your programs can read
the dialog and the window, so an install that was meant to be closed and is not shows. For
a program the agent cannot read, what it compares at launch is the file's identity, size
and modification time, since there is no content to hash. That is relied on only for a file
owned by root that group and others cannot write, in a directory that only root can
write, as the install above makes it; [Replacing a program after the
start](#replacing-a-program-after-the-start) says what happens to any other.

Where the install stays readable, the agent checks afterwards. A program that hardens
itself is closed to new attachments by your other programs, so one that has a tracer when
it answers was attached to before. The agent reads `TracerPid` in `/proc/<pid>/status`
when the dialog's answer arrives, before it counts, and at each request of the window; a
traced one is refused and an entry goes to the audit log with the action `helper`, the
outcome `refused` and the reason `helper-traced`, naming the file. A window with a tracer
is not taken for the window. The record is read for chaveiro's own programs only: a
`prompter` you named is not hardened by chaveiro, so what is attached to it says nothing.
If `/proc/<pid>/status` cannot be read the answer is refused as well, with the reason
`helper-unchecked`. The kernel records the thread that attached, so the number in the entry
may be a thread id. This does not see a program that attached, read and detached before the
agent looked; the unreadable install above is what closes that.

### Opening an address

The window opens the address of a login in the browser when you ask. Anyone who can write
the item chose that address, whoever shares it with you included, so it opens only when:

- it is an `http` or `https` URL;
- its authority names no user or password (`https://bank.example@evil.example/` goes to
  the second name);
- it holds no control characters or spaces;
- a URL parser writes it back as the same text, save for the `/` of an empty path. Upper
  case in the scheme or name, a name outside ASCII, a default port, backslashes and dot
  segments are all refused, so what the window showed is what opens. Such an address can
  still be copied.

No shell reads it. Windows gets it as the file of `ShellExecute`'s `open` verb, Linux as an
argument of the desktop portal or, without one, of `xdg-open`, and macOS as an argument of
`open`. `xdg-open` is taken from `/usr/bin`, `/bin`, `/usr/local/bin` or the system profile of
NixOS or Guix System, never from a `PATH`: the agent starts its window without one, as it names
where programs come from. Opening an address asks the agent nothing and sends no secret.

### Typing into another program

[Auto-type](window.md#typing-into-the-program-in-front) is off by default. The agent releases
the password to its window as for a copy: the same request, gate, re-prompt and audit record,
so the log does not tell a typed password from a copied one. What changes is what happens to it
next.

What typing exposes:

- Typed characters are keyboard input. A program that reads the keyboard (any X11 client, a
  keyboard hook on Windows, a key logger) sees the user name and the password, and so does
  whatever the receiving program does with them.
- On X11, a character the layout lacks is bound to a spare key code for the length of the
  typing, so any X client can read from the keymap which such characters the value has. They
  are bound in code order, not in the order typed.

What is checked, and what is not:

- The window in front is noted at the shortcut, by window and process, and checked before each
  key. A window of chaveiro's own is never a target.
- The check and the key are two steps. A window that takes the keyboard between them receives
  that key, and typing stops at the next check. The system offers no way to type into one
  window only.
- The window is checked, not the field in it: a page that moves the cursor, or a tab switched
  inside the same browser window, receives the rest.
- The title on the button is the program's own words. A program can name its window anything,
  and on X11 it also states its own process id. A hostile program in front at the shortcut can
  pose as your browser; it then gets what you agree to type, as it would from a paste.
- A value with a control character is refused, so an item someone else wrote cannot send a key
  such as Enter and run what follows it.

## Filling a login in a browser

The agent answers a [browser extension](../extension/README.md) over the control channel. The
extension is not in the stores yet and is loaded from its source.

A browser cannot open the agent's socket. It starts `chaveiro-browser-host` and speaks to it
over standard input and output. The host passes on six requests (agree on a version, get the
bytes to sign, pair, list, fill, unlock) and refuses any other message, so an extension cannot
read a vault field or use a key through it. It keeps nothing: a password is in its memory for
the one answer that carries it. When the browser closes the port, the host ends its request
and the agent closes the dialog. It ends with the agent too. It is not a guard: a program
running as you can start it and gets no more than a browser that is not paired, and it can open
the agent's socket itself, where the rules of the [control channel](#the-control-channel) hold.

- **Pairing.** Each browser profile makes a P-256 key and signs 32 random bytes the agent
  picks for each connection. The key gets nothing until you pair it in the agent's dialog,
  which names the profile and the program that asks. No terminal answers that dialog, and
  `cli_gate` does not skip it. Asking to pair, or to fill with a key the file below names, opens
  the unlock dialog when the vault is locked, as `vault unlock` does for any program.
- **Where pairings are kept.** `browser-pairings.json` in the state directory holds the public
  keys, authenticated by a key derived from the vault's own. A program that writes the file
  adds no browser: the agent refuses the whole list until you pair a browser again, which
  starts a new one. An older copy of the file, put back, brings a revoked browser back, as for the baseline of the configuration.
  A KeePass database that a key file alone opens cannot be paired.
- **What a paired browser learns unasked.** While the vault is unlocked: the name and user name
  of each login of the page it names. No password, and no login of another site.
- **What leaves.** The user name and password of one login, after the agent checked the page
  against the URIs of the item itself. The first fill of a login on a site asks. That
  profile may then fill it there until the vault locks, and the audit log records each fill
  and each refusal
  with the site and the profile. The dialog shows the host whole. After you answer, the agent
  reads the item again, so a sync that landed meanwhile counts. An item with the master password re-prompt, and
  `cli_gate = "master"`, ask for the password at each fill. `cli_gate = "none"` still asks
  about the first one.
- **How a page matches.** By the match setting of each URI, and by base domain without one, as
  in the Bitwarden clients. The public suffix list is the one built into the release. A page
  over `http` needs a URI that says `http`, unless it is a page of this machine.

The extension adds to that:

- **No access to your pages.** It has no permission for any site. Pressing its button or
  shortcut gives it the tab in front, until the tab goes to another site, and it reads that
  page only when you pick a login. It puts no button or menu into pages, which a page could
  cover or fake.
- **One document.** The values go over a port that ends with the document the login was picked
  for. When the page is left while the dialog is open, the dialog closes and nothing is filled.
- **What it fills.** Visible fields of the top document. It skips fields for a new password, does
  not fill a form in a frame, and never sends the form.
- **What it keeps.** The profile's key, whose private half no script can read out, not even its
  own. No login, address or password is stored or logged. A page that asks for the user name
  first gets that alone, and the agent is not asked for the password.

What it does not protect against:

- The agent cannot see the browser's tab. The page is the extension's word, so a compromised
  browser, or a program that can use the profile's key, can name a page that is not open. It
  still has to get past the dialog for each login and site it was not allowed yet.
- A filled password is in the page, where the page's scripts read it.
- A regular expression is tried on the whole address. One that does not name the start of the
  address, such as `example\.com`, also matches a page that only mentions it. The first 16 of
  an item are tried, on addresses of up to 2 KiB.
- `chaveiro browser setup --apply` registers the host for your user, and its manifests let in
  the chaveiro extension alone. They bind the browsers, not other programs. A program running
  as you can register a host of its own under the same name. It then stands between the
  extension and the agent, and reads each password you let that browser fill.

## Editing a policy

Any control client may send `ssh-set-policy`, the window included, and the window's trust
does not count for it. The agent:

- checks the new policy with the rules it applies to the file, and refuses a vault key's
  policy that goes beyond its vault item;
- always asks in its dialog, whatever the key's `prompt`, an earlier burst, or a terminal.
  Nothing a client can say skips that dialog, and the dialog's answer is the only approval.
  A change that only makes the key stricter takes a click. One that loosens anything takes
  the key's passphrase, or the master password for a vault key, so a program that can click
  Approve still cannot make a key easier to use. A key file without a passphrase has no
  secret to ask for, and takes a click either way;
- writes the file only if it still holds what the agent loaded, both before the dialog and
  after it, so it never overwrites a change made by hand meanwhile. It writes through a
  temporary file in the same directory and a rename, and the file keeps its permissions
  (on Windows, its own access list). It changes only the key's table, by
  `item_id` for a vault key, and keeps every comment and the layout of the rest;
- records every attempt in the audit log as `policy`, with the changes it asked for, how it
  was approved, and, for a refusal, why. An edit that asks for the policy the key already
  has changes nothing and is not recorded.

An approved edit is loaded as the text the agent wrote, not by reading the file again, so
it asks once and loads only what you approved.

## Adding a key file

`chaveiro ssh add` writes a `[keys.<name>]` table. With the agent running, the command
sends `ssh-add` on the control channel and the agent writes the file, so that the record of
what you approved stays right:

- it refuses a configuration that changed since it loaded it, or that loosens what you
  approved and has not been asked about, as for a policy edit;
- it loads the key before anything is written, and refuses a file it could not serve;
- it compares the new configuration with the one in force, as a
  [reload](#reloading-the-configuration) does. A new key with the defaults or stricter is
  written without a dialog. Anything looser, such as `gate = "none"`, a longer `retain` or
  more origins, opens the dialog, and a refusal writes nothing;
- it records the addition in the audit log as `policy`.

With no agent running there is nobody to ask, and the command writes the file itself. That
gives a program running as you nothing it lacked, since it could write the file by hand,
and the entry is judged as any hand edit is: at its next start the agent serves the
stricter of the file and what you last approved, and asks about what the file loosens. It
judges by [the baseline](#restarting), so on a device that has none yet, the first start
takes the file as it is. The command never writes the file itself while an agent answers,
or when the control endpoint fails in any other way than nobody listening.

`ssh rm` of a key file's entry asks nothing, as a reload that removes a key asks nothing.

## Reloading the configuration

A program running as you can write `config.toml`, as it always could, and send `reload`.
A running agent therefore compares the file with what it has in force before it loads
anything:

- Each key the file would serve is matched by its fingerprint, so a renamed key is the same
  key, and its policy is compared setting by setting, as an edit's is, except that `burst`
  is judged with the gate. A burst lets the same process skip the approval for a short
  time after one approval, so it means nothing under `gate = "none"`, where nothing is
  asked. Turning it on loosens a key only when the gate asked before the change and still
  asks after it; `none` to `confirm` with the burst default coming on asks more than the
  key did, and loads without a dialog. The dialog still lists that burst line, unmarked,
  when it opens for another reason. `retain`, `max_retain` and `prompt` stay judged alone:
  a key with a passphrase is asked for it at unlock even under `none`, and those settings
  shape that dialog. A key file the agent
  did not serve is compared with the policy of an entry that sets only its path: a new key
  with the defaults or stricter loosens nothing. A removed key loosens nothing.
- Outside the keys, a longer `[agent].burst`, a weaker `[vault].cli_gate`, a longer
  `lock_after` (or `never`), an event taken out of `[vault].relock_on`, a longer
  `clipboard_clear`, a longer `quick_unlock_max_age`, and `quick_unlock_after_restart`,
  `quick_unlock_login_password`, `[agent].allow_screen_capture` or `[window].auto_type`
  turned on loosen, and so do
  `[update].check` turned on, `[update].channel` moved from `stable` to `beta`, and
  `[update].install` moved from `ask` to `when-locked`: each makes the agent ask the feed,
  offer pre-releases or install without being asked. A
  setting the file leaves out counts at its default: `relock_on` left out names every event,
  so writing `relock_on = []` is asked first. The default of `[update].channel` is the
  channel of the installed version, so a pre-release put over a stable install asks too, and
  the stable release that follows a pre-release does not. With
  [several vaults](configuration.md#several-vaults) each vault's settings are
  compared with those of the vault of the same name, and a vault the file adds loosens by
  itself: it serves its SSH keys and takes a master password in the agent's dialogs. So
  does a name pointed at another database, or at another server or account.
- When nothing loosens, the file loads as before, without a dialog and without a record.
- When something does, one dialog lists every loosened key with its changes and every
  loosened setting, and starts on Cancel. It asks for one proof, whatever the number of
  keys: the master password when this device holds a vault account and the reload loosens
  a vault key, a vault's setting or a served key file with a passphrase (with several
  vaults, the password of the default vault, or of the first one logged in); otherwise the
  passphrase of the first loosened key the agent already serves with one, named in the
  dialog; a click only when no such key loosens. A key the new file adds never supplies
  the proof, and the passphrase is checked against the key as the agent serves it: whoever
  wrote the file could have added a key, or pointed an entry at a copy, under a passphrase
  of their own. It is the edit's rule, with one secret standing for all keys.
- As for an edit, only the dialog approves: never a terminal, the window's trust or a
  burst, and a Deny holds back the same request from the same process for a few seconds.
- On approval the agent loads the text it read and showed, even if the file changed while
  the dialog was open. On anything else it keeps the configuration in force and tells the
  client why; the file keeps the edit, so a policy edit from the window is refused until
  the file is reloaded or put back.
- Every reload that loosens is recorded once as `policy`, naming the keys (and `settings`),
  with its changes, how it was approved or why not.

A file with a prompter nobody approved (`[agent].prompter` names a program other than the
bundled dialog and other than the one last approved) is asked about the same way, as a
loosening: the program answers every question the agent puts, so naming one is what a
program of yours would write to approve its own requests. It takes effect at the next
start only; approving it is what lets that start use it.

A change from the window's [Settings page](window.md#settings) is compared the same way
before the agent writes it: what loosens opens this dialog with this proof, and a Deny
leaves the file untouched. The window sends the change and never writes the file itself;
the page cannot name a prompter, a vault's source or a key. A vault whose source nothing
vouches for yet (before the first unlock checks a stored baseline, say) is listed as
added, as for a reload, so even a save that only tightens asks first; approving that
dialog approves the source, and a Deny trusts nothing. When the dialog took a vault's
password past the warning about its source and the file then cannot be written, that one
source is approved and the others listed are not. The save's audit record names each
such vault and its source. When the only proof the dialog could take is a click (no vault
logged in, no key with a passphrase), a save that would approve a source is refused before
any dialog with the reason `sources-unapproved`: unlock or log in to the vault first, or
approve the source with `chaveiro reload`, which shows the whole file.

### Setting up the first vault

The window's setup form and `chaveiro vault keepass create --save` ask the agent to add the
first vault. The agent does it only when the configuration it loaded names none and it
holds none. It adds `[vault]` at the end of the file it loaded, refusing a file edited
since, and asks as a reload that adds a vault does, in a dialog titled "Set up this vault?"
that names the server or the database. Nothing is written unless you approve. With no vault to log in to there is no
master password to prove it with, so the dialog takes a click, as `chaveiro reload` does
for the same change. Approving it approves the source: the login that follows does not warn
about it. A server or path you did not type is therefore one to deny. The agent then opens
the vault without a restart; any later change of vaults still takes one.

A program running as you can send this request, as it can write the file and restart the
agent. Either way you are asked before the agent trusts the source. The request needs the
dialog: no terminal can answer it.

A [baseline](#restarting) left by an earlier vault is not replaced by the setup. Until a key
has checked it, the agent takes the new file as a start would: it serves the stricter of
the two, checks the baseline at the first unlock of the same vault and asks about what the
file loosens. For another vault the baseline is never checked, and `chaveiro status` says
to run `chaveiro reload`.

### Restarting

A restart has no running configuration to compare the file with, so the agent keeps one: a
baseline of what you last approved, in `config-baseline.json` in the state directory. It
holds, for each key file served, its name, fingerprint and policy; the `[agent].burst` and
each vault's settings a reload compares and what the vault reads (its database path, or
its server and account), by the vault's name; and `[agent].prompter`. It is written whenever the
agent loads something you approved: a reload that loosened nothing or that you allowed, a
policy edit from the window, and the first unlock of a start that found no baseline.

A program running as you can write that file too, so it carries an HMAC-SHA256 over its
content. The key is derived (HKDF-SHA256, with a label of its own) from a secret such a
program cannot read for itself: the user key of the vault account while the vault is
unlocked, or else the decrypted private key of a key file that has a passphrase, when its
passphrase unlocks it. The derived key stays in the agent's memory for the run, so it can
sign after the vault locks. It is never written, logged or sent. When more than one is
held, the vault's signs; among key files the one whose fingerprint sorts first does. With
several vaults only the vault called `default`, or the first one the file names when none
is, gives a key, and no other vault stands in while that one did not open: one key checks
the baseline, and a second vault would only be another way past it. The baseline names
which, so a start knows which unlock checks it. A KeePass database opened by
a key file alone has no such secret and gives no key.

The key is named after the server (or the database path), not the account, so another
account of the same server derives a key under the same name. A master key change of the
vault seals the baseline again with the new key, at once, so a restart finds it trusted:
for the account the baseline names, or the account that derived the key the agent holds
now. A different key under the same name from another account, as after changing `email`
in the file or logging in with another email, does not: the agent drops it, leaves the
baseline as it is, and signs nothing with it later either, whatever the baseline's state,
since a program that knows its own account's key could otherwise forge a baseline that
verifies. That account seals the baseline once a dialog approves its source (the warning
of its vault's dialog, or a reload). The account is the one the session holds, not the
file's `email`, and an account with no email never counts. A change of email on the
account itself, made in the server, keeps the user key, and so the key and the baseline.
Emails compare trimmed and in lowercase, as the KDF takes them as a salt (no Unicode
normalization: two spellings of one character count as two accounts, which refuses a
reseal rather than allowing one). Only what concerns the vault the key is of counts: an
approval of another vault's source, or a baseline that names another vault's account, does
not vouch for it, and a baseline from before sources were recorded, which names the server
alone, vouches for no account of it. A KeePass database has no account: a different
database written at the same path, with another password, cannot be told apart from a
master key change of the one the baseline names.

What a start does:

- Until an unlock yields the key the baseline names, each key is served with the stricter of
  the file and the baseline, setting by setting (the gate that asks more, the shorter
  retention, the union of `relock_on`, the origins both allow, the shorter burst and
  `[vault]` times; a key's own `burst` is on only when every side whose gate asks has it
  on, so a file that turns the gate off does not take the approved burst away); a key the
  baseline does not know gets what an entry that sets only its path gets. A file that only
  tightens is served as written. A vault the baseline does not know, by name or by what
  it reads, is served with the stricter of the file and the defaults, and the file counts
  as loosening, so the unlock that checks the baseline asks about it as a vault added.
  Renaming `[vault]` to `[vaults.<name>]` makes such a vault, and so does adding `[vault]`
  to a file that had none. A baseline written by a version that read one `[vault]` at most
  always holds one, at the defaults when the file had none, so until it is written again it
  counts a `[vault]` at the defaults or stricter as approved. Such a baseline does not
  record what the vault reads either. When the vault's key sealed it, it vouches for a
  vault whose server or database path is the one that key is named after, and for no
  other; when a key file sealed it, for no vault at all, so the first unlock after the
  upgrade asks about the vault once. At the unlock that verifies it, when the file loosens
  nothing, it is sealed again with what each vault reads.
- Holding the settings is not enough for such a vault: its login or unlock dialog takes a
  master password, which a file that points `[vault]` at a server of its own would
  collect. So every dialog that takes a vault's master password or new password
  (login, unlock, the use of a vault key while the vault is locked, turning quick unlock
  on, a reload or a key's policy edit that asks for it, and a KeePass database's new key,
  or the creation of the file a vault reads) says
  so before anything is typed, while the baseline does not name the vault with what it
  reads: it shows what the vault reads now and, for a vault the baseline knows, what the
  baseline names, starts on Cancel with the password field left for the user to move to,
  keeps its approving button off until its list was read, and does not start Windows
  Hello on its own. A prompter too old to show this refuses the request. A server is
  shown as the agent reaches it, not as the file spells it: the host in lower case, an
  internationalized name in its ASCII form (`xn--…`), so a Cyrillic `а` cannot pass for
  a Latin `a`, the port only when it is not 443 (80 for `http`), the scheme only when it
  is not `https`, and the path the server's API lives under. The host shown is the one
  the connection reaches, taken from the same characters. A value too long for the
  dialog is cut where it does not tell sources apart: a host loses labels at its left,
  never at its right, so its registrable domain is always whole
  (`…secure.example-cloud.com`), and a host whose last three labels do not fit, or that
  has an empty label, is shown whole and wraps; an email keeps its domain and loses the
  middle of the part before the `@`; a database path keeps its file name and the folder
  holding it and loses the middle of the folders above. Characters that hide or reorder
  text are left out of emails and paths. What the vault reads now and what the baseline
  names, in the warning and in the reload dialog, always read apart: when they may look
  the same cut (equal once hidden characters are left out, with any character outside
  ASCII matching any other), both are shown whole; when they still may, both are shown
  as the configuration writes them with every character outside printable ASCII spelled
  as its code (`~/v\u{430}ult.kdbx`). The dialog's headline and subject line, the
  terminal and the reload dialog show sources in the same words; the audit log records
  them whole, spelled out the same way when they read alike whole. Approving a warned dialog approves the source by its full value, never by
  these words, so a source shortened to read like another is not approved with it. The
  audit log gets an `unlock` record with the reason `unapproved-source` at the first unlock of such
  a source in a run. A password login sends nothing to the server, not even the email,
  before its warned dialog is answered. An API key login is refused before the key is
  sent, since the key goes before any dialog; the audit log gets a refused `login` with
  the same reason.
- One rule decides which sources are trusted, and every warning and every write of the
  baseline follows it. A vault's source is trusted when a baseline whose MAC this run
  checked names that vault with that source, or when a dialog of this run named that
  vault with that source and you approved it. Two dialogs do: the reload dialog, which
  lists every vault whose source is not trusted as added, even when nothing else loosens;
  and any dialog that takes the vault's password, approved past the warning and with the
  password accepted.
  A client's terminal never approves a source, not even with the password: whoever
  drives the control socket answers it, and for a source nobody approved, the only check
  of that password is the source's own server or database, which may be the attacker's.
  On a device with no graphical session, a vault whose source changed therefore stays
  unapproved: it unlocks at the terminal past the warning, but the agent sends nothing
  to its server (no sync, no token refresh, no write) until a dialog approves it or an
  unlock verifies a baseline that names it. The terminal does make you stop first: it
  prints the warning, then reads a word you type (the vault's name beside several
  vaults, `yes` otherwise) before it reads the secret, and anything else ends the
  question unread. That is the terminal's version of the dialog's Cancel start, and it
  is friction only: the agent never learns whether the word was typed, a program that
  drives the control socket types it as easily as the secret, and a password typed
  after it approves nothing, as before. The step is a capability the client offers
  with its terminal; a client older than it would skip the step, so the agent asks it
  nothing for such a source and fails the request, saying to update or to answer in the
  dialog. The approval goes to the vault that
  was unlocked, by its name and full source (kind, server and email, or path), and every
  dialog's warning is refreshed at once. A wrong password, Cancel, a dialog that did not
  warn, a background quick unlock and a database that needs no password approve nothing;
  each still gets its audit record. Once trusted, a
  source stays trusted for the run, whatever happens to the baseline later. An approved
  warning is also recorded, like a reload's approval: for a vault the baseline already
  names, it is written with the new source at once (or by the unlock that checks the
  baseline, when the approval came first), so the next start does not warn again, even
  when this run refused to load the file. Only the source the vault reads is recorded.
  A vault it does not know holds
  for the run and `chaveiro reload` approves it.
- `chaveiro vault approve [<vault>]` is the one approval a terminal can give, for a
  device with no dialog to give it. It works only once this run has checked the
  baseline's MAC through an unlock of the vault whose key sealed it, and it asks for
  that vault's master password. The agent derives a key from the answer on the device,
  from the account or database it already holds, and approves only when that key equals,
  compared in constant time, the key that checked the MAC. The derived key and the
  password are wiped after the check. The question names every vault and full source it
  would approve, read apart as in the warnings. Why a terminal may do this when it may
  not approve a source otherwise:
  - Whoever drives the control socket (any program running as you) can answer the
    question, but cannot make the check pass without the master password, which the
    socket never carries to anyone but this check. A password typed for an unapproved
    source is checked by that source's server, which may be the attacker's; this one is
    checked against a key the baseline's MAC already proved, so a server or database that
    accepts any password changes nothing.
  - An attacker who controls a vault's source learns nothing from it: the password is
    never sent to a source, and the refusals say only what `chaveiro vault` shows.
  - A forged baseline fails its MAC and counts as tampered, so the command refuses. A
    baseline replayed from an older run still verifies (the MAC has no generation, an
    open gap); the command then approves only the vaults you confirm by typing the
    password, and only for the sources the baseline names with a name the configuration
    still holds.
  - If the sealing vault's own source changed since the baseline, it refuses, since its
    cache may not be yours. A baseline sealed by a key file, or one not yet checked by an
    unlock, refuses too, saying why; a reload at a device with a dialog still works.
  - When the sealing vault's master password changes after the baseline was checked, the
    answer depends on the backend, and the comparison is always against the key that
    checked the baseline. A KeePass database derives the key from the typed password
    and key file without opening the database, so only the password that made the
    baseline's key proves; a new one does not. A Bitwarden account derives it from the
    cached account (its KDF settings and wrapped user key). After a master password
    change elsewhere, once a sync brings the re-wrapped user key, the new password
    proves, since the user key is the same, and the old one is refused. After a user
    key rotation neither does, and the command refuses until a baseline is checked
    again at the next start.
  - It approves only a vault's source. Gates, retention, origins and every other
    loosening of a reload stay dialog-only. It refuses while a dialog can open, and with
    no terminal. Wrong guesses are limited like any secret question.
  - The approval is durable for a vault the baseline already names; for one it does not
    know, it holds for this run and `chaveiro reload` at a device with a dialog approves
    it. The audit log gets a `policy` record with `approval: master-password` and the
    vaults and full sources approved.
- What the agent writes as the baseline holds only the vaults whose source is trusted.
  The others are left out, read as added at the next start, and the reload dialog asks
  about them. This holds for every write: the first unlock with no baseline, a reload, a
  policy edit, and one over a baseline that cannot be read or whose MAC failed.
- A baseline read at start, before its MAC is checked, counts for one dialog only: the
  unlock of the default vault (or the first) from what the device holds, when the
  baseline waits for that vault's key and names it with the source it reads. That unlock
  produces the key and checks the MAC before the password goes anywhere: unlocking a
  Bitwarden account from its cache uses no network, and a KeePass unlock reads the file.
  The session the cache holds stays on the device too: while the source of a vault on a
  server is not trusted, the agent sends nothing to the server, no sync, no token refresh
  and no write, and the audit log records the first refusal of the run, as it happens, as
  a refused `sync` or `write` with the reason `unapproved-source`. A KeePass database has
  no server and no session, so its reads and writes go on. The server named in the cache index is no protection here, since
  any program running as you can edit that file. A sync held back this way runs once the
  baseline verifies or you approve the source.
  While the baseline read at start names the source and is not checked yet, a login
  dialog, and the refusal of an API key login, say exactly that rather than that no
  configuration names the vault.
  Every dialog whose secret leaves the device warns until the MAC is checked: a login
  (password or API key), whose password hash goes to the server, a KeePass database
  created or given a new key, and a write that unlocks first. So does every dialog of any
  other vault, and every dialog when the baseline names a key file's key or another
  vault's, which no unlock of the vault that seals it produces. Nothing is written or
  reloaded on an unchecked baseline's word. A reload approved while a baseline waits is
  written at once when a key is held.
- A baseline that waits for a key no vault or key file of the file gives (the vault
  moved to another server while the agent was stopped, or the key file is gone) is never
  checked, so what you approve in the dialogs lasts for the run only and the warning comes
  back at the next start. `chaveiro status` lists it as a `configuration` problem that
  says to run `chaveiro reload`, whose approval is written with the key in hand.
- With no baseline, the agent decides once for the device whether this is a first run, from
  what was there before the start opened anything. Every vault cache under the cache
  directory counts, whatever the file names now, so renaming a vault's table does not hide
  one: `vault` and each directory under `vaults`, when it holds anything but the device id
  a Bitwarden account writes as soon as it is opened. Any audit history counts too, the
  rotated files included, so pushing records out of the live file does not hide it. A path
  that cannot be checked counts as a trace. With no trace anywhere, the start is a first
  run: every source is trusted, no dialog warns, and the debug log says so. A first
  install would otherwise warn on every new user's first login and teach them to click
  through it. With any trace, the missing baseline is suspicious and every vault's dialogs
  warn as above.
- A first run needs no baseline, so faking one always takes getting rid of the baseline,
  which is already the limit below, and then every trace with it: every vault cache
  (which also ends the sessions, so the next login asks for the password again), every
  audit file, or starting the agent with `CHAVEIRO_CACHE_DIR` or `CHAVEIRO_STATE_DIR`
  pointing at empty directories, which hides the baseline and the traces at once. A faked
  first run gets that: the first login takes the password without a warning, and the
  baseline it writes approves the file.
- A `[agent].prompter` is used only once a verified baseline names it or a reload approves
  it; until then the bundled dialog asks. That goes for a baseline not checked yet, one
  that cannot be read, and no baseline on a device used before; only a first run takes the
  file's prompter as written. So the dialog whose approval trusts a source is always the
  bundled one or one you approved. A file that names another prompter counts as loosening,
  even when nothing else changed.
- At that unlock the agent checks the HMAC. If it holds and the file loosens something, the
  reload dialog opens with the proofs a reload takes: approved, the file is loaded and
  becomes the baseline; refused, the stricter set stays in force and `chaveiro status` says
  the file was not loaded. A policy edit from the window is refused meanwhile, because it
  would write and load the file as it stands. An edit of one key's entry, or its removal,
  approves that entry alone. Any other key the file loosens, such as one whose key file was
  missing when the file was compared and is back now, stays as strict as the baseline has it
  until a reload asks about it. A reload and a settings change approve the keys they compared
  and no other: a key file put back, or swapped, between the comparison and the load is held
  the same way, and without a baseline gets the default policy. A baseline written while a
  key file is missing keeps the stricter of what was approved for that key and what its entry
  says now, as long as the entry is in the file. Of a baseline that nothing has verified, the
  key's record counts only where it is stricter than the default policy. An edit never approves
  a prompter either: its dialog shows one key's change, so the prompter stays the one you last
  approved in a reload.
- If the HMAC fails, the baseline is treated as unverifiable: `chaveiro status` lists a
  `configuration` problem, the audit log gets a `policy` entry with the reason
  `baseline-mac`, and the stricter set stays until you reload what you approve.
- With no baseline (a first run, or a deleted one), the file is served as written, as before,
  and `chaveiro status` says the configuration is not verified and why. A baseline that
  cannot be read is reported the same way and is not replaced until you approve something.
- A baseline that is there while nothing could check it (the file names no vault and no key
  file with a passphrase) still holds the file to what it says, as it does before the first
  unlock: the stricter of the two is served, the prompter stays the bundled dialog, and
  `chaveiro status` lists a `configuration` problem. `chaveiro reload` loads what you
  approve. The file decides what the agent can check with, so it cannot be what makes the
  baseline go away.

What this still does not stop:

- A program running as you that deletes or garbles the baseline, and loosens the file, then
  restarts the agent, gets the file loaded: with no usable baseline there is nothing to hold
  it to. It shows in `chaveiro status` (not verified, and why), and a garbled baseline is
  also a problem there, but nothing asks. When it also removes the vault's trace (see the
  first run above), that vault's next login takes the password without the warning about
  its source, and the baseline that login writes approves the source.
- An older baseline put back replays. The HMAC covers the content and the name of the key
  and no generation, so a program that kept a copy from when your settings were looser can
  restore it together with the old file and restart the agent: the baseline verifies,
  nothing in the file loosens it, and the old configuration is loaded unasked. A counter
  that the program cannot also roll back would need storage only the owner of the key can
  write, and the vault accounts and key files the keys come from have none that works for
  all of them. `chaveiro status` says "verified against the last baseline this device
  kept", not that it is the newest.
- A start with no baseline where no key file has a passphrase and there is no vault trusts
  the keys and settings of the file as written: there is nothing to hold them to. It takes
  the file's prompter only on a first run, as above. A first run trusts the whole file.
- Until the first unlock the baseline cannot be authenticated, so it is believed only for
  what cannot harm: it can make the agent stricter, never looser. A forged baseline that
  names the attacker's prompter does not get it used. The vault sources it names are the
  exception, for the one local unlock above. A forged baseline that names the attacker's
  server and claims that server's vault key lets the cached unlock go without a warning;
  that unlock sends nothing, and checks the MAC (it fails, the audit log says so, and
  later dialogs warn). A login to that server warns, since its password hash would leave
  the device before any check. An older baseline put back with its file names only
  sources you once approved.
- The derived key sits in the agent's memory, with the keys the agent already holds there;
  hardening protects both alike.
- A vault key the agent did not serve before is not compared: its policy is bounded by
  its vault item, which the file cannot loosen. A `tighten` that a vault key's entry in the
  file drops is not in the baseline either.
- `[agent].prompt_timeout` and `[window]` are not compared. A longer timeout keeps a dialog
  open longer but approves nothing; the window's tray settings decide no request.
- A change to a key file on disk, such as a key with a passphrase replaced by one without,
  is not a change of policy and is not compared.

## WSL

A request that comes through the [WSL relay](wsl.md) has the origin `wsl`. It is weaker
than `local`, which is why no key allows it unless its `origins` say so:

- Any Windows program running as you can start programs inside WSL, and can open the
  agent's WSL pipe itself. The pipe admits your account only, like the agent's own, but
  it cannot tell the relay from another program of yours.
- The program named in the dialog for a WSL request, its parents and the distribution are
  what the listener inside WSL reports. The agent cannot check them against the kernel,
  as it does for a local process. They are shown and recorded as reported, they scope
  "allow this process", and they never allow a request by themselves: the key's gate
  still applies.
- The agent bounds what the listener reports and strips control and direction characters
  from it, so a name cannot break or disguise the dialog's lines.
- Inside WSL, the listener's socket sits in a directory only you can enter, as the Linux
  agent's does. Root in the distribution can reach it.

Hanging up still works across the relay: when the program inside WSL gives up while the
dialog is open, the relay drops its connection to the agent and the dialog closes.

## Containers

A socket that is bind-mounted into a container reaches the agent from a process the agent
cannot see in its own process list, and a rootless container runs as your user id, so the
user id of the client says nothing. On accept, the agent compares the client's user, PID and
mount namespaces (`/proc/<pid>/ns/`) with its own. A client in a different one has the origin
`container`, whatever `ssh` says about the connection it signs for:

- No key allows it unless its `origins` list `container`. `local` does not stand in for it,
  and a key that lists `container` alone answers containers only.
- A client that does not say which connection it signs for (see `unknown`) in a container
  needs both `container` and `unknown`. A request forwarded from a remote host and carried
  by a container needs the host's `forwarded:` rule and `container`, as one carried by the
  WSL relay needs `wsl`.
- A client whose namespaces cannot be compared counts as a container: it exited before they
  were read, `/proc` hides its process (`hidepid`), it is not dumpable and so its links are
  closed to the agent, or this PID namespace cannot name it at all, which is what a client in
  a parent or sibling PID namespace looks like. A process that could hide from the check
  would pass for local, so the check fails the other way. The price is that a local program
  that is not dumpable is refused by a key that allows `local` only; the audit origin says
  `container:unreadable`, and `container` in the key's `origins` lets it through.
- The dialog and the audit log say where the request came from: the container runtime and
  the first 12 characters of its id when its control group names one (`docker`, `podman`,
  `containerd` and `cri-o` scopes), and the first namespace that differs, as the kernel writes
  it (`user:[4026532456]`). The name comes from the control group the process sits in, and
  a process that may create control groups can give one any name, so treat it as a hint, as
  with [the folder](#the-folder-in-a-signature-dialog). The decision never depends on it.
- The dialog marks it like a forwarded request: a warning band, Enter denies, no folder.

What it does not cover:

- A container that shares all three namespaces with the agent: `--userns=host --pid=host`
  with the host's `/proc` and the socket mounted looks like a process on the host, and is
  one for the agent's purposes. Its other namespaces (network, IPC, UTS, cgroup) are not
  compared, since they say nothing about who can reach the socket. A container that you
  start with those options has already been given your session.
- A process that joins the agent's namespaces before it connects (`setns`), which takes
  privileges that already let it read the agent's memory.
- The agent's own namespaces are the reference: an agent started inside a container sees
  the programs of that container as local.
- The WSL relay: a program inside WSL has the origin `wsl`, and what it does inside a
  container there is not compared. Windows has no namespaces to compare.
- macOS and other Unix systems have no `/proc` to read, and requests there are classified as
  before.

## The vault

- The master password is typed in the dialog and goes to the agent only. With no dialog it
  is typed in the terminal of `chaveiro` and crosses the control channel once, as above;
  it is never an argument of a command. The agent uses it to derive keys and wipes it; the
  server gets a hash of it, as the Bitwarden protocol defines.
- The copy of the vault on the device is the server's answer as received, still encrypted
  with the account's keys. Beside it sits an index in cleartext, so a locked vault can
  list its SSH keys: the account's email and server, and the name, public key and
  fingerprint of each SSH key item. Anyone who can read your profile can read those names.
- Nothing vouches for that index while the vault is locked, so it decides nothing. Until
  the unlock a vault key is treated with the cautious default: local requests only, and
  the master password before it signs. The unlock shows the policy the item really
  carries.
- A request from another origin for a key of a locked vault, such as one forwarded from a
  remote host, gets the master password dialog only when the key's entry in the
  configuration file names that origin; otherwise it is refused without one. A remote
  host can make that dialog appear only from a place you named on this machine, and a
  Deny holds it back for a few seconds ([After you say no](#after-you-say-no)). Your
  answer unlocks the vault; the item's own policy then decides the signature. With [quick
  unlock](#quick-unlock) on, that dialog offers Windows Hello under the same rule: only
  where the master password dialog would open.
- While the vault is unlocked, the account's keys (the user key, the private key and the
  keys of its organizations) are [sealed](#the-agent-process) in one session, which the
  lock or the vault's timeout ends. A sync, a read or a write opens the one key it needs
  and wipes it after. The secret fields of items stay encrypted in memory as the server
  sent them: a field is decrypted when it is asked for.
- The account's RSA private key is checked at login and unlock by reading its encoding in
  place. A key of more than 4096 bits is refused there: Bitwarden clients make 2048-bit
  keys, and the stack a decryption uses grows with the key (66 KiB at 4096 bits, 115 KiB
  at 8192) toward the 128 KiB the agent wipes. Organization keys are opened once per
  organization at login, at unlock and at each sync (on the agent's sync thread). Each is
  decrypted with fixed-size numbers on the stack, which the thread wipes after its request
  or sync, and without the key's primes.
- A private key of the vault is decrypted from its item for each signature and wiped after
  it. It is never written to disk outside the encrypted copy.
- The access and refresh tokens are pinned out of swap and wiped when released, not
  sealed. They are already stored outside the agent (next bullet), and they let the agent
  sync, not open the vault.
- The session tokens are kept by Credential Manager on Windows, in the Keychain on
  macOS (the data protection keychain for a Developer ID build, the login keychain
  otherwise), and on Linux in the Secret Service's default collection, or in files only you can
  read when no provider can be used (next bullet). They let the agent sync; they
  do not open the vault, which takes the
  master password every time. On Windows each change is made under a per-user lock and
  read back, so two agents writing at once cannot lose a token without an error. The
  entries are named `chaveiro/<name>`; an agent started with `CHAVEIRO_STATE_DIR` or
  `CHAVEIRO_PIPE_PREFIX` set names them `chaveiro-<16 hex>/<name>`, so a sandbox neither
  reads nor deletes the real install's tokens
  ([how](configuration.md#credentials-of-a-second-instance)). With
  [several vaults](configuration.md#several-vaults), each vault's entries carry a part
  derived from its own cache directory, so one vault never reads, replaces or deletes
  another's session; the vault called `default` keeps the names a `[vault]` table used.
- On Linux the tokens, the API key and the quick unlock envelope of a KeePass database
  are items of the Secret Service's default collection (`org.freedesktop.secrets` on the
  session bus: GNOME Keyring, KWallet, KeePassXC) when a provider answers and the
  collection can be used without a prompt. Each item is labelled `chaveiro: <name>` and
  carries the attributes `application=chaveiro`, `name`, `namespace` (`chaveiro`, or
  `chaveiro-<16 hex>` for an agent with its own `CHAVEIRO_STATE_DIR`) and
  `xdg:schema=io.github.chaveiro_rs.chaveiro.Credential`, which is how Seahorse or
  KWalletManager shows them as chaveiro's. The agent chooses when it starts, and
  `chaveiro status` names the store on its `secrets` row. It keeps the files under
  `<state dir>/credentials/` (0600 in a 0700 directory, not encrypted) when there is no
  session bus, no provider, no `default` collection, or the collection is locked and only
  a prompt would unlock it.
  - The agent never shows a provider's prompt: it has no window to put it in, and a prompt
    nobody answers would hold a request. A keyring that is still locked when the agent
    starts (autologin that does not unlock it, a closed KeePassXC database) leaves the
    agent on the files until its next start, and `chaveiro status` says why. The login the
    vault stored in the keyring is out of reach meanwhile: `chaveiro vault`, the window
    and a failed `vault sync` or write then say the keyring was not in use, and to unlock
    it and restart the agent or to log in again, instead of saying the server wants a new
    login. A login made on the files in the meantime clears that.
  - Files an earlier version wrote move into the collection when each is first read, as on
    macOS: the entry is added without overwriting one that is there, read back and
    compared, and only then is the file deleted; if any step fails the file stays and the
    error names the entry. An entry found in both places is read from the collection and
    the file is deleted, so a login made on the files while the keyring was locked gives
    way to the older one in the keyring. `chaveiro vault login` makes a new one.
  - A collection that locks while the agent runs fails the calls that need it. When the
    provider is still there and would unlock it only with a prompt, the error names the
    collection. When the provider itself stopped answering (a keyring manager that quit),
    the error names the failing call and `org.freedesktop.secrets` instead:
    `(secret service Locked): expected a reply from org.freedesktop.secrets | received: ...`
    ending in `ServiceUnknown`. The agent does not switch stores mid-run.
  - The secrets cross the session bus unencrypted (the `plain` session algorithm), on a
    socket only you can open. The store protects the copy at rest, in backups and in
    dotfile syncs. It does not stop a program running as you while the collection is
    unlocked: that program can ask the service for the items as the agent does.
  - Test runs never reach the session bus. For a KeePass database the store holds nothing
    until you turn on [quick unlock with a TPM PIN](#quick-unlock-with-a-tpm-pin), and then
    its envelope and the blob the TPM sealed.
- [Single sign-on](command-line.md#logging-in-with-single-sign-on) replaces what proves to
  the server who you are. The master password still opens the vault, so the tokens alone
  decrypt nothing.
  - The browser comes back to `http://localhost:<port>`, which any program on the machine
    can also call. The agent takes only the answer that carries the `state` it made for
    this sign-in, listens on loopback alone, and closes after that one answer or five
    minutes.
  - The code in that answer is useless without the PKCE verifier, which stays in the
    agent. Vaultwarden 1.37.5 leaves the first check of the verifier to the identity
    provider, so a provider that ignores PKCE weakens this.
  - A program running as you can run the same sign-in and use the session your browser
    holds at the provider. It gets tokens, not the master password.
  - The code and the tokens reach no log and no audit record.
- A security key as the second step signs a WebAuthn challenge of the server. A browser
  vouches for the origin in what the key signs; here chaveiro does, and it names the web
  vault of the server in the configuration. It refuses a challenge whose relying party is not
  that server's host, so a server cannot get a signature that another site would take. The
  dialog names the relying party before the key is asked, and the key has to be touched.
- A [personal API key](command-line.md#logging-in-with-a-personal-api-key) is kept in the
  same place as the tokens, so the agent can open a new session when the old one ends.
  It is typed into `chaveiro` or piped to it, never a command argument, and crosses the
  control channel once, like the master password. It never reaches the configuration
  file, the agent's log, the audit log or an error message. `vault logout` deletes it with
  the tokens.
- Someone who reads the stored key can do from anywhere what the tokens already allow:
  log in as you through the API and download the vault, still encrypted. The key decrypts
  nothing: that takes the master password. It can delete items or replace them with
  garbage, since the server cannot read them either; a backup of your own is what covers
  that. Changing the master password, the email or the second step asks for the master
  password, so the key alone cannot take the account over. It skips the second step of the login, which is why the
  copy is in the credential store and not beside the vault. If you think it leaked,
  rotate it in the web vault (Account settings, Security, Keys); the old one then stops
  working everywhere. An organization's key is refused: it is not tied to a person.
- A sync is checked against the account's own keys before it replaces the copy on the
  device, and an answer for another account is refused.
- An account in the newer key format also has a signing key, sealed with its other keys,
  and two objects signed with it: the claim that its public key is its own, and its
  security state, the version that decides which item formats a client must write. Every
  login, sync and unlock of the copy on the device checks both signatures (ML-DSA-44) under
  that key, and checks that the claimed public key belongs to the account's private key.
  If either fails, the account does not open, the error names the object, and nothing is
  cached. A server, or anyone who can edit the cleartext index, cannot swap in another
  public key or a security state the account did not sign. An older state the account did
  sign is refused too: a sync or login must bring a version at least as new as the last
  one the device verified, the unlocked vault's or, when locked, the cached one. After a
  logout, or once the account key changed, the device has nothing to compare with and
  takes any state that verifies.
- A field of an item leaves the agent through `chaveiro vault get` only, one at a time, as
  `cli_gate` allows: one click by default, the master password if you ask for it. A list
  of the items carries no secret. Each read is in the audit log, without its value.
- Notes and custom fields are secrets, so a list and a plain search read none. A search
  inside them (`vault list --in-notes`, the window's **Search notes and fields too**) runs
  in the agent and answers only which items match, never the text that matched. Each value
  is decrypted alone and wiped before the next, and nothing decrypted is kept. Which items
  match still tells something about a secret, and a program that could ask freely would
  spell a note out, so each search is asked as a secret read is: one click by default, in a
  dialog that shows the words; the master password with `cli_gate = "master"`; nothing with
  `none`; and the window's button press is its click. No answer is remembered. The words
  may be in the name, user name and addresses too, in any order. Never searched: hidden
  fields, passwords and every other secret, everything an organization hides from you, and
  the notes and fields of an item with the master password re-prompt. The audit log records
  the search, not the words.
- The dialog of a `cli_gate = "confirm"` read offers to allow it again for `[agent] burst`.
  The grant is for one field of one item of one vault and for the same process family a
  key's burst covers ([what one covers](#what-a-burst-covers)).
  Run `chaveiro` from a shell and the parent is the shell, so every command of that shell
  can read that field until the time ends. It ends when the vault locks, is kept in memory
  only, is never offered or used for a re-prompt item or under `cli_gate = "master"`, and
  each read it allows is in the audit log with the approval `burst`.
- An item whose organization **hides its passwords** from you (`viewPassword: false`, the
  collection permission "View items, hidden passwords") releases neither its password, its
  hidden custom fields nor its password history, to the command line, the window or a
  terminal, whatever the gate. The window offers no Show and no Copy, and no History. This
  follows the official clients and is not encryption: the server sends the sealed values to
  every member, so someone who reads chaveiro's memory or writes their own client can still
  open them. One-time codes are still given, never their seed. Such an item cannot be edited
  or moved. It can go to the trash when the server says this member may delete it, as in the
  official clients.
- An item of an **organization** is edited, trashed or restored only when the data the server sent with
  it says so: `edit` and `viewPassword` for an edit, so a member who may not see a password
  cannot replace or erase it, `permissions.delete` for the trash and `permissions.restore` to
  bring it back. A permission that was
  not sent counts as not given. The dialog names the organization and says the change reaches
  its other members. The edit is encrypted with the item's own key, or the organization's,
  and the item stays in its collections. Moving an item out of an organization is not done
  here. The server enforces its own rules as well.
- A **new item of an organization** goes into the collections named, only when the server said
  this member may write to each (`readOnly` sent as false; a member whose passwords are
  hidden may add, as in the official clients). One it did not say counts as not writable. The
  check runs before any dialog and again when the request is built. The item is encrypted
  with its own key, wrapped by the organization's. The dialog names the organization and the
  collections and says that everybody with access to them will see the item. The audit log
  records the write without values. A request of its own, `vault-create-in-collections`, means
  an older agent refuses it rather than saving a personal item.
- An **attachment** is released behind the gate of a password, re-prompt included, asked for
  each time (no approval of it is remembered), and only
  to `vault attachment get`, which writes it to the file you name with `--output`. Its name
  comes from the server or the database and is never a path. A server's file is downloaded
  for that release, from an `https` address or one under the server's URL, without the
  session token, up to the size the server states and at most 10 MiB, and its MAC is checked
  before it is decrypted. Its key is [sealed](#the-agent-process) during the download with
  the keys of the vault, so a lock in that time leaves the file unopened. Names and sizes
  are listed like the other things that are no secret.
- An item with Bitwarden's **master password re-prompt** asks for the master password itself,
  whatever `cli_gate` says:
  - every read of a secret field, one-time codes included, from the command line, the
    window and a terminal. The window's click does not count. Quick unlock (Windows Hello,
    Touch ID) does not stand in for it, as the official clients do not let it. Fields that
    are no secret (user name, URIs, public key, fingerprint) stay as they are, and a read
    that may not open a dialog is refused;
  - every change of the item (edit, trash, restore), as the official clients ask before an
    edit. A move refuses such an item;
  - for an SSH key item, every signature. The key behaves as if its policy said
    `chaveiro.gate = master` with no burst, so no earlier approval covers the next
    signature. This is stricter than the official clients, which apply the flag to what
    they show and copy.

  The list marks such an item, and `vault-items` says so in `reprompt`; an older agent
  leaves the field out. The flag is read from the account's copy and is not authenticated:
  whoever can edit that copy, or the server, can turn it off. KeePass databases have no
  such flag.
- A list of the items says, for each, whether it is a favorite, its folder, and which of
  its fields hold a value: that a login has a TOTP seed, that a card has its code, the
  names of its custom fields. That is metadata, the same any Bitwarden client lists, and
  it takes an unlocked vault, or the master password, to get. It does say which accounts
  have a second factor.
- No command reads the private key of an SSH key item: that would go around the gate of
  the key. It leaves the agent only in a [`vault export`](command-line.md#exporting-items),
  which asks for the master password and writes the key into the file, encrypted under
  the file's password, or in plain text with `--unencrypted`. An export of an account
  holds each item's password history too: the replaced passwords are as readable in the
  file as the current ones.
- `chaveiro vault add`, `edit`, `rm` and `restore` create, edit, trash and restore
  personal logins, secure notes, cards and identities through the agent. Each write
  needs an unlocked vault and asks first, naming the item and the action ("Save the
  changes to login “GitHub”?", "Save the new card “Visa”?", "Move “GitHub” to the
  trash?" or "Restore “GitHub” from the trash?"; on a KeePass database whose recycle bin
  is off, a remove asks "Delete “GitHub” for good?", with a warning that it cannot be
  restored, and opens with the keyboard on Deny, as a request marked for caution does).
  A save lists what it writes: the new
  name, a login's user name and each URI added or removed, a card's brand, the last four
  digits of its number and its expiry, an identity's name and email. Every other secret
  (password, TOTP, notes, hidden fields, the security code, the social security,
  passport and licence numbers, and a card number too short to show four digits of
  without showing most of it) is named only. It asks at least as strictly as `vault
  get`: one click with `cli_gate` at `confirm` and also at `none`, since a value
  released without a question is no permission to replace it, and the master password
  with `master` or in a terminal. The window gets no exemption. A locked vault, an
  unknown or ambiguous item, an item of another kind than the write is for (or, for the
  trash and the restore, an SSH key item is also taken), an item outside the trash for a
  restore, an item the agent would not write (an organization's beyond the rule above, one stored as a sealed
  blob, any item of an account at security version 2 or more), content that does not
  read back as stored, or an edit that changes nothing is refused before any dialog. An edit keeps
  what it does not change as it was stored, the kind of a custom field included; a field
  the edit gives another kind is named in the dialog with its new kind, and a hidden one
  turning shown is marked with caution, on every kind of item alike. A new order of the
  custom fields is named too. Every
  write that gets that far is in the audit log as `write`,
  allowed, denied or failed, with the item's name, its id, and `create` (with the kind
  for a note, card or identity), `trash`, `delete` (a remove that deletes for good),
  `restore` or `edit` and the names of the fields
  it changed; never a value. The password and other
  secrets of the item cross the control channel as described
  [above](#the-control-channel). The command line takes a password from a prompt
  without echo, from standard input, or from the generator, never from an argument.
- `chaveiro vault import` creates every item of a file in one write. The agent reads the
  file, not the client, so no value of it crosses the control channel, and it wipes its
  copies. The report and the dialog hold names and counts, never a value, and so does the
  audit log, which records one `write` of the file's path with the purpose `import`. One
  dialog approves the lot: the file, the count of each kind, the new folders, what is left
  as already there and what is not carried, and the vault. It asks as the vault's
  `cli_gate` wants a write asked. An import that holds an SSH key asks for the master
  password whatever the gate says, since every program the agent serves can then ask for
  signatures with that key. A file is data from elsewhere: its size and its item and
  folder counts are bounded, `chaveiro.*` settings that would give an
  imported SSH key a looser policy than the default are dropped and reported, while
  stricter ones are kept, and an error about a file never quotes its content. While the
  dialog is open the agent holds the text of the file, decrypted if it was protected, only
  [sealed](#the-agent-process), in a session that ends when the vault locks. After you
  approve, it works the import out again and refuses it if the vault changed or locked
  meanwhile, even if it is unlocked again by then.
- `chaveiro vault export` writes the items of a vault to a new file. It is the one request
  that takes every secret out of the vault, so it asks for the master password whatever
  `cli_gate` says, and never offers to remember the answer. The dialog names the file, the
  count of each kind, what stays out, and whether the file is encrypted; an unencrypted
  one is marked with caution and starts on Deny. The password of a protected file or of
  the new database is typed in the dialog, not given to the client. The agent reads and
  writes: no value crosses the control channel, and its copies are wiped. It reads every
  item before it asks, since what stays out (an item it cannot read, a field reference in a
  password) shows only then, and wipes them before the dialog opens, keeping the counts, the
  names and an HMAC of the contents under a random key of that request. After the dialogs it
  reads the items again, and writes nothing if the HMAC differs or if the vault locked
  meanwhile, even if it is unlocked again by then. The file is made
  readable to your user alone (mode 0600, and on Windows an access list of its own rather
  than the folder's) from the moment it exists, and it never replaces a file. Encrypted
  is the default; `--unencrypted` is the only way to a file in plain text. Organization
  items are left out, as the official clients leave them out of a personal export, which
  includes the passwords a collection marks as hidden. Items with the master password
  re-prompt are included, since the export asked for that password. The audit log records
  one `write` of the file's path with the purpose `export`, and never a value. What
  protects the file afterwards is its password, and your user account: any program running
  as you can read it.
- `chaveiro vault folder` changes the folders of a vault, asked and audited as any write.
  In a Bitwarden account `remove` deletes the folder and no item: the server takes its
  items out of it. That cannot be undone, so the dialog says so, is marked with caution and
  starts on Deny. Folder names are encrypted under the account's key before they are sent.
- `chaveiro vault move` moves an item to another vault as a new item there. The agent does
  all of it: no client holds the item's secrets on the way, and its own copies are wiped
  once written. It writes the target first and reads the new item back; only when it reads
  back as written does it trash the original, or delete it for good on a KeePass database
  without a recycle bin, which the dialog says. The read-back goes through the same reader
  as the first read, so before the dialog the agent also checks the item as read against
  what its listing says it holds (TOTP, password, notes, user name, URIs, custom fields)
  and refuses the move on any difference: a part the reader skips would be lost and the
  read-back would not see it. A KeePass entry is checked string by string and setting by
  setting against what the reader takes for its type. A part outside that list refuses the
  move, so a layout the agent does not know is refused, not lost. A Bitwarden item is
  checked key by key against what the agent models. A target write that fails or does not
  read back leaves the original as it was, and one that got no answer says the target may
  hold a copy. Just before the trash the source vault syncs and the original is read
  again, its Bitwarden revision date included. It is kept when it changed. The vault's
  write turn is held from that check to the end of the trash, so no write of the agent
  comes between them. Bitwarden's delete takes no revision to check against, so a change
  saved on another device between that check and the delete is lost with the original. The
  delete is a soft delete, which the trash can still undo. A changed original, or a trash
  that fails, leaves the item in both vaults, and the answer names both vaults and both
  ids. The original is never removed before the target holds the item. One dialog asks for
  both writes, as strictly as the stricter vault's `cli_gate` (the master password, when
  asked for, is that vault's), and marks a target whose `cli_gate` asks less than the
  source's, with a warning, starting on Deny. It names both vaults, the item and its
  fields as a save does, and what stays with the original (earlier versions, tags, an SSH
  key item's folder). The agent works the move out again after you approve and refuses it
  if the item or either vault changed meanwhile. Refused before the dialog: a vault that
  is locked or not written, the same vault twice, an item the source would not write, what
  a move does not carry (attachments, passkeys, the re-prompt, linked fields, parts the
  edit reader skips), what the target cannot store, a folder the target lacks, and an SSH
  key item a `[keys.<name>]` entry names, since the entry would then name an item that is
  gone and its policy would no longer apply. The audit log records a `write` of the
  original, with its id, whose purpose reads `move to "<vault>": started` before the
  target write and `move to "<vault>" as <new id>` with the names of the parts moved at
  the end; never a value. Each record goes in the log of both vaults.
- `chaveiro vault move --into <item>` merges the item into an item of the other vault
  instead of making a new one, for two items of one kind that merge: logins, secure notes,
  cards, identities and SSH key items (anything else is refused as `not-mergeable`). The agent does the merge, not a client: it reads both items,
  works out the merged one, and writes it to the target as an edit, so the same dialog,
  `cli_gate` rule and write turn apply. The dialog names the item it merges into and what
  changes in it, secrets by name only. What the user approved is what is written. After the
  dialog, with the target vault's write turn held and both vaults synced, the agent reads
  both items again, works the merge out again from the same picks, and refuses with
  `conflict` if either item or the merge differs from what was approved, a Bitwarden
  revision date included, as `write_if_unchanged` does for an edit. A vault closed during
  those syncs is not a change: the reason is then `vault-locked`, `logged-out` or
  `login-required`, and the error names the vault to open. While it runs, any
  other move of or into either item is refused (`move-in-progress`), so two merges into
  each other's item cannot trash both originals. The picks come
  from the request and are validated before the dialog: a conflict without a pick, a pick
  for a field in no conflict or in no item, and one field picked twice are refused as
  `invalid-pick`, and the message names fields and never values. No field value of the
  original is dropped without a trace, since it is trashed (or deleted for good, from a
  KeePass database without a bin) once the merged item reads back; its name, folder and
  favorite mark are the target's. For a conflict, the value that loses
  goes where the pick says. With `source` the target's old password goes to its
  history (a KeePass history entry, a Bitwarden password-history item); its other old
  values are overwritten, as an edit does, and a KeePass entry's history keeps them. With
  `target` the moved item's password goes to that history, or, where a KeePass database's
  history limits would drop it or the entry as it was, in a hidden field as the other
  secrets do; its TOTP secret, hidden
  fields, card number, card security code and social security, passport and licence
  numbers are kept in the target as hidden fields named `<field> (from <vault>)`, and, when
  a card's number or code is kept so, its expiry and cardholder beside them as shown
  fields, so that the number stays usable. Its user name, notes, text fields, checkboxes
  and the other fields of a card or an identity are left out: the dialog lists each by
  name as not moved and the audit record writes `<name> left out`, never a value. No
  secret is ever left out or dropped by a pick of `target`. A pick of `source` on a card
  number, an identity's number, a TOTP secret or a hidden field overwrites the target's
  value. A KeePass entry's history keeps the old one, within the database's history
  limits; where nothing does (a Bitwarden item, a KeePass database that keeps no history
  items, or an entry larger on its own than the `HistoryMaxSize`) the dialog names each
  such field, and for KeePass the password too, as "Replaced", with the old value not
  kept anywhere, and the audit record
  writes `<name> replaced, old value not kept`, so that the user approves the loss by name
  and never sees a value. With `both`
  every value of the moved item stays, the secrets in hidden fields. Two SSH key items
  merge only when both hold the same private key, which the agent checks by comparing the
  public keys it derives from both, reading each key as a move does and never putting
  one into a message, a dialog or the audit log. Two different keys are refused as
  `not-mergeable` before the dialog, since the merged item keeps one key and the other
  would be lost. The target keeps its key, its policy and its name; only notes and
  custom fields merge. The `chaveiro.*` policy fields must be equal on both items,
  or the merge is refused naming the field, so a merge never loosens or tightens a key.
  A target in a Bitwarden account is refused, since such an account does not edit SSH
  key items. A `[keys.<name>]` entry that names the moved item stops the merge as
  `named-by-entry`, as for a move; one that names the target is unaffected. The key is
  compared once more just before the original is trashed, so a key replaced after the
  dialog keeps the original. The name a set-aside
  value takes must be free in both items, which is checked before anything is written, and
  a field put into the target never replaces one of them, so a field left by an earlier
  merge makes the merge `not-mergeable` rather than erasing the value.
  The original is trashed only after the merged item reads back as written, from a fresh
  read of the target, and after the source is read again for a change. A failure after the
  target write leaves the item in both vaults, and the answer says so and names the target
  item. The audit log records the same `write` records as a move, with the purpose
  `move to "<vault>" into <target id>` and the names of what changed (`password history`
  among them), never a value. The preview that a client may ask for first
  (`vault-merge-preview`) never carries a value: it says, for each field, whether each
  item holds it and whether the two hold the same. That is an equality oracle: it asks no
  dialog, like the listing of items, so a process that can talk to the agent can learn
  whether the passwords of two items of unlocked vaults are equal, without learning
  either. It needs both vaults unlocked, names the items as a read does, and writes
  nothing. A client
  has to check that the agent lists `vault-merge-preview` before it sends `into` or picks,
  since an agent without it would move the item as a new one.
- `chaveiro ssh new` and `ssh import` save a new SSH key item, with the same approval as a
  login write. The dialog shows the key type, the fingerprint and every setting of the
  policy the key will be served with, defaults included, in words. A setting looser than
  a vault key's default (judged as a policy edit from that default would be) is marked,
  and the dialog then starts on Deny, as for a loosening policy edit; a terminal prints
  the same policy on one line before it asks for the master password. A
  new key is generated in the agent, from the operating system's random source, and only
  after you approve, so a denied or timed-out dialog makes no key. It never crosses the
  control channel; the answer carries the public key and fingerprint only. An imported key
  is read and, when it has a passphrase, decrypted by `chaveiro` itself: the passphrase is
  typed there without echo and goes nowhere else. The decrypted key then crosses the
  control channel once, like a password, and is wiped from both processes' memory when
  they are done with it. The agent derives the public key and fingerprint from it and
  never takes them from the request or a `.pub` file. A locked vault, a key type the agent
  does not generate (RSA and ECDSA are imported, not generated) and a policy that would
  not read back as given are refused before the dialog. So are a key the vault or the
  agent already holds, compared by public key, and a name another SSH key item has or an
  `item = "<name>"` entry of the configuration names: an item that took such a name would
  leave the entry naming two items. Both are checked again after you approve, against
  what a sync or reload brought meanwhile. The answer says whether the agent serves the
  key, and why not when it does not. The audit log records `create ssh-key` with the
  fingerprint, never key material.
- The window's **New key** sends the same request, with the same dialog. To import, the
  window reads the key file on a worker thread, with the agent's own checks (a regular
  file, at most 64 KiB, on Unix readable by its owner only), and does not decrypt it: it
  sends the file as read and the passphrase typed into its password field to the agent,
  over the control channel, in one request that both processes wipe once done. That is no
  more exposure than sending the decrypted key, which `chaveiro ssh import` does: whoever
  could read the line would get the key either way. The window does it to stay free of
  the key parsers and ciphers the agent already holds; the command line keeps decrypting
  locally and never sends a passphrase. The agent decrypts the file before its dialog, so
  the dialog shows the key's real fingerprint, and a wrong or missing passphrase opens no
  dialog: it answers `wrong-passphrase`, and the window asks again. The passphrase is
  wiped from the window's memory and emptied from its field once sent, and when the form
  closes. The text the window's toolkit holds for a password field is its own copy, which
  the window cannot wipe; emptying the field drops it.
- A configuration entry whose `item = "<name>"` matches several items, however that came
  about, names none of them, and its restrictions apply to each of them: the key it meant
  is never served more loosely than the entry says. When two entries name the same item,
  one by name and one by `item_id`, say, the agent reports the second one and serves the
  key under the first one's name with the restrictions of both.
- When several items of one vault hold the same key, the agent serves it once, from the
  first item by name, and reports the others. The key gets the stricter of every setting
  the items carry, and the restrictions of every entry that names one of them. A policy
  edit that one of these would hold back is refused before any dialog. None of it
  reaches across vaults: a key that two vaults hold is served from one of them
  ([Vault keys](configuration.md#vault-keys)) under that vault's item and entries alone.
  What the other vault's item or a second entry asks for does not apply, so give both the
  same settings or keep the key in one vault. The same goes for a key that a file entry
  serves and a vault holds too: the file's entry decides.
- The vault stores the private key of an SSH key item as an unencrypted OpenSSH key,
  encrypted under the item's key like every other field, which is what the official
  clients write and read; a passphrase of its own would make it unusable to them. The
  vault's encryption and the master password protect it instead of a passphrase.
- The vault library writes as follows. A new item gets its own random key, sealed with your
  account key, and every field (name, notes, username, password, TOTP secret, URIs and
  their checksums, custom fields) is encrypted under that item key before it leaves the
  process, as the official clients do. An edit keeps the item's key and carries over what
  chaveiro does not show, such as passkeys. Like the official clients, an edit that
  changes or removes the password or a hidden field puts the old value, encrypted under
  the item key, in the item's password history, which keeps the five newest. An entry of
  that history is released only by `vault history show` and the window's **Copy
  password**, gated and recorded as the item's password is; listing it decrypts nothing
  and gives dates only. Each write
  names your user id (`encryptedFor`), so the server can refuse one encrypted for someone
  else, and an edit names the revision it started from: if the item changed on the
  server since (by more than the servers' one second of slack), the edit is refused and
  nothing is overwritten. Each write starts from the item as the server sent it, so a key
  chaveiro does not know survives. Delete moves the item to the trash
  (`PUT /api/ciphers/{id}/delete`), and restore brings it back
  (`PUT /api/ciphers/{id}/restore`). `chaveiro vault trash delete <item>` and `vault trash
  empty` delete trashed personal items for good (`DELETE /api/ciphers`, 500 at a time).
  Nothing brings them back, so the dialog says so and starts on Deny, and the master
  password is asked for an item with the re-prompt on. The vault is synced after the
  approval, and nothing is sent for an item that is no longer in the trash then: one
  another client restored while the dialog was open stays. A restore that lands between
  that sync and the delete is not seen, as the server takes no revision for a delete. An
  organization's items are never deleted from here. It refuses
  to edit anything but personal logins, secure notes, cards and identities, and to
  create, trash or restore anything but those and personal SSH key items. A trashed SSH
  key stops being served at once: when the sync after the trash fails, the agent keeps
  the item out of its key list anyway, until a sync, or a login begun since, goes
  through and says what the server holds. A restored one is served again after the restore's sync, under the
  policy it carries, so its restore asks as a new key's save does: "Restore the SSH key
  “deploy” from the trash and serve it again?", with the key type, the fingerprint and
  every setting of the policy it will be served with (an entry of the configuration that
  names it tightens it first). Settings looser than a vault key's default are marked and
  the dialog starts on Deny; a terminal prints the key and the policy on their own lines.
  A restore that would bring back an SSH key item named as a live one, or a key another
  item or a key file already holds, is refused before the dialog and again after the
  approval. It
  refuses accounts at security version 2 or later, whose clients expect items in a format chaveiro does not write yet. After a write the vault syncs, and the copy on the device
  is replaced only if the vault was not locked or logged out in the meantime.

### A KeePass database

When the vault is a KeePass database file, the above holds with these differences:

- A write to the file is an ordinary write request: it asks its dialog first, like one to
  an account, and the daemon refuses what the file cannot hold before the dialog (see
  [save safety](#saving-a-keepass-database) below).
- The file is parsed by chaveiro's own reader, which does no I/O, bounds every length it
  reads (128 MiB for the file), and is tested against mutated files and fuzzed
  (`crates/chaveiro-kdbx/fuzz`). In a KDBX 4 file nothing past the header is parsed
  before the header's HMAC verifies, which needs the right key.
- The key derivation settings come from the header, which the attacker who can write the
  file controls. They are checked before any derivation: settings beyond the maximum are
  refused, so a planted file cannot make the agent allocate gigabytes; settings below
  the minimum are refused unless `accept_weak_kdf` says otherwise; weaker settings than
  the last unlock saw are reported.
- Clients draw new seeds at every save, so the key a derivation gives opens one save only.
  To follow the file while it is unlocked the agent keeps the 32-byte digest of the
  password and key file, and derives again at each reload. A reload that fails leaves what
  was read in place and says why.
- That digest and the key the derivation gave for the file as read are
  [sealed](#the-agent-process) in a session of that read, which a lock, the vault's
  timeout or the next read of the file ends. A reload, a password check, a write, a change
  of master key and the key that authenticates the [baseline](#restarting) each open the
  digest, and wipe it after. The agent keeps no decrypted copy of the document for
  writing: it keeps the file's bytes as it read them, still encrypted, and a write or a
  change of master key opens the derived key, decrypts them into an editor while other
  requests go on, and drops the editor once the file is saved. The inner stream key, which
  hides protected values inside the file, is used while the file is parsed and not kept.
- The entries are sealed in the same session. What the list shows stays in plain memory:
  the title, user name and addresses of an entry, a card's cardholder, brand and expiry,
  an identity's names, address and contact details, the names of custom fields, the
  folder, and an SSH key's public key, certificate and policy. The list itself, with a
  card's last four digits, is worked out at the read. Every other value is sealed: the
  password, the notes, custom fields (shown or hidden), the strings of a TOTP seed, a
  card's number and code, an identity's numbers, and every attachment, SSH keys included.
  The earlier versions of an entry, its history, are not held at all: `vault history` and
  the window's History panel open the file for the one request, compare each version's
  strings with the entry's inside the editor, and answer with when each was saved and the
  names of the fields that differ, never a value. A restore or a removal of history goes
  through the write dialog, which names the fields and starts a removal on the answer that
  keeps them. A `vault get` opens
  the one value it asks for, a TOTP code the strings of its seed, a signature the key's
  attachment and the password that may be its passphrase, and an edit every string of the
  entry it changes. Each copy is wiped once the request is answered, except the value of a
  custom field shown as text that an edit opens: the item an edit starts from holds it as
  plain text, so it stays in freed memory until that memory is used again. A save builds
  the file's payload, attachments included, in a buffer sized up front that is wiped when
  dropped, and gzips it with a compressor that is wiped too, as its window and buffers
  hold a copy of what it read. The gzip member is a reversible encoding of the payload, so
  it is built in one wiped buffer that moves into a bigger one rather than growing in
  place, and a test looks for a slice of that stream in freed memory. The document a
  save writes holds every value the file does not protect, and in a KDBX 3.1 file the
  attachments as base64, so it grows the same way and the base64 goes straight into it,
  with no text of its own.
- When the system sealer stops working while the database is unlocked, nothing sealed
  opens any more. The agent logs why and locks the vault, which a new unlock seals again.
- A locked database lists its SSH keys from a record in the cache directory
  (`vault/keepass.json`): the name, entry id and public key of each, and the settings of
  the last key derivation. Nothing vouches for it, so it decides nothing, as with the
  index of an account. It holds no secret.
- The passphrase of an SSH key is the entry's password. Both are opened for each
  signature, and the decrypted key is wiped after it, as a vault key of an account is.
- [Quick unlock](#quick-unlock) seals that digest instead of an account's key, bound to
  the paths of the database and its key file. An envelope that no longer opens the
  database, because its password changed, is deleted with its Windows Hello key.

Not supported: challenge-response keys.

#### Saving a KeePass database

A save is the one place the agent writes a file it does not own, and the file holds more
than the agent understands. The rules, in the order a save follows them:

1. **Nothing is lost that the agent does not use.** The file is edited as a document: the
   entry changes field by field, and every other element and attribute (unknown XML,
   custom data, binaries, history, icons, deleted objects, the metadata of other clients)
   is written back as it was read. The key derivation (Argon2d, Argon2id or AES-KDF, at
   the file's cost), the cipher (AES-256, ChaCha20 or Twofish) and the inner stream cipher
   stay the file's own (only a settings change, below, alters them), and so does the format: a KDBX 3.1 file is saved as KDBX 3.1, with
   its attachments in the XML metadata, and a change only KDBX 4 can hold is refused rather
   than turning the file into KDBX 4. Attachments a client stored inside an entry move to
   the file's attachment pool, where every client reads them. A file you made read-only is
   refused for writing: a rename would replace it all the same, so the agent checks the file's
   permission (the read-only attribute on Windows) before it derives anything, and reports
   no writes while it is set.
2. **Fresh randomness.** Every save draws a new master seed, encryption IV, KDF seed and
   inner stream key from the system's random source (and new stream start bytes for KDBX
   3.1), and writes the header hash, header HMAC and per-block HMACs of KDBX 4, or the
   header hash and hashed blocks of KDBX 3.1, that go with them. A random source that fails
   stops the save.
3. **A copy first.** The new file is written beside the database (same directory, so the
   final rename stays on one volume), flushed to disk, and opened again with the
   reader. It must open with the key in use, hold the entries it should, and match what
   was meant to be written. Only then does it replace the database, by a rename that
   keeps the file's permissions and, on Windows, its access list. A database that is a
   symbolic link is written at its target. Any failure leaves the database as it was and
   says why; a leftover copy is removed. On Windows the replacement can stop half way when
   another program holds the file (a virus scanner or a sync client): the old file is moved
   aside under a backup name while the new one takes its place. The agent then moves the
   new file in, or puts the old one back; if neither works it deletes nothing, and the
   error names both files so you can copy the right one to the database's path.
   Before that rename, the first save of an unlock, one a day after it and every change of the
   master key copy the old file to the state directory
   ([`backups`](configuration.md#a-keepass-database)). A copy is the encrypted file, byte for
   byte, so it opens with the master key of its time: after you change a master password
   because somebody learned it, delete the copies in `keepass-backups`, or whoever reads
   them opens the old contents with the old password. Entries you deleted are in older copies
   too, until those are dropped.
4. **No blind overwrite.** The agent keeps what it read of the file: its size, its
   modification time and a SHA-256 of its bytes. Before saving it reads the file again.
   - If the bytes are the same, the change goes on top of what the agent holds.
   - If they are not (KeePassXC, KeePass or a sync tool saved meanwhile), the agent
     opens the new file with the same key and applies the change **to it**, so what the
     other program did is kept. It stops, writes nothing and names the fields when the
     other program changed what this change also touches: a string, an attachment or the
     tags of the entry, or when it deleted, edited, moved to the recycle bin or restored
     the entry itself. Groups follow the same rule: a move to another folder stops when
     the other program deleted, binned or moved the entry, or deleted or binned the group
     it goes to, and a group the folder path needs stops when the other program deleted
     or binned its parent. A group of the same name the other program made is used rather
     than made twice. A [folder command](command-line.md#folders-of-a-keepass-database)
     follows the same rule: a rename stops when the other program gave the group another
     name, a move or a removal when it moved, binned or deleted the group (or deleted or
     binned the group a move goes into), a restore when it already restored it, and a
     removal for good when what the group holds changed since the dialog showed it. A
     removal of an entry or a group also stops when the other program turned the recycle bin
     on or off, so a move to the bin you approved never becomes a deletion for good. A file
     saved under another password is never written over.
   - Just before the rename it compares the file's stamp once more, and refuses if it
     moved.
   After the rename it reads the file back: if it is not the bytes it wrote, it says so.
5. **What stays open.** There is no lock to take, because the KeePass clients take none:
   a program that saves between that last comparison and the rename, a window of a
   rename's length, is overwritten.

The edited entry is added to its history first, within the database's `HistoryMaxItems`
and `HistoryMaxSize`, and its modification time is set. An SSH key created here is an
unencrypted OpenSSH attachment in the encrypted database, as for an account. The key
file, the password and [quick unlock](#quick-unlock) work after a save as before it:
the key they derive is the composite key, not the file's seeds.

A change of the database's settings
([`vault keepass settings`](command-line.md#settings-of-a-keepass-database)) is a save that
may rewrite the header: it is the one command that changes the key derivation, the cipher
and the compression, which every other save leaves as the file has them. The key derivation
is written with a new seed and the same composite key, so the password keeps opening it,
and the copy is opened again with that key before it takes the database's place.
- **Loosening takes the master password.** A change that lowers the Argon2 memory, passes
  or lanes, lowers the AES-KDF rounds, moves Argon2id to Argon2d or to AES-KDF, or moves from
  AES-KDF to Argon2 under KeePassXC's defaults in any value, makes a
  stolen copy of the file cheaper to attack. The agent's dialog says so and asks for the
  master password, whatever the vault's CLI gate says, and the agent derives the key again
  from it and compares in constant time before it writes; the password is not kept. A
  program that reaches the agent and can click Approve therefore cannot weaken the file.
  A change that only raises the cost, and any other setting, takes a click. A request that
  mixes both is a loosening.
- **Limits.** The values are bounded by what the agent opens a file with (Argon2 memory 1
  to 1024 MiB, 1 to 1024 passes, 1 to 64 lanes, memory times passes at most 32768 MiB;
  AES-KDF 60000 to 1000000000 rounds; 100000 versions and 1 GiB of history), so a request
  cannot name a cost that makes the file refuse to open or the agent spend minutes or
  gigabytes deriving it. A file already weaker than the limits keeps its own values until
  a request changes them.
- **What is shown is what is written.** The write runs only if the file still holds the
  settings the dialog listed, before and after the dialog, and refuses with the reason
  `conflict` otherwise. A program that saved meanwhile and changed a setting this change
  also sets stops it, writing nothing; what it changed elsewhere is kept.
- **The recycle bin's folder is a click.** Pointing `RecycleBinUUID` at another folder
  makes no password cheaper to guess and moves and deletes nothing, so it takes the click
  every other setting takes. It is checked before any dialog: the folder exists, is not
  the root, and is not inside the current bin, which would leave the old bin holding the
  new one. What the old bin holds stays where it is, as KeePassXC leaves it; the dialog
  says so. Meanwhile the write also refuses (`conflict`) when the folder was renamed,
  moved, deleted or put in the bin after the dialog was shown, and the editor refuses it
  against a file another program saved: a bin that program set to another folder, or a
  folder it deleted, is a conflict, and the same folder adds nothing.

A change of master key ([`vault keepass change-key`](command-line.md#a-new-database-or-a-new-master-key))
is a save with three differences. The current password has to make the key the vault is
unlocked with, so a program that reaches the agent cannot change the key without it. It is
held [sealed](#the-agent-process) while the dialog for the new one is open, and a lock of
the vault in that time ends the change with nothing written. A
file another program saved since the unlock is re-keyed as it is, opened with the old key,
rather than merged into. And the copy is opened again with the new key before it takes
the database's place. Quick unlock is turned off and its Windows Hello key deleted, since
the envelope holds the old key. A new database
([`vault keepass create`](command-line.md#a-new-database-or-a-new-master-key)) goes through the
same copy and check, never replaces a file that is there, and gets the key derivation
KeePassXC gives a new database; a key file made for it is 32 bytes from the system's
random source.

## Quick unlock

On Windows, quick unlock opens the vault with Windows Hello (face, fingerprint or the
Windows PIN) instead of the master password, for a while. On a Mac it does with Touch ID
(see [Quick unlock with Touch ID](#quick-unlock-with-touch-id)), and on Linux with [a PIN
that the TPM checks](#quick-unlock-with-a-tpm-pin). It is off until you turn it on
with [`chaveiro vault quick-unlock enable`](command-line.md#quick-unlock) or the window's
toggle. Elsewhere it reports "not supported on this system yet" and changes nothing. What
follows describes Windows Hello; the limits (`quick_unlock_max_age`,
`quick_unlock_after_restart`), the envelope and the refusals are the same on a Mac and on
Linux.

How it works:

- Turning it on takes an unlocked vault and the master password, typed in the agent's own
  dialog, which first says what you give up (below). Windows Hello then makes a key pair
  for your Windows account, named `chaveiro-quick-unlock-<id>`, where the id is a hash of
  the account and server (`chaveiro-<16 hex>-quick-unlock-<id>` in an agent started with
  `CHAVEIRO_STATE_DIR` or `CHAVEIRO_PIPE_PREFIX`, so a sandbox has a key of its own), or
  reuses the one already there. The dialog has Windows Hello
  sign a random 32-byte challenge twice and keeps the signature only if both match, so
  turning it on can show up to three Windows Hello prompts: the RSA signature Windows Hello makes
  is deterministic, so the same challenge always gives the same 256 bytes. The vault's
  keys are sealed under a key derived from that signature (HKDF-SHA256, salted with the
  challenge) and stored, with the challenge, in the credential store as `quick-unlock`,
  beside a record of when the master password was last typed (`quick-unlock-proof`).
  The password typed here is checked against the vault without unlocking it: if the vault
  is locked while this dialog is open, turning quick unlock on stops and the vault stays
  locked. If it does not finish while quick unlock was off, the agent deletes the Windows
  Hello key the dialog may have made.
- An unlock then opens the dialog on "Waiting for Windows Hello…" and starts Windows Hello
  at once, over the dialog, when the dialog opened in front and has the keyboard. When it
  opened behind another window, it starts on the password field with a **Use Windows
  Hello** button instead, so a face in front of the camera does not unlock the vault
  before you chose to. A signature that opens the envelope unlocks the vault; the
  audit log records `unlock` with the approval `quick-unlock`. From the moment the
  envelope opens, and while turning quick unlock on, the user key (on a Mac, from before the
  Touch ID sheet opens) and the secret derived from the signature are
  [sealed](#the-agent-process) in a session of their own, opened for the step that needs
  them, and wiped when the unlock or the enrolment is done. Cancelling the Windows Hello
  prompt goes to the password field. If Windows Hello fails, is cancelled or is not set up,
  the dialog falls back to the password field with one line saying why; that attempt does
  not count as a wrong password.
- While the Windows Hello prompt is up, the dialog does not close on Cancel, Esc, its close
  button or its timeout. Windows does not reliably take its prompt away when chaveiro
  cancels it, and a prompt left behind by a closed dialog teaches you to approve Windows
  Hello prompts that no dialog asked for, which is what the warning below tells you not to
  do. A refusal during that wait is kept and wins: the dialog refuses once the prompt is
  gone, even if Windows Hello was approved, so approving a prompt after refusing unlocks
  nothing. If no Windows Hello prompt has been on screen for 3 s, the refusal goes through
  without waiting for Windows Hello to return. The dialog only reads which windows are on
  screen; it sends the prompt nothing.
- The agent can still end the dialog: it ends the dialog's process when the program that
  asked gives up or disconnects, or when a newer request replaces it, and nothing asks
  Windows to take the prompt away. `prompt_timeout` plus two minutes after it opened (110 s
  in all for an SSH login, which `sshd` waits 120 s for), the dialog closes itself and asks
  Windows to, which Windows may ignore. Either way the Windows Hello prompt may stay on
  screen. Approving it does nothing, since no dialog is waiting for it: cancel it.
- The dialog of a vault SSH key whose vault is locked, opened by `ssh` or `git`, offers
  Windows Hello too, by the same rules, and only where it would ask for the master password
  at all: a request forwarded from a host the key's entry does not name gets no dialog. A
  request whose origin is `unknown` (no session bind) gets the password field alone, even
  from a key that allows `unknown`: the dialog cannot show where it came from.
- That dialog never starts Windows Hello by itself, in front or not: it opens on the
  password field with the **Use Windows Hello** button, held like **Sign**. The press is
  your approval of the signature, so a key with `gate = "confirm"` asks for nothing more,
  as when you type the password and press **Sign**. The burst button, which reads "Windows
  Hello · allow …" while the password field is empty, starts Windows Hello the same way and
  grants the burst with it. While Windows Hello is up, a signature's dialog can wait up to
  `prompt_timeout` plus two minutes, and the program that asked waits with it; a login's
  stays within 110 s.
- Windows Hello only unlocks the vault; the item's own policy then decides, as after the
  password. A key with `gate = "master"` still takes the master password typed. When its
  entry in the configuration file sets that gate, the locked vault knows it and the dialog
  offers the password field alone. When only the item sets it, the dialog stays open after
  Windows Hello, says "The vault is unlocked. This key also asks for the master
  password.", and signs once it is typed. If a sync tightens the gate between Windows Hello,
  or a click on a key at hand, and the signature, the signature is refused with the reason `gate-tightened`.
- The audit log records the `unlock` with the approval `quick-unlock`, the origin and the
  program that asked, then the `sign` with the approval `quick-unlock`, or
  `master-password` when the password was typed. A request that waits behind another
  unlock's Windows Hello prompt gets the password field alone, rather than wait for it.
- A lock while Windows Hello is open, from the window, `chaveiro vault lock` or the
  inactivity timer, throws its answer away: the vault stays locked, the audit log records
  the unlock as failed with the reason `superseded`, and the dialog falls back to the
  password field.
- The master password is still needed every `quick_unlock_max_age` (14 days by default,
  at most 90), counted from the last time it was typed: an unlock, a login, or turning
  quick unlock on. A password typed for an unlocked vault, such as `cli_gate = "master"`
  asks for, renews the count too, at most once an hour. At the limit quick unlock turns
  off: the next unlock deletes the envelope, says so in one line above the password field,
  and takes the master password; quick unlock stays off until you turn it on again. With
  `quick_unlock_after_restart = false`, the master password is also needed once after
  each start of the agent.
- Quick unlock is not offered in a remote desktop session, where Windows Hello cannot use
  the devices of the machine you sit at; nor with a prompter other than chaveiro's own,
  which would not know the request. Turning it off, logging out, and the server ending
  the session delete the envelope and the Windows Hello key, only those of the agent's own
  namespace; the last two ask Windows to
  delete the key even when there is no envelope, without a prompt. A sandbox's key
  (`chaveiro-<16 hex>-quick-unlock-<id>`) is deleted the same way by running
  `chaveiro vault quick-unlock disable` or `chaveiro vault logout` in the sandbox before its
  directories are removed. A Windows Hello key that is
  gone (deleted, or reset with a new PIN) turns quick unlock off at the next unlock.
- The challenge travels to the dialog in its request and the signature comes back in its
  answer, over the dialog's pipes, like a typed password; both are wiped once used.
  `vault-quick-unlock-enable` never asks in a terminal.

What you give up, which the dialog and `chaveiro vault quick-unlock enable` say before you
turn it on:

- **Your Windows PIN also unlocks the vault**, as your face or fingerprint does. Someone who
  knows or watches your PIN can open the vault while your Windows session is unlocked.
- **Any program running on your Windows account can ask Windows Hello for this key.**
  Windows ties the key to your account and its name, not to chaveiro, so a program that
  runs as you can show the same Windows Hello prompt and, if you approve it, get the same
  signature, with which it could open the vault's copy on the device. Approve a Windows
  Hello prompt only while chaveiro's banner shows above it (see
  [the banner](#the-windows-hello-banner)). **Face recognition approves without a
  click**: while you sit at the camera, such a program can get the signature without you
  doing anything. The master password does not have this weakness: a program would have
  to trick you into typing it.
- **Quick unlock turns off after `quick_unlock_max_age`** and when you log out of the
  vault, and you turn it on again with the master password. With
  `quick_unlock_after_restart = false`, the master password also comes first after each
  start of the agent.

Turning it on or off is in the audit log as `policy`, with the purpose `quick-unlock on` or
`quick-unlock off`; turning it on records the approval `master-password`.

### Quick unlock with Touch ID

On a Mac the same quick unlock opens the vault with Touch ID, through a key of the Secure
Enclave that exists once per vault. It needs no keychain item, no entitlement and no
Developer ID: the key is a blob the chip wrapped, as for the [Secure Enclave SSH
keys](#keys-the-secure-enclave-keeps).

How it differs from the Windows steps above:

- **The key.** Turning quick unlock on makes a P-256 key in the Secure Enclave with the
  access control `biometryCurrentSet`: only Touch ID opens it, and only for the fingerprints
  enrolled at that moment. The blob it returns is not secret.
- **The seal.** The agent draws a random 32-byte secret in memory and encrypts it to the
  public key of that enclave key with ECIES
  (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`: ephemeral ECDH on
  P-256, the ANSI X9.63 KDF with SHA-256, AES-GCM), then keeps only the blob and that
  ciphertext in the credential store, under the name the Windows key has
  (`chaveiro-quick-unlock-<id>`). Opening it means the
  chip decrypts the ciphertext, which is where Touch ID is asked. The secret that comes out
  then plays the part of the Windows Hello signature: the same HKDF derives the key that
  seals the vault's keys, so the envelope, its limits, the record of the last password and
  the refusals are the ones of Windows. The secret, the key derived from it and the vault
  key live in the [sealed session](#the-agent-process) while they are in use and are wiped
  after. A test checks, with the real Secure Enclave on the macOS CI runner, that the copies
  of them in the agent's own memory are wiped when freed. It cannot see the memory Apple's
  frameworks allocate for the decryption: the agent wipes the copy of the result that Core
  Foundation hands it, but what the framework freed before that is not watched.
- **Why ECIES, not a bare ECDH.** An ECDH agreement with a fixed point stored on disk would
  give the same secret to anyone who knows the public key and the stored point, with no use
  of the chip. ECIES makes the chip's private key the only way to the plaintext. A
  signature as the secret, as on Windows, is not an option: ECDSA is not guaranteed
  deterministic. A hash-to-curve or OPRF construction would do without the stored
  ciphertext but adds a dependency and a construction Apple does not offer. Sources: Apple's
  documentation of `SecKeyAlgorithm` and "Using keys for encryption"; SEC 1 v2 section 5.1
  (ECIES) and the ANSI X9.63 KDF; ISO/IEC 18033-2; Abdalla, Bellare and Rogaway, "The Oracle
  Diffie-Hellman Assumptions and an Analysis of DHIES".
- **No dialog to run it.** The system's Touch ID sheet is the prompt, asked by the agent
  itself, so the check that Windows needs for its prompt does not apply: `chaveiro vault
  unlock` and the window's **Unlock** ask for Touch ID first and fall back to the master
  password dialog, with one line saying why, when it is cancelled or fails. An SSH key's
  dialog is the exception, as "In the SSH key dialog" below says.
- **One key per vault.** Each vault has its own enclave key and ciphertext. What the chip
  decrypts is the secret followed by the vault's credential name, and the agent checks the
  name after decrypting. A ciphertext copied under another vault's name, or an envelope with
  no key made for it, then fails with the reason and keeps the envelope and the key
  material, where a key the chip no longer opens deletes them. Approving Touch ID for one
  vault unlocks no other.
- **Turning it on again.** A new key is made before the new envelope is written, and that
  write can fail. The keys of earlier enrolments stay, each tied to the envelope it was made
  for, until the new envelope is written or an unlock with the newest one shows it is the
  envelope in use; at most three are kept. A failed write leaves the old envelope with its
  own key. While several keys are kept, the status counts the loosest: if any of them takes
  the Mac's login password, the status says so, and turning that setting off turns quick
  unlock off unless the new key is the only one left.
- **A load that fails for another reason.** Only the codes that mean the blob is no key (a
  bad parameter, a blob that does not decode, an item that is not found) delete the
  envelope. Any other failure of the framework to load the key is a failure of that unlock
  only: quick unlock stays on, and the next unlock tries again. That includes the
  CryptoTokenKit code `-3` ("corrupted data", which the token gives for a blob it does not
  know): the code arrives without its domain, so it is not trusted to delete anything.
  What the agent can tell for itself, it tells without the framework: the stored material
  ends with its own SHA-256, so a file that was cut or changed reads as a key that is gone,
  and an empty or oversized blob is refused before the framework is asked.
- **A new fingerprint.** `biometryCurrentSet` ties the key to the fingerprints enrolled when
  it was made. Enrolling another finger, or removing all of them, makes the chip refuse the
  key. The next unlock then deletes the envelope and the key material, says "Quick unlock
  turned off" above the password field and takes the master password. This was not
  observed on a Mac when this was written: see the steps in
  [macos-signing.md](macos-signing.md#what-ci-checks-and-what-only-a-mac-can).
- **The login password.** `quick_unlock_login_password = true` makes the key with the
  access control `biometryCurrentSet` or `devicePasscode`: the sheet then also takes the
  Mac's login password, and a new fingerprint no longer invalidates the key. The setting is
  explicit and off by default, and the dialog that turns quick unlock on, the status and
  the window's Settings row each say what it gives up (below). The access control lives
  inside the key, so a change makes a new key: turning quick unlock on again stages it
  beside the old one by the rules above, and the old key is dropped at the first unlock
  with the new envelope. Each stored key records which access control it was made with, and
  `chaveiro vault quick-unlock` shows that next to the setting. When the setting is turned
  off and the new key cannot be made (the dialog was cancelled, or the vault is locked),
  quick unlock is turned off, since the old key still opens with the password the user
  refused. Turning it on needs the same approval as any loosening, and elsewhere than
  macOS the setting is refused. That the sheet takes the login password, and that a new
  fingerprint leaves the key working, was not observed on a Mac when this was written: see
  the steps in [macos-signing.md](macos-signing.md#what-ci-checks-and-what-only-a-mac-can).
- **In the SSH key dialog.** The dialog of a vault SSH key whose vault is locked, opened by
  `ssh` or `git`, offers Touch ID by the rules the Windows Hello steps above give: the
  same limits, the same refusals, the same fallback to the master password, and the same
  audit records (`unlock` with the approval `quick-unlock` and the program that asked, then
  the `sign`). It differs in who asks. The dialog does not run Touch ID: it opens on the
  password field with a **Use Touch ID** button, held like **Sign**, and nothing starts
  until you press it, because the system's sheet does not say who asked and this dialog
  does. The press, or the burst button, which reads "Touch ID · allow …" while the password
  field is empty, tells the agent, which raises the sheet itself and answers when it ends.
  The dialog keeps its time while the sheet is up, as it does for Windows Hello. If the
  sheet is cancelled or fails, the dialog goes back to the password field with one line
  saying why. A refusal made while the sheet is up is kept: the agent reads it once the
  sheet ends and signs nothing, even if the sheet succeeded, and records the `sign` as
  denied by the user. The unlock stays, since the sheet did it. A client that goes away
  while the sheet is up gets no signature either: the `sign` is recorded as cancelled, not
  allowed. A prompter other than chaveiro's own gets the password field alone.

What you give up, which `chaveiro vault quick-unlock enable` says before you turn it on:

- **Any fingerprint enrolled on this Mac unlocks the vault.** One enrolled later turns quick
  unlock off at the next unlock, so it cannot open the vault without the master password.
- **With `quick_unlock_login_password = true`, anyone who knows the Mac's login password
  unlocks the vault without the master password, and a new fingerprint no longer turns quick
  unlock off.** The dialog then opens with "Any fingerprint enrolled on this Mac, and anyone
  who knows its login password, unlocks the vault without the master password. A new
  fingerprint no longer turns quick unlock off." in place of the first point above.
- **Any program you run can start the Touch ID prompt, which does not say who asks.** The
  key is tied to your account, not to chaveiro: such a program can start the same prompt
  and, if you touch the sensor, get the secret that opens the vault's copy on the device.
  Touch the sensor only after you asked chaveiro to unlock.
- **Root can do what you can.** A process running as root can read and replace the key
  material in the credential store, run code as your user to raise the Touch ID prompt, and
  read the agent's memory while the vault is unlocked. Touch ID does not protect an unlocked
  vault, or a Mac whose root is not yours, from them.
- **Quick unlock turns off after `quick_unlock_max_age`** and at logout, and you turn it on
  again with the master password; a restart needs the password first when
  `quick_unlock_after_restart = false`.

### Quick unlock with a TPM PIN

On Linux the same quick unlock opens the vault with a PIN that the computer's TPM 2.0 checks.

- **The seal.** Turning it on takes an unlocked vault. The agent's dialog asks for a new PIN
  twice, then for the master password beside what you give up. The agent draws a random
  32-byte secret and has the TPM seal it (`TPM2_Create` of a data object under the storage
  key, `fixedTPM` and `fixedParent`, with dictionary-attack protection on) behind the
  SHA-256 of the PIN. The sealed blob is kept in the credential store under the vault's
  quick unlock name; it is no secret off this TPM. The secret then plays the part of the
  Windows Hello signature, so the envelope, its limits and the refusals are the same. The
  secret carries the hash of the vault's name, so a blob copied under another vault's name
  opens nothing.
- **The PIN's length.** A new PIN has at least 6 characters. `quick_unlock_max_age` is
  chaveiro's own limit, which someone with the computer and the sealed blob does not run, so
  what holds them back is the TPM's count. With the usual 32 tries and one more every 10
  minutes, trying all 4-digit PINs takes about 70 days and all 6-digit ones about 19 years;
  the TPM's owner may have set other numbers. A dialog takes three wrong PINs and then asks
  for the master password.
- **On the bus.** The PIN and the secret cross to the TPM and back only inside a session
  salted for the storage key, whose Name the blob records, as for [TPM SSH
  keys](#on-linux): the PIN is proved by an HMAC and never sent, and the secret is
  obfuscated both ways. As there, something that answers in the TPM's place while quick
  unlock is turned on can learn the secret.
- **An unlock.** `chaveiro vault unlock` and the window's **Unlock** have the dialog ask for
  the PIN. A wrong one is asked again and counted by the TPM. Closing the dialog, a locked
  TPM or a TPM that does not answer leaves the master password. A TPM that was cleared
  turns quick unlock off. The PIN is kept for that one call and wiped. The dialog of a
  signature with a locked vault has no PIN field: it asks for the master password.
- **The lockout.** Wrong PINs count toward the TPM's dictionary-attack lockout. How many it
  takes and for how long it lasts is set by the TPM's owner, not by chaveiro, and the
  lockout covers everything else the TPM guards, such as disk unlock and TPM SSH keys.
- **Needs.** A TPM 2.0 and read and write access to `/dev/tpmrm0` (the `tss` group), and
  chaveiro's own dialog in a graphical session. Without them `chaveiro vault quick-unlock`
  says why. It is tested against a software TPM, not a hardware one.

What you give up, which the dialog and `chaveiro vault quick-unlock enable` say before you
turn it on:

- **Anyone who knows the PIN unlocks the vault on this computer.** A stolen disk or copy of
  your files does not, and a thief with the computer gets the guesses the TPM allows.
- **Any program you run can try PINs**, since nothing ties the sealed blob to chaveiro, and
  enough wrong ones lock the TPM. Malware that reads the PIN as you type it, or the agent's
  memory while the vault is unlocked, is not stopped by it.
- **Quick unlock turns off after `quick_unlock_max_age`** and at logout, and you turn it on
  again with the master password.

### The Windows Hello banner

The Windows Hello prompt carries no message of its own, so while a check waits, the approval
dialog becomes a strip at the top of the screen that says what Windows Hello is about to
approve and which program asked (see [the approval dialog](approval-dialog.md#windows-hello)).
The strip is a usability cue, not a security boundary. Any program running as you can draw
a window that looks the same, or ask Windows Hello for the key with no banner at all, and
chaveiro cannot stop either. What you can rely on is the absence: **a Windows Hello prompt
with no chaveiro banner above it was not asked for by chaveiro, so do not approve it.** The
presence proves less. The program name is the one the agent read for the requesting
process, so a name or an action you did not start is a reason to cancel.

## How updates are verified

The release workflow builds and hashes; it never signs. An update is trusted only with an
SSH signature, made on the maintainer's machine, over the release's `update-manifest.json`.
A compromised workflow, third-party action or build dependency can change what a draft
holds, but it has no key to sign the result with, and the maintainer checks the draft
before signing.

- **The keys.** Two public keys, `chaveiro-sign` (primary, held by the maintainer's SSH
  agent) and `chaveiro-backup` (offline), are in `packaging/update-signers`, in OpenSSH's
  `allowed_signers` format and limited to the namespace `chaveiro-update`. The workflows
  read that file, and the updater embeds it, so a program trusts the keys it was built
  with and nothing a server tells it.
- **What is signed.** The manifest lists, for each target, the asset's URL, SHA-256, size
  and kind, with the version, the channel (`stable` or `beta`), the time the signature
  expires (`expires`) and, for a release that does not update from every older one, the
  oldest version that may update to it (`minimum_installed`; an older install is told to
  install that one first, and the page it is sent to is built from the version, never
  taken from the manifest). The signature is `ssh-keygen -Y sign -n chaveiro-update` over its
  bytes. An asset is accepted by the hash in a verified manifest, so TLS and GitHub are not
  what makes a download trusted. The namespace keeps a signature the same key made for a Git
  commit from passing as an update.
- **Before signing.** `sign-release.sh` checks `SHA256SUMS`, the build attestation of
  every archive (`gh attestation verify`: built by `release.yml` at that tag, in this
  repository) and that the manifest describes exactly the draft's assets, refuses a
  `published_at` later than the clock plus an hour (it becomes a floor under every install's
  clock, so a signed far-future value would stop them), sets `expires`, then shows the
  manifest.
- **Expiry.** A signed manifest is good for 90 days from the moment it is signed. After that
  an install refuses it, so a feed that is frozen or no longer refreshed stops offering
  updates and says so, instead of looking like "nothing new" for ever. Only the maintainer
  can sign it again (`resign-feed.sh`, off CI, through the SSH agent), and a weekly
  workflow fails when a published manifest has less than 21 days left, so there is time to
  do it. Why 90 days: it is the longest an attacker who serves the feed can hide a newer
  release, a security fix say, from an install that has only seen the old manifest, and a
  window of a year or more would make that protection pointless. A window of days would
  turn an absence of the maintainer (a holiday, an illness, the primary key lost and the
  offline backup to be fetched) into every install refusing the feed, because the
  signature cannot be made by anyone or anything else: that is the price of keeping every
  signing key out of CI. Ninety days, refreshed about every two months, leaves the
  maintainer three weeks of slack after the warning. An install says so in its last seven
  days (`chaveiro update check` prints a warning and `--json` an `expires_soon` flag, both
  for the earliest expiry of the manifests it read and judged against the same floored
  clock). It compares `expires` with its own clock, never with an earlier time than the newest
  publication time it has seen signed, so a clock that was set back does not bring an
  expired manifest back.
- **Before the feed.** `publish-update-feed.yml` runs on a published release and fails,
  deploying nothing, unless the signature verifies with `ssh-keygen -Y verify` against the
  signers file and the manifest's version and channel are the release's. The feed on GitHub
  Pages, `https://chaveiro-rs.github.io/chaveiro/updates/stable.json` and `beta.json`, each
  beside its `.sig`, is what the release holds, byte for byte. `beta.json` is left out when
  stable has caught up with the beta head, since a beta install reads `stable.json` too and
  one fewer signature is one fewer to renew.
- **By hand.** `ssh-keygen -Y verify -f packaging/update-signers -I chaveiro-sign -n
  chaveiro-update -s update-manifest.json.sig < update-manifest.json`.

What this does not give you. Whoever controls the Pages site or the network cannot make an
install accept a manifest the maintainer did not sign, but can serve an old signed one or
none at all. An old one is refused when it is for a lower version than the install has seen
or when its `expires` has passed, so a withheld update is hidden for the time left on the
last manifest and no longer, and then the install says the manifest expired. Serving
nothing is a failed request, which an install reports as an error but cannot tell from the
feed being down. Code signing (the Windows
and macOS certificates) stays in CI, is revocable and is checked by the operating system; it
adds to the manifest signature and does not replace it. Packages installed by apt or dnf are
not in the manifest: the package manager updates them. Losing the primary key is answered by
the backup key, and [Signing and publishing a release](release-signing.md#keys) says how.
`chaveiro update check` and `chaveiro update stage` apply that rule ([Updates](command-line.md#updates)):
they verify the manifest with the embedded keys before reading it, refuse a manifest that
has expired, a version that is not newer than the installed one and a manifest older than
the last one seen, and accept an
asset only by the SHA-256 and size it states. `chaveiro update apply` verifies the staged
manifest and file again from disk before it uses them (the signature, not the expiry: a
download is what a manifest vouched for when it was fresh, and refusing it for the days
that passed since would not make it any different), and installs the bytes it hashed: an
archive is read into memory while it is hashed and unpacked from there, so a program of yours
that swaps the staged file afterwards changes nothing that is installed. An MSI has to be
opened by `msiexec` from its path, so on Windows it is kept open while it is hashed and
while `msiexec` runs, with sharing that lets nobody else write, rename or delete it. An
open file also stops every directory above it, up to the state directory, from being
renamed or replaced, so the path `msiexec` opens (elevated, after the consent you give)
keeps leading to the bytes that were hashed; a test renames each of those directories while
the file is held, and again after it is released. `msiexec` gets no log file, since an
elevated installer writing into a directory your own programs can write could be pointed at
another file. It modifies only an install that carries
an install receipt of one of our packages, unpacks the archive with its own path checks (no
links, nothing outside the archive's top directory, bounded size) into a directory only you
can enter, stops the agent and sees it gone before it replaces a program (a running agent is
never replaced) and swaps each program with its new file in one step where the system can (a rename of the old
one aside and of the new one in otherwise), undoing the steps if one fails, and keeps the old
files and names where when even the undo fails. It holds the update lock for the whole run,
so two applies never replace the programs at once, refuses to run elevated while an agent
is up (a child of an elevated process would start the agent elevated), and on Linux stops the
agent's systemd user service first and looks again after the install, so the service
manager does not start a killed agent in the middle of the swap. The agent that starts
afterwards starts locked, and `apply` reports success only after asking it. The agent never
runs `apply`: installing is always your command. `[update].install` is read from the
running agent, which reports the value you approved (`update_install` in its status), and not
from `config.toml`, so a program that can write the file cannot make `apply` skip its
question; with no agent to ask, `apply` asks.

One program of the release runs before it is installed: the unpacked `chaveiro-agent`, as
`--check` (with the running agent's `--config`) while the old agent still runs, so that a version that refuses your
configuration does not leave you without an agent. By then the manifest's signature and the
archive's hash were verified, and the install was confirmed or allowed by `"when-locked"`. It
never runs elevated, because `apply` refuses to when an agent is running and only then is
there anything to check. It gets only the environment variables the dialog and the window
get, so none that a loader takes code from, no input, and 15 seconds. It serves nothing and
asks for nothing; its control characters are removed before `apply` prints what it says. The
programs of an MSI are not on the disk before the install, so this check is not made for one.

The agent holds unlocked keys, so it has no network code for this. Once a day it starts
`chaveiro update check`, which has the HTTPS client, and reads what that left in the state
directory, verifying the manifest again with the embedded keys before `chaveiro status`
mentions a release. A program that can write your state directory can make the agent skip
that mention, or leave a staged file there, but cannot make either pass for signed: the
signature is checked again each time the file is read, and the hash again before anything
is used. `[update] check = false` stops the daily start and every request.

The signature proves who published a manifest; it is not yet backed by code signing. The
releases are unsigned (macOS, [#48](https://github.com/chaveiro-rs/chaveiro/issues/48)) or
have no publisher check on the installed program (Windows,
[#192](https://github.com/chaveiro-rs/chaveiro/issues/192)), so an install does not compare
the Developer ID Team ID or the Authenticode publisher of what it downloads. The comparison
is written and tested behind a switch that `apply` leaves off, and its answer says the
publisher was not compared; it is enforced once the releases are signed.

## Dependencies

No OpenSSL, and no async runtime in chaveiro's own code. On Linux every program links `zbus`,
the D-Bus library, which brings a small executor of its own (`async-executor`); the
accessibility and tray libraries of the dialog and the window use the same one. No program
links tokio. Cryptography comes from the RustCrypto crates, TLS from rustls. `cargo deny` checks every dependency for advisories and licences on each change, and
`unsafe` is confined to the modules that call the operating system.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository instead of a public
issue.
