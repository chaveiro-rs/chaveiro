# The approval dialog

`chaveiro-prompt` is the window that opens when a key needs you. The agent starts it for one
question and it exits with the answer, so the passphrase you type lives in a process that is
gone a moment later.

## What it shows

- **The question**, in one sentence: "Log in to web1.example.com as deploy?", "Sign a Git
  commit or tag?", "Reveal the password of “GitHub”?".
- **The key**: its name, type and where it lives. For a field of the vault, the item and
  the field.
- **Vault**: the vault the question is about, first among these lines, when the agent
  serves [several vaults](configuration.md#several-vaults). Beside one vault the line is
  not there.
- **From**: this computer, a WSL distribution (`WSL · Ubuntu`), a container
  (`Container · docker 3f2a9c1d4e5b · user:[4026532456]`: the runtime and the first 12
  characters of the container id when its control group names one, and the first of the
  program's namespaces that differs from the agent's; `Container · namespaces unreadable`
  when neither could be read), or the host the request was forwarded through. The agent and
  the bundled `chaveiro-prompt` have to be updated together for a container: an older
  `chaveiro-prompt` refuses the request.
- **Asked by**: the program that connected and up to three of the programs that started it
  (`ssh ← git ← code`). For a forwarded request the line reads **Carried by** and names the
  local `ssh`; the remote program is not visible to the agent. For a request from WSL it is
  the program inside WSL, as the [WSL listener](wsl.md) reports it.
- **Working in**: on a signature request from this computer or from WSL, the folder the
  signing process works in, which for a Git commit is the repository, as
  `chaveiro · ~/projects/chaveiro`. A path under your home folder starts with `~`. Past 56
  columns (a wide character, such as CJK or an emoji, counts as two) the name is dropped and
  the path is cut in its middle, keeping more of its end. For WSL the Linux path is shown as
  it is, with the distribution after it. SSH logins, forwarded requests, requests from a
  container and requests with no known process have no such line. The program that asked names this folder, so treat it
  as a hint and not as proof of the repository: see
  [security](security.md#the-folder-in-a-signature-dialog). The agent and the bundled
  `chaveiro-prompt` have to be updated together: an older `chaveiro-prompt` refuses a
  request that carries the folder.
- **Certificate**: on a login made with an [SSH certificate](configuration.md#certificates),
  one line with its key id, its principals and its end, as `ana@example.com · ana, deploy ·
  until 18:40`. The end reads `until 18:40` for today and `until 2026-12-12 18:40` for another
  day, in local time (`UTC` is written when the system gives no offset), and `no expiry` for a
  certificate that does not end. The line is at most 56 columns wide: the key id and the
  principals are cut with an ellipsis to make room, and the end is never cut. All three are
  text the authority wrote, so they pass through the same filter as the folder: control,
  line-separator and direction-changing characters are dropped. The login's question, host and
  user are as for a key with no certificate. A certificate that chaveiro does not serve for
  the key, one `ssh` brought with `CertificateFile`, is marked: the line is a warning and a
  second line reads **Set up by** the client, not chaveiro. Approving it signs with the key under the
  key's own policy. The agent sends the line only to the `chaveiro-prompt` that ships with
  it: a program set in `agent.prompter` gets the request without it.
- **A warning band** when the request is forwarded, comes from a container ("Allow it only
  if you started it"), when its origin cannot be told, when the data to sign is not something
  an SSH client produces, or when a PIN goes to a security key that does not say whether it
  holds the key.
- For a policy edit, each setting that changes, before and after. For a reload of the
  configuration that [loosens something](security.md#reloading-the-configuration), the file,
  then each loosened key with its changes (a key new to the agent is compared with the
  defaults), then the loosened settings. Both start on Cancel when anything loosens.

For a login, the host is the name its key has in your `known_hosts`. The agent protocol
carries the host key and no host name, so a server you never connected to shows as its
fingerprint.

## How it behaves

- The approving button says what approving does, in the verb of the question: **Log in**,
  **Sign**, **Unlock**, **Reveal**, **Save**, **Load**, **Move to trash**, **Delete for
  good**, **Restore**.
- `Enter` approves and `Esc` denies. On a request with a warning, `Enter` denies: approving
  takes a deliberate Tab or click. A muted line under the buttons says what the keys do
  where the keyboard starts ("Enter to log in · Esc to deny", "Enter or Esc to deny", "End
  shows the rest · Esc to cancel").
- For 400 ms after the window appears, anything that would approve is ignored, so a key you
  were already pressing or a click aimed at the window below does not answer it. That is
  the approving button, the burst button, `Enter` on either, and `Enter` in the password
  field. The approving buttons look disabled until the hold ends, and the line under them
  says why: "Held for a moment, so a stray key or click can't answer" (or "Keys held …"
  when only keys are, as below). Deny, Cancel and
  `Esc` work at once, and typing in the password field is never held: what you type
  stays, and only the `Enter` that submits it is dropped, so press it again. A key held
  down since before the dialog opened is not read as repeated `Enter` presses either.
- Each time the window becomes the active one again, by being raised or reached with
  Alt+Tab, `Enter` and `Space` are held for another 400 ms. Clicks are not: a click on a
  window you can see is your answer, and a dialog opened in the background would
  otherwise need two.
- A dialog with no password field answers to `Enter` and `Space` only once the keyboard has
  been quiet for 400 ms: every letter typed into it, and every `Enter` or `Space` it
  dropped, starts that time again. If the dialog opens while you are in the middle of a
  sentence, the rest of the sentence does not answer it.
- The window grows with its list up to the height of the screen it opens on, less a margin
  (640 px where the system does not report the screen, as on Linux). Past that the list
  scrolls inside its box, with a bar at its edge, while the question, the warning, the
  password field and the buttons stay in view. Wheel, drag, or the keyboard scroll it: `Page
  Up`/`Page Down` from anywhere, and the arrows, `Home` and `End` once Tab has put the
  keyboard on the list. On a screen too short for the question, the warning and a few
  lines of the list above the buttons, those three scroll together, and the password field,
  the buttons and the line under them stay at the bottom of the window. The keyboard then
  brings the list's box into view before it scrolls the list, and the list counts as read
  only once its end is inside the part of that region on screen. The window still opens
  with that region at its top, so the question and the warning come first.
- A request marked for caution whose list scrolls keeps its approving button disabled until
  the end of the list has been on screen, and says so under the list. A reload names each
  key before its changes, so a loosening line can sit anywhere; reading to the end is what
  makes sure none was skipped. Without a password field, such a dialog starts with the
  keyboard on the list: `End`, then Tab to Cancel and Tab again to the button. On a screen
  so short that the question and the warning scroll too, it starts on Cancel instead, so
  they stay in view; `Page Down` or Tab still reach the list.
- A wrong passphrase is asked again in the same window.
- A security key made with `verify-required` asks for its **PIN for** the key in the same
  kind of window, with a masked field and nothing to keep: every signature asks again. A
  wrong PIN is asked again in the same window and says how many tries are left.
- **Keep unlocked** offers the times your policy allows, up to `max_retain`. Arrow keys move
  between them.
- **Allow this process for 30 s** lets the rest of a run through without a dialog each. It
  covers the process that asked and:
  - the rest of the same `git` command, wherever it was started: each commit of a `git
    rebase`, each remote of a `git fetch --all`, each submodule;
  - in a terminal, the rest of the command line typed in the shell, and what its parent
    starts: every `ssh` of a script, or, for an `ssh` you typed, the next one you type in
    that shell. Another tab, or another pane of `tmux`, is not covered.

  Each separate `git commit` of an editor is asked about. On Linux and macOS so is each `ssh`
  that a script or an editor runs itself without a terminal: nothing there tells it from a
  desktop that starts unrelated programs. Where the agent cannot read the processes above the
  one that asked, the grant covers that process alone.

  The grant is tied to the key and the origin, and ends when the key is locked or its policy
  changes. A reload that shortens `[agent] burst` shortens it too. One given in a WSL
  distribution does not reach another. One given to a forwarded connection covers what the
  remote host sends over it.
- **Let bash sign Git commits for 1 h** appears on a file signature (`git commit -S`,
  `ssh-keygen -Y sign`) of a key with [`sign_session`](configuration.md#signing-sessions).
  The next commits typed in that shell then sign without a dialog. `chaveiro status` lists
  the sessions in force and `chaveiro ssh lock` ends them.
- No answer within `prompt_timeout` is a denial. The deny button counts down the last 15 s.
  A Windows Hello prompt holds the count (see [below](#windows-hello)).
- The window opens on the monitor you are working on and stays above other windows. On
  Windows it takes the keyboard only when the program in front is the one that asked, one
  that started it, or the window that shows the asking program's console (Windows Terminal
  as the default terminal, for a shell started from Explorer or Run): a request out of the
  background opens inactive, waits for a click and cannot catch what you are typing
  elsewhere, even when you had stopped typing for a while. A request
  from WSL waits for a click too, since Windows cannot tell which terminal it came from,
  and so does a forwarded one: the host at the other end decides when it arrives, and you
  may be typing into that session.
- On Linux, an agent that started before the desktop (a service at login) finds the display
  when a dialog is due: from what the session imported into the systemd user manager
  (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`), or else from the Wayland and X11 sockets of
  your user. With no display at all, a key that needs an approval is refused.
- On Windows and macOS, screenshots, screen recording and screen sharing leave the dialog
  and the Windows Hello banner out: a capture shows what is behind them, or black before
  Windows 10 version 2004. Set `allow_screen_capture = true` under
  [`[agent]`](configuration.md#agent) to capture them. Linux has no way to ask for this.

## Windows Hello

With [quick unlock](security.md#quick-unlock) on, the master password dialog of an unlock
that opens as the active window (see above for when it does) opens on "Waiting for Windows
Hello…" and starts Windows Hello as its first frame is shown, on a thread of its own, with
the dialog as the owner of the Windows Hello prompt. Windows still draws that prompt in a
process of its own and often leaves it behind the dialog without the keyboard; the dialog
brings it forward, and touches no other window.

While Windows Hello is up, the dialog is a banner. The Windows Hello prompt carries no
message, so it cannot say who asked or why, and it opens centered over the dialog. The same
window therefore becomes a slim strip on the monitor the prompt is on, and keeps clear of
the prompt. It reads, for example:

```text
chaveiro · Windows Hello unlocks the vault for git signing (ssh-keygen) · Cancel it to type the password
```

- The dialog keeps its size and place until the prompt is on screen: Windows centers the
  prompt on the window it is asked over, so a strip placed earlier would end up under it.
  Once the prompt shows, the strip goes to the top center of that monitor's work area, a few
  pixels below its top edge so that a taskbar docked there stays clear. If the prompt
  reaches that high, the strip goes just under the prompt instead; if the prompt fills the
  area and nothing is clear, the strip stays at the top and the dialog writes a line about it
  to standard error.
- The line says what Windows Hello approves (unlocking the vault, an SSH login with its host
  when it is known, git or file signing, turning quick unlock on) and which program asked.
  A request forwarded from another machine names that machine instead of the local `ssh`
  that carries it. A long program or host name is cut in the middle, keeping its end, and a
  line that still does not fit loses its last part first. The strip is 420 to 960 pixels
  wide, as wide as its line needs, and never wider than the work area less a margin of 8
  pixels on each side; on a narrow display the line is cut shorter to match.
- The strip never asks for the keyboard: it is not activated when it appears, and a click on
  its button does not activate it either. Windows Hello keeps the keys, so a PIN or a face
  scan needs no click first. Since the prompt holds the keyboard, Esc while the strip is up
  goes to Windows Hello and cancels it; the dialog then returns, and there Esc refuses as
  usual. **Deny** on the strip refuses directly, with the mouse, without waiting for the
  prompt to be cancelled.
- **Deny** on the strip is held as described below: it does not close Windows Hello's
  prompt, and the line changes to "Refused. Close the Windows Hello prompt to finish."
- When Windows Hello returns, for any answer (approved, cancelled, failed, a key that is
  gone) or once a refusal goes through, the window gets back its title bar, its size and
  its place. If the dialog had the keyboard before the strip, it takes it again: Windows
  gives the keys to the program you were in when the prompt closes, and the password you
  type next would go there.
- Only Windows shows the banner, and so only there is there a Windows Hello check to wait
  for.

- A dialog that opens inactive does not start Windows Hello: with face recognition that
  would unlock with nobody looking at the dialog, and a PIN typed for it could go to
  another window. It opens on the password field with a **Use Windows Hello** button next
  to **Unlock**. The button is held after the window appears like the approving buttons
  are, and pressing it starts Windows Hello as above.
- The dialog of a vault SSH key whose vault is locked ("Sign a Git commit or tag?", "Log in
  to …?") offers Windows Hello the same way, but always on the button, even when it opens
  in front: pressing **Use Windows Hello** approves the signature as **Sign** would, and
  Windows Hello unlocks the vault. When the key's policy also wants the master password
  typed (`gate = "master"`), the dialog stays open after Windows Hello with "The vault is
  unlocked. This key also asks for the master password." over the password field. The
  button is not there when the key's entry in the configuration file already sets
  `gate = "master"`, or when the request's origin is `unknown`.
- In that dialog the burst button has a row of its own, above the others. While the
  password field is empty it reads "Windows Hello · allow ssh for 30 s": pressing it starts
  Windows Hello in the same way and grants the burst with it. Once you type, it reads "Allow
  ssh for 30 s" and approves with the password, as in any other dialog.
- While Windows Hello is up, the dialog of a signature can stay open up to `prompt_timeout`
  plus two minutes, as an unlock's can, and `git` waits that long. The dialog of an SSH
  login stays open 110 s at most, so the login ends before `sshd` gives up on it at 120 s.
- To type the master password instead, cancel the Windows Hello prompt; the banner says so,
  and the dialog shows the password field once the prompt is gone.
  The dialog has no button for it: Windows answers when chaveiro cancels its prompt, but can
  leave the prompt on screen anyway, even after the dialog has exited.
- For the same reason the dialog stays while the Windows Hello prompt is up. **Cancel**, Esc
  and the window's close button are kept: the banner's line changes to "Refused. Close the
  Windows Hello prompt to finish." and stands out. Once the prompt is gone the dialog refuses,
  even if Windows Hello was approved. If no Windows Hello prompt has been on screen for
  3 s while the dialog still waits for it, the refusal goes through anyway.
- The time does not run out while the prompt is up. The deny button counts down only the
  last 15 s before `prompt_timeout` plus two minutes (110 s in all for an SSH login), when
  the agent stops waiting all the same; Windows Hello has timeouts of its own. Once Windows
  Hello returns you have what was left, or at least 30 s.
- The agent can still end the dialog while the Windows Hello prompt is up. When the
  program that asked gives up or disconnects, or a newer request takes its place, the
  agent ends the dialog's process at once, and nothing asks Windows to take the prompt
  away. When that time runs out, the dialog closes itself and asks Windows to take the
  prompt away, which Windows may ignore. Either way the prompt may stay on screen.
  Approving it does nothing, since no dialog is waiting for it. Cancel it.
- A signature goes to the agent, which unlocks with it. Anything else (cancelled, not set
  up, the key gone, a failure) shows the password field with one line saying why. There is
  no wait beyond the one Windows Hello takes.
- The agent can add one muted line about quick unlock above the password field, with or
  without a check, such as "Quick unlock turned off after 14 days. Turn it on again once
  unlocked." The first message the agent sends back to that dialog (a wrong password, a
  check that failed) replaces it.
- Turning quick unlock on uses the same dialog the other way round: the warning of what
  it gives up, the password field, and Windows Hello once the password is typed. That can
  take up to three Windows Hello prompts: one to create the key, then one for each of two
  signatures, which must match. An existing key skips the first. A wrong password is
  asked again without asking Windows Hello again. Cancelling Windows Hello there goes back
  to the password field.

Only the bundled dialog is sent the check: a prompter named by `agent.prompter` never sees
it, and asks for the master password as before.

### Touch ID

On a Mac, the dialog of a vault SSH key (`ssh`, `git`) offers **Use Touch ID** by the same
rules as Windows Hello above, with one difference: the agent runs Touch ID, not the dialog.
The check carries the mode `unlock-in-daemon`, and the dialog signs nothing. The button is
always held, in front or not: the system's sheet does not say who asked, so nothing starts
until you press it. The press, or the burst button, which reads "Touch ID · allow ssh for
30 s" while the password field is empty, answers `pressed`. The dialog then reads "Waiting
for Touch ID…", holds its time as it does for Windows Hello, and waits for the agent's
verdict. The agent raises the sheet, and on a cancel or a failure it refuses the answer
with one line ("Touch ID was cancelled.") and the dialog shows the password field again.
A refusal (Deny, Escape, closing the window) made while the sheet is up is kept, as for
Windows Hello: the dialog says "Refused. Close the Touch ID prompt to finish.", sends the
refusal to the agent at once, and closes with the agent's verdict. The agent reads the
refusal once the sheet ends, so a sheet that succeeds still signs nothing. The unlock it
did stays, and is recorded as it happened. The example `git-signature-vault-touch-id.json` shows it.

## Language

The dialog speaks English or Brazilian Portuguese. The agent tells it which with the
`CHAVEIRO_LANGUAGE` environment variable, from the `language` of the
[`[agent]` table](configuration.md#language) or, without one, from the system. Started by
hand, the dialog follows `CHAVEIRO_LANGUAGE` when it is set and the system otherwise.

Everything the dialog words itself is translated: the question, the buttons, the lines of
the list, the warnings and the Windows Hello banner. The names a save, a move or a merge
gives to what it writes, changes, leaves out or replaces (the password history, the TOTP
code, a custom field) come from the agent as values, so the dialog words them itself; so
does the change of a custom field's kind (`hidden field pin, now shown`). One it does not
know is shown in the agent's English. So are the sentences that say why an answer was
refused ("Wrong passphrase. Try again."): the dialog knows them by their English words,
since a field it did not know would make an older dialog fail the answer and end a retry as a
denial. The rest of what the agent writes stays in English: the notice that quick unlock
turned itself off after its age limit, and a refusal with a count or a reason of its own
("Wrong PIN. Tries left: 7."). The warnings
that say what a request or a change gives up are translated carefully, but the Portuguese
ones have not been reviewed by a native speaker yet.

## Trying it without an agent

`chaveiro-prompt --request <file>` shows the dialog for a request read from a file and
prints the answer. The examples in
[`crates/chaveiro-prompt/requests`](../crates/chaveiro-prompt/requests) cover each kind:

```console
$ chaveiro-prompt --request crates/chaveiro-prompt/requests/git-signature-confirm.json
{"id":"2","decision":"approve"}
```

With `CHAVEIRO_PROMPT_TIMINGS=1` in its environment, the dialog writes one line to standard
error as its first frame is due: the time each startup phase took, up to the window being
shown. On Windows the line starts with the time from the start of the process to `main`.
Any other value, or none, changes nothing. Standard error carries no answer, so this also
works when the agent starts the dialog, which passes its environment and standard error on.

```console
$ CHAVEIRO_PROMPT_TIMINGS=1 chaveiro-prompt --request crates/chaveiro-prompt/requests/vault-unlock.json
chaveiro-prompt timings: main 19.7 ms, harden 1.6 ms, request 0.4 ms, focus decision 1.3 ms, backend 6.8 ms, PromptWindow::new 8.3 ms, work area 0.1 ms, dress 0.0 ms, show 2.2 ms, position 0.0 ms, first turn 0.1 ms, total 40.6 ms
```

Windows Hello starts after that line, so it adds nothing to it: over five release runs on
Windows 11, `vault-unlock.json` took 29 to 56 ms (median 40) to its first frame and
`vault-quick-unlock.json` 29 to 43 ms (median 35), the spread being the system's. The
quick unlock example names a key that does not exist, so it shows no Windows Hello prompt:
once Windows Hello starts, the dialog answers `credential-gone` and closes. Its requester is
made up, so the dialog usually opens inactive and waits for **Use Windows Hello**.
`vault-enable-quick-unlock.json` shows the dialog that turns quick unlock on (on a Mac,
`vault-enable-quick-unlock-login-password.json` shows it with the Mac's login password
accepted, whose first point says who else unlocks the vault),
`vault-unlock-quick-unlock-expired.json` an unlock with the line saying quick unlock turned
off, and `git-signature-vault-quick-unlock.json` a Git signature with a locked vault, its
**Use Windows Hello** button and its burst button on a row of its own.

## Replacing it

The agent runs any program named by `agent.prompter` in the configuration. The exchange is
JSON Lines over the program's standard input and output: one request, one response, one
verdict. A program that crashes, prints something else or misses the deadline has denied, so
a replacement can fail but cannot approve by accident. The contract and its types are the
[`chaveiro-prompt-proto`](../crates/chaveiro-prompt-proto/README.md) crate.
