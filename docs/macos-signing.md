# Signing the macOS release

For the maintainer. The release workflow signs `Chaveiro.app` with a Developer ID and
notarizes the `.dmg`. It needs the secrets below and nothing else from Apple. Without them
it builds the same files signed ad hoc, and a pull request never signs, whatever is set.

## Secrets

Add them under Settings > Secrets and variables > Actions of the repository. Base64
values come from `base64 -i <file>`; `base64 -i <file> | gh secret set <NAME>` sets one
without it touching the clipboard.

| Secret | What it holds |
| --- | --- |
| `APPLE_DEVELOPER_ID_P12_BASE64` | The Developer ID Application certificate and its private key, exported from Keychain Access as a `.p12`, in base64. |
| `APPLE_DEVELOPER_ID_P12_PASSWORD` | The password chosen on that export. |
| `APPLE_TEAM_ID` | The ten-character team identifier, from the membership page of the account. |
| `APPLE_PROVISIONING_PROFILE_BASE64` | A Developer ID provisioning profile for the app ID `io.github.chaveiro-rs.chaveiro`, with Keychain Sharing enabled, in base64. Optional: without it the app is signed without the keychain entitlement and keeps the login keychain. |
| `APPLE_NOTARY_KEY_ID` | The key identifier of an App Store Connect API key (Users and Access > Integrations > Team Keys, access Developer). |
| `APPLE_NOTARY_ISSUER_ID` | The issuer identifier shown above that list. |
| `APPLE_NOTARY_KEY_P8_BASE64` | The `.p8` private key of that key, in base64. Apple lets you download it once. |

Signing runs on a `v*` tag, and on a manual run of the workflow from `main`; any other
branch builds ad hoc and never reads the secrets, and neither does a pull request or the
weekly run (Mondays, from `main`), which builds every target, Intel macOS included, that a
pull request leaves out, signed ad hoc and not notarized.

- A tag with `APPLE_DEVELOPER_ID_P12_BASE64` set must have the other signing secrets too
  (everything in the table but the provisioning profile): a missing one fails the run
  before anything is built, so a release is not published with a warning from Gatekeeper.
  The certificate must be one macOS trusts, and `spctl --assess` must accept the app.
- A tag without `APPLE_DEVELOPER_ID_P12_BASE64` still builds, signed ad hoc, and the run
  carries a warning saying so.
- A manual run from `main` is the way to try the secrets before a tag
  (`gh workflow run release.yml`): it keeps the files as workflow artifacts and drafts
  nothing. With the notary secrets missing it signs, does not notarize, and warns.

## What the pipeline does

1. `packaging/macos/import-certificate.sh` puts the certificate in a temporary keychain,
   `remove-certificate.sh` deletes it at the end of the job.
2. `.github/scripts/macos-bundle.sh` assembles the bundle, embeds the provisioning profile
   when there is one and the property list `SMAppService` registers the agent from, and calls
   `packaging/macos/sign-app.sh`: every program, then the app, with the hardened runtime and
   a secure timestamp, and checks that each program reports the runtime flag. With a
   profile, each also carries
   `packaging/macos/chaveiro.entitlements`: `keychain-access-groups`
   `<TeamID>.io.github.chaveiro-rs.chaveiro`, and the two identifiers that go with it.
   Those entitlements are restricted, which is why they are signed in only with a profile.
3. `packaging/macos/notarize.sh` sends the app to `notarytool submit --wait` and staples the
   ticket to it. `packaging/macos/make-dmg.sh` then makes the image from the stapled app
   and signs it, and `notarize.sh` notarizes and staples the image too. The app a user
   drags out of the image and the one in the archive both carry their ticket, so Gatekeeper
   accepts them offline.
4. The smoke test mounts the image, checks the signature and that the app inside is
   stapled, and asks `spctl` about the app and the image. It also runs every program from
   the signed bundle: a program macOS refuses to start fails the job before a release is
   drafted.

Without the secrets the same script signs ad hoc, and still with the hardened runtime: a
program holding the debugger entitlement cannot read the agent's memory through its task
port then either. No program needs an exception from the runtime: none compiles code at
run time, loads a library that is not Apple's, or reads `DYLD_` variables, so the ad-hoc
bundle carries no entitlements.

## What CI checks and what only a Mac can

The `macos-bundle` job assembles the ad-hoc bundle and checks that its signature has the
hardened runtime (`flags=0x10002(adhoc,runtime)` in `codesign --display --verbose=2`). It
then runs the programs from it in a scratch configuration: the agent starts and answers
`chaveiro status`, `chaveiro gui` opens the window, `chaveiro ssh unlock` of an encrypted
key opens the dialog, and each keeps running until it is closed or the agent stops
(`.github/scripts/macos-bundle-run.sh`). It also runs steps 1 to 3 with a self-signed
certificate named like a Developer ID one and a stand-in profile: the import, the signing,
the entitlements, the image. The decisions in the code (which keychain, which autostart
mechanism, how a status reads) are unit tests against fakes. These cannot run without the
account, a person at the screen and keyboard or a second device, so check them once on a
Mac with the first signed build, and the first two with an ad-hoc bundle too:

- **Hardened runtime in use.** The window draws its contents (CI only sees that it keeps
  running), a passphrase typed in the dialog unlocks the key, and `chaveiro vault login`
  stores its token in the login keychain and reads it back after `chaveiro stop` and a new
  start. `codesign --display --verbose=2 Chaveiro.app/Contents/MacOS/chaveiro-agent`
  shows `runtime` among the flags.
- **Secure Enclave SSH keys (#226, #51).** CI makes a key from an ad-hoc binary, reloads it
  from its blob and signs it, with the no-prompt access control that only the tests use.
  The prompts need a person. On a Mac with Touch ID, from an ad-hoc bundle and from the
  signed one:
  1. `chaveiro ssh new mac --source secure-enclave`, approve the dialog, and add the printed
     public key to `~/.ssh/authorized_keys` of a test account (or a local `sshd`).
  2. `ssh -o IdentityAgent=<the agent's socket> test@localhost`: after the chaveiro click
     (`gate = "confirm"`), the system asks for Touch ID or the login password, and the login
     succeeds. Each login asks again.
  3. Cancel the system prompt: the `ssh` fails with a refusal and no signature is logged.
  4. `chaveiro ssh new mac2 --source secure-enclave --access biometry`: the prompt takes Touch
     ID only, with no password button. Enroll another finger in System Settings, and the key
     no longer signs: the `ssh` fails, and the agent's log and the audit record give the
     system's reason.
  5. Copy the entry of `mac` to another Mac's configuration: that Mac lists it under
     `problems`.
  6. `chaveiro ssh rm mac` removes the entry, and the public key no longer logs in once it is
     off the server.
  Also record what `codesign --display --entitlements -` shows on the bundle, to confirm no
  keychain entitlement was needed.
- **Quick unlock with Touch ID (#209, #51).** CI makes a key with the no-prompt access
  control, turns quick unlock on for a KeePass database, locks, unlocks by quick unlock and
  checks that a second database's envelope does not open with the first key. The prompts and
  the fingerprint rule need a person. On a Mac with Touch ID, from an ad-hoc bundle and from
  the signed one, with two vaults (a KeePass database and an account, or two databases):
  1. `chaveiro vault quick-unlock enable` on vault A: it prints the Touch ID warning, asks
     for the master password in the dialog, then the system asks for Touch ID once.
     `chaveiro vault quick-unlock` says `on`, and `here  Touch ID is ready`.
  2. `chaveiro vault lock`, then `chaveiro vault unlock`: the system's Touch ID sheet opens
     with no chaveiro dialog, and the vault unlocks. Cancel the sheet once: the password
     dialog follows with the line "Touch ID was cancelled.", and quick unlock stays on.
  3. Do the same for vault B, then unlock A: the sheet asks again for each. Check that
     Touch ID for A does not unlock B (`chaveiro vault quick-unlock` per vault).
  4. Enrol another finger in System Settings, then unlock A: the key no longer opens, the
     dialog says "Quick unlock turned off", and `chaveiro vault quick-unlock` says `off`.
     Record the error code the agent's log shows for it: the code that decides this
     (`errSecItemNotFound` or `LAErrorBiometryNotEnrolled`) is mapped from Apple's
     documentation and has not been observed. If it differs, the unlock says "unavailable"
     and keeps the envelope instead, and `enclave_key::decryption_failure` needs the code.
  5. `chaveiro vault quick-unlock disable` removes the envelope and the key material.
  6. Touch ID in an SSH key's dialog (#419). Keep a vault SSH key in vault A, turn quick
     unlock on again and lock the vault. Run `ssh-keygen -Y sign -n git -f <the key's public
     key> <file>` (or a `git commit -S`) against the agent. The dialog opens on the password
     field with a **Use Touch ID** button and the sheet does not start by itself, even with
     the dialog in front. Press the button: the dialog shows "Waiting for Touch ID…", the
     sheet opens, and the signature is made. `chaveiro log` shows an `unlock` with the
     approval `quick-unlock` and the program that asked, then the `sign`. Repeat and cancel
     the sheet: the dialog goes back to the password field with "Touch ID was cancelled.",
     and the password signs. Repeat with the burst button while the field is empty: it reads
     "Touch ID · allow …" and starts the sheet. Last, a key whose entry sets
     `gate = "master"` shows the password field alone, and one forwarded from a host its
     entry does not name gets no dialog.
  7. The login password (#418). With quick unlock on for vault A, set
     `quick_unlock_login_password` on in the window's Settings page (Vault, "Quick unlock
     with the login password"). Save: the reload dialog lists the loosening, and after the
     master password the enrolment dialog opens with the sentence "Any fingerprint enrolled
     on this Mac, and anyone who knows its login password, unlocks the vault without the
     master password. A new fingerprint no longer turns quick unlock off." After it,
     `chaveiro vault quick-unlock` shows `login password  on: the Mac's login password also
     unlocks the vault`. Lock and unlock: the sheet offers the login password, and typing it
     opens the vault. Then enrol another finger in System Settings and unlock A: the key
     still opens (step 4 showed that the fingerprint-only key does not), with the new finger
     too. Record the sheet's wording and what it offers. Set the setting off again and save: the enrolment dialog opens without
     that sentence, the sheet no longer offers the login password, and enrolling another
     finger turns quick unlock off again. Cancel that enrolment dialog once: quick unlock
     goes off, as the old key still took the login password. Last, with the setting on and
     the vault locked, turn it off in the page: quick unlock goes off too.
- **Start at login, ad hoc.** From an ad-hoc bundle `chaveiro autostart enable` writes a
  LaunchAgent; after a logout and login, the agent runs and `chaveiro status` answers.

- **Launch.** Every program starts from the signed bundle. Reports on Developer ID builds
  say macOS honours an embedded profile for the bundle's main executable only, and kills a
  nested program that claims `keychain-access-groups` with `Killed: 9`. If
  `chaveiro-agent --version` is killed (the smoke test fails on the Apple silicon runner
  before that), the agent needs a helper bundle of its own with a profile; until then, set
  no `APPLE_PROVISIONING_PROFILE_BASE64`.
- **Keychain.** `chaveiro status` names "macOS data protection Keychain" when the agent
  carries the entitlement, and "macOS login Keychain" when it does not. After
  `chaveiro vault login`, `security find-generic-password -s chaveiro` finds nothing in the
  login keychain. Upgrading from a build with items in the login keychain moves them on the
  first read; macOS may ask once to let the new signature read them, and an answer of Deny
  makes that read fail until the item is removed or allowed.
- **Start at login.** `chaveiro autostart enable` from `/Applications/Chaveiro.app` says the
  agent needs approval; allow Chaveiro in System Settings > General > Login Items, run
  `chaveiro autostart`, log out and in. `launchctl print
  gui/$(id -u)/io.github.chaveiro-rs.chaveiro.bundled-agent` shows the job. Check that
  `chaveiro autostart disable` leaves a running agent running: `SMAppService` may stop it.
- **Gatekeeper.** `spctl --assess --type execute --verbose /Applications/Chaveiro.app` and
  opening the downloaded `.dmg` in a browser-quarantined state.
- **Screen capture.** With an approval dialog open and a password revealed in the window,
  `screencapture -x /tmp/shot.png` and a screen share in another app show neither of them.
  On macOS 15 and later, also record the screen with a recorder built on ScreenCaptureKit,
  such as OBS Studio's "macOS Screen Capture" source: macOS 15 is reported to ignore a
  `sharingType` of none on some of its paths. Record in `docs/security.md` what it shows.
  With `allow_screen_capture = true` under `[agent]`, approved and reloaded, the next
  dialog and a window opened after it show up in all of them.
- **Secure input.** With a dialog's password field focused,
  `ioreg -l -w 0 | grep kCGSSessionSecureInputPID` names the dialog's PID; click another
  app, then Deny, and it names none. The same goes for the second field of a new
  database password (`chaveiro vault keepass create`), reached with `Enter` in the first
  and focused on its own, for the window's password field in a
  login form and the passphrase of a key file, and for a login form saved with `Enter` in
  its password field, which closes the form under the focused field (gone within a
  second). Quitting the window from the tray with a password field focused leaves none
  behind. A dialog that opens without taking the keyboard, for a request nobody is waiting
  for, names none until you click it.
- **Concealed clipboard.** Copy a password from the window, or with
  `chaveiro vault get --copy`. With an iPhone or another Mac on the same Apple Account and
  Handoff on, paste there: nothing of the secret arrives, while a user name copied the same
  way does. A clipboard manager that follows nspasteboard.org, such as Maccy, lists the
  user name and not the password.
- **Sealed memory.** On Apple silicon or a Mac with a T2 chip, `chaveiro status` shows
  `sealed    yes, under Secure Enclave` and `chaveiro-agent --check` ends with `Memory:
  unlocked secrets would be sealed under Secure Enclave.`; on an Intel Mac without T2 both
  give the system's error and the agent runs with the key pinned. Then look for the
  secrets in a memory image of the agent, with a throwaway vault and key file whose bytes
  you know (the vault's user key, the key file's private seed):
  1. Turn SIP off from Recovery (`csrutil disable`).
  2. The agent calls `ptrace(PT_DENY_ATTACH)` at start, so lldb cannot attach to a
     running one. From a root shell, start it under lldb and skip that call:
     `lldb -- /Applications/Chaveiro.app/Contents/MacOS/chaveiro-agent`, then
     `breakpoint set -n ptrace -C "thread return 0" -G true` and `run`.
  3. Unlock the vault, run a `chaveiro vault get`, and sign once with the key file set to
     `retain`. Interrupt lldb, `process save-core /tmp/chaveiro-agent.core`, `continue`.
  4. Count each known value in the core, as hex:
     `python3 -c 'import sys; print(open(sys.argv[1], "rb").read().count(bytes.fromhex(sys.argv[2])))' /tmp/chaveiro-agent.core <hex>`.
     Expect 0 for each.
  5. `chaveiro vault lock` and `chaveiro ssh lock`, save a second core and count again:
     0. A `chaveiro vault get` after the lock asks for the master password.
  6. Delete the cores, and turn SIP back on.
