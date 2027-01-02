# Installing

A [release](https://github.com/chaveiro-rs/chaveiro/releases) has one archive per system and
processor, an MSI installer for each Windows processor, a `.dmg` for each macOS one, a `.deb`
and an `.rpm` for each Linux one, a `SHA256SUMS` file, the signed manifest the updater reads
(`update-manifest.json` and `.sig`), and a build attestation for each archive, installer,
disk image and package. To build from source instead, follow
[Contributing](../CONTRIBUTING.md) and skip to [Put the programs in
place](#put-the-programs-in-place) (the programs are in `target/release`). The commands
below use `<version>` for the number of the release you download.

| System | Archive |
| --- | --- |
| Windows, x86-64 | `chaveiro-<version>-x86_64-pc-windows-msvc.zip`, `.msi` |
| Windows, ARM64 | `chaveiro-<version>-aarch64-pc-windows-msvc.zip`, `.msi` |
| Linux, x86-64 | `chaveiro-<version>-x86_64-unknown-linux-gnu.tar.gz`, `.deb`, `.rpm` |
| Linux, ARM64 | `chaveiro-<version>-aarch64-unknown-linux-gnu.tar.gz`, `.deb`, `.rpm` |
| macOS, Apple silicon | `chaveiro-<version>-aarch64-apple-darwin.tar.gz`, `.dmg` |
| macOS, Intel | `chaveiro-<version>-x86_64-apple-darwin.tar.gz`, `.dmg` |

The macOS archives are experimental. The code builds and its tests pass on macOS in CI,
and the archives hold the programs in an app bundle, `Chaveiro.app`; the `.dmg` of the
same name holds the app and a link to `/Applications`. A release is signed with a
Developer ID and its `.dmg` is notarized when the maintainer has set the Apple secrets
([Signing the macOS release](macos-signing.md)); without them the bundle is signed ad hoc,
which seals it against damage and names no developer (see [macOS:
Gatekeeper](#macos-gatekeeper)). Start at login registers through `SMAppService` from a
Developer ID signed bundle on macOS 13 or later, and as a LaunchAgent from any other. The
window, the dialog and start at login have not been run under a real macOS login session
in daily use, and neither has the Developer ID path. The Intel build is cross-compiled and
its programs are not run in CI. If anything misbehaves, build from source with `cargo
build --release`.

Each archive holds one directory with the six programs, in the Windows ones also the Linux
listener for WSL (`chaveiro-wsl-linux`), `LICENSE`, `README.md`,
`CHANGELOG.md`, the changes of every release, and `THIRD-PARTY-LICENSES.txt`, the licences
of the libraries built into them. The macOS
archives hold `Chaveiro.app` in place of the programs, with all but `chaveiro-wsl` in
`Chaveiro.app/Contents/MacOS`: the relay serves Windows and Linux only. The bundle has
`LSUIElement` set, so its programs show no Dock icon.

| Program | What it is |
| --- | --- |
| `chaveiro-agent` | The daemon: holds the keys and asks before it signs. |
| `chaveiro` | The command that talks to it. |
| `chaveiro-prompt` | The approval dialog. The agent starts it. |
| `chaveiro-gui` | The password manager [window](window.md). |
| `chaveiro-browser-host` | What a browser starts to reach the agent, for the [browser extension](../extension/README.md). The extension is not in the stores yet. |
| `chaveiro-wsl` | The [WSL](wsl.md) relay on Windows, and its listener inside WSL. |

## Download and verify

With the [GitHub CLI](https://cli.github.com), on Linux x86-64:

```sh
gh release download v<version> --repo chaveiro-rs/chaveiro \
  --pattern 'chaveiro-<version>-x86_64-unknown-linux-gnu.tar.gz' --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify chaveiro-<version>-x86_64-unknown-linux-gnu.tar.gz \
  --repo chaveiro-rs/chaveiro --source-ref refs/tags/v<version>
```

On Windows, in PowerShell, compare the hash with the archive's line in `SHA256SUMS`:

```powershell
(Get-FileHash chaveiro-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
gh attestation verify chaveiro-<version>-x86_64-pc-windows-msvc.zip `
  --repo chaveiro-rs/chaveiro --source-ref refs/tags/v<version>
```

A `.deb` or `.rpm` is checked the same way, with its own file name in both commands:

```sh
gh release download v<version> --repo chaveiro-rs/chaveiro \
  --pattern 'chaveiro-<version>-x86_64-unknown-linux-gnu.deb' --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify chaveiro-<version>-x86_64-unknown-linux-gnu.deb \
  --repo chaveiro-rs/chaveiro --source-ref refs/tags/v<version>
```

The same checks apply to the `.msi` of a Windows release. The checksum shows the download
is intact. The attestation shows the archive, installer or package was built by this
repository's release workflow from that tag, on a GitHub-hosted runner.
`gh attestation verify` needs a GitHub login (`gh auth login`).

### Windows: SmartScreen

The programs and the installer are not code-signed. Windows marks files downloaded from
the internet, and SmartScreen may stop the first start of a marked program or installer
with "Windows protected your PC", and the installer's prompt names the publisher as
unknown. After the checks above, clear the mark on the archive before unpacking it, so the
programs do not inherit it, or on the installer before running it:

```powershell
Unblock-File chaveiro-<version>-x86_64-pc-windows-msvc.zip
Unblock-File chaveiro-<version>-x86_64-pc-windows-msvc.msi
```

### macOS: Gatekeeper

`codesign --display --verbose=2 Chaveiro.app` says how the bundle is signed: an
`Authority=Developer ID Application` line and a `TeamIdentifier` mean a Developer ID, and
`Signature=adhoc` means none. A Developer ID signed bundle from a notarized `.dmg` opens
without any of this; `spctl --assess --type execute --verbose Chaveiro.app` says whether
Gatekeeper accepts it.

A bundle signed ad hoc, not with a Developer ID, and not notarized, is blocked by
Gatekeeper on the first start of a downloaded copy. A browser marks its downloads with the
`com.apple.quarantine` attribute; `gh release download` does not, and an archive fetched
that way needs none of this. After the checks above, either clear the mark on the archive
before unpacking it, so the programs do not inherit it:

```sh
xattr -d com.apple.quarantine chaveiro-<version>-aarch64-apple-darwin.tar.gz
```

or clear it on the unpacked programs with `xattr -dr com.apple.quarantine <directory>`.
The alternative is to try to open each program once, then choose Open Anyway in System
Settings, Privacy & Security; for a program with a window, right-click it in Finder and
choose Open.

The bundle's signature, ad hoc or not, carries the hardened runtime, which keeps a program
with the debugger entitlement from reading the agent's memory; `codesign --display
--verbose=2` shows `runtime` among its `flags`. Programs built from source have no such
signature. Sign them ad hoc with it before putting them in place:

```sh
codesign --force --sign - --options runtime target/release/chaveiro target/release/chaveiro-agent target/release/chaveiro-browser-host target/release/chaveiro-gui target/release/chaveiro-prompt
```

## Install a Linux package

On Debian, Ubuntu and the systems that use `apt`, and on Fedora, RHEL and the systems that
use `dnf`, the `.deb` or `.rpm` is the closed install that [Installing the programs where
you cannot read them](security.md#installing-the-programs-where-you-cannot-read-them)
describes, installed by one command. After the checks above:

```sh
sudo apt install ./chaveiro-<version>-x86_64-unknown-linux-gnu.deb
sudo dnf install ./chaveiro-<version>-x86_64-unknown-linux-gnu.rpm
```

Then go on to [First run](#first-run). The two packages install the same files:

| Path | Mode and owner | What it is |
| --- | --- | --- |
| `/usr/lib/chaveiro/chaveiro`, `chaveiro-agent`, `chaveiro-wsl` | `0755 root:root` | The command, the agent and the WSL relay. |
| `/usr/lib/chaveiro/chaveiro-browser-host` | `0755 root:root` | What a browser starts for the extension. |
| `/usr/lib/chaveiro/chaveiro-prompt`, `chaveiro-gui` | `0711 root:root` | The dialog and the window: you can run them and not read them. |
| `/usr/bin/chaveiro`, `chaveiro-agent`, `chaveiro-wsl` | links | To the programs in `/usr/lib/chaveiro`. The agent and `chaveiro autostart` follow them there, so the dialog and the window are found beside the real file. |
| `/usr/share/doc/chaveiro/` | `0644 root:root` | `LICENSE`, `CHANGELOG.md` and `THIRD-PARTY-LICENSES.txt`, and in the `.deb` a `copyright` file that cargo-deb adds. |

The package needs glibc 2.35 or later and nothing else. The libraries the dialog and the
window load are the *recommended* packages of the `.deb` and the weak dependencies of the
`.rpm`: `apt` and `dnf` install them unless told not to
(`--no-install-recommends`, `--setopt=install_weak_deps=False`), and a machine with no
graphical session can do without them, as [Linux: system libraries](#linux-system-libraries)
says. The package runs no script and installs no systemd unit: it does not start, stop or
restart the agent, and start at login stays `chaveiro autostart enable`, which registers
`/usr/lib/chaveiro/chaveiro-agent`.

There is no apt or dnf repository. `apt` and `dnf` do not see a new release: download it
from the releases page and install it the same way, which replaces the files. An agent that
is running was started from the old files: run `chaveiro stop` and start it again to use
the new ones (see [Upgrade](#upgrade)). The package of a pre-release such as `0.2.0-beta.1`
has the version `0.2.0~beta.1`, which `apt` and `dnf` sort before `0.2.0`, so installing the
release upgrades the pre-release.

## Install with a package manager

Once the maintainer has published them (they follow the first stable release, and a
pre-release is never in them), a package manager installs the release's own files:

| System | Install | Update |
| --- | --- | --- |
| macOS | `brew install --cask chaveiro-rs/tap/chaveiro` | `brew upgrade --cask chaveiro-rs/tap/chaveiro` |
| Arch Linux | `yay -S chaveiro-bin`, or any AUR helper, or `makepkg -si` in a clone of the AUR repository | the same helper, or `makepkg -si` again |
| Windows | `winget install chaveiro-rs.chaveiro` | `winget upgrade chaveiro-rs.chaveiro` |

The package manager owns what it installed. The AUR package leaves no `install-receipt.json`,
and the cask's app, which has one, is recognised by the cask's entry in the Caskroom, so in
both cases chaveiro does not replace its own files and only says that an update exists
(`chaveiro update apply` says to run `brew upgrade`); update with the command above, then run
`chaveiro stop` and start the agent again, as in [Upgrade](#upgrade). The winget package is
the same MSI the updater installs: `chaveiro update apply` upgrades it in place through
Windows Installer, and winget then lists the new version, as the MSI registers it in Apps
& features.
Uninstalling is the manager's too: `brew uninstall --cask chaveiro`, `sudo pacman -R
chaveiro-bin`, `winget uninstall chaveiro-rs.chaveiro`. Run `chaveiro autostart disable`
first, as in [Uninstall](#uninstall).

- **Homebrew** loads a third-party tap only once you trust it; installing by the full name
  above trusts just that cask. The app is not notarized yet, so macOS blocks the first start
  as it does for the archive: see [macOS: Gatekeeper](#macos-gatekeeper). The cask prints
  the way through. `brew upgrade` takes the new release as it does any cask.
- **The AUR package** (`chaveiro-bin`) installs the Linux `.tar.gz` of the release in the
  layout of the [Linux packages](#install-a-linux-package), after `makepkg` checks it against
  the SHA-256 in the PKGBUILD. Read the PKGBUILD before you build, as you would any AUR
  package. It provides and conflicts with `chaveiro`. The graphical libraries are optional
  dependencies, from the Arch row of [Linux: system libraries](#linux-system-libraries).
- **winget** installs the [MSI](#windows-installer-msi), per machine and with an
  administrator prompt, and upgrades it the way the MSI upgrades itself. The MSI is not
  signed yet: see [Windows: SmartScreen](#windows-smartscreen).

[Publishing to Homebrew, the AUR and winget](packaging.md) is for the maintainer.

## Put the programs in place

Keep the programs together in one directory: the agent starts the dialog and the
window from its own directory, and `chaveiro autostart` registers the agent found beside
`chaveiro`. On macOS that directory is `Chaveiro.app/Contents/MacOS`.

On Linux, `~/.local/bin` is on the `PATH` of most distributions:

```sh
tar -xzf chaveiro-<version>-x86_64-unknown-linux-gnu.tar.gz
install -m 0755 chaveiro-<version>-x86_64-unknown-linux-gnu/chaveiro* ~/.local/bin/
install -m 0644 chaveiro-<version>-x86_64-unknown-linux-gnu/install-receipt.json ~/.local/bin/
```

The last line is optional. `install-receipt.json` says the install came from this archive,
which is what lets `chaveiro update apply` replace the programs
([Upgrade](#upgrade)); without it, the update commands leave the install alone.

A directory that your own programs can write lets one of them replace the dialog or the
window, which the agent trusts. `chaveiro-agent --check` and `chaveiro status` warn when
yours is one. For an install that is closed on Linux, put the programs in a directory
owned by root, with the two helpers executable but not readable by you; see
[Installing the programs where you cannot read them](security.md#installing-the-programs-where-you-cannot-read-them).

On macOS, move `Chaveiro.app` out of the unpacked archive to `/Applications`, or to
`~/Applications`, and link the command into a directory on your `PATH` such as
`~/.local/bin` (create it first if needed):

```sh
tar -xzf chaveiro-<version>-aarch64-apple-darwin.tar.gz
sudo mv chaveiro-<version>-aarch64-apple-darwin/Chaveiro.app /Applications/
mkdir -p ~/.local/bin
ln -s /Applications/Chaveiro.app/Contents/MacOS/chaveiro ~/.local/bin/chaveiro
```

From the `.dmg`, drag `Chaveiro.app` onto the `Applications` link in place of the first two
commands, then link `chaveiro` as shown.

Link `chaveiro` only. The agent and the programs it starts stay in the bundle, and the
command finds them through the link: it follows the link to the bundle before it looks
for the agent beside itself. Start the agent from the bundle too, as `chaveiro autostart
enable` does, and not from a copy elsewhere: it starts the dialog and the window from
its own directory. The bundle's main program is the window, `chaveiro-gui`.

On Windows, use the [installer](#windows-installer-msi), or the archive in a directory of
your own such as `%LOCALAPPDATA%\Programs\chaveiro`, added to your user `PATH`:

```powershell
Expand-Archive chaveiro-<version>-x86_64-pc-windows-msvc.zip -DestinationPath $env:TEMP\chaveiro
$dir = "$env:LOCALAPPDATA\Programs\chaveiro"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $env:TEMP\chaveiro\chaveiro-<version>-x86_64-pc-windows-msvc\*.exe $dir
Copy-Item $env:TEMP\chaveiro\chaveiro-<version>-x86_64-pc-windows-msvc\install-receipt.json $dir
Copy-Item $env:TEMP\chaveiro\chaveiro-<version>-x86_64-pc-windows-msvc\chaveiro-wsl-linux $dir
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ";$dir", 'User')
```

`install-receipt.json` says the programs came from the zip. A zip install is not replaced in
place, and with the receipt the update commands say so and name the MSI
([Upgrade](#upgrade)); without it they only say that they do not know where the install came
from.

### Windows installer (MSI)

The `.msi` installs the six programs, the Linux listener for WSL, `LICENSE`, `README.md`, `CHANGELOG.md` and
`THIRD-PARTY-LICENSES.txt` into `C:\Program Files\chaveiro` for every user of the machine,
and adds that directory to the machine `PATH`. It asks for administrator rights. Double-click
it, or from an elevated PowerShell:

```powershell
msiexec /i chaveiro-<version>-x86_64-pc-windows-msvc.msi /qn /l*v $env:TEMP\chaveiro-install.log
```

- **Why Program Files.** Only an administrator can write there, so no program running as
  you can replace the dialog or the window between the agent's check and its start. See
  [Replacing a program after the start](security.md#replacing-a-program-after-the-start).
  The wizard does not offer another directory. `INSTALLFOLDER=<directory>` on the
  command line does, and then that directory's own permissions apply.
- **No per-user state.** The installer writes nothing under your account: no `Run` value,
  no configuration. Run `chaveiro autostart enable` from a new terminal to start the agent
  at login.
- **The WSL relay is running.** Windows' Restart Manager finds it. The wizard lists it and
  offers to close it, and a quiet install closes it. The install schedules no reboot.
  `chaveiro update apply` has it close nothing, since that command is one of the programs
  itself. Only what belongs to the agent ends with it: its window and tray icon, which
  `chaveiro gui` opens again, and the browser host. A relay, or a `chaveiro-gui` you started
  by hand, goes on in the old version until you start it again.
- **The agent is running.** The installer stops it, with the installed `chaveiro stop
  --force`, before it replaces the programs of an upgrade, a repair or an uninstall. The
  agent restricts access to its own process, so Restart Manager cannot see it; the installer
  asks it through the [control channel](security.md#the-control-channel) instead, as you
  would, and leaves its access list alone. The agent locks its keys and exits, so keys
  you had unlocked are locked again; the command ends the process only when it does not
  answer. Start the new agent afterwards: it is not started for you, since an installer
  running with administrator rights would start it with them. Run `chaveiro-agent` from a
  new terminal, or log out and in if you enabled `chaveiro autostart`. Until then,
  `chaveiro status` says the agent is not running.
  - The installer runs the command as the account that runs it, and the agent's pipe admits
    that account only. Run the installer from your own account and accept the elevation
    prompt. If you give another administrator's credentials instead, that account is
    the one that asks, finds no agent and leaves yours running the old programs:
    `chaveiro status` then says an update is installed and the agent needs a restart, and
    a dialog or window the upgrade changed is refused as `helper-changed`. Run
    `chaveiro stop` as yourself, then start the agent.
  - A failed stop does not fail the install. The installer's log (`/l*v`) has the lines
    `WixQuietExec:` with the command, what it printed (in your language, accents as
    written: the command is run with `--ansi-code-page`) and its exit status. The command
    comes from the installed `chaveiro.exe`: an install in another directory than the new
    one (`INSTALLFOLDER`), or a damaged one, has none to run, and the log says so.
    In both cases stop the agent yourself first.
- **Upgrade.** Run the newer `.msi`. It replaces the older one, whatever its location was.
  An older version cannot be installed over a newer one; uninstall first.
- **Pre-releases.** An MSI version has three numeric fields, so Apps & features shows
  `0.2.0` for `0.2.0-beta.1`; `chaveiro --version` has the whole version. To Windows
  Installer, the pre-releases of 0.2.0 and 0.2.0 itself are the same version: each replaces
  the one that is installed, an older pre-release over a newer one included. `chaveiro
  update` compares the whole version and never goes back.
- **Unsigned.** See [Windows: SmartScreen](#windows-smartscreen).

### Linux: system libraries

The programs need glibc 2.35 or later: Ubuntu 22.04, Debian 12, Fedora 36, RHEL 10 and
newer. `chaveiro`, `chaveiro-agent`, `chaveiro-browser-host` and `chaveiro-wsl` need nothing
else. The `.deb` and `.rpm` packages list the packages below as recommended, so the package
manager installs them with chaveiro.

The dialog and the window link fontconfig and load the X11 or Wayland libraries when they
open. A desktop has them already. A machine with no graphical session does not need them:
the agent asks in the terminal there, as
[Without a graphical session](command-line.md#without-a-graphical-session) describes.

| Family | Packages |
| --- | --- |
| Debian, Ubuntu | `libfontconfig1 libx11-6 libx11-xcb1 libxcursor1 libxi6 libxkbcommon0 libxkbcommon-x11-0 libwayland-client0` |
| Fedora, RHEL | `fontconfig libX11 libX11-xcb libXcursor libXi libxkbcommon libxkbcommon-x11 libwayland-client` |
| Arch | `fontconfig libx11 libxcursor libxi libxkbcommon libxkbcommon-x11 wayland` |

If you use a vault, the agent keeps its session tokens and API key in the Secret Service
when a provider (GNOME Keyring, KWallet or KeePassXC) answers on your session bus and its
default collection is unlocked. That needs no package from chaveiro and no setting: a
desktop session has one. Without a provider, with no session bus (a server, a plain
`ssh` login) or with a keyring still locked when the agent starts, the agent keeps them in
files under `~/.local/state/chaveiro/credentials/` that only you can read, and does not
ask the keyring to unlock. `chaveiro status` shows which store is in use.
[The vault](security.md#the-vault) says what each protects.

## First run

Create the folder and describe a key in the [configuration](configuration.md)
(nothing creates them for you), check it, then start the agent and point `ssh` at it:

The file is `~/.config/chaveiro/config.toml` on Linux, `~/Library/Application
Support/chaveiro/config.toml` on macOS and `%APPDATA%\chaveiro\config.toml` on Windows:

```sh
mkdir -p ~/.config/chaveiro                                       # Linux
mkdir -p ~/Library/Application\ Support/chaveiro                  # macOS
New-Item -ItemType Directory -Force $env:APPDATA\chaveiro         # Windows, in PowerShell
```

Then, from any system with the file written:

```sh
chaveiro-agent --check  # prints what is wrong with the file; exit status 0 if nothing is
chaveiro-agent &
chaveiro ssh setup      # prints the lines for ~/.ssh/config, SSH_AUTH_SOCK and git
```

`ssh` follows the `IdentityAgent` line `ssh setup` prints, but `ssh-add` reads only
`SSH_AUTH_SOCK`. Set the variable to the path `ssh setup` shows before you check the keys,
or `ssh-add -l` lists another agent's keys (on Windows, the OpenSSH service's) or fails to
connect:

```sh
export SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock    # the path ssh setup printed
ssh-add -l              # the keys the agent serves
```

On Windows, `setx SSH_AUTH_SOCK \\.\pipe\chaveiro-<user>-agent` sets it for terminals opened
afterwards: open a new one before `ssh-add -l`. Run `chaveiro-agent` without the `&`: it
opens no console window and returns at once. It has no console to print to either, so
`chaveiro-agent --check` takes the one of the terminal it runs in, which `cmd.exe` and
PowerShell do not wait for; see [Checking the
configuration](command-line.md#checking-the-configuration) for `start /wait` and `| Out-Host`.

If the agent stops at once, its errors are in `agent.log` in the state directory
(`%LOCALAPPDATA%\chaveiro\` on Windows, `~/.local/state/chaveiro/` on Linux,
`~/Library/Logs/chaveiro/` on macOS) and in `journalctl --user -u chaveiro-agent` on Linux,
when systemd started it.

## Start at login

```sh
chaveiro autostart enable
```

It registers the agent beside `chaveiro`: a systemd user unit on Linux, a LaunchAgent in
`~/Library/LaunchAgents` on macOS, a `Run` entry under the current user on Windows. Run it
again after moving the programs. On macOS, the agent that starts is the one inside
`Chaveiro.app` when you run `chaveiro` from the bundle, directly or through the link above.
Clear the quarantine mark first (see [macOS: Gatekeeper](#macos-gatekeeper)): nobody is
there to choose Open Anyway when launchd starts the agent at login. Run `enable` again
after moving `Chaveiro.app`. From a Developer ID signed `Chaveiro.app` on macOS 13 or
later, `enable` registers a login item with `SMAppService` instead of the LaunchAgent, and
macOS holds it back until you allow Chaveiro in System Settings > General > Login Items;
`enable` and `chaveiro autostart` say so while it is waiting.
[Starting at login](command-line.md#starting-at-login) has the details.

For WSL, run `chaveiro wsl install` on Windows; [WSL](wsl.md) describes the setup.

## Upgrade

With the [MSI](#windows-installer-msi), run the newer one: it stops a running agent, and you
start the new one afterwards (`chaveiro-agent`, or log out and in with autostart enabled).
Otherwise stop the agent, replace the programs in the same directory, and start it again:

```sh
chaveiro stop
# replace the files
chaveiro-agent &        # or log out and in, with autostart enabled
```

A [Linux package](#install-a-linux-package) replaces the files itself: install the newer
one with `apt` or `dnf`, as above, and then run `chaveiro stop` and start the agent again.
An install from a [package manager](#install-with-a-package-manager) updates with that
manager, and then the same restart.

To find out whether a newer release exists, run `chaveiro update check`; the agent does it
once a day and `chaveiro status` says when one is waiting. `chaveiro update stage`
downloads the release for this install and checks it against the signed manifest, without
installing it, and `chaveiro update apply` installs what `stage` downloaded: it checks the
file again, asks (unless you pass `--yes`), stops the agent, replaces the programs and starts
the agent again, locked. Checking can be turned off with `[update] check = false`
([configuration](configuration.md#update)).

`stage` and `apply` work on an install that came from one of the release packages and says
so in an `install-receipt.json` next to the programs ([Updates](command-line.md#updates)):
the Linux archive in a directory you can write, the macOS app, and the MSI on Windows. A
Linux package from `apt` or `dnf`, a build from source and a copy without the receipt are
updated the way they were installed. The Windows `.zip` is not replaced in place, because
Windows keeps a running program locked: use the MSI, or unpack the new archive yourself.

## Uninstall

While the agent runs:

```sh
chaveiro browser setup --undo   # if you set up a browser
chaveiro vault logout       # if you logged in: removes the session, API key (from the keyring or the files) and offline copy
chaveiro autostart disable
chaveiro stop
```

Inside WSL, `chaveiro-wsl uninstall`. Then delete the programs, or remove a Linux package
(`sudo apt remove chaveiro`, `sudo dnf remove chaveiro`), or uninstall the MSI from
Settings > Apps or with `msiexec /x <the .msi> /qn`; that removes the programs and the
`PATH` entry, and stops a running agent first. It cannot reach the `Run` value of each user, which
is why `chaveiro autostart disable` comes first: a value left behind starts nothing, and
a later install's `chaveiro autostart` and agent log name the program that is missing. The configuration, the audit
log and the vault cache stay until you delete them; their
[locations](configuration.md#locations) are:

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Configuration | `~/.config/chaveiro/` | `~/Library/Application Support/chaveiro/` | `%APPDATA%\chaveiro\` |
| Audit log and vault cache | `~/.local/state/chaveiro/`, `~/.cache/chaveiro/` | `~/Library/Logs/chaveiro/`, `~/Library/Caches/chaveiro/` | `%LOCALAPPDATA%\chaveiro\` |
