# Publishing to Homebrew, the AUR and winget

For the maintainer. After a stable release is published and its feed is live
([Signing and publishing a release](release-signing.md)), the same files go to three package
managers. The repository renders them; **a person publishes them, with their own account**.
No workflow here has a token for a tap, the AUR or winget-pkgs, and none is meant to.

| System | Package | Rendered file | Goes to |
| --- | --- | --- | --- |
| Homebrew | cask `chaveiro` | `homebrew/Casks/chaveiro.rb` | the tap `chaveiro-rs/homebrew-tap`, in `Casks/` |
| Arch (AUR) | `chaveiro-bin` | `aur/PKGBUILD`, `aur/.SRCINFO` | `ssh://aur@aur.archlinux.org/chaveiro-bin.git` |
| winget | `chaveiro-rs.chaveiro` | `winget/manifests/c/chaveiro-rs/chaveiro/<version>/` | `manifests/c/chaveiro-rs/chaveiro/<version>/` in a fork of `microsoft/winget-pkgs` |

Each one installs the release's own files: the `.dmg` (Homebrew), the Linux `.tar.gz` (AUR)
and the `.msi` (winget). The hashes come from the release's `SHA256SUMS`. Only a stable
release is rendered: the MSI of a pre-release does not exist, and none of the three has a
use for the suffix.

## Render the files

CI renders them on a full run of a stable version (a tag, or the pull request that changes
the workspace version) and keeps them as the `package-manager-files` artifact of the
`release` run. They are not assets of the draft: [`sign-release.sh`](release-signing.md)
holds the draft to the files that `SHA256SUMS` and the build attestations cover.

To render from the published release instead, on a machine with `msitools` (Debian and
Ubuntu: `apt install msitools`) or with the ProductCodes at hand:

```sh
work=$(mktemp -d)
gh release download v0.1.0 --repo chaveiro-rs/chaveiro --dir "$work" \
  --pattern SHA256SUMS --pattern '*.msi'
(cd "$work" && sha256sum --check --ignore-missing SHA256SUMS)
python3 .github/scripts/render_package_manifests.py --version 0.1.0 \
  --repository chaveiro-rs/chaveiro --sums "$work/SHA256SUMS" --msi-dir "$work" \
  --output-dir "$work/out"
```

The script checks each MSI against its line in `SHA256SUMS` before it reads the MSI's
ProductCode, so the code is that of the file winget will download. Without `msitools`, give
the codes yourself with `--product-code x64={GUID} --product-code arm64={GUID}` instead of
`--msi-dir`. In PowerShell, from a downloaded MSI:

```powershell
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @((Resolve-Path chaveiro-0.1.0-x86_64-pc-windows-msvc.msi).Path, 0))
$view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @("SELECT Value FROM Property WHERE Property = 'ProductCode'"))
$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
$record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
$record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1)
```

A package whose files were wrong needs the same version again: `--pkgrel 2` renders the AUR
package with its release bumped. Homebrew and winget have no equivalent; fix and bump the
version.

## Homebrew

One time: create the repository `chaveiro-rs/homebrew-tap`. Brew calls it `chaveiro-rs/tap`.

For each release: copy `homebrew/Casks/chaveiro.rb` to `Casks/chaveiro.rb` of the tap,
commit, push. Then, on a Mac with the tap added, `brew audit --cask --online
chaveiro-rs/tap/chaveiro` and `brew install --cask chaveiro-rs/tap/chaveiro`, and start
`Chaveiro.app` once.

Decisions the cask carries, and why:

- **A tap, not `homebrew/cask`.** Homebrew deprecated casks that fail Gatekeeper checks in
  5.0.0 and set September 2026 to disable them in `homebrew/cask`
  ([5.0.0](https://brew.sh/2025/11/12/homebrew-5.0.0/),
  [6.0.0](https://brew.sh/2026/06/11/homebrew-6.0.0/)). The app is signed ad hoc and not
  notarized until [#48](https://github.com/chaveiro-rs/chaveiro/issues/48) is done, so the
  official repository would refuse it. A tap is not subject to that. Once the `.dmg` is
  notarized, submit the cask to `homebrew/cask` and retire the tap.
- **No bypass.** Brew puts the quarantine mark on the app and has deprecated
  `--no-quarantine`; Homebrew 7 also deprecates the cask hooks (`preflight`, `postflight`),
  with warnings for third-party taps. The cask has no hook. Its `caveats` tell the user to
  choose Open Anyway in System Settings > Privacy & Security. When #48 lands, render with
  `--macos-notarized` (and pass it in the `release.yml` step) and the caveat goes.
- **Tap trust.** Homebrew 6 loads nothing from a third-party tap until the user trusts it.
  `brew install --cask chaveiro-rs/tap/chaveiro` trusts only that cask
  ([Tap Trust](https://docs.brew.sh/Tap-Trust)); say so in the tap's README.
- **No `auto_updates true`.** The issue proposed it, since the app updates itself. The
  updater of [#191](https://github.com/chaveiro-rs/chaveiro/issues/191) does not replace a
  cask's app, though the disk image's app carries `install-receipt.json` like every macOS
  app (it is written before the signature seals the bundle, and a signed bundle is not
  changed after signing, so the disk image cannot have a bundle of its own without a second
  signing and notarization). Instead `chaveiro update stage` and `apply` look for the
  cask's entry, `<Caskroom>/chaveiro/<version>/Chaveiro.app`, the link brew leaves to the
  app it moved into the applications directory (or the command the cask links in
  `<prefix>/bin`), and refuse when it leads to the app they run from, saying to run `brew upgrade` (`crates/chaveiro-update/src/managed.rs`). With
  `auto_updates true`, `brew upgrade` skips the cask, so nothing would update it.
- **Only `chaveiro` is linked.** The agent and the programs it starts stay in the bundle, as
  [Put the programs in place](install.md#put-the-programs-in-place) says.
- **`livecheck`** follows the latest GitHub release, which is never a pre-release.

## AUR

One time: an AUR account with your SSH public key, then `git clone
ssh://aur@aur.archlinux.org/chaveiro-bin.git` (it is empty until the first push). The
package provides and conflicts with `chaveiro`, which stays free for a source package.

For each release, on Arch:

```sh
cd chaveiro-bin
cp "$work/out/aur/PKGBUILD" "$work/out/aur/.SRCINFO" .
makepkg --printsrcinfo | diff - .SRCINFO     # no output
namcap PKGBUILD
makepkg --force && namcap ./*.pkg.tar.zst
git add PKGBUILD .SRCINFO
git commit -m 'Update to 0.1.0'
git push                                     # the branch is master
```

`.SRCINFO` is written by the renderer and compared with `makepkg --printsrcinfo` in CI, so
the diff above is only a second look. The package:

- installs the files of the release's `.tar.gz` by name: the programs in `/usr/lib/chaveiro`
  (the dialog and the window `0711`), links in `/usr/bin`, the licences in
  `/usr/share/licenses/chaveiro-bin` and the changelog and README in
  `/usr/share/doc/chaveiro`, the layout of the `.deb` and `.rpm`. Anything else in the archive
  is left out on purpose, `install-receipt.json` included: with it, the updater would replace
  files that pacman owns.
- keeps the binaries as released (`!strip`), so what is installed is what the attestation
  covers. The download is checked against the SHA-256 in the PKGBUILD, which comes from
  `SHA256SUMS`.
- lists the graphical libraries as `optdepends`, as the `.deb` recommends them: a machine
  with no graphical session does without them.

## winget

One time: fork `microsoft/winget-pkgs`.

For each release, on Windows, with the fork cloned:

```powershell
Copy-Item -Recurse "$work\out\winget\manifests\c\chaveiro-rs" manifests\c\ -Force
winget validate --manifest manifests\c\chaveiro-rs\chaveiro\0.1.0
winget settings --enable LocalManifestFiles
winget install --manifest manifests\c\chaveiro-rs\chaveiro\0.1.0
chaveiro --version
winget uninstall chaveiro-rs.chaveiro
```

Run the install in a disposable machine or Windows Sandbox: it installs into Program Files
and asks for administrator rights. Then branch, commit and open the pull request against
`microsoft/winget-pkgs`.

The installer manifest names both architectures' MSI, its SHA-256 and its `ProductCode`, and
the `UpgradeCode` that never changes (`packaging/windows/chaveiro.wxs`), so winget finds an
older install of the same product. The MSI is per machine and unsigned until
[#192](https://github.com/chaveiro-rs/chaveiro/issues/192); the pull request's validation
runs it, and an unsigned installer may be flagged there. winget and the updater install the
same MSI, so either can upgrade the other's install. After `chaveiro update apply`, Windows
Installer's own registration (Apps & features) holds the new `DisplayVersion` and the new
`ProductCode`, and winget finds the product through the `UpgradeCode`, so `winget list` shows
the version the updater installed and `winget upgrade` offers nothing until a newer release.

## After publishing

Each manager updates what it installed: `brew upgrade --cask chaveiro-rs/tap/chaveiro`, an
AUR helper or `makepkg`, `winget upgrade chaveiro-rs.chaveiro`. As with the [Linux
packages](install.md#install-a-linux-package), a running agent keeps the old programs until
`chaveiro stop` and a new start.

[`install.md`](install.md#install-with-a-package-manager) lists the three for users. Update
it, and this page, when a package has a different name or a repository moves.

## What CI checks

`.github/workflows/package-managers.yml` runs on a pull request that touches the templates,
the renderer or the workflow, from a stand-in release (no real release is involved, and no
secret):

| Job | Where | What |
| --- | --- | --- |
| `render-tests` | Ubuntu | the renderer's unit tests, including reading the ProductCode of an MSI built with `wixl` |
| `homebrew` | Ubuntu, Homebrew | `ruby -c`, `brew style` and `brew audit --cask --strict` on the cask in a scratch tap |
| `aur` | `archlinux:base-devel` | `makepkg --printsrcinfo` equal to the rendered `.SRCINFO`; `namcap` with no error on the PKGBUILD and the package; `makepkg` from the stand-in archive; the layout and modes; `pacman -U`, `chaveiro --version` and `pacman -R` |
| `winget` | Windows | `winget validate` on the three manifests |

No job takes a macOS runner. What they cannot check: that the real `.dmg` opens on a Mac
and that winget-pkgs accepts the package. Those are the steps above.

## Not done

Automating the version bump on `release: published` needs a token that can push to the tap, an
AUR SSH key and a token for a winget-pkgs fork. A workflow that holds them could publish a
package nobody reviewed, which is what [release signing](release-signing.md) keeps out of CI
for the update feed. It is left to the maintainer to decide, and the checklist in
[#193](https://github.com/chaveiro-rs/chaveiro/issues/193) lists the accounts.
