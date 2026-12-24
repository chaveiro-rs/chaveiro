#!/usr/bin/env bash
# Builds and checks the AUR package in an Arch container: `aur-check.sh <repository dir>`.
#
# Run as root inside archlinux:base-devel with the repository mounted (read only is fine);
# .github/workflows/package-managers.yml does that. It renders the PKGBUILD from a stand-in
# release (.github/scripts/package_testing/fake_release.py, whose archives hold shell
# scripts for programs), then:
#
#   1. `makepkg --printsrcinfo` must print the .SRCINFO the renderer wrote, byte for byte;
#   2. namcap must report no error on the PKGBUILD and on the built package;
#   3. makepkg builds it from the archive, which checks the SHA-256 in the PKGBUILD;
#   4. the package holds the layout of the .deb and the .rpm and no install-receipt.json;
#   5. pacman installs it, `chaveiro --version` runs and the helpers cannot be read by a user,
#      and pacman removes it.
#
# The builder phase (`aur-check.sh --as-builder ...`) is the same script run as the
# unprivileged user makepkg insists on.
set -euo pipefail

version=0.1.0
repository_name=chaveiro-rs/chaveiro

fail() {
  echo "::error::$*"
  exit 1
}

if [[ ${1:-} == --as-builder ]]; then
  repository=$2
  work=$3
  # The download base ends in /v<version>/ as GitHub's does, so the files go in that directory;
  # file:// makes makepkg fetch the stand-in archives where a real run fetches GitHub's.
  release="$work/downloads/v$version"
  python3 "$repository/.github/scripts/package_testing/fake_release.py" "$release" "$version" > /dev/null
  codes=()
  while IFS= read -r line; do codes+=(--product-code "$line"); done < "$release/PRODUCT-CODES"
  python3 "$repository/.github/scripts/render_package_manifests.py" \
    --version "$version" --repository "$repository_name" --sums "$release/SHA256SUMS" \
    --output-dir "$work/out" --download-base "file://$work/downloads" "${codes[@]}" > /dev/null

  cd "$work/out/aur"
  echo "== makepkg --printsrcinfo against the rendered .SRCINFO"
  makepkg --printsrcinfo > "$work/printed.SRCINFO"
  if ! diff -u .SRCINFO "$work/printed.SRCINFO"; then
    fail "(.SRCINFO): expected the output of makepkg --printsrcinfo | received: the diff above (- is rendered, + is makepkg's)"
  fi

  # namcap prints `<name> E: ...` for an error and `W:` for a warning, and exits 0 either way.
  namcap_errors() {
    local output
    output=$(namcap "$@")
    echo "$output"
    if grep -q ' E: ' <<< "$output"; then
      fail "(namcap $*): expected no error | received: the E: lines above"
    fi
  }
  echo "== namcap PKGBUILD"
  namcap_errors PKGBUILD

  echo "== makepkg"
  makepkg --force --noconfirm --nodeps
  packages=(./*.pkg.tar.zst)
  package=${packages[0]}
  echo "== namcap $package"
  namcap_errors "$package"
  cp "$package" "$work/chaveiro-bin.pkg.tar.zst"
  exit 0
fi

repository=${1:?usage: aur-check.sh <repository dir>}
pacman --sync --refresh --sysupgrade --noconfirm --needed namcap python
useradd --create-home builder
work=/home/builder/work
install -d -o builder -g builder "$work"
su builder --command "bash '$repository/.github/scripts/aur-check.sh' --as-builder '$repository' '$work'"
package="$work/chaveiro-bin.pkg.tar.zst"

echo "== package contents"
listing=$(bsdtar -tvf "$package")
echo "$listing"
if grep -q 'install-receipt' <<< "$listing"; then
  fail "(package): expected no install-receipt.json, which would let the updater replace files pacman owns | received: one in the package"
fi
# The documents are checked in the package and not in the install: the container's pacman
# does not extract /usr/share/doc.
for document in usr/share/licenses/chaveiro-bin/LICENSE usr/share/licenses/chaveiro-bin/THIRD-PARTY-LICENSES.txt \
  usr/share/doc/chaveiro/CHANGELOG.md usr/share/doc/chaveiro/README.md; do
  if ! grep -Eq "^-rw-r--r-- .* $document\$" <<< "$listing"; then
    fail "($document): expected a 0644 file in the package | received: $(grep -F "$document" <<< "$listing" || echo 'not in the package')"
  fi
done

# `expect <path> <mode> <what>`: the mode and owner of a file in the install.
expect() {
  local received
  received=$(stat -c '%a %U:%G' "$1")
  [[ "$received" == "$2 root:root" ]] || fail "($1 mode): expected $2 root:root | received: $received"
}

echo "== install"
pacman --upgrade --noconfirm "$package"
expect /usr/lib/chaveiro 755
for program in chaveiro chaveiro-agent chaveiro-wsl; do
  expect "/usr/lib/chaveiro/$program" 755
  [[ "$(readlink "/usr/bin/$program")" == "../lib/chaveiro/$program" ]] \
    || fail "(/usr/bin/$program): expected a link to ../lib/chaveiro/$program | received: $(ls -ld "/usr/bin/$program")"
done
expect /usr/lib/chaveiro/chaveiro-browser-host 755
for program in chaveiro-prompt chaveiro-gui; do
  expect "/usr/lib/chaveiro/$program" 711
  [[ ! -e "/usr/bin/$program" ]] || fail "(/usr/bin/$program): expected no file | received: $(ls -ld "/usr/bin/$program")"
  if su builder --command "test -r /usr/lib/chaveiro/$program"; then
    fail "(/usr/lib/chaveiro/$program): expected it unreadable by a user | received: readable"
  fi
done
[[ "$(find /usr/lib/chaveiro -mindepth 1 | wc -l)" == 6 ]] \
  || fail "(/usr/lib/chaveiro contents): expected the six programs | received: $(find /usr/lib/chaveiro -mindepth 1 -printf '%f ')"

received=$(su builder --command 'chaveiro --version')
[[ "$received" == "chaveiro $version" ]] || fail "(chaveiro --version): expected chaveiro $version | received: $received"
pacman --query --info chaveiro-bin | grep -E '^(Name|Version|Provides|Conflicts With)'
[[ "$(pacman --query --info chaveiro-bin | sed -n 's/^Provides *: *//p')" == "chaveiro=$version" ]] \
  || fail "(Provides): expected chaveiro=$version | received: $(pacman --query --info chaveiro-bin | sed -n 's/^Provides *: *//p')"

echo "== remove"
pacman --remove --noconfirm chaveiro-bin
[[ ! -e /usr/lib/chaveiro ]] || fail "(/usr/lib/chaveiro): expected it removed with the package | received: $(ls -A /usr/lib/chaveiro)"
echo "AUR package: built, checked, installed and removed."
