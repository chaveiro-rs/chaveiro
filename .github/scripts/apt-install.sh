#!/usr/bin/env bash
# Installs Ubuntu packages on a CI runner: `apt-install.sh <package>...`.
#
# Some ubuntu-latest images have started with only Microsoft's apt repository configured,
# so `apt-get install` found no Ubuntu package at all. When no Ubuntu archive is
# configured, this adds the one for the runner's release and architecture first.
set -euo pipefail

if ! grep -rqs 'ubuntu\.com/ubuntu' /etc/apt/sources.list /etc/apt/sources.list.d/; then
  # The runner's own file, not part of the repository.
  # shellcheck source=/dev/null
  codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
  # amd64 is served from the main archive, every other architecture from ports.
  if [ "$(dpkg --print-architecture)" = amd64 ]; then
    archive=http://archive.ubuntu.com/ubuntu
  else
    archive=http://ports.ubuntu.com/ubuntu-ports
  fi
  echo "::warning::no Ubuntu apt source on this runner; adding $archive for $codename"
  sudo tee /etc/apt/sources.list.d/ubuntu-archive.sources > /dev/null <<EOF
Types: deb
URIs: $archive
Suites: $codename $codename-updates $codename-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
fi

if ! sudo apt-get update; then
  # A source the image added (Microsoft's, for one) can break on its own side, and nothing
  # installed here comes from it. Drop every source outside the Ubuntu archive for this run
  # and try once more; a broken Ubuntu archive still fails below.
  dropped=()
  for source in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -e "$source" ] || continue
    if ! grep -qs 'ubuntu\.com/ubuntu' "$source"; then
      sudo mv "$source" "$source.dropped-by-apt-install"
      dropped+=("$source")
    fi
  done
  if [ "${#dropped[@]}" -eq 0 ]; then
    echo "::error::apt-get update failed and every source is the Ubuntu archive"
    exit 1
  fi
  echo "::warning::apt-get update failed; retrying without ${dropped[*]}"
  sudo apt-get update
fi
# Marks what the install is about to change in the library directory.
installed_after=$(mktemp)
sudo apt-get install --yes --no-install-recommends "$@"

# yeslogic-fontconfig-sys says `rerun-if-changed=/usr/lib/<multiarch>`, and cargo scans that
# directory for anything newer than its last run. The install above touches it, so its
# build script, and Slint's font stack after it, ran again in every job despite a full cache
# hit. The libraries are linked by name, so dating back what the install changed alters no
# build output.
# The multiarch triple: x86_64-linux-gnu or aarch64-linux-gnu on the runners.
libdir=/usr/lib/$(uname -m)-linux-gnu
sudo find "$libdir" -newer "$installed_after" -exec touch -h -d '2000-01-01T00:00:00Z' {} +
rm -f "$installed_after"
