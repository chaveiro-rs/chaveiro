#!/usr/bin/env bash
# Proves a pre-release tag does not break the packages:
# `linux-package-check-prerelease.sh <target> <programs-directory>`.
#
# Builds the packages for several pre-release versions and for 0.2.0 from the same programs,
# with packaging/linux/build-packages.sh as a release does, and checks that the version
# inside each package is the one package-version.sh gives (`0.2.0~beta.1`, which rpm
# accepts and `0.2.0-beta.1` it would not) and that each pre-release sorts below the release
# in dpkg and in rpm, so an upgrade from the beta to the release is an upgrade. cargo-deb
# would guess the version of `0.2.0-beta` and `0.2.0-1` as `0.2.0-beta-1`, which sorts
# above the release; those two are built on purpose.
# The programs stay as they are; only the version in the metadata changes.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: linux-package-check-prerelease.sh <target> <programs-directory>" >&2
  exit 2
fi
target=$1
programs_directory=$2
repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# Version, then the version inside the packages.
cases=(
  "0.2.0-beta.1 0.2.0~beta.1-1"
  "0.2.0-beta 0.2.0~beta-1"
  "0.2.0-rc 0.2.0~rc-1"
  "0.2.0-1 0.2.0~1-1"
  "0.2.0 0.2.0-1"
)
for entry in "${cases[@]}"; do
  read -r version _ <<< "$entry"
  "$repository/packaging/linux/build-packages.sh" "$target" "$programs_directory" "$version" "$scratch/$version" > /dev/null
done

deb_version() { dpkg-deb --field "$scratch/$1/chaveiro-$1-$target.deb" Version; }
rpm_version() {
  rpm --dbpath "$scratch/db" --query --package --queryformat '%{VERSION}-%{RELEASE}' \
    "$scratch/$1/chaveiro-$1-$target.rpm"
}

failed=0
for entry in "${cases[@]}"; do
  read -r version expected <<< "$entry"
  for format in deb rpm; do
    received=$("${format}_version" "$version")
    if [[ "$received" != "$expected" ]]; then
      echo "::error::(version of the $version .$format): expected $expected | received: $received"
      failed=1
    fi
  done
  if [[ "$version" == 0.2.0 ]]; then
    continue
  fi
  if ! dpkg --compare-versions "$(deb_version "$version")" lt "$(deb_version 0.2.0)"; then
    echo "::error::(dpkg order of $version): expected $(deb_version "$version") below $(deb_version 0.2.0) | received: not below"
    failed=1
  fi
  order=$(rpm --eval "%{lua: print(rpm.vercmp('$(rpm_version "$version")', '$(rpm_version 0.2.0)'))}")
  if [[ "$order" != -1 ]]; then
    echo "::error::(rpm order of $version): expected $(rpm_version "$version") below $(rpm_version 0.2.0), rpm.vercmp -1 | received: $order"
    failed=1
  fi
done
if [[ "$failed" -eq 0 ]]; then
  echo "pre-release packages build, carry the ~ versions and sort below 0.2.0 in dpkg and rpm"
fi
exit "$failed"
