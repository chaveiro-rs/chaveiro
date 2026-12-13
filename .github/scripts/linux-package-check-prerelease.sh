#!/usr/bin/env bash
# Proves a pre-release tag does not break the packages:
# `linux-package-check-prerelease.sh <target> <programs-directory>`.
#
# Builds the packages for the version 0.2.0-beta.1 and for 0.2.0 from the same programs,
# with packaging/linux/build-packages.sh as a release does, and checks that the version
# inside each package is the one package-version.sh gives (`0.2.0~beta.1`, which rpm
# accepts and `0.2.0-beta.1` it would not) and that the pre-release sorts below the release
# in dpkg and in rpm, so an upgrade from the beta to the release is an upgrade.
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

for version in 0.2.0-beta.1 0.2.0; do
  "$repository/packaging/linux/build-packages.sh" "$target" "$programs_directory" "$version" "$scratch/$version" > /dev/null
done

deb_version() { dpkg-deb --field "$scratch/$1/chaveiro-$1-$target.deb" Version; }
rpm_version() {
  rpm --dbpath "$scratch/db" --query --package --queryformat '%{VERSION}-%{RELEASE}' \
    "$scratch/$1/chaveiro-$1-$target.rpm"
}

failed=0
expect() {
  if [[ "$2" != "$3" ]]; then
    echo "::error::($1): expected $3 | received: $2"
    failed=1
  fi
}
expect "version of the beta .deb" "$(deb_version 0.2.0-beta.1)" "0.2.0~beta.1-1"
expect "version of the beta .rpm" "$(rpm_version 0.2.0-beta.1)" "0.2.0~beta.1-1"
expect "version of the release .deb" "$(deb_version 0.2.0)" "0.2.0-1"
expect "version of the release .rpm" "$(rpm_version 0.2.0)" "0.2.0-1"

if ! dpkg --compare-versions "$(deb_version 0.2.0-beta.1)" lt "$(deb_version 0.2.0)"; then
  echo "::error::(dpkg order): expected $(deb_version 0.2.0-beta.1) below $(deb_version 0.2.0) | received: not below"
  failed=1
fi
order=$(rpm --eval "%{lua: print(rpm.vercmp('$(rpm_version 0.2.0-beta.1)', '$(rpm_version 0.2.0)'))}")
if [[ "$order" != -1 ]]; then
  echo "::error::(rpm order): expected $(rpm_version 0.2.0-beta.1) below $(rpm_version 0.2.0), rpm.vercmp -1 | received: $order"
  failed=1
fi
if [[ "$failed" -eq 0 ]]; then
  echo "pre-release packages build, carry 0.2.0~beta.1 and sort below 0.2.0 in dpkg and rpm"
fi
exit "$failed"
