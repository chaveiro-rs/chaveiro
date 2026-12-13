#!/usr/bin/env bash
# Prints the version a .deb and an .rpm give a release: `package-version.sh <version>`.
#
# `<version>` is the workspace version, SemVer without build metadata: `0.2.0` or
# `0.2.0-beta.1`. dpkg and rpm both sort `~` before anything, the end of the string
# included, so the pre-release suffix after the hyphen becomes `~` and `0.2.0~beta.1` sorts
# before `0.2.0`. rpm does not allow a hyphen in a version at all. Anything else is refused
# rather than guessed at: a `+` or a leading zero would sort differently in the two formats.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: package-version.sh <version>" >&2
  exit 2
fi
version=$1

core='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
identifier='[0-9A-Za-z]+'
if [[ ! "$version" =~ ^$core(-$identifier(\.$identifier)*)?$ ]]; then
  echo "(package version $version): expected MAJOR.MINOR.PATCH with an optional -pre.release suffix, and no build metadata | received: another form" >&2
  exit 1
fi
# Only the first hyphen separates the suffix; hyphens inside the suffix cannot occur, as the
# identifiers above hold none.
echo "${version/-/\~}"
