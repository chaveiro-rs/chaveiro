#!/usr/bin/env bash
# Tests linux-package-check-layout.sh against trees built here: the right layout passes, and
# each way a package can get it wrong fails with the message that names it.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
check="$here/linux-package-check-layout.sh"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# The tree is made by this user, so the checks expect it as the owner.
owner="$(id -un):$(id -gn)"
failures=0

# A tree laid out as the packages lay it out.
make_tree() {
  local root=$1
  mkdir -p "$root/usr/lib/chaveiro" "$root/usr/bin" "$root/usr/share/doc/chaveiro"
  chmod 0755 "$root/usr/lib/chaveiro"
  for program in chaveiro chaveiro-agent chaveiro-wsl; do
    printf '#!/bin/sh\n' > "$root/usr/lib/chaveiro/$program"
    chmod 0755 "$root/usr/lib/chaveiro/$program"
    ln -s "../lib/chaveiro/$program" "$root/usr/bin/$program"
  done
  printf '#!/bin/sh\n' > "$root/usr/lib/chaveiro/chaveiro-browser-host"
  chmod 0755 "$root/usr/lib/chaveiro/chaveiro-browser-host"
  for program in chaveiro-prompt chaveiro-gui; do
    printf '#!/bin/sh\n' > "$root/usr/lib/chaveiro/$program"
    chmod 0711 "$root/usr/lib/chaveiro/$program"
  done
  for document in LICENSE CHANGELOG.md THIRD-PARTY-LICENSES.txt; do
    echo "text of $document" > "$root/usr/share/doc/chaveiro/$document"
    chmod 0644 "$root/usr/share/doc/chaveiro/$document"
  done
}

# `expect_failure <name> <expected message> <owner>`: runs the check on the tree that
# `mutate` (a function of the root) has just spoiled, and wants this text in what it printed.
expect_failure() {
  local name=$1 message=$2 root="$scratch/$1" output
  make_tree "$root"
  mutate "$root"
  output=$("$check" "$root" "${3:-$owner}" 2>&1)
  local status=$?
  if [[ "$status" -ne 1 ]]; then
    echo "FAIL ($name exit status): expected 1 | received: $status"
    failures=$((failures + 1))
  elif [[ "$output" != *"$message"* ]]; then
    echo "FAIL ($name message): expected it to contain: $message | received: $output"
    failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}

make_tree "$scratch/good"
if output=$("$check" "$scratch/good" "$owner" 2>&1); then
  echo "ok   the layout of the packages"
else
  echo "FAIL (the layout of the packages): expected it accepted | received: $output"
  failures=$((failures + 1))
fi

mutate() { chmod 0755 "$1/usr/lib/chaveiro/chaveiro-prompt"; }
expect_failure readable-dialog "(/usr/lib/chaveiro/chaveiro-prompt mode): expected 0711 $owner | received: 0755 $owner"

mutate() { chmod 0755 "$1/usr/lib/chaveiro/chaveiro-gui"; }
expect_failure readable-window "(/usr/lib/chaveiro/chaveiro-gui mode): expected 0711 $owner | received: 0755 $owner"

mutate() { chmod 0711 "$1/usr/lib/chaveiro/chaveiro-agent"; }
expect_failure closed-agent "(/usr/lib/chaveiro/chaveiro-agent mode): expected 0755 $owner | received: 0711 $owner"

mutate() { rm "$1/usr/lib/chaveiro/chaveiro-wsl"; }
expect_failure missing-relay "(/usr/lib/chaveiro/chaveiro-wsl): expected a regular file"

mutate() { touch "$1/usr/lib/chaveiro/chaveiro-extra"; chmod 0755 "$1/usr/lib/chaveiro/chaveiro-extra"; }
expect_failure extra-program "(/usr/lib/chaveiro contents): expected chaveiro chaveiro-agent chaveiro-browser-host chaveiro-gui chaveiro-prompt chaveiro-wsl | received: chaveiro chaveiro-agent chaveiro-browser-host chaveiro-extra"

mutate() { chmod 0775 "$1/usr/lib/chaveiro"; }
expect_failure writable-directory "(/usr/lib/chaveiro mode): expected 0755 $owner | received: 0775 $owner"

mutate() { ln -sf /usr/lib/chaveiro/chaveiro-agent "$1/usr/bin/chaveiro-agent"; }
expect_failure absolute-link "(/usr/bin/chaveiro-agent target): expected ../lib/chaveiro/chaveiro-agent | received: /usr/lib/chaveiro/chaveiro-agent"

mutate() { rm "$1/usr/bin/chaveiro"; cp "$1/usr/lib/chaveiro/chaveiro" "$1/usr/bin/chaveiro"; }
expect_failure copy-instead-of-link "(/usr/bin/chaveiro): expected a link to ../lib/chaveiro/chaveiro"

mutate() { ln -s ../lib/chaveiro/chaveiro-prompt "$1/usr/bin/chaveiro-prompt"; }
expect_failure linked-dialog "(/usr/bin/chaveiro-prompt): expected no file"

mutate() { : > "$1/usr/share/doc/chaveiro/LICENSE"; }
expect_failure empty-licence "(/usr/share/doc/chaveiro/LICENSE): expected text | received: an empty file"

mutate() { rm "$1/usr/share/doc/chaveiro/CHANGELOG.md"; }
expect_failure missing-changelog "(/usr/share/doc/chaveiro/CHANGELOG.md): expected a regular file"

mutate() { : > "$1/usr/share/doc/chaveiro/CHANGELOG.md"; }
expect_failure empty-changelog "(/usr/share/doc/chaveiro/CHANGELOG.md): expected text | received: an empty file"

mutate() { rm "$1/usr/share/doc/chaveiro/THIRD-PARTY-LICENSES.txt"; }
expect_failure missing-notices "(/usr/share/doc/chaveiro/THIRD-PARTY-LICENSES.txt): expected a regular file"

mutate() { :; }
expect_failure wrong-owner "(/usr/lib/chaveiro/chaveiro-prompt mode): expected 0711 nobody:nogroup | received: 0711 $owner" nobody:nogroup

mutate() { rm -r "$1/usr/lib/chaveiro"; }
expect_failure no-directory "(/usr/lib/chaveiro): expected a directory"

if [[ "$failures" -ne 0 ]]; then
  echo "$failures case(s) failed"
  exit 1
fi
