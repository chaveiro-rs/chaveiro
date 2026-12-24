#!/usr/bin/env bash
# Checks what the Linux packages installed: `linux-package-check-layout.sh [root [owner]]`.
#
# `root` is the directory the package was installed under, `/` by default. `owner` is
# `user:group` and defaults to `root:root`; a test that builds the tree as itself names its
# own. The layout is the one `docs/security.md` recommends and `crates/chaveiro/Cargo.toml`
# declares:
#
#   /usr/lib/chaveiro/       the six programs; the dialog and the window at 0711, the
#                            rest at 0755, so a user can run the helpers and not read them
#   /usr/bin/                links to the three programs a user starts
#   /usr/share/doc/chaveiro/ the licence, the changelog and the third-party notices
#
# Every mismatch is reported, not only the first; the exit status is 1 if there was any.
set -uo pipefail

root=${1:-/}
root=${root%/}
owner=${2:-root:root}
failed=0

fail() {
  echo "::error::$*"
  failed=1
}

# Mode (as four octal digits) and owner of `path`, not following a final link.
describe() {
  stat -c '0%a %U:%G' "$1"
}

# `expect_file <path> <mode>`: a regular file with this mode and the expected owner.
expect_file() {
  local path=$1 mode=$2 shown=${1#"$root"}
  if [[ -L "$path" || ! -f "$path" ]]; then
    fail "($shown): expected a regular file | received: $(ls -ld "$path" 2>&1)"
    return
  fi
  local received
  received=$(describe "$path")
  if [[ "$received" != "$mode $owner" ]]; then
    fail "($shown mode): expected $mode $owner | received: $received"
  fi
}

# `expect_link <path> <target>`: a symbolic link to exactly this text.
expect_link() {
  local path=$1 target=$2 shown=${1#"$root"}
  if [[ ! -L "$path" ]]; then
    fail "($shown): expected a link to $target | received: $(ls -ld "$path" 2>&1)"
    return
  fi
  local received
  received=$(readlink "$path")
  if [[ "$received" != "$target" ]]; then
    fail "($shown target): expected $target | received: $received"
  fi
  received=$(stat -c '%U:%G' "$path")
  if [[ "$received" != "$owner" ]]; then
    fail "($shown owner): expected $owner | received: $received"
  fi
}

programs="$root/usr/lib/chaveiro"
if [[ ! -d "$programs" ]]; then
  fail "(/usr/lib/chaveiro): expected a directory | received: $(ls -ld "$programs" 2>&1)"
  exit 1
fi
received=$(describe "$programs")
if [[ "$received" != "0755 $owner" ]]; then
  fail "(/usr/lib/chaveiro mode): expected 0755 $owner | received: $received"
fi

expect_file "$programs/chaveiro" 0755
expect_file "$programs/chaveiro-agent" 0755
expect_file "$programs/chaveiro-wsl" 0755
expect_file "$programs/chaveiro-browser-host" 0755
expect_file "$programs/chaveiro-prompt" 0711
expect_file "$programs/chaveiro-gui" 0711

expected="chaveiro chaveiro-agent chaveiro-browser-host chaveiro-gui chaveiro-prompt chaveiro-wsl"
received=$(find "$programs" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | paste -s -d ' ' -)
if [[ "$received" != "$expected" ]]; then
  fail "(/usr/lib/chaveiro contents): expected $expected | received: $received"
fi

# The links are relative, so they hold under any root. The dialog, the window and the
# browser host have none: the agent and the browsers start them by their path, and nobody
# starts them by name.
for program in chaveiro chaveiro-agent chaveiro-wsl; do
  expect_link "$root/usr/bin/$program" "../lib/chaveiro/$program"
done
for program in chaveiro-browser-host chaveiro-prompt chaveiro-gui; do
  if [[ -e "$root/usr/bin/$program" || -L "$root/usr/bin/$program" ]]; then
    fail "(/usr/bin/$program): expected no file | received: $(ls -ld "$root/usr/bin/$program")"
  fi
done

documents="$root/usr/share/doc/chaveiro"
for document in LICENSE CHANGELOG.md THIRD-PARTY-LICENSES.txt; do
  expect_file "$documents/$document" 0644
  if [[ -f "$documents/$document" && ! -s "$documents/$document" ]]; then
    fail "(/usr/share/doc/chaveiro/$document): expected text | received: an empty file"
  fi
done

exit "$failed"
