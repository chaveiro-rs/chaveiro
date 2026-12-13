#!/usr/bin/env bash
# Tests packaging/linux/package-version.sh: the mapping of a version to the one a .deb and an
# .rpm carry, the versions it refuses, and, where dpkg and rpm are installed, that a
# pre-release sorts below its release in each of them.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mapper="$here/../../packaging/linux/package-version.sh"
failures=0

fail() {
  echo "FAIL $*"
  failures=$((failures + 1))
}

expect_mapped() {
  local version=$1 expected=$2 received
  received=$("$mapper" "$version" 2>&1)
  if [[ "$received" == "$expected" ]]; then
    echo "ok   $version -> $expected"
  else
    fail "(package version of $version): expected $expected | received: $received"
  fi
}

expect_refused() {
  local version=$1 output
  if output=$("$mapper" "$version" 2>&1); then
    fail "(package version of '$version'): expected it refused | received: $output"
  elif [[ "$output" != *"(package version $version): expected MAJOR.MINOR.PATCH"* ]]; then
    fail "(package version of '$version' message): expected it to name the version | received: $output"
  else
    echo "ok   '$version' refused"
  fi
}

expect_mapped 0.1.0 0.1.0
expect_mapped 10.20.30 10.20.30
expect_mapped 0.2.0-beta.1 '0.2.0~beta.1'
expect_mapped 1.0.0-rc.2 '1.0.0~rc.2'
expect_mapped 1.0.0-alpha '1.0.0~alpha'
# A suffix of letters only, and one of digits only: the forms cargo-deb would guess at.
expect_mapped 0.2.0-beta '0.2.0~beta'
expect_mapped 0.2.0-rc '0.2.0~rc'
expect_mapped 0.2.0-1 '0.2.0~1'
expect_mapped 1.0.0-0.3.7 '1.0.0~0.3.7'

expect_refused 0.2
expect_refused v0.2.0
expect_refused 0.2.0+build.5
expect_refused 0.2.0-beta.1+build.5
expect_refused 01.2.0
expect_refused 0.2.0-
expect_refused 0.2.0-beta..1
expect_refused 0.2.0-beta-1

# `expect_below <lower> <higher>`: the mapped versions, with the release revision, sort as
# lower < higher in dpkg and in rpm. A format whose tool is absent is skipped, not passed.
expect_below() {
  local lower higher
  lower="$("$mapper" "$1")-1"
  higher="$("$mapper" "$2")-1"
  if command -v dpkg > /dev/null; then
    if dpkg --compare-versions "$lower" lt "$higher"; then
      echo "ok   dpkg: $lower < $higher"
    else
      fail "(dpkg order): expected $lower < $higher | received: not less"
    fi
  else
    echo "skip dpkg: not installed"
  fi
  if command -v rpm > /dev/null; then
    local order
    order=$(rpm --eval "%{lua: print(rpm.vercmp('$lower', '$higher'))}" 2> /dev/null)
    if [[ "$order" == -1 ]]; then
      echo "ok   rpm: $lower < $higher"
    else
      fail "(rpm order): expected $lower < $higher, rpm.vercmp -1 | received: $order"
    fi
  else
    echo "skip rpm: not installed"
  fi
}

expect_below 0.2.0-beta.1 0.2.0
expect_below 0.2.0-beta.1 0.2.0-beta.2
expect_below 0.2.0-alpha 0.2.0-beta.1
expect_below 0.2.0-rc.1 0.2.0
expect_below 0.2.0-beta 0.2.0
expect_below 0.2.0-rc 0.2.0
expect_below 0.2.0-1 0.2.0
expect_below 0.1.0 0.2.0-beta.1

if [[ "$failures" -ne 0 ]]; then
  echo "$failures case(s) failed"
  exit 1
fi
