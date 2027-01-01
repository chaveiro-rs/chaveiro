#!/usr/bin/env bash
# Mounts the disk image of a macOS release and checks what a user would find in it.
#
#   macos-check-disk-image.sh <image.dmg> <mount-point> "<program> ..."
#
# The image must hold Chaveiro.app with exactly the listed programs in Contents/MacOS and a
# seal that verifies, and a link named Applications to /Applications. <mount-point> is
# created and the image is detached on the way out. With CHAVEIRO_REQUIRE_STAPLED_APP=1 the
# app inside must carry its notarization ticket, the copy a user drags out of the image
# being the one Gatekeeper checks. The release workflow and the CI
# workflow both run it, on the images packaging/macos/make-dmg.sh made.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <image.dmg> <mount-point> \"<program> ...\"" >&2
  exit 2
fi
image=$1
mount=$2
programs=$3

mkdir -p "$mount"
hdiutil attach "$image" -nobrowse -readonly -mountpoint "$mount" > /dev/null
trap 'hdiutil detach "$mount" -quiet || hdiutil detach "$mount" -force -quiet || true' EXIT

app="$mount/Chaveiro.app"
if [[ ! -d "$app" ]]; then
  # shellcheck disable=SC2012 # Names for a message or a comparison with fixed names.
  echo "::error::(disk image contents): expected Chaveiro.app | received: $(ls -A "$mount" | paste -s -d ' ' -)" >&2
  exit 1
fi
link=$(readlink "$mount/Applications" || true)
if [[ "$link" != /Applications ]]; then
  echo "::error::(Applications link in the disk image): expected /Applications | received: ${link:-nothing}" >&2
  exit 1
fi
expected=$(tr ' ' '\n' <<< "$programs" | sort | paste -s -d ' ' -)
# shellcheck disable=SC2012 # Names for a message or a comparison with fixed names.
received=$(ls -A "$app/Contents/MacOS" | sort | paste -s -d ' ' -)
if [[ "$received" != "$expected" ]]; then
  echo "::error::(Contents/MacOS in the disk image): expected $expected | received: $received" >&2
  exit 1
fi
codesign --verify --strict --verbose=2 "$app"
if [[ -n "${CHAVEIRO_REQUIRE_STAPLED_APP:-}" ]]; then
  xcrun stapler validate "$app"
fi
echo "$image holds Chaveiro.app with $received"
