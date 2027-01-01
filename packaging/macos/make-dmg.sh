#!/usr/bin/env bash
# Packs a folder holding Chaveiro.app into a disk image, signed when there is an identity.
#
#   make-dmg.sh <folder> <output.dmg>
#
# <folder> is the package folder of the release archive: Chaveiro.app, the licence files.
# Its contents go into the image beside a link to /Applications, so the app is dragged in
# place. The image is compressed (UDZO) and holds an HFS+ volume named Chaveiro.
#
# With CHAVEIRO_SIGNING_IDENTITY set to a Developer ID identity (see sign-app.sh) the image is
# signed with it, as notarization asks of a disk image; an ad-hoc image says nothing, so
# it is left unsigned.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <folder> <output.dmg>" >&2
  exit 2
fi
folder=$1
output=$2
identity=${CHAVEIRO_SIGNING_IDENTITY:--}

if [[ ! -d "$folder/Chaveiro.app" ]]; then
  # shellcheck disable=SC2012 # Names for a message or a comparison with fixed names.
  echo "::error::(disk image folder): expected Chaveiro.app in it | received: $(ls -A "$folder" | paste -s -d ' ' -)" >&2
  exit 1
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# ditto keeps the signature, the modes and the extended attributes of the app.
ditto "$folder" "$scratch/contents"
ln -s /Applications "$scratch/contents/Applications"

mkdir -p "$(dirname "$output")"
rm -f "$output"
# hdiutil on a busy runner fails now and then with "Resource busy"; a second try works.
for attempt in 1 2 3; do
  if hdiutil create -volname Chaveiro -srcfolder "$scratch/contents" -fs HFS+ -format UDZO -ov "$output"; then
    break
  fi
  if [[ "$attempt" == 3 ]]; then
    echo "::error::(hdiutil create): expected a disk image after 3 tries | received: failure" >&2
    exit 1
  fi
  sleep 5
done

if [[ "$identity" != - ]]; then
  sign_options=(--force --sign "$identity")
  if [[ -n "${CHAVEIRO_SIGNING_KEYCHAIN:-}" ]]; then
    sign_options+=(--keychain "$CHAVEIRO_SIGNING_KEYCHAIN")
  fi
  if [[ -n "${CHAVEIRO_SIGNING_TEST_CERTIFICATE:-}" ]]; then
    sign_options+=(--timestamp=none)
  else
    sign_options+=(--timestamp)
  fi
  codesign "${sign_options[@]}" "$output"
  codesign --verify --strict --verbose=2 "$output"
fi
echo "$output"
