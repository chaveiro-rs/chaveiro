#!/usr/bin/env bash
# Signs Chaveiro.app, ad hoc or with a Developer ID, and checks the signature.
#
#   sign-app.sh <Chaveiro.app>
#
# CHAVEIRO_SIGNING_IDENTITY names the signing identity, as codesign's --sign takes it: a
# certificate hash or name. It defaults to "-", an ad-hoc signature that seals the bundle
# against damage and names no developer.
#
# Every program is signed with the hardened runtime, ad hoc too: without it, a program
# holding the debugger entitlement can read the agent's memory through its task port. The
# programs need none of the runtime's exceptions (no JIT, no unsigned executable memory,
# no third-party libraries to load, no DYLD_ variables), so no entitlement relaxes it.
#
# Any identity other than "-" is a Developer ID Application identity (import-certificate.sh
# makes it available), and then:
#
#   - every program also gets a secure timestamp, which notarization requires, and the
#     signature must name the team APPLE_TEAM_ID does.
#     CHAVEIRO_SIGNING_TEST_CERTIFICATE=1 is for CI's own certificate, which Apple did not
#     issue: it skips the timestamp and the team check, as such a certificate names no team;
#   - when the bundle holds Contents/embedded.provisionprofile, every program and the
#     bundle carry packaging/macos/chaveiro.entitlements with APPLE_TEAM_ID filled in. Those
#     entitlements are restricted: macOS kills a program that claims them without a
#     profile that grants them, so they are never signed in without one;
#   - CHAVEIRO_SIGNING_KEYCHAIN, when set, is the keychain codesign looks for the identity in.
#
# The programs that are not the main executable come first, then the bundle, which signs the
# main executable and seals the rest. Signing the main executable by itself would not work:
# codesign takes the main executable of a bundle for the bundle and refuses it while another
# program in Contents/MacOS is unsigned. Builds for Apple silicon hide this, as the linker
# has already signed them; Intel builds are unsigned.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <Chaveiro.app>" >&2
  exit 2
fi
app=$1
identity=${CHAVEIRO_SIGNING_IDENTITY:--}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [[ ! -f "$app/Contents/Info.plist" ]]; then
  echo "::error::(app bundle): expected a directory with Contents/Info.plist | received: $app" >&2
  exit 1
fi
main=$(plutil -extract CFBundleExecutable raw "$app/Contents/Info.plist")

sign_options=(--force --sign "$identity" --options runtime)
if [[ -n "${CHAVEIRO_SIGNING_KEYCHAIN:-}" ]]; then
  sign_options+=(--keychain "$CHAVEIRO_SIGNING_KEYCHAIN")
fi

entitlements=
if [[ "$identity" != - ]]; then
  if [[ -n "${CHAVEIRO_SIGNING_TEST_CERTIFICATE:-}" ]]; then
    sign_options+=(--timestamp=none)
  else
    sign_options+=(--timestamp)
  fi
  if [[ -f "$app/Contents/embedded.provisionprofile" ]]; then
    if [[ -z "${APPLE_TEAM_ID:-}" ]]; then
      echo "::error::(APPLE_TEAM_ID): expected the team identifier, for the entitlements of a bundle with a provisioning profile | received: nothing" >&2
      exit 1
    fi
    entitlements=$(mktemp)
    trap 'rm -f "$entitlements"' EXIT
    # A team identifier is ten letters and digits, so it needs no escaping in the pattern.
    # shellcheck disable=SC2016 # The entitlements hold $(TeamID) as text.
    sed 's|\$(TeamID)|'"$APPLE_TEAM_ID"'|g' "$here/chaveiro.entitlements" > "$entitlements"
    plutil -lint "$entitlements" > /dev/null
    sign_options+=(--entitlements "$entitlements")
  fi
fi

for path in "$app"/Contents/MacOS/*; do
  if [[ "$(basename "$path")" != "$main" ]]; then
    codesign "${sign_options[@]}" "$path"
  fi
done
codesign "${sign_options[@]}" "$app"
codesign --verify --strict --verbose=2 "$app"

# Each program must carry the hardened runtime. codesign prints the flags of a signature as
# `flags=0x10000(runtime)`, or `flags=0x10002(adhoc,runtime)` for an ad-hoc one.
for path in "$app"/Contents/MacOS/*; do
  report=$(codesign --display --verbose=2 "$path" 2>&1)
  if ! grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<< "$report"; then
    echo "::error::(signature of $(basename "$path")): expected the hardened runtime flag | received: $report" >&2
    exit 1
  fi
done

if [[ "$identity" != - ]]; then
  report=$(codesign --display --verbose=2 "$app" 2>&1)
  team=$(sed -n 's/^TeamIdentifier=//p' <<< "$report")
  if [[ -z "${CHAVEIRO_SIGNING_TEST_CERTIFICATE:-}" && -n "${APPLE_TEAM_ID:-}" && "$team" != "$APPLE_TEAM_ID" ]]; then
    echo "::error::(TeamIdentifier of the signature): expected $APPLE_TEAM_ID (APPLE_TEAM_ID) | received: $team" >&2
    exit 1
  fi
  if [[ -n "$entitlements" ]]; then
    # `:-` prints the bare property list, which older macOS releases would otherwise
    # prefix with a header.
    granted=$(codesign --display --entitlements :- "$app" 2> /dev/null | plutil -extract keychain-access-groups.0 raw -o - - || true)
    if [[ "$granted" != "$APPLE_TEAM_ID.io.github.chaveiro-rs.chaveiro" ]]; then
      echo "::error::(keychain-access-groups of the signed bundle): expected $APPLE_TEAM_ID.io.github.chaveiro-rs.chaveiro | received: $granted" >&2
      exit 1
    fi
  fi
fi
