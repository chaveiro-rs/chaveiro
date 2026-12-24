#!/usr/bin/env bash
# Assembles Chaveiro.app from built programs, signs it and checks what it made.
#
#   macos-bundle.sh <programs-dir> <version> <destination-dir> [<target>]
#
# <programs-dir> holds chaveiro, chaveiro-agent, chaveiro-browser-host, chaveiro-gui and
# chaveiro-prompt (such as target/release). The bundle goes to <destination-dir>/Chaveiro.app, replacing one that is
# there. The release workflow builds the archives with it and the CI workflow runs it on
# debug builds, so the bundle that ships is the one that is tested.
#
# All five programs sit in Contents/MacOS, as the agent expects: it starts the dialog and the
# window from its own directory. The window, chaveiro-gui, is the bundle's main executable,
# so opening the app shows it. LSUIElement keeps every program of the bundle out of the Dock
# and the application switcher: the agent and the dialog are not apps to switch to.
#
# Contents/Library/LaunchAgents holds the property list `SMAppService` registers the agent
# from (packaging/macos). The agent runs from Contents/MacOS: the list names it relative to
# the bundle.
#
# With a <target> triple the bundle carries the install receipt that `chaveiro update` reads
# (Contents/Resources/install-receipt.json), written before the signature seals it.
#
# The signature is ad hoc by default: it seals the bundle against damage and names no
# developer. With CHAVEIRO_SIGNING_IDENTITY set (packaging/macos/import-certificate.sh) the
# bundle is signed with a Developer ID instead, see packaging/macos/sign-app.sh. A
# provisioning profile in the file CHAVEIRO_PROVISIONING_PROFILE is embedded first, which
# is what lets the signed programs carry the keychain access group entitlement.
set -euo pipefail

if [[ $# -ne 3 && $# -ne 4 ]]; then
  echo "usage: $0 <programs-dir> <version> <destination-dir> [<target>]" >&2
  exit 2
fi
programs=$1
version=$2
destination=$3
target=${4:-}

# Apple reads these as dotted integers. A pre-release suffix (0.2.0-rc.1) is not one.
core=${version%%[-+]*}
if [[ ! "$core" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::(bundle version): expected MAJOR.MINOR.PATCH, optionally followed by -suffix | received: $version" >&2
  exit 1
fi

PROGRAMS=(chaveiro chaveiro-agent chaveiro-browser-host chaveiro-gui chaveiro-prompt)
MAIN_EXECUTABLE=chaveiro-gui
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
packaging="$here/../../packaging/macos"
app="$destination/Chaveiro.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Library/LaunchAgents"
for program in "${PROGRAMS[@]}"; do
  if [[ ! -x "$programs/$program" ]]; then
    echo "::error::(bundle program): expected an executable file | received: nothing at $programs/$program" >&2
    exit 1
  fi
  install -m 0755 "$programs/$program" "$app/Contents/MacOS/$program"
done

cat > "$app/Contents/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$MAIN_EXECUTABLE</string>
	<key>CFBundleIdentifier</key>
	<string>io.github.chaveiro-rs.chaveiro</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Chaveiro</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$core</string>
	<key>CFBundleVersion</key>
	<string>$core</string>
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
PLIST
chmod 0644 "$app/Contents/Info.plist"

plutil -lint "$app/Contents/Info.plist"

install -m 0644 "$packaging/io.github.chaveiro-rs.chaveiro.bundled-agent.plist" \
  "$app/Contents/Library/LaunchAgents/io.github.chaveiro-rs.chaveiro.bundled-agent.plist"
plutil -lint "$app/Contents/Library/LaunchAgents/io.github.chaveiro-rs.chaveiro.bundled-agent.plist"

if [[ -n "$target" ]]; then
  mkdir -p "$app/Contents/Resources"
  "$here/write-install-receipt.sh" "$app/Contents/Resources/install-receipt.json" app.tar.gz "$version" "$target"
fi

if [[ -n "${CHAVEIRO_PROVISIONING_PROFILE:-}" ]]; then
  if [[ ! -f "$CHAVEIRO_PROVISIONING_PROFILE" ]]; then
    echo "::error::(CHAVEIRO_PROVISIONING_PROFILE): expected a file | received: $CHAVEIRO_PROVISIONING_PROFILE" >&2
    exit 1
  fi
  install -m 0644 "$CHAVEIRO_PROVISIONING_PROFILE" "$app/Contents/embedded.provisionprofile"
fi

# Ad hoc unless CHAVEIRO_SIGNING_IDENTITY names a Developer ID; the script verifies what it
# signed.
"$packaging/sign-app.sh" "$app"
echo "$app"
