#!/usr/bin/env bash
# Writes the install receipt that `chaveiro update` reads before it modifies an install.
#
#   write-install-receipt.sh <file> <kind> <version> <target>
#
# <kind> is the package the install comes from: tar.gz (Linux archive), zip (Windows
# archive), msi, or app.tar.gz (the macOS app). It is the asset an update of that install
# downloads and how it is put in place. <target> is the target triple of the programs. The
# receipt sits beside the programs, or in Contents/Resources of the macOS app; crates/
# chaveiro-update/src/receipt.rs reads it and refuses one it does not understand.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <file> <kind> <version> <target>" >&2
  exit 2
fi
file=$1
kind=$2
version=$3
target=$4

case "$kind" in
  tar.gz | zip | msi | app.tar.gz) ;;
  *)
    echo "::error::(receipt kind): expected tar.gz, zip, msi or app.tar.gz | received: $kind" >&2
    exit 1
    ;;
esac
# Plain words only: the values go into JSON text without escaping.
for field in version target; do
  if [[ ! "${!field}" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ ]]; then
    echo "::error::(receipt $field): expected letters, digits and . _ + - | received: ${!field}" >&2
    exit 1
  fi
done

printf '{"schema":1,"kind":"%s","version":"%s","target":"%s"}\n' "$kind" "$version" "$target" > "$file"
chmod 0644 "$file"
