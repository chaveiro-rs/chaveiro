#!/usr/bin/env bash
# Builds the .deb and the .rpm from release binaries that are already built:
# `build-packages.sh <target> <programs-directory> <version> <output-directory>`.
#
# `programs-directory` holds the six programs for `target` (an x86_64 or aarch64
# `unknown-linux-gnu` triple), such as the unpacked release archive. The packages come out as
# `chaveiro-<version>-<target>.deb` and `.rpm`. The .deb is made by `cargo-deb` from the
# metadata in `crates/chaveiro/Cargo.toml`, the .rpm by `rpmbuild` from `chaveiro.spec` in
# this directory. Both tools must be on the `PATH`, and `CHANGELOG.md` and
# `THIRD-PARTY-LICENSES.txt` must be in the repository root beside `LICENSE`.
#
# The packages depend only on their files: the modification times are
# `SOURCE_DATE_EPOCH` (the time of the last commit when it is not set), so building twice
# gives the same bytes.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: build-packages.sh <target> <programs-directory> <version> <output-directory>" >&2
  exit 2
fi
target=$1
programs_directory=$(realpath "$2")
version=$3
output=$4

programs=(chaveiro chaveiro-agent chaveiro-browser-host chaveiro-gui chaveiro-prompt chaveiro-wsl)
repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# The version inside the packages: a pre-release suffix is `~` there (see package-version.sh).
# The file names keep the version as the release has it, like the archives.
package_version=$("$repository/packaging/linux/package-version.sh" "$version")

case "$target" in
  x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu) ;;
  *)
    echo "(target $target): expected x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu | received: another triple" >&2
    exit 2
    ;;
esac
for program in "${programs[@]}"; do
  if [[ ! -f "$programs_directory/$program" ]]; then
    echo "($program in $programs_directory): expected a file | received: none" >&2
    exit 1
  fi
done
for notice in LICENSE CHANGELOG.md THIRD-PARTY-LICENSES.txt; do
  if [[ ! -s "$repository/$notice" ]]; then
    echo "($notice in $repository): expected a document with text | received: no file or an empty one" >&2
    exit 1
  fi
done

mkdir -p "$output"
output=$(realpath "$output")
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

: "${SOURCE_DATE_EPOCH:=$(git -C "$repository" log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

# cargo-deb looks for the programs in the target directory of cargo, where a build leaves
# them. The directory here holds only a copy of the six.
mkdir -p "$build/cargo/$target/release"
for program in "${programs[@]}"; do
  cp "$programs_directory/$program" "$build/cargo/$target/release/$program"
done
cd "$repository"
# The programs are stripped when they are built (`strip = "symbols"` in Cargo.toml), and the
# build host may not have the strip of the other architecture.
CARGO_TARGET_DIR="$build/cargo" cargo deb --manifest-path crates/chaveiro/Cargo.toml \
  --target "$target" --no-build --no-strip --deb-version "$package_version-1" \
  --output "$output/chaveiro-$version-$target.deb"

# rpmbuild names the architecture the way rpm does.
rpm_arch=${target%%-*}
mkdir -p "$build/rpm"
rpmbuild -bb packaging/linux/chaveiro.spec \
  --target "$rpm_arch-linux" \
  --define "_topdir $build/rpm" \
  --define "_dbpath $build/rpm/db" \
  --define "package_version $package_version" \
  --define "program_directory $programs_directory" \
  --define "notice_directory $repository" \
  --define "_buildhost reproducible" \
  --define "use_source_date_epoch_as_buildtime 1" \
  --define "clamp_mtime_to_source_date_epoch 1" \
  --define "build_mtime_policy clamp_to_source_date_epoch" \
  --define "source_date_epoch_from_changelog 0" \
  --define "_binary_payload w19.zstdio" \
  --define "_binary_filedigest_algorithm 8"
cp "$build/rpm/RPMS/$rpm_arch/chaveiro-$package_version-1.$rpm_arch.rpm" "$output/chaveiro-$version-$target.rpm"
ls -l "$output"
