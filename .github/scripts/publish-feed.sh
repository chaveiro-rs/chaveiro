#!/usr/bin/env bash
# Builds the update feed of the GitHub Pages site from the published releases:
#
#   publish-feed.sh <tag> <true|false> <site-dir>
#
# <tag> is the release that was just published and the second argument says whether it is
# a pre-release. It must carry an update-manifest.json and a signature that verifies
# against packaging/update-signers; otherwise this fails, and nothing is deployed.
#
# A Pages deployment replaces the whole site, so both channels are rebuilt each time: the
# highest published stable release becomes updates/stable.json and the highest published
# pre-release updates/beta.json, each beside its .sig, byte for byte as the release has
# them. A channel whose latest release does not verify (say it was signed by a key since
# dropped from the signers file) is left out with a warning, never served.
#
# Needs gh and python3. GITHUB_REPOSITORY names the repository, as in a workflow;
# CHAVEIRO_UPDATE_SIGNERS overrides the signers file for the tests.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
signers=${CHAVEIRO_UPDATE_SIGNERS:-$here/../../packaging/update-signers}
tool=(python3 "$here/update_manifest.py")

if [[ $# -ne 3 ]]; then
  echo "error: (arguments): expected <tag> <true|false> <site-dir> | received: $# arguments" >&2
  exit 1
fi
tag=$1
prerelease=$2
site=$3
repository=${GITHUB_REPOSITORY:?(GITHUB_REPOSITORY): expected owner/name | received: unset}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Downloads the manifest and the signature of a release into $work/<tag>. A release with
# neither has nothing matching and gh says so; verify then reports what is missing.
fetch() {
  local release=$1 directory=$work/$1
  [[ -d "$directory" ]] && return 0
  mkdir -p "$directory"
  gh release download "$release" --repo "$repository" --dir "$directory" \
    --pattern update-manifest.json --pattern update-manifest.json.sig 2> "$directory/gh.err" \
    || echo "::warning::(release $release): gh release download failed: $(tr '\n' ' ' < "$directory/gh.err")"
}

verify() {
  local release=$1 is_prerelease=$2
  "${tool[@]}" verify --manifest "$work/$release/update-manifest.json" \
    --signature "$work/$release/update-manifest.json.sig" --signers "$signers" \
    --tag "$release" --prerelease "$is_prerelease"
}

# The release that triggered this run is refused outright when it does not verify.
fetch "$tag"
verify "$tag" "$prerelease"

gh release list --repo "$repository" --exclude-drafts --limit 1000 \
  --json tagName,isPrerelease,isDraft > "$work/releases.json"

mkdir -p "$site/updates"
published=0
for channel in stable beta; do
  latest=$("${tool[@]}" latest --releases "$work/releases.json" --channel "$channel")
  if [[ -z "$latest" ]]; then
    echo "::notice::(updates/$channel.json): no published $channel release yet; the feed has none"
    continue
  fi
  is_prerelease=false
  [[ "$channel" == beta ]] && is_prerelease=true
  fetch "$latest"
  if ! report=$(verify "$latest" "$is_prerelease" 2>&1); then
    echo "::warning::(updates/$channel.json): expected a release that verifies | received: $latest, left out of the feed: ${report#::error::}"
    continue
  fi
  cp "$work/$latest/update-manifest.json" "$site/updates/$channel.json"
  cp "$work/$latest/update-manifest.json.sig" "$site/updates/$channel.json.sig"
  # The feed is what the release holds, not a copy that was re-encoded on the way.
  cmp "$work/$latest/update-manifest.json" "$site/updates/$channel.json"
  cmp "$work/$latest/update-manifest.json.sig" "$site/updates/$channel.json.sig"
  echo "updates/$channel.json: $latest ($report)"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    echo "- \`updates/$channel.json\`: $latest" >> "$GITHUB_STEP_SUMMARY"
  fi
  published=$((published + 1))
done

if [[ "$published" -eq 0 ]]; then
  echo "::error::(feed): expected at least one channel that verifies | received: none"
  exit 1
fi
