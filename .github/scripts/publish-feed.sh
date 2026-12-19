#!/usr/bin/env bash
# Builds the update feed of the GitHub Pages site from the published releases:
#
#   publish-feed.sh <site-dir> [<tag> <true|false>]
#
# With a <tag>, the release that was just published (the second argument says whether it is
# a pre-release), it must carry an update-manifest.json and a signature that verifies
# against packaging/update-signers; otherwise this fails, and nothing is deployed. Without
# one, the feed is rebuilt from the releases already published, for a run that publishes
# nothing; every release that is served is verified the same way.
#
# A Pages deployment replaces the whole site, so both channels are rebuilt each time. Each
# channel serves the highest published release that verifies, as updates/stable.json or
# updates/beta.json beside its .sig, byte for byte as the release has them. A release that
# does not verify (published without sign-release.sh, or signed by a key since dropped
# from the signers file) is skipped with a warning and never served; the channel falls back
# to the next lower version, and has no file when none verifies. A beta head that the stable
# release has caught up with (stable >= beta by version) is not served either: a beta
# install reads stable.json too, so the beta file would only be one more signature to renew.
#
# Needs gh and python3. GITHUB_REPOSITORY names the repository, as in a workflow;
# CHAVEIRO_UPDATE_SIGNERS overrides the signers file for the tests.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
signers=${CHAVEIRO_UPDATE_SIGNERS:-$here/../../packaging/update-signers}
tool=(python3 "$here/update_manifest.py")

if [[ $# -ne 1 && $# -ne 3 ]]; then
  echo "error: (arguments): expected <site-dir> [<tag> <true|false>] | received: $# arguments" >&2
  exit 1
fi
site=$1
tag=${2:-}
prerelease=${3:-}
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
if [[ -n "$tag" ]]; then
  fetch "$tag"
  verify "$tag" "$prerelease"
fi

gh release list --repo "$repository" --exclude-drafts --limit 1000 \
  --json tagName,isPrerelease,isDraft > "$work/releases.json"

mkdir -p "$site/updates"
published=0
declare -A served_in=()
for channel in stable beta; do
  is_prerelease=false
  [[ "$channel" == beta ]] && is_prerelease=true
  mapfile -t candidates < <("${tool[@]}" candidates --releases "$work/releases.json" --channel "$channel")
  if [[ ${#candidates[@]} -eq 0 ]]; then
    echo "::notice::(updates/$channel.json): no published $channel release yet; the feed has none"
    continue
  fi
  served=
  for candidate in "${candidates[@]}"; do
    fetch "$candidate"
    if ! report=$(verify "$candidate" "$is_prerelease" 2>&1); then
      echo "::warning::(updates/$channel.json): expected a release that verifies | received: $candidate, skipped: ${report#::error::}"
      continue
    fi
    cp "$work/$candidate/update-manifest.json" "$site/updates/$channel.json"
    cp "$work/$candidate/update-manifest.json.sig" "$site/updates/$channel.json.sig"
    # The feed is what the release holds, not a copy that was re-encoded on the way.
    cmp "$work/$candidate/update-manifest.json" "$site/updates/$channel.json"
    cmp "$work/$candidate/update-manifest.json.sig" "$site/updates/$channel.json.sig"
    echo "updates/$channel.json: $candidate ($report)"
    served=$candidate
    published=$((published + 1))
    break
  done
  if [[ -z "$served" ]]; then
    echo "::warning::(updates/$channel.json): expected a published $channel release that verifies | received: none of ${candidates[*]}; the feed has no $channel channel"
  fi
  served_in[$channel]=$served
done

# A beta install also reads stable.json and takes the newer of the two, so a beta head that
# the stable release has caught up with is never the answer. It is left out rather than
# served: a served manifest expires, and signing a superseded one again every 90 days would
# be work for nothing, while an expired one would fail the check of every beta install.
left_out=
if [[ -n "${served_in[stable]:-}" && -n "${served_in[beta]:-}" ]] \
  && [[ $("${tool[@]}" beta-superseded --beta "${served_in[beta]}" --stable "${served_in[stable]}") == true ]]; then
  rm -f "$site/updates/beta.json" "$site/updates/beta.json.sig"
  published=$((published - 1))
  left_out="${served_in[beta]} is not newer than ${served_in[stable]}"
  echo "::notice::(updates/beta.json): expected a beta head newer than stable | received: $left_out; the feed does not serve it"
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  for channel in stable beta; do
    if [[ -n "${served_in[$channel]:-}" && ! ( "$channel" == beta && -n "$left_out" ) ]]; then
      echo "- \`updates/$channel.json\`: ${served_in[$channel]}" >> "$GITHUB_STEP_SUMMARY"
    fi
  done
  if [[ -n "$left_out" ]]; then
    echo "- \`updates/beta.json\`: none, $left_out" >> "$GITHUB_STEP_SUMMARY"
  fi
fi

if [[ "$published" -eq 0 ]]; then
  echo "::error::(feed): expected at least one channel that verifies | received: none"
  exit 1
fi
