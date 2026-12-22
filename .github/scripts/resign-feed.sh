#!/usr/bin/env bash
# Signs the update manifests the feed serves again, with a later expiry, and publishes them:
#
#   resign-feed.sh [--yes] [--signer chaveiro-sign|chaveiro-backup] [--days N]
#                  [--allow-older] [<tag>...]
#
# A signed manifest stops being accepted when its `expires` passes, so a feed that nobody
# refreshes stops offering updates instead of offering an old one forever. CI cannot sign,
# so the refresh is this command, on the maintainer's machine, through the SSH agent. Run it
# when `check-update-feed` reports a manifest close to its expiry, or whenever you like: a
# manifest with 60 days left is extended to N days from now, 90 by default.
#
# With no <tag>, it refreshes the head of each channel: the highest published release that
# verifies, which is what publish-feed.sh serves. A beta head that the stable head has
# caught up with is left out, as the feed leaves it out. The tags come from the releases and
# never from the published feed, which whoever serves it could point at an older release. A <tag>
# that is not the head of its channel is refused, since renewing it would leave the real
# head to expire; `--allow-older` signs it anyway.
#
# For each one it downloads the manifest and signature from the release, requires that they
# still verify against packaging/update-signers, changes `expires` and nothing else, shows
# the change, asks once, signs every manifest through the agent, verifies each result, and
# only then replaces update-manifest.json and its .sig on the releases and runs the
# publish-update-feed workflow. If an upload fails, the originals are put back on every
# release it touched, so the feed is never left with a manifest and a signature of
# different signings; if even that fails, the exact commands to finish it are printed and
# the downloaded originals are kept.
#
# Needs gh (logged in, allowed to run workflows), ssh-keygen, ssh-add, python3 and an
# SSH_AUTH_SOCK whose agent holds the signer's key. CHAVEIRO_REPOSITORY overrides
# chaveiro-rs/chaveiro, CHAVEIRO_UPDATE_SIGNERS the signers file, and CHAVEIRO_RESIGN_NOW the
# time `--days` counts from; the last two exist for the tests. Works with the bash 3.2 of
# macOS. docs/release-signing.md has the procedure.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repository=${CHAVEIRO_REPOSITORY:-chaveiro-rs/chaveiro}
# shellcheck source=.github/scripts/release-lib.sh
source "$here/release-lib.sh"

assume_yes=
allow_older=
signer=chaveiro-sign
days=90
tags=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --yes) assume_yes=1 ;;
    --allow-older) allow_older=1 ;;
    --signer)
      [[ $# -ge 2 ]] || die "(--signer): expected a name from $signers | received: nothing"
      signer=$2
      shift
      ;;
    --days)
      [[ $# -ge 2 ]] || die "(--days): expected a number of days | received: nothing"
      days=$2
      shift
      ;;
    -*) die "($1): expected --yes | --signer NAME | --days N | --allow-older | received: an unknown option" ;;
    *) tags+=("$1") ;;
  esac
  shift
done

for program in gh ssh-keygen ssh-add python3; do
  command -v "$program" > /dev/null || die "($program): expected it on the PATH | received: not found"
done
# An unset socket would make ssh-keygen look for another agent or ask for a key file.
[[ -n "${SSH_AUTH_SOCK:-}" ]] || die "(SSH_AUTH_SOCK): expected the agent that holds $signer | received: unset"

work=$(mktemp -d)
# The releases whose manifest and signature an upload has touched, which a failure puts back.
attempted=()
keep_work=

recovery_command() {
  printf '  gh release upload %s %s %s --repo %s --clobber\n' "$1" \
    "$work/$1/update-manifest.json" "$work/$1/update-manifest.json.sig" "$repository"
}

# Puts the signed originals back on every release an upload touched.
rollback() {
  local tag failed=
  echo "error: (release upload): expected every manifest to be replaced | received: a failed upload; putting the originals back" >&2
  for tag in "${attempted[@]}"; do
    gh release upload "$tag" "$work/$tag/update-manifest.json" "$work/$tag/update-manifest.json.sig" \
      --repo "$repository" --clobber || failed=1
  done
  if [[ -n "$failed" ]]; then
    keep_work=1
    echo "error: (rollback): expected the originals back on ${attempted[*]} | received: a failed upload; a release may now hold a manifest and a signature that do not match, and publish-update-feed would then serve a lower release. Put them back with:" >&2
    for tag in "${attempted[@]}"; do
      recovery_command "$tag" >&2
    done
  else
    echo "The originals are back on ${attempted[*]}; nothing was published." >&2
  fi
}

cleanup() {
  local status=$?
  trap - EXIT
  if [[ ${#attempted[@]} -gt 0 ]]; then
    rollback
  fi
  if [[ -z "$keep_work" ]]; then
    rm -rf "$work"
  fi
  exit "$status"
}
trap cleanup EXIT
# An interrupt takes the same way out, so it also puts the originals back.
trap 'exit 130' INT TERM

now_option=()
[[ -z "${CHAVEIRO_RESIGN_NOW:-}" ]] || now_option=(--now "$CHAVEIRO_RESIGN_NOW")

# Downloads the manifest and signature of a release into $work/<tag>, once.
fetch_release() {
  local release=$1 directory=$work/$1
  [[ -d "$directory" ]] && return 0
  mkdir -p "$directory/new"
  gh release download "$release" --repo "$repository" --dir "$directory" \
    --pattern update-manifest.json --pattern update-manifest.json.sig > /dev/null 2>&1 || true
}

# A release passed over in the search for a head goes unmentioned: publish-feed.sh warns.
skipped_release() {
  :
}

require_agent_key

gh release list --repo "$repository" --exclude-drafts --limit 1000 \
  --json tagName,isPrerelease,isDraft > "$work/releases.json"
find_head stable
stable_head=$head_tag
find_head beta
beta_head=$head_tag
# publish-feed.sh leaves out a beta head that the stable head has caught up with, since a beta
# install takes the newer of the two; renewing it would be work for a file nobody reads.
beta_served=$beta_head
if beta_left_out "$beta_head" "$stable_head"; then
  beta_served=
fi

if [[ ${#tags[@]} -eq 0 ]]; then
  [[ -z "$stable_head" ]] || tags+=("$stable_head")
  [[ -z "$beta_served" ]] || tags+=("$beta_served")
  [[ ${#tags[@]} -gt 0 ]] \
    || die "(releases of $repository): expected a published release whose manifest verifies | received: none; name the release tags to refresh"
fi

for tag in "${tags[@]}"; do
  directory=$work/$tag
  draft=$(gh release view "$tag" --repo "$repository" --json isDraft --jq .isDraft)
  [[ "$draft" == false ]] || die "(release $tag): expected a published release, whose manifest the feed serves | received: isDraft=$draft; sign a draft with sign-release.sh"
  prerelease=$(gh release view "$tag" --repo "$repository" --json isPrerelease --jq .isPrerelease)
  head=$stable_head
  [[ "$prerelease" == true ]] && head=$beta_head
  if [[ "$tag" == "$beta_head" && -z "$beta_served" && -z "$allow_older" ]]; then
    die "(release $tag): expected a release the feed serves | received: the beta head, which $stable_head has caught up with, so the feed leaves it out; pass --allow-older to sign it anyway"
  fi
  if [[ "$tag" != "$head" && -z "$allow_older" ]]; then
    die "(release $tag): expected the head of its channel, ${head:-none that verifies} | received: $tag; renewing it would leave the head to expire, so pass --allow-older to sign it anyway"
  fi
  fetch_release "$tag"
  [[ -f "$directory/update-manifest.json" && -f "$directory/update-manifest.json.sig" ]] \
    || die "(release $tag): expected update-manifest.json and its .sig | received: gh release download failed"
  # Fails unless the manifest verifies as signed, is this release's and gets a later expiry.
  "${tool[@]}" refresh --manifest "$directory/update-manifest.json" \
    --signature "$directory/update-manifest.json.sig" --signers "$signers" \
    --tag "$tag" --prerelease "$prerelease" --days "$days" ${now_option[@]+"${now_option[@]}"} \
    --output "$directory/new/update-manifest.json" > /dev/null
  echo "$prerelease" > "$directory/prerelease"
  echo "$tag (pre-release: $prerelease)"
  diff -u --label "$tag as signed" --label "$tag refreshed" \
    "$directory/update-manifest.json" "$directory/new/update-manifest.json" || true
done

echo "Signer    $signer, $fingerprint"
if [[ -z "$assume_yes" ]]; then
  read -r -p "Sign ${#tags[@]} manifest(s) valid for $days days? [y/N] " answer || answer=
  [[ "$answer" == y || "$answer" == Y ]] || die "(answer): expected y | received: ${answer:-nothing}; nothing was signed"
fi

# Everything is signed and verified before anything is uploaded.
for tag in "${tags[@]}"; do
  directory=$work/$tag
  prerelease=$(< "$directory/prerelease")
  sign_manifest "$directory/new"
  require_signed_by_signer "$directory/new" "$tag" "$prerelease"
done

# A release holds the manifest and its signature as two assets, so one upload can land
# without the other. Each release is listed before its upload starts, which is what makes
# the exit trap put the originals back if this fails on any of them.
for tag in "${tags[@]}"; do
  attempted+=("$tag")
  gh release upload "$tag" "$work/$tag/new/update-manifest.json" "$work/$tag/new/update-manifest.json.sig" \
    --repo "$repository" --clobber
done
attempted=()
# The feed is rebuilt from the releases; publishing it is what makes the new expiry reach
# the installs.
gh workflow run publish-update-feed.yml --repo "$repository" \
  || die "(workflow publish-update-feed.yml): expected it to start | received: gh workflow run failed; the releases hold the new signatures, so start it by hand"
echo
echo "Signed ${#tags[@]} manifest(s) and started publish-update-feed. Check it with:"
echo "  gh run list --repo $repository --workflow publish-update-feed.yml"
