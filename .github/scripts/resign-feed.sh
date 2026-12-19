#!/usr/bin/env bash
# Signs the update manifests the feed serves again, with a later expiry, and publishes them:
#
#   resign-feed.sh [--yes] [--signer chaveiro-sign|chaveiro-backup] [--days N] [<tag>...]
#
# A signed manifest stops being accepted when its `expires` passes, so a feed that nobody
# refreshes stops offering updates instead of offering an old one forever. CI cannot sign,
# so the refresh is this command, on the maintainer's machine, through the SSH agent. Run it
# when `check-update-feed` reports a manifest close to its expiry, or whenever you like: a
# manifest with 60 days left is extended to N days from now, 90 by default.
#
# With no <tag>, it refreshes the releases the published feed serves now (stable and beta).
# For each one it downloads the manifest and signature from the release, requires that they
# still verify against packaging/update-signers, changes `expires` and nothing else, shows
# the change, asks once, signs every manifest through the agent, verifies each result, and
# only then replaces update-manifest.json and its .sig on the releases and runs the
# publish-update-feed workflow, so that a failure half way leaves the feed as it was.
#
# Needs gh (logged in, allowed to run workflows), ssh-keygen, ssh-add, python3 and an
# SSH_AUTH_SOCK whose agent holds the signer's key. CHAVEIRO_REPOSITORY overrides
# chaveiro-rs/chaveiro, CHAVEIRO_UPDATE_SIGNERS the signers file, CHAVEIRO_FEED_URL the feed
# that picks the default tags, and CHAVEIRO_RESIGN_NOW the time `--days` counts from; the
# last three exist for the tests. docs/release-signing.md has the procedure.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repository=${CHAVEIRO_REPOSITORY:-chaveiro-rs/chaveiro}
signers=${CHAVEIRO_UPDATE_SIGNERS:-$here/../../packaging/update-signers}
feed=${CHAVEIRO_FEED_URL:-https://${repository%%/*}.github.io/${repository##*/}/updates}
namespace=chaveiro-update
tool=(python3 "$here/update_manifest.py")

die() {
  echo "error: $*" >&2
  exit 1
}

assume_yes=
signer=chaveiro-sign
days=90
tags=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --yes) assume_yes=1 ;;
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
    -*) die "($1): expected --yes | --signer NAME | --days N | received: an unknown option" ;;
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
trap 'rm -rf "$work"' EXIT

now_option=()
[[ -z "${CHAVEIRO_RESIGN_NOW:-}" ]] || now_option=(--now "$CHAVEIRO_RESIGN_NOW")

if [[ ${#tags[@]} -eq 0 ]]; then
  # The feed says which releases it serves; each one is then taken from its release and
  # verified there, so nothing the feed says is trusted beyond the choice of tag.
  mapfile -t tags < <("${tool[@]}" feed-tags --base "$feed" --signers "$signers")
  [[ ${#tags[@]} -gt 0 ]] \
    || die "(feed $feed): expected at least one manifest to refresh | received: none is published; name the release tags to refresh"
fi

key=$("${tool[@]}" public-key --signers "$signers" --principal "$signer")
printf '%s %s\n' "$key" "$signer" > "$work/signer.pub"
fingerprint=$(ssh-keygen -l -f "$work/signer.pub" | cut -d' ' -f2)
# Read in full before grep looks at it: see sign-release.sh for why this is not a pipe.
agent_keys=$(ssh-add -L 2> /dev/null || true)
if ! grep -qF -- "${key#* }" <<< "$agent_keys"; then
  die "(ssh-agent): expected the key of $signer, $fingerprint | received: an agent that does not list it"
fi

for tag in "${tags[@]}"; do
  directory=$work/$tag
  mkdir -p "$directory/new"
  draft=$(gh release view "$tag" --repo "$repository" --json isDraft --jq .isDraft)
  [[ "$draft" == false ]] || die "(release $tag): expected a published release, whose manifest the feed serves | received: isDraft=$draft; sign a draft with sign-release.sh"
  prerelease=$(gh release view "$tag" --repo "$repository" --json isPrerelease --jq .isPrerelease)
  gh release download "$tag" --repo "$repository" --dir "$directory" \
    --pattern update-manifest.json --pattern update-manifest.json.sig \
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
  # -U takes the private key from the agent; the file holds only the public half.
  ssh-keygen -Y sign -U -f "$work/signer.pub" -n "$namespace" "$directory/new/update-manifest.json"
  signed_by=$("${tool[@]}" verify --manifest "$directory/new/update-manifest.json" \
    --signature "$directory/new/update-manifest.json.sig" --signers "$signers" \
    --tag "$tag" --prerelease "$prerelease")
  echo "$signed_by"
  [[ "$signed_by" == *"signed by $signer,"* ]] \
    || die "(update-manifest.json.sig): expected signer: $signer | received: $signed_by"
done

for tag in "${tags[@]}"; do
  gh release upload "$tag" "$work/$tag/new/update-manifest.json" "$work/$tag/new/update-manifest.json.sig" \
    --repo "$repository" --clobber
done
# The feed is rebuilt from the releases; publishing it is what makes the new expiry reach
# the installs.
gh workflow run publish-update-feed.yml --repo "$repository"
echo
echo "Signed ${#tags[@]} manifest(s) and started publish-update-feed. Check it with:"
echo "  gh run list --repo $repository --workflow publish-update-feed.yml"
