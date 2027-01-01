# shellcheck shell=bash
# SC2034 and SC2154: the script that sources this reads and sets variables used here.
# shellcheck disable=SC2034,SC2154
# What sign-release.sh, resign-feed.sh and publish-feed.sh share. Sourced, not run: the
# script sets `here` to this directory first, and `work` (its scratch directory), `signer`
# and `repository` before it calls the functions that use them. Works with the bash 3.2 of macOS.

signers=${CHAVEIRO_UPDATE_SIGNERS:-$here/../../packaging/update-signers}
namespace=chaveiro-update
tool=(python3 "$here/update_manifest.py")

die() {
  echo "error: $*" >&2
  exit 1
}

# Stops unless the SSH agent holds the key of $signer. Leaves the public key in
# $work/signer.pub, for sign_manifest, and its fingerprint in `fingerprint`.
require_agent_key() {
  local key agent_keys
  key=$("${tool[@]}" public-key --signers "$signers" --principal "$signer")
  printf '%s %s\n' "$key" "$signer" > "$work/signer.pub"
  fingerprint=$(ssh-keygen -l -f "$work/signer.pub" | cut -d' ' -f2)
  # `ssh-add -L` fails on an agent with no keys, which is the same mistake as the wrong key.
  # The list is read in full before grep looks at it: in a pipe, grep -q quits at the first
  # match while the agent still has keys to write, and pipefail then reports ssh-add's SIGPIPE
  # as "key not listed" for an agent that holds more than a pipe's worth of keys.
  agent_keys=$(ssh-add -L 2> /dev/null || true)
  if ! grep -qF -- "${key#* }" <<< "$agent_keys"; then
    die "(ssh-agent): expected the key of $signer, $fingerprint | received: an agent that does not list it"
  fi
}

# verify_manifest <directory> <tag> <true|false>: verifies update-manifest.json and its .sig
# in <directory> as those of the release <tag>, and prints who signed them.
verify_manifest() {
  "${tool[@]}" verify --manifest "$1/update-manifest.json" \
    --signature "$1/update-manifest.json.sig" --signers "$signers" \
    --tag "$2" --prerelease "$3"
}

# sign_manifest <directory>: writes update-manifest.json.sig beside the manifest there.
sign_manifest() {
  # -U takes the private key from the agent; the file holds only the public half.
  ssh-keygen -Y sign -U -f "$work/signer.pub" -n "$namespace" "$1/update-manifest.json"
}

# require_signed_by_signer <directory> <tag> <true|false>: verify_manifest, and stops unless
# the signature is $signer's.
require_signed_by_signer() {
  local signed_by
  signed_by=$(verify_manifest "$@")
  echo "$signed_by"
  [[ "$signed_by" == *"signed by $signer,"* ]] \
    || die "(update-manifest.json.sig): expected signer: $signer | received: $signed_by"
}

# fetch_release <tag>: puts the manifest and the signature of a release in $work/<tag>, once.
# A release that has neither leaves the directory without them, which verify_manifest then
# reports. One that has them and cannot be downloaded stops the script after a few tries:
# passing it over would make a lower release the head of its channel.
fetch_release() {
  local release=$1 directory=$work/$1 attempt assets
  [[ -d "$directory" ]] && return 0
  mkdir -p "$directory"
  for attempt in 1 2 3; do
    [[ "$attempt" -eq 1 ]] || sleep "${CHAVEIRO_RETRY_SECONDS:-10}"
    assets=$(gh release view "$release" --repo "$repository" --json assets --jq '.assets[].name') || continue
    grep -qE '^update-manifest\.json(\.sig)?$' <<< "$assets" || return 0
    gh release download "$release" --repo "$repository" --dir "$directory" --clobber \
      --pattern update-manifest.json --pattern update-manifest.json.sig && return 0
  done
  die "(release $release): expected to download its update manifest | received: $attempt failed tries; run this again"
}

# find_head <stable|beta>: which release the channel serves, out of $work/releases.json. Sets
# `candidates` to the channel's published releases, highest first; `head_tag` to the first of
# them that verifies, empty when none does; and `head_report` to what verify said of it.
#
# The script defines `skipped_release <channel> <tag> <report>`, told of each release passed
# over.
find_head() {
  local channel=$1 is_prerelease=false candidate report
  [[ "$channel" == beta ]] && is_prerelease=true
  head_tag=
  head_report=
  candidates=()
  while read -r candidate; do
    candidates+=("$candidate")
  done < <("${tool[@]}" candidates --releases "$work/releases.json" --channel "$channel")
  # The expansion form keeps an empty array from failing under `set -u` in bash 3.2.
  for candidate in ${candidates[@]+"${candidates[@]}"}; do
    fetch_release "$candidate"
    if report=$(verify_manifest "$work/$candidate" "$candidate" "$is_prerelease" 2>&1); then
      head_tag=$candidate
      head_report=$report
      return 0
    fi
    skipped_release "$channel" "$candidate" "$report"
  done
}

# beta_left_out <beta-head> <stable-head>: whether the feed leaves the beta head out because
# the stable release has caught up with it. False when either channel has no head.
beta_left_out() {
  [[ -n "$1" && -n "$2" ]] \
    && [[ $("${tool[@]}" beta-superseded --beta "$1" --stable "$2") == true ]]
}
