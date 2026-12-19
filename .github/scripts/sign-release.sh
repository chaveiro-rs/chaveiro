#!/usr/bin/env bash
# Signs the update manifest of a draft release, on the maintainer's machine:
#
#   sign-release.sh [--yes] [--signer chaveiro-sign|chaveiro-backup] [--days N]
#                   [--minimum-installed V] <tag>
#
# `--minimum-installed V` is for a release that an install older than V cannot update to
# directly: the client then says to install V first, and does not stage the release.
# CI builds the draft and never holds a signing key. This script downloads the draft,
# checks that what CI built is what the manifest says, stamps the manifest's `expires` (N
# days from now, 90 by default: the signature is only good until then), shows it, asks,
# signs it with the key the SSH agent holds, verifies the result against
# packaging/update-signers and uploads update-manifest.json and its .sig. Publishing the
# release stays a separate step, and so does signing it again before it expires
# (resign-feed.sh). docs/release-signing.md has the whole procedure.
#
# Needs gh (logged in), ssh-keygen, ssh-add, sha256sum, python3 and an SSH_AUTH_SOCK whose
# agent holds the signer's key. CHAVEIRO_REPOSITORY overrides chaveiro-rs/chaveiro, and
# CHAVEIRO_UPDATE_SIGNERS the signers file, and CHAVEIRO_SIGN_NOW the time `--days` counts
# from; all three exist for the tests.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repository=${CHAVEIRO_REPOSITORY:-chaveiro-rs/chaveiro}
signers=${CHAVEIRO_UPDATE_SIGNERS:-$here/../../packaging/update-signers}
namespace=chaveiro-update
tool=(python3 "$here/update_manifest.py")

die() {
  echo "error: $*" >&2
  exit 1
}

assume_yes=
signer=chaveiro-sign
expiry=(--days 90)
now_option=()
[[ -z "${CHAVEIRO_SIGN_NOW:-}" ]] || now_option=(--now "$CHAVEIRO_SIGN_NOW")
minimum=()
tag=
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
      expiry=(--days "$2")
      shift
      ;;
    --minimum-installed)
      [[ $# -ge 2 ]] || die "(--minimum-installed): expected a version | received: nothing"
      minimum=(--minimum-installed "$2")
      shift
      ;;
    -*) die "($1): expected --yes | --signer NAME | --days N | --minimum-installed V | received: an unknown option" ;;
    *)
      [[ -z "$tag" ]] || die "(arguments): expected one release tag | received: $tag and $1"
      tag=$1
      ;;
  esac
  shift
done
[[ -n "$tag" ]] || die "(arguments): expected usage: sign-release.sh [--yes] [--signer NAME] [--days N] [--minimum-installed V] <tag> | received: no tag"

for program in gh ssh-keygen ssh-add sha256sum python3; do
  command -v "$program" > /dev/null || die "($program): expected it on the PATH | received: not found"
done
# An unset socket would make ssh-keygen look for another agent or ask for a key file.
[[ -n "${SSH_AUTH_SOCK:-}" ]] || die "(SSH_AUTH_SOCK): expected the agent that holds $signer | received: unset"

# Whatever is downloaded stays in this directory, which goes away at the end.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

draft=$(gh release view "$tag" --repo "$repository" --json isDraft --jq .isDraft)
[[ "$draft" == true ]] || die "(release $tag): expected a draft, which no one has published | received: isDraft=$draft"
prerelease=$(gh release view "$tag" --repo "$repository" --json isPrerelease --jq .isPrerelease)

gh release download "$tag" --repo "$repository" --dir "$work"
[[ -f "$work/update-manifest.json" ]] \
  || die "(update-manifest.json): expected the draft to carry the manifest | received: none; was the draft made by the release workflow?"
[[ ! -e "$work/update-manifest.json.sig" ]] \
  || die "(update-manifest.json.sig): expected none on a draft that is not signed yet | received: one; delete it from the draft to sign again"

echo "== checksums"
(cd "$work" && sha256sum --check --strict SHA256SUMS)
# Every program file must be in SHA256SUMS, or a file could be added to the draft by hand.
for path in "$work"/chaveiro-*; do
  name=${path##*/}
  grep -q "^[0-9a-f]\{64\}  \*\?$name\$" "$work/SHA256SUMS" \
    || die "($name): expected a line in SHA256SUMS | received: none"
done

echo "== attestations"
for path in "$work"/chaveiro-*; do
  gh attestation verify "$path" --repo "$repository" \
    --signer-workflow "$repository/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag" > /dev/null \
    || die "(${path##*/}): expected a build attestation from the release workflow at $tag | received: gh attestation verify failed"
  echo "${path##*/}: attested"
done

echo "== manifest"
"${tool[@]}" check-assets --manifest "$work/update-manifest.json" --dir "$work" \
  --repository "$repository" --tag "$tag" --prerelease "$prerelease"

# The expiry is part of what is signed, so it is set here, when the signature is made, and
# not by CI when it assembled the draft days earlier. So is `--minimum-installed`, the
# oldest install that may update straight to this release (the expansion form keeps an empty
# array from failing under `set -u` in the bash 3.2 of macOS).
"${tool[@]}" stamp --manifest "$work/update-manifest.json" "${expiry[@]}" ${minimum[@]+"${minimum[@]}"} ${now_option[@]+"${now_option[@]}"}

# The step is what a person is sent to, so it has to be a release they can open: published
# (a draft is not public) and, for a stable release, stable (a stable install would be sent
# to a pre-release). The stamp above has already refused a value that is not a version
# below this release's.
if [[ ${#minimum[@]} -gt 0 ]]; then
  step=v${minimum[1]}
  step_state=$(gh release view "$step" --repo "$repository" --json isDraft,isPrerelease \
    --jq '"\(.isDraft) \(.isPrerelease)"' 2> /dev/null) \
    || die "(--minimum-installed ${minimum[1]}): expected a published release $step | received: no such release in $repository"
  [[ "${step_state% *}" == false ]] \
    || die "(--minimum-installed ${minimum[1]}): expected a published release $step | received: $step is a draft, which no install can be sent to"
  if [[ "$prerelease" == false && "${step_state#* }" != false ]]; then
    die "(--minimum-installed ${minimum[1]}): expected a stable release, since $tag is stable | received: $step is a pre-release, which a stable install would not follow"
  fi
fi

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

cat "$work/update-manifest.json"
echo
echo "Release   $tag (pre-release: $prerelease)"
echo "Signer    $signer, $fingerprint"
echo "Manifest  $(sha256sum "$work/update-manifest.json" | cut -d' ' -f1)"
if [[ -z "$assume_yes" ]]; then
  read -r -p "Sign this manifest? [y/N] " answer || answer=
  [[ "$answer" == y || "$answer" == Y ]] || die "(answer): expected y | received: ${answer:-nothing}; nothing was signed"
fi

# -U takes the private key from the agent; the file holds only the public half.
ssh-keygen -Y sign -U -f "$work/signer.pub" -n "$namespace" "$work/update-manifest.json"

echo "== verify"
signed_by=$("${tool[@]}" verify --manifest "$work/update-manifest.json" \
  --signature "$work/update-manifest.json.sig" --signers "$signers" \
  --tag "$tag" --prerelease "$prerelease")
echo "$signed_by"
[[ "$signed_by" == *"signed by $signer,"* ]] \
  || die "(update-manifest.json.sig): expected signer: $signer | received: $signed_by"

# The draft's manifest is replaced by the stamped one the signature covers.
gh release upload "$tag" "$work/update-manifest.json" "$work/update-manifest.json.sig" --repo "$repository" --clobber
echo
echo "Signed and uploaded. Review the draft, then publish it:"
echo "  gh release edit $tag --repo $repository --draft=false"
