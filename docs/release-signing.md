# Signing and publishing a release

For the maintainer. CI builds a release and drafts it. The update manifest in the draft is
signed on your own machine, with a key no workflow can read, and only then published. A
workflow on the published release puts the manifest in the update feed, after verifying the
signature once more. [Security](security.md#how-updates-are-verified) explains what that
protects against.

## The steps

1. Bump the workspace version and regenerate the changelog in the same commit:
   `git cliff --tag v0.1.0 --output CHANGELOG.md`. The whole file is rewritten each time, so
   a change to `cliff.toml` or `.cliffignore` reaches the earlier sections too; between
   releases it does not change (`git cliff --unreleased` previews the next section). The
   `release` workflow fails a version whose `CHANGELOG.md` has no `## [<version>]` section,
   before it builds anything. The file goes into the archives, the MSI and the `.deb` and
   `.rpm`. Open the bump as a pull request: a pull request that changes the workspace
   version builds every target, Intel macOS included, which an ordinary pull request
   leaves out, and CI fails one that changes the version without `CHANGELOG.md`. Merge it
   to `main` and push the tag (`git tag v0.1.0 && git push origin v0.1.0`). The tag's
   `version` job finds the pull request that merged the tagged commit and fails, before
   building, unless its `release` run built every target and succeeded on the pull
   request's head; a bump pushed straight to `main` fails it too. A tag with a pre-release suffix (`v0.2.0-beta.1`) drafts a pre-release on the
   `beta` channel; any other tag is `stable`. The tag must equal `v` plus the workspace
   version in `Cargo.toml`. A pre-release has no Windows MSI, because an MSI version cannot
   carry the suffix: its draft holds the archives, and the Windows zip is what the beta
   channel offers there.
2. The `release` workflow builds every target, attests the archives and drafts the release
   with the archives, `SHA256SUMS`, `update-manifest.json` and the notes. Read the notes and
   the manifest in the draft.
3. Sign it, from a shell whose `SSH_AUTH_SOCK` agent holds `chaveiro-sign` (`ssh-add -L`
   lists it; with chaveiro as the agent, from WSL through the relay):

   ```sh
   .github/scripts/sign-release.sh v0.1.0
   ```

   The script downloads the draft into a temporary directory and stops at the first of
   these:

   - the release is not a draft, or already has an `update-manifest.json.sig`;
   - `sha256sum --check SHA256SUMS` fails, or a `chaveiro-*` file is not listed in it;
   - `gh attestation verify` does not accept a `chaveiro-*` file as built by
     `release.yml` at that tag in this repository;
   - `update-manifest.json` does not describe the draft: another version or channel than
     the tag, or a different set of assets, hashes or sizes;
   - the agent does not hold the signer's key.

   It then prints the manifest, the signer's fingerprint and the manifest's SHA-256, and
   asks. After a `y` it runs `ssh-keygen -Y sign -U -f <signer public key> -n
   chaveiro-update update-manifest.json`, so the agent signs (with chaveiro, its dialog
   asks you), verifies the result against `packaging/update-signers`, and uploads
   `update-manifest.json.sig`. `--yes` skips the question, `--signer chaveiro-backup` signs
   with the backup key.
4. Publish the draft: `gh release edit v0.1.0 --draft=false`.
5. The `publish-update-feed` workflow runs. Check it with `gh run list
   --workflow publish-update-feed.yml`, then `curl -fsS
   https://chaveiro-rs.github.io/chaveiro/updates/stable.json` (or `beta.json`).
6. For a stable release, publish the package-manager files to Homebrew, the AUR and winget:
   [Publishing to Homebrew, the AUR and winget](packaging.md). It is by hand and never from
   CI, and it has nothing to do with the manifest signature.

If the workflow fails, the release is public but it is not in the feed, which keeps what it
had. The error names the cause: no signature, a key that is not in
`packaging/update-signers`, a signature in another namespace, a manifest changed after
signing, or a version or channel that is not the release's. Turn the release back into a
draft (`gh release edit v0.1.0 --draft=true`), fix it and publish again; publishing runs
the workflow again.

A release published without running `sign-release.sh` (from the web page, say) is not
refused by the publish that follows it, only skipped: see below.

## What the feed holds

`updates/stable.json` is the manifest of the highest published stable release that
verifies and `updates/beta.json` the one of the highest published pre-release that
verifies, each beside its `.sig`, byte for byte what the release has as
`update-manifest.json` and `update-manifest.json.sig`. Highest is by version, so a patch for
an old line published later does not replace a newer release. A Pages deployment replaces
the whole site, so each run rebuilds both channels from the published releases.

A release that does not verify (unsigned, or signed with a key since dropped from the
signers file) is never served: the run warns, naming it and why, and its channel serves the
next lower release that does verify. The run stays green, so read the warnings after
publishing. A channel with no release that verifies has no file.

To rebuild the feed without publishing anything, run `gh workflow run
publish-update-feed.yml`. It verifies every release it serves the same way.

Both channels are separate: a stable release does not appear on `beta.json`. An install on
the beta channel that wants the stable release must change channel.

## The manifest

`update-manifest.json`, schema 1, written by `.github/scripts/update_manifest.py`:

```json
{
  "schema": 1,
  "version": "0.1.0",
  "channel": "stable",
  "published_at": "2026-01-31T12:00:00Z",
  "targets": {
    "x86_64-pc-windows-msvc": [
      {
        "kind": "zip",
        "url": "https://github.com/chaveiro-rs/chaveiro/releases/download/v0.1.0/chaveiro-0.1.0-x86_64-pc-windows-msvc.zip",
        "sha256": "...",
        "size": 1234567
      }
    ]
  }
}
```

`published_at` is when CI assembled the draft, not when you publish it, so a manifest does
not change between signing and publishing. A consumer decides whether an update is newer
from `version`, never from the time.

Which release files become an asset, and of what kind, is the `ASSET_RULES` table in
`update_manifest.py`:

| File | Kind | Why |
| --- | --- | --- |
| `.zip` of a Windows target | `zip` | |
| `.msi` of a Windows target | `msi` | |
| `.tar.gz` of an Apple target | `app.tar.gz` | holds `Chaveiro.app` |
| `.tar.gz` of a Linux target | `tar.gz` | |
| `.deb`, `.rpm` | not listed | apt and dnf own what they installed and update it themselves |
| `.dmg` | not listed | installed by hand; the update takes the app archive |

A release file that no rule covers fails the `assemble` job, so a new package format is
decided on when it is added: add a rule, with a test in `test_update_manifest.py`. The
signature covers the SHA-256 of every listed asset, which is how a download from GitHub is
checked.

## Repository settings

Nothing in the workflows creates these, and none of them is a secret.

- **Pages source.** Settings > Pages > Build and deployment > Source: GitHub Actions.
- **The `github-pages` environment** (Settings > Environments) is matched against the ref
  of the run, and by default allows the default branch only. A run triggered by a release
  has the tag as its ref, so add a deployment tag rule for `v*` (Deployment branches and
  tags > Add deployment branch or tag rule > Tag, `v*`). A manual run of the workflow
  from `main` has `main` as its ref, so keep the branch rule for `main` as well; with only
  the tag rule the manual rebuild is rejected.
- **Who can publish.** Publishing a release is what puts a manifest in the feed, so keep
  write access to the repository to the people who may do it. No workflow publishes.

No secret is involved. If a workflow ever needs a signing key to work, the design is wrong:
that is exactly what this process keeps out of CI.

## Keys

`packaging/update-signers` lists both public keys in OpenSSH's `allowed_signers` format,
each limited to the namespace `chaveiro-update`. It is the one place the keys are written:
the workflows and `sign-release.sh` read it, and the updater embeds it.

| Name | Where | Use |
| --- | --- | --- |
| `chaveiro-sign` | The agent on your machine | Every release |
| `chaveiro-backup` | Offline | A release after the primary leaks, or is lost |

To check a signature by hand, with the manifest and its `.sig` downloaded:

```sh
ssh-keygen -Y verify -f packaging/update-signers -I chaveiro-sign \
  -n chaveiro-update -s update-manifest.json.sig < update-manifest.json
```

If the primary key leaks, sign the next release with `--signer chaveiro-backup` and remove
the old line from `packaging/update-signers`, adding a new key. An install trusts the keys
it was built with, so installs built before the change still trust the leaked key until
they update to a build that has the new file; that update must be signed by the backup,
which they trust. The updater's handling of this belongs to its own change.
