# Signing and publishing a release

For the maintainer. CI builds a release and drafts it. The update manifest in the draft is
signed on your own machine, with a key no workflow can read, and only then published. A
workflow on the published release puts the manifest in the update feed, after verifying the
signature once more. [Security](security.md#how-updates-are-verified) explains what that
protects against.

## The steps

1. Set `[workspace.package] version` in `Cargo.toml`, the one place that has it, and
   regenerate the lock file and the changelog in the same commit:

   ```sh
   cargo update --workspace
   git cliff --tag v0.1.0 --output CHANGELOG.md
   ```

   For a summary above the generated notes of the release page, add
   `docs/releases/<version>.md`, named after the full version: a candidate `0.1.0-rc.1` does
   not use `0.1.0.md`. The whole changelog is rewritten each time, so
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
   version in `Cargo.toml`. The MSI of a pre-release has the three numbers for its version
   (`0.2.0` for `0.2.0-beta.1`), since an MSI version cannot carry the suffix.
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
   - `published_at` is later than the clock plus an hour, which would raise every install's
     clock floor past the real time (see [The manifest](#the-manifest));
   - the agent does not hold the signer's key.

   It then sets `expires` in the manifest (90 days from now, `--days N` for another count
   up to 366), prints the manifest, the
   signer's fingerprint and the manifest's SHA-256, and asks. After a `y` it runs
   `ssh-keygen -Y sign -U -f <signer public key> -n chaveiro-update update-manifest.json`,
   so the agent signs (with chaveiro, its dialog asks you), verifies the result against
   `packaging/update-signers`, and uploads the manifest, which now has `expires`, and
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

A release whose manifest cannot be downloaded is not skipped, since a lower release would
take its place in the feed: after three tries the run fails and the site stays as it is. Run
it again.

To rebuild the feed without publishing anything, run `gh workflow run
publish-update-feed.yml`. It verifies every release it serves the same way and requires an
`expires`, but it serves a manifest that has already expired: installs refuse it until you
sign it again. [Keeping the feed fresh](#keeping-the-feed-fresh)
has the procedure.

A stable release does not appear on `beta.json`, and a stable install never reads
`beta.json`. An install on the beta channel reads both files and is offered the newer
release by version, so it moves to the stable release that follows its last beta without
changing channel. Because of that, a beta head that stable has caught up with (the stable
release is the same version or higher) is left out of the feed and `beta.json` is not
served until a newer beta is published. The run says so in its log and summary. Serving it
would only add a signature that expires and has to be signed again.

### Releases the feed does not serve

The feed holds the newest release of each channel and no older ones. An install that is
several releases behind is offered the newest directly, which is right unless that release
cannot be installed over the version it runs (it drops a state format, say). The feed does
not list the steps in between. Each file it served would have to be signed again every 90
days through your agent for as long as it stays there, and the page of a release is at a
fixed address anyway. So the release says it instead: sign it with

```sh
.github/scripts/sign-release.sh --minimum-installed 0.3.0 v0.4.0
```

and its manifest carries `"minimum_installed": "0.3.0"`, the oldest version that may update
straight to it. An install older than that is told, by `chaveiro update check`, to install
0.3.0 first and where its page is, and `chaveiro update stage` refuses; once it runs 0.3.0
or newer it stages 0.4.0 as usual. The value must be lower than the release's own version,
and `sign-release.sh` checks with `gh release view` that it names a published release
(not a draft) and, for a stable release, a stable one, since that is where a person is
sent. `resign-feed.sh` keeps it. Older clients that do not know the field ignore it, so leave it unset for a
release every install can take.

## Keeping the feed fresh

A signed manifest is refused by every install once its `expires` has passed, so a feed that
is not signed again stops offering updates (`chaveiro update check` says the manifest
expired). Nothing in CI can sign it again: the key lives in your agent. So you do it, about
every two months:

```sh
.github/scripts/resign-feed.sh
```

With no tag it takes the head of each channel, `stable` and `beta`: the highest published
release whose manifest verifies, which is what `publish-update-feed` serves (a beta head
that stable has caught up with is left out, as the feed leaves it out). The tags come
from `gh release list` and never from the live feed, which could point at an older release
and get it renewed while the real head expired. A tag you name that is not the head of its
channel is refused; `--allow-older` signs it anyway. For each one it downloads the manifest
and signature from the release and requires that the
signature still verifies against `packaging/update-signers`. It then changes `expires` to
90 days from now (`--days N`, up to 366) and nothing else, so `version`, `published_at` and
the assets are untouched, and rollback protection sees the same manifest. It shows the
difference, asks once, signs every manifest through the agent, verifies each signature,
and only then replaces `update-manifest.json` and its `.sig` on the releases and runs the
`publish-update-feed` workflow. A failure before the upload leaves the feed as it was.
`--yes`, `--signer chaveiro-backup` and explicit tags (`resign-feed.sh v0.1.0`) work as in
`sign-release.sh`.

A release holds the manifest and its signature as two assets, so an upload that fails
between them would leave a new manifest beside the old signature, which does not verify,
and `publish-update-feed` would then quietly serve a lower release. When an upload fails,
the script puts the original pair back on every release it touched and says so. If that
fails too, it keeps the downloaded originals and prints one command per release, such as
`gh release upload v0.1.0 <dir>/v0.1.0/update-manifest.json <dir>/v0.1.0/update-manifest.json.sig
--clobber`; run those before anything else, then `gh workflow run publish-update-feed.yml`.

A release whose signature no longer verifies (its key was dropped from the signers file)
cannot be signed again this way, since the script will not vouch for a manifest the current
keys do not. Cut a new release instead. The feed skips such a release the same way.

The `check-update-feed` workflow runs every Monday and on demand. It reads the published
feed, verifies each channel against `packaging/update-signers`, and fails when a manifest
has expired or has less than 21 days left, and GitHub notifies the person who last changed
the schedule of a failed run. It holds no
secrets and signs nothing. A feed with no file yet passes. If it fails, run
`resign-feed.sh`. Ninety days with a 21-day alert leaves about two months to notice and
three weeks to act; [Security](security.md#how-updates-are-verified) says why that window.

## The manifest

`update-manifest.json`, schema 1, written by `.github/scripts/update_manifest.py`:

```json
{
  "schema": 1,
  "version": "0.1.0",
  "channel": "stable",
  "published_at": "2026-01-31T12:00:00Z",
  "expires": "2026-05-01T09:30:00Z",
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

`minimum_installed` is optional, written after `expires` when `sign-release.sh` is given
`--minimum-installed`; see [Releases the feed does not serve](#releases-the-feed-does-not-serve).

`published_at` is when CI assembled the draft, not when you publish it, so a manifest does
not change between signing and publishing, or when it is signed again. A consumer decides
whether an update is newer from `version`, never from the time.

An install does use `published_at` for one thing: the newest one it has seen is a floor
under its clock when it checks `expires`, so a machine whose clock was set back cannot
revive an expired manifest. That makes the value matter, and the signing side holds it to
the clock: `sign-release.sh`, `resign-feed.sh` and `publish-feed.sh` refuse a manifest
whose `published_at` is later than the time of the check plus an hour for clock skew, and
`expires` can be at most 366 days after the signing. The install itself does not second-guess
a signed `published_at`: any bound it applied against its own clock would be the clock an
attacker moved, which is what the floor is for.

`expires` is when the signature stops being accepted. The draft from CI does not have it:
`sign-release.sh` sets it as it signs, and `resign-feed.sh` moves it later. It is required,
and an install refuses a manifest without it rather than reading it as one that never
ends. That was possible to require outright because no release had been published when it
was added.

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
