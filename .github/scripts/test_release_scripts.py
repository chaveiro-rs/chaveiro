"""Tests of sign-release.sh and publish-feed.sh against FakeGithubCli and a sandbox agent.

The scripts run for real: sha256sum, ssh-keygen, ssh-add and python3 are the system's. Only
`gh` is the fake, and the agent holds throwaway keys. The real keys and the real agent are
never involved.
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import update_manifest as um
from release_testing.sandbox import SCRIPTS, start_sandbox_or_skip

REPOSITORY = "chaveiro-rs/chaveiro"
SIGN_RELEASE = SCRIPTS / "sign-release.sh"
PUBLISH_FEED = SCRIPTS / "publish-feed.sh"

SANDBOX = None
PRIMARY = BACKUP = STRANGER = None
SIGNERS = None


def setUpModule():
    global SANDBOX, PRIMARY, BACKUP, STRANGER, SIGNERS
    SANDBOX = start_sandbox_or_skip()
    PRIMARY = SANDBOX.make_key("chaveiro-sign")
    BACKUP = SANDBOX.make_key("chaveiro-backup")
    STRANGER = SANDBOX.make_key("stranger")
    SIGNERS = SANDBOX.write_signers([PRIMARY, BACKUP])


def tearDownModule():
    SANDBOX.close()


class Outcome:
    def __init__(self, completed: subprocess.CompletedProcess):
        self.status = completed.returncode
        self.output = completed.stdout


class ReleaseScriptTestCase(unittest.TestCase):
    """A store of releases that FakeGithubCli serves, and a way to run a script over it."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="chv190-store-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.store = self.scratch / "store"
        self.store.mkdir()
        self.releases = []
        self.write_releases()
        self.bin_dir = SANDBOX.shim_gh(self.store)

    def write_releases(self):
        (self.store / "releases.json").write_text(json.dumps(self.releases))

    def add_release(self, tag: str, *, draft: bool, signed_by=None, namespace="chaveiro-update", manifest_version=None):
        """A release with a linux and a windows archive, SHA256SUMS and a manifest."""
        version = tag[1:]
        prerelease = "-" in version
        directory = self.store / tag
        directory.mkdir()
        for target, extension in (("x86_64-unknown-linux-gnu", "tar.gz"), ("x86_64-pc-windows-msvc", "zip")):
            (directory / f"chaveiro-{version}-{target}.{extension}").write_bytes(f"{tag} {target}".encode())
        sums = "".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(directory.glob("chaveiro-*"))
        )
        (directory / "SHA256SUMS").write_text(sums)
        manifest = um.generate(directory, version, REPOSITORY, "2026-01-31T12:00:00Z")
        if manifest_version is not None:
            # A manifest that claims another release than the one it rides on.
            manifest["version"] = manifest_version
            manifest["channel"] = um.channel_of(manifest_version)
        (directory / "update-manifest.json").write_text(um.render(manifest))
        if signed_by is not None:
            signature = SANDBOX.sign(signed_by, namespace, directory / "update-manifest.json")
            assert signature.exists()
        self.releases.append({"tagName": tag, "isDraft": draft, "isPrerelease": prerelease})
        self.write_releases()
        return directory

    def edit_release_flag(self, tag: str, **flags):
        for release in self.releases:
            if release["tagName"] == tag:
                release.update(flags)
        self.write_releases()

    def run_script(self, script: Path, *arguments: str, extra_env=None, stdin="") -> Outcome:
        env = SANDBOX.env
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env['PATH']}"
        env["FAKE_GH_STORE"] = str(self.store)
        env["CHAVEIRO_UPDATE_SIGNERS"] = str(SIGNERS)
        env["CHAVEIRO_REPOSITORY"] = REPOSITORY
        env["GITHUB_REPOSITORY"] = REPOSITORY
        env.pop("GITHUB_STEP_SUMMARY", None)
        env.update(extra_env or {})
        completed = subprocess.run(
            ["bash", str(script), *arguments], capture_output=True, text=True, env=env, input=stdin, cwd=self.scratch, check=False
        )
        completed.stdout += completed.stderr
        return Outcome(completed)

    def calls(self) -> str:
        return (self.store / "calls.log").read_text() if (self.store / "calls.log").exists() else ""

    def assertRefused(self, outcome: Outcome, *fragments: str):
        self.assertNotEqual(outcome.status, 0, f"(exit status): expected non-zero | received: 0, output:\n{outcome.output}")
        for fragment in fragments:
            self.assertIn(fragment, outcome.output, f"(output): expected to contain {fragment!r} | received:\n{outcome.output}")

    def assertAccepted(self, outcome: Outcome):
        self.assertEqual(outcome.status, 0, f"(exit status): expected 0 | received: {outcome.status}, output:\n{outcome.output}")


class SignReleaseTests(ReleaseScriptTestCase):
    def setUp(self):
        super().setUp()
        SANDBOX.add_to_agent(PRIMARY)
        self.draft = self.add_release("v0.1.0", draft=True)

    def sign(self, *arguments, tag="v0.1.0", **kwargs):
        return self.run_script(SIGN_RELEASE, "--yes", *arguments, tag, **kwargs)

    def test_it_signs_the_draft_through_the_agent_and_uploads_a_signature_that_verifies(self):
        outcome = self.sign()
        self.assertAccepted(outcome)
        uploaded = self.draft / "update-manifest.json.sig"
        self.assertTrue(uploaded.exists(), f"(upload): expected update-manifest.json.sig in the draft | received:\n{outcome.output}")
        signer = um.verify(self.draft / "update-manifest.json", uploaded, SIGNERS, "v0.1.0", False)
        self.assertEqual(signer, "chaveiro-sign")
        self.assertIn("gh release edit v0.1.0", outcome.output)

    def test_it_shows_the_manifest_and_the_key_before_signing(self):
        outcome = self.sign()
        self.assertIn('"version": "0.1.0"', outcome.output)
        self.assertIn("Signer    chaveiro-sign, SHA256:", outcome.output)

    def test_without_yes_it_asks_and_a_no_signs_nothing(self):
        outcome = self.run_script(SIGN_RELEASE, "v0.1.0", stdin="n\n")
        self.assertRefused(outcome, "expected y | received: n; nothing was signed")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_a_yes_at_the_prompt_signs(self):
        self.assertAccepted(self.run_script(SIGN_RELEASE, "v0.1.0", stdin="y\n"))
        self.assertTrue((self.draft / "update-manifest.json.sig").exists())

    def test_a_beta_draft_is_signed_for_the_beta_channel(self):
        beta = self.add_release("v0.2.0-beta.1", draft=True)
        self.assertAccepted(self.sign(tag="v0.2.0-beta.1"))
        manifest = json.loads((beta / "update-manifest.json").read_text())
        self.assertEqual(manifest["channel"], "beta")
        um.verify(beta / "update-manifest.json", beta / "update-manifest.json.sig", SIGNERS, "v0.2.0-beta.1", True)

    def test_a_published_release_is_refused(self):
        self.edit_release_flag("v0.1.0", isDraft=False)
        self.assertRefused(self.sign(), "(release v0.1.0): expected a draft", "isDraft=false")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_a_draft_already_signed_is_refused(self):
        (self.draft / "update-manifest.json.sig").write_text("old")
        self.assertRefused(self.sign(), "(update-manifest.json.sig): expected none", "delete it from the draft")

    def test_a_draft_without_a_manifest_is_refused(self):
        (self.draft / "update-manifest.json").unlink()
        self.assertRefused(self.sign(), "(update-manifest.json): expected the draft to carry the manifest")

    def test_an_asset_that_no_longer_matches_SHA256SUMS_is_refused(self):
        (self.draft / "chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz").write_bytes(b"swapped")
        self.assertRefused(self.sign(), "FAILED")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_an_asset_missing_from_SHA256SUMS_is_refused(self):
        (self.draft / "chaveiro-0.1.0-aarch64-unknown-linux-gnu.tar.gz").write_bytes(b"added by hand")
        self.assertRefused(self.sign(), "(chaveiro-0.1.0-aarch64-unknown-linux-gnu.tar.gz): expected a line in SHA256SUMS")

    def test_an_asset_without_an_attestation_is_refused_by_name(self):
        (self.store / "unattested").write_text("chaveiro-0.1.0-x86_64-pc-windows-msvc.zip\n")
        self.assertRefused(self.sign(), "(chaveiro-0.1.0-x86_64-pc-windows-msvc.zip): expected a build attestation from the release workflow at v0.1.0")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_attestations_are_checked_against_the_workflow_and_the_tag(self):
        self.sign()
        self.assertIn("attestation verify", self.calls())
        self.assertIn(f"--signer-workflow {REPOSITORY}/.github/workflows/release.yml", self.calls())
        self.assertIn("--source-ref refs/tags/v0.1.0", self.calls())

    def test_a_manifest_that_does_not_describe_the_assets_is_refused(self):
        manifest = json.loads((self.draft / "update-manifest.json").read_text())
        manifest["targets"]["x86_64-pc-windows-msvc"][0]["sha256"] = "f" * 64
        (self.draft / "update-manifest.json").write_text(um.render(manifest))
        self.assertRefused(self.sign(), "x86_64-pc-windows-msvc/zip sha256")

    def test_an_agent_without_the_signer_key_is_refused(self):
        other = SANDBOX.start_agent("other-agent")
        outcome = self.sign(extra_env={"SSH_AUTH_SOCK": str(other)})
        self.assertRefused(outcome, "(ssh-agent): expected the key of chaveiro-sign, SHA256:", "does not list it")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_a_signer_key_listed_first_is_found_in_an_agent_that_lists_more_than_a_pipe_holds(self):
        # `ssh-add -L | grep -q` under pipefail died of SIGPIPE when grep matched the first
        # key and quit while the agent still had output to write; the signer was refused
        # although the agent held it. 70 keys with 1 KB comments (the longest ssh-keygen keeps)
        # are over a 64 KB pipe, so grep always quits before the agent's output is written.
        crowded = SANDBOX.start_agent("crowded-agent")
        SANDBOX.add_to_agent(PRIMARY, crowded)
        for number in range(70):
            SANDBOX.add_to_agent(SANDBOX.make_bulky_key(f"filler-{number}", 1000), crowded)
        listing = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True, check=True, env={**SANDBOX.env, "SSH_AUTH_SOCK": str(crowded)}).stdout
        self.assertGreater(len(listing), 64 * 1024, f"(ssh-add -L): expected more than 64 KiB of keys | received: {len(listing)} bytes")
        self.assertTrue(listing.startswith(PRIMARY.public), "(ssh-add -L): expected chaveiro-sign listed first | received: another key first")
        outcome = self.sign(extra_env={"SSH_AUTH_SOCK": str(crowded)})
        self.assertAccepted(outcome)
        self.assertTrue((self.draft / "update-manifest.json.sig").exists())

    def test_an_empty_ssh_auth_sock_is_refused(self):
        self.assertRefused(self.sign(extra_env={"SSH_AUTH_SOCK": ""}), "(SSH_AUTH_SOCK): expected the agent that holds chaveiro-sign")

    def test_the_backup_key_signs_when_asked_to(self):
        SANDBOX.add_to_agent(BACKUP)
        self.assertAccepted(self.sign("--signer", "chaveiro-backup"))
        signer = um.verify(self.draft / "update-manifest.json", self.draft / "update-manifest.json.sig", SIGNERS, "v0.1.0", False)
        self.assertEqual(signer, "chaveiro-backup")

    def test_an_unknown_signer_name_is_refused(self):
        self.assertRefused(self.sign("--signer", "nobody"), "(signer nobody): expected one of chaveiro-sign | chaveiro-backup")


class PublishFeedTests(ReleaseScriptTestCase):
    def setUp(self):
        super().setUp()
        self.site = self.scratch / "site"

    def publish(self, tag, prerelease=False):
        return self.run_script(PUBLISH_FEED, str(self.site), tag, "true" if prerelease else "false")

    def rebuild(self, **kwargs):
        """A run that publishes nothing (workflow_dispatch): no release is named."""
        return self.run_script(PUBLISH_FEED, str(self.site), **kwargs)

    def feed(self, name):
        path = self.site / "updates" / name
        return path.read_bytes() if path.exists() else None

    def test_both_channels_are_rebuilt_byte_for_byte_from_the_latest_published_releases(self):
        old = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        stable = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        beta = self.add_release("v0.3.0-beta.1", draft=False, signed_by=BACKUP)
        self.add_release("v0.4.0", draft=True)
        outcome = self.publish("v0.3.0-beta.1", prerelease=True)
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (stable / "update-manifest.json").read_bytes())
        self.assertEqual(self.feed("stable.json.sig"), (stable / "update-manifest.json.sig").read_bytes())
        self.assertEqual(self.feed("beta.json"), (beta / "update-manifest.json").read_bytes())
        self.assertEqual(self.feed("beta.json.sig"), (beta / "update-manifest.json.sig").read_bytes())
        self.assertNotEqual(self.feed("stable.json"), (old / "update-manifest.json").read_bytes())

    def test_the_feed_signature_verifies_for_the_feed_file(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.publish("v0.1.0"))
        for name in ("stable.json",):
            um.verify(self.site / "updates" / name, self.site / "updates" / (name + ".sig"), SIGNERS, "v0.1.0", False)

    def test_a_channel_with_no_published_release_has_no_file(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        outcome = self.publish("v0.1.0")
        self.assertAccepted(outcome)
        self.assertIsNone(self.feed("beta.json"))
        self.assertIn("no published beta release yet", outcome.output)

    def test_an_older_patch_published_later_does_not_replace_the_latest(self):
        newer = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.1.1", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.publish("v0.1.1"))
        self.assertEqual(self.feed("stable.json"), (newer / "update-manifest.json").read_bytes())

    def test_an_unsigned_release_is_refused_and_nothing_is_deployed(self):
        self.add_release("v0.1.0", draft=False)
        outcome = self.publish("v0.1.0")
        self.assertRefused(outcome, "(update-manifest.json.sig): expected a signature next to the manifest", "the release is unsigned")
        self.assertIsNone(self.feed("stable.json"))

    def test_an_unsigned_release_is_refused_even_when_another_release_is_the_latest(self):
        # The published release is refused for itself, not only when it ends up in the feed.
        self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.1.1", draft=False)
        outcome = self.publish("v0.1.1")
        self.assertRefused(outcome, "(update-manifest.json.sig): expected a signature next to the manifest")
        self.assertIsNone(self.feed("stable.json"))

    def test_a_signature_by_an_unknown_key_is_refused(self):
        self.add_release("v0.1.0", draft=False, signed_by=STRANGER)
        outcome = self.publish("v0.1.0")
        self.assertRefused(outcome, "(update-manifest.json.sig): expected signer: chaveiro-sign | chaveiro-backup | received: unknown key SHA256:")
        self.assertIsNone(self.feed("stable.json"))

    def test_a_signature_in_the_wrong_namespace_is_refused(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY, namespace="file")
        self.assertRefused(self.publish("v0.1.0"), "expected namespace: chaveiro-update | received: namespace 'file'")

    def test_a_manifest_edited_after_signing_is_refused(self):
        directory = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        manifest = json.loads((directory / "update-manifest.json").read_text())
        manifest["targets"]["x86_64-unknown-linux-gnu"][0]["url"] = "https://example.invalid/evil.tar.gz"
        (directory / "update-manifest.json").write_text(um.render(manifest))
        outcome = self.publish("v0.1.0")
        self.assertRefused(outcome, "a valid signature by chaveiro-sign over the bytes of update-manifest.json", "changed after signing")
        self.assertIsNone(self.feed("stable.json"))

    def test_a_manifest_for_another_version_than_the_release_is_refused(self):
        self.add_release("v0.1.1", draft=False, signed_by=PRIMARY, manifest_version="0.1.0")
        self.assertRefused(self.publish("v0.1.1"), "(update-manifest.json version): expected 0.1.1, the version of release v0.1.1 | received: '0.1.0'")

    def test_a_manifest_whose_channel_is_not_the_releases_is_refused(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.edit_release_flag("v0.1.0", isPrerelease=True)
        self.assertRefused(self.publish("v0.1.0", prerelease=True), "(update-manifest.json channel): expected beta, the channel of release v0.1.0", "received: 'stable'")

    def test_a_release_without_any_manifest_is_refused(self):
        directory = self.add_release("v0.1.0", draft=False)
        (directory / "update-manifest.json").unlink()
        self.assertRefused(self.publish("v0.1.0"), "no assets match the file pattern", "(update-manifest.json.sig)")

    def test_a_channel_with_no_release_that_verifies_has_no_file_and_a_warning(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0-beta.1", draft=False, signed_by=STRANGER)
        outcome = self.publish("v0.1.0")
        self.assertAccepted(outcome)
        self.assertIsNotNone(self.feed("stable.json"))
        self.assertIsNone(self.feed("beta.json"))
        self.assertIsNone(self.feed("beta.json.sig"))
        self.assertIn("::warning::(updates/beta.json): expected a release that verifies | received: v0.2.0-beta.1, skipped:", outcome.output)
        self.assertIn("received: none of v0.2.0-beta.1; the feed has no beta channel", outcome.output)

    def test_a_stable_release_published_unsigned_does_not_take_the_stable_channel_down(self):
        # Published from the web UI without sign-release.sh: it is the highest stable
        # release but cannot be served, and the next publish, of a beta, rebuilds the site.
        signed = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0", draft=False)
        beta = self.add_release("v0.3.0-beta.1", draft=False, signed_by=PRIMARY)
        outcome = self.publish("v0.3.0-beta.1", prerelease=True)
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (signed / "update-manifest.json").read_bytes(), "(updates/stable.json): expected the previous signed release, v0.1.0 | received: something else")
        self.assertEqual(self.feed("stable.json.sig"), (signed / "update-manifest.json.sig").read_bytes())
        self.assertEqual(self.feed("beta.json"), (beta / "update-manifest.json").read_bytes())
        self.assertIn("::warning::(updates/stable.json): expected a release that verifies | received: v0.2.0, skipped:", outcome.output)

    def test_the_channel_walks_down_past_every_release_that_does_not_verify(self):
        signed = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0", draft=False, signed_by=STRANGER)
        self.add_release("v0.3.0", draft=False)
        outcome = self.rebuild()
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (signed / "update-manifest.json").read_bytes())
        for skipped in ("v0.3.0", "v0.2.0"):
            self.assertIn(f"received: {skipped}, skipped:", outcome.output)
        self.assertNotIn("received: v0.1.0, skipped", outcome.output)

    def test_a_rebuild_with_no_release_named_verifies_every_release_it_serves(self):
        stable = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        beta = self.add_release("v0.2.0-beta.1", draft=False, signed_by=BACKUP)
        self.assertAccepted(self.rebuild())
        self.assertEqual(self.feed("stable.json"), (stable / "update-manifest.json").read_bytes())
        self.assertEqual(self.feed("beta.json"), (beta / "update-manifest.json").read_bytes())

    def test_a_rebuild_fails_when_no_release_verifies(self):
        self.add_release("v0.1.0", draft=False)
        outcome = self.rebuild()
        self.assertRefused(outcome, "(feed): expected at least one channel that verifies | received: none")
        self.assertIsNone(self.feed("stable.json"))

    def test_the_step_summary_lists_each_channel_deployed(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        summary = self.scratch / "summary.md"
        outcome = self.run_script(PUBLISH_FEED, str(self.site), "v0.1.0", "false", extra_env={"GITHUB_STEP_SUMMARY": str(summary)})
        self.assertAccepted(outcome)
        self.assertEqual(summary.read_text(), "- `updates/stable.json`: v0.1.0\n")


if __name__ == "__main__":
    unittest.main()
