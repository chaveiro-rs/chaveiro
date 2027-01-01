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
RESIGN_FEED = SCRIPTS / "resign-feed.sh"
RELEASE_LIB = SCRIPTS / "release-lib.sh"
# The tests' releases were assembled on 2026-01-31; this is the expiry of their signatures.
EXPIRES = "2026-03-01T12:00:00Z"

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

    def add_release(self, tag: str, *, draft: bool, signed_by=None, namespace="chaveiro-update", manifest_version=None, expires=None, published_at="2026-01-31T12:00:00Z"):
        """A release with a linux and a windows archive, SHA256SUMS and a manifest.

        A draft has the manifest CI assembles, with no `expires`; a published release has the
        one sign-release.sh stamped (`expires`, or EXPIRES), which the feed requires.
        """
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
        manifest = um.generate(directory, version, REPOSITORY, published_at)
        if manifest_version is not None:
            # A manifest that claims another release than the one it rides on.
            manifest["version"] = manifest_version
            manifest["channel"] = um.channel_of(manifest_version)
        if expires or not draft:
            manifest = um.with_expiry(manifest, expires or EXPIRES)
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
        env["CHAVEIRO_RETRY_SECONDS"] = "0"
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

    def uploaded_expiry(self):
        return json.loads((self.draft / "update-manifest.json").read_text())["expires"]

    def days_from_now(self, text):
        left = um.parse_time(text, "expires") - um.current_time(None)
        return left.total_seconds() / 86400

    def test_the_signature_stamps_the_default_ninety_days_and_the_stamped_manifest_is_uploaded(self):
        # The draft CI made has no expires; the one that is signed has, so the stamped file
        # must replace it on the draft or the signature would cover bytes nobody can see.
        self.assertNotIn("expires", json.loads((self.draft / "update-manifest.json").read_text()))
        outcome = self.sign()
        self.assertAccepted(outcome)
        self.assertAlmostEqual(self.days_from_now(self.uploaded_expiry()), um.EXPIRY_DAYS, delta=0.5)
        self.assertIn('"expires"', outcome.output, "(shown manifest): expected the expiry among what is asked about | received: none")
        self.assertEqual(um.verify(self.draft / "update-manifest.json", self.draft / "update-manifest.json.sig", SIGNERS, "v0.1.0", False), "chaveiro-sign")
        self.assertIn("--clobber", self.calls())

    def test_days_sets_the_window(self):
        self.assertAccepted(self.sign("--days", "30"))
        self.assertAlmostEqual(self.days_from_now(self.uploaded_expiry()), 30, delta=0.5)

    def test_a_window_a_year_long_or_longer_is_refused_and_nothing_is_signed(self):
        for days in ("0", "367"):
            outcome = self.sign("--days", days)
            self.assertRefused(outcome, "(--days): expected a whole number of days from 1 to 366", days)
            self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_the_time_days_count_from_can_be_set_for_the_tests(self):
        self.assertAccepted(self.sign("--days", "30", extra_env={"CHAVEIRO_SIGN_NOW": "2026-03-01T00:00:00Z"}))
        self.assertEqual(self.uploaded_expiry(), "2026-03-31T00:00:00Z")

    def test_there_is_no_option_to_sign_an_exact_expiry(self):
        outcome = self.sign("--expires", "2099-12-31T00:00:00Z")
        self.assertRefused(outcome, "(--expires): expected --yes | --signer NAME | --days N", "an unknown option")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_a_manifest_published_in_the_future_is_refused_and_nothing_is_signed(self):
        future = self.add_release("v0.2.0", draft=True, published_at="2099-01-01T00:00:00Z")
        outcome = self.sign(tag="v0.2.0")
        self.assertRefused(outcome, "(update-manifest.json published_at): expected a time no later than", "received: 2099-01-01T00:00:00Z")
        self.assertFalse((future / "update-manifest.json.sig").exists())
        self.assertNotIn("release upload", self.calls())

    def test_a_no_at_the_prompt_leaves_the_draft_manifest_unstamped(self):
        self.assertRefused(self.run_script(SIGN_RELEASE, "v0.1.0", stdin="n\n"), "nothing was signed")
        self.assertNotIn("expires", json.loads((self.draft / "update-manifest.json").read_text()))

    def test_a_minimum_installed_is_signed_into_the_manifest_after_the_expiry(self):
        self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        draft = self.add_release("v0.3.0", draft=True)
        outcome = self.sign("--minimum-installed", "0.2.0", tag="v0.3.0")
        self.assertAccepted(outcome)
        manifest = json.loads((draft / "update-manifest.json").read_text())
        self.assertEqual(manifest["minimum_installed"], "0.2.0")
        self.assertEqual(list(manifest)[3:6], ["published_at", "expires", "minimum_installed"])
        self.assertEqual(um.verify(draft / "update-manifest.json", draft / "update-manifest.json.sig", SIGNERS, "v0.3.0", False), "chaveiro-sign")
        self.assertIn('"minimum_installed": "0.2.0"', outcome.output, "(shown manifest): expected the step among what is asked about | received: none")
        self.assertIn("release view v0.2.0", self.calls())

    def test_a_minimum_installed_that_is_no_release_is_refused_and_nothing_is_signed(self):
        draft = self.add_release("v0.3.0", draft=True)
        outcome = self.sign("--minimum-installed", "0.2.0", tag="v0.3.0")
        self.assertRefused(outcome, "(--minimum-installed 0.2.0): expected a published release v0.2.0", "received: no such release")
        self.assertFalse((draft / "update-manifest.json.sig").exists())
        self.assertNotIn("release upload", self.calls())

    def test_a_minimum_installed_that_is_a_draft_is_refused(self):
        self.add_release("v0.2.0", draft=True)
        draft = self.add_release("v0.3.0", draft=True)
        outcome = self.sign("--minimum-installed", "0.2.0", tag="v0.3.0")
        self.assertRefused(outcome, "(--minimum-installed 0.2.0): expected a published release v0.2.0", "v0.2.0 is a draft")
        self.assertFalse((draft / "update-manifest.json.sig").exists())

    def test_a_pre_release_minimum_is_refused_on_a_stable_release_and_allowed_on_a_pre_release(self):
        self.add_release("v0.2.0-beta.1", draft=False, signed_by=PRIMARY)
        stable = self.add_release("v0.3.0", draft=True)
        outcome = self.sign("--minimum-installed", "0.2.0-beta.1", tag="v0.3.0")
        self.assertRefused(outcome, "(--minimum-installed 0.2.0-beta.1): expected a stable release, since v0.3.0 is stable", "v0.2.0-beta.1 is a pre-release")
        self.assertFalse((stable / "update-manifest.json.sig").exists())
        beta = self.add_release("v0.3.0-beta.1", draft=True)
        self.assertAccepted(self.sign("--minimum-installed", "0.2.0-beta.1", tag="v0.3.0-beta.1"))
        self.assertEqual(json.loads((beta / "update-manifest.json").read_text())["minimum_installed"], "0.2.0-beta.1")

    def test_a_release_signed_without_a_minimum_installed_has_none(self):
        self.assertAccepted(self.sign())
        self.assertNotIn("minimum_installed", json.loads((self.draft / "update-manifest.json").read_text()))

    def test_a_minimum_installed_that_is_not_below_the_release_is_refused_and_nothing_is_signed(self):
        for minimum in ("0.1.0", "0.2.0", "later"):
            outcome = self.sign("--minimum-installed", minimum)
            self.assertRefused(outcome, "--minimum-installed")
            self.assertFalse((self.draft / "update-manifest.json.sig").exists())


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

    def test_a_release_published_in_the_future_is_skipped_since_it_would_raise_every_clients_clock(self):
        signed = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0", draft=False, signed_by=PRIMARY, published_at="2099-01-01T00:00:00Z", expires="2099-04-01T00:00:00Z")
        outcome = self.rebuild()
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (signed / "update-manifest.json").read_bytes())
        self.assertIn("received: v0.2.0, skipped:", outcome.output)
        self.assertIn("published_at", outcome.output)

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
        self.assertRefused(self.publish("v0.1.0"), "(update-manifest.json.sig)")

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

    def test_a_download_that_fails_once_is_tried_again(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        head = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        outcome = self.rebuild(extra_env={"FAKE_GH_FAIL_DOWNLOADS": "v0.2.0=2"})
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (head / "update-manifest.json").read_bytes(), "(updates/stable.json): expected v0.2.0 | received: something else")

    def test_a_release_that_cannot_be_downloaded_does_not_hand_its_channel_to_a_lower_one(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        outcome = self.rebuild(extra_env={"FAKE_GH_FAIL_DOWNLOADS": "v0.2.0=99"})
        self.assertRefused(outcome, "(release v0.2.0): expected to download its update manifest", "HTTP 502")
        self.assertIsNone(self.feed("stable.json"))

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

    def test_a_beta_head_the_stable_release_has_caught_up_with_is_not_served(self):
        stable = self.add_release("v0.3.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.3.0-beta.2", draft=False, signed_by=PRIMARY)
        outcome = self.rebuild()
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (stable / "update-manifest.json").read_bytes())
        self.assertIsNone(self.feed("beta.json"), "(updates/beta.json): expected none for a beta that stable 0.3.0 follows | received: a file")
        self.assertIsNone(self.feed("beta.json.sig"))
        self.assertIn("received: v0.3.0-beta.2 is not newer than v0.3.0; the feed does not serve it", outcome.output)

    def test_a_beta_head_older_than_stable_is_not_served(self):
        self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.1.0-beta.1", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.rebuild())
        self.assertIsNotNone(self.feed("stable.json"))
        self.assertIsNone(self.feed("beta.json"))

    def test_a_beta_head_newer_than_stable_is_served_beside_it(self):
        stable = self.add_release("v0.3.0", draft=False, signed_by=PRIMARY)
        beta = self.add_release("v0.4.0-beta.1", draft=False, signed_by=PRIMARY)
        outcome = self.rebuild()
        self.assertAccepted(outcome)
        self.assertEqual(self.feed("stable.json"), (stable / "update-manifest.json").read_bytes())
        self.assertEqual(self.feed("beta.json"), (beta / "update-manifest.json").read_bytes())
        self.assertNotIn("the feed does not serve it", outcome.output)

    def test_publishing_a_beta_that_stable_already_passed_is_accepted_and_leaves_it_out(self):
        self.add_release("v0.3.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0-beta.1", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.publish("v0.2.0-beta.1", prerelease=True))
        self.assertIsNone(self.feed("beta.json"))

    def test_the_step_summary_says_when_the_beta_is_left_out(self):
        self.add_release("v0.3.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.3.0-beta.2", draft=False, signed_by=PRIMARY)
        summary = self.scratch / "summary.md"
        self.assertAccepted(self.run_script(PUBLISH_FEED, str(self.site), extra_env={"GITHUB_STEP_SUMMARY": str(summary)}))
        self.assertEqual(
            summary.read_text(),
            "- `updates/stable.json`: v0.3.0\n- `updates/beta.json`: none, v0.3.0-beta.2 is not newer than v0.3.0\n",
        )

    def test_the_step_summary_lists_each_channel_deployed(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        summary = self.scratch / "summary.md"
        outcome = self.run_script(PUBLISH_FEED, str(self.site), "v0.1.0", "false", extra_env={"GITHUB_STEP_SUMMARY": str(summary)})
        self.assertAccepted(outcome)
        self.assertEqual(summary.read_text(), "- `updates/stable.json`: v0.1.0\n")


class ResignFeedTests(ReleaseScriptTestCase):
    """resign-feed.sh: the same manifests, a later expiry, signed through the sandbox agent."""

    NOW = "2026-02-20T00:00:00Z"

    def setUp(self):
        super().setUp()
        SANDBOX.add_to_agent(PRIMARY)

    def resign(self, *arguments, stdin="", extra_env=None):
        environment = {"CHAVEIRO_RESIGN_NOW": self.NOW, **(extra_env or {})}
        return self.run_script(RESIGN_FEED, "--yes", *arguments, extra_env=environment, stdin=stdin)

    def manifest_pair(self, directory):
        return tuple((directory / f"update-manifest.json{suffix}").read_bytes() for suffix in ("", ".sig"))

    def expiry_of(self, directory):
        return json.loads((directory / "update-manifest.json").read_text())["expires"]

    def test_the_head_of_the_channel_is_signed_again_and_the_feed_is_rebuilt(self):
        release = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        before = json.loads((release / "update-manifest.json").read_text())
        outcome = self.resign()
        self.assertAccepted(outcome)
        self.assertEqual(self.expiry_of(release), "2026-05-21T00:00:00Z", "(expires): expected 90 days after the stamped now | received: another time")
        self.assertEqual(um.verify(release / "update-manifest.json", release / "update-manifest.json.sig", SIGNERS, "v0.1.0", False), "chaveiro-sign")
        after = json.loads((release / "update-manifest.json").read_text())
        self.assertEqual({k: v for k, v in after.items() if k != "expires"}, {k: v for k, v in before.items() if k != "expires"})
        self.assertIn("workflow run publish-update-feed.yml", self.calls())
        self.assertIn("release upload v0.1.0", self.calls())
        self.assertIn(f'-  "expires": "{EXPIRES}"', outcome.output, "(shown change): expected the old expiry removed | received: none")

    def test_the_head_of_both_channels_is_refreshed(self):
        stable = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        beta = self.add_release("v0.2.0-beta.1", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.resign("--days", "60"))
        for directory in (stable, beta):
            self.assertEqual(self.expiry_of(directory), "2026-04-21T00:00:00Z")
        um.verify(beta / "update-manifest.json", beta / "update-manifest.json.sig", SIGNERS, "v0.2.0-beta.1", True)

    def test_a_named_release_that_is_the_head_is_refreshed(self):
        release = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.resign("v0.1.0"))
        self.assertEqual(self.expiry_of(release), "2026-05-21T00:00:00Z")

    def test_the_head_is_the_highest_release_that_verifies_not_the_highest_published(self):
        older = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        unsigned = self.add_release("v0.2.0", draft=False)
        self.assertAccepted(self.resign())
        self.assertEqual(self.expiry_of(older), "2026-05-21T00:00:00Z")
        self.assertNotIn("v0.2.0", self.calls().split("release upload", 1)[-1])
        self.assertFalse((unsigned / "update-manifest.json.sig").exists())

    def test_a_head_that_cannot_be_downloaded_does_not_get_a_lower_release_signed(self):
        older = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        before = self.manifest_pair(older)
        outcome = self.resign(extra_env={"FAKE_GH_FAIL_DOWNLOADS": "v0.2.0=99"})
        self.assertRefused(outcome, "(release v0.2.0): expected to download its update manifest")
        self.assertEqual(self.manifest_pair(older), before)
        self.assertNotIn("release upload", self.calls())

    def test_an_older_release_than_the_head_is_not_renewed_and_nothing_is_uploaded(self):
        older = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        head = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        outcome = self.resign("v0.1.0")
        self.assertRefused(outcome, "(release v0.1.0): expected the head of its channel, v0.2.0 | received: v0.1.0", "--allow-older")
        self.assertEqual(self.expiry_of(older), EXPIRES)
        self.assertEqual(self.expiry_of(head), EXPIRES)
        self.assertNotIn("release upload", self.calls())
        self.assertNotIn("workflow run", self.calls())

    def test_the_older_release_is_signed_when_the_override_is_given(self):
        older = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        head = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.resign("--allow-older", "v0.1.0"))
        self.assertEqual(self.expiry_of(older), "2026-05-21T00:00:00Z")
        self.assertEqual(self.expiry_of(head), EXPIRES)

    def test_the_tags_never_come_from_a_published_feed(self):
        # A feed that serves v0.1.0 does not make it the one to renew: the releases decide.
        older = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        head = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        feed = self.scratch / "feed"
        feed.mkdir()
        for suffix in ("", ".sig"):
            shutil.copyfile(older / f"update-manifest.json{suffix}", feed / f"stable.json{suffix}")
        self.assertAccepted(self.resign(extra_env={"CHAVEIRO_FEED_URL": feed.as_uri()}))
        self.assertEqual(self.expiry_of(head), "2026-05-21T00:00:00Z")
        self.assertEqual(self.expiry_of(older), EXPIRES)

    def test_a_beta_head_is_checked_against_the_beta_releases(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        older_beta = self.add_release("v0.2.0-beta.1", draft=False, signed_by=PRIMARY)
        self.add_release("v0.2.0-beta.2", draft=False, signed_by=PRIMARY)
        self.assertRefused(self.resign("v0.2.0-beta.1"), "expected the head of its channel, v0.2.0-beta.2 | received: v0.2.0-beta.1")
        self.assertEqual(self.expiry_of(older_beta), EXPIRES)

    def test_a_beta_head_that_stable_has_caught_up_with_is_not_renewed_since_the_feed_leaves_it_out(self):
        stable = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        beta = self.add_release("v0.2.0-beta.1", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.resign())
        self.assertEqual(self.expiry_of(stable), "2026-05-21T00:00:00Z")
        self.assertEqual(self.expiry_of(beta), EXPIRES)
        self.assertRefused(self.resign("v0.2.0-beta.1"), "expected a release the feed serves", "v0.2.0 has caught up with", "--allow-older")
        self.assertAccepted(self.resign("--allow-older", "v0.2.0-beta.1"))
        self.assertEqual(self.expiry_of(beta), "2026-05-21T00:00:00Z")

    def test_a_manifest_that_has_already_expired_can_be_signed_again(self):
        release = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY, expires="2026-02-01T00:00:00Z")
        self.assertAccepted(self.resign())
        self.assertEqual(self.expiry_of(release), "2026-05-21T00:00:00Z")

    def test_with_no_release_that_verifies_and_no_tag_it_says_so(self):
        self.assertRefused(self.resign(), "expected a published release whose manifest verifies", "received: none")
        self.assertNotIn("workflow run", self.calls())
        self.add_release("v0.1.0", draft=False)
        self.assertRefused(self.resign(), "expected a published release whose manifest verifies", "received: none")
        self.assertNotIn("release upload", self.calls())

    def test_a_failed_upload_puts_the_originals_back_on_every_release_it_touched(self):
        stable = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        beta = self.add_release("v0.2.0-beta.1", draft=False, signed_by=PRIMARY)
        originals = {directory: self.manifest_pair(directory) for directory in (stable, beta)}
        outcome = self.resign(extra_env={"FAKE_GH_FAIL_UPLOADS": "2"})
        self.assertRefused(outcome, "(release upload): expected every manifest to be replaced", "putting the originals back", "The originals are back on v0.1.0 v0.2.0-beta.1")
        for directory, pair in originals.items():
            self.assertEqual(self.manifest_pair(directory), pair, f"(release {directory.name}): expected the signed original back | received: a different pair")
            um.verify(directory / "update-manifest.json", directory / "update-manifest.json.sig", SIGNERS, directory.name, "-" in directory.name)
        self.assertNotIn("workflow run", self.calls())

    def test_a_failed_upload_and_a_failed_restore_print_the_commands_and_keep_the_originals(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        outcome = self.resign(extra_env={"FAKE_GH_FAIL_UPLOADS": "1,2"})
        self.assertRefused(outcome, "(rollback): expected the originals back on v0.1.0", "Put them back with:", "gh release upload v0.1.0 ")
        # The commands name files that still exist, so the maintainer can run them.
        named = [word for word in outcome.output.split() if word.startswith("/") and word.endswith("/update-manifest.json.sig") and "/new/" not in word]
        self.assertTrue(named, f"(recovery commands): expected the original .sig named | received:\n{outcome.output}")
        self.assertTrue(Path(named[0]).exists(), f"(recovery command): expected {named[0]} kept | received: removed")
        shutil.rmtree(Path(named[0]).parent.parent, ignore_errors=True)

    def test_a_no_at_the_prompt_signs_and_uploads_nothing(self):
        release = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        outcome = self.run_script(RESIGN_FEED, "v0.1.0", stdin="n\n", extra_env={"CHAVEIRO_RESIGN_NOW": self.NOW})
        self.assertRefused(outcome, "expected y | received: n; nothing was signed")
        self.assertEqual(self.expiry_of(release), EXPIRES)
        self.assertNotIn("release upload", self.calls())

    def test_a_draft_is_refused(self):
        self.add_release("v0.1.0", draft=True)
        self.assertRefused(self.resign("v0.1.0"), "(release v0.1.0): expected a published release", "sign a draft with sign-release.sh")

    def test_a_release_whose_manifest_was_edited_after_signing_is_refused_and_nothing_is_uploaded(self):
        good = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        bad = self.add_release("v0.2.0", draft=False, signed_by=PRIMARY)
        manifest = json.loads((bad / "update-manifest.json").read_text())
        manifest["targets"]["x86_64-unknown-linux-gnu"][0]["url"] = "https://example.invalid/evil.tar.gz"
        (bad / "update-manifest.json").write_text(um.render(manifest))
        # Not the head any more, since the head is the highest release that verifies, so
        # the override is needed to get as far as the check of the manifest itself.
        outcome = self.resign("--allow-older", "v0.1.0", "v0.2.0")
        self.assertRefused(outcome, "changed after signing")
        # Both are checked before either is signed, so the good one is left as it was too.
        self.assertEqual(self.expiry_of(good), EXPIRES)
        self.assertNotIn("release upload", self.calls())
        self.assertNotIn("workflow run", self.calls())

    def test_a_release_signed_by_a_key_the_signers_file_dropped_is_refused(self):
        self.add_release("v0.1.0", draft=False, signed_by=STRANGER)
        self.assertRefused(self.resign("--allow-older", "v0.1.0"), "expected signer: chaveiro-sign | chaveiro-backup", "unknown key")
        self.assertNotIn("release upload", self.calls())
        # Without the override it is no head either, since no release of the channel verifies.
        self.assertRefused(self.resign("v0.1.0"), "expected the head of its channel, none that verifies")

    def test_a_window_that_does_not_extend_the_expiry_is_refused(self):
        release = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY, expires="2026-12-01T00:00:00Z")
        self.assertRefused(self.resign("v0.1.0"), "a time after the current 2026-12-01T00:00:00Z")
        self.assertEqual(self.expiry_of(release), "2026-12-01T00:00:00Z")

    def test_an_agent_without_the_signer_key_is_refused_before_anything_is_downloaded(self):
        self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        other = SANDBOX.start_agent("other-resign-agent")
        outcome = self.resign("v0.1.0", extra_env={"SSH_AUTH_SOCK": str(other)})
        self.assertRefused(outcome, "(ssh-agent): expected the key of chaveiro-sign, SHA256:", "does not list it")
        self.assertNotIn("release download", self.calls())

    def test_the_backup_key_signs_when_asked_to(self):
        SANDBOX.add_to_agent(BACKUP)
        release = self.add_release("v0.1.0", draft=False, signed_by=PRIMARY)
        self.assertAccepted(self.resign("--signer", "chaveiro-backup", "v0.1.0"))
        self.assertEqual(um.verify(release / "update-manifest.json", release / "update-manifest.json.sig", SIGNERS, "v0.1.0", False), "chaveiro-backup")

    def test_the_script_holds_no_key_and_asks_the_agent_for_the_signature(self):
        script = RESIGN_FEED.read_text(encoding="utf-8")
        library = RELEASE_LIB.read_text(encoding="utf-8")
        self.assertIn('source "$here/release-lib.sh"', script)
        self.assertIn('sign_manifest "$directory/new"', script)
        self.assertIn("ssh-keygen -Y sign -U", library)
        for text in (script, library):
            self.assertNotIn("secrets.", text)
            self.assertNotIn("-----BEGIN", text)


if __name__ == "__main__":
    unittest.main()
