"""Tests of sign-release.sh against FakeGithubCli and a sandbox agent.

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
from release_testing.sandbox import SCRIPTS, Sandbox

REPOSITORY = "chaveiro-rs/chaveiro"
SIGN_RELEASE = SCRIPTS / "sign-release.sh"

SANDBOX = None
PRIMARY = BACKUP = STRANGER = None
SIGNERS = None


def setUpModule():
    global SANDBOX, PRIMARY, BACKUP, STRANGER, SIGNERS
    SANDBOX = Sandbox()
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
        other = SANDBOX.root / "other-agent.sock"
        agent = subprocess.run(["ssh-agent", "-a", str(other), "-s"], capture_output=True, text=True, check=True)
        pid = [w for w in agent.stdout.replace(";", " ").split() if w.startswith("SSH_AGENT_PID=")][0].split("=")[1]
        self.addCleanup(lambda: subprocess.run(["kill", pid], check=False))
        outcome = self.sign(extra_env={"SSH_AUTH_SOCK": str(other)})
        self.assertRefused(outcome, "(ssh-agent): expected the key of chaveiro-sign, SHA256:", "does not list it")
        self.assertFalse((self.draft / "update-manifest.json.sig").exists())

    def test_an_empty_ssh_auth_sock_is_refused(self):
        self.assertRefused(self.sign(extra_env={"SSH_AUTH_SOCK": ""}), "(SSH_AUTH_SOCK): expected the agent that holds chaveiro-sign")

    def test_the_backup_key_signs_when_asked_to(self):
        SANDBOX.add_to_agent(BACKUP)
        self.assertAccepted(self.sign("--signer", "chaveiro-backup"))
        signer = um.verify(self.draft / "update-manifest.json", self.draft / "update-manifest.json.sig", SIGNERS, "v0.1.0", False)
        self.assertEqual(signer, "chaveiro-backup")

    def test_an_unknown_signer_name_is_refused(self):
        self.assertRefused(self.sign("--signer", "nobody"), "(signer nobody): expected one of chaveiro-sign | chaveiro-backup")


if __name__ == "__main__":
    unittest.main()
