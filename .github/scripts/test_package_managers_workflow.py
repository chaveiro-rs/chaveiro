"""Tests of the shape of .github/workflows/package-managers.yml, which a run cannot show.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. The workflow is
read as text, since no YAML library is installed on the runner.
"""

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"


class PackageManagersWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.workflow = (WORKFLOWS / "package-managers.yml").read_text(encoding="utf-8")

    def test_the_checks_run_on_pull_requests_that_touch_the_packaging_only(self):
        triggers = self.workflow.split("\npermissions:", 1)[0]
        self.assertRegex(triggers, r"(?m)^  pull_request:\n    paths:\n")
        self.assertNotRegex(triggers, r"(?m)^  push:", "(package-managers.yml on): expected pull requests only | received: a push trigger")
        for path in (
            "packaging/homebrew/**",
            "packaging/aur/**",
            "packaging/winget/**",
            ".github/scripts/render_package_manifests.py",
            ".github/workflows/package-managers.yml",
        ):
            self.assertIn(f"      - {path}\n", triggers, f"(package-managers.yml paths): expected {path} | received: {triggers}")

    def test_no_check_takes_a_macos_runner(self):
        # macOS minutes are scarce (#161); Homebrew's style and audit run on Linux.
        self.assertNotRegex(self.workflow, r"(?i)runs-on:.*macos")

    def test_the_workflow_holds_no_secret_and_cannot_write(self):
        self.assertNotIn("secrets.", self.workflow)
        self.assertRegex(self.workflow, r"(?m)^permissions:\n  contents: read\n")

    def test_every_job_checks_one_system_with_its_own_tool(self):
        jobs = re.findall(r"(?m)^  ([a-z][a-z0-9-]*):\s*$", self.workflow.split("\njobs:\n", 1)[1])
        self.assertEqual(jobs, ["render-tests", "homebrew", "aur", "winget"])
        for tool in ("brew style", "brew audit --cask --strict", "archlinux:base-devel", "winget validate"):
            self.assertIn(tool, self.workflow)


class ReleaseWorkflowRenderStepTest(unittest.TestCase):
    """The release renders the package-manager files as an artifact, never as draft assets."""

    def setUp(self):
        self.release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        start = self.release.index("      - name: Package manager files\n")
        self.step = self.release[start:].split("\n      # The header is the changelog", 1)[0]

    def test_the_render_step_runs_after_the_checksums_on_a_full_stable_run_only(self):
        self.assertIn("env.FULL == 'true'", self.step)
        self.assertIn("!contains(env.VERSION, '-')", self.step)
        self.assertIn("render_package_manifests.py", self.step)
        self.assertIn("--sums release/SHA256SUMS", self.step)
        start = self.release.index("      - name: Package manager files\n")
        self.assertIn("sha256sum chaveiro-*.zip", self.release[:start], "(release.yml): expected the checksums before the render step | received: none")

    def test_a_render_problem_does_not_hold_back_the_release(self):
        self.assertIn("continue-on-error: true", self.step)

    def test_the_files_are_an_artifact_and_not_a_draft_asset(self):
        self.assertIn("name: package-manager-files", self.step)
        draft = self.release.split("name: Draft the release", 1)[1]
        self.assertNotIn("package-manager-files", draft, "(release.yml draft step): expected no rendered file among the assets | received: package-manager-files")


if __name__ == "__main__":
    unittest.main()
