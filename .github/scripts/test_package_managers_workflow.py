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


if __name__ == "__main__":
    unittest.main()
