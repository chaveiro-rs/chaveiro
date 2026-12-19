"""Tests of the shape of the two update-feed workflows, which a run cannot show in a pull request.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. The workflows are
read as text, since no YAML library is installed on the runner. What matters here is the
rule of the release process: a workflow reads the feed and the signers, and never signs.
"""

import re
import unittest
from pathlib import Path

import update_manifest as um

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
FEED_WORKFLOWS = ("publish-update-feed.yml", "check-update-feed.yml")


class FeedWorkflowsTest(unittest.TestCase):
    def read(self, name: str) -> str:
        return (WORKFLOWS / name).read_text(encoding="utf-8")

    def test_no_feed_workflow_holds_or_uses_a_key(self):
        for name in FEED_WORKFLOWS:
            text = self.read(name)
            self.assertNotRegex(text, r"\$\{\{\s*secrets\.", f"({name}): expected no secret | received: one is read")
            for forbidden in ("ssh-keygen -Y sign", "ssh-add", "BEGIN OPENSSH PRIVATE KEY"):
                self.assertNotIn(forbidden, text, f"({name}): expected no signing step | received: {forbidden!r}")

    def test_the_freshness_check_is_weekly_and_can_be_run_by_hand(self):
        text = self.read("check-update-feed.yml")
        self.assertRegex(text, r'(?m)^  schedule:\n    - cron: "[^"]+"$')
        self.assertRegex(text, r"(?m)^  workflow_dispatch:$")

    def test_the_freshness_check_may_only_read_the_repository(self):
        text = self.read("check-update-feed.yml")
        self.assertRegex(text, r"(?m)^permissions: \{\}$")
        permissions = re.findall(r"(?m)^\s+(contents|issues|pages|id-token|actions|pull-requests): (\w+)$", text)
        self.assertEqual(permissions, [("contents", "read")], f"(check-update-feed.yml permissions): expected only contents: read | received: {permissions}")

    def test_the_freshness_check_warns_with_the_window_the_script_defaults_to(self):
        text = self.read("check-update-feed.yml")
        self.assertIn("update_manifest.py feed-freshness", text)
        self.assertIn("--signers packaging/update-signers", text)
        match = re.search(r"--warn-days (\d+)", text)
        self.assertIsNotNone(match, "(check-update-feed.yml): expected --warn-days N | received: none")
        self.assertEqual(int(match.group(1)), um.WARN_DAYS)

    def test_the_freshness_check_reads_the_scripts_from_the_default_branch(self):
        text = self.read("check-update-feed.yml")
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", text)


if __name__ == "__main__":
    unittest.main()
