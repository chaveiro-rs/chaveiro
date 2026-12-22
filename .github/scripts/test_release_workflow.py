"""Tests of the shape of .github/workflows/release.yml that a run cannot show in a pull request.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. The workflow is
read as text, since no YAML library is installed on the runner.
"""

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / "workflows" / "release.yml"
CI_WORKFLOW = WORKFLOW.with_name("ci.yml")


def jobs_of(text: str) -> dict[str, dict]:
    """{job: {"needs": [...], "if": str | None}} read from the top level of `jobs:`."""
    body = text.split("\njobs:\n", 1)[1]
    jobs: dict[str, dict] = {}
    current = None
    for line in body.splitlines():
        header = re.match(r"^  ([a-z][a-z0-9-]*):\s*$", line)
        if header:
            current = jobs.setdefault(header.group(1), {"needs": [], "if": None})
            continue
        if current is None:
            continue
        needs = re.match(r"^    needs: \[(.*)\]\s*$", line)
        if needs:
            current["needs"] = [name.strip() for name in needs.group(1).split(",") if name.strip()]
        condition = re.match(r"^    if: (.*)$", line)
        if condition:
            current["if"] = condition.group(1)
    return jobs


def job_text(text: str, name: str) -> str:
    """The lines of one top-level job, from its header to the next job's."""
    body = text.split("\njobs:\n", 1)[1]
    match = re.search(rf"(?ms)^  {re.escape(name)}:\s*$.*?(?=^  [a-z][a-z0-9-]*:\s*$|\Z)", body)
    assert match, f"(release.yml job {name}): expected one | received: none in {sorted(jobs_of(text))}"
    return match.group(0)


class ReleaseWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.jobs = jobs_of(self.text)

    def test_the_jobs_are_read(self):
        for name in ("version", "build", "msi", "assemble", "draft-release"):
            self.assertIn(name, self.jobs, f"(release.yml jobs): expected {name} | received: {sorted(self.jobs)}")

    def test_every_version_builds_every_package(self):
        # A skipped job skips the jobs that need it, so a condition on one of these would
        # leave a tag, or only a pre-release, with no draft and a green run.
        for name in ("version", "notices", "build", "msi", "linux-packages", "linux-package-smoke", "assemble"):
            condition = self.jobs[name]["if"]
            self.assertIsNone(condition, f"(release.yml job {name}): expected no `if` | received: {condition!r}")
        self.assertIn("msi", self.jobs["assemble"]["needs"])

    def test_the_draft_is_made_for_a_tag_only(self):
        self.assertEqual(
            self.jobs["draft-release"]["if"],
            "${{ github.event_name == 'push' && github.ref_type == 'tag' }}",
        )
        self.assertIn("assemble", self.jobs["draft-release"]["needs"])

    def test_the_msi_is_upgraded_to_one_of_the_same_three_numbers(self):
        msi = job_text(self.text, "msi")
        for part in ("-NextMsi", "-NextVersion", "$env:VERSION.Split('-')[0] + '-smoke.1'"):
            self.assertIn(part, msi, f"(msi job): expected {part} | received: none")

    def test_the_build_matrix_comes_from_the_version_job(self):
        # A job-level `if` cannot read `matrix`, so a pull request drops Intel macOS through
        # the matrix the `version` job publishes. A literal matrix here would build it again.
        build = job_text(self.text, "build")
        self.assertIn("matrix: ${{ fromJSON(needs.version.outputs.matrix) }}", build)
        self.assertNotIn("x86_64-apple-darwin", build.split("steps:", 1)[0])
        self.assertIn("version", self.jobs["build"]["needs"])
        version = job_text(self.text, "version")
        self.assertIn("matrix: ${{ steps.scope.outputs.matrix }}", version)
        self.assertIn("full: ${{ steps.scope.outputs.full }}", version)

    def test_a_pull_request_reads_the_base_version_for_its_scope(self):
        scope = job_text(self.text, "version").split("- id: scope", 1)[1].split("- id: version", 1)[0]
        for part in ("BASE_SHA: ${{ github.event.pull_request.base.sha }}", "--base-cargo", "release_matrix.py"):
            self.assertIn(part, scope, f"(scope step): expected {part} | received: {scope}")

    def test_a_tag_is_gated_on_the_pull_request_that_prepared_it(self):
        version = job_text(self.text, "version")
        self.assertRegex(version, r"(?m)^      actions: read$")
        gate = version.split("release_preparation.py tag-gate", 1)
        self.assertEqual(len(gate), 2, "(version job): expected a release_preparation.py tag-gate step | received: none")
        step = gate[0].rsplit("      - ", 1)[1]
        self.assertIn("if: github.ref_type == 'tag'", step)
        self.assertIn("GH_TOKEN: ${{ github.token }}", step)
        # The gate is a step of `version`: `build` needs it, so nothing is built before it passes.
        self.assertIn("version", self.jobs["build"]["needs"])

    def test_the_changelog_and_the_checks_are_release_triggers(self):
        head = self.text.split("\npermissions:", 1)[0]
        for path in ("CHANGELOG.md", ".github/scripts/release_preparation.py", ".github/scripts/release_matrix.py"):
            self.assertIn(f"      - {path}\n", head, f"(release.yml paths): expected {path} | received: {head}")

    def test_ci_checks_that_a_version_change_regenerates_the_changelog(self):
        ci_text = CI_WORKFLOW.read_text(encoding="utf-8")
        job = job_text(ci_text, "release-preparation")
        self.assertIn("if: github.event_name == 'pull_request'", job)
        self.assertIn("release_preparation.py changelog --base-cargo", job)
        for file in ("Cargo.toml", "CHANGELOG.md"):
            self.assertIn(file, job.split("for file in", 1)[1].splitlines()[0])

    def test_the_weekly_run_builds_every_target_without_signing(self):
        self.assertRegex(self.text, r"(?m)^  schedule:\n    - cron: \"[^\"]+\"$")
        signing = re.search(r"- name: Check for the Developer ID secrets\n.*?\n        if: (.*)\n", self.text, re.S)
        self.assertIsNotNone(signing, "(Developer ID check step): expected one in release.yml | received: none")
        self.assertIn("github.event_name != 'schedule'", signing.group(1))

    def test_a_release_run_checks_both_macos_disk_images_in_assemble(self):
        assemble = job_text(self.text, "assemble")
        self.assertIn("for target in aarch64-apple-darwin x86_64-apple-darwin; do", assemble)
        self.assertIn("FULL: ${{ needs.version.outputs.full }}", assemble)
        self.assertIn('[[ "$FULL" == true ]]', assemble)


if __name__ == "__main__":
    unittest.main()
