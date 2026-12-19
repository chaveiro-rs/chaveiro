"""Tests of the shape of .github/workflows/release.yml that a run cannot show in a pull request.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. The workflow is
read as text, since no YAML library is installed on the runner.
"""

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / "workflows" / "release.yml"
CI_WORKFLOW = WORKFLOW.with_name("ci.yml")

# Jobs that are skipped for some tags. A job that needs one of them, directly or through
# another job, is skipped with it unless its own `if` has a status function.
SKIPPABLE = {"msi"}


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


def needs_skippable(jobs: dict[str, dict], name: str, seen: frozenset = frozenset()) -> bool:
    """Whether `name` needs a skippable job, directly or through the jobs it needs."""
    if name in seen:
        return False
    return any(
        need in SKIPPABLE or needs_skippable(jobs, need, seen | {name})
        for need in jobs[name]["needs"]
    )


def has_status_function(condition: str | None) -> bool:
    return condition is not None and re.search(r"!cancelled\(\)|always\(\)|!failure\(\)", condition) is not None


class ReleaseWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.jobs = jobs_of(self.text)

    def test_the_jobs_are_read(self):
        for name in ("version", "build", "msi", "assemble", "draft-release"):
            self.assertIn(name, self.jobs, f"(release.yml jobs): expected {name} | received: {sorted(self.jobs)}")

    def test_a_job_below_a_skippable_job_runs_when_that_job_is_skipped(self):
        # Without a status function in its `if`, GitHub adds `success()`, and a skipped
        # `needs` entry skips the job: a pre-release would be built and never drafted.
        for name in self.jobs:
            if needs_skippable(self.jobs, name):
                condition = self.jobs[name]["if"]
                self.assertTrue(
                    has_status_function(condition),
                    f"(release.yml job {name}): expected an `if` with !cancelled() because it needs "
                    f"{sorted(SKIPPABLE)} | received: {condition!r}",
                )

    def test_the_msi_job_is_skipped_for_a_version_with_a_suffix(self):
        condition = self.jobs["msi"]["if"] or ""
        self.assertIn("contains(needs.version.outputs.version, '-')", condition)
        self.assertIn("!", condition.split("contains", 1)[0])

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

    def test_the_draft_still_waits_for_the_assembled_release(self):
        self.assertIn("assemble", self.jobs["draft-release"]["needs"])
        condition = self.jobs["draft-release"]["if"] or ""
        for part in ("needs.assemble.result == 'success'", "github.event_name == 'push'", "github.ref_type == 'tag'"):
            self.assertIn(part, condition, f"(draft-release if): expected {part} | received: {condition!r}")


if __name__ == "__main__":
    unittest.main()
