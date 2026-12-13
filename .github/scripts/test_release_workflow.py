"""Tests of the shape of .github/workflows/release.yml that a run cannot show in a pull request.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. The workflow is
read as text, since no YAML library is installed on the runner.
"""

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / "workflows" / "release.yml"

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
        self.jobs = jobs_of(WORKFLOW.read_text(encoding="utf-8"))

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

    def test_the_draft_still_waits_for_the_assembled_release(self):
        self.assertIn("assemble", self.jobs["draft-release"]["needs"])
        condition = self.jobs["draft-release"]["if"] or ""
        for part in ("needs.assemble.result == 'success'", "github.event_name == 'push'", "github.ref_type == 'tag'"):
            self.assertIn(part, condition, f"(draft-release if): expected {part} | received: {condition!r}")


if __name__ == "__main__":
    unittest.main()
