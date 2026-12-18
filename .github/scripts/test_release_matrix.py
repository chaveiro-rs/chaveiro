"""Tests of release_matrix.py: which targets release.yml builds for which event.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`.
"""

import contextlib
import io
import json
import unittest

import release_matrix

INTEL_MACOS = "x86_64-apple-darwin"
APPLE_SILICON_MACOS = "aarch64-apple-darwin"
# Events that make a release or check that one can be made.
FULL_EVENTS = ("push", "workflow_dispatch", "schedule")


def targets_of(matrix: dict) -> list[str]:
    return [entry["target"] for entry in matrix["include"]]


def run_main(event: str) -> dict[str, str]:
    """The `key=value` lines main() prints, as the step appends them to GITHUB_OUTPUT."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        status = release_matrix.main(["--event", event])
    assert status == 0, f"(release_matrix.main): expected exit status 0 | received: {status}"
    return dict(line.split("=", 1) for line in out.getvalue().splitlines())


class ReleaseMatrixTest(unittest.TestCase):
    def test_a_pull_request_skips_only_intel_macos(self):
        self.assertFalse(release_matrix.is_full("pull_request"))
        targets = targets_of(release_matrix.build_matrix(False))
        self.assertNotIn(INTEL_MACOS, targets)
        self.assertIn(APPLE_SILICON_MACOS, targets)
        self.assertEqual(len(targets), 5, f"(pull request targets): expected 5 | received: {targets}")

    def test_every_other_event_builds_every_target(self):
        for event in FULL_EVENTS:
            with self.subTest(event=event):
                self.assertTrue(release_matrix.is_full(event), f"(is_full {event}): expected true | received: false")
                targets = targets_of(release_matrix.build_matrix(True))
                self.assertEqual(len(targets), 6, f"({event} targets): expected 6 | received: {targets}")
                self.assertEqual(targets[-1], INTEL_MACOS)

    def test_the_full_matrix_is_the_pull_request_matrix_plus_intel_macos(self):
        ordinary = release_matrix.build_matrix(False)["include"]
        full = release_matrix.build_matrix(True)["include"]
        self.assertEqual(full, ordinary + [release_matrix.INTEL_MACOS_TARGET])

    def test_no_target_is_listed_twice(self):
        targets = targets_of(release_matrix.build_matrix(True))
        self.assertEqual(len(targets), len(set(targets)), f"(matrix targets): expected unique | received: {targets}")

    def test_the_building_of_the_matrix_does_not_change_the_constants(self):
        before = list(release_matrix.ORDINARY_TARGETS)
        release_matrix.build_matrix(True)
        self.assertEqual(list(release_matrix.ORDINARY_TARGETS), before)

    def test_main_prints_the_outputs_the_version_job_publishes(self):
        for event, full in (("pull_request", "false"), *((event, "true") for event in FULL_EVENTS)):
            with self.subTest(event=event):
                outputs = run_main(event)
                self.assertEqual(outputs["full"], full, f"(full for {event}): expected {full} | received: {outputs}")
                matrix = json.loads(outputs["matrix"])
                self.assertEqual(matrix, release_matrix.build_matrix(full == "true"))
                self.assertNotIn("\n", outputs["matrix"])


if __name__ == "__main__":
    unittest.main()
