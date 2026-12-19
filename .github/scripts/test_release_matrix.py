"""Tests of release_matrix.py: which targets release.yml builds for which event.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`.
"""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import release_matrix

INTEL_MACOS = "x86_64-apple-darwin"
APPLE_SILICON_MACOS = "aarch64-apple-darwin"
# Events that make a release or check that one can be made.
FULL_EVENTS = ("push", "workflow_dispatch", "schedule")


def targets_of(matrix: dict) -> list[str]:
    return [entry["target"] for entry in matrix["include"]]


def cargo_toml(version: str) -> str:
    """A root Cargo.toml reduced to what the scope reads."""
    return f'[workspace]\nmembers = ["crates/*"]\n\n[workspace.package]\nversion = "{version}"\nedition = "2024"\n'


def run_main_raw(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = release_matrix.main(argv)
    return status, out.getvalue(), err.getvalue()


def run_main(event: str, base_version: str | None = None, head_version: str = "0.1.0") -> dict[str, str]:
    """The `key=value` lines main() prints, as the step appends them to GITHUB_OUTPUT."""
    with tempfile.TemporaryDirectory() as scratch:
        argv = ["--event", event]
        if base_version is not None:
            base, head = Path(scratch, "base-Cargo.toml"), Path(scratch, "Cargo.toml")
            base.write_text(cargo_toml(base_version), encoding="utf-8")
            head.write_text(cargo_toml(head_version), encoding="utf-8")
            argv += ["--base-cargo", str(base), "--head-cargo", str(head)]
        status, out, err = run_main_raw(argv)
    assert status == 0, f"(release_matrix.main): expected exit status 0 | received: {status}, {err}"
    return dict(line.split("=", 1) for line in out.splitlines())


class ReleaseMatrixTest(unittest.TestCase):
    def test_a_pull_request_skips_only_intel_macos(self):
        self.assertFalse(release_matrix.is_full("pull_request", "0.1.0", "0.1.0"))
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
        cases = (
            ("pull_request", "0.1.0", "false"),
            ("pull_request", "0.1.0-rc.1", "false"),
            *((event, None, "true") for event in FULL_EVENTS),
        )
        for event, base_version, full in cases:
            with self.subTest(event=event, base_version=base_version):
                outputs = run_main(event, base_version, head_version=base_version or "0.1.0")
                self.assertEqual(outputs["full"], full, f"(full for {event}): expected {full} | received: {outputs}")
                matrix = json.loads(outputs["matrix"])
                self.assertEqual(matrix, release_matrix.build_matrix(full == "true"))
                self.assertNotIn("\n", outputs["matrix"])

    def test_a_pull_request_that_changes_the_workspace_version_is_full(self):
        self.assertTrue(release_matrix.is_full("pull_request", "0.1.0", "0.2.0"))
        self.assertTrue(release_matrix.is_full("pull_request", "0.1.0", "0.1.1-rc.1"))
        outputs = run_main("pull_request", "0.1.0", head_version="0.2.0")
        self.assertEqual(outputs["full"], "true", f"(full for a version bump): expected true | received: {outputs}")
        self.assertIn(INTEL_MACOS, targets_of(json.loads(outputs["matrix"])))

    def test_a_pull_request_without_its_versions_fails_instead_of_building_less(self):
        for base, head in ((None, "0.1.0"), ("0.1.0", None), (None, None)):
            with self.subTest(base=base, head=head), self.assertRaisesRegex(ValueError, r"\(pull request scope\): expected"):
                release_matrix.is_full("pull_request", base, head)
        # The step passes --base-cargo for a pull request; a missing flag must not mean "unchanged".
        status, _, err = run_main_raw(["--event", "pull_request"])
        self.assertEqual(status, 1, f"(main without --base-cargo): expected exit status 1 | received: {status}")
        self.assertIn("::error::(pull request scope): expected", err)

    def test_workspace_version_reads_the_workspace_package_not_a_dependency(self):
        text = cargo_toml("1.2.3") + '\n[workspace.dependencies]\nserde = { version = "9.9.9" }\n'
        self.assertEqual(release_matrix.workspace_version(text), "1.2.3")
        with self.assertRaisesRegex(ValueError, r"\(Cargo.toml\): expected a \[workspace.package\] version"):
            release_matrix.workspace_version('[package]\nversion = "1.0.0"\n')


if __name__ == "__main__":
    unittest.main()
