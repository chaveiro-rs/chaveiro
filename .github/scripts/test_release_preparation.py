"""Tests of release_preparation.py: the changelog check of a version bump and the tag gate.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. GitHub is replaced
by FakeGitHub, which answers the three `gh api` paths the gate reads and records each request.
"""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import release_matrix
import release_preparation
from release_preparation import INTEL_MACOS_JOB, ReleaseGate, ReleasePreparationError

REPO = "owner/name"
TAGGED_SHA = "a" * 40
PULL_HEAD_SHA = "b" * 40
ORDINARY_JOBS = ["version", "build (aarch64-apple-darwin, macos-latest)", "build (x86_64-pc-windows-msvc, windows-latest)"]
FULL_JOBS = [*ORDINARY_JOBS, INTEL_MACOS_JOB]


def cargo_toml(version: str) -> str:
    return f'[workspace.package]\nversion = "{version}"\n'


def pull(number: int, *, merged: bool = True, base: str = "main", head: str = PULL_HEAD_SHA, merge_commit: str = TAGGED_SHA) -> dict:
    return {
        "number": number,
        "merged_at": "2026-12-19T00:00:00Z" if merged else None,
        "base": {"ref": base},
        "head": {"sha": head},
        "merge_commit_sha": merge_commit,
    }


def run(run_id: int, conclusion: str | None, event: str = "pull_request") -> dict:
    return {"id": run_id, "event": event, "conclusion": conclusion, "status": "completed" if conclusion else "in_progress"}


class FakeGitHub:
    """The answers of `gh api` for one tagged commit; unknown paths fail the test by name."""

    def __init__(self, pulls: list[dict], runs: list[dict], jobs_of_run: dict[int, list[str]]):
        self.pulls = pulls
        self.runs = runs
        self.jobs_of_run = jobs_of_run
        self.requests: list[str] = []

    def __call__(self, path: str) -> object:
        self.requests.append(path)
        if path.startswith(f"repos/{REPO}/commits/{TAGGED_SHA}/pulls"):
            return self.pulls
        if path.startswith(f"repos/{REPO}/actions/workflows/release.yml/runs?head_sha={PULL_HEAD_SHA}"):
            return {"workflow_runs": self.runs}
        for run_id, names in self.jobs_of_run.items():
            if path.startswith(f"repos/{REPO}/actions/runs/{run_id}/jobs"):
                return {"jobs": [{"name": name, "conclusion": "success"} for name in names]}
        raise AssertionError(f"(FakeGitHub): expected a path of the gate | received: {path}")


def gate_over(fake: FakeGitHub) -> ReleaseGate:
    return ReleaseGate(fake, REPO)


class ChangelogCheckTest(unittest.TestCase):
    def test_a_version_bump_without_a_changelog_change_fails(self):
        with self.assertRaises(ReleasePreparationError) as raised:
            release_preparation.check_changelog_regenerated(cargo_toml("0.1.0"), cargo_toml("0.2.0"), "# Changelog\n", "# Changelog\n")
        message = str(raised.exception)
        self.assertTrue(message.startswith("(release preparation): expected CHANGELOG.md regenerated"), message)
        self.assertIn("0.1.0 -> 0.2.0", message)
        self.assertIn("git cliff --tag v0.2.0", message)
        self.assertIn("| received: CHANGELOG.md identical to the base's", message)

    def test_a_version_bump_with_a_changed_changelog_passes(self):
        release_preparation.check_changelog_regenerated(cargo_toml("0.1.0"), cargo_toml("0.2.0"), "# Changelog\n", "# Changelog\n## [0.2.0]\n")

    def test_a_pull_request_that_keeps_the_version_needs_no_changelog_change(self):
        release_preparation.check_changelog_regenerated(cargo_toml("0.1.0"), cargo_toml("0.1.0"), "# Changelog\n", "# Changelog\n")

    def test_main_reads_the_files_and_exits_1_with_an_error_annotation(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for name, text in (("base-Cargo.toml", cargo_toml("0.1.0")), ("Cargo.toml", cargo_toml("0.2.0")), ("CHANGELOG.md", "same\n"), ("base-CHANGELOG.md", "same\n")):
                (root / name).write_text(text, encoding="utf-8")
            argv = [
                "changelog",
                "--base-cargo", str(root / "base-Cargo.toml"),
                "--base-changelog", str(root / "base-CHANGELOG.md"),
                "--head-cargo", str(root / "Cargo.toml"),
                "--head-changelog", str(root / "CHANGELOG.md"),
            ]
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                status = release_preparation.main(argv)
            self.assertEqual(status, 1, f"(changelog exit status): expected 1 | received: {status}")
            self.assertIn("::error::(release preparation): expected CHANGELOG.md regenerated", err.getvalue())
            (root / "CHANGELOG.md").write_text("regenerated\n", encoding="utf-8")
            self.assertEqual(release_preparation.main(argv), 0)


class ReleaseGateTest(unittest.TestCase):
    def test_the_intel_job_name_is_the_one_the_matrix_gives_github(self):
        target = release_matrix.INTEL_MACOS_TARGET
        self.assertEqual(INTEL_MACOS_JOB, f"build ({target['target']}, {target['os']})")

    def test_a_pull_request_that_ran_every_target_passes(self):
        fake = FakeGitHub([pull(7)], [run(11, "success")], {11: FULL_JOBS})
        line = gate_over(fake).check(TAGGED_SHA)
        self.assertIn("pull request #7", line)
        self.assertIn("run 11", line)

    def test_a_pull_request_that_ran_the_ordinary_matrix_fails_before_any_build(self):
        fake = FakeGitHub([pull(7)], [run(11, "success")], {11: ORDINARY_JOBS})
        with self.assertRaises(ReleasePreparationError) as raised:
            gate_over(fake).check(TAGGED_SHA)
        message = str(raised.exception)
        self.assertTrue(message.startswith("(release preparation): expected pull request #7 to run release.yml with full=true"), message)
        self.assertIn("| received:", message)
        self.assertIn("build (aarch64-apple-darwin, macos-latest)", message)
        self.assertNotIn(f'"{INTEL_MACOS_JOB}"', message)

    def test_a_failed_or_missing_run_on_the_head_fails(self):
        for runs, received in (([run(11, "failure")], "run 11 pull_request: failure"), ([run(12, None)], "run 12 pull_request: in_progress"), ([], "no run")):
            with self.subTest(received=received):
                with self.assertRaises(ReleasePreparationError) as raised:
                    gate_over(FakeGitHub([pull(7)], runs, {})).check(TAGGED_SHA)
                message = str(raised.exception)
                self.assertIn(f"on the head {PULL_HEAD_SHA} of pull request #7", message)
                self.assertTrue(message.endswith(f"| received: {received}"), message)

    def test_a_manual_full_run_on_the_head_counts(self):
        fake = FakeGitHub([pull(7)], [run(11, "success", "workflow_dispatch")], {11: FULL_JOBS})
        self.assertIn("run 11", gate_over(fake).check(TAGGED_SHA))

    def test_a_later_ordinary_run_does_not_hide_the_full_one(self):
        fake = FakeGitHub([pull(7)], [run(12, "success"), run(11, "success")], {12: ORDINARY_JOBS, 11: FULL_JOBS})
        self.assertIn("run 11", gate_over(fake).check(TAGGED_SHA))

    def test_a_commit_without_a_merged_pull_request_fails(self):
        for pulls, received in (([], "no pull request"), ([pull(8, merged=False)], "#8 (merged_at=None, base=main)"), ([pull(9, base="release")], "#9 (merged_at=2026-12-19T00:00:00Z, base=release)")):
            with self.subTest(received=received):
                with self.assertRaises(ReleasePreparationError) as raised:
                    gate_over(FakeGitHub(pulls, [], {})).check(TAGGED_SHA)
                message = str(raised.exception)
                self.assertIn(f"expected the tagged commit {TAGGED_SHA} to come from a merged pull request into main", message)
                self.assertTrue(message.endswith(f"| received: {received}"), message)

    def test_of_several_pull_requests_the_one_that_merged_the_commit_is_judged(self):
        stacked_base = pull(5, merge_commit="c" * 40, head="d" * 40)
        fake = FakeGitHub([stacked_base, pull(7)], [run(11, "success")], {11: FULL_JOBS})
        self.assertIn("pull request #7", gate_over(fake).check(TAGGED_SHA))

    def test_an_api_failure_names_the_path(self):
        def failing_api(path: str) -> object:
            raise ReleasePreparationError(f"(release preparation): expected `gh api {path}` to succeed | received: exit 1, HTTP 403")

        with self.assertRaisesRegex(ReleasePreparationError, r"commits/a+/pulls.*HTTP 403"):
            ReleaseGate(failing_api, REPO).check(TAGGED_SHA)


if __name__ == "__main__":
    unittest.main()
