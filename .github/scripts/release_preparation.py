#!/usr/bin/env python3
"""The two checks that tie a release to the pull request that prepared it.

    release_preparation.py changelog --base-cargo B/Cargo.toml --base-changelog B/CHANGELOG.md
    release_preparation.py tag-gate --repo OWNER/NAME --sha "$GITHUB_SHA"

`changelog` (ci.yml, pull requests): a pull request that changes the workspace version also
regenerates CHANGELOG.md. The file is in release.yml's `paths`, so this is what makes the
bump run release.yml, with every target built (release_matrix.py).

`tag-gate` (release.yml, tags): the pull request that merged the tagged commit ran release.yml
with every target, Intel macOS included, and that run succeeded on the pull request's head.
A tag is never moved, so an Intel-only break has to show before it. A commit that reached
main without a pull request, such as a bump pushed straight to main, fails the gate.

Both print `::error::(release preparation): expected ... | received: ...` and exit 1 on a
failure. The gate reads GitHub through `gh api`, which needs GH_TOKEN, `contents: read` and
`actions: read`; `ReleaseGate` takes any `api(path) -> parsed JSON` so tests use a fake.
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import release_matrix

WORKFLOW_FILE = "release.yml"
# The job that exists only in a full run: the name GitHub gives the matrix entry.
INTEL_MACOS_JOB = "build ({target}, {os})".format(**release_matrix.INTEL_MACOS_TARGET)


class ReleasePreparationError(Exception):
    """A failed check; the message is the whole `(release preparation): ...` line."""


def check_changelog_regenerated(base_cargo: str, head_cargo: str, base_changelog: str, head_changelog: str) -> None:
    """Raise unless a changed workspace version comes with a changed CHANGELOG.md."""
    base_version = release_matrix.workspace_version(base_cargo)
    head_version = release_matrix.workspace_version(head_cargo)
    if base_version != head_version and base_changelog == head_changelog:
        raise ReleasePreparationError(
            f"(release preparation): expected CHANGELOG.md regenerated with the version change "
            f"{base_version} -> {head_version}, from 'git cliff --tag v{head_version} --output CHANGELOG.md' "
            "| received: CHANGELOG.md identical to the base's"
        )


class ReleaseGate:
    def __init__(self, api: Callable[[str], object], repo: str, default_branch: str = "main"):
        self.api = api
        self.repo = repo
        self.default_branch = default_branch

    def merged_pull_request(self, sha: str) -> dict:
        """The pull request that brought `sha` into the default branch."""
        pulls = self.api(f"repos/{self.repo}/commits/{sha}/pulls?per_page=100")
        merged = [
            pull
            for pull in pulls
            if pull.get("merged_at") and pull["base"]["ref"] == self.default_branch
        ]
        if not merged:
            seen = [f"#{pull['number']} (merged_at={pull.get('merged_at')}, base={pull['base']['ref']})" for pull in pulls]
            raise ReleasePreparationError(
                f"(release preparation): expected the tagged commit {sha} to come from a merged pull request "
                f"into {self.default_branch}, whose release.yml run built every target | received: "
                f"{', '.join(seen) or 'no pull request'}"
            )
        # A squash or merge commit is the pull request's merge_commit_sha; a commit that is
        # in several pull requests (stacked branches) belongs to the one that merged it.
        for pull in merged:
            if pull.get("merge_commit_sha") == sha:
                return pull
        return merged[0]

    def check(self, sha: str) -> str:
        """Raise unless the pull request of `sha` ran every target; the success line otherwise."""
        pull = self.merged_pull_request(sha)
        number, head = pull["number"], pull["head"]["sha"]
        runs = self.api(
            f"repos/{self.repo}/actions/workflows/{WORKFLOW_FILE}/runs?head_sha={head}&per_page=100"
        )["workflow_runs"]
        succeeded = [run for run in runs if run["conclusion"] == "success"]
        if not succeeded:
            outcomes = [f"run {run['id']} {run['event']}: {run['conclusion'] or run['status']}" for run in runs]
            raise ReleasePreparationError(
                f"(release preparation): expected a successful {WORKFLOW_FILE} run with every target on the head "
                f"{head} of pull request #{number} | received: {'; '.join(outcomes) or 'no run'}"
            )
        built_by_run = {}
        for run in succeeded:
            jobs = self.api(f"repos/{self.repo}/actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
            if any(job["name"] == INTEL_MACOS_JOB and job["conclusion"] == "success" for job in jobs):
                return f"Release preparation: pull request #{number}, {WORKFLOW_FILE} run {run['id']} on {head} built every target."
            built_by_run[run["id"]] = [job["name"] for job in jobs if job["name"].startswith("build (")]
        raise ReleasePreparationError(
            f"(release preparation): expected pull request #{number} to run {WORKFLOW_FILE} with full=true "
            f"(job '{INTEL_MACOS_JOB}' succeeded) on its head {head}, by changing the workspace version "
            f"| received: {json.dumps(built_by_run)}"
        )


def gh_api(path: str) -> object:
    """GET `path` from the GitHub API with the gh CLI, which authenticates with GH_TOKEN."""
    done = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8")
    if done.returncode != 0:
        raise ReleasePreparationError(
            f"(release preparation): expected `gh api {path}` to succeed | received: exit {done.returncode}, {done.stderr.strip()}"
        )
    return json.loads(done.stdout)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    changelog = commands.add_parser("changelog")
    changelog.add_argument("--base-cargo", type=Path, required=True)
    changelog.add_argument("--base-changelog", type=Path, required=True)
    changelog.add_argument("--head-cargo", type=Path, default=Path("Cargo.toml"))
    changelog.add_argument("--head-changelog", type=Path, default=Path("CHANGELOG.md"))
    gate = commands.add_parser("tag-gate")
    gate.add_argument("--repo", required=True, help="owner/name")
    gate.add_argument("--sha", required=True, help="the tagged commit")
    gate.add_argument("--default-branch", default="main")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "changelog":
            read = lambda path: path.read_text(encoding="utf-8")  # noqa: E731
            check_changelog_regenerated(
                read(arguments.base_cargo),
                read(arguments.head_cargo),
                read(arguments.base_changelog),
                read(arguments.head_changelog),
            )
        else:
            print(ReleaseGate(gh_api, arguments.repo, arguments.default_branch).check(arguments.sha))
    except (ReleasePreparationError, ValueError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
