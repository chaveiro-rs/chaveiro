"""Tests of how ci.yml's `test-release` job divides the workspace between its groups.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`.

A group names its packages with `-p`, and one group takes the rest of the workspace with `--workspace
--exclude ...`, so a new crate is tested without an edit to ci.yml. Two ways to get that wrong do not
turn a run red by themselves: a package excluded from the rest and named by no group is never tested,
and a group that is missing (or a package named twice) only shows as a shorter or longer job list.
Cargo also resolves features per invocation, so a split must give each group the features that the
single invocation had (the notes are in ci.yml next to the groups).
"""

import re
import shlex
import tomllib
import unittest
from pathlib import Path

from test_release_workflow import job_text

ROOT = Path(__file__).resolve().parents[2]
CI_TEXT = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

# Features that the rest of the workspace takes because the agent's dev-dependencies enabled them on
# these crates when everything was one invocation.
REST_FEATURES = ("chaveiro-platform/test-support", "chaveiro-ssh/test-support")


def groups_of(ci_text: str) -> list[dict]:
    """[{"name", "id", "packages"}] of the `test-release` matrix, in file order."""
    job = job_text(ci_text, "test-release")
    return [
        {"name": name, "id": group_id, "packages": packages}
        for name, group_id, packages in re.findall(
            r"(?m)^          - name: (.+)\n            id: (.+)\n            packages: (.+)$", job
        )
    ]


def workspace_packages(root: Path) -> set[str]:
    """The package names of the workspace members."""
    members = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["members"]
    names = set()
    for pattern in members:
        for manifest in sorted(root.glob(f"{pattern}/Cargo.toml")):
            names.add(tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["name"])
    return names


def selection_of(packages: str) -> dict:
    """What a nextest package selection names: -p, --workspace, --exclude and --features."""
    tokens = shlex.split(packages)
    selection = {"named": [], "workspace": False, "excluded": [], "features": []}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--workspace":
            selection["workspace"] = True
        elif token in ("-p", "--exclude", "--features"):
            key = {"-p": "named", "--exclude": "excluded", "--features": "features"}[token]
            index += 1
            value = tokens[index] if index < len(tokens) else ""
            selection[key].extend(value.split(",") if key == "features" else [value])
        else:
            selection.setdefault("unknown", []).append(token)
        index += 1
    return selection


def partition_problems(groups: list[dict], packages: set[str]) -> list[str]:
    """Why these groups would leave a package untested, test it twice, or build it with other features."""
    problems = []
    ids = [group["id"] for group in groups]
    if len(set(ids)) != len(ids):
        problems.append(f"(group ids): expected distinct cache keys | received: {ids}")
    selections = {group["id"]: selection_of(group["packages"]) for group in groups}
    for group_id, selection in selections.items():
        if selection.get("unknown"):
            problems.append(f"(group {group_id}): expected only -p, --workspace, --exclude and --features | received: {selection['unknown']}")
    rests = [group_id for group_id, selection in selections.items() if selection["workspace"]]
    if len(rests) != 1:
        return problems + [f"(groups): expected one group with --workspace to take the rest | received: {rests}"]
    rest = selections[rests[0]]
    named_by: dict[str, list[str]] = {}
    for group_id, selection in selections.items():
        if group_id != rests[0] and (selection["excluded"] or not selection["named"]):
            problems.append(f"(group {group_id}): expected only -p packages | received: {groups_packages(groups, group_id)}")
        for package in selection["named"]:
            named_by.setdefault(package, []).append(group_id)
    for package, owners in sorted(named_by.items()):
        if package not in packages:
            problems.append(f"(group {owners[0]}): expected a workspace package | received -p {package}")
        if len(owners) > 1:
            problems.append(f"(package {package}): expected one group | received: {owners}")
        if package not in rest["excluded"]:
            problems.append(f"(package {package}): expected an --exclude in group {rests[0]}, so that it runs once | received: none")
    for package in sorted(set(rest["excluded"])):
        if package not in named_by:
            problems.append(f"(package {package}): excluded from group {rests[0]} and named by no other group, so no test of it runs | received: none")
    for feature in REST_FEATURES:
        if feature not in rest["features"]:
            problems.append(f"(group {rests[0]}): expected --features {feature} | received: {rest['features']}")
    for group_id, selection in selections.items():
        if "chaveiro-clipboard" in selection["named"]:
            if "chaveiro-agent" not in selection["named"]:
                problems.append(f"(group {group_id}): expected chaveiro-clipboard with chaveiro-agent | received: {selection['named']}")
            if "chaveiro-clipboard/fake" not in selection["features"]:
                problems.append(f"(group {group_id}): expected --features chaveiro-clipboard/fake | received: {selection['features']}")
    return problems


def groups_packages(groups: list[dict], group_id: str) -> str:
    return next(group["packages"] for group in groups if group["id"] == group_id)


class CiPartitionsTests(unittest.TestCase):
    def test_the_groups_of_ci_run_every_package_once_with_the_features_of_one_invocation(self):
        groups = groups_of(CI_TEXT)
        # An empty list would pass the check below for the wrong reason.
        self.assertTrue(groups, "(test-release groups): expected the matrix groups of ci.yml | received: none parsed")
        self.assertEqual(partition_problems(groups, workspace_packages(ROOT)), [])

    def test_the_job_keeps_a_cache_per_group_and_every_group_running(self):
        job = job_text(CI_TEXT, "test-release")
        self.assertIn("fail-fast: false", job)
        self.assertIn("key: ${{ matrix.group.id }}", job)
        self.assertIn("${{ matrix.group.packages }} --locked --profile ci --release", job)

    def test_the_workspace_packages_are_the_crate_manifests(self):
        packages = workspace_packages(ROOT)
        for name in ("chaveiro", "chaveiro-agent", "chaveiro-clipboard", "chaveiro-gui", "chaveiro-prompt"):
            self.assertIn(name, packages, f"(workspace packages): expected {name} | received: {sorted(packages)}")


class PartitionProblemsTests(unittest.TestCase):
    """The checker against groups it must reject, so that a green run above means something."""

    def setUp(self):
        self.packages = workspace_packages(ROOT)
        self.groups = groups_of(CI_TEXT)

    def without(self, group_id: str) -> list[dict]:
        return [group for group in self.groups if group["id"] != group_id]

    def replaced(self, group_id: str, old: str, new: str, groups: list[dict] | None = None) -> list[dict]:
        return [
            {**group, "packages": group["packages"].replace(old, new)} if group["id"] == group_id else group
            for group in (groups or self.groups)
        ]

    def test_a_missing_group_leaves_its_package_untested(self):
        problems = partition_problems(self.without("agent"), self.packages)
        self.assertTrue(
            any("chaveiro-agent" in problem and "no test of it runs" in problem for problem in problems), problems
        )

    def test_a_missing_rest_is_reported(self):
        problems = partition_problems(self.without("rest"), self.packages)
        self.assertTrue(any("expected one group with --workspace" in problem for problem in problems), problems)

    def test_a_package_named_by_two_groups_is_reported(self):
        groups = self.replaced("window", "-p chaveiro-gui", "-p chaveiro-gui -p chaveiro-agent")
        problems = partition_problems(groups, self.packages)
        self.assertTrue(any("(package chaveiro-agent): expected one group" in problem for problem in problems), problems)

    def test_a_package_that_is_not_excluded_from_the_rest_runs_twice(self):
        groups = self.replaced("window", "-p chaveiro-gui", "-p chaveiro-gui -p chaveiro-core")
        problems = partition_problems(groups, self.packages)
        self.assertTrue(any("(package chaveiro-core): expected an --exclude" in problem for problem in problems), problems)

    def test_a_new_package_falls_to_the_rest(self):
        self.assertEqual(partition_problems(self.groups, self.packages | {"chaveiro-newcomer"}), [])

    def test_a_group_naming_a_package_the_workspace_lacks_is_reported(self):
        problems = partition_problems(self.groups, self.packages - {"chaveiro-clipboard"})
        self.assertTrue(any("expected a workspace package | received -p chaveiro-clipboard" in problem for problem in problems), problems)

    def test_the_features_of_the_single_invocation_are_required(self):
        for group_id, feature in (("rest", "chaveiro-ssh/test-support"), ("agent", "chaveiro-clipboard/fake")):
            groups = self.replaced(group_id, feature, "")
            problems = partition_problems(groups, self.packages)
            self.assertTrue(any(f"--features {feature}" in problem for problem in problems), (feature, problems))

    def test_clipboard_stays_with_the_agent(self):
        groups = self.replaced("agent", "-p chaveiro-agent ", "")
        groups = self.replaced("rest", "--exclude chaveiro-agent ", "", groups)  # the agent falls to the rest
        problems = partition_problems(groups, self.packages)
        self.assertTrue(any("expected chaveiro-clipboard with chaveiro-agent" in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
