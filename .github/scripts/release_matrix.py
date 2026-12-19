#!/usr/bin/env python3
"""The build matrix of release.yml, and whether a run builds every target.

A job-level `if` cannot read `matrix`, so the `version` job prints the matrix and `build`
reads it with `fromJSON`. A pull request that touches the pipeline builds every target but
Intel macOS: that build is cross-compiled on the same runner class as the Apple silicon one
and holds one of the five concurrent macOS slots for about ten minutes. Anything that makes
a release, or checks that one can be made, builds all of them.

    release_matrix.py --event "$GITHUB_EVENT_NAME" [--base-cargo base/Cargo.toml] >> "$GITHUB_OUTPUT"

prints `full=true|false` and `matrix=<JSON>`. `is_full` is the one place that decides, so a
rule that runs the whole matrix on more pull requests changes only that function.

The pull request that prepares a release changes `[workspace.package] version` in Cargo.toml,
the value the tag is checked against, so it is the one pull request that builds every target:
a failure that only Intel macOS shows surfaces before the tag, which is never moved. The tag
gate in release_preparation.py later checks that this run happened.
"""

import argparse
import json
import sys
import tomllib
from pathlib import Path

# Every target of an ordinary pull request.
ORDINARY_TARGETS = (
    {"target": "x86_64-pc-windows-msvc", "os": "windows-latest"},
    {"target": "aarch64-pc-windows-msvc", "os": "windows-11-arm"},
    # The oldest supported Ubuntu sets the oldest glibc the binaries run on (2.35).
    # GitHub retires ubuntu-22.04 on 2027-04-17; move to ubuntu-24.04 (glibc 2.39)
    # before then, and update docs/install.md.
    {"target": "x86_64-unknown-linux-gnu", "os": "ubuntu-22.04"},
    {"target": "aarch64-unknown-linux-gnu", "os": "ubuntu-22.04-arm"},
    {"target": "aarch64-apple-darwin", "os": "macos-latest"},
)

# macos-13, the last Intel runner image, is retired: the x86-64 build is cross-compiled on
# the arm64 runner with the SDK's own linker.
INTEL_MACOS_TARGET = {"target": "x86_64-apple-darwin", "os": "macos-latest"}


def workspace_version(cargo_toml_text: str) -> str:
    """`[workspace.package] version` of a root Cargo.toml."""
    try:
        return tomllib.loads(cargo_toml_text)["workspace"]["package"]["version"]
    except (KeyError, tomllib.TOMLDecodeError) as error:
        raise ValueError(
            f"(Cargo.toml): expected a [workspace.package] version | received: {error!r}"
        ) from error


def is_full(event_name: str, base_version: str | None = None, head_version: str | None = None) -> bool:
    """Whether a run of this event builds every target, Intel macOS included.

    A pull request is full when it changes the workspace version, which is what a release
    preparation does. Both versions are required then: a pull request run that cannot read
    the base must fail, not quietly build less.
    """
    if event_name != "pull_request":
        return True
    if base_version is None or head_version is None:
        raise ValueError(
            "(pull request scope): expected the workspace version at the base and at the head "
            f"| received: base={base_version!r} head={head_version!r}"
        )
    return base_version != head_version


def build_matrix(full: bool) -> dict:
    """The `strategy.matrix` object of the `build` job."""
    include = list(ORDINARY_TARGETS)
    if full:
        include.append(INTEL_MACOS_TARGET)
    return {"include": include}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event", required=True, help="the workflow's event name, github.event_name")
    parser.add_argument("--base-cargo", type=Path, help="the pull request base's Cargo.toml, required for a pull_request")
    parser.add_argument("--head-cargo", type=Path, default=Path("Cargo.toml"), help="the checked out Cargo.toml")
    arguments = parser.parse_args(argv)
    base_version = head_version = None
    if arguments.event == "pull_request" and arguments.base_cargo is not None:
        base_version = workspace_version(arguments.base_cargo.read_text(encoding="utf-8"))
        head_version = workspace_version(arguments.head_cargo.read_text(encoding="utf-8"))
    try:
        full = is_full(arguments.event, base_version, head_version)
    except ValueError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    print(f"full={str(full).lower()}")
    print(f"matrix={json.dumps(build_matrix(full), separators=(',', ':'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
