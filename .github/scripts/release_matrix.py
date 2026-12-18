#!/usr/bin/env python3
"""The build matrix of release.yml, and whether a run builds every target.

A job-level `if` cannot read `matrix`, so the `version` job prints the matrix and `build`
reads it with `fromJSON`. A pull request that touches the pipeline builds every target but
Intel macOS: that build is cross-compiled on the same runner class as the Apple silicon one
and holds one of the five concurrent macOS slots for about ten minutes. Anything that makes
a release, or checks that one can be made, builds all of them.

    release_matrix.py --event "$GITHUB_EVENT_NAME" >> "$GITHUB_OUTPUT"

prints `full=true|false` and `matrix=<JSON>`. `is_full` is the one place that decides, so a
rule that runs the whole matrix on more pull requests changes only that function.
"""

import argparse
import json
import sys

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


def is_full(event_name: str) -> bool:
    """Whether a run of this event builds every target, Intel macOS included."""
    return event_name != "pull_request"


def build_matrix(full: bool) -> dict:
    """The `strategy.matrix` object of the `build` job."""
    include = list(ORDINARY_TARGETS)
    if full:
        include.append(INTEL_MACOS_TARGET)
    return {"include": include}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event", required=True, help="the workflow's event name, github.event_name")
    arguments = parser.parse_args(argv)
    full = is_full(arguments.event)
    print(f"full={str(full).lower()}")
    print(f"matrix={json.dumps(build_matrix(full), separators=(',', ':'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
