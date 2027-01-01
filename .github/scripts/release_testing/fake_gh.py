#!/usr/bin/env python3
"""FakeGithubCli: the few `gh` commands the release scripts use, over a directory.

Point FAKE_GH_STORE at a directory laid out as

    releases.json      [{"tagName": "v0.1.0", "isDraft": false, "isPrerelease": false}, ...]
    <tag>/<asset>      the assets of each release
    unattested         optional, asset names `gh attestation verify` rejects, one per line
    calls.log          appended to: every call, one line each

The tests put a shim named `gh` that runs this file first on the PATH. Only the options
the scripts pass are understood; anything else fails loudly instead of being ignored.
"""

import fnmatch
import json
import os
import shutil
import sys
from pathlib import Path


def option_values(arguments: list[str], name: str) -> list[str]:
    return [arguments[i + 1] for i, a in enumerate(arguments) if a == name and i + 1 < len(arguments)]


def main(arguments: list[str]) -> int:
    store = Path(os.environ["FAKE_GH_STORE"])
    with (store / "calls.log").open("a", encoding="utf-8") as log:
        log.write(" ".join(arguments) + "\n")
    releases = json.loads((store / "releases.json").read_text(encoding="utf-8"))
    group, command = arguments[0], arguments[1]

    if (group, command) == ("attestation", "verify"):
        name = Path(arguments[2]).name
        rejected = (store / "unattested").read_text().split() if (store / "unattested").exists() else []
        if name in rejected:
            print(f"Loaded digest for {name}: no attestations found", file=sys.stderr)
            return 1
        print(f"Loaded digest for {name}\n✓ Verification succeeded!")
        return 0

    if (group, command) == ("release", "list"):
        fields = option_values(arguments, "--json")[0].split(",")
        shown = [r for r in releases if not ("--exclude-drafts" in arguments and r["isDraft"])]
        print(json.dumps([{f: r[f] for f in fields} for r in shown]))
        return 0

    if group == "release" and command in ("view", "download", "upload"):
        tag = arguments[2]
        release = next((r for r in releases if r["tagName"] == tag), None)
        if release is None:
            print(f"release not found: {tag}", file=sys.stderr)
            return 1
        assets = store / tag
        assets.mkdir(exist_ok=True)
        if command == "view":
            query = option_values(arguments, "--jq")[0]
            if query == ".assets[].name":
                print("\n".join(p.name for p in sorted(assets.iterdir())))
            elif query.startswith("."):
                print(json.dumps(release[query.lstrip(".")]))
            else:
                # The one expression the scripts use for two fields at once.
                assert query == '"\\(.isDraft) \\(.isPrerelease)"', f"FakeGithubCli: unsupported --jq {query}"
                print(f"{json.dumps(release['isDraft'])} {json.dumps(release['isPrerelease'])}")
        elif command == "download":
            # FAKE_GH_FAIL_DOWNLOADS="v0.2.0=2" fails the first two downloads of v0.2.0.
            failing_tag, _, failures = os.environ.get("FAKE_GH_FAIL_DOWNLOADS", "").partition("=")
            number = sum(1 for line in (store / "calls.log").read_text().splitlines() if line.startswith(f"release download {tag} "))
            if tag == failing_tag and number <= int(failures):
                print(f"HTTP 502: download of {tag} failed (FAKE_GH_FAIL_DOWNLOADS)", file=sys.stderr)
                return 1
            patterns = option_values(arguments, "--pattern")
            target = Path(option_values(arguments, "--dir")[0])
            chosen = [p for p in sorted(assets.iterdir()) if not patterns or any(fnmatch.fnmatch(p.name, q) for q in patterns)]
            if not chosen:
                print("no assets match the file pattern", file=sys.stderr)
                return 1
            for path in chosen:
                shutil.copyfile(path, target / path.name)
        else:
            # `gh release upload <tag> <file>... [--repo R] [--clobber]`: the files are the
            # positional arguments, which are the ones that are not an option or its value.
            options_with_value = {"--repo"}
            files, skip = [], False
            for argument in arguments[3:]:
                if skip:
                    skip = False
                elif argument in options_with_value:
                    skip = True
                elif not argument.startswith("--"):
                    files.append(argument)
            # FAKE_GH_FAIL_UPLOADS="2,3" fails the second and third `release upload` of the run
            # after the first file of each has landed, as an upload cut short does.
            number = sum(1 for line in (store / "calls.log").read_text().splitlines() if line.startswith("release upload "))
            failing = {int(n) for n in os.environ.get("FAKE_GH_FAIL_UPLOADS", "").split(",") if n}
            for position, file in enumerate(files):
                if number in failing and position == 1:
                    print(f"HTTP 502: upload of {Path(file).name} failed (FAKE_GH_FAIL_UPLOADS)", file=sys.stderr)
                    return 1
                shutil.copyfile(file, assets / Path(file).name)
        return 0

    if (group, command) == ("workflow", "run"):
        # Only the call is recorded (calls.log): a test asserts what was started.
        return 0

    print(f"FakeGithubCli: unsupported command: gh {' '.join(arguments)}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
