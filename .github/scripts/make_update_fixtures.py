#!/usr/bin/env python3
"""Writes the signed manifest that crates/chaveiro-update tests verify, with throwaway keys.

    make_update_fixtures.py OUTPUT_DIRECTORY

A draft release is built the way `release.yml` assembles one (`update_manifest.py generate`)
and signed by `sign-release.sh` itself, through a sandbox ssh-agent holding a throwaway key,
with the fake `gh` the script tests use. The updater's Rust tests then check the files this
leaves behind, so what they prove is that the updater accepts what the repository's own
signing procedure makes. Needs ssh-keygen, ssh-agent, ssh-add, sha256sum and bash (run it on
Linux or in WSL). Nothing real is involved: the keys are made here and dropped at the end.

Writes `signers` (the throwaway public keys, in the format of packaging/update-signers),
`update-manifest.json`, `update-manifest.json.sig` and the three assets the manifest lists.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import update_manifest as um
from release_testing.sandbox import SCRIPTS, Sandbox

REPOSITORY = "chaveiro-rs/chaveiro"
TAG = "v0.2.0"
# Fixed, so the fixtures are the same on every run of the generator.
PUBLISHED_AT = "2026-02-01T12:00:00Z"
# Signed as if it were this day, so that the 90-day default lands far in the future and no
# test that reads these files meets the expiry by accident: 2099-10-02 plus 90 days is the
# time crates/chaveiro-update/src/fake.rs calls FAR_FUTURE_EXPIRES.
SIGNED_ON = "2099-10-02T00:00:00Z"
TARGETS = (
    ("x86_64-unknown-linux-gnu", "tar.gz"),
    ("x86_64-pc-windows-msvc", "zip"),
    ("aarch64-apple-darwin", "tar.gz"),
)


def main(output: Path) -> None:
    sandbox = Sandbox()
    scratch = Path(tempfile.mkdtemp(prefix="chv191-"))
    try:
        primary = sandbox.make_key("chaveiro-sign")
        backup = sandbox.make_key("chaveiro-backup")
        sandbox.add_to_agent(primary)
        signers = sandbox.write_signers([primary, backup])

        store = scratch / "store"
        draft = store / TAG
        draft.mkdir(parents=True)
        version = TAG[1:]
        for target, extension in TARGETS:
            (draft / f"chaveiro-{version}-{target}.{extension}").write_bytes(f"{TAG} {target}\n".encode())
        sums = "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in sorted(draft.glob("chaveiro-*"))
        )
        (draft / "SHA256SUMS").write_text(sums)
        manifest = um.generate(draft, version, REPOSITORY, PUBLISHED_AT)
        (draft / "update-manifest.json").write_text(um.render(manifest), newline="\n")
        (store / "releases.json").write_text(json.dumps([{"tagName": TAG, "isDraft": True, "isPrerelease": False}]))

        env = sandbox.env
        env["PATH"] = f"{sandbox.shim_gh(store)}{os.pathsep}{env['PATH']}"
        env["FAKE_GH_STORE"] = str(store)
        env["CHAVEIRO_UPDATE_SIGNERS"] = str(signers)
        env["CHAVEIRO_REPOSITORY"] = REPOSITORY
        env["CHAVEIRO_SIGN_NOW"] = SIGNED_ON
        subprocess.run(
            ["bash", str(SCRIPTS / "sign-release.sh"), "--yes", TAG], check=True, env=env, cwd=scratch
        )

        output.mkdir(parents=True, exist_ok=True)
        for name in ("update-manifest.json", "update-manifest.json.sig"):
            shutil.copyfile(draft / name, output / name)
        for path in sorted(draft.glob("chaveiro-*")):
            shutil.copyfile(path, output / path.name)
        shutil.copyfile(signers, output / "signers")
        print(f"wrote the fixtures of {TAG} to {output}")
    finally:
        sandbox.close()
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_update_fixtures.py OUTPUT_DIRECTORY")
    main(Path(sys.argv[1]))
