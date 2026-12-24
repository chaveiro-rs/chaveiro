#!/usr/bin/env python3
"""A release's package-manager files with stand-in contents:

    fake_release.py <directory> <version>

Writes into <directory> the .dmg, .msi and Linux .tar.gz files that
render_package_manifests.py names, a SHA256SUMS that lists them and a PRODUCT-CODES with the
stand-in ProductCode of each MSI. The Linux archives hold
the layout of the real ones, with shell scripts for programs, so makepkg can build the AUR
package from them and the package can be installed and run. The other files are text.

Nothing here is a release: the CI jobs of .github/workflows/package-managers.yml render
manifests from it to run the real linters on them.
"""

from __future__ import annotations

import hashlib
import io
import sys
import tarfile
from pathlib import Path

PROGRAMS = (
    "chaveiro",
    "chaveiro-agent",
    "chaveiro-browser-host",
    "chaveiro-wsl",
    "chaveiro-prompt",
    "chaveiro-gui",
)
DOCUMENTS = ("LICENSE", "README.md", "CHANGELOG.md", "THIRD-PARTY-LICENSES.txt")
LINUX_TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
OTHER_FILES = (
    "aarch64-apple-darwin.dmg",
    "x86_64-apple-darwin.dmg",
    "x86_64-pc-windows-msvc.msi",
    "aarch64-pc-windows-msvc.msi",
)
# Stand-in ProductCodes, for a renderer that is given them instead of reading an MSI.
PRODUCT_CODES = {
    "x64": "{3F0F2B1E-7C64-4B5D-8E3A-5B1D0A9C2E41}",
    "arm64": "{9D2C41A7-0B3E-4F66-A1D8-6E7B3C5F0A92}",
}


def add_member(archive: tarfile.TarFile, name: str, content: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    info.mode = mode
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    archive.addfile(info, io.BytesIO(content))


def linux_archive(version: str, target: str) -> bytes:
    """A .tar.gz as the release makes them: one directory, six programs and the documents."""
    buffer = io.BytesIO()
    top = f"chaveiro-{version}-{target}"
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for program in PROGRAMS:
            script = f'#!/bin/sh\necho "{program} {version}"\n'.encode()
            add_member(archive, f"{top}/{program}", script, 0o755)
        for document in DOCUMENTS:
            add_member(archive, f"{top}/{document}", f"{document} of the fake release {version}\n".encode(), 0o644)
        # The updater (#191) will ship its install-receipt.json in the archives. It must stay
        # out of a package a package manager owns, or the updater would replace its files.
        add_member(archive, f"{top}/install-receipt.json", b"{}\n", 0o644)
    return buffer.getvalue()


def make_fake_release(directory: Path, version: str) -> dict[str, str]:
    """Writes the files and the SHA256SUMS; returns {file name: hex SHA-256}."""
    directory.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {}
    for target in LINUX_TARGETS:
        files[f"chaveiro-{version}-{target}.tar.gz"] = linux_archive(version, target)
    for suffix in OTHER_FILES:
        files[f"chaveiro-{version}-{suffix}"] = f"fake {suffix} of {version}\n".encode()
    sums = {}
    for name, content in files.items():
        (directory / name).write_bytes(content)
        sums[name] = hashlib.sha256(content).hexdigest()
    lines = "".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items()))
    (directory / "SHA256SUMS").write_text(lines, encoding="utf-8", newline="\n")
    # One `arch={GUID}` per line, the argument --product-code of the renderer takes.
    codes = "".join(f"{arch}={code}\n" for arch, code in PRODUCT_CODES.items())
    (directory / "PRODUCT-CODES").write_text(codes, encoding="utf-8", newline="\n")
    return sums


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: fake_release.py <directory> <version>")
    for file_name in make_fake_release(Path(sys.argv[1]), sys.argv[2]):
        print(file_name)
