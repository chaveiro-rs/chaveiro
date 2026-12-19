#!/usr/bin/env python3
"""Renders the files for Homebrew, the AUR and winget from a stable release's SHA256SUMS.

    render_package_manifests.py --version V --repository O/R --sums SHA256SUMS \\
        --output-dir D (--msi-dir D | --product-code x64={GUID} --product-code arm64={GUID}) \\
        [--download-base URL] [--pkgrel N] [--macos-notarized]

The output is laid out as the repository it goes to:

    homebrew/Casks/chaveiro.rb                              the tap's cask
    aur/PKGBUILD, aur/.SRCINFO                              the chaveiro-bin package
    winget/manifests/c/<id path>/<version>/*.yaml           the winget-pkgs manifests

The templates are in packaging/{homebrew,aur,winget}. Nothing is published from here:
docs/packaging.md lists the steps a maintainer does with their own accounts.

A package manager's own pre-release rules (the AUR's pkgver, winget's MSI versions, Homebrew's
`github_latest` livecheck) differ, and the MSI of a pre-release does not exist, so a version
with a suffix is refused.

Every failure is one line, `(subject): expected X | received: Y`, so a log names the bad
value and the shape it should have had.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

import update_manifest as um

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = REPOSITORY_ROOT / "packaging"

# "command-line" with a hyphen: `brew audit` insists (Cask/Desc).
SHORT_DESCRIPTION = "SSH agent that asks before it signs, with a command-line tool and a vault window"
# The winget-pkgs schema the manifests are written for, and the identifier they live under.
# The identifier's first segment names the directory: manifests/c/chaveiro-rs/chaveiro.
# 1.10.0 is the newest schema winget 1.11, the client on GitHub's windows-latest, knows: it
# warns that a 1.12.0 schema header "does not match the expected pattern" and exits non-zero.
# winget-pkgs accepts it, and nothing the manifests say needs a later one.
WINGET_MANIFEST_VERSION = "1.10.0"
WINGET_IDENTIFIER = "chaveiro-rs.chaveiro"
# packaging/windows/chaveiro.wxs says this never changes: it is how winget finds an older
# install of the same product, whatever its ProductCode was.
MSI_UPGRADE_CODE = "{A7AA6EE8-2429-441C-9120-A804E0AFB366}"

REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SUMS_LINE = re.compile(r"^([0-9a-f]{64}) [ *](\S.*)$")
GUID = re.compile(r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$")
PLACEHOLDER = re.compile(r"@@([A-Z0-9_]+)@@")

# The release files the manifests name, by the placeholder of their hash.
DMG_TARGETS = {"AARCH64": "aarch64-apple-darwin", "X86_64": "x86_64-apple-darwin"}
LINUX_TARGETS = {"X86_64": "x86_64-unknown-linux-gnu", "AARCH64": "aarch64-unknown-linux-gnu"}
MSI_TARGETS = {"X64": "x86_64-pc-windows-msvc", "ARM64": "aarch64-pc-windows-msvc"}


# ---------------------------------------------------------------- inputs


def parse_sums(text: str, subject: str = "SHA256SUMS") -> dict[str, str]:
    """{file name: lowercase hex SHA-256} of a `sha256sum` listing."""
    sums: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        match = SUMS_LINE.match(line)
        if not match:
            raise um.fail(f"{subject} line {number}", "`<64 lowercase hex>  <file name>`", repr(line))
        digest, name = match.groups()
        if name in sums:
            raise um.fail(f"{subject} line {number}", f"one line for {name}", "a second one")
        sums[name] = digest
    return sums


def require_stable(version: str) -> None:
    if um.channel_of(version) != "stable":
        raise um.fail(
            "version",
            "a stable release such as 0.2.0; a pre-release has no MSI and no package-manager "
            "rule for its suffix",
            repr(version),
        )


def release_file_names(version: str) -> dict[str, str]:
    """{placeholder: release file name} for every hash the templates need."""
    names = {}
    for key, target in DMG_TARGETS.items():
        names[f"DMG_{key}_SHA256"] = f"chaveiro-{version}-{target}.dmg"
    for key, target in LINUX_TARGETS.items():
        names[f"LINUX_{key}_SHA256"] = f"chaveiro-{version}-{target}.tar.gz"
    for key, target in MSI_TARGETS.items():
        names[f"MSI_{key}_SHA256"] = f"chaveiro-{version}-{target}.msi"
    return names


def release_hashes(sums: dict[str, str], version: str) -> dict[str, str]:
    """The hash of each release file the manifests name; every one must be in `sums`."""
    names = release_file_names(version)
    missing = sorted(name for name in names.values() if name not in sums)
    if missing:
        raise um.fail(
            "SHA256SUMS",
            f"a line for each of the release's package-manager files, {' '.join(sorted(names.values()))}",
            f"no line for {' '.join(missing)}; it has {' '.join(sorted(sums)) or 'no lines'}",
        )
    values = {}
    for placeholder, name in names.items():
        # winget writes the digest in capitals; Homebrew and the AUR in lowercase.
        values[placeholder] = sums[name].upper() if placeholder.startswith("MSI_") else sums[name]
    return values


Runner = Callable[..., subprocess.CompletedProcess]


def read_product_code(msi: Path, run: Runner = subprocess.run) -> str:
    """The ProductCode of an MSI, read with `msiinfo` (the msitools package)."""
    try:
        done = run(
            ["msiinfo", "export", str(msi), "Property"],
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        raise um.fail(
            "msiinfo",
            "msitools on the PATH (apt install msitools), or --product-code",
            "not found",
        ) from None
    output = done.stdout.decode("utf-8", "replace")
    if done.returncode != 0:
        detail = " ".join(done.stderr.decode("utf-8", "replace").split()) or "no output"
        raise um.fail(f"msiinfo export {msi.name} Property", "exit status 0", f"{done.returncode}: {detail}")
    for line in output.splitlines():
        fields = line.rstrip("\r").split("\t")
        if len(fields) == 2 and fields[0] == "ProductCode":
            return check_product_code(fields[1], f"ProductCode of {msi.name}")
    raise um.fail(f"Property table of {msi.name}", "a ProductCode row", "none")


def check_product_code(text: str, subject: str) -> str:
    code = text.strip().upper()
    if not GUID.match(code):
        raise um.fail(subject, "a GUID in braces such as {A7AA6EE8-2429-441C-9120-A804E0AFB366}", repr(text))
    return code


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def product_codes_from_msis(
    msi_dir: Path, version: str, sums: dict[str, str], run: Runner = subprocess.run
) -> dict[str, str]:
    """{MSI_<arch>_PRODUCT_CODE: GUID} read from the MSIs the sums describe.

    The hash of each file is checked first: a code read from a different file than the one
    winget will download would make winget treat every install as another product.
    """
    codes = {}
    for key, target in MSI_TARGETS.items():
        name = f"chaveiro-{version}-{target}.msi"
        path = msi_dir / name
        if not path.is_file():
            raise um.fail(f"{name} in {msi_dir}", "the release's MSI", "no such file")
        found = sha256_of(path)
        if found != sums.get(name):
            raise um.fail(f"{name} hash", f"{sums.get(name)}, from SHA256SUMS", found)
        codes[f"MSI_{key}_PRODUCT_CODE"] = read_product_code(path, run)
    return codes


# ---------------------------------------------------------------- rendering


def fill(template: str, values: dict[str, str], subject: str) -> str:
    """Replaces every @@NAME@@ with its value.

    A line holding only a placeholder is replaced by the value as it is, and dropped when the
    value is empty. A placeholder with no value is an error, so a typo in a template cannot
    ship as literal text.
    """
    unknown = sorted({name for name in PLACEHOLDER.findall(template) if name not in values})
    if unknown:
        raise um.fail(subject, f"only placeholders with a value, one of {sorted(values)}", "@@" + "@@, @@".join(unknown) + "@@")
    lines = []
    for line in template.splitlines(keepends=True):
        only = re.fullmatch(r"@@([A-Z0-9_]+)@@\n?", line)
        if only:
            lines.append(values[only.group(1)])
        else:
            lines.append(PLACEHOLDER.sub(lambda match: values[match.group(1)], line))
    return "".join(lines)


def cask_caveats(repository: str, version: str, notarized: bool) -> str:
    """The caveats of a cask for an app macOS does not trust yet; empty once it is notarized."""
    if notarized:
        return ""
    return (
        "\n"
        "  caveats <<~EOS\n"
        "    chaveiro is not notarized by Apple yet, so macOS blocks the first start of a downloaded copy.\n"
        "    After the first attempt, open System Settings > Privacy & Security and choose Open Anyway.\n"
        f"    https://github.com/{repository}/blob/v{version}/docs/install.md#macos-gatekeeper has the details.\n"
        "  EOS\n"
    )


def srcinfo(values: dict[str, str]) -> str:
    """The .SRCINFO of the rendered PKGBUILD.

    Written by hand, since makepkg only runs on Arch; CI compares it with `makepkg
    --printsrcinfo` in an Arch container, so a change to the PKGBUILD template that this
    function does not follow fails there.
    """
    version = values["VERSION"]
    release = f"{values['DOWNLOAD_BASE']}/v{version}"
    fields = [
        ("pkgdesc", values["SHORT_DESCRIPTION"]),
        ("pkgver", version),
        ("pkgrel", values["PKGREL"]),
        ("url", f"https://github.com/{values['REPOSITORY']}"),
        ("arch", "x86_64"),
        ("arch", "aarch64"),
        ("license", "GPL-3.0-or-later"),
        ("depends", "glibc"),
        ("optdepends", "fontconfig: approval dialog and window"),
        ("optdepends", "libx11: approval dialog and window on X11"),
        ("optdepends", "libxcursor: approval dialog and window on X11"),
        ("optdepends", "libxi: approval dialog and window on X11"),
        ("optdepends", "libxkbcommon: approval dialog and window"),
        ("optdepends", "libxkbcommon-x11: approval dialog and window on X11"),
        ("optdepends", "wayland: approval dialog and window on Wayland"),
        ("provides", f"chaveiro={version}"),
        ("conflicts", "chaveiro"),
        ("options", "!strip"),
        ("source_x86_64", f"{release}/chaveiro-{version}-x86_64-unknown-linux-gnu.tar.gz"),
        ("sha256sums_x86_64", values["LINUX_X86_64_SHA256"]),
        ("source_aarch64", f"{release}/chaveiro-{version}-aarch64-unknown-linux-gnu.tar.gz"),
        ("sha256sums_aarch64", values["LINUX_AARCH64_SHA256"]),
    ]
    body = "".join(f"\t{key} = {value}\n" for key, value in fields)
    return f"pkgbase = chaveiro-bin\n{body}\npkgname = chaveiro-bin\n"


def winget_directory(version: str) -> str:
    publisher, _, package = WINGET_IDENTIFIER.partition(".")
    return f"winget/manifests/{publisher[0].lower()}/{publisher}/{package}/{version}"


def render_all(
    *,
    version: str,
    repository: str,
    sums: dict[str, str],
    product_codes: dict[str, str],
    download_base: str | None = None,
    pkgrel: str = "1",
    macos_notarized: bool = False,
    templates: Path = TEMPLATES,
) -> dict[str, str]:
    """{path relative to the output directory: text} of every file."""
    require_stable(version)
    if not REPOSITORY.match(repository):
        raise um.fail("repository", "owner/name", repr(repository))
    if not re.fullmatch(r"[1-9][0-9]*", pkgrel):
        raise um.fail("pkgrel", "a positive integer", repr(pkgrel))
    expected = {f"MSI_{key}_PRODUCT_CODE" for key in MSI_TARGETS}
    if set(product_codes) != expected:
        raise um.fail("product codes", f"one for each of {sorted(expected)}", repr(sorted(product_codes)))

    values = {
        "VERSION": version,
        "PKGREL": pkgrel,
        "REPOSITORY": repository,
        "OWNER": repository.split("/")[0],
        "DOWNLOAD_BASE": (download_base or f"https://github.com/{repository}/releases/download").rstrip("/"),
        "SHORT_DESCRIPTION": SHORT_DESCRIPTION,
        "WINGET_IDENTIFIER": WINGET_IDENTIFIER,
        "MANIFEST_VERSION": WINGET_MANIFEST_VERSION,
        "MSI_UPGRADE_CODE": MSI_UPGRADE_CODE,
        "CASK_CAVEATS": cask_caveats(repository, version, macos_notarized),
        **release_hashes(sums, version),
        **{name: check_product_code(code, name) for name, code in product_codes.items()},
    }

    def render(template: str) -> str:
        path = templates / template
        return fill(path.read_text(encoding="utf-8"), values, f"packaging/{template}")

    winget = winget_directory(version)
    return {
        "homebrew/Casks/chaveiro.rb": render("homebrew/chaveiro.rb.in"),
        "aur/PKGBUILD": render("aur/PKGBUILD.in"),
        "aur/.SRCINFO": srcinfo(values),
        f"{winget}/{WINGET_IDENTIFIER}.yaml": render("winget/version.yaml.in"),
        f"{winget}/{WINGET_IDENTIFIER}.installer.yaml": render("winget/installer.yaml.in"),
        f"{winget}/{WINGET_IDENTIFIER}.locale.en-US.yaml": render("winget/defaultLocale.yaml.in"),
    }


def write_all(output_dir: Path, files: dict[str, str]) -> None:
    for relative, text in files.items():
        path = output_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        # LF whatever the platform: PKGBUILD is a shell script and a CRLF breaks it.
        path.write_text(text, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------- command line


def parse_product_code_option(text: str) -> tuple[str, str]:
    arch, separator, code = text.partition("=")
    if not separator or arch.upper() not in MSI_TARGETS:
        raise argparse.ArgumentTypeError(
            f"expected x64={{GUID}} or arm64={{GUID}}, received: {text!r}"
        )
    return f"MSI_{arch.upper()}_PRODUCT_CODE", code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True, help="the stable release, 0.2.0")
    parser.add_argument("--repository", required=True, help="owner/name")
    parser.add_argument("--sums", type=Path, required=True, help="the release's SHA256SUMS")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--msi-dir", type=Path, help="where the release's MSIs are; their ProductCode is read with msiinfo")
    parser.add_argument(
        "--product-code",
        action="append",
        default=[],
        type=parse_product_code_option,
        metavar="ARCH={GUID}",
        help="the ProductCode of the x64 or arm64 MSI, instead of --msi-dir",
    )
    parser.add_argument("--download-base", help="where the release files are, default the repository's release downloads")
    parser.add_argument("--pkgrel", default="1", help="the AUR package release, to bump when the same version is repackaged")
    parser.add_argument("--macos-notarized", action="store_true", help="leave the Gatekeeper caveat out of the cask")
    return parser


def run(arguments: argparse.Namespace) -> None:
    try:
        sums_text = arguments.sums.read_text(encoding="utf-8")
    except OSError as error:
        raise um.fail("--sums", "a readable SHA256SUMS", f"{arguments.sums}: {error.strerror}") from None
    sums = parse_sums(sums_text, arguments.sums.name)
    if bool(arguments.msi_dir) == bool(arguments.product_code):
        raise um.fail(
            "ProductCode source",
            "--msi-dir, or --product-code for both architectures",
            "both" if arguments.msi_dir else "neither",
        )
    if arguments.msi_dir:
        product_codes = product_codes_from_msis(arguments.msi_dir, arguments.version, sums)
    else:
        product_codes = dict(arguments.product_code)
    files = render_all(
        version=arguments.version,
        repository=arguments.repository,
        sums=sums,
        product_codes=product_codes,
        download_base=arguments.download_base,
        pkgrel=arguments.pkgrel,
        macos_notarized=arguments.macos_notarized,
    )
    write_all(arguments.output_dir, files)
    for relative in files:
        print(arguments.output_dir / relative)


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    try:
        run(arguments)
    except um.ManifestError as error:
        prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
        print(f"{prefix}{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
