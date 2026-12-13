#!/usr/bin/env python3
"""The update manifest of a release: build it, check it against the assets, verify its signature.

    update_manifest.py generate     --dir D --version V --repository O/R [--published-at T] --output F
    update_manifest.py check-assets --manifest F --dir D --repository O/R --tag vV --prerelease true|false
    update_manifest.py verify       --manifest F --signature F --signers F --tag vV --prerelease true|false
    update_manifest.py public-key   --signers F --principal NAME
    update_manifest.py candidates   --releases F --channel stable|beta

`release.yml` generates the manifest, a maintainer signs it off CI with
`.github/scripts/sign-release.sh`, and `publish-update-feed.yml` verifies it again before
it reaches the update feed. docs/release-signing.md describes the whole chain.

Every failure is one line, `(subject): expected X | received: Y`, so a log names the bad
value and the shape it should have had.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

MANIFEST_NAME = "update-manifest.json"
SIGNATURE_NAME = "update-manifest.json.sig"
# The namespace binds a signature to this purpose: a signature the same key made for
# another tool (git commits, say) never verifies as an update.
NAMESPACE = "chaveiro-update"
SCHEMA = 1
CHANNELS = ("stable", "beta")

# Files of a release that are not assets of a target.
NOT_ASSETS = frozenset({"SHA256SUMS", MANIFEST_NAME, SIGNATURE_NAME})

SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$"
)
TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


class ManifestError(Exception):
    """A refusal; the message is the whole report."""


@dataclass(frozen=True)
class AssetRule:
    """What a release file with this extension is, for the target it was built for.

    `kind` is what the manifest calls the asset. A rule with no kind keeps the file out of
    the manifest and says why in `reason`. The first rule that matches wins.
    """

    extension: str
    kind: str | None
    # Matches when the target triple contains this text; None matches every target.
    target_contains: str | None = None
    reason: str = ""


# A new package format gets a rule here, and nowhere else: a release file no rule covers
# fails the build, so an asset never ships unclassified.
ASSET_RULES = (
    AssetRule("zip", "zip", target_contains="windows"),
    AssetRule("msi", "msi", target_contains="windows"),
    # The macOS archive holds Chaveiro.app, which an update replaces as a whole.
    AssetRule("tar.gz", "app.tar.gz", target_contains="apple-darwin"),
    AssetRule("tar.gz", "tar.gz", target_contains="linux"),
    # apt and dnf own what they installed and update it themselves; chaveiro only says an
    # update exists. Replacing their files from inside would break their database.
    AssetRule("deb", None, reason="apt owns a package it installed"),
    AssetRule("rpm", None, reason="dnf owns a package it installed"),
    # A disk image is how a person installs by hand; the update takes the app archive.
    AssetRule("dmg", None, reason="a disk image is installed by hand"),
)


def fail(subject: str, expected: str, received: str) -> ManifestError:
    return ManifestError(f"({subject}): expected {expected} | received: {received}")


# ---------------------------------------------------------------- versions


def parse_version(text: str, subject: str = "version"):
    """Splits a semantic version into (major, minor, patch, prerelease identifiers)."""
    match = SEMVER.match(text)
    if not match:
        raise fail(subject, "a semantic version such as 0.2.0 or 0.2.0-beta.1", repr(text))
    major, minor, patch, pre = match.groups()
    return int(major), int(minor), int(patch), tuple(pre.split(".")) if pre else ()


def channel_of(version: str) -> str:
    """A pre-release suffix puts the release on the beta channel."""
    return "beta" if parse_version(version)[3] else "stable"


def precedence(version: str):
    """A sort key following semver precedence: a release outranks its own pre-releases."""
    major, minor, patch, pre = parse_version(version)
    identifiers = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre)
    return (major, minor, patch, 0 if pre else 1, identifiers)


def channel_candidates(releases: list[dict]) -> dict[str, list[str]]:
    """The published releases of each channel, highest version first, not newest first.

    A patch for an old line, published after a newer line, does not come first. A release
    whose pre-release flag disagrees with its tag is left out: the feed will not guess
    which one is true. The feed serves the first of a channel that verifies, so a release
    published without a signature does not take its channel down.
    """
    found: dict[str, list[tuple]] = {channel: [] for channel in CHANNELS}
    for release in releases:
        tag = release["tagName"]
        if release.get("isDraft") or not tag.startswith("v") or not SEMVER.match(tag[1:]):
            continue
        channel = channel_of(tag[1:])
        if release["isPrerelease"] != (channel == "beta"):
            continue
        found[channel].append((precedence(tag[1:]), tag))
    return {channel: [tag for _, tag in sorted(entries, reverse=True)] for channel, entries in found.items()}


def latest_tags(releases: list[dict]) -> dict[str, str | None]:
    """The highest published release of each channel, whether or not it is signed."""
    return {channel: (tags[0] if tags else None) for channel, tags in channel_candidates(releases).items()}


# ---------------------------------------------------------------- generating


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def classify(name: str, version: str) -> tuple[str, str] | None:
    """(target, kind) of a release file, or None when it stays out of the manifest."""
    for rule in ASSET_RULES:
        if rule.kind is None and name.endswith("." + rule.extension):
            return None
    prefix = f"chaveiro-{version}-"
    if not name.startswith(prefix):
        raise fail(
            f"asset {name}",
            f"a name starting with {prefix} or an extension ASSET_RULES lists",
            "an asset no rule covers",
        )
    target, _, extension = name[len(prefix):].partition(".")
    for rule in ASSET_RULES:
        if (
            rule.kind is not None
            and extension == rule.extension
            and (rule.target_contains is None or rule.target_contains in target)
        ):
            return target, rule.kind
    raise fail(
        f"asset {name}",
        "an ASSET_RULES entry for extension "
        f"{extension!r} on target {target!r}",
        "none; add a rule in .github/scripts/update_manifest.py",
    )


def generate(directory: Path, version: str, repository: str, published_at: str) -> dict:
    """The manifest of the release assets in `directory`."""
    channel = channel_of(version)
    if not TIMESTAMP.match(published_at):
        raise fail("published_at", "a UTC time such as 2026-01-31T12:00:00Z", repr(published_at))
    targets: dict[str, list[dict]] = {}
    for path in sorted(directory.iterdir()):
        if path.name in NOT_ASSETS or not path.is_file():
            continue
        found = classify(path.name, version)
        if found is None:
            continue
        target, kind = found
        entries = targets.setdefault(target, [])
        if any(entry["kind"] == kind for entry in entries):
            raise fail(f"target {target}", f"one {kind} asset", f"a second one: {path.name}")
        entries.append(
            {
                "kind": kind,
                "url": f"https://github.com/{repository}/releases/download/v{version}/{path.name}",
                "sha256": sha256_of(path),
                "size": path.stat().st_size,
            }
        )
    if not targets:
        raise fail(f"assets in {directory}", "at least one self-update asset", "none")
    for entries in targets.values():
        entries.sort(key=lambda entry: entry["kind"])
    return {
        "schema": SCHEMA,
        "version": version,
        "channel": channel,
        "published_at": published_at,
        "targets": dict(sorted(targets.items())),
    }


def render(manifest: dict) -> str:
    """The bytes that get signed: stable key order, two-space indent, final newline."""
    return json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"


def load_manifest(path: Path) -> dict:
    """Reads a manifest and checks the parts every consumer relies on."""
    subject = path.name
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise fail(subject, "the release's manifest", "no such file") from None
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise fail(subject, "a JSON manifest", f"unreadable: {error}") from None
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        received = manifest.get("schema") if isinstance(manifest, dict) else type(manifest).__name__
        raise fail(f"{subject} schema", str(SCHEMA), repr(received))
    version = manifest.get("version")
    if not isinstance(version, str):
        raise fail(f"{subject} version", "a semantic version string", repr(version))
    parse_version(version, f"{subject} version")
    if manifest.get("channel") != channel_of(version):
        raise fail(
            f"{subject} channel",
            f"{channel_of(version)}, which version {version} implies",
            repr(manifest.get("channel")),
        )
    if not isinstance(manifest.get("published_at"), str) or not TIMESTAMP.match(manifest["published_at"]):
        raise fail(f"{subject} published_at", "a UTC time such as 2026-01-31T12:00:00Z", repr(manifest.get("published_at")))
    if not isinstance(manifest.get("targets"), dict) or not manifest["targets"]:
        raise fail(f"{subject} targets", "at least one target", repr(manifest.get("targets")))
    return manifest


def flatten(manifest: dict) -> dict[tuple[str, str], dict]:
    return {
        (target, entry["kind"]): entry
        for target, entries in manifest["targets"].items()
        for entry in entries
    }


def check_assets(
    manifest_path: Path, directory: Path, repository: str, tag: str, prerelease: bool
) -> None:
    """The manifest must describe release `tag` and exactly the assets in `directory`:
    the same set, hashes and sizes."""
    manifest = load_manifest(manifest_path)
    check_release(manifest, tag, prerelease)
    actual = generate(directory, manifest["version"], repository, manifest["published_at"])
    listed, found = flatten(manifest), flatten(actual)
    problems = []
    for key in sorted(listed.keys() | found.keys()):
        name = "/".join(key)
        if key not in found:
            problems.append(f"{name}: listed, but no such asset in the draft")
        elif key not in listed:
            problems.append(f"{name}: in the draft, but not listed")
        elif listed[key] != found[key]:
            for field in ("url", "sha256", "size"):
                if listed[key][field] != found[key][field]:
                    problems.append(
                        f"{name} {field}: manifest says {listed[key][field]}, "
                        f"the asset has {found[key][field]}"
                    )
    if problems:
        raise fail(
            f"{manifest_path.name} against the assets",
            "the manifest to describe the draft's assets exactly",
            "; ".join(problems),
        )


# ---------------------------------------------------------------- signatures


def ssh_keygen(arguments: list[str], stdin: bytes = b"") -> subprocess.CompletedProcess:
    program = shutil.which("ssh-keygen")
    if program is None:
        raise fail("ssh-keygen", "OpenSSH's ssh-keygen on the PATH", "not found")
    return subprocess.run([program, *arguments], input=stdin, capture_output=True, check=False)


def read_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    (length,) = struct.unpack_from(">I", blob, offset)
    return blob[offset + 4 : offset + 4 + length], offset + 4 + length


def describe_signature(signature: Path) -> tuple[str, str]:
    """(namespace, key fingerprint) of an armored SSH signature, without trusting either."""
    text = signature.read_text(encoding="ascii", errors="replace")
    body = re.search(
        r"-----BEGIN SSH SIGNATURE-----\s*(.*?)\s*-----END SSH SIGNATURE-----", text, re.S
    )
    try:
        if not body:
            raise ValueError("no BEGIN SSH SIGNATURE armor")
        blob = base64.b64decode("".join(body.group(1).split()), validate=True)
        if blob[:6] != b"SSHSIG":
            raise ValueError("not an SSHSIG blob")
        public_key, offset = read_string(blob, 10)  # magic, then the uint32 version
        namespace, _ = read_string(blob, offset)
        digest = base64.b64encode(hashlib.sha256(public_key).digest()).decode().rstrip("=")
        return namespace.decode("utf-8", "replace"), f"SHA256:{digest}"
    except (ValueError, struct.error) as error:
        raise fail(
            SIGNATURE_NAME, "an armored SSH signature (ssh-keygen -Y sign)", f"unreadable: {error}"
        ) from None


def signers(path: Path) -> list[tuple[str, str]]:
    """(principal, 'ssh-ed25519 <key>') for each key in an allowed_signers file."""
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        # principal, then optional options (no spaces), then the key type and the key
        key_at = next((i for i, f in enumerate(fields) if f.startswith(("ssh-", "ecdsa-", "sk-"))), None)
        if key_at is None or key_at + 1 >= len(fields) or key_at == 0:
            raise fail(path.name, "lines of `principal [options] key-type key`", repr(line))
        entries.append((fields[0], f"{fields[key_at]} {fields[key_at + 1]}"))
    return entries


def public_key(signers_path: Path, principal: str) -> str:
    for name, key in signers(signers_path):
        if name == principal:
            return key
    known = " | ".join(name for name, _ in signers(signers_path))
    raise fail(f"signer {principal}", f"one of {known}", "no such principal in " + signers_path.name)


def verify(
    manifest_path: Path,
    signature_path: Path,
    signers_path: Path,
    tag: str,
    prerelease: bool,
) -> str:
    """Checks the manifest's signature and that it describes the release `tag`.

    Returns the principal that signed. An SSH signature carries no comment of its own, so
    the version and the channel come from the signed manifest itself.
    """
    if not signature_path.is_file():
        raise fail(
            SIGNATURE_NAME,
            "a signature next to the manifest, made by a maintainer",
            f"none: the release is unsigned ({signature_path})",
        )
    manifest_bytes = manifest_path.read_bytes() if manifest_path.is_file() else None
    if manifest_bytes is None:
        raise fail(MANIFEST_NAME, "the manifest the signature covers", f"no such file: {manifest_path}")
    known = " | ".join(name for name, _ in signers(signers_path))

    namespace, fingerprint = describe_signature(signature_path)
    if namespace != NAMESPACE:
        raise fail(SIGNATURE_NAME, f"namespace: {NAMESPACE}", f"namespace {namespace!r}, key {fingerprint}")

    found = ssh_keygen(["-Y", "find-principals", "-s", str(signature_path), "-f", str(signers_path)])
    principals = found.stdout.decode("utf-8", "replace").split()
    if found.returncode != 0 or not principals:
        raise fail(SIGNATURE_NAME, f"signer: {known}", f"unknown key {fingerprint}")
    principal = principals[0]

    checked = ssh_keygen(
        ["-Y", "verify", "-f", str(signers_path), "-I", principal, "-n", NAMESPACE, "-s", str(signature_path)],
        manifest_bytes,
    )
    if checked.returncode != 0:
        detail = " ".join(checked.stderr.decode("utf-8", "replace").split()) or "no output"
        raise fail(
            SIGNATURE_NAME,
            f"a valid signature by {principal} over the bytes of {MANIFEST_NAME}",
            f"ssh-keygen -Y verify rejected it ({detail}); the manifest changed after signing, or the signature is not for it",
        )

    check_release(load_manifest(manifest_path), tag, prerelease)
    return principal


def check_release(manifest: dict, tag: str, prerelease: bool) -> None:
    """The manifest's version and channel must be those of the GitHub release it rides on."""
    if not tag.startswith("v") or manifest["version"] != tag[1:]:
        raise fail(f"{MANIFEST_NAME} version", f"{tag[1:]}, the version of release {tag}", repr(manifest["version"]))
    expected_channel = "beta" if prerelease else "stable"
    if manifest["channel"] != expected_channel:
        raise fail(
            f"{MANIFEST_NAME} channel",
            f"{expected_channel}, the channel of release {tag} (pre-release: {str(prerelease).lower()})",
            repr(manifest["channel"]),
        )


# ---------------------------------------------------------------- command line


def parse_bool(text: str) -> bool:
    if text not in ("true", "false"):
        raise argparse.ArgumentTypeError(f"expected true | false, received: {text!r}")
    return text == "true"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    make = commands.add_parser("generate", help="write the manifest of a directory of assets")
    make.add_argument("--dir", type=Path, required=True)
    make.add_argument("--version", required=True)
    make.add_argument("--repository", required=True, help="owner/name")
    make.add_argument("--published-at", help="UTC time, 2026-01-31T12:00:00Z; default: now")
    make.add_argument("--output", type=Path, required=True)

    assets = commands.add_parser("check-assets", help="compare a manifest with the assets it names")
    assets.add_argument("--manifest", type=Path, required=True)
    assets.add_argument("--dir", type=Path, required=True)
    assets.add_argument("--repository", required=True)
    assets.add_argument("--tag", required=True, help="the release tag, v0.2.0")
    assets.add_argument("--prerelease", type=parse_bool, required=True)

    check = commands.add_parser("verify", help="verify a manifest's signature against the signers")
    check.add_argument("--manifest", type=Path, required=True)
    check.add_argument("--signature", type=Path, required=True)
    check.add_argument("--signers", type=Path, required=True)
    check.add_argument("--tag", required=True, help="the release tag, v0.2.0")
    check.add_argument("--prerelease", type=parse_bool, required=True)

    key = commands.add_parser("public-key", help="print a signer's public key")
    key.add_argument("--signers", type=Path, required=True)
    key.add_argument("--principal", required=True)

    newest = commands.add_parser("candidates", help="the published release tags of a channel, highest version first")
    newest.add_argument("--releases", type=Path, required=True, help="gh release list --json tagName,isPrerelease,isDraft")
    newest.add_argument("--channel", choices=CHANNELS, required=True)
    return parser


def run(arguments: argparse.Namespace) -> None:
    if arguments.command == "generate":
        published_at = arguments.published_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest = generate(arguments.dir, arguments.version, arguments.repository, published_at)
        arguments.output.write_text(render(manifest), encoding="utf-8", newline="\n")
        print(f"{arguments.output}: {manifest['version']} on {manifest['channel']}, {len(manifest['targets'])} targets")
    elif arguments.command == "check-assets":
        check_assets(arguments.manifest, arguments.dir, arguments.repository, arguments.tag, arguments.prerelease)
        print(f"{arguments.manifest.name}: matches the assets in {arguments.dir}")
    elif arguments.command == "verify":
        principal = verify(arguments.manifest, arguments.signature, arguments.signers, arguments.tag, arguments.prerelease)
        print(f"{SIGNATURE_NAME}: signed by {principal}, for {arguments.tag}")
    elif arguments.command == "public-key":
        print(public_key(arguments.signers, arguments.principal))
    elif arguments.command == "candidates":
        releases = json.loads(arguments.releases.read_text(encoding="utf-8"))
        for tag in channel_candidates(releases)[arguments.channel]:
            print(tag)


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    try:
        run(arguments)
    except ManifestError as error:
        # An annotation in a workflow log; a plain line elsewhere.
        prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
        print(f"{prefix}{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
