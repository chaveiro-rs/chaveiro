#!/usr/bin/env python3
"""The update manifest of a release: build it, check it against the assets, verify its signature.

    update_manifest.py generate     --dir D --version V --repository O/R [--published-at T] --output F
    update_manifest.py check-assets --manifest F --dir D --repository O/R --tag vV --prerelease true|false
    update_manifest.py verify       --manifest F --signature F --signers F --tag vV --prerelease true|false
    update_manifest.py public-key   --signers F --principal NAME
    update_manifest.py candidates   --releases F --channel stable|beta
    update_manifest.py beta-superseded --beta vX --stable vY
    update_manifest.py stamp        --manifest F (--days N | --expires T) [--now T]
                                    [--minimum-installed V]
    update_manifest.py refresh      --manifest F --signature F --signers F --tag vV
                                    --prerelease true|false (--days N | --expires T)
                                    [--now T] --output F
    update_manifest.py feed-freshness --base URL --signers F [--warn-days N] [--now T]

`release.yml` generates the manifest, a maintainer signs it off CI with
`.github/scripts/sign-release.sh` (which stamps its `expires` first), and
`publish-update-feed.yml` verifies it again before it reaches the update feed. A manifest
that is about to expire is signed again with `.github/scripts/resign-feed.sh`, and
`check-update-feed.yml` reads the published feed and fails when one is close to it.
docs/release-signing.md describes the whole chain.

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
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

MANIFEST_NAME = "update-manifest.json"
SIGNATURE_NAME = "update-manifest.json.sig"
# The namespace binds a signature to this purpose: a signature the same key made for
# another tool (git commits, say) never verifies as an update.
NAMESPACE = "chaveiro-update"
# Schema 1 requires `expires`. No release was published before the field existed, so no
# manifest in the wild lacks it and the schema number did not need to move.
SCHEMA = 1
CHANNELS = ("stable", "beta")

# How long a signature keeps a manifest valid, from the moment it is made. docs/security.md
# explains the number: it is the longest a feed that stops being refreshed (or is frozen by
# someone who serves it) can hide a newer release from an install that has no other news.
EXPIRY_DAYS = 90
# `--days` is bounded so that a typo does not make a manifest outlive the key that signed it.
LONGEST_EXPIRY_DAYS = 366
# The published feed is reported when a manifest has less than this left, which leaves a
# maintainer three weeks to run resign-feed.sh before any install refuses the feed.
WARN_DAYS = 21
FEED_TIMEOUT_SECONDS = 30
# What the client reads of a feed file at most (LONGEST_MANIFEST and LONGEST_SIGNATURE in
# crates/chaveiro-update): a larger answer is not the feed of this project.
FEED_MANIFEST_LIMIT = 256 * 1024
FEED_SIGNATURE_LIMIT = 4096
# `published_at` is chosen by CI and is a floor under every client's clock once signed, so a
# manifest that claims a time after now is refused, with this much allowed for a runner whose
# clock is a little ahead of the maintainer's.
PUBLISHED_AT_SKEW = datetime.timedelta(hours=1)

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


# ---------------------------------------------------------------- times


def parse_time(text: str, subject: str) -> datetime.datetime:
    """A UTC time written as 2026-01-31T12:00:00Z, the only form a manifest uses."""
    if not isinstance(text, str) or not TIMESTAMP.match(text):
        raise fail(subject, "a UTC time such as 2026-01-31T12:00:00Z", repr(text))
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise fail(subject, "a UTC time such as 2026-01-31T12:00:00Z", repr(text)) from None


def format_time(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def current_time(now: str | None) -> datetime.datetime:
    """`now` as given (for the tests and for a dry run), else the clock."""
    return parse_time(now, "--now") if now else datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def expiry_from(days: int | None, expires: str | None, now: str | None, published_at: str) -> str:
    """The `expires` a signature will carry: `days` from now, or the time given outright.

    Either way it is at most LONGEST_EXPIRY_DAYS from now: a signature must not outlive the
    maintainer's attention, however it was asked for.
    """
    if (days is None) == (expires is None):
        raise fail("expiry", "exactly one of --days N | --expires T", f"days={days!r}, expires={expires!r}")
    moment = current_time(now)
    if expires is None:
        if not 1 <= days <= LONGEST_EXPIRY_DAYS:
            raise fail("--days", f"a whole number of days from 1 to {LONGEST_EXPIRY_DAYS}", repr(days))
        expires = format_time(moment + datetime.timedelta(days=days))
    chosen = parse_time(expires, "--expires")
    if chosen > moment + datetime.timedelta(days=LONGEST_EXPIRY_DAYS):
        raise fail("--expires", f"a time at most {LONGEST_EXPIRY_DAYS} days after {format_time(moment)}", expires)
    if chosen <= parse_time(published_at, "published_at"):
        raise fail("expires", f"a time after published_at, {published_at}", expires)
    return expires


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


def beta_is_superseded(beta_tag: str, stable_tag: str) -> bool:
    """Whether the stable release is at least as new as the beta head, so the beta feed adds nothing.

    A beta install reads `stable.json` as well and takes the newer of the two, so a beta
    head that the stable release has caught up with is never the answer. Serving it would
    only be one more signed file that expires and has to be signed again.
    """
    return precedence(stable_tag.removeprefix("v")) >= precedence(beta_tag.removeprefix("v"))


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


def with_expiry(manifest: dict, expires: str) -> dict:
    """The manifest with `expires` set, written right after `published_at`."""
    stamped = {}
    for key, value in manifest.items():
        if key != "expires":
            stamped[key] = value
        if key == "published_at":
            stamped["expires"] = expires
    return stamped


def with_minimum_installed(manifest: dict, minimum_installed: str) -> dict:
    """The manifest with `minimum_installed` set, written right after `expires`.

    It is the oldest installed version that may update straight to this release: a client
    on an older one is told to install `minimum_installed` first instead of being offered
    this release. The feed holds only the newest release of a channel, so this is how a
    release that needs a step says which one.
    """
    version = manifest["version"]
    parse_version(minimum_installed, "--minimum-installed")
    if precedence(minimum_installed) >= precedence(version):
        raise fail("--minimum-installed", f"a version lower than {version}", minimum_installed)
    stamped = {}
    for key, value in manifest.items():
        if key != "minimum_installed":
            stamped[key] = value
        if key == "expires" or (key == "published_at" and "expires" not in manifest):
            stamped["minimum_installed"] = minimum_installed
    return stamped


def load_manifest(path: Path, require_expiry: bool = False, now: datetime.datetime | None = None) -> dict:
    """Reads a manifest and checks the parts every consumer relies on.

    `now` is the clock `published_at` is held against: it defaults to the real one.

    The draft CI assembles has no `expires` yet: the signature stamps it. Anything that
    is signed or served must have one, so those callers ask for `require_expiry`.
    """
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
    # Clients never accept a manifest older than one they have seen and take its time as a
    # floor for their clock, so a time far ahead would stop every install from updating.
    clock = now or current_time(None)
    if parse_time(manifest["published_at"], f"{subject} published_at") > clock + PUBLISHED_AT_SKEW:
        raise fail(
            f"{subject} published_at",
            f"a time no later than {format_time(clock + PUBLISHED_AT_SKEW)}, which is now plus the clock skew allowed",
            manifest["published_at"],
        )
    if "expires" in manifest or require_expiry:
        if "expires" not in manifest:
            raise fail(
                f"{subject} expires",
                "a UTC time until which the signature holds, such as 2026-05-01T12:00:00Z",
                "none; stamp it with `update_manifest.py stamp` before signing",
            )
        expires = parse_time(manifest["expires"], f"{subject} expires")
        if expires <= parse_time(manifest["published_at"], f"{subject} published_at"):
            raise fail(f"{subject} expires", f"a time after published_at, {manifest['published_at']}", manifest["expires"])
    if "minimum_installed" in manifest:
        minimum = manifest["minimum_installed"]
        if not isinstance(minimum, str):
            raise fail(f"{subject} minimum_installed", "a semantic version string", repr(minimum))
        parse_version(minimum, f"{subject} minimum_installed")
        if precedence(minimum) >= precedence(version):
            raise fail(f"{subject} minimum_installed", f"a version lower than {version}", minimum)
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


def verify_signature(manifest_path: Path, signature_path: Path, signers_path: Path) -> str:
    """Checks that a signer in `signers_path` signed the bytes of the manifest; returns who.

    The time is not looked at: a manifest whose `expires` has passed still carries a valid
    signature, which is what `refresh` needs to see before it signs the same release again.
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

    return principal


def verify(
    manifest_path: Path,
    signature_path: Path,
    signers_path: Path,
    tag: str,
    prerelease: bool,
) -> str:
    """Checks the manifest's signature and that it describes the release `tag`.

    Returns the principal that signed. An SSH signature carries no comment of its own, so
    the version and the channel come from the signed manifest itself. A signed manifest
    must carry `expires`; whether it has passed is for the clients and `feed-freshness`.
    """
    principal = verify_signature(manifest_path, signature_path, signers_path)
    check_release(load_manifest(manifest_path, require_expiry=True), tag, prerelease)
    return principal


def refresh(
    manifest_path: Path,
    signature_path: Path,
    signers_path: Path,
    tag: str,
    prerelease: bool,
    expires: str,
) -> dict:
    """The manifest of release `tag` with a new `expires`, everything else as signed.

    The manifest to refresh must verify as it stands, so a signature is only ever made over
    bytes a signer already vouched for, changed in one field. The new expiry must be later
    than the old one: a refresh that does not extend the window would only look like one.
    """
    verify(manifest_path, signature_path, signers_path, tag, prerelease)
    manifest = load_manifest(manifest_path, require_expiry=True)
    if parse_time(expires, "--expires") <= parse_time(manifest["expires"], f"{manifest_path.name} expires"):
        raise fail(
            f"{tag} expires",
            f"a time after the current {manifest['expires']}, which a refresh must extend",
            expires,
        )
    return with_expiry(manifest, expires)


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


# ---------------------------------------------------------------- the published feed


@dataclass(frozen=True)
class FeedEntry:
    """What the feed serves for one channel, after its signature verified."""

    channel: str
    tag: str
    expires: datetime.datetime
    signer: str


def fetch_feed_file(url: str, limit: int) -> bytes | None:
    """The bytes at `url`, or None when the feed has no such file (a channel with no release).

    At most `limit` bytes are read; one more is refused, so a feed cannot fill the runner.
    """
    try:
        with urllib.request.urlopen(url, timeout=FEED_TIMEOUT_SECONDS) as response:  # noqa: S310
            body = response.read(limit + 1)
        if len(body) > limit:
            raise fail(url, f"a feed file of at most {limit} bytes", f"more than {limit} bytes")
        return body
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise fail(url, "the feed file, or a 404 for a channel with no release", f"HTTP {error.code}") from None
    except (urllib.error.URLError, OSError) as error:
        # A missing file:// URL (the tests' feed) is the same as a 404.
        if isinstance(getattr(error, "reason", error), FileNotFoundError):
            return None
        raise fail(url, "a reachable feed", f"unreachable: {error}") from None


def read_feed(base: str, signers_path: Path) -> list[FeedEntry]:
    """The manifest of each channel the feed serves, verified against the signers.

    A channel with no file is left out. A file that does not verify, or that is another
    channel's, is an error: the feed is the published face of the release process.
    """
    entries = []
    with tempfile.TemporaryDirectory(prefix="chv435-feed-") as scratch:
        for channel in CHANNELS:
            url = f"{base.rstrip('/')}/{channel}.json"
            manifest_bytes = fetch_feed_file(url, FEED_MANIFEST_LIMIT)
            if manifest_bytes is None:
                continue
            signature_bytes = fetch_feed_file(url + ".sig", FEED_SIGNATURE_LIMIT)
            if signature_bytes is None:
                raise fail(url + ".sig", "a signature beside the manifest", "none: the feed serves an unsigned manifest")
            # Named as the feed names them, so a message says `stable.json`.
            manifest_path = Path(scratch) / f"{channel}.json"
            signature_path = Path(scratch) / f"{channel}.json.sig"
            manifest_path.write_bytes(manifest_bytes)
            signature_path.write_bytes(signature_bytes)
            signer = verify_signature(manifest_path, signature_path, signers_path)
            manifest = load_manifest(manifest_path, require_expiry=True)
            if manifest["channel"] != channel:
                raise fail(url, f"a manifest of the {channel} channel", f"one of {manifest['channel']}")
            entries.append(
                FeedEntry(channel, f"v{manifest['version']}", parse_time(manifest["expires"], url), signer)
            )
    return entries


def feed_freshness(entries: list[FeedEntry], now: datetime.datetime, warn_days: int) -> list[str]:
    """One line per channel that is fine; raises when one is expired or close to it.

    This is what the scheduled workflow runs. It reads the published feed and never signs:
    the fix is `resign-feed.sh`, on the maintainer's machine.
    """
    good, problems = [], []
    threshold = datetime.timedelta(days=warn_days)
    for entry in entries:
        left = entry.expires - now
        name = f"updates/{entry.channel}.json"
        if left <= datetime.timedelta(0):
            problems.append(
                f"({name}): expected a manifest valid until after {format_time(now)} | received: "
                f"{entry.tag} expired at {format_time(entry.expires)}; installs refuse it"
            )
        elif left < threshold:
            problems.append(
                f"({name}): expected a manifest valid for at least {warn_days} more days | received: "
                f"{entry.tag} expires at {format_time(entry.expires)}, in {left.days} days; run .github/scripts/resign-feed.sh"
            )
        else:
            good.append(f"{name}: {entry.tag} valid until {format_time(entry.expires)} ({left.days} days)")
    if problems:
        raise ManifestError("\n".join(problems))
    return good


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

    superseded = commands.add_parser("beta-superseded", help="print true when the stable release is at least as new as the beta head")
    superseded.add_argument("--beta", required=True, help="the beta head's tag, v0.3.0-beta.2")
    superseded.add_argument("--stable", required=True, help="the stable head's tag, v0.3.0")

    stamp = commands.add_parser("stamp", help="set the expires of a manifest, before it is signed")
    stamp.add_argument("--manifest", type=Path, required=True)
    stamp.add_argument(
        "--minimum-installed",
        help="the oldest installed version that may update straight to this release; older ones are told to install it first",
    )
    add_expiry_options(stamp)

    again = commands.add_parser("refresh", help="the manifest of a signed release with a later expires")
    again.add_argument("--manifest", type=Path, required=True)
    again.add_argument("--signature", type=Path, required=True)
    again.add_argument("--signers", type=Path, required=True)
    again.add_argument("--tag", required=True, help="the release tag, v0.2.0")
    again.add_argument("--prerelease", type=parse_bool, required=True)
    again.add_argument("--output", type=Path, required=True)
    add_expiry_options(again)

    fresh = commands.add_parser("feed-freshness", help="fail when the published feed is close to expiring")
    fresh.add_argument("--base", required=True)
    fresh.add_argument("--signers", type=Path, required=True)
    fresh.add_argument("--warn-days", type=int, default=WARN_DAYS)
    fresh.add_argument("--now", help="UTC time, 2026-01-31T12:00:00Z; default: now")
    return parser


def add_expiry_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--days", type=int, help=f"valid for this many days from now (default {EXPIRY_DAYS} when neither is given)")
    parser.add_argument("--expires", help="valid until this UTC time, 2026-05-01T12:00:00Z (the tests' fixtures use it)")
    parser.add_argument("--now", help="UTC time to count --days from, 2026-01-31T12:00:00Z; default: now")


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
    elif arguments.command == "beta-superseded":
        print("true" if beta_is_superseded(arguments.beta, arguments.stable) else "false")
    elif arguments.command == "stamp":
        manifest = load_manifest(arguments.manifest, now=current_time(arguments.now))
        expires = expiry_from(chosen_days(arguments), arguments.expires, arguments.now, manifest["published_at"])
        stamped = with_expiry(manifest, expires)
        if arguments.minimum_installed is not None:
            stamped = with_minimum_installed(stamped, arguments.minimum_installed)
        arguments.manifest.write_text(render(stamped), encoding="utf-8", newline="\n")
        print(f"{arguments.manifest.name}: valid until {expires}")
    elif arguments.command == "refresh":
        # The bound on the new time needs published_at, which is read here before the
        # signature is checked; `refresh` checks the signature before it trusts anything.
        published_at = load_manifest(arguments.manifest, require_expiry=True, now=current_time(arguments.now))["published_at"]
        expires = expiry_from(chosen_days(arguments), arguments.expires, arguments.now, published_at)
        manifest = refresh(arguments.manifest, arguments.signature, arguments.signers, arguments.tag, arguments.prerelease, expires)
        arguments.output.write_text(render(manifest), encoding="utf-8", newline="\n")
        print(f"{arguments.tag}: valid until {expires}")
    elif arguments.command == "feed-freshness":
        entries = read_feed(arguments.base, arguments.signers)
        if not entries:
            print(f"::notice::(feed {arguments.base}): no manifest is published yet; nothing can expire")
        for line in feed_freshness(entries, current_time(arguments.now), arguments.warn_days):
            print(line)


def chosen_days(arguments: argparse.Namespace) -> int | None:
    """`--days`, or the default window when no expiry was asked for at all."""
    if arguments.days is None and arguments.expires is None:
        return EXPIRY_DAYS
    return arguments.days


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    try:
        run(arguments)
    except ManifestError as error:
        # An annotation in a workflow log; a plain line elsewhere. One per problem.
        prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
        for line in str(error).splitlines():
            print(f"{prefix}{line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
