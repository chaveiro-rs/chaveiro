"""Tests of update_manifest.py: the manifest, its checks and its signature verification.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. Signatures are
real ssh-keygen ones, made with throwaway keys in a scratch directory.
"""

import contextlib
import datetime
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import update_manifest as um
from release_testing.sandbox import REAL_SIGNERS, Sandbox

REPOSITORY = "chaveiro-rs/chaveiro"
PUBLISHED_AT = "2026-01-31T12:00:00Z"
EXPIRES = "2026-05-01T12:00:00Z"
# The signatures here are made with key files; keep any ssh-keygen call off the real agent.
SANDBOX = None


def setUpModule():
    global SANDBOX
    SANDBOX = Sandbox()
    os.environ["SSH_AUTH_SOCK"] = str(SANDBOX.socket)


def tearDownModule():
    SANDBOX.close()


class ManifestTestCase(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="chv190-assets-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.assets = self.scratch / "release"
        self.assets.mkdir()

    def write_asset(self, name: str, content: bytes = b"") -> Path:
        path = self.assets / name
        path.write_bytes(content or name.encode())
        return path

    def assertRefused(self, action, *fragments: str):
        """`action` must raise a ManifestError whose one-line message holds every fragment."""
        with self.assertRaises(um.ManifestError) as raised:
            action()
        message = str(raised.exception)
        self.assertRegex(message, r"^\(.+\): expected .+ \| received: .+", "failure is not `(subject): expected X | received: Y`")
        for fragment in fragments:
            self.assertIn(fragment, message)


class GenerateTests(ManifestTestCase):
    def make_release(self, version="0.1.0"):
        for target, extension in [
            ("x86_64-pc-windows-msvc", "zip"),
            ("aarch64-pc-windows-msvc", "zip"),
            ("x86_64-unknown-linux-gnu", "tar.gz"),
            ("aarch64-unknown-linux-gnu", "tar.gz"),
            ("aarch64-apple-darwin", "tar.gz"),
            ("aarch64-apple-darwin", "dmg"),
        ]:
            self.write_asset(f"chaveiro-{version}-{target}.{extension}")
        self.write_asset("SHA256SUMS")

    def test_each_archive_gets_its_kind_url_hash_and_size(self):
        self.make_release()
        manifest = um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)
        self.assertEqual(
            {t: [e["kind"] for e in entries] for t, entries in manifest["targets"].items()},
            {
                "aarch64-apple-darwin": ["app.tar.gz"],
                "aarch64-pc-windows-msvc": ["zip"],
                "aarch64-unknown-linux-gnu": ["tar.gz"],
                "x86_64-pc-windows-msvc": ["zip"],
                "x86_64-unknown-linux-gnu": ["tar.gz"],
            },
        )
        name = "chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz"
        self.assertEqual(
            manifest["targets"]["x86_64-unknown-linux-gnu"][0],
            {
                "kind": "tar.gz",
                "url": f"https://github.com/{REPOSITORY}/releases/download/v0.1.0/{name}",
                "sha256": hashlib.sha256(name.encode()).hexdigest(),
                "size": len(name),
            },
        )
        self.assertEqual((manifest["schema"], manifest["version"], manifest["channel"], manifest["published_at"]), (1, "0.1.0", "stable", PUBLISHED_AT))

    def test_disk_images_debs_and_rpms_stay_out_of_the_manifest(self):
        self.make_release()
        # The names the Linux packages have in a release (packaging/linux/build-packages.sh).
        for target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
            self.write_asset(f"chaveiro-0.1.0-{target}.deb")
            self.write_asset(f"chaveiro-0.1.0-{target}.rpm")
        text = um.render(um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT))
        for name in (".dmg", ".deb", ".rpm"):
            self.assertNotIn(name, text, f"(manifest): expected no {name} asset | received: one listed")

    def test_msi_slots_in_beside_the_zip_of_the_same_target(self):
        self.make_release()
        self.write_asset("chaveiro-0.1.0-x86_64-pc-windows-msvc.msi")
        manifest = um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)
        self.assertEqual([e["kind"] for e in manifest["targets"]["x86_64-pc-windows-msvc"]], ["msi", "zip"])

    def test_a_prerelease_version_is_on_the_beta_channel(self):
        self.write_asset("chaveiro-0.2.0-beta.1-x86_64-unknown-linux-gnu.tar.gz")
        manifest = um.generate(self.assets, "0.2.0-beta.1", REPOSITORY, PUBLISHED_AT)
        self.assertEqual(manifest["channel"], "beta")
        self.assertTrue(manifest["targets"]["x86_64-unknown-linux-gnu"][0]["url"].endswith("/download/v0.2.0-beta.1/chaveiro-0.2.0-beta.1-x86_64-unknown-linux-gnu.tar.gz"))

    def test_the_bytes_depend_only_on_the_assets_and_the_time(self):
        self.make_release()
        first = um.render(um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT))
        second = um.render(um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT))
        self.assertEqual(first, second, "(manifest bytes): expected equal across runs | received: they differ")
        self.assertTrue(first.endswith("}\n"))

    def test_an_asset_no_rule_covers_fails_and_names_it(self):
        self.make_release()
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.apk")
        self.assertRefused(
            lambda: um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT),
            "asset chaveiro-0.1.0-x86_64-unknown-linux-gnu.apk",
            "'apk'",
            "add a rule",
        )

    def test_a_stray_file_that_is_not_named_like_an_asset_fails(self):
        self.make_release()
        self.write_asset("notes.txt")
        self.assertRefused(lambda: um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT), "asset notes.txt")

    def test_an_archive_of_another_version_fails(self):
        self.write_asset("chaveiro-0.0.9-x86_64-unknown-linux-gnu.tar.gz")
        self.assertRefused(lambda: um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT), "chaveiro-0.1.0-")

    def test_no_self_update_asset_fails(self):
        self.write_asset("chaveiro-0.1.0-aarch64-apple-darwin.dmg")
        self.assertRefused(lambda: um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT), "at least one self-update asset", "received: none")

    def test_a_zip_for_a_linux_target_has_no_rule(self):
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.zip")
        self.assertRefused(lambda: um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT), "extension 'zip' on target 'x86_64-unknown-linux-gnu'")

    def test_a_version_that_is_not_semver_fails(self):
        self.assertRefused(lambda: um.generate(self.assets, "1.0", REPOSITORY, PUBLISHED_AT), "(version)", "'1.0'")

    def test_a_publication_time_without_the_utc_form_fails(self):
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz")
        self.assertRefused(lambda: um.generate(self.assets, "0.1.0", REPOSITORY, "2026-01-31 12:00"), "(published_at)", "'2026-01-31 12:00'")

    def test_the_command_writes_the_manifest_file(self):
        self.make_release()
        output = self.scratch / "update-manifest.json"
        status = um.main(["generate", "--dir", str(self.assets), "--version", "0.1.0", "--repository", REPOSITORY, "--published-at", PUBLISHED_AT, "--output", str(output)])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.read_text())["version"], "0.1.0")


class CheckAssetsTests(ManifestTestCase):
    def setUp(self):
        super().setUp()
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz", b"linux")
        self.write_asset("chaveiro-0.1.0-x86_64-pc-windows-msvc.zip", b"windows")
        self.write_asset("SHA256SUMS")
        self.manifest = self.scratch / "update-manifest.json"
        self.manifest.write_text(um.render(um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)))

    def check(self, tag="v0.1.0", prerelease=False):
        um.check_assets(self.manifest, self.assets, REPOSITORY, tag, prerelease)

    def test_a_manifest_that_describes_the_assets_passes(self):
        self.check()

    def test_an_asset_changed_after_the_manifest_was_made_is_named(self):
        (self.assets / "chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz").write_bytes(b"tampered")
        self.assertRefused(self.check, "x86_64-unknown-linux-gnu/tar.gz sha256", "size")

    def test_an_asset_missing_from_the_draft_is_named(self):
        (self.assets / "chaveiro-0.1.0-x86_64-pc-windows-msvc.zip").unlink()
        self.assertRefused(self.check, "x86_64-pc-windows-msvc/zip: listed, but no such asset")

    def test_an_asset_added_to_the_draft_is_named(self):
        self.write_asset("chaveiro-0.1.0-aarch64-unknown-linux-gnu.tar.gz")
        self.assertRefused(self.check, "aarch64-unknown-linux-gnu/tar.gz: in the draft, but not listed")

    def test_a_manifest_for_another_version_than_the_tag_fails(self):
        self.assertRefused(lambda: self.check(tag="v0.1.1"), "0.1.1", "'0.1.0'")

    def test_a_stable_manifest_on_a_prerelease_fails(self):
        self.assertRefused(lambda: self.check(prerelease=True), "beta", "'stable'")

    def test_a_manifest_whose_channel_contradicts_its_version_fails(self):
        data = json.loads(self.manifest.read_text())
        data["channel"] = "beta"
        self.manifest.write_text(json.dumps(data))
        self.assertRefused(self.check, "stable, which version 0.1.0 implies", "'beta'")

    def test_an_unreadable_manifest_fails(self):
        self.manifest.write_text("{ not json")
        self.assertRefused(self.check, "a JSON manifest")


class VersionTests(unittest.TestCase):
    def test_a_release_outranks_its_prereleases_and_numbers_compare_as_numbers(self):
        ordered = ["0.2.0-alpha", "0.2.0-beta.2", "0.2.0-beta.10", "0.2.0", "0.10.0", "1.0.0"]
        self.assertEqual(sorted(reversed(ordered), key=um.precedence), ordered)

    def test_latest_picks_the_highest_version_of_each_channel_not_the_newest_publication(self):
        # Listed newest first, as gh does: 0.1.1 was published after 0.2.0.
        releases = [
            {"tagName": "v0.1.1", "isPrerelease": False, "isDraft": False},
            {"tagName": "v0.3.0-beta.2", "isPrerelease": True, "isDraft": False},
            {"tagName": "v0.2.0", "isPrerelease": False, "isDraft": False},
            {"tagName": "v0.3.0-beta.10", "isPrerelease": True, "isDraft": False},
            {"tagName": "v0.4.0", "isPrerelease": False, "isDraft": True},
        ]
        self.assertEqual(um.latest_tags(releases), {"stable": "v0.2.0", "beta": "v0.3.0-beta.10"})

    def test_candidates_list_each_channel_from_the_highest_version_down(self):
        releases = [
            {"tagName": "v0.1.1", "isPrerelease": False, "isDraft": False},
            {"tagName": "v0.3.0-beta.2", "isPrerelease": True, "isDraft": False},
            {"tagName": "v0.2.0", "isPrerelease": False, "isDraft": False},
            {"tagName": "v0.3.0-beta.10", "isPrerelease": True, "isDraft": False},
            {"tagName": "v0.4.0", "isPrerelease": False, "isDraft": True},
        ]
        self.assertEqual(
            um.channel_candidates(releases),
            {"stable": ["v0.2.0", "v0.1.1"], "beta": ["v0.3.0-beta.10", "v0.3.0-beta.2"]},
        )

    def test_latest_skips_a_release_whose_flag_disagrees_with_its_tag_and_other_tags(self):
        releases = [
            {"tagName": "v0.5.0", "isPrerelease": True, "isDraft": False},
            {"tagName": "nightly", "isPrerelease": True, "isDraft": False},
        ]
        self.assertEqual(um.latest_tags(releases), {"stable": None, "beta": None})


class VerifyTests(ManifestTestCase):
    def setUp(self):
        super().setUp()
        self.primary = SANDBOX.make_key("chaveiro-sign")
        self.backup = SANDBOX.make_key("chaveiro-backup")
        self.stranger = SANDBOX.make_key("stranger")
        self.signers = SANDBOX.write_signers([self.primary, self.backup], name=f"signers-{self.id()[-40:]}")
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz")
        self.manifest = self.scratch / "update-manifest.json"
        # A signed manifest carries `expires`; sign-release.sh stamps it before it signs.
        generated = um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)
        self.manifest.write_text(um.render(um.with_expiry(generated, EXPIRES)))
        self.signature = self.scratch / "update-manifest.json.sig"

    def sign_with(self, key, namespace="chaveiro-update"):
        SANDBOX.sign(key, namespace, self.manifest)

    def verify(self, tag="v0.1.0", prerelease=False):
        return um.verify(self.manifest, self.signature, self.signers, tag, prerelease)

    def test_a_signature_by_the_primary_key_verifies(self):
        self.sign_with(self.primary)
        self.assertEqual(self.verify(), "chaveiro-sign")

    def test_a_signature_by_the_backup_key_verifies(self):
        self.sign_with(self.backup)
        self.assertEqual(self.verify(), "chaveiro-backup")

    def test_an_unsigned_release_is_refused(self):
        self.assertRefused(self.verify, "(update-manifest.json.sig)", "a signature next to the manifest", "the release is unsigned")

    def test_a_signature_by_an_unknown_key_is_refused_with_its_fingerprint(self):
        self.sign_with(self.stranger)
        fingerprint = um.describe_signature(self.signature)[1]
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertRefused(self.verify, "(update-manifest.json.sig): expected signer: chaveiro-sign | chaveiro-backup", f"received: unknown key {fingerprint}")

    def test_a_signature_in_another_namespace_is_refused(self):
        self.sign_with(self.primary, namespace="git")
        self.assertRefused(self.verify, "expected namespace: chaveiro-update", "namespace 'git'")

    def test_a_manifest_edited_after_signing_is_refused(self):
        self.sign_with(self.primary)
        data = json.loads(self.manifest.read_text())
        data["targets"]["x86_64-unknown-linux-gnu"][0]["sha256"] = "0" * 64
        self.manifest.write_text(um.render(data))
        self.assertRefused(self.verify, "a valid signature by chaveiro-sign over the bytes of update-manifest.json", "changed after signing")

    def test_a_signature_of_another_release_is_refused_by_version(self):
        self.sign_with(self.primary)
        self.assertRefused(lambda: self.verify(tag="v0.1.1"), "0.1.1, the version of release v0.1.1", "'0.1.0'")

    def test_a_stable_manifest_on_a_prerelease_is_refused_by_channel(self):
        self.sign_with(self.primary)
        self.assertRefused(lambda: self.verify(prerelease=True), "beta, the channel of release v0.1.0", "'stable'")

    def test_a_file_that_is_not_a_signature_is_refused(self):
        self.signature.write_text("not a signature\n")
        self.assertRefused(self.verify, "an armored SSH signature")

    def test_a_signers_file_that_limits_keys_to_another_namespace_refuses_the_update(self):
        self.sign_with(self.primary)
        other = SANDBOX.write_signers([self.primary], name="signers-other-namespace-" + self.id()[-20:], namespaces="git")
        self.assertRefused(lambda: um.verify(self.manifest, self.signature, other, "v0.1.0", False), "a valid signature by chaveiro-sign")

    def test_the_command_reports_a_refusal_on_stderr_and_exits_non_zero(self):
        status = um.main(["verify", "--manifest", str(self.manifest), "--signature", str(self.signature), "--signers", str(self.signers), "--tag", "v0.1.0", "--prerelease", "false"])
        self.assertEqual(status, 1)

    def test_a_signed_manifest_without_an_expiry_is_refused(self):
        # Signed correctly, but a manifest nothing ever expires would be the replay the
        # expiry exists to stop.
        manifest = json.loads(self.manifest.read_text())
        del manifest["expires"]
        self.manifest.write_text(um.render(manifest))
        self.sign_with(self.primary)
        self.assertRefused(self.verify, "(update-manifest.json expires): expected a UTC time until which the signature holds", "received: none")

    def test_an_expiry_that_is_not_after_the_publication_is_refused(self):
        manifest = json.loads(self.manifest.read_text())
        manifest["expires"] = PUBLISHED_AT
        self.manifest.write_text(um.render(manifest))
        self.sign_with(self.primary)
        self.assertRefused(self.verify, f"a time after published_at, {PUBLISHED_AT}")

    def test_an_expiry_in_another_form_than_the_utc_one_is_refused(self):
        for text in ("2026-05-01", "2026-05-01T12:00:00+00:00", "2026-13-01T12:00:00Z", 1780000000):
            with self.subTest(expires=text):
                manifest = json.loads(self.manifest.read_text())
                manifest["expires"] = text
                self.manifest.write_text(um.render(manifest))
                self.sign_with(self.primary)
                self.assertRefused(self.verify, "(update-manifest.json expires): expected a UTC time such as 2026-01-31T12:00:00Z", repr(text))

    def test_a_publication_time_far_in_the_future_is_refused_even_when_signed(self):
        # published_at is a floor under every client's clock once it is signed.
        manifest = json.loads(self.manifest.read_text())
        manifest["published_at"] = "2099-01-01T00:00:00Z"
        manifest["expires"] = "2099-04-01T00:00:00Z"
        self.manifest.write_text(um.render(manifest))
        self.sign_with(self.primary)
        self.assertRefused(self.verify, "(update-manifest.json published_at): expected a time no later than", "received: 2099-01-01T00:00:00Z")

    def test_a_publication_time_a_little_ahead_of_the_clock_is_allowed_for_skew(self):
        ahead = um.format_time(um.current_time(None) + um.PUBLISHED_AT_SKEW - datetime.timedelta(minutes=1))
        self.assertEqual(um.load_manifest(self.with_published_at(ahead))["published_at"], ahead)
        too_far = um.format_time(um.current_time(None) + um.PUBLISHED_AT_SKEW + datetime.timedelta(minutes=5))
        self.assertRefused(lambda: um.load_manifest(self.with_published_at(too_far)), "published_at", too_far)

    def with_published_at(self, published_at):
        manifest = json.loads(self.manifest.read_text())
        manifest["published_at"] = published_at
        manifest["expires"] = um.format_time(um.parse_time(published_at, "published_at") + datetime.timedelta(days=90))
        self.manifest.write_text(um.render(manifest))
        return self.manifest

    def test_a_signature_over_a_manifest_that_has_expired_still_verifies(self):
        # Whether the time has passed is for the clients and feed-freshness. Signing again
        # (resign-feed.sh) has to read a manifest that has already expired.
        manifest = json.loads(self.manifest.read_text())
        manifest["expires"] = "2026-02-01T00:00:00Z"  # a day after it was published
        self.manifest.write_text(um.render(manifest))
        self.sign_with(self.primary)
        self.assertEqual(self.verify(), "chaveiro-sign")


class ExpiryTests(ManifestTestCase):
    def setUp(self):
        super().setUp()
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz")
        self.manifest = self.scratch / "update-manifest.json"
        self.manifest.write_text(um.render(um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)))

    def test_the_draft_ci_assembles_has_no_expiry_and_still_loads(self):
        self.assertNotIn("expires", um.load_manifest(self.manifest))
        self.assertRefused(lambda: um.load_manifest(self.manifest, require_expiry=True), "(update-manifest.json expires)", "stamp it")

    def test_stamping_sets_the_default_window_from_now(self):
        status = um.main(["stamp", "--manifest", str(self.manifest), "--now", "2026-02-01T00:00:00Z"])
        self.assertEqual(status, 0)
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["expires"], "2026-05-02T00:00:00Z", "(expires): expected 90 days after 2026-02-01 | received: another time")
        # Written right after published_at, so the signed bytes read in a stable order.
        self.assertEqual(list(manifest)[:5], ["schema", "version", "channel", "published_at", "expires"])

    def test_stamping_refuses_a_publication_time_in_the_future_of_the_clock(self):
        # "Now" is a month before the draft says it was assembled.
        status = self.stamp_quietly("--days", "30", "--now", "2025-12-31T00:00:00Z")
        self.assertEqual(status[0], 1)
        self.assertIn("(update-manifest.json published_at): expected a time no later than 2025-12-31T01:00:00Z", status[1])
        self.assertNotIn("expires", json.loads(self.manifest.read_text()), "(manifest): expected it left unstamped")

    def stamp_quietly(self, *arguments):
        with contextlib.redirect_stderr(io.StringIO()) as printed:
            status = um.main(["stamp", "--manifest", str(self.manifest), *arguments])
        return status, printed.getvalue()

    def test_an_explicit_expiry_is_held_to_the_same_longest_window_as_days(self):
        now = "2026-02-01T00:00:00Z"
        longest = um.format_time(um.parse_time(now, "now") + datetime.timedelta(days=um.LONGEST_EXPIRY_DAYS))
        self.assertEqual(um.expiry_from(None, longest, now, PUBLISHED_AT), longest)
        later = um.format_time(um.parse_time(longest, "longest") + datetime.timedelta(seconds=1))
        self.assertRefused(lambda: um.expiry_from(None, later, now, PUBLISHED_AT), f"(--expires): expected a time at most {um.LONGEST_EXPIRY_DAYS} days after {now}", later)
        status, printed = self.stamp_quietly("--expires", "2099-12-31T00:00:00Z", "--now", now)
        self.assertEqual(status, 1)
        self.assertIn("(--expires)", printed)

    def test_stamping_again_replaces_the_expiry(self):
        um.main(["stamp", "--manifest", str(self.manifest), "--expires", "2026-03-01T00:00:00Z"])
        um.main(["stamp", "--manifest", str(self.manifest), "--days", "30", "--now", "2026-02-01T00:00:00Z"])
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["expires"], "2026-03-03T00:00:00Z")
        self.assertEqual(self.manifest.read_text().count('"expires"'), 1)

    def test_a_window_outside_one_to_a_year_is_refused(self):
        for days in (0, -1, 367):
            self.assertRefused(lambda: um.expiry_from(days, None, "2026-02-01T00:00:00Z", PUBLISHED_AT), "(--days): expected a whole number of days from 1 to 366", str(days))

    def test_days_and_a_time_together_or_neither_are_refused(self):
        self.assertRefused(lambda: um.expiry_from(30, EXPIRES, None, PUBLISHED_AT), "exactly one of --days N | --expires T")
        self.assertRefused(lambda: um.expiry_from(None, None, None, PUBLISHED_AT), "exactly one of --days N | --expires T")

    def test_an_expiry_before_the_publication_is_refused(self):
        self.assertRefused(lambda: um.expiry_from(None, "2026-01-01T00:00:00Z", None, PUBLISHED_AT), "a time after published_at")


class FeedDownloadTests(ManifestTestCase):
    """A feed file is read up to a bound; one byte more is refused."""

    def test_a_file_at_the_bound_is_read_and_one_byte_over_is_refused(self):
        path = self.scratch / "stable.json"
        path.write_bytes(b"x" * 10)
        self.assertEqual(um.fetch_feed_file(path.as_uri(), 10), b"x" * 10)
        path.write_bytes(b"x" * 11)
        self.assertRefused(lambda: um.fetch_feed_file(path.as_uri(), 10), "a feed file of at most 10 bytes", "more than 10 bytes")

    def test_a_missing_file_is_no_release_not_an_error(self):
        self.assertIsNone(um.fetch_feed_file((self.scratch / "nothing.json").as_uri(), 10))

    def test_the_bounds_match_what_the_client_reads(self):
        rust = (Path(__file__).resolve().parents[2] / "crates" / "chaveiro-update" / "src")
        self.assertIn(f"LONGEST_MANIFEST: usize = {um.FEED_MANIFEST_LIMIT // 1024} * 1024", (rust / "manifest.rs").read_text(encoding="utf-8"))
        self.assertIn(f"LONGEST_SIGNATURE: usize = {um.FEED_SIGNATURE_LIMIT}", (rust / "signers.rs").read_text(encoding="utf-8"))

    def test_an_oversized_signature_in_the_feed_is_refused_by_the_reader(self):
        feed = self.scratch / "updates"
        feed.mkdir()
        (feed / "stable.json").write_text("{}")
        (feed / "stable.json.sig").write_bytes(b"s" * (um.FEED_SIGNATURE_LIMIT + 1))
        signers = SANDBOX.write_signers([SANDBOX.make_key("chaveiro-sign")], name=f"signers-{self.id()[-40:]}")
        self.assertRefused(lambda: um.read_feed(feed.as_uri(), signers), f"a feed file of at most {um.FEED_SIGNATURE_LIMIT} bytes")


class MinimumInstalledTests(ManifestTestCase):
    """`minimum_installed`: the release says which install it cannot be applied over."""

    def setUp(self):
        super().setUp()
        self.write_asset("chaveiro-0.3.0-x86_64-unknown-linux-gnu.tar.gz")
        self.manifest = self.scratch / "update-manifest.json"
        self.manifest.write_text(um.render(um.generate(self.assets, "0.3.0", REPOSITORY, PUBLISHED_AT)))

    def stamp(self, *arguments):
        return um.main(["stamp", "--manifest", str(self.manifest), "--expires", EXPIRES, *arguments])

    def test_a_draft_has_none_unless_the_signer_sets_one(self):
        self.assertNotIn("minimum_installed", um.load_manifest(self.manifest))
        self.assertEqual(self.stamp(), 0)
        self.assertNotIn("minimum_installed", json.loads(self.manifest.read_text()))

    def test_stamping_writes_it_right_after_the_expiry(self):
        self.assertEqual(self.stamp("--minimum-installed", "0.2.0"), 0)
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["minimum_installed"], "0.2.0")
        self.assertEqual(list(manifest)[3:6], ["published_at", "expires", "minimum_installed"])
        self.assertEqual(um.load_manifest(self.manifest, require_expiry=True)["minimum_installed"], "0.2.0")

    def test_stamping_again_replaces_it_and_never_repeats_it(self):
        self.stamp("--minimum-installed", "0.1.0")
        self.stamp("--minimum-installed", "0.2.0")
        self.assertEqual(self.manifest.read_text().count('"minimum_installed"'), 1)
        self.assertEqual(json.loads(self.manifest.read_text())["minimum_installed"], "0.2.0")

    def test_a_prerelease_below_the_release_is_a_step_below_it(self):
        self.assertEqual(self.stamp("--minimum-installed", "0.3.0-beta.2"), 0)

    def test_one_that_is_not_below_the_release_or_not_a_version_is_refused(self):
        for minimum, expected in (
            ("0.3.0", "a version lower than 0.3.0"),
            ("0.4.0", "a version lower than 0.3.0"),
            ("later", "a semantic version"),
        ):
            with contextlib.redirect_stderr(io.StringIO()) as printed:
                status = self.stamp("--minimum-installed", minimum)
            self.assertNotEqual(status, 0, f"(--minimum-installed {minimum}): expected a refusal | received: stamped")
            for fragment in ("(--minimum-installed)", expected, minimum):
                self.assertIn(fragment, printed.getvalue())
            self.assertNotIn("minimum_installed", json.loads(self.manifest.read_text()), "(manifest): expected it left as it was")

    def test_a_manifest_that_carries_a_wrong_one_does_not_load(self):
        for value, expected in (
            ("0.3.0", "(update-manifest.json minimum_installed): expected a version lower than 0.3.0 | received: 0.3.0"),
            (7, "(update-manifest.json minimum_installed): expected a semantic version string | received: 7"),
            ("x", "(update-manifest.json minimum_installed): expected a semantic version"),
        ):
            manifest = json.loads(self.manifest.read_text())
            manifest["minimum_installed"] = value
            self.manifest.write_text(um.render(manifest))
            self.assertRefused(lambda: um.load_manifest(self.manifest), expected)

    def test_a_beta_head_is_superseded_by_the_stable_release_of_its_series_and_by_a_later_one_only(self):
        for beta, stable, superseded in (
            ("v0.3.0-beta.2", "v0.3.0", True),
            ("v0.3.0-beta.10", "v0.3.0", True),
            ("v0.2.0-beta.1", "v0.3.0", True),
            ("v0.4.0-beta.1", "v0.3.0", False),
            ("v0.3.1-beta.1", "v0.3.0", False),
            ("v0.10.0-beta.1", "v0.9.0", False),
        ):
            self.assertEqual(um.beta_is_superseded(beta, stable), superseded, f"(beta {beta} against stable {stable}): expected superseded = {superseded}")

    def test_the_command_prints_the_answer(self):
        for beta, stable, answer in (("v0.3.0-beta.2", "v0.3.0", "true"), ("v0.4.0-beta.1", "v0.3.0", "false")):
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(um.main(["beta-superseded", "--beta", beta, "--stable", stable]), 0)
            self.assertEqual(printed.getvalue(), answer + "\n")


class RefreshTests(ManifestTestCase):
    """Signing the same manifest again, with a later expiry."""

    def setUp(self):
        super().setUp()
        self.primary = SANDBOX.make_key("chaveiro-sign")
        self.stranger = SANDBOX.make_key("stranger")
        self.signers = SANDBOX.write_signers([self.primary], name=f"signers-{self.id()[-40:]}")
        self.write_asset("chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz")
        self.manifest = self.scratch / "update-manifest.json"
        generated = um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)
        self.manifest.write_text(um.render(um.with_expiry(generated, EXPIRES)))
        self.signature = SANDBOX.sign(self.primary, "chaveiro-update", self.manifest)

    def refresh(self, expires="2026-08-01T12:00:00Z", tag="v0.1.0", prerelease=False):
        return um.refresh(self.manifest, self.signature, self.signers, tag, prerelease, expires)

    def test_only_the_expiry_changes(self):
        refreshed = self.refresh()
        original = json.loads(self.manifest.read_text())
        self.assertEqual(refreshed["expires"], "2026-08-01T12:00:00Z")
        self.assertEqual({k: v for k, v in refreshed.items() if k != "expires"}, {k: v for k, v in original.items() if k != "expires"})
        self.assertEqual(list(refreshed), list(original), "(manifest key order): expected unchanged | received: reordered")

    def test_a_minimum_installed_survives_a_refresh_in_its_place(self):
        manifest = um.with_minimum_installed(json.loads(self.manifest.read_text()), "0.0.9")
        self.manifest.write_text(um.render(manifest))
        self.signature = SANDBOX.sign(self.primary, "chaveiro-update", self.manifest)
        refreshed = self.refresh()
        self.assertEqual(refreshed["minimum_installed"], "0.0.9")
        self.assertEqual(refreshed["expires"], "2026-08-01T12:00:00Z")
        self.assertEqual(list(refreshed), list(manifest))

    def test_a_refresh_that_does_not_extend_the_window_is_refused(self):
        for expires in (EXPIRES, "2026-04-01T12:00:00Z"):
            self.assertRefused(lambda: self.refresh(expires), f"a time after the current {EXPIRES}", expires)

    def test_a_manifest_whose_signature_does_not_verify_is_not_refreshed(self):
        self.signature = SANDBOX.sign(self.stranger, "chaveiro-update", self.manifest)
        self.assertRefused(self.refresh, "expected signer: chaveiro-sign", "unknown key")

    def test_a_manifest_edited_after_it_was_signed_is_not_refreshed(self):
        manifest = json.loads(self.manifest.read_text())
        manifest["targets"]["x86_64-unknown-linux-gnu"][0]["sha256"] = "0" * 64
        self.manifest.write_text(um.render(manifest))
        self.assertRefused(self.refresh, "changed after signing")

    def test_a_signed_manifest_published_in_the_future_is_not_refreshed(self):
        manifest = json.loads(self.manifest.read_text())
        manifest["published_at"] = "2099-01-01T00:00:00Z"
        manifest["expires"] = "2099-04-01T00:00:00Z"
        self.manifest.write_text(um.render(manifest))
        self.signature = SANDBOX.sign(self.primary, "chaveiro-update", self.manifest)
        self.assertRefused(lambda: self.refresh("2099-06-01T00:00:00Z"), "(update-manifest.json published_at): expected a time no later than", "received: 2099-01-01T00:00:00Z")

    def test_a_manifest_of_another_release_is_not_refreshed(self):
        self.assertRefused(lambda: self.refresh(tag="v0.1.1"), "0.1.1, the version of release v0.1.1")

    def test_the_refreshed_manifest_signs_and_verifies(self):
        refreshed = self.scratch / "new"
        refreshed.mkdir()
        output = refreshed / "update-manifest.json"
        status = um.main(["refresh", "--manifest", str(self.manifest), "--signature", str(self.signature), "--signers", str(self.signers), "--tag", "v0.1.0", "--prerelease", "false", "--days", "90", "--now", "2026-04-01T00:00:00Z", "--output", str(output)])
        self.assertEqual(status, 0)
        signature = SANDBOX.sign(self.primary, "chaveiro-update", output)
        self.assertEqual(um.verify(output, signature, self.signers, "v0.1.0", False), "chaveiro-sign")
        self.assertEqual(json.loads(output.read_text())["expires"], "2026-06-30T00:00:00Z")


class FeedFreshnessTests(ManifestTestCase):
    """What the scheduled workflow runs over the published feed."""

    NOW = "2026-04-01T00:00:00Z"

    def setUp(self):
        super().setUp()
        self.primary = SANDBOX.make_key("chaveiro-sign")
        self.signers = SANDBOX.write_signers([self.primary], name=f"signers-{self.id()[-40:]}")
        self.feed = self.scratch / "updates"
        self.feed.mkdir()

    def publish(self, channel="stable", version="0.1.0", expires=EXPIRES, sign=True):
        """Writes <channel>.json and its signature, as the feed has them."""
        directory = self.scratch / f"assets-{channel}"
        directory.mkdir(exist_ok=True)
        (directory / f"chaveiro-{version}-x86_64-unknown-linux-gnu.tar.gz").write_bytes(version.encode())
        manifest = um.generate(directory, version, REPOSITORY, PUBLISHED_AT)
        if expires is not None:
            manifest = um.with_expiry(manifest, expires)
        path = self.feed / f"{channel}.json"
        path.write_text(um.render(manifest))
        if sign:
            signature = SANDBOX.sign(self.primary, "chaveiro-update", path)
            self.assertEqual(signature, self.feed / f"{channel}.json.sig")

    def check(self, warn_days=21, now=NOW):
        entries = um.read_feed(self.feed.as_uri(), self.signers)
        return um.feed_freshness(entries, um.parse_time(now, "now"), warn_days)

    def test_a_manifest_with_more_than_the_warning_left_passes(self):
        self.publish(expires="2026-05-15T00:00:00Z")
        self.assertEqual(self.check(), ["updates/stable.json: v0.1.0 valid until 2026-05-15T00:00:00Z (44 days)"])

    def test_a_manifest_just_inside_the_warning_window_fails_and_names_the_command(self):
        # 2026-04-01 + 21 days is the first moment that is fine; one second less is not.
        self.publish(expires="2026-04-21T23:59:59Z")
        self.assertRefused(self.check, "(updates/stable.json): expected a manifest valid for at least 21 more days", "v0.1.0 expires at 2026-04-21T23:59:59Z, in 20 days", "resign-feed.sh")

    def test_a_manifest_with_exactly_the_warning_left_still_passes(self):
        self.publish(expires="2026-04-22T00:00:00Z")
        self.assertEqual(len(self.check()), 1)

    def test_an_expired_manifest_fails_and_says_so(self):
        self.publish(expires="2026-03-31T23:59:59Z")
        self.assertRefused(self.check, "(updates/stable.json): expected a manifest valid until after 2026-04-01T00:00:00Z", "v0.1.0 expired at 2026-03-31T23:59:59Z", "installs refuse it")

    def test_every_problem_channel_is_reported_not_only_the_first(self):
        self.publish(channel="stable", expires="2026-03-01T00:00:00Z")
        self.publish(channel="beta", version="0.2.0-beta.1", expires="2026-04-05T00:00:00Z")
        with self.assertRaises(um.ManifestError) as raised:
            self.check()
        message = str(raised.exception)
        self.assertIn("updates/stable.json", message)
        self.assertIn("updates/beta.json", message)

    def test_a_manifest_with_no_expiry_in_the_feed_fails(self):
        self.publish(expires=None)
        self.assertRefused(self.check, "(stable.json expires)", "received: none")

    def test_a_manifest_the_feed_serves_without_a_signature_fails(self):
        self.publish(sign=False)
        self.assertRefused(self.check, "a signature beside the manifest", "unsigned manifest")

    def test_a_manifest_of_the_other_channel_fails(self):
        self.publish(channel="stable", version="0.2.0-beta.1")
        self.assertRefused(self.check, "a manifest of the stable channel", "one of beta")

    def test_a_feed_with_nothing_published_yet_passes_and_says_so(self):
        self.assertEqual(self.check(), [])
        status = um.main(["feed-freshness", "--base", self.feed.as_uri(), "--signers", str(self.signers), "--now", self.NOW])
        self.assertEqual(status, 0)

    def test_the_command_exits_non_zero_for_an_expired_feed(self):
        self.publish(expires="2026-03-01T00:00:00Z")
        status = um.main(["feed-freshness", "--base", self.feed.as_uri(), "--signers", str(self.signers), "--now", self.NOW])
        self.assertEqual(status, 1)

    def test_the_feed_reader_names_the_release_each_channel_serves(self):
        self.publish(channel="stable", version="0.1.0")
        self.publish(channel="beta", version="0.2.0-beta.1")
        self.assertEqual([entry.tag for entry in um.read_feed(self.feed.as_uri(), self.signers)], ["v0.1.0", "v0.2.0-beta.1"])


class SignersFileTests(unittest.TestCase):
    def test_the_repository_trusts_exactly_the_primary_and_the_backup_key(self):
        self.assertEqual(
            um.signers(REAL_SIGNERS),
            [
                ("chaveiro-sign", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHoqEhg9rY+3xJaNLZC3A+yV2b+g1fWeCOpbmC3r322L"),
                ("chaveiro-backup", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBcNwiMZ3S/XveuhoDKBVUynLQyFHIK482YEAq1U32l2"),
            ],
        )

    def test_every_key_is_limited_to_the_update_namespace(self):
        lines = [l for l in REAL_SIGNERS.read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn(' namespaces="chaveiro-update" ', line, f"({REAL_SIGNERS.name}): expected namespaces=\"chaveiro-update\" | received: {line}")

    def test_the_keys_are_ones_ssh_keygen_reads(self):
        with tempfile.TemporaryDirectory(prefix="chv190-key-") as scratch:
            for principal, key in um.signers(REAL_SIGNERS):
                probe = Path(scratch) / f"{principal}.pub"
                probe.write_text(key + "\n")
                result = um.ssh_keygen(["-l", "-f", str(probe)])
                self.assertEqual(result.returncode, 0, f"({principal}): expected a readable ed25519 key | received: {result.stderr!r}")

    def test_public_key_finds_a_principal_and_names_the_known_ones_otherwise(self):
        self.assertTrue(um.public_key(REAL_SIGNERS, "chaveiro-sign").startswith("ssh-ed25519 AAAA"))
        with self.assertRaises(um.ManifestError) as raised:
            um.public_key(REAL_SIGNERS, "someone")
        self.assertIn("expected one of chaveiro-sign | chaveiro-backup", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
