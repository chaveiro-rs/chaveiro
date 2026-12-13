"""Tests of update_manifest.py: the manifest, its checks and its signature verification.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. Signatures are
real ssh-keygen ones, made with throwaway keys in a scratch directory.
"""

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

import update_manifest as um
from release_testing.sandbox import REAL_SIGNERS, Sandbox

REPOSITORY = "chaveiro-rs/chaveiro"
PUBLISHED_AT = "2026-01-31T12:00:00Z"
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
        self.manifest.write_text(um.render(um.generate(self.assets, "0.1.0", REPOSITORY, PUBLISHED_AT)))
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
