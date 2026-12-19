"""Tests of write-install-receipt.sh: the file `chaveiro update` reads before it modifies an install.

The expected text is the one crates/chaveiro-update/src/receipt.rs parses in its own tests, so
the two sides cannot drift apart unnoticed.
"""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "write-install-receipt.sh"


def run(*arguments):
    return subprocess.run(
        ["bash", str(SCRIPT), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


class WriteInstallReceiptTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="chv191-receipt-")
        self.addCleanup(scratch.cleanup)
        self.file = Path(scratch.name) / "install-receipt.json"

    def test_it_writes_the_one_line_the_updater_reads(self):
        result = run(str(self.file), "tar.gz", "0.2.0", "x86_64-unknown-linux-gnu")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.file.read_text(),
            '{"schema":1,"kind":"tar.gz","version":"0.2.0","target":"x86_64-unknown-linux-gnu"}\n',
        )

    def test_every_package_kind_is_accepted_and_a_pre_release_version_too(self):
        for kind in ("tar.gz", "zip", "msi", "app.tar.gz"):
            result = run(str(self.file), kind, "0.3.0-rc.1+build.5", "aarch64-apple-darwin")
            self.assertEqual(result.returncode, 0, f"({kind}) {result.stderr}")
            self.assertEqual(
                json.loads(self.file.read_text()),
                {"schema": 1, "kind": kind, "version": "0.3.0-rc.1+build.5", "target": "aarch64-apple-darwin"},
            )

    def test_an_unknown_kind_is_refused_and_nothing_is_written(self):
        result = run(str(self.file), "deb", "0.2.0", "x86_64-unknown-linux-gnu")
        self.assertEqual(result.returncode, 1)
        self.assertIn("(receipt kind): expected tar.gz, zip, msi or app.tar.gz | received: deb", result.stderr)
        self.assertFalse(self.file.exists())

    def test_a_value_that_would_break_the_json_is_refused(self):
        for version, target, field in (
            ('0.2.0"', "x86_64-unknown-linux-gnu", "version"),
            ("0.2.0", 'x86"; rm', "target"),
            ("", "x86_64-unknown-linux-gnu", "version"),
        ):
            result = run(str(self.file), "tar.gz", version, target)
            self.assertEqual(result.returncode, 1, f"({field}) {version!r} {target!r}")
            self.assertIn(f"(receipt {field}): expected letters, digits and . _ + -", result.stderr)
            self.assertFalse(self.file.exists())

    def test_the_wrong_number_of_arguments_prints_the_usage(self):
        result = run(str(self.file), "tar.gz")
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
