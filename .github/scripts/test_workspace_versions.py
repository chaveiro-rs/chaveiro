"""The workspace version is written once, so a bump to a pre-release resolves.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`.
"""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def pinned_internal_crates(cargo_toml_text: str) -> list[str]:
    """The workspace's own crates that a root Cargo.toml also gives a version requirement."""
    dependencies = tomllib.loads(cargo_toml_text)["workspace"].get("dependencies", {})
    return [
        f"{name} {entry['version']}"
        for name, entry in dependencies.items()
        if isinstance(entry, dict) and "path" in entry and "version" in entry
    ]


class WorkspaceVersionTests(unittest.TestCase):
    def test_a_pinned_internal_crate_is_found(self):
        text = (
            "[workspace.dependencies]\n"
            'inner = { path = "crates/inner", version = "0.1.0" }\n'
            'free = { path = "crates/free" }\n'
            'serde = { version = "1" }\n'
            'log = "0.4"\n'
        )
        self.assertEqual(pinned_internal_crates(text), ["inner 0.1.0"])

    def test_no_internal_crate_is_pinned(self):
        """`^0.1.0` refuses 0.1.0-rc.1: with a pin, cargo cannot resolve a release candidate."""
        pinned = pinned_internal_crates((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(
            pinned, [], f"(Cargo.toml): expected internal crates by path only | received: {pinned}"
        )


if __name__ == "__main__":
    unittest.main()
