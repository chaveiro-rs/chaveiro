"""Throwaway signing keys and an SSH agent that belongs to the test, never the user's.

Nothing here touches the maintainer's real keys or agent: keys are generated in a scratch
directory, and every subprocess gets SSH_AUTH_SOCK pointing at the agent started here.
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent
REPOSITORY_ROOT = SCRIPTS.parent.parent
REAL_SIGNERS = REPOSITORY_ROOT / "packaging" / "update-signers"


@dataclass(frozen=True)
class Key:
    name: str
    private: Path
    # "ssh-ed25519 AAAA...", as an allowed_signers line holds it.
    public: str


class Sandbox:
    """A scratch directory with a private ssh-agent. Call `close` when done."""

    def __init__(self) -> None:
        # A unix socket path is limited to about 100 bytes, so keep the root short.
        self.root = Path(tempfile.mkdtemp(prefix="chv190-", dir="/tmp" if os.path.isdir("/tmp") else None))
        self.socket = self.root / "agent.sock"
        started = subprocess.run(
            ["ssh-agent", "-a", str(self.socket), "-s"], capture_output=True, text=True, check=True
        )
        match = re.search(r"SSH_AGENT_PID=(\d+)", started.stdout)
        if not match:
            raise RuntimeError(f"(ssh-agent): expected SSH_AGENT_PID in its output | received: {started.stdout!r}")
        self.agent_pid = int(match.group(1))

    @property
    def env(self) -> dict[str, str]:
        """The environment for a script under test: the sandbox agent, never the real one."""
        env = dict(os.environ)
        env["SSH_AUTH_SOCK"] = str(self.socket)
        env.pop("SSH_AGENT_PID", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def close(self) -> None:
        subprocess.run(["kill", str(self.agent_pid)], check=False)
        shutil.rmtree(self.root, ignore_errors=True)

    def make_key(self, name: str) -> Key:
        """The throwaway key called `name`; asking again returns the same one."""
        private = self.root / f"key-{name}"
        if private.exists():
            return self.key_named(name)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(private)],
            check=True,
            env=self.env,
        )
        return self.key_named(name)

    def key_named(self, name: str) -> Key:
        private = self.root / f"key-{name}"
        public = " ".join(private.with_name(private.name + ".pub").read_text().split()[:2])
        return Key(name, private, public)

    def add_to_agent(self, key: Key) -> None:
        subprocess.run(["ssh-add", str(key.private)], check=True, capture_output=True, env=self.env)

    def write_signers(self, keys: list[Key], name: str = "signers", namespaces: str = "chaveiro-update") -> Path:
        path = self.root / name
        path.write_text(
            "".join(f'{key.name} namespaces="{namespaces}" {key.public}\n' for key in keys), encoding="utf-8"
        )
        return path

    def sign(self, key: Key, namespace: str, file: Path) -> Path:
        """`ssh-keygen -Y sign` with the key file, writing <file>.sig."""
        signature = file.with_name(file.name + ".sig")
        signature.unlink(missing_ok=True)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(key.private), "-n", namespace, str(file)],
            check=True,
            capture_output=True,
            env=self.env,
        )
        return signature

    def shim_gh(self, store: Path) -> Path:
        """A directory holding a `gh` that runs FakeGithubCli over `store`; put it on the PATH."""
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        shim = bin_dir / "gh"
        shim.write_text(
            f'#!/bin/sh\nexec python3 "{SCRIPTS / "release_testing" / "fake_gh.py"}" "$@"\n', encoding="utf-8"
        )
        shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
        return bin_dir
