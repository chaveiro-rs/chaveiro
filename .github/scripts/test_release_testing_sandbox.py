"""Tests of release_testing.sandbox.start_sandbox_or_skip: skip where the sandbox agent can't be
used, fail instead under CHAVEIRO_REQUIRE_SANDBOX_AGENT=1. No agent is started here."""

import os
import subprocess
import unittest
from unittest import mock

from release_testing.sandbox import REQUIRE_AGENT_VARIABLE, start_sandbox_or_skip


class FakeSandbox:
    """Stands in for Sandbox; `deaf` makes its agent unreachable, as on Windows with Git Bash."""

    def __init__(self, deaf: bool = False):
        self.deaf = deaf
        self.closed = False

    def check_agent_answers(self):
        if self.deaf:
            raise RuntimeError("(ssh-add -l): expected exit 0 or 1 | received: exit 2")

    def close(self):
        self.closed = True


def agent_that_cannot_start():
    raise subprocess.CalledProcessError(1, ["ssh-agent", "-a", "agent.sock", "-s"], "", "unknown option -- a")


class StartSandboxOrSkipTests(unittest.TestCase):
    def test_an_agent_that_ssh_add_cannot_reach_skips_and_is_stopped(self):
        deaf = FakeSandbox(deaf=True)
        with mock.patch.dict(os.environ, {REQUIRE_AGENT_VARIABLE: ""}):
            with self.assertRaises(unittest.SkipTest) as raised:
                start_sandbox_or_skip(lambda: deaf)
        self.assertIn("(sandbox ssh-agent): expected an agent that ssh-add reaches", str(raised.exception))
        self.assertTrue(deaf.closed, "(sandbox): expected the unreachable agent stopped | received: left running")

    def test_an_agent_that_cannot_start_skips(self):
        with mock.patch.dict(os.environ, {REQUIRE_AGENT_VARIABLE: ""}):
            with self.assertRaises(unittest.SkipTest):
                start_sandbox_or_skip(agent_that_cannot_start)

    def test_an_unusable_agent_fails_when_one_is_required(self):
        with mock.patch.dict(os.environ, {REQUIRE_AGENT_VARIABLE: "1"}):
            with self.assertRaises(RuntimeError):
                start_sandbox_or_skip(lambda: FakeSandbox(deaf=True))
            with self.assertRaises(subprocess.CalledProcessError):
                start_sandbox_or_skip(agent_that_cannot_start)

    def test_an_agent_that_answers_is_returned_running(self):
        answering = FakeSandbox()
        self.assertIs(start_sandbox_or_skip(lambda: answering), answering)
        self.assertFalse(answering.closed)


if __name__ == "__main__":
    unittest.main()
