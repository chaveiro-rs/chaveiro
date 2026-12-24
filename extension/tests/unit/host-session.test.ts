// SPDX-License-Identifier: GPL-3.0-or-later

import { expect, test } from "bun:test";

import { HostSession } from "../../src/background/host-session.js";
import { FakePort } from "./fake-port.ts";

const PROOF = { public_key: "key", signature: "signature" };
const PAGE = "https://example.com/";

function opened() {
  const port = new FakePort();
  const signed: string[] = [];
  const session = new HostSession(
    port,
    async (challenge) => {
      signed.push(challenge);
      return PROOF;
    },
    (closed) => closed.reason,
  );
  return { port, session, signed };
}

/** Answers the messages that come before the first request. */
async function greet(port: FakePort) {
  const hello = await port.sentUpTo(1);
  expect(hello).toEqual({ id: 1, request: "hello", oldest: 1, newest: 1 });
  port.says({ id: 1, response: "hello", protocol: 1, version: "0.1.0" });
  expect(await port.sentUpTo(2)).toEqual({ id: 2, request: "challenge" });
  port.says({ id: 2, response: "challenge", challenge: "bytes" });
}

/** The code `asked` fails with. */
const failure = (asked: Promise<unknown>) =>
  asked.then(
    (value) => `no failure but ${JSON.stringify(value)}`,
    (error) => error.code,
  );

test("greets and proves itself once for all requests of a port", async () => {
  const { port, session, signed } = opened();
  const first = session.logins(PAGE);
  await greet(port);
  expect(await port.sentUpTo(3)).toEqual({ id: 3, request: "logins", proof: PROOF, page: PAGE });
  port.says({ id: 3, response: "logins", logins: [{ id: "a", name: "A" }] });
  expect(await first).toEqual([{ id: "a", name: "A" }]);

  const second = session.fill(PAGE, "a");
  const sent = await port.sentUpTo(4);
  expect(sent).toEqual({ id: 4, request: "fill", proof: PROOF, page: PAGE, item: "a" });
  port.says({ id: 4, response: "credential", item: "a", password: "p" });
  expect(await second).toMatchObject({ password: "p" });
  expect(signed).toEqual(["bytes"]);
});

test("gives the host's code, or the agent's reason when there are words for it", async () => {
  for (const [error, code] of [
    [{ code: "vault-locked" }, "vault-locked"],
    [{ code: "not-allowed", reason: "browser-not-paired" }, "browser-not-paired"],
    [{ code: "not-allowed", reason: "something-new" }, "not-allowed"],
    [{ code: "not-approved", reason: "no-prompter" }, "no-prompter"],
    [{ code: "not-approved", reason: "user-denied" }, "not-approved"],
  ] as const) {
    const { port, session } = opened();
    const asked = failure(session.logins(PAGE));
    await greet(port);
    await port.sentUpTo(3);
    port.says({ id: 3, response: "error", message: "in English", ...error });
    expect(await asked).toBe(code);
  }
});

test("tells a missing host from one that fails and an agent that went away", async () => {
  for (const [reason, code] of [
    ["Specified native messaging host not found.", "host-missing"],
    ["No such native application io.github.chaveiro_rs.chaveiro", "host-missing"],
    ["Native host has exited.", "host-failed"],
  ] as const) {
    const { port, session } = opened();
    const asked = failure(session.logins(PAGE));
    await port.sentUpTo(1);
    port.ends(reason);
    expect(await asked).toBe(code);
    expect(session.isOver).toBe(true);
  }
  const { port, session } = opened();
  const asked = failure(session.logins(PAGE));
  await greet(port);
  await port.sentUpTo(3);
  port.ends("Native host has exited.");
  expect(await asked).toBe("agent-disconnected");
  expect(await failure(session.logins(PAGE))).toBe("agent-disconnected");
});

test("closing fails the request in progress and ends the port", async () => {
  const { port, session } = opened();
  const asked = failure(session.unlock());
  await greet(port);
  await port.sentUpTo(3);
  session.close();
  expect(await asked).toBe("cancelled");
  expect(port.disconnected).toBe(true);
});

test("refuses an answer of another kind", async () => {
  const { port, session } = opened();
  const asked = failure(session.logins(PAGE));
  await greet(port);
  await port.sentUpTo(3);
  port.says({ id: 3, response: "unlocked" });
  expect(await asked).toBe("failed");
});
