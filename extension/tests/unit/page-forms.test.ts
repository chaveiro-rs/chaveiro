// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, beforeEach, expect, jest, test } from "bun:test";

import { PageForms } from "../../src/background/page-forms.js";
import { FakePort } from "./fake-port.ts";

const TAB = 7;
const PAGE = "https://example.com/login";
/** Longer than a page has for an answer. */
const TOO_LONG_MS = 60_000;

beforeEach(() => void jest.useFakeTimers());
afterEach(() => void jest.useRealTimers());

/** The port a script in the page opens. */
class PagePort extends FakePort {
  readonly sender = { tab: { id: TAB }, frameId: 0, url: PAGE };
}

/** Attaches to a page whose script opens `port`, or none. */
function attaching(port?: PagePort) {
  const forms = new PageForms(async () => {
    if (port) forms.connected(port as any);
  });
  return forms.attach(TAB);
}

const code = (asked: Promise<unknown>) =>
  asked.then(
    () => "no failure",
    (error) => error.code,
  );

test("fills over the port of the page, whose address is the browser's word", async () => {
  const port = new PagePort();
  const attached = attaching(port);
  expect(await port.sentUpTo(1)).toEqual({ ask: "fields" });
  port.says({ fields: { username: true, password: true } });
  const form = await attached;
  expect(form.url).toBe(PAGE);
  const filled = form.fill({ username: "ana", password: "secret" });
  expect(await port.sentUpTo(2)).toEqual({ ask: "fill", username: "ana", password: "secret" });
  port.says({ fields: { username: true, password: true } });
  expect(await filled).toEqual({ username: true, password: true });
});

test("a page has only so long to connect, to look and to fill", async () => {
  const unconnected = code(attaching());
  jest.advanceTimersByTime(TOO_LONG_MS);
  expect(await unconnected).toBe("page-silent");

  const mute = new PagePort();
  const unanswered = code(attaching(mute));
  await mute.sentUpTo(1);
  jest.advanceTimersByTime(TOO_LONG_MS);
  expect(await unanswered).toBe("page-silent");
  expect(mute.disconnected).toBe(true);

  const port = new PagePort();
  const attached = attaching(port);
  await port.sentUpTo(1);
  port.says({ fields: { username: true, password: true } });
  const unfilled = code((await attached).fill({ password: "secret" }));
  jest.advanceTimersByTime(TOO_LONG_MS);
  expect(await unfilled).toBe("page-silent");
});

test("a script that fails and a page that is left end the request", async () => {
  const failing = new PagePort();
  const failed = code(attaching(failing));
  await failing.sentUpTo(1);
  failing.says({ failed: true });
  expect(await failed).toBe("failed");

  const port = new PagePort();
  const left = code(attaching(port));
  await port.sentUpTo(1);
  port.ends();
  expect(await left).toBe("page-closed");
});

test("takes no port nobody waits for, nor one of a frame", async () => {
  const unexpected = new PagePort();
  new PageForms(async () => {}).connected(unexpected as any);
  expect(unexpected.disconnected).toBe(true);

  const framed = new PagePort();
  framed.sender.frameId = 3;
  const attached = code(attaching(framed));
  expect(framed.disconnected).toBe(true);
  jest.advanceTimersByTime(TOO_LONG_MS);
  expect(await attached).toBe("page-silent");
});
