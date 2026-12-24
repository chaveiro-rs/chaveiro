// SPDX-License-Identifier: GPL-3.0-or-later

import { expect, test } from "bun:test";

import type { Tab } from "./browser.ts";
import { startChromium } from "./chromium.ts";
import { startFirefox } from "./firefox.ts";
import { servePages } from "./pages.ts";
import { pick, press, shows, values } from "./popup.ts";
import { Sandbox } from "./sandbox.ts";
import { until } from "./socket.ts";

test("with two browsers on one page, only the one that asked is filled", async () => {
  await using cleanup = new AsyncDisposableStack();
  const pages = servePages();
  cleanup.defer(pages.stop);
  const login = { name: "Shared", username: "ana", password: "secret", uri: pages.site };
  const sandbox = await Sandbox.start([login]);
  cleanup.defer(() => sandbox.end());
  const tabs: Tab[] = [];
  for (const start of [startChromium, startFirefox]) {
    const browser = await start(sandbox.home, sandbox.env);
    cleanup.defer(() => browser.close());
    const tab = await browser.open(`${pages.site}/plain`);
    await tab.openPopup();
    await shows(tab, "unpaired");
    // They have to differ, or the second pairing is refused.
    await tab.popup.run(`document.querySelector("#profile").value = "Browser ${tabs.length}"`);
    await press(tab, "Pair");
    await shows(tab, "logins");
    tabs.push(tab);
  }
  const [asking, other] = tabs as [Tab, Tab];

  sandbox.answer("hold");
  const before = sandbox.asked().length;
  await pick(asking, "Shared");
  await until("the dialog", () => sandbox.asked().length > before);
  sandbox.answer("approve");
  await until("the form filled", async () => (await values(asking)).password !== "");
  expect(await values(asking)).toEqual({ user: "ana", password: "secret" });
  expect(await values(other)).toEqual({ user: "", password: "" });
}, 90_000);
