// SPDX-License-Identifier: GPL-3.0-or-later

import { join } from "node:path";

import { chromium } from "playwright-core";

import { type Browser, browserProgram, EXTENSION, type Page, type Tab } from "./browser.ts";
import { ControlSocket, until } from "./socket.ts";

const EXTENSION_ID = "ndgonamohpllijkddnkhhamlfaeidbdm";
const POPUP = `chrome-extension://${EXTENSION_ID}/popup/popup.html`;

/** Starts Chromium and speaks the DevTools protocol with it. */
export async function startChromium(home: string, env: Record<string, string>): Promise<Browser> {
  // Where `browser setup` looks for Chromium's data, and Chromium for its hosts.
  const data = join(home, ".config", "chromium");
  const process = Bun.spawn(
    [
      browserProgram("CHAVEIRO_TEST_CHROMIUM", chromium.executablePath()),
      "--headless=new",
      // Ubuntu lets only packaged browsers make the namespaces the sandbox needs.
      "--no-sandbox",
      "--no-first-run",
      "--lang=en",
      `--user-data-dir=${data}`,
      `--load-extension=${EXTENSION}`,
      `--disable-extensions-except=${EXTENSION}`,
      "--enable-unsafe-extension-debugging",
      "--remote-debugging-port=0",
      "about:blank",
    ],
    { env, stdout: "ignore", stderr: "ignore" },
  );
  const socket = await ControlSocket.open(async () => {
    const said = await Bun.file(join(data, "DevToolsActivePort")).text();
    const [port, path] = said.trim().split("\n");
    return `ws://127.0.0.1:${port}${path}`;
  });

  const targets = async (type: string): Promise<{ targetId: string; url: string }[]> =>
    (await socket.call("Target.getTargets", { filter: [{ type }] })).targetInfos;

  const attached = async (targetId: string) => {
    const { sessionId } = await socket.call("Target.attachToTarget", { targetId, flatten: true });
    return {
      call: (method: string, params?: object) => socket.call(method, params, sessionId),
      async run(body: string) {
        const { result, exceptionDetails } = await socket.call(
          "Runtime.evaluate",
          { expression: `(async () => {${body}})()`, awaitPromise: true, returnByValue: true },
          sessionId,
        );
        if (exceptionDetails) throw new Error(`(page): ${JSON.stringify(exceptionDetails)}`);
        return result.value;
      },
    };
  };

  const popup: Page = {
    async run(body) {
      const open = (await targets("page")).find((target) => target.url === POPUP);
      if (!open) throw new Error("(popup): expected it open | received: no popup");
      return (await attached(open.targetId)).run(body);
    },
  };

  return {
    async open(url): Promise<Tab> {
      const before = new Set((await targets("tab")).map((tab) => tab.targetId));
      const { targetId } = await socket.call("Target.createTarget", { url: "about:blank" });
      const tab = await until("the new tab", async () =>
        (await targets("tab")).find((one) => !before.has(one.targetId)),
      );
      const page = await attached(targetId);
      const go = async (address: string) => {
        await page.call("Page.navigate", { url: address });
        await until(`${address} loaded`, () =>
          page.run(`return location.href === ${JSON.stringify(address)}
            && document.readyState === "complete"`),
        );
      };
      await go(url);
      return {
        run: page.run,
        go,
        popup,
        closePopup: () => popup.run("setTimeout(() => window.close())"),
        async openPopup() {
          await page.call("Page.bringToFront");
          const pressed = { id: EXTENSION_ID, targetId: tab.targetId };
          await socket.call("Extensions.triggerAction", pressed);
        },
      };
    },
    async close() {
      socket.close();
      process.kill();
      await process.exited;
    },
  };
}
