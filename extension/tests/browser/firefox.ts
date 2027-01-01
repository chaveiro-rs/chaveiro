// SPDX-License-Identifier: GPL-3.0-or-later

import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { type Browser, browserProgram, EXTENSION, type Page, type Tab } from "./browser.ts";
import { ControlSocket } from "./socket.ts";

const EXTENSION_ID = "chaveiro@chaveiro-rs.github.io";
const SAID = "chaveiro-test:said";

/**
 * Starts Firefox and speaks WebDriver BiDi with it. BiDi does not reach the toolbar or an
 * extension's popup, so those go through the code of the browser's own window.
 *
 * It has to be Mozilla's build. Playwright's never keeps a page that was left, so it does not
 * show what happens to the port of one.
 */
export async function startFirefox(home: string, env: Record<string, string>): Promise<Browser> {
  const profile = join(home, "firefox-profile");
  mkdirSync(profile, { recursive: true });
  const log = join(home, "firefox.log");
  const process = Bun.spawn(
    [
      browserProgram("CHAVEIRO_TEST_FIREFOX", "/usr/bin/firefox"),
      "--headless",
      "--no-remote",
      "--profile",
      profile,
      "--remote-debugging-port=0",
      "about:blank",
    ],
    {
      env: { ...env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
      stdout: "ignore",
      stderr: Bun.file(log),
    },
  );
  const socket = await ControlSocket.open(async () => {
    const logged = readFileSync(log, "utf8");
    const listening = /WebDriver BiDi listening on (\S+)/.exec(logged);
    if (!listening) throw new Error(`no address in Firefox's log yet: ${logged.slice(-2000)}`);
    return `${listening[1]}/session`;
  });
  await socket.call("session.new", { capabilities: {} });
  await socket.call("webExtension.install", { extensionData: { type: "path", path: EXTENSION } });

  const evaluate = async (context: string, expression: string) => {
    const answer = await socket.call("script.evaluate", {
      expression: `(async () => JSON.stringify(await (${expression})()))()`,
      target: { context },
      awaitPromise: true,
    });
    if (answer.type !== "success") {
      throw new Error(`(page): ${JSON.stringify(answer.exceptionDetails.text)}`);
    }
    return answer.result.value === undefined ? undefined : JSON.parse(answer.result.value);
  };
  const { contexts } = await socket.call("browsingContext.getTree", { "moz:scope": "chrome" });
  const inWindow = (body: string) => evaluate(contexts[0].context, `async () => {${body}}`);

  const popup: Page = {
    async run(body) {
      const script = `(async () => {
        const { document } = content;
        const said = await (async () => {${body}})().then(
          (value) => ({ value }), (error) => ({ error: String(error) }));
        sendAsyncMessage("${SAID}", said);
      })()`;
      const said = await inWindow(`
        const popup = window.document.querySelector(".webextension-popup-browser");
        if (!popup) return { error: "(popup): expected it open | received: no popup" };
        const { messageManager } = popup;
        return new Promise((resolve) => {
          const heard = ({ data }) => {
            window.clearInterval(watch);
            messageManager.removeMessageListener("${SAID}", heard);
            resolve(data);
          };
          const watch = window.setInterval(() => {
            if (!popup.isConnected) heard({ data: { error: "(popup): no popup any more" } });
          }, 50);
          messageManager.addMessageListener("${SAID}", heard);
          const script = "data:," + encodeURIComponent(${JSON.stringify(script)});
          messageManager.loadFrameScript(script, false);
        });`);
      if (said.error) throw new Error(said.error);
      return said.value;
    },
  };

  const closePopup = () =>
    inWindow(`
      const open = document.querySelector(".webextension-popup-browser")?.closest("panel");
      if (!open) return;
      const closed = new Promise((resolve) =>
        open.addEventListener("popuphidden", resolve, { once: true }));
      open.hidePopup();
      await closed;`);

  return {
    async open(url): Promise<Tab> {
      // In the background: without a screen, BiDi waits forever for a tab to come to the front.
      const created = { type: "tab", background: true };
      const { context } = await socket.call("browsingContext.create", created);
      const index = await inWindow("return gBrowser.tabs.length - 1");
      const go = async (address: string) => {
        await socket.call("browsingContext.navigate", { context, url: address, wait: "complete" });
      };
      await go(url);
      return {
        run: (body) => evaluate(context, `async () => {${body}}`),
        go,
        popup,
        closePopup,
        async openPopup() {
          // One left open by an earlier test keeps another from opening.
          await closePopup();
          await inWindow(`
            gBrowser.selectedTab = gBrowser.tabs[${index}];
            const { ExtensionParent } = ChromeUtils.importESModule(
              "resource://gre/modules/ExtensionParent.sys.mjs");
            const { extension } = WebExtensionPolicy.getByID("${EXTENSION_ID}");
            const action = ExtensionParent.apiManager.global.browserActionFor(extension);
            await action.openPopup(window, false);`);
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
