// SPDX-License-Identifier: GPL-3.0-or-later

// What a user does with the popup, and sees of it and of the page.

import type { Tab } from "./browser.ts";
import { until } from "./socket.ts";

export const popupText = (tab: Tab) => tab.popup.run(`return document.body?.innerText ?? ""`);

/** Waits until the popup shows `view`, and gives its text. */
export async function shows(tab: Tab, view: string): Promise<string> {
  let last = "";
  try {
    // Both at once: the next popup may take its place in between.
    return await until(`the popup to show ${view}`, async () => {
      const [shown, text] = await tab.popup.run(
        `return [document.querySelector("main")?.dataset.show ?? "", document.body?.innerText]`,
      );
      last = shown;
      return shown === view && text;
    });
  } catch (error) {
    throw new Error(`(popup): expected ${view} | received: ${last} (${error})`);
  }
}

export const popupGone = (tab: Tab) =>
  until("the popup closed", () =>
    popupText(tab).then(() => false, (error) => String(error).includes("no popup")),
  );

export const press = (tab: Tab, label: string) =>
  tab.popup.run(`
    const button = [...document.querySelectorAll("button")]
      .find((one) => one.textContent.startsWith(${JSON.stringify(label)}));
    if (!button) throw new Error("no button " + ${JSON.stringify(label)});
    button.click();`);

/** Opens the popup on `tab` and picks the login called `name`. */
export async function pick(tab: Tab, name: string) {
  await tab.openPopup();
  await shows(tab, "logins");
  await press(tab, name);
}

export const values = (tab: Tab): Promise<Record<string, string>> =>
  tab.run(`return Object.fromEntries(
    [...document.querySelectorAll("input")].map((input) => [input.id, input.value]))`);
