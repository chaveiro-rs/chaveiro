// SPDX-License-Identifier: GPL-3.0-or-later

import { afterAll, beforeAll, expect, test } from "bun:test";

import type { Browser } from "./browser.ts";
import { servePages } from "./pages.ts";
import { pick, popupGone, popupText, press, shows, values } from "./popup.ts";
import { Sandbox } from "./sandbox.ts";
import { until } from "./socket.ts";

const LIMIT_MS = 60_000;
/** One login for each test that needs its dialog: an approval is good until the vault locks. */
const NAMES = ["Plain", "Held", "Left", "Denied", "Cancelled"];

/**
 * The extension in a real browser called `name`, with the real host and agent. The tests
 * go on from each other: the first one pairs the browser.
 */
export function testFilling(
  name: string,
  start: (home: string, env: Record<string, string>) => Promise<Browser>,
) {
  const pages = servePages();
  let sandbox: Sandbox;
  let browser: Browser;

  beforeAll(async () => {
    sandbox = await Sandbox.start([
      ...NAMES.map((login) => ({
        name: login,
        username: `${login.toLowerCase()}@example.com`,
        password: `secret of ${login}`,
        uri: pages.site,
      })),
      { name: "Nameless", password: "secret of Nameless", uri: pages.site },
    ]);
    browser = await start(sandbox.home, sandbox.env);
  }, 90_000);

  afterAll(async () => {
    await browser?.close();
    await sandbox?.end();
    pages.stop();
  }, LIMIT_MS);

  const questions = () => sandbox.asked().length;
  const open = (path: string, site = pages.site) => browser.open(site + path);

  test("unlocks, pairs and lists the logins of the page", async () => {
    await sandbox.chaveiro(["vault", "lock"]);
    const tab = await open("/plain");
    await tab.openPopup();
    expect(await shows(tab, "locked")).toContain("The vault is locked.");
    // The popup closes when the dialog takes the focus, and comes back for the next step.
    sandbox.answer("hold");
    const before = questions();
    await press(tab, "Unlock");
    await until("the dialog", () => questions() > before);
    await tab.closePopup();
    await popupGone(tab);
    sandbox.answer("approve");
    expect(await shows(tab, "unpaired")).toContain("Pair this browser");
    await tab.popup.run(`document.querySelector("#profile").value = "${name} (Tests)"`);
    await press(tab, "Pair");
    const text = await shows(tab, "logins");
    for (const login of [...NAMES, "Nameless", "plain@example.com", "No user name"]) {
      expect(text).toContain(login);
    }
    const asked = sandbox.asked().slice(-2).map((question) => question.action);
    expect(asked).toMatchObject([
      { type: "unlock" },
      { type: "pair-browser", profile: `${name} (Tests)` },
    ]);
  }, LIMIT_MS);

  test("fills a plain form, tells the page and does not send it", async () => {
    const tab = await open("/plain");
    await pick(tab, "Plain");
    await popupGone(tab);
    expect(await values(tab)).toEqual({ user: "plain@example.com", password: "secret of Plain" });
    expect(await tab.run("return told")).toEqual([
      "input user",
      "change user",
      "input password",
      "change password",
    ]);
    expect(sandbox.asked().at(-1)?.action).toMatchObject({
      type: "fill-in-browser",
      site: pages.site,
      profile: `${name} (Tests)`,
    });
  }, LIMIT_MS);

  test("fills a form of a framework, and one in a shadow tree", async () => {
    const tab = await open("/framework");
    await pick(tab, "Plain");
    await popupGone(tab);
    const filled = { user: "plain@example.com", password: "secret of Plain" };
    expect(await tab.run("return window.model")).toEqual(filled);

    await tab.go(`${pages.site}/fixed`);
    await pick(tab, "Plain");
    await popupGone(tab);
    expect(await values(tab)).toEqual(filled);

    await tab.go(`${pages.site}/shadow`);
    await pick(tab, "Plain");
    await popupGone(tab);
    const inside = await tab.run(`return Object.fromEntries([...document.querySelector("#host")
      .shadowRoot.querySelectorAll("input")].map((input) => [input.id, input.value]))`);
    expect(inside).toEqual(filled);
  }, LIMIT_MS);

  test("fills the user name, then the password, of a page with two steps", async () => {
    const tab = await open("/two-steps");
    const before = questions();
    await pick(tab, "Plain");
    expect(await shows(tab, "filled")).toContain("Go to the next step");
    expect(await values(tab)).toEqual({ search: "", other: "", user: "plain@example.com" });
    expect(questions()).toBe(before);

    await tab.go(`${pages.site}/second-step`);
    await pick(tab, "Plain");
    await popupGone(tab);
    expect(await values(tab)).toEqual({ password: "secret of Plain" });
  }, LIMIT_MS);

  test("leaves hidden fields and new passwords empty", async () => {
    const tab = await open("/decoys");
    await pick(tab, "Plain");
    await popupGone(tab);
    const filled = Object.entries(await values(tab)).filter(([, value]) => value !== "");
    expect(filled).toEqual([["user", "plain@example.com"], ["password", "secret of Plain"]]);

    await tab.go(`${pages.site}/sign-up`);
    await pick(tab, "Plain");
    await popupGone(tab);
    expect(await values(tab)).toMatchObject({ new: "", repeat: "", password: "secret of Plain" });

    await tab.go(`${pages.site}/unlabelled-sign-up`);
    await pick(tab, "Plain");
    await until("the reason", async () => (await popupText(tab)).includes("No login form"));
    expect(await values(tab)).toEqual({ user: "", new: "", repeat: "" });
  }, LIMIT_MS);

  test("does not fill a form in a frame of another site, and asks for no password", async () => {
    const tab = await open("/framed");
    const before = questions();
    await pick(tab, "Denied");
    await until("the reason", async () => (await popupText(tab)).includes("No login form"));
    expect(questions()).toBe(before);
  }, LIMIT_MS);

  test("fills nothing after a no", async () => {
    sandbox.answer("deny");
    const tab = await open("/plain");
    const before = questions();
    await pick(tab, "Denied");
    await until("the answer", () => questions() > before && !sandbox.dialogIsOpen());
    await shows(tab, "logins");
    sandbox.answer("approve");
    expect(await values(tab)).toEqual({ user: "", password: "" });
  }, LIMIT_MS);

  test("fills after the popup closed", async () => {
    sandbox.answer("hold");
    const tab = await open("/plain");
    const before = questions();
    await pick(tab, "Held");
    await until("the dialog", () => questions() > before);
    await tab.closePopup();
    await popupGone(tab);
    sandbox.answer("approve");
    await until("the form filled", async () => (await values(tab)).password === "secret of Held");
  }, LIMIT_MS);

  test("fills nothing when the page is left while the dialog is open", async () => {
    sandbox.answer("hold");
    const tab = await open("/plain");
    const before = questions();
    await pick(tab, "Left");
    await until("the dialog", () => questions() > before);
    await tab.go(`${pages.site}/elsewhere`);
    await until("the dialog taken back", () => !sandbox.dialogIsOpen());
    sandbox.answer("approve");
    await tab.openPopup();
    await shows(tab, "logins");
    expect(await values(tab)).toEqual({ user: "", password: "" });
    // The browser kept the page that was left, which is when its port could outlive it.
    await tab.run("setTimeout(() => history.back())");
    await until("the first page", () =>
      tab.run(`return location.pathname === "/plain" && "cameBack" in window`),
    );
    expect(await tab.run("return cameBack")).toBe(true);
    expect(await values(tab)).toEqual({ user: "", password: "" });
  }, LIMIT_MS);

  test("a page that keeps busy does not block the next request", async () => {
    const tab = await open("/busy");
    await pick(tab, "Plain");
    await until("the reason", async () => (await popupText(tab)).includes("did not answer"));
    const other = await open("/plain");
    await pick(other, "Plain");
    await until("the form filled", async () => (await values(other)).password !== "");
  }, LIMIT_MS);

  test("takes the dialog back on cancel", async () => {
    sandbox.answer("hold");
    const tab = await open("/plain");
    const before = questions();
    await pick(tab, "Cancelled");
    await until("the dialog", () => questions() > before);
    await press(tab, "Cancel");
    await until("the dialog taken back", () => !sandbox.dialogIsOpen());
    sandbox.answer("approve");
    await shows(tab, "logins");
    expect(await values(tab)).toEqual({ user: "", password: "" });
  }, LIMIT_MS);

  test("offers nothing on another site or a page of the browser", async () => {
    const tab = await open("/plain", pages.otherSite);
    await tab.openPopup();
    expect(await shows(tab, "logins")).toContain("No login in the vault has this address.");
    await tab.go("about:blank");
    await tab.openPopup();
    expect(await shows(tab, "problem")).toMatch(/web pages?/);
  }, LIMIT_MS);

  test("says that the agent does not run, and works again once it does", async () => {
    await sandbox.stopAgent();
    const tab = await open("/plain");
    await tab.openPopup();
    expect(await shows(tab, "problem")).toContain("The chaveiro agent is not running.");
    await sandbox.startAgent();
    await press(tab, "Try again");
    await shows(tab, "locked");
  }, LIMIT_MS);
}
