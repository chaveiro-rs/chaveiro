// SPDX-License-Identifier: GPL-3.0-or-later

import { expect, test } from "bun:test";

import { Controller } from "../../src/background/controller.js";
import { Failure } from "../../src/background/failure.js";
import type { FormFields, Login, View } from "../../src/background/types";

const TAB = { id: 7, url: "https://example.com/login" };
const LOGIN: Login = { id: "a", name: "A", username: "ana" };

/** A host whose answers the test sets: a value, or a failure's code. */
class FakeHost {
  isOver = false;
  asked: string[] = [];
  failWith: Record<string, string> = {};
  /** Holds the answers of `fill`, `pair` and `unlock` until it settles. */
  held: Promise<void> = Promise.resolve();
  #ended = Promise.withResolvers<never>();

  constructor() {
    this.#ended.promise.catch(() => {});
  }

  async #answer(kind: string, wait = true) {
    this.asked.push(kind);
    if (wait) await Promise.race([this.held, this.#ended.promise]);
    const code = this.failWith[kind];
    if (code) throw new Failure(code);
  }

  async logins(page: string) {
    await this.#answer(`logins ${page}`, false);
    if (this.failWith.logins) throw new Failure(this.failWith.logins);
    return [LOGIN];
  }

  async fill(page: string, item: string) {
    await this.#answer("fill");
    return { item: `${item} on ${page}`, username: "ana", password: "secret" };
  }

  pair = () => this.#answer("pair");
  unlock = () => this.#answer("unlock");

  close(code = "cancelled") {
    this.isOver = true;
    this.#ended.reject(new Failure(code));
  }
}

class FakeForm {
  typed: object[] = [];
  closed = false;
  leave: () => void;
  gone: Promise<void>;

  constructor(
    readonly fields: FormFields = { username: true, password: true },
    readonly url = TAB.url,
  ) {
    const { promise, resolve } = Promise.withResolvers<void>();
    this.gone = promise;
    this.leave = resolve;
  }

  async fill(values: { username?: string; password?: string }) {
    this.typed.push(values);
    return {
      username: this.fields.username && values.username !== undefined,
      password: this.fields.password && values.password !== undefined,
    };
  }

  close() {
    this.closed = true;
  }
}

function setUp({ form = new FakeForm(), popupReopens = true } = {}) {
  const host = new FakeHost();
  const views: View[] = [];
  const marks: (string | undefined)[] = [];
  const kept = new Map<number, string>();
  let reopened = 0;
  const controller = new Controller({
    connect: () => {
      host.isOver = false;
      return host as any;
    },
    attach: async () => form,
    browserName: () => "Firefox",
    openPopup: async () => {
      if (!popupReopens) throw new Error("needs a click");
      reopened += 1;
    },
    mark: (_, mark) => marks.push(mark),
    notices: {
      keep: async (tab, code) => void kept.set(tab, code),
      take: async (tab) => {
        const code = kept.get(tab);
        kept.delete(tab);
        return code;
      },
    },
  });
  const openPopup = () => controller.popupOpened((view) => views.push(view));
  const open = () => controller.handle({ command: "open", tab: TAB });
  return { controller, form, host, kept, marks, open, openPopup, reopened: () => reopened, views };
}

test("lists the logins and fills the one that is picked", async () => {
  const { controller, form, host, open, openPopup, views } = setUp();
  openPopup();
  await open();
  const site = "example.com";
  expect(views.at(-1)).toEqual({ show: "logins", site, logins: [LOGIN], notice: undefined });
  await controller.handle({ command: "pick", item: "a" });
  expect(form.typed).toEqual([{ username: "ana", password: "secret" }]);
  expect(form.closed).toBe(true);
  expect(views.slice(-2)).toEqual([
    { show: "waiting", for: "fill" },
    { show: "filled", fields: { username: true, password: true } },
  ]);
  expect(host.asked).toEqual([`logins ${TAB.url}`, "fill"]);
});

test("asks no host about a page that is not of the web", async () => {
  const { controller, host, openPopup, views } = setUp();
  openPopup();
  for (const url of ["", "about:config", "file:///etc/passwd", "chrome://settings"]) {
    await controller.handle({ command: "open", tab: { id: 1, url } });
    expect(views.at(-1)).toEqual({ show: "problem", code: "not-a-web-page" });
  }
  expect(host.asked).toEqual([]);
});

test("a page that asks for the user name alone gets no password from the agent", async () => {
  const form = new FakeForm({ username: true, password: false }, "https://example.com/step");
  const { controller, host, open, openPopup } = setUp({ form });
  openPopup();
  await open();
  await controller.handle({ command: "pick", item: "a" });
  expect(form.typed).toEqual([{ username: "ana" }]);
  // Checked again for the address the form is at.
  expect(host.asked).toEqual([`logins ${TAB.url}`, "logins https://example.com/step"]);
});

test("asks for nothing when the tab shows another site by then", async () => {
  const form = new FakeForm(undefined, "https://example.net/login");
  const { controller, host, open, openPopup, views } = setUp({ form });
  openPopup();
  await open();
  await controller.handle({ command: "pick", item: "a" });
  expect(views.at(-1)).toMatchObject({ show: "logins", notice: "page-changed" });
  expect(host.asked).not.toContain("fill");
  expect(form.typed).toEqual([]);
});

test("ends the request when the page is left, and says so in the next popup", async () => {
  const { controller, form, host, kept, marks, open, openPopup, views } = setUp();
  const closePopup = openPopup();
  await open();
  host.held = new Promise(() => {});
  const picked = controller.handle({ command: "pick", item: "a" });
  closePopup();
  form.leave();
  await picked;
  expect(host.isOver).toBe(true);
  expect(form.typed).toEqual([]);
  expect(marks.at(-1)).toBe("failed");
  openPopup();
  await open();
  expect(marks.at(-1)).toBeUndefined();
  expect(views.at(-1)).toMatchObject({ show: "logins", notice: "page-closed" });
  expect(kept.size).toBe(0);
});

test("fills after the popup closed, and then ends the port", async () => {
  const { controller, form, host, marks, open, openPopup } = setUp();
  const closePopup = openPopup();
  await open();
  const { promise, resolve } = Promise.withResolvers<void>();
  host.held = promise;
  const picked = controller.handle({ command: "pick", item: "a" });
  closePopup();
  expect(host.isOver).toBe(false);
  resolve();
  await picked;
  expect(form.typed).toHaveLength(1);
  expect(host.isOver).toBe(true);
  expect(marks).toEqual([undefined]);
});

test("a popup opened during a request shows it, and can cancel it", async () => {
  const { controller, form, host, open, openPopup, views } = setUp();
  openPopup();
  await open();
  host.held = new Promise(() => {});
  const picked = controller.handle({ command: "pick", item: "a" });
  openPopup();
  await open();
  expect(views.at(-1)).toEqual({ show: "waiting", for: "fill" });
  // A second one is not carried out beside it.
  await controller.handle({ command: "pick", item: "b" });
  expect(host.asked.filter((asked) => asked === "fill")).toHaveLength(1);
  await controller.handle({ command: "cancel" });
  await picked;
  expect(form.typed).toEqual([]);
  expect(views.at(-1)).toMatchObject({ show: "logins", notice: undefined });
});

test("unlocks and pairs step by step, bringing a closed popup back", async () => {
  const { controller, host, open, openPopup, reopened, views } = setUp();
  host.failWith = { logins: "vault-locked" };
  const closePopup = openPopup();
  await open();
  expect(views.at(-1)).toEqual({ show: "locked", notice: undefined });
  const unlocked = controller.handle({ command: "unlock" });
  closePopup();
  await unlocked;
  expect(reopened()).toBe(1);

  host.failWith = { logins: "browser-not-paired", pair: "browser-name-taken" };
  openPopup();
  await open();
  expect(views.at(-1)).toMatchObject({ show: "unpaired", profile: "Firefox" });
  await controller.handle({ command: "pair", profile: "Firefox" });
  expect(views.at(-1)).toMatchObject({ show: "unpaired", notice: "browser-name-taken" });
  host.failWith = {};
  await controller.handle({ command: "pair", profile: "Firefox 2" });
  expect(views.at(-1)).toMatchObject({ show: "logins" });
});

test("marks the button where the browser does not bring the popup back", async () => {
  const { controller, host, marks, open, openPopup } = setUp({ popupReopens: false });
  const closePopup = openPopup();
  await open();
  const unlocked = controller.handle({ command: "unlock" });
  closePopup();
  await unlocked;
  expect(marks.at(-1)).toBe("ready");
  expect(host.isOver).toBe(true);
});

test("a no of the user is not reported to them", async () => {
  const { controller, host, kept, marks, open, openPopup } = setUp();
  const closePopup = openPopup();
  await open();
  host.failWith = { fill: "not-approved" };
  const picked = controller.handle({ command: "pick", item: "a" });
  closePopup();
  await picked;
  expect(kept.size).toBe(0);
  expect(marks).toEqual([undefined]);
});
