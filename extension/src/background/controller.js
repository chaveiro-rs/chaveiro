// SPDX-License-Identifier: GPL-3.0-or-later

import { Failure, codeOf } from "./failure.js";

/** @typedef {import("./types").View} View */
/** @typedef {import("./types").Tab} Tab */
/** @typedef {import("./host-session.js").HostSession} HostSession */

/**
 * What the controller needs of the browser.
 *
 * @typedef {object} Surroundings
 * @property {() => HostSession} connect Opens a port to the host.
 * @property {(tabId: number) => Promise<import("./types").PageForm>} attach
 * @property {() => string} browserName What to propose as the name of this profile.
 * @property {(tabId: number) => Promise<void>} openPopup Fails when the tab is not in front any
 *   more, and where the browser wants a click for it.
 * @property {(tabId: number, mark: "ready" | "failed" | undefined) => void} mark Marks the
 *   toolbar button for a popup that is closed; `undefined` takes the mark off.
 * @property {NoticeStore} notices
 */

/**
 * Keeps the code of what failed while no popup was open.
 *
 * @typedef {object} NoticeStore
 * @property {(tabId: number, code: string) => Promise<void>} keep
 * @property {(tabId: number) => Promise<string | undefined>} take Forgets it too.
 */

/** Failures that are shown as a view of their own, whatever was going on. */
const UNPAIRED = new Set(["browser-not-paired", "browser-pairings-changed"]);

/**
 * One request that may wait for the user.
 *
 * @typedef {object} Work
 * @property {import("./types").Waiting} kind
 * @property {Tab} tab The tab it is for, whatever tab the popup is on by then.
 * @property {(why: Failure) => void} stop
 * @property {Promise<never>} stopped Fails once the request is to go no further.
 * @property {boolean} isSent The page was sent the password, which nothing takes back.
 */

/** @param {string} address */
function originOf(address) {
  return URL.canParse(address) ? new URL(address).origin : undefined;
}

/**
 * Owns what the popup asked for. The browser closes the popup when the agent's dialog takes
 * the focus, so nothing that takes an answer may depend on it.
 *
 * One request is carried out at a time, over one port to the host. The port closes when
 * there is neither a request nor a popup.
 */
export class Controller {
  /** @type {((view: View) => void) | undefined} */
  #popup;
  /** The tab the popup is on. @type {Tab | undefined} */
  #tab;
  /** The address the listed logins belong to. */
  #page = "";
  /** @type {HostSession | undefined} */
  #open;
  /** @type {Work | undefined} */
  #work;
  /** Counts what the popup was asked to show, so that a late list does not cover it. */
  #turn = 0;

  /** @param {Surroundings} surroundings */
  constructor(surroundings) {
    this.surroundings = surroundings;
  }

  /**
   * @param {(view: View) => void} show
   * @returns {() => void} To call when the popup is gone.
   */
  popupOpened(show) {
    this.#popup = show;
    return () => {
      if (this.#popup !== show) return;
      this.#popup = undefined;
      this.#closeUnused();
    };
  }

  /** @param {import("./types").Command} command */
  async handle(command) {
    switch (command.command) {
      case "open":
        return this.#opened(command.tab);
      case "pick":
        return this.#carryOut("fill", (work) => this.#fill(work, command.item));
      case "pair":
        return this.#carryOut("pair", () => this.#session().pair(command.profile));
      case "unlock":
        return this.#carryOut("unlock", () => this.#session().unlock());
      case "cancel":
        this.#work?.stop(new Failure(this.#work.isSent ? "page-silent" : "cancelled"));
    }
  }

  /** @param {View} view */
  #show(view) {
    this.#turn += 1;
    this.#popup?.(view);
  }

  #session() {
    if (!this.#open || this.#open.isOver) this.#open = this.surroundings.connect();
    return this.#open;
  }

  #closeUnused() {
    if (this.#popup || this.#work) return;
    this.#open?.close();
    this.#open = undefined;
  }

  /** @param {Tab} tab */
  async #opened(tab) {
    this.#tab = tab;
    if (this.#work) return this.#show({ show: "waiting", for: this.#work.kind });
    this.surroundings.mark(tab.id, undefined);
    await this.#list(await this.surroundings.notices.take(tab.id));
  }

  /**
   * Shows the logins of the tab, or what stands in the way.
   *
   * @param {string} [notice] The code of what failed before.
   */
  async #list(notice) {
    const page = this.#tab?.url ?? "";
    if (page === "") return this.#show({ show: "problem", code: "no-access" });
    if (!/^https?:/i.test(page)) return this.#show({ show: "problem", code: "not-a-web-page" });
    this.#show({ show: "loading" });
    const turn = this.#turn;
    /** @type {View} */
    let view;
    try {
      const logins = await this.#session().logins(page);
      this.#page = page;
      view = { show: "logins", site: new URL(page).host, logins, notice };
    } catch (error) {
      view = this.#viewOf(codeOf(error), notice);
    }
    if (turn === this.#turn) this.#show(view);
    this.#closeUnused();
  }

  /**
   * @param {string} code
   * @param {string} [notice]
   * @returns {View}
   */
  #viewOf(code, notice) {
    if (code === "vault-locked") return { show: "locked", notice };
    if (UNPAIRED.has(code)) {
      return { show: "unpaired", profile: this.surroundings.browserName(), notice };
    }
    return { show: "problem", code };
  }

  /**
   * Carries out one request that may wait for the user, then says how it went: in the popup
   * if it is open on the same tab, and on the tab's toolbar button if not.
   *
   * @param {import("./types").Waiting} kind
   * @param {(work: Work) => Promise<import("./types").FormFields | void>} run
   */
  async #carryOut(kind, run) {
    const tab = this.#tab;
    if (this.#work || !tab) return;
    /** @type {PromiseWithResolvers<never>} */
    const { promise: stopped, reject: stop } = Promise.withResolvers();
    // Its failure is for whoever waits on it. There may be nobody yet.
    stopped.catch(() => {});
    /** @type {Work} */
    const work = { kind, tab, stop, stopped, isSent: false };
    this.#work = work;
    this.#show({ show: "waiting", for: kind });
    /** @type {string | undefined} */
    let failure;
    /** @type {import("./types").FormFields | void} */
    let filled = undefined;
    try {
      filled = await Promise.race([run(work), stopped]);
    } catch (error) {
      failure = codeOf(error);
      // Whatever it still does goes no further, and the agent takes its dialog away.
      work.stop(new Failure(failure));
      if (failure === "cancelled" || failure === "page-closed") this.#open?.close(failure);
    }
    this.#work = undefined;
    // The user said no, or closed it: nothing to tell them.
    const isNews = failure !== undefined && failure !== "cancelled" && failure !== "not-approved";
    if (failure && isNews) await this.surroundings.notices.keep(tab.id, failure);

    const popupIsHere = this.#popup !== undefined && this.#tab?.id === tab.id;
    if (isNews && !popupIsHere) this.surroundings.mark(tab.id, "failed");
    if (popupIsHere && filled) this.#show({ show: "filled", fields: filled });
    // The tab may show another page by now, or the popup be on another tab: it asks again.
    else if (this.#popup) this.#show({ show: "again" });
    else if (kind !== "fill" && failure === undefined) await this.#reopen(tab);
    this.#closeUnused();
  }

  /**
   * Brings the popup back for the next step after an unlock or a pairing.
   *
   * @param {Tab} tab
   */
  async #reopen(tab) {
    try {
      await this.surroundings.openPopup(tab.id);
    } catch {
      this.surroundings.mark(tab.id, "ready");
    }
  }

  /**
   * @param {Work} work
   * @param {string} item
   */
  async #fill(work, item) {
    const { tab, stop, stopped } = work;
    const form = await this.surroundings.attach(tab.id);
    try {
      // Throws when the request was stopped meanwhile.
      await Promise.race([stopped, Promise.resolve()]);
      if (originOf(form.url) !== originOf(this.#page)) throw new Failure("page-changed");
      if (!form.fields.password) return await this.#fillUserName(form, item, stopped);
      void form.gone.then(() => stop(new Failure("page-closed")));
      const answer = this.#session().fill(form.url, item);
      const { username, password } = await Promise.race([stopped, answer]);
      // Apart from the password: the page may take its time over each value, and the user can
      // cancel until the password is sent.
      const first = username === undefined ? undefined : form.fill({ username });
      const typed = await Promise.race([stopped, first]);
      work.isSent = true;
      const filled = await form.fill({ password });
      if (!filled.password) throw new Failure("no-form");
      return { username: typed?.username ?? false, password: true };
    } finally {
      form.close();
    }
  }

  /**
   * The first of two steps: a page that asks for the user name alone. The list has it, so
   * no password leaves the agent for it.
   *
   * @param {import("./types").PageForm} form
   * @param {string} item
   * @param {Promise<never>} stopped
   */
  async #fillUserName(form, item, stopped) {
    if (!form.fields.username) throw new Failure("no-form");
    const logins = await Promise.race([stopped, this.#session().logins(form.url)]);
    const username = logins.find((login) => login.id === item)?.username;
    if (!username) throw new Failure("no-user-name");
    const filled = await form.fill({ username });
    if (!filled.username) throw new Failure("no-form");
    return filled;
  }
}
