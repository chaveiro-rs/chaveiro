// SPDX-License-Identifier: GPL-3.0-or-later

import { Failure } from "./failure.js";

/** The name of the port the script in the page opens. */
export const PAGE_PORT = "page";
/** How long the script in the page has to say what it found. */
const ANSWER_LIMIT_MS = 5_000;

/**
 * Reaches the login form of a tab.
 *
 * The script put into the page opens a port, and the port ends with the document. So values
 * sent over it can reach no other document, whatever the tab shows by then.
 */
export class PageForms {
  /** @type {Map<number, (port: chrome.runtime.Port) => void>} */
  #expected = new Map();

  /** @param {(tabId: number) => Promise<unknown>} inject Runs the script in the tab's top document. */
  constructor(inject) {
    this.inject = inject;
  }

  /**
   * Takes a port that a script in a page opened.
   *
   * @param {chrome.runtime.Port} port
   */
  connected(port) {
    const tab = port.sender?.tab?.id;
    const take = tab === undefined || port.sender?.frameId !== 0 ? undefined : this.#expected.get(tab);
    if (take) take(port);
    else port.disconnect();
  }

  /**
   * The form of the document `tabId` shows now.
   *
   * @param {number} tabId
   * @returns {Promise<import("./types").PageForm>}
   */
  async attach(tabId) {
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer;
    try {
      const connected = new Promise((resolve, reject) => {
        this.#expected.set(tabId, resolve);
        timer = setTimeout(() => reject(new Failure("page-closed")), ANSWER_LIMIT_MS);
      });
      const injected = this.inject(tabId).catch((error) => {
        // A page of the browser or its store, or a tab that is gone.
        throw new Failure("page-refused", String(error));
      });
      const [port] = await Promise.all([connected, injected]);
      return await formOver(port);
    } finally {
      clearTimeout(timer);
      this.#expected.delete(tabId);
    }
  }
}

/**
 * @param {chrome.runtime.Port} port
 * @returns {Promise<import("./types").PageForm>}
 */
async function formOver(port) {
  /** @type {((message: any) => void) | undefined} */
  let answered;
  port.onMessage.addListener((message) => answered?.(message));
  const gone = /** @type {Promise<void>} */ (
    new Promise((resolve) => port.onDisconnect.addListener(() => resolve()))
  );
  /** @returns {Promise<any>} */
  const next = () =>
    Promise.race([
      new Promise((resolve) => (answered = resolve)),
      gone.then(() => Promise.reject(new Failure("page-closed"))),
    ]);
  const found = next();
  port.postMessage({ ask: "fields" });
  const { fields } = await found;
  return {
    // The browser's word for it, not the page's.
    url: port.sender?.url ?? "",
    fields,
    gone,
    async fill(values) {
      const done = next();
      port.postMessage({ ask: "fill", ...values });
      return (await done).fields;
    },
    close: () => port.disconnect(),
  };
}
