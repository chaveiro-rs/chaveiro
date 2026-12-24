// SPDX-License-Identifier: GPL-3.0-or-later

import { Failure } from "./failure.js";

/** The name of the port the script in the page opens. */
export const PAGE_PORT = "page";
/** How long the script in the page has for each answer. A page can keep it from running. */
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
    /** @type {PromiseWithResolvers<chrome.runtime.Port>} */
    const { promise: connected, resolve: take } = Promise.withResolvers();
    this.#expected.set(tabId, take);
    try {
      const injected = this.inject(tabId).catch((error) => {
        // A page of the browser or its store, or a tab that is gone.
        throw new Failure("page-refused", String(error));
      });
      const [port] = await inTime(Promise.all([connected, injected]));
      return await formOver(port);
    } finally {
      // A request that was cancelled may end after the next one began.
      if (this.#expected.get(tabId) === take) this.#expected.delete(tabId);
    }
  }
}

/**
 * @template Result
 * @param {Promise<Result>} answer
 * @returns {Promise<Result>}
 */
async function inTime(answer) {
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Failure("page-silent")), ANSWER_LIMIT_MS);
  });
  try {
    return await Promise.race([answer, /** @type {Promise<never>} */ (late)]);
  } finally {
    clearTimeout(timer);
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
    inTime(
      Promise.race([
        new Promise((resolve) => (answered = resolve)),
        gone.then(() => Promise.reject(new Failure("page-closed"))),
      ]),
    ).then((answer) => {
      if (answer.fields) return answer;
      throw new Failure("failed", "(page): expected the fields | received: a failure");
    });
  const found = next();
  port.postMessage({ ask: "fields" });
  const { fields } = await found.catch((error) => {
    port.disconnect();
    throw error;
  });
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
