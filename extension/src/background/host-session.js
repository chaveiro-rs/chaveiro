// SPDX-License-Identifier: GPL-3.0-or-later

import { Failure } from "./failure.js";

/** The name `chaveiro browser setup` registers the host under. */
export const HOST_NAME = "io.github.chaveiro_rs.chaveiro";
/** The oldest and newest protocol this extension speaks. */
export const OLDEST_PROTOCOL = 1;
export const NEWEST_PROTOCOL = 1;

/**
 * The longest message the host takes, in bytes: `MAX_INCOMING_LENGTH` in
 * crates/chaveiro-browser-host/src/frame.rs. It ends over a longer one, without saying
 * which request that was.
 */
export const LONGEST_MESSAGE = 32 * 1024;

/**
 * The agent's reasons the popup has its own words for. Any other refusal is worded by its
 * code.
 */
const KNOWN_REASONS = new Set([
  "browser-not-paired",
  "no-login",
  "no-master-password",
  "bad-browser-name",
  "browser-name-taken",
  "too-many-browsers",
  "browser-pairings-changed",
  // Why nobody approved, other than a no.
  "no-prompter",
  "recently-denied",
  "timeout",
  "too-many-attempts",
]);

/**
 * Why the port closed before the host said anything.
 *
 * @param {string} reason The browser's own text, which is not translated.
 */
function whyNotStarted(reason) {
  return /not found|no such native/i.test(reason) ? "host-missing" : "host-failed";
}

/**
 * One port to the host: one connection to the agent, with the proof that is good for it.
 * It is over when either side closes it.
 */
export class HostSession {
  /** @type {import("./types").MessagePort} */
  #port;
  /** @type {Map<number, { answered: (answer: any) => void, failed: (why: Failure) => void }>} */
  #waiting = new Map();
  #lastId = 0;
  #spoke = false;
  /** @type {Failure | undefined} */
  #ended;
  /** @type {Promise<import("./types").Proof> | undefined} */
  #proof;

  /**
   * @param {import("./types").MessagePort} port
   * @param {(challenge: string) => Promise<import("./types").Proof>} prove
   * @param {(port: any) => string} reasonOf What the browser says of a port that closed.
   */
  constructor(port, prove, reasonOf) {
    this.#port = port;
    this.prove = prove;
    port.onMessage.addListener((message) => this.#receive(message));
    port.onDisconnect.addListener((closed) => {
      const reason = reasonOf(closed);
      this.#end(new Failure(this.#spoke ? "agent-disconnected" : whyNotStarted(reason), reason));
    });
  }

  get isOver() {
    return this.#ended !== undefined;
  }

  /** @param {any} message */
  #receive(message) {
    this.#spoke = true;
    const waiting = this.#waiting.get(message.id);
    this.#waiting.delete(message.id);
    waiting?.answered(message);
  }

  /** @param {Failure} why */
  #end(why) {
    this.#ended ??= why;
    for (const { failed } of this.#waiting.values()) failed(this.#ended);
    this.#waiting.clear();
  }

  /**
   * Closes the port. A request in progress fails with `code`, and the agent takes its
   * dialog away.
   *
   * @param {string} [code]
   */
  close(code = "cancelled") {
    this.#end(new Failure(code));
    this.#port.disconnect();
  }

  /**
   * @template {keyof import("./types").HostAnswers} Kind
   * @param {import("./types").HostRequest} request
   * @param {Kind} expected The kind of answer.
   * @returns {Promise<import("./types").HostAnswers[Kind]>}
   */
  async #ask(request, expected) {
    if (this.#ended) throw this.#ended;
    const id = ++this.#lastId;
    const message = { id, ...request };
    // Only the address of the page can make a request this long.
    const length = new TextEncoder().encode(JSON.stringify(message)).length;
    if (length > LONGEST_MESSAGE) {
      const detail = `(message): expected at most ${LONGEST_MESSAGE} bytes | received: ${length}`;
      throw new Failure("address-too-long", detail);
    }
    const answer = await new Promise((answered, failed) => {
      this.#waiting.set(id, { answered, failed });
      this.#port.postMessage(message);
    });
    if (answer.response === "error") {
      const code = KNOWN_REASONS.has(answer.reason) ? answer.reason : answer.code;
      throw new Failure(code, answer.message);
    }
    if (answer.response !== expected) {
      throw new Failure("failed", `(host): expected ${expected} | received: ${answer.response}`);
    }
    return answer;
  }

  /** Agrees on a protocol and signs the agent's challenge, once for the whole port. */
  #greeted() {
    this.#proof ??= (async () => {
      await this.#ask(
        { request: "hello", oldest: OLDEST_PROTOCOL, newest: NEWEST_PROTOCOL },
        "hello",
      );
      return this.prove((await this.#ask({ request: "challenge" }, "challenge")).challenge);
    })();
    // A failure is not kept: the next request tries again on the same port.
    this.#proof.catch(() => (this.#proof = undefined));
    return this.#proof;
  }

  /** @param {string} page */
  async logins(page) {
    const proof = await this.#greeted();
    return (await this.#ask({ request: "logins", proof, page }, "logins")).logins;
  }

  /**
   * @param {string} page
   * @param {string} item
   */
  async fill(page, item) {
    const proof = await this.#greeted();
    return this.#ask({ request: "fill", proof, page, item }, "credential");
  }

  /** @param {string} profile */
  async pair(profile) {
    const proof = await this.#greeted();
    await this.#ask({ request: "pair", proof, profile }, "paired");
  }

  async unlock() {
    await this.#greeted();
    await this.#ask({ request: "unlock" }, "unlocked");
  }
}
