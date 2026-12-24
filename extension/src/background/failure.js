// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Something that did not work, with the code the popup words for the user: one of the host's
 * (`ErrorCode` in crates/chaveiro-browser-host/src/message.rs), a reason of the agent, or
 * one of the extension's own.
 */
export class Failure extends Error {
  /**
   * @param {string} code
   * @param {string} [detail] In English, for whoever debugs it. Never a value of the page
   *   or the vault.
   */
  constructor(code, detail = code) {
    super(detail);
    this.name = "Failure";
    this.code = code;
  }
}

/**
 * @param {unknown} error
 * @returns {string}
 */
export function codeOf(error) {
  return error instanceof Failure ? error.code : "failed";
}
