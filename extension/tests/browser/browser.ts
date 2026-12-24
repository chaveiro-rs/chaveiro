// SPDX-License-Identifier: GPL-3.0-or-later

import { existsSync } from "node:fs";

/**
 * A document a test runs code in. `run` takes the body of an async function, which sees
 * `document`, and gives back what it returns as JSON would.
 */
export interface Page {
  run(body: string): Promise<any>;
}

/** A tab. */
export interface Tab extends Page {
  go(url: string): Promise<void>;
  /** Presses the extension's toolbar button, as the user does. */
  openPopup(): Promise<void>;
  /** Closes the popup, as a click elsewhere or the agent's dialog does. */
  closePopup(): Promise<void>;
  /** The popup that is open, which belongs to the tab in front. */
  popup: Page;
}

/** A browser with the extension loaded from its source. */
export interface Browser {
  open(url: string): Promise<Tab>;
  close(): Promise<void>;
}

export const EXTENSION = new URL("../../src", import.meta.url).pathname;

/** The browser to run: the one `variable` names, or the `usual` one. */
export function browserProgram(variable: string, usual: string): string {
  const path = process.env[variable] ?? usual;
  if (!existsSync(path)) {
    throw new Error(`(${variable}): expected a browser | received: no file at ${path}`);
  }
  return path;
}
