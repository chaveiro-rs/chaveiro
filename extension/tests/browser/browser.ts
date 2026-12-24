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

/**
 * The browser to run: the one `variable` names, or the one Playwright installed. Playwright
 * does no more than that here, because it cannot load an extension into Firefox.
 */
export function browserProgram(variable: string, installed: { executablePath(): string }): string {
  const path = process.env[variable] ?? installed.executablePath();
  if (!existsSync(path)) {
    throw new Error(`(${variable}): expected a program | received: no file at ${path}; install \
the browsers with \`bunx playwright-core install chromium firefox\``);
  }
  return path;
}
