// SPDX-License-Identifier: GPL-3.0-or-later

// Types only: nothing of this file is run. The host's messages are described in
// crates/chaveiro-browser-host/src/message.rs.

export interface Proof {
  public_key: string;
  signature: string;
}

export type HostRequest =
  | { request: "hello"; oldest: number; newest: number }
  | { request: "challenge" }
  | { request: "pair"; proof: Proof; profile: string }
  | { request: "logins"; proof: Proof; page: string }
  | { request: "fill"; proof: Proof; page: string; item: string }
  | { request: "unlock" };

export interface Login {
  id: string;
  name: string;
  username?: string;
}

export interface HostAnswers {
  hello: { protocol: number; version: string };
  challenge: { challenge: string };
  paired: { profile: { name: string } };
  logins: { logins: Login[] };
  credential: { item: string; username?: string; password: string };
  unlocked: object;
}

/** The part of `chrome.runtime.Port` the background uses. */
export interface MessagePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(listener: (message: any) => void): void };
  onDisconnect: { addListener(listener: (port: any) => void): void };
}

/** The tab the popup was opened on. */
export interface Tab {
  id: number;
  /** Empty when the browser does not tell it. */
  url: string;
}

/** What the open page has room for. */
export interface FormFields {
  username: boolean;
  password: boolean;
}

/** The login form of one document. It goes when the document does. */
export interface PageForm {
  /** The address of the document. */
  url: string;
  fields: FormFields;
  /** Settles when the document is gone. */
  gone: Promise<void>;
  /** Types the values, and says which fields took one. */
  fill(values: { username?: string; password?: string }): Promise<FormFields>;
  close(): void;
}

export type Waiting = "fill" | "pair" | "unlock";

/** What the popup shows. */
export type View =
  | { show: "loading" }
  | { show: "logins"; site: string; logins: Login[]; notice?: string }
  | { show: "locked"; notice?: string }
  | { show: "unpaired"; profile: string; notice?: string }
  | { show: "waiting"; for: Waiting }
  | { show: "filled"; fields: FormFields }
  | { show: "problem"; code: string }
  /** Nothing to show: the popup is to ask again for the tab it is on. */
  | { show: "again" };

/** What the popup asks for. */
export type Command =
  | { command: "open"; tab: Tab }
  | { command: "pick"; item: string }
  | { command: "pair"; profile: string }
  | { command: "unlock" }
  | { command: "cancel" };
