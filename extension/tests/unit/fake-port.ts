// SPDX-License-Identifier: GPL-3.0-or-later

import type { MessagePort } from "../../src/background/types";

/** A port whose other side is the test. */
export class FakePort implements MessagePort {
  readonly sent: any[] = [];
  disconnected = false;
  #onMessage: ((message: any) => void)[] = [];
  #onDisconnect: ((port: any) => void)[] = [];
  readonly onMessage = { addListener: (one: (message: any) => void) => this.#onMessage.push(one) };
  readonly onDisconnect = { addListener: (one: (port: any) => void) => this.#onDisconnect.push(one) };

  postMessage(message: unknown) {
    this.sent.push(message);
  }

  disconnect() {
    this.disconnected = true;
  }

  /** The other side says something. */
  says(message: unknown) {
    for (const listener of this.#onMessage) listener(message);
  }

  /** The other side goes away. */
  ends(reason = "") {
    for (const listener of this.#onDisconnect) listener({ reason });
  }

  /** The last message sent, once there are `count`. */
  async sentUpTo(count: number): Promise<any> {
    for (let turn = 0; turn < 100 && this.sent.length < count; turn++) await Promise.resolve();
    if (this.sent.length !== count) {
      throw new Error(`(port): expected ${count} messages | received: ${this.sent.length}`);
    }
    return this.sent[count - 1];
  }
}
