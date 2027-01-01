// SPDX-License-Identifier: GPL-3.0-or-later

const CALL_LIMIT_MS = 20_000;
/** A browser that was never started before took over 20 s on a busy CI machine. */
const START_LIMIT_MS = 60_000;

interface Waiting {
  /** The Chromium session the call is for. */
  sessionId?: string;
  answered(message: any): void;
}

/** A remote control connection of a browser: numbered calls over a WebSocket. */
export class ControlSocket {
  #last = 0;
  #waiting = new Map<number, Waiting>();

  private constructor(private readonly socket: WebSocket) {
    socket.onmessage = ({ data }) => {
      const message = JSON.parse(String(data));
      this.#waiting.get(message.id)?.answered(message);
      if (message.method !== "Target.detachedFromTarget") return;
      // Chromium leaves the calls to a page that closed without an answer.
      for (const { sessionId, answered } of this.#waiting.values()) {
        if (sessionId === message.params.sessionId) answered({ error: "the page closed" });
      }
    };
  }

  /** Tries until the browser listens. */
  static async open(address: () => Promise<string>): Promise<ControlSocket> {
    return until("the browser's remote control", async () => {
      const socket = new WebSocket(await address());
      const open = await new Promise<boolean>((resolve) => {
        socket.onopen = () => resolve(true);
        socket.onerror = () => resolve(false);
      });
      return open && new ControlSocket(socket);
    }, START_LIMIT_MS);
  }

  async call(method: string, params: object = {}, sessionId?: string): Promise<any> {
    const id = ++this.#last;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const message = await new Promise<any>((answered) => {
      this.#waiting.set(id, { sessionId, answered });
      this.socket.send(JSON.stringify({ id, method, params, sessionId }));
      timer = setTimeout(answered, CALL_LIMIT_MS, { error: "no answer in time" });
    });
    clearTimeout(timer);
    this.#waiting.delete(id);
    if (message.error) {
      const received = JSON.stringify(message.error) + (message.message ?? "");
      throw new Error(`(${method}): expected a result | received: ${received}`);
    }
    return message.result;
  }

  close() {
    this.socket.close();
  }
}

/** Asks `probe` until it gives something, for twenty seconds unless told otherwise. */
export async function until<Result>(
  expected: string,
  probe: () => Promise<Result | false | undefined | null> | Result | false | undefined | null,
  limitMs = 20_000,
): Promise<Result> {
  const end = Date.now() + limitMs;
  let last: unknown = "nothing";
  while (Date.now() < end) {
    try {
      const found = await probe();
      if (found) return found;
    } catch (error) {
      last = error;
    }
    await Bun.sleep(50);
  }
  throw new Error(`(wait): expected ${expected} within ${limitMs / 1000} s | received: ${last}`);
}
