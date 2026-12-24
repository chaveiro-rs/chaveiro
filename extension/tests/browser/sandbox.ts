// SPDX-License-Identifier: GPL-3.0-or-later

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { until } from "./socket.ts";

/** Where cargo puts the programs. */
const PROGRAMS =
  process.env.CHAVEIRO_TEST_PROGRAMS ??
  join(
    process.env.CARGO_TARGET_DIR ?? new URL("../../../target", import.meta.url).pathname,
    "debug",
  );

export type Answer = "approve" | "deny" | "hold";

export interface Asked {
  /** The process of the dialog. */
  pid: number;
  ask: string;
  action: { type: string; site?: string; profile?: string };
}

export interface NewLogin {
  name: string;
  username?: string;
  password: string;
  uri: string;
}

/**
 * The real agent and host with a KeePass database, in directories of their own. Neither
 * the user's agent nor their browsers are touched.
 */
export class Sandbox {
  readonly directory = mkdtempSync(join(tmpdir(), "chaveiro-extension-"));
  readonly home = join(this.directory, "home");
  readonly env: Record<string, string>;
  #agent: ReturnType<typeof Bun.spawn> | undefined;

  private constructor() {
    const at = (name: string) => {
      const path = join(this.directory, name);
      mkdirSync(path, { mode: 0o700 });
      return path;
    };
    at("home");
    at("dialog");
    this.env = {
      PATH: process.env.PATH ?? "",
      LANG: "C.UTF-8",
      HOME: this.home,
      CHAVEIRO_CONFIG_DIR: at("config"),
      CHAVEIRO_STATE_DIR: at("state"),
      CHAVEIRO_CACHE_DIR: at("cache"),
      CHAVEIRO_RUNTIME_DIR: at("run"),
      SSH_AUTH_SOCK: join(this.directory, "none"),
    };
  }

  static async start(logins: NewLogin[]): Promise<Sandbox> {
    const sandbox = new Sandbox();
    try {
      await sandbox.#prepare(logins);
      return sandbox;
    } catch (error) {
      await sandbox.end();
      throw error;
    }
  }

  async #prepare(logins: NewLogin[]) {
    const dialog = join(this.directory, "dialog", "dialog");
    const source = new URL("./dialog.ts", import.meta.url).pathname;
    await run([process.execPath, "build", "--compile", source, "--outfile", dialog]);
    writeFileSync(join(this.directory, "dialog", "password"), "correct horse battery");
    this.answer("approve");
    const config = join(this.directory, "config", "config.toml");
    writeFileSync(config, `[agent]\nprompter = ${JSON.stringify(dialog)}\n`);
    await this.startAgent();
    const database = join(this.directory, "vault.kdbx");
    await this.chaveiro(["vault", "keepass", "create", database, "--save"]);
    await this.chaveiro(["vault", "unlock"]);
    // Each login added derives the key again.
    const cheap = ["--kdf-memory", "1", "--kdf-iterations", "1"];
    await this.chaveiro(["vault", "keepass", "settings", ...cheap]);
    for (const { name, username, password, uri } of logins) {
      const user = username === undefined ? [] : ["--username", username];
      await this.chaveiro(
        ["vault", "add", name, ...user, "--uri", uri, "--password", "--secrets-stdin"],
        `password=${password}\n`,
      );
    }
    // The directories the browsers are found by.
    mkdirSync(join(this.home, ".config", "chromium"), { recursive: true });
    mkdirSync(join(this.home, ".mozilla", "firefox"), { recursive: true });
    await this.chaveiro(["browser", "setup", "--apply", "--yes"]);
  }

  async startAgent() {
    this.#agent = Bun.spawn([join(PROGRAMS, "chaveiro-agent")], {
      // The agent asks nothing where no window can open. The test's dialog opens none.
      env: { ...this.env, DISPLAY: "none" },
      stdout: "ignore",
      stderr: Bun.file(join(this.directory, "agent.log")),
    });
    await until("an agent that answers", () => this.chaveiro(["status"]).then(() => true));
  }

  async stopAgent() {
    await this.chaveiro(["stop"]);
    await this.#agent?.exited;
    this.#agent = undefined;
  }

  chaveiro(command: string[], input = "") {
    const chaveiro = join(PROGRAMS, "chaveiro");
    return run([chaveiro, ...command], { env: this.env, input });
  }

  /** What the dialogs from now on answer; `hold` keeps one open until this changes. */
  answer(answer: Answer) {
    writeFileSync(join(this.directory, "dialog", "answer"), answer);
  }

  /** The questions asked so far. */
  asked(): Asked[] {
    const lines = readFileSync(join(this.directory, "dialog", "asked.jsonl"), "utf8");
    return lines.trim().split("\n").map((line) => JSON.parse(line));
  }

  /** Whether the dialog of the last question is still open. */
  dialogIsOpen(): boolean {
    try {
      return process.kill(this.asked().at(-1)?.pid ?? 0, 0);
    } catch {
      return false;
    }
  }

  async end() {
    this.#agent?.kill();
    await this.#agent?.exited;
    // A browser that just ended may still write to its profile.
    rmSync(this.directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

async function run(
  command: string[],
  { env, input = "" }: { env?: Record<string, string>; input?: string } = {},
): Promise<string> {
  const process = Bun.spawn(command, {
    env,
    stdin: new TextEncoder().encode(input),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [out, error, status] = await Promise.all([
    new Response(process.stdout).text(),
    new Response(process.stderr).text(),
    process.exited,
  ]);
  if (status !== 0) {
    const name = command.slice(0, 4).join(" ");
    throw new Error(`(${name}): expected status 0 | received: ${status}: ${error}`);
  }
  return out;
}
