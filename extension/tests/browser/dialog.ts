// SPDX-License-Identifier: GPL-3.0-or-later

// Answers the agent's questions in place of `chaveiro-prompt`: see the contract in
// crates/chaveiro-prompt-proto/README.md. Compiled to a program of its own, which reads what
// to answer from the directory it is in:
//
//   answer        `approve`, `deny`, or `hold` to wait until it says something else
//   password      what it types when asked for one
//   asked.jsonl   where it writes each question, with its process id

import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const directory = dirname(process.execPath);
const read = (name: string) => readFileSync(join(directory, name), "utf8").trim();

let held: ReturnType<typeof setInterval> | undefined;

function answer(id: string, ask: string) {
  const decision = read("answer");
  if (decision === "hold") return false;
  const secret = decision === "approve" && ask !== "confirm" ? read("password") : undefined;
  console.log(JSON.stringify({ id, decision, secret }));
  return true;
}

for await (const line of console) {
  const message = JSON.parse(line);
  if (message.verdict === "rejected") process.exit(1);
  if (message.verdict) process.exit(0);
  const asked = { pid: process.pid, ask: message.ask, action: message.action };
  appendFileSync(join(directory, "asked.jsonl"), `${JSON.stringify(asked)}\n`);
  if (!answer(message.id, message.ask)) {
    held = setInterval(() => answer(message.id, message.ask) && clearInterval(held), 50);
  }
}
process.exit(0);
