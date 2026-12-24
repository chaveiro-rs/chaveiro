// SPDX-License-Identifier: GPL-3.0-or-later

import { expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import english from "../../src/_locales/en/messages.json";

const root = join(import.meta.dir, "../..");
const read = (path: string) => readFileSync(join(root, path), "utf8");
const locales = readdirSync(join(root, "src/_locales"));

test.each(locales)("%s has every message, with its placeholders", (locale) => {
  const messages = JSON.parse(read(`src/_locales/${locale}/messages.json`));
  expect(Object.keys(messages)).toEqual(Object.keys(english));
  for (const [name, { message, placeholders }] of Object.entries<any>(english)) {
    const names = (text: string) => text.match(/\$\w+\$/g) ?? [];
    expect([name, names(messages[name].message)]).toEqual([name, names(message)]);
    expect([name, messages[name].placeholders]).toEqual([name, placeholders]);
  }
});

test("the code names only messages that exist", () => {
  const code = ["popup/popup.js", "background/main.js"].map((path) => read(`src/${path}`)).join();
  const named = [...code.matchAll(/(?:text|getMessage)\("(\w+)"/g)].map(([, name]) => name);
  expect(named.length).toBeGreaterThan(10);
  expect(named.filter((name) => !(name! in english))).toEqual([]);
});

test("every code of the host has words, or gets the general ones on purpose", () => {
  const general = ["malformed", "hello-first", "busy", "not-approved", "not-allowed"];
  const [, variants] = /pub enum ErrorCode \{(.*?)\n\}/s.exec(
    read("../crates/chaveiro-browser-host/src/message.rs"),
  )!;
  const codes = [...variants!.matchAll(/^    ([A-Z]\w+),/gm)].map(([, name]) =>
    name!.replace(/(?!^)([A-Z])/g, "-$1").toLowerCase(),
  );
  expect(codes).toContain("agent-not-running");
  const unworded = codes.filter((code) => !(`problem_${code.replaceAll("-", "_")}` in english));
  expect(unworded.sort()).toEqual(general.sort());
});
