// SPDX-License-Identifier: GPL-3.0-or-later

import { expect, test } from "bun:test";

import { proofOf } from "../../src/background/profile-key.js";

test("signs what the agent checks: the context, a zero byte and the challenge", async () => {
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  const pair = await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]);
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const proof = await proofOf(pair, Buffer.from(challenge).toString("base64"));

  const point = Buffer.from(proof.public_key, "base64");
  expect(point).toHaveLength(65);
  const key = await crypto.subtle.importKey("raw", point, algorithm, false, ["verify"]);
  const signed = Buffer.concat([Buffer.from("chaveiro browser extension v1\0"), challenge]);
  const signature = Buffer.from(proof.signature, "base64");
  const hash = { name: "ECDSA", hash: "SHA-256" };
  expect(await crypto.subtle.verify(hash, key, signature, signed)).toBe(true);
});
