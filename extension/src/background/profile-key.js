// SPDX-License-Identifier: GPL-3.0-or-later

const DATABASE = "chaveiro";
const STORE = "keys";
const NAME = "profile";
/** `BROWSER_PROOF_CONTEXT` in crates/chaveiro-proto/src/items.rs, and the zero byte after it. */
const CONTEXT = "chaveiro browser extension v1\0";

/**
 * @template Result
 * @param {IDBRequest<Result>} request
 * @returns {Promise<Result>}
 */
function settled(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function openDatabase() {
  const opening = indexedDB.open(DATABASE, 1);
  opening.onupgradeneeded = () => opening.result.createObjectStore(STORE);
  return settled(opening);
}

/**
 * The key that stands for this browser profile, made on first use. Its private half cannot
 * be exported, so no script, not even the extension's own, reads it.
 *
 * @returns {Promise<CryptoKeyPair>}
 */
export async function profileKey() {
  const database = await openDatabase();
  try {
    const read = () =>
      settled(database.transaction(STORE).objectStore(STORE).get(NAME));
    const known = await read();
    if (known) return known;
    const made = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign", "verify"],
    );
    try {
      const store = database.transaction(STORE, "readwrite").objectStore(STORE);
      await settled(store.add(made, NAME));
      return made;
    } catch (error) {
      // Another call was faster: its key is the profile's.
      const other = await read();
      if (other) return other;
      throw error;
    }
  } finally {
    database.close();
  }
}

/** @param {ArrayBuffer} bytes */
function toBase64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

/**
 * Signs the agent's challenge with `key`.
 *
 * @param {CryptoKeyPair} key
 * @param {string} challenge In Base64.
 * @returns {Promise<import("./types").Proof>}
 */
export async function proofOf(key, challenge) {
  const context = new TextEncoder().encode(CONTEXT);
  const bytes = Uint8Array.from(atob(challenge), (character) => character.charCodeAt(0));
  const signed = new Uint8Array([...context, ...bytes]);
  const algorithm = { name: "ECDSA", hash: "SHA-256" };
  return {
    public_key: toBase64(await crypto.subtle.exportKey("raw", key.publicKey)),
    signature: toBase64(await crypto.subtle.sign(algorithm, key.privateKey, signed)),
  };
}
