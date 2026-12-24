// SPDX-License-Identifier: GPL-3.0-or-later

// Wires the controller to the browser. Nothing here is logged: a message may hold a password.

import { Controller } from "./controller.js";
import { HOST_NAME, HostSession } from "./host-session.js";
import { PAGE_PORT, PageForms } from "./page-forms.js";
import { profileKey, proofOf } from "./profile-key.js";

const POPUP_PORT = "popup";
const POPUP_PAGE = chrome.runtime.getURL("popup/popup.html");

const forms = new PageForms((tabId) =>
  chrome.scripting.executeScript({
    target: { tabId, frameIds: [0] },
    files: ["page/fill.js"],
  }),
);

/** @param {number} tabId */
const noticeKey = (tabId) => `notice:${tabId}`;

/** Codes only, in memory, for as long as the browser runs. */
const notices = {
  /**
   * @param {number} tabId
   * @param {string} code
   */
  keep: (tabId, code) => chrome.storage.session.set({ [noticeKey(tabId)]: code }),
  /** @param {number} tabId */
  async take(tabId) {
    const key = noticeKey(tabId);
    const { [key]: code } = await chrome.storage.session.get(key);
    if (code !== undefined) await chrome.storage.session.remove(key);
    return typeof code === "string" ? code : undefined;
  },
};

function connect() {
  return new HostSession(
    chrome.runtime.connectNative(HOST_NAME),
    async (challenge) => proofOf(await profileKey(), challenge),
    // Chromium sets lastError, Firefox the port's own error.
    (port) => chrome.runtime.lastError?.message ?? port?.error?.message ?? "",
  );
}

function browserName() {
  /** @type {{ brand: string }[]} */
  const brands = /** @type {any} */ (navigator).userAgentData?.brands ?? [];
  const known = ["Microsoft Edge", "Google Chrome", "Chromium"];
  const brand = known.find((name) => brands.some((one) => one.brand === name));
  return brand ?? (navigator.userAgent.includes("Firefox/") ? "Firefox" : "Browser");
}

/**
 * @param {number} tabId
 * @param {"ready" | "failed" | undefined} state
 */
function mark(tabId, state) {
  const [text, title] = {
    ready: ["\u2713", chrome.i18n.getMessage("buttonReady")],
    failed: ["!", chrome.i18n.getMessage("buttonFailed")],
    none: ["", ""],
  }[state ?? "none"];
  // The tab may be gone by now, and its button with it.
  const ignore = () => {};
  chrome.action.setBadgeText({ tabId, text }).catch(ignore);
  chrome.action.setTitle({ tabId, title: title || "chaveiro" }).catch(ignore);
}

const controller = new Controller({
  connect,
  attach: (tabId) => forms.attach(tabId),
  browserName,
  async openPopup(tabId) {
    const { active, windowId } = await chrome.tabs.get(tabId);
    // Chromium lets a popup it opens itself see only a tab the user opened one on.
    if (!active) throw new Error("(tab): expected it in front | received: another");
    await chrome.action.openPopup({ windowId });
  },
  mark,
  notices,
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.sender?.id !== chrome.runtime.id) return port.disconnect();
  if (port.name === PAGE_PORT) return forms.connected(port);
  // A page's process that was taken over can open a port, but not from this address.
  if (port.name !== POPUP_PORT || port.sender.url !== POPUP_PAGE || port.sender.tab) {
    return port.disconnect();
  }
  const closed = controller.popupOpened((view) => port.postMessage(view));
  port.onMessage.addListener((command) => void controller.handle(command));
  port.onDisconnect.addListener(closed);
});
