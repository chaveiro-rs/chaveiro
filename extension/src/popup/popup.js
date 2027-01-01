// SPDX-License-Identifier: GPL-3.0-or-later

/** @typedef {import("../background/types").View} View */
/** @typedef {import("../background/types").Command} Command */

/** The most characters of a profile's name: `MAX_BROWSER_PROFILE_CHARS` of the agent. */
const MAX_PROFILE_LENGTH = 64;
/** What to run for a problem that a command solves. */
const COMMANDS = new Map([
  ["host-missing", "chaveiro browser setup --apply"],
  ["host-failed", "chaveiro browser setup --apply"],
  ["agent-not-running", "chaveiro autostart enable"],
  ["vault-logged-out", "chaveiro vault login"],
]);

/**
 * @param {string} name
 * @param {...string} values
 */
const text = (name, ...values) => chrome.i18n.getMessage(name, values);

/**
 * The words for a code, or the general ones for a code this version does not know.
 *
 * @param {string} code
 */
const problemText = (code) =>
  text(`problem_${code.replaceAll("-", "_")}`) || text("problem_failed");

/**
 * @template {keyof HTMLElementTagNameMap} Name
 * @param {Name} name
 * @param {Partial<HTMLElementTagNameMap[Name]>} [properties]
 * @param {...(Node | string)} children
 * @returns {HTMLElementTagNameMap[Name]}
 */
function element(name, properties = {}, ...children) {
  const made = document.createElement(name);
  made.append(...children);
  Object.assign(made, properties);
  return made;
}

const main = /** @type {HTMLElement} */ (document.getElementById("main"));
const noticeLine = /** @type {HTMLElement} */ (document.getElementById("notice"));
/** @type {chrome.runtime.Port | undefined} */
let port;

function connect() {
  const made = chrome.runtime.connect({ name: "popup" });
  made.onMessage.addListener(render);
  // The browser ends an idle background, as after a problem was shown for a while.
  made.onDisconnect.addListener(() => (port = undefined));
  return made;
}

/** @param {Command} command */
function send(command) {
  if (port || command.command === "open") {
    port ??= connect();
    port.postMessage(command);
  } else {
    // A new background knows nothing of what is shown here.
    void openTab();
  }
}

async function openTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  send({ command: "open", tab: { id: tab?.id ?? -1, url: tab?.url ?? "" } });
}

/**
 * @param {string} label
 * @param {() => void} pressed
 * @param {string} [kind]
 */
const button = (label, pressed, kind = "") =>
  element("button", {
    type: "button",
    className: `action ${kind}`,
    textContent: label,
    onclick: pressed,
  });

/** @param {Extract<View, { show: "logins" }>} view */
function loginsView({ site, logins }) {
  const title = element("h1", { textContent: text("loginsFor", site) });
  if (logins.length === 0) {
    return [title, element("p", { className: "muted", textContent: text("noLogins") })];
  }
  const list = element("ul");
  const none = element("p", { className: "muted", textContent: text("noMatch"), hidden: true });
  const rows = logins.map((login) => {
    const name = element("span", { textContent: login.name });
    const user = element("span", {
      className: "muted",
      textContent: login.username ?? text("noUserName"),
    });
    const pick = element(
      "button",
      { type: "button", onclick: () => send({ command: "pick", item: login.id }) },
      name,
      user,
    );
    const row = element("li", {}, pick);
    list.append(row);
    return { row, pick, found: `${login.name}\n${login.username ?? ""}`.toLowerCase() };
  });
  const shown = () => rows.filter(({ row }) => !row.hidden);

  const search = element("input", {
    type: "search",
    autocomplete: "off",
    placeholder: text("search"),
    ariaLabel: text("search"),
    oninput() {
      const wanted = search.value.trim().toLowerCase();
      for (const { row, found } of rows) row.hidden = !found.includes(wanted);
      none.hidden = shown().length > 0;
    },
    onkeydown(event) {
      if (event.key === "Enter" && !event.isComposing) shown()[0]?.pick.click();
    },
  });
  const box = element("div", {}, search, list, none);
  box.addEventListener("keydown", (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!step) return;
    event.preventDefault();
    const stops = [search, ...shown().map(({ pick }) => pick)];
    const at = stops.findIndex((stop) => stop === document.activeElement);
    stops[Math.min(Math.max(at + step, 0), stops.length - 1)]?.focus();
  });
  return [title, box];
}

/** @param {Extract<View, { show: "unpaired" }>} view */
function unpairedView({ profile }) {
  const name = element("input", {
    id: "profile",
    value: profile,
    maxLength: MAX_PROFILE_LENGTH,
    required: true,
    autocomplete: "off",
  });
  const form = element(
    "form",
    {
      onsubmit(event) {
        event.preventDefault();
        send({ command: "pair", profile: name.value });
      },
    },
    element("label", { htmlFor: "profile", textContent: text("profileName") }),
    name,
    element("button", {
      type: "submit",
      className: "action primary",
      textContent: text("pair"),
    }),
  );
  return [
    element("h1", { textContent: text("pairTitle") }),
    element("p", { className: "muted", textContent: text("pairText") }),
    form,
  ];
}

/** @param {string} code */
function problemView(code) {
  const command = COMMANDS.get(code);
  const said = element("p", { textContent: problemText(code) });
  if (command) said.append(element("code", { textContent: command }));
  if (["not-a-web-page", "no-access", "address-too-long"].includes(code)) return [said];
  return [said, button(text("tryAgain"), () => void openTab(), "primary")];
}

/**
 * @param {View} view
 * @returns {Node[]}
 */
function contentOf(view) {
  switch (view.show) {
    case "loading":
      return [element("p", { className: "muted", textContent: text("loading") })];
    case "logins":
      return loginsView(view);
    case "locked":
      return [
        element("p", { textContent: text("locked") }),
        button(text("unlock"), () => send({ command: "unlock" }), "primary"),
      ];
    case "unpaired":
      return unpairedView(view);
    case "waiting":
      return [
        element("p", { textContent: text(`waiting_${view.for}`) }),
        button(text("cancel"), () => send({ command: "cancel" })),
      ];
    case "filled":
      return [element("p", { textContent: text("filledUserName") })];
    case "problem":
      return problemView(view.code);
    case "again":
      return [];
  }
}

/** @param {View} view */
function render(view) {
  if (view.show === "again") return void openTab();
  // The form shows it. After a user name alone there is something to say.
  if (view.show === "filled" && view.fields.password) return window.close();
  const notice = "notice" in view ? view.notice : undefined;
  noticeLine.hidden = notice === undefined;
  noticeLine.textContent = notice === undefined ? "" : problemText(notice);
  main.replaceChildren(...contentOf(view));
  main.dataset.show = view.show;
  /** @type {HTMLElement | null} */
  (main.querySelector("input, button"))?.focus();
}

document.documentElement.lang = text("language");
void openTab();
