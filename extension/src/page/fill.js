// SPDX-License-Identifier: GPL-3.0-or-later

// Put into the top document of a tab when the user picks a login there, and never before.
// It looks for the login form, and types the values the background sends over a port that
// ends with this document. It submits nothing and changes nothing else.

(() => {
  /** A field smaller than this, in CSS pixels, is not one a person types in. */
  const SMALLEST_SIDE = 8;
  const FAINTEST = 0.1;
  const TEXT_TYPES = new Set(["text", "email", "tel"]);
  /** Names a user name goes by, for a page that does not say `autocomplete`. */
  const USER_NAME_HINT = /user|login|log-in|sign-?in|e-?mail|account|identif|usu[aá]rio|conta|cpf/i;

  /**
   * The inputs below `root` in document order, open shadow trees included.
   *
   * @param {Document | ShadowRoot} root
   * @returns {HTMLInputElement[]}
   */
  function inputsIn(root) {
    /** @type {HTMLInputElement[]} */
    const found = [];
    for (const element of root.querySelectorAll("*")) {
      if (element instanceof HTMLInputElement) found.push(element);
      if (element.shadowRoot) found.push(...inputsIn(element.shadowRoot));
    }
    return found;
  }

  /**
   * Whether a person sees `input`. A page may hold decoys for programs that fill every field.
   *
   * @param {HTMLInputElement} input
   */
  function isSeen(input) {
    if (!input.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    const box = input.getBoundingClientRect();
    if (box.width < SMALLEST_SIDE || box.height < SMALLEST_SIDE) return false;
    // Left of or above where the page can scroll to.
    if (box.right + scrollX <= 0 || box.bottom + scrollY <= 0) return false;
    let opacity = 1;
    /** @type {Element | null} */
    let element = input;
    while (element) {
      const style = getComputedStyle(element);
      opacity *= Number(style.opacity);
      if (element !== input && style.overflow !== "visible" && style.display !== "contents") {
        const clip = element.getBoundingClientRect();
        if (clip.width < SMALLEST_SIDE || clip.height < SMALLEST_SIDE) return false;
      }
      const root = element.getRootNode();
      element =
        element.assignedSlot ??
        element.parentElement ??
        (root instanceof ShadowRoot ? root.host : null);
    }
    return opacity >= FAINTEST;
  }

  /** @param {HTMLInputElement} input */
  const purposes = (input) =>
    (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);

  /**
   * @param {HTMLInputElement} input
   * @param {string[]} wanted
   */
  const isFor = (input, ...wanted) => purposes(input).some((purpose) => wanted.includes(purpose));

  /**
   * The password field to fill: the one that says so, else one in the form in use, else one
   * that is alone in its form. Two in a form are a sign-up or a change of password.
   *
   * @param {HTMLInputElement[]} inputs
   */
  function passwordAmong(inputs) {
    const all = inputs.filter((input) => input.type === "password");
    const usable = all.filter((input) => !isFor(input, "new-password", "one-time-code"));
    const active = document.activeElement;
    const inUse = active instanceof HTMLInputElement ? active.form : null;
    return (
      usable.find((input) => isFor(input, "current-password")) ??
      usable.find((input) => inUse !== null && input.form === inUse) ??
      usable.find((input) => all.every((other) => other === input || other.form !== input.form)) ??
      usable[0]
    );
  }

  /** @param {HTMLInputElement} input */
  function saysUserName(input) {
    const labels = [...(input.labels ?? [])].map((label) => label.textContent);
    const said = [input.name, input.id, input.placeholder, input.ariaLabel, ...labels];
    return said.some((text) => text && USER_NAME_HINT.test(text));
  }

  /**
   * @returns {{ username?: HTMLInputElement, password?: HTMLInputElement }}
   */
  function findFields() {
    const inputs = inputsIn(document).filter(
      (input) => !input.matches(":disabled") && !input.readOnly && isSeen(input),
    );
    const password = passwordAmong(inputs);
    const texts = inputs.filter(
      (input) => TEXT_TYPES.has(input.type) && !isFor(input, "one-time-code"),
    );
    if (password) {
      const before = texts.filter(
        (input) =>
          input.form === password.form && inputs.indexOf(input) < inputs.indexOf(password),
      );
      const username = before.find((input) => isFor(input, "username", "email")) ?? before.at(-1);
      return { username, password };
    }
    // The first of two steps.
    const username =
      texts.find((input) => isFor(input, "username")) ??
      texts.find((input) => isFor(input, "email")) ??
      texts.find((input) => input.type === "email") ??
      texts.find(saysUserName);
    return { username };
  }

  /**
   * Types `value` as far as the page can tell. The frameworks listen for `input` or `change`,
   * and older scripts for keys.
   *
   * @param {HTMLInputElement} input
   * @param {string} value
   * @returns {boolean} Whether the field has it now.
   */
  function type(input, value) {
    const told = { bubbles: true, composed: true };
    input.focus();
    input.dispatchEvent(new KeyboardEvent("keydown", told));
    input.value = value;
    input.dispatchEvent(new InputEvent("input", { ...told, inputType: "insertReplacementText" }));
    input.dispatchEvent(new KeyboardEvent("keyup", told));
    input.dispatchEvent(new Event("change", told));
    return input.value === value;
  }

  const port = chrome.runtime.connect({ name: "page" });
  port.onMessage.addListener((message) => {
    const { username, password } = findFields();
    if (message.ask === "fields") {
      port.postMessage({ fields: { username: !!username, password: !!password } });
      return;
    }
    if (message.ask !== "fill") return;
    // The password last: the focus stays there, for Enter.
    const fields = { username: false, password: false };
    if (username && message.username !== undefined) {
      fields.username = type(username, message.username);
    }
    if (password && message.password !== undefined) {
      fields.password = type(password, message.password);
    }
    port.postMessage({ fields });
  });
})();
