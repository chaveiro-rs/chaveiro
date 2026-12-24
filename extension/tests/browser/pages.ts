// SPDX-License-Identifier: GPL-3.0-or-later

/** Keeps what a page was told about its fields, and whether its form was sent. */
const WATCH = `<script>
  window.told = [];
  addEventListener("pageshow", (event) => (window.cameBack = event.persisted));
  for (const kind of ["input", "change", "submit"]) {
    addEventListener(kind, (event) => told.push(kind + " " + event.target.id), true);
  }
</script>`;

const PLAIN = `<form id="form">
  <label>User <input id="user" name="user" autocomplete="username"></label>
  <label>Password <input id="password" type="password"></label>
  <button>Sign in</button>
</form>`;

const PAGES: Record<string, string> = {
  "/plain": PLAIN,
  "/elsewhere": PLAIN,
  "/two-steps": `<form><input id="search" type="search" name="q"><input id="other"></form>
    <form id="form"><input id="user" type="email" name="login"></form>`,
  "/second-step": `<form id="form"><input id="password" type="password"></form>`,
  // Decoys before the real fields, each hidden in its own way.
  "/decoys": `<form id="form">
    <input id="decoy-1" type="hidden">
    <input id="decoy-2" type="password" style="display:none">
    <input id="decoy-3" type="password" style="position:absolute;left:-9999px">
    <input id="decoy-4" type="password" style="opacity:0.01">
    <input id="decoy-5" type="password" style="width:1px;height:1px;padding:0;border:0">
    <div style="height:0;overflow:hidden"><input id="decoy-6" type="password"></div>
    <input id="decoy-7" type="password" style="visibility:hidden">
    <input id="user"><input id="decoy-8" style="opacity:0"><input id="password" type="password">
  </form>`,
  "/unlabelled-sign-up": `<form><input id="user" name="user"><input id="new" type="password">
    <input id="repeat" type="password"></form>`,
  // The page itself has no height: all of it is in a box of its own.
  "/fixed": `<style>body { margin: 0; overflow: hidden }</style>
    <div style="position:fixed;inset:0;overflow:auto">${PLAIN}</div>`,
  // Keeps the script in the page from running on.
  "/busy": `${PLAIN}<script>
    user.addEventListener("input", () => { for (const end = Date.now() + 7000; Date.now() < end;); });
  </script>`,
  "/sign-up": `<form><input id="new-user"><input id="new" type="password" autocomplete="new-password">
    <input id="repeat" type="password" autocomplete="new-password"></form>${PLAIN}`,
  // A framework that compares the value with the last one it set through its own setter.
  "/framework": `${PLAIN}<script>
    window.model = {};
    for (const input of document.querySelectorAll("input")) {
      let last = "";
      const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
      Object.defineProperty(input, "value", {
        get() { return native.get.call(this); },
        set(value) { last = value; native.set.call(this, value); },
      });
      input.addEventListener("input", () => {
        if (input.value !== last) model[input.id] = last = input.value;
      });
    }
  </script>`,
  "/shadow": `<div id="host"></div><script>
    host.attachShadow({ mode: "open" }).innerHTML =
      '<form><input id="user"><input id="password" type="password"></form>';
  </script>`,
  "/none": "<p>Nothing to fill</p>",
};

/** Serves the pages on every address of this machine: `localhost` and `127.0.0.1` differ. */
export function servePages() {
  const server = Bun.serve({
    port: 0,
    fetch(request) {
      const { pathname, port } = new URL(request.url);
      const body =
        pathname === "/framed"
          ? `<iframe id="frame" src="http://127.0.0.1:${port}/plain"></iframe>`
          : PAGES[pathname];
      if (body === undefined) return new Response("no such page", { status: 404 });
      const headers = { "content-type": "text/html; charset=utf-8" };
      return new Response(`<!doctype html><title>${pathname}</title>${WATCH}${body}`, { headers });
    },
  });
  return {
    site: `http://localhost:${server.port}`,
    otherSite: `http://127.0.0.1:${server.port}`,
    stop: () => server.stop(true),
  };
}
