# The browser extension

Fills the user name and password of a vault login into the page in front. You pick the
login in the extension's popup; the agent checks the page against the login and asks where it
has to. [Filling a login in a browser](../docs/security.md#filling-a-login-in-a-browser) says
what that protects and what it does not.

It is not in the stores yet. To load it from this directory:

1. Build or install chaveiro and run `chaveiro browser setup --apply`.
2. Chrome, Edge or Chromium 121 and later: open `chrome://extensions`, turn on Developer mode,
   choose Load unpacked and pick `extension/src`.
   Firefox 140 and later: open `about:debugging#/runtime/this-firefox`, choose Load Temporary
   Add-on and pick `extension/src/manifest.json`. Firefox drops it when it closes.
3. Open a login page and press the toolbar button, or `Alt+Shift+L`. The first time, it asks
   to pair this browser profile with the vault.

It fills visible fields in the top document of a tab, in one step or in two, and never sends
the form. A form in a frame is not filled.

## How it works

| Where | What it does |
| --- | --- |
| `src/popup/` | Shows the logins and what stands in the way. Keeps nothing. |
| `src/background/controller.js` | Owns a request from the pick to the fill. The popup closes when the agent's dialog takes the focus. |
| `src/background/host-session.js` | One port to `chaveiro-browser-host`. Its messages are described in [`message.rs`](../crates/chaveiro-browser-host/src/message.rs). |
| `src/background/profile-key.js` | The key of this browser profile, which no script can read out. |
| `src/background/page-forms.js`, `src/page/fill.js` | Finds and fills the form over a port that ends with the document, so a password cannot reach a page that came after. |

The browser runs `src/` as it is: there is no build step and no dependency at run time. The
types are checked from the JSDoc comments. Messages are in `src/_locales/`, one directory for
each language. The icons are drawn from `icons.svg`.

## Tests

With [Bun](https://bun.sh), in this directory:

```sh
bun install
bun run check          # types
bun run test           # the background, against fakes
```

`bun run test:browser` runs the extension in real Chromium and Firefox on Linux, with the real
host and agent in directories of their own and a program that answers the agent's dialogs. It
needs the programs, Chromium, and Mozilla's Firefox at `/usr/bin/firefox` or where
`CHAVEIRO_TEST_FIREFOX` says:

```sh
cargo build -p chaveiro -p chaveiro-agent -p chaveiro-browser-host
bunx playwright-core install --no-shell chromium
```
