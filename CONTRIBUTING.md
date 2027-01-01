# Contributing

[Architecture](docs/architecture.md) says which processes there are, how they talk and what
each crate holds. [Security](docs/security.md) says what chaveiro protects against, which a
change must not weaken without saying so.

To report a security problem, use GitHub's
[private vulnerability reporting](https://github.com/chaveiro-rs/chaveiro/security/advisories/new),
not a public issue.

## Set up

Install [rustup](https://rustup.rs) and [cargo-nextest](https://nexte.st). The Rust version
and its components are pinned in `rust-toolchain.toml`, and rustup fetches them on the first
build. A C compiler is needed too:

| System | Needs |
| --- | --- |
| Windows | The Visual Studio Build Tools with the C++ workload. |
| macOS | The Xcode command line tools (`xcode-select --install`). |
| Linux | A C compiler, `pkg-config` and the fontconfig headers: `sudo apt-get install build-essential pkg-config libfontconfig1-dev` on Debian and Ubuntu. |

## Build and run

These commands are the same in a Unix shell, Windows PowerShell 5.1 and PowerShell 7:

```sh
cargo build --workspace                # the programs, in target/debug
cargo build --workspace --release      # in target/release
cargo run -p chaveiro-gui --features fixtures -- --fixture crates/chaveiro-gui/fixtures/vault
cargo run -p chaveiro-prompt -- --request crates/chaveiro-prompt/requests/vault-unlock.json
```

The last two draw the window and the dialog on sample data, with no agent.

An agent you built uses the configuration, state and endpoints of an installed one. To run
it beside yours, set the variables in [Locations](docs/configuration.md#locations) for the
agent and for each program that talks to it.

## Check a change

CI runs these on every pull request. Run them before you open one:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p chaveiro-gui --locked -- -D warnings
cargo nextest run --workspace --locked
cargo test --workspace --doc --locked
```

The second clippy run checks the window as released, without the `fixtures` feature its tests
turn on. nextest does not run doctests, so the last command does.

CI also builds the documentation with warnings as errors. In a Unix shell:

```sh
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked --document-private-items
```

In PowerShell:

```powershell
$env:RUSTDOCFLAGS = '-D warnings'
cargo doc --workspace --no-deps --locked --document-private-items
Remove-Item Env:RUSTDOCFLAGS
```

After changing a dependency, run `cargo deny check`
([cargo-deny](https://embarkstudios.github.io/cargo-deny/)), which checks licences and
advisories.

The browser extension has its own checks, described in its
[README](extension/README.md#tests).

CI runs the tests on Windows, Linux and macOS. Much of the code is for one system only, so
code for a system you do not have is first compiled there.

## Tests

Every bug fix comes with a test that fails without it. An assertion message says what was
expected and what was received.

Some tests need something the machine may not have. Without it they print a note and pass:

| Tests | How to run them |
| --- | --- |
| Logins through the agent to a local `sshd` (Linux and macOS) | `CHAVEIRO_TEST_SSHD=1` ([details](crates/chaveiro-agent/tests/sshd/README.md)) |
| TPM keys against a software TPM (Linux) | Install `swtpm` and set `CHAVEIRO_TEST_SWTPM=1`. The logins with such a key need `CHAVEIRO_TEST_SSHD=1` as well. |
| The vault client against Vaultwarden | `CHAVEIRO_TEST_VAULTWARDEN_URL=<url>` ([details](crates/chaveiro-vault/tests/vaultwarden/README.md)) |

Tests never touch the credentials of a real install. A test that starts an agent builds its
paths with `Paths::sandboxed`, which names the credentials `chaveiro-test-<label>`. In a
debug build, every credential store and Windows Hello key refuses a name that does not start
with `chaveiro-test-` while `cargo nextest` runs. Plain `cargo test` does not set that up:
give it `CHAVEIRO_TEST_RUN=1`. Release builds ignore both, so there `Paths::sandboxed` is the
only protection.

On Windows, a killed run can leave `chaveiro-test-*` entries in Credential Manager. They are
safe to delete, and a later test run deletes those older than an hour.

## Text and translations

English is the source text, in the code: `tr!("...")` in Rust and `@tr("...")` in Slint. The
translations are gettext catalogs in `locales/`, a template (`<program>.pot`) and one `.po`
file per language for each of `chaveiro`, `chaveiro-prompt` and `chaveiro-gui`. A test fails
when a template is out of date, a message has no translation, or a translation drops a
placeholder.

After changing text, update the catalogs and translate the new messages, which are added
empty to each `.po`. In a Unix shell:

```sh
CHAVEIRO_UPDATE_CATALOGS=1 cargo test -p chaveiro-i18n --test catalogs
```

In PowerShell:

```powershell
$env:CHAVEIRO_UPDATE_CATALOGS = '1'
cargo test -p chaveiro-i18n --test catalogs
Remove-Item Env:CHAVEIRO_UPDATE_CATALOGS
```

A new language is a `Language` variant in `chaveiro-i18n`, with its plural rule, and a
directory under `locales/`.

## Commits and pull requests

- Subjects follow [Conventional Commits](https://www.conventionalcommits.org), usually with
  the part of the program as the scope: `fix(agent): wipe a request the client did not
  finish`. The types are `feat`, `fix`, `perf`, `refactor`, `docs`, `revert`, `chore`, `ci`,
  `build`, `test` and `style`.
- The body says what was wrong or missing and what happens now.
- Sign off and sign each commit: `git commit -s -S`.
- A commit that fixes something users of a release were exposed to ends with a `Security:`
  footer that says what. The changelog lists it under Security.
- The title of a pull request follows the same form, and CI checks it. The squash commit
  takes its subject from the title.
- Do not edit [`CHANGELOG.md`](CHANGELOG.md). [git-cliff](https://git-cliff.org) writes it
  from the commits at each [release](docs/release-signing.md); `git cliff --unreleased`
  shows the next section.

## Licence of contributions

You keep the copyright in what you contribute. A contribution is under the licence of the
crate it changes, which [Licences](docs/architecture.md#licences) lists.
