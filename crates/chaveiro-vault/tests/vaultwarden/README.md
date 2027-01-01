# Vaultwarden for the integration tests

These tests run against a real server, and only when `CHAVEIRO_TEST_VAULTWARDEN_URL` is
set:

- `crates/chaveiro-vault/tests/vaultwarden.rs`: the vault client. Logins, second factors,
  every item type, offline unlock.
- `crates/chaveiro-agent/tests/vaultwarden.rs`: the daemon with that client. A login
  through the control channel, signatures with vault keys, a sync, a lock, a logout.
- `a_vaultwarden_run_writes_no_secret_where_it_was_not_asked_to` in
  `crates/chaveiro/tests/secret_search.rs`: the agent and the `chaveiro` commands through
  a whole run, then a search of everything they wrote for the run's secrets. Its KeePass
  twin needs no server.

Each test registers a random account and creates its own items (`seed.rs` here does both),
so the server can be empty and shared.

```sh
docker compose -f crates/chaveiro-vault/tests/vaultwarden/compose.yaml up -d --wait
export CHAVEIRO_TEST_VAULTWARDEN_URL=http://localhost:8224
cargo nextest run -p chaveiro-vault -p chaveiro-agent -p chaveiro --test vaultwarden --test secret_search
```

The URL is the `DOMAIN` of `compose.yaml`: the server makes the addresses of attachments
from it, and the client refuses one on another host. CI runs the same commands in the
`vaultwarden` job.

The daemon test keeps the tokens it stores in a `chaveiro-test-<label>` namespace of its
own, and deletes them when it ends. A run killed before that leaves entries under the
`chaveiro-test-` marker, which the next test run that makes a test namespace sweeps on
Windows once they are an hour old.

Stop it with `docker compose -f crates/chaveiro-vault/tests/vaultwarden/compose.yaml down`.

## The official client

One test, `the_official_client_and_chaveiro_read_each_others_items`, also runs the official
Bitwarden CLI, and only when `CHAVEIRO_TEST_BW` names a command that runs it. Items chaveiro
creates, updates and trashes must read the same in the CLI, and an item the CLI creates must
read the same in chaveiro and keep what the CLI set after chaveiro updates it.

`bw.sh` runs a pinned `@bitwarden/cli` release with `npx` in a `node:22-slim` container, so
it needs Docker and nothing else. It keeps the CLI state in `BITWARDENCLI_APPDATA_DIR` (the
test passes a fresh directory) and passes `BW_SESSION` and `BW_PASSWORD` by environment.

The CLI refuses plain-HTTP servers, so `bw.sh` also keeps a Caddy container
(`chaveiro-bw-tls-8225`) running as an HTTPS front: `https://localhost:8225` to
`127.0.0.1:8224`. Set `BW_TLS_PORT` and `BW_TLS_UPSTREAM` to change either end, and
`CHAVEIRO_TEST_BW_SERVER_URL` to point the test's CLI elsewhere. The front outlives the
run; remove it with `docker rm -f chaveiro-bw-tls-8225`.

```sh
export CHAVEIRO_TEST_VAULTWARDEN_URL=http://localhost:8224
export CHAVEIRO_TEST_BW="$PWD/crates/chaveiro-vault/tests/vaultwarden/bw.sh"
cargo nextest run -p chaveiro-vault --test vaultwarden
```

The test takes about a minute: each CLI call starts a container.
