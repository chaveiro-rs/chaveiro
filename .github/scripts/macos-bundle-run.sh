#!/usr/bin/env bash
# Runs the programs of a signed Chaveiro.app as a user would, to show that the hardened
# runtime the bundle is signed with lets each of them work.
#
#   macos-bundle-run.sh <Chaveiro.app>
#
# 1. The agent starts from the bundle and answers `chaveiro status`.
# 2. `chaveiro gui` has the agent start the window, which keeps running.
# 3. `chaveiro ssh unlock` of an encrypted key has the agent start the dialog, which keeps
#    running until the command is ended.
# 4. `chaveiro stop` ends the agent, and the window with it.
#
# A program macOS refuses (a signature it rejects, a library the runtime will not load,
# memory it will not make executable) is killed at once and fails the step that expects
# it running. Everything lives in a scratch directory, with its own endpoints: it never
# reaches the runner's own configuration, keychain items or agent.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <Chaveiro.app>" >&2
  exit 2
fi
programs=$1/Contents/MacOS

scratch=$(mktemp -d)
export HOME=$scratch/home
export CHAVEIRO_CONFIG_DIR=$scratch/config
export CHAVEIRO_STATE_DIR=$scratch/state
export CHAVEIRO_CACHE_DIR=$scratch/cache
export CHAVEIRO_RUNTIME_DIR=$scratch/run
export CHAVEIRO_LANGUAGE=en
mkdir -p "$HOME" "$CHAVEIRO_CONFIG_DIR"
cli=$programs/chaveiro

fail() {
  echo "::error::$1" >&2
  exit 1
}

# Waits up to $2 seconds for the command after it to succeed.
wait_for() {
  local what=$1 seconds=$2
  shift 2
  for _ in $(seq $((seconds * 5))); do
    if "$@"; then return 0; fi
    sleep 0.2
  done
  fail "($what): expected it within ${seconds}s | received: nothing"
}

# The pid of a bundle's program $1, if one runs. The agent starts the others by the path it
# resolves for itself, which may differ from $programs (/var is /private/var).
running() {
  pgrep -f "Chaveiro\.app/Contents/MacOS/$1( |\$)" || true
}
is_running() { [[ -n "$(running "$1")" ]]; }
is_gone() { [[ -z "$(running "$1")" ]]; }
agent_answers() { "$cli" status > /dev/null 2>&1; }
agent_gone() { ! kill -0 "$agent" 2> /dev/null; }
agent_log() { cat "$CHAVEIRO_STATE_DIR/agent.log" 2> /dev/null || cat "$scratch/agent.out"; }

# Fails unless the bundle's program $1 is still running $2 seconds after it started.
stays_running() {
  sleep "$2"
  local pid
  pid=$(running "$1")
  [[ -n "$pid" ]] || fail "($1 ${2}s after it started): expected it running | received: it exited; agent log: $(agent_log)"
  echo "$1 runs as pid $pid"
}

cleanup() {
  "$cli" stop > /dev/null 2>&1 || true
  [[ -n "${agent:-}" ]] && kill "$agent" 2> /dev/null || true
  [[ -n "${unlock:-}" ]] && kill "$unlock" 2> /dev/null || true
  rm -rf "$scratch"
}
trap cleanup EXIT

# An encrypted key the agent loads locked, so that unlocking it opens the dialog.
ssh-keygen -q -t ed25519 -N 'chaveiro bundle test' -C bundle-test -f "$scratch/key"
cat > "$CHAVEIRO_CONFIG_DIR/config.toml" << CONFIG
[keys.bundle-test]
path = "$scratch/key"
gate = "none"
CONFIG

echo "--- 1. the agent"
"$programs/chaveiro-agent" > "$scratch/agent.out" 2>&1 &
agent=$!
wait_for "chaveiro status from the bundled agent" 30 agent_answers
"$cli" status

echo "--- 2. the window"
"$cli" gui
wait_for "the window started by the agent" 15 is_running chaveiro-gui
stays_running chaveiro-gui 3

echo "--- 3. the dialog"
# No terminal: the agent asks for the passphrase in its dialog, and the command waits.
"$cli" ssh unlock bundle-test < /dev/null > "$scratch/unlock.out" 2>&1 &
unlock=$!
wait_for "the dialog started by the agent" 15 is_running chaveiro-prompt
stays_running chaveiro-prompt 3
# A request whose client hangs up closes its dialog.
kill "$unlock"
unlock=
wait_for "the dialog closes once its client hangs up" 15 is_gone chaveiro-prompt

echo "--- 4. stop"
"$cli" stop
wait_for "the agent ends after stop" 15 agent_gone
wait_for "the window ends with the agent" 15 is_gone chaveiro-gui
agent=
echo "the agent, the window and the dialog ran from the signed bundle"
