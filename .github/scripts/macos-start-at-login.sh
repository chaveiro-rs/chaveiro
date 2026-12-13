#!/usr/bin/env bash
# Runs the real `chaveiro` and `chaveiro-agent` through launchd on a macOS runner, to check
# the start-at-login behavior that the unit tests can only script (#51, from #64).
#
#   macos-start-at-login.sh <directory with chaveiro and chaveiro-agent>
#
# What it proves, in order:
#   1. `autostart enable` writes the plist, launchd gives the job a pid, `ssh-add -l` lists
#      the key and a signature through the agent works.
#   2. `enable` again changes nothing: same pid, key still served.
#   3. Moved programs: `autostart` names both paths; `enable` re-points the plist and, once
#      the old agent is stopped, the moved agent is the one launchd runs.
#   4. `disable` removes the plist, leaves the running agent alone, and nothing relaunches it
#      after `stop`.
#   5. `launchctl disable` makes `autostart` say the agent does not start at login, and
#      `enable` clears it.
#   6. `kill -SEGV` is followed by a restart; `chaveiro stop` is not.
#   7. A second agent by hand exits 3 while the launchd copy runs, and a launchd copy that
#      finds an agent by hand running exits 3 once and is not started again.
#   8. The idle agent makes few wakeups and uses almost no CPU for a minute.
#
# What it cannot do: log out and in, switch off Login Items in System Settings, run a
# quarantined binary, or reach a user with no login session (launchd answers for a user
# id that does not exist, which a unit test already covers). Those need a person at a Mac.
#
# The agent runs with throwaway directories under /tmp and a throwaway key, and ssh talks to
# its socket through SSH_AUTH_SOCK, so nothing of the machine's own configuration is read.
# The plist does go to the real ~/Library/LaunchAgents, since that is what is under test:
# the script refuses to start when one is already there, and the EXIT trap removes it,
# boots the job out and clears the launchd environment it set.
#
# launchd starts the agent with its own environment, not ours. `launchctl setenv` puts the
# CHAVEIRO_* directories in the user's launchd, so the copy it starts serves the same
# throwaway directories the CLI below is pointed at.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <directory with chaveiro and chaveiro-agent>" >&2
  exit 2
fi
# It loads a job into the login session and writes ~/Library/LaunchAgents: never by accident.
if [[ "${CHAVEIRO_TEST_LAUNCHD:-}" != 1 ]]; then
  echo "skipped: set CHAVEIRO_TEST_LAUNCHD=1 to load the real agent into this login session" >&2
  exit 0
fi

# Idle limits, for a minute with nothing connected. top reports the wakeups of each 30 s
# sample. The agent has no timer that fires while idle (the vault watchers wait for an
# event, the key sweeper sleeps until the next expiry), so a handful is generous and a
# poll loop shows as hundreds. The CPU limit is seconds over the whole minute.
readonly IDLE_WAKEUPS_LIMIT=${CHAVEIRO_IDLE_WAKEUPS_LIMIT:-60}
readonly IDLE_CPU_SECONDS_LIMIT=${CHAVEIRO_IDLE_CPU_SECONDS_LIMIT:-3}

programs=$(cd "$1" && pwd -P)
label=io.github.chaveiro-rs.chaveiro.agent
user_id=$(id -u)
domain=gui/$user_id
target=$domain/$label
plist="$HOME/Library/LaunchAgents/$label.plist"

# /tmp, not $TMPDIR: a socket path has 104 bytes, and pwd -P because /tmp is a link, which
# the CLI resolves in the paths it prints.
scratch=$(mktemp -d /tmp/chaveiro-login.XXXXXX)
scratch=$(cd "$scratch" && pwd -P)
mkdir -p "$scratch/config" "$scratch/state" "$scratch/cache" "$scratch/run" "$scratch/keys"

export CHAVEIRO_CONFIG_DIR=$scratch/config
export CHAVEIRO_STATE_DIR=$scratch/state
export CHAVEIRO_CACHE_DIR=$scratch/cache
export CHAVEIRO_RUNTIME_DIR=$scratch/run
export CHAVEIRO_LANGUAGE=en
export SSH_AUTH_SOCK=$scratch/run/agent.sock
launchd_variables="CHAVEIRO_CONFIG_DIR CHAVEIRO_STATE_DIR CHAVEIRO_CACHE_DIR CHAVEIRO_RUNTIME_DIR CHAVEIRO_LANGUAGE"

cli=$programs/chaveiro
agent=$programs/chaveiro-agent
hand_pid=

# --- Reporting ---------------------------------------------------------------------------

fail() {
  echo "::error::$1"
  exit 1
}

# Groups fold in the job log. GitHub ignores an `endgroup` with no group open.
section() {
  echo "::endgroup::"
  echo "::group::$1"
}

pass() {
  echo "ok: $1"
}

# expect_contains <what> <needle> <text>
expect_contains() {
  if [[ "$3" != *"$2"* ]]; then
    fail "($1): expected it to contain: $2 | received: $3"
  fi
}

# expect_equal <what> <expected> <received>
expect_equal() {
  if [[ "$2" != "$3" ]]; then
    fail "($1): expected $2 | received: $3"
  fi
}

# --- Clean-up ----------------------------------------------------------------------------

cleanup() {
  local status=$?
  set +e
  echo "::endgroup::"
  if [[ $status -ne 0 ]]; then
    echo "::group::diagnostics after a failure"
    echo "--- launchctl print $target"
    launchctl print "$target" 2>&1
    echo "--- $plist"
    cat "$plist" 2>&1
    for log in "$scratch/state/agent.log" "$HOME/Library/Logs/chaveiro/agent.log" "$scratch/hand.log" "$scratch/second.log"; do
      echo "--- $log"
      cat "$log" 2>&1
    done
    echo "--- $scratch/run"
    ls -la "$scratch/run" 2>&1
    echo "::endgroup::"
  fi
  # `stop` first, so the agent wipes its keys and removes its sockets the usual way.
  "$cli" stop > /dev/null 2>&1
  if [[ -n "$hand_pid" ]]; then
    kill "$hand_pid" 2> /dev/null
  fi
  launchctl bootout "$target" > /dev/null 2>&1
  # `launchctl disable` is kept in the user's launchd database, past the job.
  launchctl enable "$target" > /dev/null 2>&1
  rm -f "$plist"
  for name in $launchd_variables; do
    launchctl unsetenv "$name" > /dev/null 2>&1
  done
  rm -rf "$scratch"
  exit "$status"
}
trap cleanup EXIT

# --- Helpers -----------------------------------------------------------------------------

job_description() {
  launchctl print "$target" 2>&1 || true
}

# The pid launchd shows for the job; empty when it has none.
job_pid() {
  job_description | awk '$1 == "pid" && $2 == "=" && !seen { print $3; seen = 1 }'
}

# The pid the agent reports about itself, from `chaveiro status`.
agent_pid() {
  "$cli" status 2>&1 | awk '{ for (i = 1; i < NF; i++) if ($i == "pid" && !seen) { print $(i + 1); seen = 1 } }'
}

agent_answers() {
  "$cli" status > /dev/null 2>&1
}

# wait_for <what> <seconds> <command...>: polls every half second until the command succeeds.
wait_for() {
  local what=$1 seconds=$2 attempt
  shift 2
  for ((attempt = 0; attempt < seconds * 2; attempt++)); do
    if "$@" > /dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  fail "($what): expected it within ${seconds}s | received: it did not happen. launchd says: $(job_description)"
}

job_has_pid() {
  [[ -n "$(job_pid)" ]]
}

job_has_no_pid() {
  [[ -z "$(job_pid)" ]]
}

# Waits for launchd to show the job with a pid and the agent to answer, and prints the pid.
wait_for_running_job() {
  wait_for "$1: the job has a pid" 30 job_has_pid
  wait_for "$1: the agent answers" 30 agent_answers
  job_pid
}

# `ssh-add -l` lists the throwaway key.
key_is_listed() {
  [[ "$(ssh-add -l 2>&1)" == *"$fingerprint"* ]]
}

# A signature from the agent, which needs the key loaded and the gate open. The public key
# file makes ssh-keygen ask the agent for the signature.
agent_signs() {
  # The signature is on standard output; ssh-keygen's "Signing data on standard input" is
  # on standard error.
  [[ "$(echo chaveiro-ci | ssh-keygen -Y sign -n chaveiro-ci -f "$scratch/keys/id_ed25519.pub" 2> /dev/null)" == "-----BEGIN SSH SIGNATURE-----"* ]]
}

# Seconds of CPU time `ps` shows for a process, as H:MM:SS.cc or M:SS.cc.
cpu_seconds() {
  ps -o time= -p "$1" | awk '{ n = split($1, part, ":"); seconds = 0; for (i = 1; i <= n; i++) seconds = seconds * 60 + part[i]; print seconds }'
}

# The exit status of an agent started by hand, which must end by itself; "still running"
# when it does not within 20 s.
second_agent_status() {
  "$1" > "$scratch/second.log" 2>&1 &
  local child=$! attempt code
  for ((attempt = 0; attempt < 40; attempt++)); do
    if ! kill -0 "$child" 2> /dev/null; then
      code=0
      wait "$child" || code=$?
      echo "$code"
      return 0
    fi
    sleep 0.5
  done
  kill -9 "$child" 2> /dev/null || true
  echo "still running"
}

# Whether the agent started by hand still runs.
hand_agent_runs() {
  kill -0 "$hand_pid" 2> /dev/null
}

# --- The job under test ------------------------------------------------------------------

# Never overwrite or boot out a registration that is not ours.
if [[ -e "$plist" ]]; then
  fail "($plist): expected no existing LaunchAgent on this machine | received: a file"
fi
if launchctl print "$target" > /dev/null 2>&1; then
  fail "($target): expected a job that is not loaded | received: loaded"
fi
# The runner has a login session; without one nothing below is meaningful.
if ! launchctl print "$domain" > /dev/null 2>&1; then
  fail "($domain): expected a launchd domain for this user | received: $(launchctl print "$domain" 2>&1)"
fi
for name in $launchd_variables; do
  launchctl setenv "$name" "${!name}"
done

ssh-keygen -q -t ed25519 -N '' -C chaveiro-ci-throwaway -f "$scratch/keys/id_ed25519"
fingerprint=$(ssh-keygen -lf "$scratch/keys/id_ed25519.pub" | awk '{ print $2 }')
cat > "$scratch/config/config.toml" << CONFIG
[keys.throwaway]
path = "$scratch/keys/id_ed25519"
gate = "none"
allow_unencrypted = true
CONFIG

# --- 1. enable ---------------------------------------------------------------------------

section "1. autostart enable"
output=$("$cli" autostart enable 2>&1) || fail "(chaveiro autostart enable): expected success | received: $output"
echo "$output"
expect_contains "autostart enable output" "running now" "$output"
[[ -f "$plist" ]] || fail "($plist): expected the property list after enable | received: none"
plutil -lint "$plist"
pid=$(wait_for_running_job "enable")
pass "launchctl print $target shows pid $pid"
expect_equal "pid the agent reports about itself" "$pid" "$(agent_pid)"
wait_for "ssh-add -l lists the key $fingerprint" 10 key_is_listed
pass "ssh-add -l answers: $(ssh-add -l)"
agent_signs || fail "(signature through the agent): expected an SSH signature | received: $(echo chaveiro-ci | ssh-keygen -Y sign -n chaveiro-ci -f "$scratch/keys/id_ed25519.pub" 2>&1 || true)"
pass "the agent signs with the key"
"$cli" ssh keys || true

# --- 2. enable again ---------------------------------------------------------------------

section "2. autostart enable while the agent runs"
output=$("$cli" autostart enable 2>&1) || fail "(chaveiro autostart enable, again): expected success | received: $output"
echo "$output"
expect_contains "second enable output" "running now" "$output"
expect_equal "pid after a second enable" "$pid" "$(job_pid)"
expect_equal "pid the agent reports after a second enable" "$pid" "$(agent_pid)"
key_is_listed || fail "(ssh-add -l after a second enable): expected $fingerprint | received: $(ssh-add -l 2>&1)"
agent_signs || fail "(signature after a second enable): expected an SSH signature | received: none"
pass "pid $pid unchanged and the key is still served"

# --- 3. moved programs -------------------------------------------------------------------

section "3. moved programs"
moved=$scratch/moved
mkdir -p "$moved"
cp -p "$cli" "$agent" "$moved/"
output=$("$moved/chaveiro" autostart 2>&1)
echo "$output"
expect_contains "autostart after a move names the registered agent" "$agent" "$output"
expect_contains "autostart after a move names the agent beside it" "$moved/chaveiro-agent" "$output"
pass "autostart names both $agent and $moved/chaveiro-agent"

"$moved/chaveiro" autostart enable
registered=$(plutil -extract ProgramArguments.0 raw "$plist")
expect_equal "program in the plist after enable from the moved copy" "$moved/chaveiro-agent" "$registered"
expect_equal "pid after enable from the moved copy" "$pid" "$(job_pid)"
output=$("$moved/chaveiro" autostart 2>&1)
expect_contains "autostart once re-pointed" "starts at login ($moved/chaveiro-agent)" "$output"
pass "enable re-pointed the plist at $moved/chaveiro-agent and left pid $pid running"

# With the old agent stopped, the next enable loads the new plist and launchd runs it.
"$moved/chaveiro" stop
wait_for "the old agent has ended" 15 job_has_no_pid
"$moved/chaveiro" autostart enable
pid=$(wait_for_running_job "enable of the moved agent")
running_command=$(ps -o command= -p "$pid")
expect_contains "program of the job after the old agent stopped" "$moved/chaveiro-agent" "$running_command"
pass "launchd runs the moved agent as pid $pid ($running_command)"

# --- 4. disable --------------------------------------------------------------------------

section "4. autostart disable"
cli=$moved/chaveiro
output=$("$cli" autostart disable 2>&1)
echo "$output"
expect_contains "disable output" "no longer starts at login" "$output"
[[ ! -e "$plist" ]] || fail "($plist): expected it removed by disable | received: still there"
expect_equal "pid after disable" "$pid" "$(job_pid)"
agent_answers || fail "(chaveiro status after disable): expected the agent to answer | received: no answer"
key_is_listed || fail "(ssh-add -l after disable): expected $fingerprint | received: $(ssh-add -l 2>&1)"
output=$("$cli" autostart 2>&1)
expect_contains "autostart after disable" "does not start at login" "$output"
pass "plist gone, agent pid $pid still running and serving the key"

"$cli" stop
wait_for "the agent ends after stop" 15 job_has_no_pid
# launchd throttles a respawn to every 10 s; wait past that to see that none comes.
sleep 12
[[ -z "$(job_pid)" ]] || fail "(job after disable and stop): expected no process | received: pid $(job_pid)"
if agent_answers; then
  fail "(chaveiro status after disable and stop): expected no agent | received: it answers"
fi
pass "nothing relaunched the agent in 12 s with no plist"
launchctl bootout "$target" > /dev/null 2>&1 || true

# --- 5. launchctl disable ----------------------------------------------------------------

section "5. launchctl disable"
"$cli" autostart enable
pid=$(wait_for_running_job "enable before launchctl disable")
launchctl disable "$target"
output=$("$cli" autostart 2>&1)
echo "$output"
expect_contains "autostart under launchctl disable" "does not start at login" "$output"
disabled_list=$(launchctl print-disabled "$domain")
expect_contains "launchctl print-disabled" "\"$label\" => disabled" "$disabled_list"
pass "autostart says the agent does not start at login while launchd has it disabled"
output=$("$cli" autostart enable 2>&1)
echo "$output"
expect_contains "enable under launchctl disable" "running now" "$output"
output=$("$cli" autostart 2>&1)
expect_contains "autostart after enable cleared the override" "starts at login" "$output"
disabled_list=$(launchctl print-disabled "$domain")
if [[ "$disabled_list" == *"\"$label\" => disabled"* ]]; then
  fail "(launchctl print-disabled after enable): expected $label enabled | received: $disabled_list"
fi
expect_equal "pid after enable under launchctl disable" "$pid" "$(job_pid)"
pass "enable cleared the override and left pid $pid alone"

# --- 6. crash and stop -------------------------------------------------------------------

section "6. kill -SEGV, then chaveiro stop"
crashed=$pid
kill -SEGV "$crashed"
# Rust's runtime installs a SIGSEGV handler to report stack overflows. For a signal that
# did not come from a fault on the stack guard it restores the default action and returns,
# so a `kill -SEGV` from outside is absorbed once and the process carries on. The second
# one has the default action and ends it, as a real fault would at once.
sleep 2
if kill -0 "$crashed" 2> /dev/null; then
  echo "pid $crashed absorbed the first SIGSEGV; sending a second"
  kill -SEGV "$crashed"
fi
# A crash is restarted after launchd's 10 s throttle at the earliest.
restarted() {
  local now
  now=$(job_pid)
  [[ -n "$now" && "$now" != "$crashed" ]]
}
wait_for "launchd restarts the agent after SIGSEGV" 60 restarted
pid=$(wait_for_running_job "restart after SIGSEGV")
pass "SIGSEGV killed pid $crashed; launchd started pid $pid, which answers"
key_is_listed || fail "(ssh-add -l after the restart): expected $fingerprint | received: $(ssh-add -l 2>&1)"

"$cli" stop
wait_for "the agent ends after stop" 15 job_has_no_pid
sleep 12
[[ -z "$(job_pid)" ]] || fail "(job after stop): expected no restart | received: pid $(job_pid)"
if agent_answers; then
  fail "(chaveiro status after stop): expected no agent | received: it answers"
fi
pass "chaveiro stop ended pid $pid and launchd did not restart it in 12 s"

# --- 7. a second agent -------------------------------------------------------------------

section "7. a second agent"
"$cli" autostart enable
pid=$(wait_for_running_job "enable before the second agent")
code=$(second_agent_status "$agent")
expect_equal "exit status of an agent started by hand beside the launchd copy" 3 "$code"
expect_equal "pid of the launchd copy after the hand-started one exited" "$pid" "$(job_pid)"
agent_answers || fail "(chaveiro status after the second agent): expected the launchd copy to answer | received: no answer"
pass "the agent by hand exited $code and left launchd's pid $pid running"

# The other way round: the launchd copy is the second one. `Crashed` keeps launchd from
# starting it again after exit 3, which a `SuccessfulExit` rule would do every 10 s.
"$cli" stop
wait_for "the launchd copy ends" 15 job_has_no_pid
"$agent" > "$scratch/hand.log" 2>&1 &
hand_pid=$!
wait_for "the agent by hand answers" 15 agent_answers
output=$("$cli" autostart enable 2>&1)
echo "$output"
exited_with_3() {
  [[ "$(job_description)" == *"last exit code = 3"* ]]
}
wait_for "the launchd copy exits 3 beside the agent by hand" 30 exited_with_3
sleep 15
description=$(job_description)
echo "$description" | awk '/runs =|last exit code|state =|pid =/'
[[ -z "$(job_pid)" ]] || fail "(launchd copy beside an agent by hand): expected it not to run again | received: pid $(job_pid)"
expect_contains "runs of the launchd copy" "runs = 1" "$description"
hand_agent_runs || fail "(agent by hand): expected it to still run | received: it ended. $(cat "$scratch/hand.log")"
agent_answers || fail "(chaveiro status beside the exited launchd copy): expected the agent by hand to answer | received: no answer"
pass "the launchd copy exited 3 once (runs = 1) and was not started again in 15 s"
"$cli" stop
wait "$hand_pid" || true
hand_pid=

# --- 8. idle -----------------------------------------------------------------------------

section "8. idle wakeups and CPU"
"$cli" autostart enable
pid=$(wait_for_running_job "enable before the idle measurement")
sleep 5
cpu_before=$(cpu_seconds "$pid")
# Three samples, 30 s apart: the first only shows the counters, the next two are the
# wakeups of each half minute.
top_output=$(top -l 3 -s 30 -pid "$pid" -stats pid,idlew,cpu,command)
echo "$top_output"
cpu_after=$(cpu_seconds "$pid")
samples=$(echo "$top_output" | awk -v pid="$pid" '$1 == pid { gsub(/[^0-9]/, "", $2); print $2 }')
sample_count=$(echo "$samples" | wc -l | tr -d ' ')
expect_equal "samples of idle wakeups for pid $pid" 3 "$sample_count"
index=0
while read -r wakeups; do
  index=$((index + 1))
  if [[ $index -gt 1 && "$wakeups" -gt "$IDLE_WAKEUPS_LIMIT" ]]; then
    fail "(idle wakeups of the agent, sample $index of 30 s): expected at most $IDLE_WAKEUPS_LIMIT | received: $wakeups"
  fi
done <<< "$samples"
cpu_used=$(awk -v before="$cpu_before" -v after="$cpu_after" 'BEGIN { print after - before }')
if awk -v used="$cpu_used" -v limit="$IDLE_CPU_SECONDS_LIMIT" 'BEGIN { exit !(used > limit) }'; then
  fail "(CPU time of the idle agent over 60 s): expected at most ${IDLE_CPU_SECONDS_LIMIT}s | received: ${cpu_used}s"
fi
pass "idle wakeups per 30 s sample: $(echo "$samples" | paste -s -d ' ' -) (limit $IDLE_WAKEUPS_LIMIT after the first); CPU ${cpu_used}s over 60 s (limit ${IDLE_CPU_SECONDS_LIMIT}s)"

section "done"
echo "every check passed"
