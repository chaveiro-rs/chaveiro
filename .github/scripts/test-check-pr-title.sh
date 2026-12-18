#!/usr/bin/env bash
# Tests check-pr-title.sh: the titles git-cliff reads pass, and each free-form or malformed
# one fails with the message that names it.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
check="$here/check-pr-title.sh"
failures=0

expect_accepted() {
  local output
  if output=$("$check" "$1" 2>&1); then
    echo "ok   accepted: $1"
  else
    echo "FAIL (accepted title): expected it accepted | received: $output"
    failures=$((failures + 1))
  fi
}

expect_rejected() {
  local output
  if output=$("$check" "$1" 2>&1); then
    echo "FAIL (rejected title): expected '$1' rejected | received: accepted"
    failures=$((failures + 1))
  elif [[ "$output" != *"(pull request title): expected type(scope): description"*"received: $1" ]]; then
    echo "FAIL (rejection message for '$1'): expected the title named | received: $output"
    failures=$((failures + 1))
  else
    echo "ok   rejected: $1"
  fi
}

expect_accepted "feat: add the changelog"
expect_accepted "fix(agent): keep the lock on sleep"
expect_accepted "feat(prompt-proto)!: rename the request"
expect_accepted "chore(deps): bump serde from 1.0.1 to 1.0.2"
expect_accepted "ci: check the pull request title"
expect_accepted "docs(release/signing): list the changelog step"
for type in feat fix perf refactor docs revert chore ci build test style; do
  expect_accepted "$type: a change"
done

expect_rejected "Add a changelog"
expect_rejected "Fix: capitalised type"
expect_rejected "feature: unknown type"
expect_rejected "feat add the changelog"
expect_rejected "feat:no space"
expect_rejected "feat: "
expect_rejected "feat(): empty scope"
expect_rejected "feat(agent: unclosed scope"
expect_rejected ""

if "$check" > /dev/null 2>&1; then
  echo "FAIL (no argument): expected a usage error | received: accepted"
  failures=$((failures + 1))
fi

if [[ "$failures" -ne 0 ]]; then
  echo "$failures case(s) failed"
  exit 1
fi
