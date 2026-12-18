#!/usr/bin/env bash
# Checks that a pull request title is a Conventional Commits subject: `check-pr-title.sh <title>`.
#
# A squash merge takes the subject of the commit from the title, and git-cliff builds the
# changelog from those subjects (cliff.toml has `require_conventional`, so a free-form one
# would fail the release notes). The types are the ones cliff.toml's commit_parsers group
# or skip; the scope and `!` for a breaking change are optional.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: check-pr-title.sh <title>" >&2
  exit 2
fi
title=$1

pattern='^(feat|fix|perf|refactor|docs|revert|chore|ci|build|test|style)(\([A-Za-z0-9_./,-]+\))?!?: [^ ]'
if [[ ! "$title" =~ $pattern ]]; then
  echo "::error::(pull request title): expected type(scope): description, with a type of feat, fix, perf, refactor, docs, revert, chore, ci, build, test or style | received: $title"
  exit 1
fi
