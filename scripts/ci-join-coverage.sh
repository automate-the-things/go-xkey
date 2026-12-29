#!/usr/bin/env bash
# ci-join-coverage.sh: join the coverage profiles of the unit-test shards
# into the one profile a single `make coverage` run writes (go-xkey #19,
# #119). ci.yml's image-coverage job runs it from the checkout, before
# `make coverage-check`.
#
# Reads:
#   RUNNER_TEMP     holds coverage-shards/coverage-shard-<shard>-<attempt>/,
#                   each with shard-<shard>.out (a profile) or
#                   shard-<shard>.scoped (the marker of a scoped run)
#   CI_TEST_SHARDS  the number of shards
#   GITHUB_OUTPUT   gets scoped=true when every shard was scoped
# Writes build/coverage/coverage.out, unless the shards were scoped.
#
# A re-run takes each shard's newest attempt, the one with the highest
# number; a directory with anything but a number after the shard is no
# attempt. A shard with neither a profile nor a marker fails the join, and so
# do a shard with both and shards of both kinds: the threshold never reads
# part of the suite, and one marker never skips it for the shards that ran in
# full.
set -euo pipefail

case $CI_TEST_SHARDS in "" | 0 | *[!0-9]*) echo "::error::CI_TEST_SHARDS must be a positive integer: $CI_TEST_SHARDS"; exit 1 ;; esac

d="$RUNNER_TEMP/coverage-shards"
body="$RUNNER_TEMP/coverage-body"

# newest_attempt SHARD prints the directory of the shard's highest attempt,
# or nothing when it has none.
newest_attempt() {
  local dir n newest='' max=-1
  for dir in "$d/coverage-shard-$1-"*/; do
    dir=${dir%/}
    n=${dir#"$d/coverage-shard-$1-"}
    case $n in "" | *[!0-9]*) continue ;; esac
    if [ "$n" -gt "$max" ]; then
      max=$n
      newest=$dir
    fi
  done
  printf '%s' "$newest"
}

mkdir -p build/coverage
: > "$body"
scoped=''
full=''
for i in $(seq 1 "$CI_TEST_SHARDS"); do
  a=$(newest_attempt "$i")
  if [ -n "$a" ] && [ -f "$a/shard-$i.scoped" ] && [ -f "$a/shard-$i.out" ]; then
    echo "::error::both a scoped marker and a coverage profile from unit-test shard $i/$CI_TEST_SHARDS"
    exit 1
  elif [ -n "$a" ] && [ -f "$a/shard-$i.scoped" ]; then
    scoped="$scoped $i"
  elif [ -n "$a" ] && [ -f "$a/shard-$i.out" ] && head -n 1 "$a/shard-$i.out" | grep -qx 'mode: atomic'; then
    tail -n +2 "$a/shard-$i.out" >> "$body"
    full="$full $i"
  else
    echo "::error::no coverage profile from unit-test shard $i/$CI_TEST_SHARDS"
    exit 1
  fi
done
if [ -n "$scoped" ] && [ -n "$full" ]; then
  echo "::error::the unit-test shards disagree: scoped marker from shard(s)$scoped, full coverage profile from shard(s)$full"
  exit 1
fi
if [ -n "$scoped" ]; then
  echo "scoped pull request: the shards tested the affected packages; the merge queue run applies COVERAGE_THRESHOLD to every package"
  echo "scoped=true" >> "$GITHUB_OUTPUT"
  exit 0
fi
{ echo 'mode: atomic'; cat "$body"; } > build/coverage/coverage.out
echo "joined $CI_TEST_SHARDS shard profiles: $(wc -l < build/coverage/coverage.out) lines"
