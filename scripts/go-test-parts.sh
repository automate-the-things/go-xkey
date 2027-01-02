#!/usr/bin/env bash
# go-test-parts.sh: run `go test` over packages and parts of packages, and
# write one coverage profile (go-xkey #119).
#
#   go-test-parts.sh COVERAGE_FILE GO-TEST-COMMAND... -- WORD...
#       runs the command for the words. A word is a package, or one part of a
#       package below, written <import path>@<part>/<parts>. The plain
#       packages run first, in one `go test`; then each part runs in a
#       `go test` of its own. A run that fails does not stop the runs after
#       it, and the exit status is 1 when any failed.
#   go-test-parts.sh --packages
#       prints each split package and its number of parts, one per line;
#       scripts/ci-test-shard.sh deals the parts to the shards.
#   go-test-parts.sh --select WORD
#       prints the flag and the pattern that select the tests of a part.
#
# go test's time limit is per package and run, so a package too slow for one
# run on a slow runner is split here. The Makefile's test and coverage-profile
# targets call this script only when GO_TEST_PKGS holds a part.
set -euo pipefail

die() {
  echo "error: $*" >&2
  exit 2
}

# The packages that run in parts, by their directory in the module.
SPLIT='pkg/gui/services pkg/gui cmd/xkey/cmd'

# patterns PACKAGE sets PATTERNS to the package's patterns on the top-level
# test name, or to none for a package that has no parts. Part i runs the i-th
# pattern (-run); one more part, the last, runs every name that none of them
# matches (-skip), so a new test, example or fuzz seed always has a part. No
# name may match two patterns. They are chosen so that the parts take about
# the same time; scripts/ci-test-shard.test.sh holds them to the rest.
patterns() {
  PATTERNS=()
  case /$1 in
    */pkg/gui/services) PATTERNS=('^Test[A-E]' '^Test[F-O]' '^TestSe') ;;
    */pkg/gui) PATTERNS=('^TestApp_Startup_' '^TestApp_(F|StartupR)' '^TestApp_[A-EG-RU-Z]') ;;
    */cmd/xkey/cmd) PATTERNS=('^Test[A-FP]' '^Test([G-MT-Z]|S[^h])' '^Test(N|Run[PT])' '^TestSh') ;;
  esac
}

# parse WORD sets PKG, and FLAG and PATTERN of a part. It refuses a part that
# the table above does not have.
parse() {
  local part parts
  PKG=${1%@*}
  part=${1##*@}
  parts=${part#*/}
  part=${part%%/*}
  patterns "$PKG"
  [ "${#PATTERNS[@]}" -gt 0 ] || die "$1: $PKG has no parts"
  [ "$parts" = $((${#PATTERNS[@]} + 1)) ] || die "$1: $PKG has $((${#PATTERNS[@]} + 1)) parts"
  case $part in "" | 0* | *[!0-9]*) die "$1: the part must be 1 to $parts" ;; esac
  [ "$part" -le "$parts" ] || die "$1: the part must be 1 to $parts"
  if [ "$part" -lt "$parts" ]; then
    FLAG=-run
    PATTERN=${PATTERNS[part - 1]}
  else
    FLAG=-skip
    PATTERN=$(IFS='|' && printf '%s' "${PATTERNS[*]}")
  fi
}

case ${1:-} in
  --packages)
    for pkg in $SPLIT; do
      patterns "$pkg"
      echo "$pkg $((${#PATTERNS[@]} + 1))"
    done
    exit 0
    ;;
  --select)
    [ "$#" -eq 2 ] || die "usage: $0 --select WORD"
    parse "$2"
    echo "$FLAG $PATTERN"
    exit 0
    ;;
esac

usage="usage: $0 COVERAGE_FILE GO-TEST-COMMAND... -- WORD..."
[ "$#" -ge 4 ] || die "$usage"
profile=$1
shift
cmd=()
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
  cmd+=("$1")
  shift
done
[ "$#" -ge 2 ] && [ "${#cmd[@]}" -gt 0 ] && [ -n "$profile" ] || die "$usage"
shift

# Every word is checked before the first test runs.
plain=()
parts=()
for word in "$@"; do
  case $word in
    *@*)
      parse "$word"
      parts+=("$word")
      ;;
    *) plain+=("$word") ;;
  esac
done

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
: >"${work:?}/body"
failed=''

# run NAME ARG... runs the command with the arguments, and adds the lines of
# its profile to the body. A run that does not build leaves no profile.
run() {
  local name=$1
  shift
  rm -f "${work:?}/run.out"
  "${cmd[@]}" -coverprofile="$work/run.out" -covermode=atomic "$@" || failed="$failed $name"
  if [ -f "$work/run.out" ]; then
    tail -n +2 "$work/run.out" >>"${work:?}/body"
  fi
}

if [ "${#plain[@]}" -gt 0 ]; then
  run "the whole packages" "${plain[@]}"
fi
for word in ${parts[@]+"${parts[@]}"}; do
  parse "$word"
  echo "$word: $FLAG '$PATTERN'"
  run "$word" "$FLAG" "$PATTERN" "$PKG"
done

{
  echo 'mode: atomic'
  cat "${work:?}/body"
} >"${profile:?}"
if [ -n "$failed" ]; then
  echo "error: go test failed for:$failed" >&2
  exit 1
fi
