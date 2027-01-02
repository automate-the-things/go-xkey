#!/usr/bin/env bash
#
# Self-test of the coverage gate of the sharded unit suite (#119):
#   - scripts/ci-join-coverage.sh, on fixture artifacts in a temporary
#     directory: complete, missing, malformed, re-run, scoped and mixed
#     shards;
#   - `make -n coverage-profile` of this repository's Makefile: the flags the
#     shards run the suite with;
#   - `make coverage-check` of this repository's Makefile, on fixture
#     profiles: an empty total, and totals below, at and above the threshold;
#   - `make print-coverage-threshold`: the Makefile's own threshold;
#   - scripts/ci-affected.py select, on a fixture module: only a pull request
#     whose every file has a place is scoped;
#   - its own setup: it stops when it cannot make its directories.
# No network, and nothing is written to the checkout.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/scripts/ci-join-coverage.sh"
SELF="$ROOT/scripts/ci-join-coverage.test.sh"
set +e
# Every run makes every check: there is no argument to choose some.
if [ $# -gt 0 ]; then
	echo "error: unknown argument: $*" >&2
	exit 2
fi
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# has NAME TEXT: the last run's output contains TEXT.
has() { case $OUT in *"$2"*) ok "$1" ;; *) no "$1" "output with: $2" "$OUT" ;; esac; }
section() { printf '\n%s\n' "$1"; }

# `make lint-gates` exports its own flags and overrides; the makes below
# start without them.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEOVERRIDES MAKELEVEL GO_TEST_PKGS
unset COVERAGE_FILE COVERAGE_HTML COVERAGE_THRESHOLD
export GOTOOLCHAIN=local GOPROXY=off

# workdir makes WORK, which holds every case, and removes it on exit. Without
# it, a case would write under / or in the current directory.
workdir() {
	WORK=$(mktemp -d) || { echo "error: cannot make the work directory" >&2; exit 1; }
	trap 'rm -rf "$WORK"' EXIT
}
workdir

# --- scripts/ci-join-coverage.sh ---------------------------------------------

# fresh NAME starts a case: its own RUNNER_TEMP, checkout and GITHUB_OUTPUT.
fresh() {
	section "$1"
	if ! { CASE=$(mktemp -d "$WORK/case-XXXXXX") &&
		mkdir -p "$CASE/temp/coverage-shards" "$CASE/checkout" &&
		: >"$CASE/output"; }; then
		echo "error: cannot make the directory of the case: $1" >&2
		exit 1
	fi
}
# must COMMAND... runs a command that makes a fixture, and stops the self-test
# when it fails: a check of a fixture that is not there can pass. Never call it
# in a command substitution, where exit ends only the subshell.
must() {
	"$@" && return
	echo "error: cannot make a fixture: $*" >&2
	exit 1
}
# put FILE LINE... writes the lines, or an empty file without any.
# shellcheck disable=SC2329 # must calls it
put() {
	local file=$1
	shift
	if [ $# -gt 0 ]; then printf '%s\n' "$@"; fi >"$file"
}
# artifact SHARD ATTEMPT makes the artifact's directory and sets DIR to it.
artifact() {
	DIR="$CASE/temp/coverage-shards/coverage-shard-$1-$2"
	must mkdir -p "$DIR"
}
# line SHARD ATTEMPT N prints a profile line only that artifact has.
line() { printf 'example.test/m/s%s/attempt%s.go:%s.1,%s.9 1 1\n' "$1" "$2" "$3" "$3"; }
# profile SHARD ATTEMPT adds a full profile of two lines.
profile() {
	artifact "$1" "$2"
	must put "$DIR/shard-$1.out" 'mode: atomic' "$(line "$1" "$2" 1)" "$(line "$1" "$2" 2)"
}
# marker SHARD ATTEMPT adds a scoped marker.
marker() {
	artifact "$1" "$2"
	must put "$DIR/shard-$1.scoped" scoped
}
# join SHARDS runs the script and sets OUT and RC.
join() {
	OUT=$(cd "$CASE/checkout" && RUNNER_TEMP="$CASE/temp" CI_TEST_SHARDS="$1" GITHUB_OUTPUT="$CASE/output" "$SCRIPT" 2>&1)
	RC=$?
}
# no_profile: the join left no joined profile, not even an empty one.
no_profile() {
	local file="$CASE/checkout/build/coverage/coverage.out"
	if test ! -e "$file"; then
		ok "writes no joined profile"
	else
		no "writes no joined profile" "no file" "$(ls -ld "$file")"
	fi
}
joined() { cat "$CASE/checkout/build/coverage/coverage.out" 2>/dev/null; }
output() { cat "$CASE/output"; }
# refused SHARD SHARDS: the join failed, named the shard, and left neither a
# profile nor an output.
refused() {
	eq "exits 1" 1 "$RC"
	has "names shard $1" "::error::no coverage profile from unit-test shard $1/$2"
	no_profile
	eq "writes no output" "" "$(output)"
}

fresh "complete profiles"
for i in 1 2 3 4; do profile "$i" 1; done
join 4
eq "exits 0" 0 "$RC"
eq "one mode line, first, then every line of every shard" \
	"$(echo 'mode: atomic'; for i in 1 2 3 4; do line "$i" 1 1; line "$i" 1 2; done)" "$(joined)"
has "reports the joined lines" "joined 4 shard profiles: 9 lines"
eq "never writes scoped" "" "$(output)"

fresh "a shard with a profile of no statements"
profile 1 1
artifact 2 1
must put "$DIR/shard-2.out" 'mode: atomic'
join 2
eq "exits 0" 0 "$RC"
eq "joins the other shard" "$(echo 'mode: atomic'; line 1 1 1; line 1 1 2)" "$(joined)"

fresh "a shard without a directory"
profile 1 1
profile 3 1
join 3
refused 2 3

fresh "no artifact at all"
must rmdir "$CASE/temp/coverage-shards"
join 2
refused 1 2

fresh "a shard without a profile"
profile 1 1
artifact 2 1
join 2
refused 2 2

fresh "a shard with an empty profile"
profile 1 1
artifact 2 1
must put "$DIR/shard-2.out"
join 2
refused 2 2

fresh "a shard without the mode line"
profile 1 1
artifact 2 1
must put "$DIR/shard-2.out" "$(line 2 1 1)"
join 2
refused 2 2

fresh "a shard of another mode"
profile 1 1
artifact 2 1
must put "$DIR/shard-2.out" 'mode: set' "$(line 2 1 1)"
join 2
refused 2 2

fresh "a scoped shard beside a missing one"
marker 1 1
join 2
refused 2 2

for pair in "1 2" "9 10"; do
	read -r old new <<<"$pair"
	fresh "attempts $old and $new of shard 1"
	profile 1 "$old"
	profile 1 "$new"
	profile 2 "$old"
	join 2
	eq "exits 0" 0 "$RC"
	eq "takes attempt $new of shard 1, and the only one of shard 2" \
		"$(echo 'mode: atomic'; line 1 "$new" 1; line 1 "$new" 2; line 2 "$old" 1; line 2 "$old" 2)" "$(joined)"
done

fresh "a directory with another suffix beside attempt 10 of shard 1"
profile 1 10
profile 1 extra-11
join 1
eq "exits 0" 0 "$RC"
eq "takes attempt 10" "$(echo 'mode: atomic'; line 1 10 1; line 1 10 2)" "$(joined)"

fresh "a newest attempt without a profile"
profile 1 9
artifact 1 10
join 1
refused 1 1

fresh "ten shards: shard 1 is not shard 10"
for i in 2 3 4 5 6 7 8 9 10; do profile "$i" 1; done
join 10
refused 1 10

fresh "every shard scoped"
for i in 1 2 3; do marker "$i" 1; done
join 3
eq "exits 0" 0 "$RC"
eq "writes scoped=true" "scoped=true" "$(output)"
no_profile

for scoped in 1 2 3; do
	fresh "shard $scoped scoped, the others in full"
	full=
	for i in 1 2 3; do
		if [ "$i" = "$scoped" ]; then marker "$i" 1; else profile "$i" 1; full="$full $i"; fi
	done
	join 3
	eq "exits 1" 1 "$RC"
	has "names the shards of each kind" "scoped marker from shard(s) $scoped, full coverage profile from shard(s)$full"
	eq "writes no output" "" "$(output)"
	no_profile
done

# The other shard is of one kind or the other, so neither can decide for the
# shard with both files.
for other in marker profile; do
	fresh "shard 2 with both a marker and a profile, shard 1 with a $other"
	"$other" 1 1
	marker 2 1
	profile 2 1
	join 2
	eq "exits 1" 1 "$RC"
	has "names the shard" "::error::both a scoped marker and a coverage profile from unit-test shard 2/2"
	eq "writes no output" "" "$(output)"
	no_profile
done

fresh "both files in an older attempt only"
marker 1 1
profile 1 1
profile 1 2
join 1
eq "exits 0" 0 "$RC"
eq "takes attempt 2" "$(echo 'mode: atomic'; line 1 2 1; line 1 2 2)" "$(joined)"

for shards in "" 0 four; do
	fresh "CI_TEST_SHARDS='$shards'"
	join "$shards"
	eq "exits 1" 1 "$RC"
	no_profile
done

# --- the setup of this self-test ---------------------------------------------

# outside lists what a run with an empty work or case directory would make.
outside() { ls -dl --time-style=full-iso /src /bin/go /check.out /case-* /temp /checkout /output 2>&1; }
# setup TMPDIR COMMAND... runs the command in a subshell, from an empty
# directory and with the stand-ins of $CASE/bin first in PATH. RC is 3 when
# the command came back, and else the status it exited with.
setup() {
	local tmp=$1 before
	shift
	must mkdir -p "$CASE/bin" "$CASE/cwd"
	before=$(outside)
	OUT=$(
		cd "$CASE/cwd" || exit
		export PATH="$CASE/bin:$PATH" TMPDIR="$tmp"
		{ "$@"; exit 3; } 2>&1
	)
	RC=$?
	eq "makes no file outside its work directory" "$before" "$(outside)"
	eq "makes no file in the current directory" "" "$(ls -A "$CASE/cwd")"
}
# stand_in COMMAND PATTERN: a COMMAND that fails when its arguments match.
stand_in() {
	must mkdir -p "$CASE/bin"
	must put "$CASE/bin/$1" '#!/bin/sh' "case \"\$*\" in $2) exit 1 ;; esac" "exec $(command -v "$1") \"\$@\""
	must chmod +x "$CASE/bin/$1"
}
# first_case [FIXTURE] sets up as the start of this file does: the work
# directory, a case, and a FIXTURE that is blocked by a file where its
# directory goes, or the reverse, which stops root too.
# shellcheck disable=SC2329 # setup calls it
first_case() {
	workdir
	fresh "setup only"
	local blocked="$CASE/temp/coverage-shards/coverage-shard-1-1"
	case ${1:-} in
	artifact) must put "$blocked"; artifact 1 1 ;;
	profile) must mkdir -p "$blocked/shard-1.out"; profile 1 1 ;;
	marker) must mkdir -p "$blocked/shard-1.scoped"; marker 1 1 ;;
	rmdir) must put "$blocked"; must rmdir "$CASE/temp/coverage-shards" ;;
	esac
}

fresh "setup: both directories can be made"
must mkdir "$CASE/tmp"
setup "$CASE/tmp" first_case
eq "reaches its first case" 3 "$RC"
eq "removes its work directory" "" "$(ls -A "$CASE/tmp")"

# On its own: the case after it would fail too, and hide that it went on.
fresh "setup: no work directory"
setup "$CASE/missing" workdir
eq "exits 1" 1 "$RC"
has "says why" "error: cannot make the work directory"

fresh "setup: mktemp fails for a case"
must mkdir "$CASE/tmp"
stand_in mktemp '*/case-*'
setup "$CASE/tmp" first_case
eq "exits 1" 1 "$RC"
has "says why" "error: cannot make the directory of the case: setup only"

fresh "setup: mkdir fails for a case"
must mkdir "$CASE/tmp"
stand_in mkdir '*/checkout*'
setup "$CASE/tmp" first_case
eq "exits 1" 1 "$RC"
has "says why" "error: cannot make the directory of the case: setup only"

for pair in "artifact mkdir" "profile put" "marker put" "rmdir rmdir"; do
	read -r fixture command <<<"$pair"
	fresh "setup: a fixture cannot be made: $fixture"
	must mkdir "$CASE/tmp"
	setup "$CASE/tmp" first_case "$fixture"
	eq "exits 1" 1 "$RC"
	has "says why" "error: cannot make a fixture: $command "
	eq "removes its work directory" "" "$(ls -A "$CASE/tmp")"
done

fresh "setup: an unknown argument"
must mkdir "$CASE/tmp"
setup "$CASE/tmp" exec bash "$SELF" --setup
eq "exits 2" 2 "$RC"
has "says why" "error: unknown argument: --setup"

# A run without an argument would run this check again, so its first artifact
# fails, which ends it. The checks above show that this does end a run; without
# them the runs could go on for ever.
fresh "setup: a variable does not cut a run short"
if [ "$FAIL" -eq 0 ]; then
	must mkdir "$CASE/tmp"
	stand_in mkdir '*/coverage-shard-*'
	CI_JOIN_TEST_SETUP_ONLY=1 setup "$CASE/tmp" exec bash "$SELF"
	eq "gets to its first artifact" 1 "$RC"
	has "in the first case" "complete profiles"
	has "and stops there" "error: cannot make a fixture: mkdir"
else
	no "runs when all checks above pass" "0 failed" "$FAIL failed"
fi

# --- make coverage-profile ---------------------------------------------------

# The command is only printed. Its lines are joined, so each argument has a
# space on both sides and is compared whole.
section "coverage-profile: how the suite runs"
OUT=$(make --no-print-directory -C "$ROOT" -n coverage-profile GO_TEST_PKGS=./x 2>&1)
eq "make prints the command" 0 "$?"
OUT=" $(printf '%s' "$OUT" | tr '\\\n\t' '   ') "
has "with the race detector" " -race "
has "in atomic mode, as the race detector and the join need" " -covermode=atomic "
has "writes the profile the shards hand over" " -coverprofile=build/coverage/coverage.out "
has "over the packages it is given" " ./x "

# A stand-in go logs each run and writes a profile of one line, so the parts
# run through the Makefile without the real packages.
section "coverage-profile and test: parts of a package"
must mkdir -p "$WORK/bin"
# shellcheck disable=SC2016 # expands in the stand-in, not here
must put "$WORK/bin/gotest" '#!/bin/sh' 'echo "$*" >>"$GO_LOG"' \
	'for a in "$@"; do case $a in -coverprofile=*) printf "mode: atomic\nf.go:1.1,2.2 1 1\n" >"${a#*=}" ;; esac; done'
must chmod +x "$WORK/bin/gotest"
export GO_LOG="$WORK/go.log"
for target in coverage-profile test; do
	rm -f "${GO_LOG:?}"
	OUT=$(make --no-print-directory -C "$ROOT" "$target" GO="$WORK/bin/gotest" COVERAGE_DIR="$WORK/cover" \
		GO_TEST_PKGS='./x m/cmd/xkey/cmd@1/4 ./y m/cmd/xkey/cmd@4/4' 2>&1)
	eq "$target passes" 0 "$?"
	OUT=$(grep '^test ' "$GO_LOG")
	eq "$target: one run for the plain packages, one for each part" 3 "$(printf '%s\n' "$OUT" | wc -l)"
	eq "$target: every run has the race detector and atomic mode" 3 "$(printf '%s\n' "$OUT" | grep -e ' -race ' | grep -c -e ' -covermode=atomic ')"
	eq "$target: the plain packages run together" 1 "$(printf '%s\n' "$OUT" | grep -c -e ' ./x ./y$')"
	eq "$target: part 1 runs a pattern" 1 "$(printf '%s\n' "$OUT" | grep -c -e ' -run [^ ]* m/cmd/xkey/cmd$')"
	eq "$target: part 4 leaves the patterns out" 1 "$(printf '%s\n' "$OUT" | grep -c -e ' -skip [^ ]* m/cmd/xkey/cmd$')"
	eq "$target: one profile with one mode line" "$(printf 'mode: atomic\nf.go:1.1,2.2 1 1\nf.go:1.1,2.2 1 1\nf.go:1.1,2.2 1 1')" "$(cat "$WORK/cover/coverage.out")"
done

# --- make coverage-check -----------------------------------------------------

# Two functions; a profile gives each any number of statements. The profile
# names the file by its absolute path, so cover needs no module.
SRC="$WORK/src/f.go"
must mkdir -p "$WORK/src" "$WORK/bin"
must put "$SRC" 'package f' '' 'func A() {' '}' '' 'func B() {' '}'

# check COVERED MISSED [VAR=VALUE...] runs this repository's coverage-check
# on such a profile, against 90, and sets OUT and RC.
check() {
	must put "$WORK/check.out" 'mode: atomic' "$SRC:3.10,4.2 $1 1" "$SRC:6.10,7.2 $2 0"
	shift 2
	run_check "$@"
}
run_check() {
	OUT=$(make --no-print-directory -C "$ROOT" coverage-check COVERAGE_FILE="$WORK/check.out" \
		COVERAGE_HTML="$WORK/check.html" COVERAGE_THRESHOLD=90 "$@" 2>&1)
	RC=$?
}
# below TOTAL: the check failed, and because of the total.
below() {
	if [ "$RC" -ne 0 ]; then ok "fails"; else no "fails" "non-zero" "$RC"; fi
	has "says the total is below the threshold" "coverage $1% is below COVERAGE_THRESHOLD 90%"
}

# The checks below pass 90 themselves, so the Makefile's own value is read here.
section "print-coverage-threshold"
eq "the Makefile's threshold is 90" 90 "$(make -s --no-print-directory -C "$ROOT" print-coverage-threshold 2>&1)"

section "coverage-check: a total at the threshold"
check 90 10
eq "passes" 0 "$RC"
has "read the total" "total coverage: 90.0% (threshold 90%)"

section "coverage-check: a total above the threshold"
check 10 0
eq "passes: compared as numbers, 100.0 is not below 90" 0 "$RC"
has "read the total" "total coverage: 100.0% (threshold 90%)"

section "coverage-check: a total just below the threshold"
check 899 101
below 89.9

section "coverage-check: a total compared as a number"
check 95 905
below 9.5

section "coverage-check: a profile with only its mode line"
must put "$WORK/check.out" 'mode: atomic'
run_check
below 0.0

# The parts of one package each name every block of it, from different shards.
# A block that any part covers is covered, wherever that part comes in the
# join; one that no part covers is missed, and is counted once.
fresh "a package in parts: a block is covered when any part covers it"
for i in 1 2 3; do
	artifact "$i" 1
	a=0 b=0
	[ "$i" -ne 1 ] || a=2
	[ "$i" -ne 3 ] || b=1
	must put "$DIR/shard-$i.out" 'mode: atomic' "$SRC:3.10,4.2 80 $a" "$SRC:6.10,7.2 15 $b" "$SRC:8.1,9.2 5 0"
done
must put "$SRC" 'package f' '' 'func A() {' '}' '' 'func B() {' '}' 'func C() {' '}'
join 3
eq "the join exits 0" 0 "$RC"
must cp "$CASE/checkout/build/coverage/coverage.out" "$WORK/check.out"
run_check
eq "coverage-check passes" 0 "$RC"
has "95 of 100 statements" "total coverage: 95.0% (threshold 90%)"

section "coverage-check: no total"
# cover always prints a total, so a stand-in go leaves it out.
must put "$WORK/bin/go" '#!/bin/sh' 'echo "f.go:3: A 100.0%"'
must chmod +x "$WORK/bin/go"
run_check GO="$WORK/bin/go"
below ""

# --- scripts/ci-affected.py select -------------------------------------------

# A module of one package, whose listing a stand-in for go list prints. It
# needs python3, and a run without one fails: it never skips.
PYTHON=$(command -v python3)
MOD="$WORK/mod"
must mkdir -p "$MOD/a"
must put "$MOD/Makefile" 'GO_TEST_PKGS ?= ./...'
must put "$MOD/a/a.go" 'package a'
# shellcheck disable=SC2016 # expands in the stand-in, not here
must put "$WORK/bin/golist" '#!/bin/sh' 'for t in "$@"; do' \
	'	echo "@@ci-affected tags=$t"' \
	"	echo '{\"ImportPath\":\"example.test/m/a\",\"Dir\":\"$MOD/a\",\"Module\":{\"Dir\":\"$MOD\"}}'" \
	'done'
must chmod +x "$WORK/bin/golist"

# affected EVENT FILE... selects for a change of the files, with the merge
# queue on and no other setting, and sets OUT, RC and SELECTED.
affected() {
	local event=$1
	shift
	must put "$WORK/changed" "$@"
	must put "$WORK/selected"
	OUT=$(env -i CI_MERGE_QUEUE=true "$PYTHON" -I "$ROOT/scripts/ci-affected.py" select \
		--event "$event" --workdir "$MOD" --makefile-var GO_TEST_PKGS \
		--golist-cmd "$WORK/bin/golist" --changed-file "$WORK/changed" --output "$WORK/selected" 2>&1)
	RC=$?
	SELECTED=$(cat "$WORK/selected")
}
# selected NAME prints the value of an output of the last selection.
selected() {
	local rest=${SELECTED#*"$1<<CI_AFFECTED_EOF"$'\n'}
	printf '%s' "${rest%%$'\n'*}"
}

# The change that the events below test in full is one a pull request scopes.
section "select: a pull request with a file it can place"
affected pull_request a/a.go
eq "exits 0" 0 "$RC"
eq "is scoped" scoped "$(selected scope)"
eq "tests the package" ./a "$(selected pkgs)"

for event in merge_group push; do
	section "select: the same change in a $event run"
	affected "$event" a/a.go
	eq "exits 0" 0 "$RC"
	eq "is full" full "$(selected scope)"
	eq "tests every package" ./... "$(selected pkgs)"
	has "because of the event" "a $event run tests everything"
done

section "select: a pull request with a file it cannot place"
affected pull_request a/a.go a/table.bin
eq "exits 0" 0 "$RC"
eq "is full" full "$(selected scope)"
eq "tests every package" ./... "$(selected pkgs)"
has "because of the file" "a/table.bin: not Go, not embedded"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
