#!/usr/bin/env bash
#
# Self-test of scripts/ci-test-shard.sh (#119) on a throwaway module: for
# several shard counts, more shards than packages included, every package is
# in exactly one shard, a package without tests and one whose only test is
# `//go:build race` too. It also proves the split is by weight, that a scoped
# selection is split alone, and that shard 1 runs assert-tests-in-ci. For the
# packages scripts/go-test-parts.sh splits, it proves that every part is in
# exactly one shard, that the patterns of this repository's packages pick each
# top-level test name exactly once, and that the runner runs every test once,
# joins the profiles and reports every failure. No network.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/scripts/ci-test-shard.sh"
PARTS="$ROOT/scripts/go-test-parts.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# fails NAME RC: the run exited non-zero.
fails() { if [ "$2" -ne 0 ]; then ok "$1 ($2)"; else no "$1" "non-zero" "$2"; fi; }
section() { printf '\n%s\n' "$1"; }

# `make lint-gates` exports its own flags and overrides; the script's makes
# start without them.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEOVERRIDES MAKELEVEL GO_TEST_PKGS GO_BUILD_TAGS
# A module of its own, outside the repository's go.mod, go.work and vendor.
export GOWORK=off GOFLAGS='' GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
MOD="$WORK/m"

# pkg NAME [BYTES [CONSTRAINT]] writes a package, with a test file padded by
# BYTES when given, behind a build constraint when given.
pkg() {
	mkdir -p "$MOD/$1"
	printf 'package %s\n' "$1" >"$MOD/$1/$1.go"
	[ -n "${2:-}" ] || return 0
	{
		[ -z "${3:-}" ] || printf '//go:build %s\n\n' "$3"
		printf 'package %s\n\nimport "testing"\n\nfunc Test(t *testing.T) {}\n\n// ' "$1"
		printf '%*s\n' "$2" '' | tr ' ' x
	} >"$MOD/$1/$1_test.go"
}

mkdir -p "$MOD"
printf 'module example.test/m\n\ngo 1.21\n' >"$MOD/go.mod"
pkg a 300
pkg b 200
pkg c 100
pkg notest
pkg racy 5000 race
ALL='a b c notest racy'

# The three targets the script calls.
cat >"$MOD/Makefile" <<'EOF'
print-test-pkgs:
	@echo ./...
print-test-tags:
	@echo codec_json
assert-tests-in-ci:
	@echo "GO_TEST_PKGS=[$$GO_TEST_PKGS]" >>asserted
	@echo assert-tests-in-ci ran
	@test ! -e untested
EOF

# shard I N prints the shard's package names, without the module path.
shard() { (cd "$MOD" && "$SCRIPT" "$1" "$2" 2>"$WORK/stderr") | sed 's|example.test/m/||g'; }
# exact NAME N WANT: every shard of N exits 0, and together they hold each
# package of WANT once.
exact() {
	local i out rc bad='' got=''
	for i in $(seq 1 "$2"); do
		out=$(shard "$i" "$2")
		rc=$?
		[ "$rc" -eq 0 ] || bad="$bad shard $i exited $rc: $(cat "$WORK/stderr")"
		got="$got $out"
	done
	eq "$1: every shard exits 0" "" "$bad"
	# shellcheck disable=SC2086 # a list of names
	eq "$1: each package in exactly one shard" "$3" "$(printf '%s\n' $got | sort | xargs)"
}

section "every package is in exactly one shard"
for n in 1 2 3 4 5; do exact "$n shard(s)" "$n" "$ALL"; done
exact "more shards than packages" 9 "$ALL"
eq "a shard beyond the packages prints nothing" "" "$(shard 9 9)"

section "the split"
# Without -race in go list, racy weighs nothing and shares its shard.
eq "the race-only test weighs: its package fills shard 1 of 2" "racy" "$(shard 1 2)"
eq "the other packages, heaviest first, fill shard 2" "a b c notest" "$(shard 2 2)"
eq "a second run gives the same split" "$(shard 1 3)/$(shard 2 3)/$(shard 3 3)" "$(shard 1 3)/$(shard 2 3)/$(shard 3 3)"

section "a scoped selection"
export GO_TEST_PKGS='./b ./notest'
exact "GO_TEST_PKGS of two packages" 4 "b notest"
rm -f "$MOD/asserted"
shard 1 4 >/dev/null
eq "assert-tests-in-ci checks the Makefile's list, not the selection" "GO_TEST_PKGS=[]" "$(cat "$MOD/asserted" 2>&1)"
unset GO_TEST_PKGS

section "the parts of a split package"
# The packages of go-test-parts.sh, heavy enough that a split by weight
# alone would put two parts on one shard: solo outweighs all of them.
while read -r p _; do
	mkdir -p "$MOD/$p"
	printf 'package p\n' >"$MOD/$p/p.go"
	printf 'package p\n\n// %4000s\n' '' >"$MOD/$p/p_test.go"
done < <("$PARTS" --packages)
pkg solo 90000
# count PACKAGE prints its number of parts; words_of PACKAGE prints a word for
# each part.
count() { "$PARTS" --packages | awk -v pkg="$1" '$1 == pkg { print $2 }'; }
words_of() {
	local n
	n=$(count "$1")
	seq -f "$1@%g/$n" 1 "$n" | xargs
}
words() { printf '%s\n' a b c notest racy solo "$(words_of cmd/xkey/cmd)" "$(words_of pkg/gui)" "$(words_of pkg/gui/services)" | tr ' ' '\n' | sort | xargs; }
eq "each split package has its number of parts" "cmd/xkey/cmd 5 pkg/gui 4 pkg/gui/services 4" "$("$PARTS" --packages | sort | xargs)"
for n in 1 2 4 5; do exact "$n shard(s), with parts" "$n" "$(words)"; done
# together N PACKAGE prints how many parts of the package each shard of N
# holds, the most first.
together() {
	local i
	for i in $(seq 1 "$1"); do
		shard "$i" "$1" | tr ' ' '\n' | grep -c "^$2@"
	done | sort -rn | xargs
}
for p in pkg/gui pkg/gui/services; do
	eq "5 shards: no shard holds two parts of $p" "1 1 1 1 0" "$(together 5 "$p")"
	eq "4 shards: no shard holds two parts of $p" "1 1 1 1" "$(together 4 "$p")"
	eq "2 shards: each holds two parts of $p" "2 2" "$(together 2 "$p")"
done
# Five parts: four shards cannot hold them one each.
eq "5 shards: no shard holds two parts of cmd/xkey/cmd" "1 1 1 1 1" "$(together 5 cmd/xkey/cmd)"
eq "4 shards: one holds two parts of cmd/xkey/cmd, none holds more" "2 1 1 1" "$(together 4 cmd/xkey/cmd)"
eq "2 shards: they hold three and two parts of cmd/xkey/cmd" "3 2" "$(together 2 cmd/xkey/cmd)"
export GO_TEST_PKGS='./b ./cmd/xkey/cmd'
exact "a scoped selection with a split package" 4 "b $(words_of cmd/xkey/cmd)"
# pkg/gui is the parent directory of pkg/gui/services: neither is the other.
export GO_TEST_PKGS='./pkg/gui'
exact "pkg/gui alone" 4 "$(words_of pkg/gui)"
export GO_TEST_PKGS='./pkg/gui/services'
exact "pkg/gui/services alone" 4 "$(words_of pkg/gui/services)"
unset GO_TEST_PKGS
for part in 1 2 3 4; do
	gui=$("$PARTS" --select "example.test/m/pkg/gui@$part/4")
	services=$("$PARTS" --select "example.test/m/pkg/gui/services@$part/4")
	if [ -n "$gui" ] && [ -n "$services" ] && [ "$gui" != "$services" ]; then
		ok "part $part: pkg/gui and pkg/gui/services have their own patterns"
	else
		no "part $part: pkg/gui and pkg/gui/services have their own patterns" "two patterns" "$gui / $services"
	fi
done

section "the patterns on this repository's tests"
# picks PACKAGE prints, for each top-level name on stdin, how many parts run
# it: grep reads the patterns, which are plain regular expressions, as go test
# does.
picks() {
	local names n part flag pattern
	names=$(cat)
	n=$(count "$1")
	for part in $(seq 1 "$n"); do
		read -r flag pattern < <("$PARTS" --select "$1@$part/$n")
		if [ "$flag" = -run ]; then
			printf '%s\n' "$names" | grep -E -- "$pattern"
		else
			printf '%s\n' "$names" | grep -vE -- "$pattern"
		fi
	done | sort | uniq -c | awk '{ print $1, $2 }'
}
# Each package with a number of names it is known to exceed.
while read -r p least; do
	names=$(cat "$ROOT/$p"/*_test.go | grep -oE '^func (Test|Example|Fuzz|Benchmark)[A-Za-z0-9_]*' | cut -d' ' -f2 | grep -vx TestMain | sort -u)
	if [ "$(printf '%s\n' "$names" | wc -l)" -gt "$least" ]; then ok "$p: its names are found"; else no "$p: its names are found" "over $least names" "$names"; fi
	eq "$p: each name in exactly one part" "" \
		"$(diff <(printf '%s\n' "$names" | sort) <(printf '%s\n' "$names" | picks "$p" | awk '$1 == 1 { print $2 }' | sort))"
	eq "$p: no name in two parts" "" "$(printf '%s\n' "$names" | picks "$p" | awk '$1 != 1')"
	eq "$p: an example, a fuzz test and a lower-case name are in the last part" "$(printf '1 %s\n' Example FuzzP Test_p)" \
		"$(printf '%s\n' Example FuzzP Test_p | picks "$p")"
	n=$(count "$p")
	for part in $(seq 1 $((n - 1))); do
		pattern=$("$PARTS" --select "$p@$part/$n")
		if [ "${#pattern}" -lt 100 ]; then ok "$p: pattern $part is short"; else no "$p: pattern $part is short" "under 100 characters" "$pattern"; fi
	done
done <<'EOF'
cmd/xkey/cmd 1000
pkg/gui 400
pkg/gui/services 1000
EOF

section "the runner"
S=pkg/gui/services
printf 'package p\n\nfunc F(int) {}\n' >"$MOD/$S/p.go"
# One test for each first letter, an example and a fuzz seed; each writes its
# name to the file LOG. TestB and TestZ fail when the file FAIL_TESTS exists.
{
	printf 'package p\n\nimport (\n\t"fmt"\n\t"os"\n\t"testing"\n)\n\n'
	printf 'func log(name string) {\n\tf, _ := os.OpenFile(os.Getenv("LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)\n\tdefer f.Close()\n\tfmt.Fprintln(f, name)\n}\n\n'
	for l in {A..Z}; do
		printf 'func Test%s(t *testing.T) {\n\tlog(t.Name())\n' "$l"
		case $l in B | Z) printf '\tif _, err := os.Stat(os.Getenv("FAIL_TESTS")); err == nil {\n\t\tt.Fatal("asked to")\n\t}\n' ;; esac
		printf '}\n\n'
	done
	printf 'func ExampleF() {\n\tlog("ExampleF")\n\tfmt.Println(1)\n\t// Output: 1\n}\n\n'
	printf 'func FuzzF(f *testing.F) {\n\tf.Add(1)\n\tf.Fuzz(func(t *testing.T, i int) {\n\t\tF(i)\n\t\tlog("FuzzF")\n\t})\n}\n'
} >"$MOD/$S/p_test.go"
export LOG="$WORK/log" FAIL_TESTS="$WORK/fail"
# parts WORD... runs the words in the module and sets OUT and RC. -count=1:
# a cached result would log no name.
parts() {
	rm -f "${LOG:?}" "${WORK:?}/parts.out"
	OUT=$(cd "$MOD" && "$PARTS" "$WORK/parts.out" go test -count=1 -- "$@" 2>&1)
	RC=$?
}
all_parts() { parts ./a "example.test/m/$S@1/4" "example.test/m/$S@2/4" "example.test/m/$S@3/4" "example.test/m/$S@4/4"; }
every=$({ printf 'Test%s\n' {A..Z}; echo ExampleF; echo FuzzF; } | sort)
modes() { grep -n '^mode:' "$WORK/parts.out"; }
all_parts
eq "a plain package and 4 parts pass" 0 "$RC"
eq "every test, the example and the fuzz seed run once" "$every" "$(sort "$LOG")"
eq "one mode line, the first" "1:mode: atomic" "$(modes)"
eq "one line of F from each part" 4 "$(grep -c "$S/p.go" "$WORK/parts.out")"
: >"$FAIL_TESTS"
all_parts
eq "failures in the first and the last part fail the run" 1 "$RC"
eq "every part still ran" "$every" "$(sort "$LOG")"
eq "both failures are reported" "--- FAIL: TestB --- FAIL: TestZ" "$(printf '%s\n' "$OUT" | grep -oE '^--- FAIL: Test[A-Z]' | xargs)"
eq "still one mode line" "1:mode: atomic" "$(modes)"
rm -f "${FAIL_TESTS:?}"
printf 'package a\n\nvar x int = ""\n' >"$MOD/a/bad.go"
all_parts
eq "a plain package that does not build fails the run" 1 "$RC"
eq "every part still ran after it" "$every" "$(sort "$LOG")"
rm -f "${MOD:?}/a/bad.go"
for word in "$S@0/4" "$S@5/4" "$S@1/3" "$S@/4" "$S@1" "example.test/m/a@1/4"; do
	parts ./a "$word"
	eq "'$word' is refused" 2 "$RC"
	eq "'$word': nothing ran" no "$([ -e "$WORK/parts.out" ] && echo yes || echo no)"
done

section "assert-tests-in-ci"
rm -f "$MOD/asserted"
shard 2 2 >/dev/null
eq "shard 2 does not run it" "no" "$([ -e "$MOD/asserted" ] && echo yes || echo no)"
: >"$MOD/untested"
shard 1 2 >/dev/null
fails "shard 1 fails when it fails" $?
rm -f "$MOD/untested"

section "a failed package list"
cp "$MOD/Makefile" "$WORK/Makefile"
printf 'print-test-pkgs:\n\t@exit 1\nprint-test-tags:\n\t@echo\nassert-tests-in-ci:\n\t@true\n' >"$MOD/Makefile"
shard 2 2 >/dev/null
fails "a shard fails when print-test-pkgs fails" $?
cp "$WORK/Makefile" "$MOD/Makefile"

section "arguments"
for args in "0 4" "5 4" "x 4" "1 0" "1 x" "1"; do
	# shellcheck disable=SC2086 # two arguments
	(cd "$MOD" && "$SCRIPT" $args >/dev/null 2>&1)
	eq "'$args' is refused" 2 $?
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
