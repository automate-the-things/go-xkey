#!/usr/bin/env bash
#
# Self-test of scripts/ci/run-fido2-uhid.sh (#98) on log fixtures: `check`
# passes only a log that shows each of the three tests passed, and names the
# test that did not. It also proves `install` stops at a wrong hash and
# refuses a fido2-token of another version, and that `test` gives go the
# variables it needs, tries the module download again and fails when go or
# the log does, with stubs in place of go, sudo and every tool that
# downloads, builds or installs. Last, it reads ci.yml: the job's tier, masks
# and calls of the script, and CI Gate's verdict on a skipped job. No uhid device, no network, no root.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/ci/run-fido2-uhid.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# fails NAME RC: the run exited non-zero.
fails() { if [ "$2" -ne 0 ]; then ok "$1 ($2)"; else no "$1" "non-zero" "$2"; fi; }
# has NAME WANT: the output of the last run holds WANT.
has() { case $OUT in *"$2"*) ok "$1" ;; *) no "$1" "$2" "$OUT" ;; esac; }
# hasnt NAME TEXT: the output of the last run does not hold TEXT.
hasnt() { case $OUT in *"$2"*) no "$1" "no '$2'" "$OUT" ;; *) ok "$1" ;; esac; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d) || exit 1
trap 'rm -rf "${WORK:?}"' EXIT
LOG="$WORK/log"
R=TestFIDO2_RegisterAndSign
M=TestFIDO2_MakeCredential
G=TestFIDO2_GetAssertion

# result PASS|FAIL|SKIP NAME prints what `go test -v` prints for one test.
result() { printf '=== RUN   %s\n--- %s: %s (1.23s)\n' "$2" "$1" "$2"; }
# check runs the script's check on the log; OUT and RC hold its result.
check() { OUT=$("$SCRIPT" check "$LOG" 2>&1); RC=$?; }

section "all three passed"
{ result PASS "$R"; result PASS "$M"; result PASS "$G"; echo PASS; } >"${LOG:?}"
check
eq "check passes" 0 "$RC"
for t in "$R" "$M" "$G"; do has "it names $t" "passed: $t"; done

section "one skipped"
{ result PASS "$R"; result SKIP "$M"; result PASS "$G"; echo PASS; } >"${LOG:?}"
check
fails "check fails" "$RC"
has "it reports the skip" "::error::a FIDO2 daemon test was skipped"
has "it names the skipped test" "::error::$M did not pass"
hasnt "it does not blame a test that passed" "::error::$R"

section "a skipped subtest under three passes"
{
	result PASS "$R"
	printf '    --- SKIP: %s/pin (0.00s)\n' "$R"
	result PASS "$M"
	result PASS "$G"
	echo PASS
} >"${LOG:?}"
check
fails "check fails" "$RC"
has "it names the skipped subtest" "--- SKIP: $R/pin"

section "one missing"
{ result PASS "$R"; result PASS "$M"; echo PASS; } >"${LOG:?}"
check
fails "check fails" "$RC"
has "it names the missing test" "::error::$G did not pass"
hasnt "it reports no skip" "was skipped"$'\n'

section "a longer test name does not stand for a missing one"
{ result PASS "$R"; result PASS "$M"; result PASS "${G}Twice"; echo PASS; } >"${LOG:?}"
check
fails "check fails" "$RC"
has "it names the missing test" "::error::$G did not pass"

section "one failed"
{ result FAIL "$R"; result PASS "$M"; result PASS "$G"; echo FAIL; } >"${LOG:?}"
check
fails "check fails" "$RC"
has "it names the failed test" "::error::$R did not pass"

section "an empty log"
: >"${LOG:?}"
check
fails "check fails" "$RC"
for t in "$R" "$M" "$G"; do has "it names $t" "::error::$t did not pass"; done

section "a log that is not there"
rm -f "${LOG:?}"
check
fails "check fails" "$RC"
has "it names the log" "::error::no test log at $LOG"

# Stubs for install and test. Each records its name. id reports a plain user,
# so that the script takes sudo, also where this runs as root.
STUBS="$WORK/bin"
SECURE="$WORK/secure"
mkdir "$STUBS" "$SECURE"
stub() { # NAME [BODY]
	printf '#!/bin/sh\necho %s >>"%s/calls"\n%s\n' "$1" "$WORK" "${2:-}" >"${STUBS:?}/${1:?}"
	chmod +x "$STUBS/$1"
}
for t in tar cmake make ldconfig; do stub "$t"; done
stub apt-get "echo \"frontend=\$DEBIAN_FRONTEND\" >>'$WORK/apt'"
# shellcheck disable=SC2016 # expanded by the stub
stub id '[ "$1" = -u ] && echo 1000 || echo runner'
# sudo as on the hosted runner: it ignores -E with this line on standard
# error, and gives its command a PATH of its own, HOME of root and nothing
# else. The line comes on every call here, so no caller may read it as output.
# The fido2-token on sudo's own PATH is not the one of the tests.
stub sudo "[ \"\$1\" != -E ] || shift
echo \"sudo: preserving the entire environment is not supported, '-E' is ignored\" >&2
exec env -i 'PATH=$SECURE:$STUBS:/usr/sbin:/usr/bin:/sbin:/bin' HOME=/root \"\$@\""
printf '#!/bin/sh\necho 0.0.2 >&2\n' >"${SECURE:?}/fido2-token"
chmod +x "$SECURE/fido2-token"
# shellcheck disable=SC2016 # expanded by the stub
stub curl 'while [ $# -gt 0 ]; do [ "$1" != -o ] || echo other >"${2:?}"; shift; done'
# install runs the script's install on the stubs; OUT and RC hold its result.
install() {
	: >"${WORK:?}/calls"
	OUT=$(TMPDIR="$WORK" PATH="$STUBS:$PATH" "$SCRIPT" install 2>&1)
	RC=$?
}
# called NAME: whether the last install ran the stub.
called() { if grep -qx "$1" "$WORK/calls"; then echo yes; else echo no; fi; }
VERSION=$(. "$ROOT/scripts/tool-pins.sh" && echo "$LIBFIDO2_VERSION")

section "install: a download with another hash"
stub fido2-token "echo $VERSION >&2"
install
fails "install fails" "$RC"
eq "curl ran" yes "$(called curl)"
eq "the archive is not unpacked" no "$(called tar)"
eq "nothing is built" no "$(called cmake)"

section "install: the version of fido2-token"
stub sha256sum 'cat >/dev/null'
install
eq "the pinned version passes" 0 "$RC"
has "it prints the version and the path" "fido2-token $VERSION at $STUBS/fido2-token"
has "it looks as root too" "as root:"$'\n'
eq "both users find the pinned version" 2 "$(printf '%s\n' "$OUT" | grep -cxF "fido2-token $VERSION at $STUBS/fido2-token")"
eq "every apt-get asks no question" "frontend=noninteractive" "$(sort -u "$WORK/apt")"
stub fido2-token 'echo 0.0.1 >&2'
install
fails "another version fails" "$RC"
has "it names both versions" "reports '0.0.1', not the pinned libfido2 $VERSION"

section "test: what go gets through sudo"
# go writes its environment and the log of three passed tests. As the tests
# do (buildCliBinary), `go test` starts the `go build` of the daemon with the
# environment it has; that one writes its own to build-env.
{ result PASS "$R"; result PASS "$M"; result PASS "$G"; echo PASS; } >"${LOG:?}"
stub go "if [ \"\$1\" = list ]; then echo \"go \$*\" >>'$WORK/lists'; env >'$WORK/mod-env'; exit; fi
if [ \"\$1\" = build ]; then env >'$WORK/build-env'; exit; fi
env >'$WORK/env'
go build -o xkey ./cmd/xkey
cat '$LOG'"
# start SCRIPT records three variables as the script gets them, before the
# script sets anything, and then becomes the script. Each has a file of its own,
# with NAME=VALUE or, when it is not set, "no NAME". The lines of env would not
# do: a line inside the value of another variable can look like one of these.
stub start "record() {
	if [ \"\$2\" = set ]; then printf '%s=%s\\n' \"\$1\" \"\$3\"; else echo \"no \$1\"; fi >'$WORK/start-'\"\$1\"
}
record TMPDIR \"\${TMPDIR+set}\" \"\${TMPDIR-}\"
record GOTOOLCHAIN \"\${GOTOOLCHAIN+set}\" \"\${GOTOOLCHAIN-}\"
record GOPROXY \"\${GOPROXY+set}\" \"\${GOPROXY-}\"
exec \"\$1\" test"
# runtests [NAME=VALUE...] runs the script's test on the stubs. The script gets
# GOTOOLCHAIN and GOPROXY only when they are named here, never the caller's.
runtests() {
	: >"${WORK:?}/start-TMPDIR"
	: >"${WORK:?}/start-GOTOOLCHAIN"
	: >"${WORK:?}/start-GOPROXY"
	: >"${WORK:?}/env"
	: >"${WORK:?}/build-env"
	: >"${WORK:?}/mod-env"
	: >"${WORK:?}/lists"
	: >"${WORK:?}/calls"
	OUT=$(env -u GOTOOLCHAIN -u GOPROXY "$@" TMPDIR="$WORK" PATH="$STUBS:$PATH" "$STUBS/start" "$SCRIPT" 2>&1)
	RC=$?
}
# var NAME [FILE] prints the line of NAME in the environment go got, or in FILE.
var() { grep "^$1=" "$WORK/${2:-env}" || echo "no $1"; }
# started NAME prints what start recorded of NAME: nothing when it did not run.
started() { cat "$WORK/start-$1"; }
runtests GOTOOLCHAIN=local GOPROXY=https://proxy.example,direct GOCACHE=/user/cache GOMODCACHE=/user/mod GOPATH=/user/go EXAMPLE_TOKEN=x
eq "three passed tests pass" 0 "$RC"
eq "a named GOTOOLCHAIN reaches the script" "GOTOOLCHAIN=local" "$(started GOTOOLCHAIN)"
eq "a named GOPROXY reaches the script" "GOPROXY=https://proxy.example,direct" "$(started GOPROXY)"
eq "it downloads for the tests and for xkey only" "go list -deps -test -tags=integration ./test/integration/fido2/,go list -deps ./cmd/xkey" "$(paste -s -d, "$WORK/lists")"
eq "the download has the tag of the xkey build" "GOFLAGS=-buildvcs=false -tags=codec_json" "$(var GOFLAGS mod-env)"
eq "PATH reaches go" "PATH=$STUBS:$PATH" "$(var PATH)"
eq "GOFLAGS reaches go" "GOFLAGS=-buildvcs=false -tags=codec_json" "$(var GOFLAGS)"
eq "GOTOOLCHAIN of the job reaches go" "GOTOOLCHAIN=local" "$(var GOTOOLCHAIN)"
eq "the download fetches from the proxy only, not the caller's" "GOPROXY=https://proxy.golang.org" "$(var GOPROXY mod-env)"
eq "go test fetches nothing" "GOPROXY=off" "$(var GOPROXY)"
eq "the build of the daemon fetches nothing" "GOPROXY=off" "$(var GOPROXY build-env)"
eq "GOTOOLCHAIN of the job reaches the download" "GOTOOLCHAIN=local" "$(var GOTOOLCHAIN mod-env)"
eq "HOME is root's" "HOME=/root" "$(var HOME)"
eq "the download fills root's module cache" "HOME=/root" "$(var HOME mod-env)"
for t in GOCACHE GOMODCACHE GOPATH EXAMPLE_TOKEN; do eq "$t of the user does not reach go" "no $t" "$(var "$t")"; done
# The caller of this self-test has both set; the script must start with neither.
# A value of several lines that name them is not one of them.
GOTOOLCHAIN=go1.2.3 GOPROXY=https://caller.example EXAMPLE_NOTE=$'a\nGOPROXY=x\nGOTOOLCHAIN=x' runtests
eq "without GOTOOLCHAIN the tests pass too" 0 "$RC"
eq "the environment at the start is recorded" "TMPDIR=$WORK" "$(started TMPDIR)"
eq "the caller's GOTOOLCHAIN does not reach the script" "no GOTOOLCHAIN" "$(started GOTOOLCHAIN)"
eq "the caller's GOPROXY does not reach the script" "no GOPROXY" "$(started GOPROXY)"
eq "an unset GOTOOLCHAIN stays unset" "no GOTOOLCHAIN" "$(var GOTOOLCHAIN)"
eq "without GOPROXY the download fetches from the proxy only" "GOPROXY=https://proxy.golang.org" "$(var GOPROXY mod-env)"
eq "without GOPROXY go test fetches nothing" "GOPROXY=off" "$(var GOPROXY)"
eq "without GOPROXY the build of the daemon fetches nothing" "GOPROXY=off" "$(var GOPROXY build-env)"

section "test: go exits 0 and one test was skipped"
{ result PASS "$R"; result SKIP "$M"; result PASS "$G"; echo PASS; } >"${LOG:?}"
runtests
fails "test fails" "$RC"
has "it reports the skip" "::error::a FIDO2 daemon test was skipped"

section "test: go fails and all three tests passed"
# As when the package fails after its tests, in TestMain or by its timeout.
{ result PASS "$R"; result PASS "$M"; result PASS "$G"; echo FAIL; } >"${LOG:?}"
stub go "[ \"\$1\" != list ] || exit 0
cat '$LOG'
exit 1"
runtests
fails "test fails" "$RC"
for t in "$R" "$M" "$G"; do has "its log shows $t" "passed: $t"; done

section "test: the download of the modules fails"
# go fails its first downloads, as many as the file says, and then passes.
{ result PASS "$R"; result PASS "$M"; result PASS "$G"; echo PASS; } >"${LOG:?}"
stub sleep "echo \"sleep \$*\" >>'$WORK/limits'"
# timeout runs its command, or ends it when the file end holds a number above
# 0: the command then does not finish, and the status is that of timeout.
stub timeout "echo \"timeout \$1\" >>'$WORK/limits'
shift
end=\$(cat '$WORK/end')
[ \"\$end\" -gt 0 ] || exec \"\$@\"
echo \$((end - 1)) >'$WORK/end'
exit 124"
# limits prints the limit of each try and the length of each wait, in order.
limits() { paste -s -d, "$WORK/limits"; }
stub go "if [ \"\$1\" != list ]; then echo tests >>'$WORK/calls'; cat '$LOG'; exit; fi
left=\$(cat '$WORK/left')
[ \"\$left\" -gt 0 ] || exit 0
echo \$((left - 1)) >'$WORK/left'
echo 'read: connection reset by peer' >&2
exit 1"
# times NAME: how often the last run called it.
times() { grep -cx "$1" "$WORK/calls"; }
echo 0 >"${WORK:?}/end"
echo 2 >"${WORK:?}/left"
: >"${WORK:?}/limits"
runtests
eq "two failed downloads and a good one pass" 0 "$RC"
has "it reports the failed try" "the module download failed (try 2 of 4)"
eq "it waits after each failed try" 2 "$(times sleep)"
eq "each try has 180 seconds, each wait is 10" "timeout 180,sleep 10,timeout 180,sleep 10,timeout 180" "$(limits)"
eq "the tests run once" 1 "$(times tests)"
echo 1 >"${WORK:?}/end"
echo 0 >"${WORK:?}/left"
: >"${WORK:?}/limits"
runtests
eq "a try that timeout ends and a good one pass" 0 "$RC"
has "it reports the ended try" "the module download failed (try 1 of 4)"
hasnt "it reports no other try" "(try 2 of 4)"
eq "the second try has the same limit" "timeout 180,sleep 10,timeout 180" "$(limits)"
eq "go runs for both lists of the second try and for the tests" 3 "$(times go)"
eq "the tests run after the second try" 1 "$(times tests)"
echo 9 >"${WORK:?}/left"
: >"${WORK:?}/limits"
runtests
fails "a download that never passes fails" "$RC"
has "it names the download" "::error::the Go modules could not be downloaded in 4 tries: no FIDO2 daemon test ran"
eq "it stops after four tries" 4 "$(times go)"
eq "it waits between the tries only" "timeout 180,sleep 10,timeout 180,sleep 10,timeout 180,sleep 10,timeout 180" "$(limits)"
eq "no test runs" 0 "$(times tests)"
hasnt "it blames no test" "did not pass"
stub go "case \"\$*\" in *./cmd/xkey) exit 1 ;; list*) exit 0 ;; esac
echo tests >>'$WORK/calls'; cat '$LOG'"
runtests
fails "a failed download for xkey alone fails" "$RC"
eq "no test runs then" 0 "$(times tests)"

# The job in ci.yml and what CI Gate makes of its result. The awk programs keep
# to what every awk reads: an old mawk has no {n,m} and no [:space:].
CI="$ROOT/.github/workflows/ci.yml"
# job prints the fido2-uhid job. Only the next key of a job or of the top level
# ends it: to YAML a comment or a blank line ends nothing, at any indent.
job() { awk '/^(  )?[^ \t\r#]/ { on = ($0 == "  fido2-uhid:") } on' "$CI"; }
# runscript STEP prints the `run: |` script of this step of the job on standard
# input. Here a comment left of the script does end it, as in YAML.
runscript() {
	awk -v name="      - name: $1" '
		/^      - / { step = ($0 == name); on = 0 }
		on && substr($0, 1, 10) ~ /[^ ]/ { exit }
		on { print substr($0, 11) }
		step && $0 == "        run: |" { on = 1 }
	'
}
# gatescript prints the gate's script, with $UHID as the result of this job
# and success as that of every other.
gatescript() {
	# shellcheck disable=SC2016 # expanded by the gate's script
	runscript "Fail closed on any non-success" <"$CI" | sed -E \
		-e 's/\$\{\{ needs\.fido2-uhid\.result \}\}/$UHID/' \
		-e 's/\$\{\{ needs\.[a-z-]+\.result \}\}/success/'
}
gatescript >"${WORK:?}/gate"
# gate RESULT [NAME=VALUE...] runs the gate on a pull request of the full
# tier, but for the values given; OUT and RC hold its result.
gate() {
	local result=$1
	shift
	OUT=$(env UHID="$result" FULL_TIER=true NIGHTLY=false DRAFT=false SCHEDULE=false \
		SCHEDULE_GUARD=run PROOF= DOCS_ONLY=false LINT_GATES_SEL=true INTEGRATION_SEL=true \
		CODE_SEL=true GO_SEL=true IT_NONE=false PULL=true DIFF_EVENT=true QUEUE=false \
		MQ_SKIP= MQ_PROOF= TOOLCHAIN_HIT=true RUNNER_DOCKER= SERVER_URL=https://github.com \
		"$@" bash -e "$WORK/gate" 2>&1)
	RC=$?
}

section "the script of a step"
STEPS='      - name: one
  # a comment

        run: |
          a

          # b
      # a comment
      - name: two
        uses: x
      - id: three
        run: |
          c'
eq "comments and blank lines hide nothing of it" $'a\n\n# b' "$(runscript one <<<"$STEPS")"
eq "a step without one does not get that of the next" "" "$(runscript two <<<"$STEPS")"

section "ci.yml: the job"
TIER=$(sed -nE 's/^  CI_FULL_TIER: \$\{\{ (.*) \}\}$/\1/p' "$CI")
has_tier() { case $(job | grep '^    if: ') in *" && $TIER }}") echo yes ;; *) echo no ;; esac; }
eq "CI_FULL_TIER is read" yes "$([ -n "$TIER" ] && echo yes || echo no)"
eq "its if: ends with CI_FULL_TIER's expression" yes "$(has_tier)"
# forge prints whether github.com is a condition of its own in the job's if:,
# which no `||` outside parentheses can go round.
forge() {
	local terms
	terms=$(job | sed -nE 's/^    if: \$\{\{ (.*) \}\}$/\1/p' | sed -E ':a; s/\([^()]*\)//; ta')
	case " && $terms && " in
	*'||'*) echo no ;;
	*" && github.server_url == 'https://github.com' && "*) echo yes ;;
	*) echo no ;;
	esac
}
eq "its if: takes github.com only" yes "$(forge)"
eq "the masks come directly after the checkout" \
	"uses: actions/checkout|name: Mask the forge credentials|name: Mask the LAN addresses|name: Load uhid on the runner" \
	"$(job | sed -nE 's/^      - ([^@]*).*/\1/p' | head -n 4 | paste -sd '|')"
eq "the LAN mask is the script's" 1 "$(job | grep -cxF '        run: scripts/ci-mask-lan.sh')"
job | runscript "Mask the forge credentials" >"${WORK:?}/mask"
eq "the forge mask has a script" yes "$([ -s "$WORK/mask" ] && echo yes || echo no)"
OUT=$(env -u GIT_CONFIG_KEY_0 -u GIT_CONFIG_VALUE_0 bash -e "$WORK/mask" 2>&1)
eq "with nothing to mask it passes and prints nothing" "0:" "$?:$OUT"

# calls prints each step of the job that calls the script, on one line,
# without its name, comments and the values that loose accepts: any other key
# of the step shows.
calls() {
	job | awk '
		/^ *(#|$)/ { next }
		/^        (continue-on-error: false|shell: (bash|sh)) *( #.*)?$/ { next }
		/^      - / { if (s) print s; s = $0; next }
		substr($0, 1, 6) ~ /[^ ]/ { if (s) print s; s = ""; next }
		s { s = s "|" $0 }
		END { if (s) print s }
	' | grep -F run-fido2-uhid.sh | sed -E 's/^ *- (name: [^|]*\|)? */- /; s/\| +/|/g'
}
# loose prints each value in the job, or in the defaults of the workflow, that
# lets a failed step pass or that this cannot judge, such as an expression.
# continue-on-error may be false. defaults may hold only run.shell, with bash
# or sh: GitHub starts both with -e, but a command line of one's own as given.
loose() {
	{ job; awk '/^[^ #]/ { on = /^.?defaults/ } on' "$CI"; } | awk '
		{ sub(/(^| )#.*$/, "") }
		/^ *$/ { next }
		/continue-on-error/ && !/^ *(- )?continue-on-error: false *$/ { print }
		{ match($0, /^ */); depth = RLENGTH }
		!on || depth <= top { on = depth <= 4 && /^ *.?defaults/; top = depth }
		on {
			n = split($0, part, /[{},]/)
			for (i = 1; i <= n; i++) {
				gsub(/^ +| +$/, "", part[i])
				if (part[i] !~ /^((defaults|run):|shell: ("bash"|bash|sh))?$/) print
			}
		}
	'
}
# nobash prints the name of each step of the job that has a script of its own
# in ci.yml and does not say `shell: bash`: the default may be sh. A step that
# only calls a file of scripts/ gets the shell that the file names.
nobash() {
	job | awk '
		function done() { if (own && !bash) print name; own = bash = 0; name = "a step with no name" }
		/^ *(#|$)/ { next }
		/^      - / { done(); sub(/-/, " ") }
		/^        name: / { name = substr($0, 15) }
		/^        run:/ && !/^        run: scripts\/[a-z0-9\/-]+\.sh( [a-z]+)?$/ { own = 1 }
		/^        shell: bash *( #.*)?$/ { bash = 1 }
		END { done() }
	'
}
# gateurl prints what the env of the gate's step sets SERVER_URL to. The gate
# compares it with github.com; without it every skip reads as another forge's.
gateurl() {
	awk '
		/^(  )?[^ #]/ { on = 0 }
		/^      - / { on = ($0 == "      - name: Fail closed on any non-success"); env = 0 }
		on && /^        [^ #]/ { env = /^        env: *(#.*)?$/ }
		on && env && sub(/^          SERVER_URL: */, "") { sub(/ +#.*$/, ""); print }
	' "$CI"
}
# shellcheck disable=SC2016 # an expression of the workflow
GATEURL='${{ github.server_url }}'
CALLS="- run: scripts/ci/run-fido2-uhid.sh load
- run: scripts/ci/run-fido2-uhid.sh install
- run: scripts/ci/run-fido2-uhid.sh test"
eq "it calls load, install and test, in this order and with no other key" "$CALLS" "$(calls)"
eq "a failure of a step fails the job" "" "$(loose)"
eq "a step with a script of its own asks for bash" "" "$(nobash)"
eq "CI Gate reads the forge from github.server_url" "$GATEURL" "$(gateurl)"

section "ci.yml: a job that does not run the tests, or passes when they fail"
# judge WANT NAME SED: the checks above give a copy of ci.yml with this edit
# the verdict WANT.
judge() {
	local CI=$CI got=refused
	sed -E "$3" "$CI" >"${WORK:?}/ci.yml"
	if cmp -s "$CI" "$WORK/ci.yml"; then no "$2" "a changed copy" "the same file"; return; fi
	CI="$WORK/ci.yml"
	if [ "$(calls)" = "$CALLS" ] && [ -z "$(loose)" ] && [ -z "$(nobash)" ] && [ "$(forge)" = yes ] && [ "$(gateurl)" = "$GATEURL" ]; then got=accepted; fi
	eq "$2" "$1" "$got"
}
fault() { judge refused "$@"; }
harmless() { judge accepted "$@"; }
CALL='^        run: scripts\/ci\/run-fido2-uhid\.sh'
fault "no call of test" "/$CALL test\$/d"
fault "the call of test is a comment" "s/$CALL test\$/        run: true # scripts\/ci\/run-fido2-uhid.sh test/"
fault "no call of load" "/$CALL load\$/d"
fault "no call of install" "/$CALL install\$/d"
fault "test before install" "s/($CALL) install\$/\1 TEST/; s/($CALL) test\$/\1 install/; s/($CALL) TEST\$/\1 test/"
fault "test || true" "s/$CALL test\$/& || true/"
fault "continue-on-error on the step" "s/$CALL test\$/&\n        continue-on-error: true/"
fault "continue-on-error below a comment at the indent of a job" "s/$CALL test\$/&\n  # note\n        continue-on-error: true/"
fault "continue-on-error below a comment at the margin and a blank line" "s/$CALL test\$/&\n# note\n\n        continue-on-error: true/"
MASK='^      - name: Mask the forge credentials$'
fault "no shell on the step of the forge mask" "/^  fido2-uhid:\$/,/^  frontend:/{/$MASK/,/^        run:/{/^        shell: bash\$/d}}"
fault "shell: sh on the step of the forge mask" "/^  fido2-uhid:\$/,/^  frontend:/{/$MASK/,/^        run:/s/^        shell: bash\$/        shell: sh/}"
fault "a condition on the step" "s/$CALL test\$/        if: false\n&/"
fault "continue-on-error on the job" 's/^  fido2-uhid:$/&\n    continue-on-error: true/'
fault "a default shell for the job" 's/^  fido2-uhid:$/&\n    defaults: { run: { shell: "bash {0}" } }/'
fault "a default shell for the workflow" 's/^env:$/defaults: { run: { shell: "bash {0}" } }\n&/'
fault "an expression in continue-on-error of the step" "s/$CALL test\$/&\n        continue-on-error: \\$\{\{ github.ref != 'x' \}\}/"
# shellcheck disable=SC2016 # an expression of the workflow
fault "an expression in continue-on-error of the job" 's/^  fido2-uhid:$/&\n    continue-on-error: ${{ true }}/'
# shellcheck disable=SC2016 # an expression of the workflow
fault "an expression in the default shell" 's/^  fido2-uhid:$/&\n    defaults:\n      run:\n        shell: ${{ vars.X }}/'
fault "a block with a default shell of its own" 's/^  fido2-uhid:$/&\n    defaults:\n      run:\n        shell: bash {0}/'
fault "a workflow block with a default shell of its own" 's/^env:$/defaults:\n  run:\n    shell: bash {0}\n&/'
fault "a shell of its own on the step" "s/$CALL test\$/&\n        shell: bash {0}/"
FORGE="github\.server_url == 'https:\/\/github\.com'"
fault "no forge condition" "/^  fido2-uhid:\$/,/^    steps:/s/ && $FORGE//"
fault "a way round the forge condition" "/^  fido2-uhid:\$/,/^    steps:/s/ && $FORGE/ || $FORGE/"
URL='^          SERVER_URL: .*$'
fault "no SERVER_URL on the step of the gate" "/$URL/d"
fault "SERVER_URL of the gate is a comment" "s/$URL/          # &/"
fault "SERVER_URL of the gate is a fixed value" "s/$URL/          SERVER_URL: https:\/\/forge.example/"

section "ci.yml: values that hide no failure"
harmless "continue-on-error: false on the step" "s/$CALL test\$/&\n        continue-on-error: false   # note/"
harmless "continue-on-error: false below a comment at the indent of a job" "s/$CALL test\$/&\n  # note\n        continue-on-error: false/"
harmless "continue-on-error: true below the next top-level key" 's/^  frontend:$/x-other:\n    continue-on-error: true\n&/'
harmless "continue-on-error: false on the job" 's/^  fido2-uhid:$/&\n    continue-on-error: false/'
harmless "shell: bash on the step" "s/$CALL test\$/&\n        shell: bash/"
harmless "shell: bash as the default of the job" 's/^  fido2-uhid:$/&\n    defaults:\n      run:\n        shell: bash   # note/'
harmless "shell: bash as the default of the workflow" 's/^env:$/defaults:\n  run:\n    shell: bash\n&/'
harmless "shell: bash in braces" 's/^  fido2-uhid:$/&\n    defaults: { run: { shell: "bash" } }/'
harmless "shell: sh as the default of the job" 's/^  fido2-uhid:$/&\n    defaults: { run: { shell: sh } }/'

section "CI Gate on the result of the job"
gate success
eq "a passed job passes" 0 "$RC"
has "it checked the job" "OK   fido2-uhid"
gate skipped FULL_TIER=false
eq "a skip on the fast tier passes" 0 "$RC"
has "it says why" "SKIP fido2-uhid (full tier not selected)"
gate skipped DOCS_ONLY=true INTEGRATION_SEL=false
eq "a skip on a docs-only ci:full pull request passes" 0 "$RC"
# preflight sets integration_paths to false whenever code_paths is.
gate skipped CODE_SEL=false INTEGRATION_SEL=false
eq "a skip on a ci:full pull request with no code paths passes" 0 "$RC"
has "it says why" "SKIP fido2-uhid (no changed file matches INTEGRATION_PATTERN, or the diff is docs-only or misses CODE_PATTERN)"
# preflight refuses a dispatch from a branch other than main and ci/deps-bump,
# and CI_FULL_TIER is false: the skip is no fault, but the run is.
gate skipped FULL_TIER=false NIGHTLY=true PULL=false DIFF_EVENT=false SCHEDULE_GUARD=refused
fails "a workflow_dispatch from another branch fails" "$RC"
has "it accepts the skip" "SKIP fido2-uhid (full tier not selected)"
has "it refuses the run" "FAIL schedule-guard (refused: a workflow_dispatch off main"
# On another forge the job always skips.
for t in "PULL=true" "PULL=false QUEUE=true" "PULL=false DIFF_EVENT=false"; do
	# shellcheck disable=SC2086 # one word for each variable
	gate skipped SERVER_URL=https://forge.example $t
	eq "a skip on another forge passes ($t)" 0 "$RC"
	has "it says why" "SKIP fido2-uhid (github.com only)"
done
for r in failure cancelled; do
	gate "$r" SERVER_URL=https://forge.example
	fails "$r on another forge fails" "$RC"
done
gate skipped
fails "a skip on a ci:full pull request fails" "$RC"
has "it names the job" "FAIL fido2-uhid (skipped)"
gate skipped PULL=false QUEUE=true
fails "a skip in the merge queue fails" "$RC"
gate skipped PULL=false DIFF_EVENT=false
fails "a skip on main fails" "$RC"
for r in failure cancelled; do
	gate "$r" FULL_TIER=false
	fails "$r fails on every tier" "$RC"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
