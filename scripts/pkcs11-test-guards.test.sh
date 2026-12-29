#!/usr/bin/env bash
#
# Tests the two guards of the PKCS#11 test targets: a target stops before it
# starts anything unless WITH_PKCS11 is 1, and it fails when `go test` ran no
# test.
#
# make runs with a stub go and a stub softhsm2-util that record their calls.
# Two sections run the real go command on a small module in the temporary
# directory. No network, no container and no SoftHSM.
set -uo pipefail
unset CDPATH # cd prints the directory that it finds there
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
section() { printf '\n%s\n' "$1"; }
die() { echo "the self-test cannot run: $1" >&2; exit 1; }

# A case starts this script again to see it stop: SELFTEST_PROBE names the step,
# directory, stubs or probes, after which that run ends in any event. It ends
# with an error, so that a value left in the environment never passes for a good run.
probe_ends() {
	[ "${SELFTEST_PROBE:-}" != "$1" ] || die "the probe went past the step: $1"
}

# The settings of a calling make or shell must not reach the cases.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKELEVEL MAKEFILES WITH_PKCS11 GOFLAGS LC_ALL

# The directory has a space in its name, and the recipes make their temporary
# directories in it, so every case also shows that such a TMPDIR works.
MADE=$(mktemp -d "${TMPDIR:-/tmp}/pkcs11 guards.XXXXXX") ||
	{ echo "mktemp -d failed: no temporary directory" >&2; exit 1; }
# A relative TMPDIR gives a relative path, which is lost after a cd.
WORK=$(cd "${MADE:?}" && pwd) || die "no absolute path of the temporary directory $MADE"
trap 'rm -rf "${WORK:?}"' EXIT
# A colon ends an entry of PATH: the cases would not find the stubs.
[[ "$WORK" != *:* ]] || die "the temporary directory has a colon in its name: $WORK"
mkdir "$WORK/tmp" || die "no directory for the recipes"
probe_ends directory
export TMPDIR="$WORK/tmp"

FIDO2_PKG=./test/integration/fido2/
CERT_PKG=./test/integration/piv/
KEY_PKG=./cmd/xkey/cmd/

mkdir "$WORK/bin" "$WORK/no-tmp" "$WORK/no-dir" "$WORK/no-chmod" || die "no directory for the stubs"
export CALLS="$WORK/calls"

# The stub go prints what `go test -v` prints for one passing test. The package
# is its last argument; EMPTY_PKG, SKIP_PKG and FAIL_PKG name the package whose
# run has no test, skips its test, or fails after its test started.
cat >"${WORK:?}/bin/go" <<'EOF' || die "no stub go"
#!/bin/sh
echo "go $*" >>"${CALLS:?}"
for pkg in "$@"; do :; done
if [ "$pkg" = "${EMPTY_PKG:-}" ]; then
	echo "testing: warning: no tests to run"
	echo PASS
	exit 0
fi
echo "=== RUN   TestStub"
if [ "$pkg" = "${SKIP_PKG:-}" ]; then
	echo "--- SKIP: TestStub (0.00s)"
elif [ "$pkg" = "${FAIL_PKG:-}" ]; then
	echo "--- FAIL: TestStub (0.00s)"
	exit 1
else
	echo "--- PASS: TestStub (0.00s)"
fi
echo PASS
EOF

cat >"${WORK:?}/bin/softhsm2-util" <<'EOF' || die "no stub softhsm2-util"
#!/bin/sh
echo "softhsm2-util $*" >>"${CALLS:?}"
echo "LC_ALL=${LC_ALL-}" >>"${CALLS:?}"
EOF

# real-go runs the target's own go command line in the module below. The
# Makefile has a MODULE of its own, which make would pass on instead.
export STUB_MODULE="$WORK/module"
cat >"${WORK:?}/bin/real-go" <<'EOF' || die "no stub real-go"
#!/bin/sh
echo "go $*" >>"${CALLS:?}"
cd "$STUB_MODULE" && exec "$REAL_GO" "$@"
EOF

# The stubs of the two cases that start this script again. no-tmp has a mktemp
# that fails. Its mkdir, the first command that uses the directory, records the
# call and kills that run: without the stop it would go on with the empty path.
cat >"${WORK:?}/no-tmp/mktemp" <<'EOF' || die "no stub mktemp"
#!/bin/sh
exit 1
EOF
cat >"${WORK:?}/no-tmp/mkdir" <<'EOF' || die "no stub mkdir"
#!/bin/sh
echo "mkdir $*" >>"${CALLS:?}"
kill -KILL "$PPID"
EOF
# no-dir has a mktemp that names a directory which does not exist.
cat >"${WORK:?}/no-dir/mktemp" <<'EOF' || die "no stub mktemp"
#!/bin/sh
echo "${TMPDIR:?}/gone"
EOF
# no-chmod has a chmod that changes nothing and exits with CHMOD_RC.
cat >"${WORK:?}/no-chmod/chmod" <<'EOF' || die "no stub chmod"
#!/bin/sh
exit "${CHMOD_RC:?}"
EOF

# stub_path DIR prints the PATH of a case whose stubs are in DIR.
stub_path() { printf '%s' "$1:$PATH"; }

# A stub that cannot be executed, as in a TMPDIR mounted noexec, must end the
# run here: PATH would give the cases the real command in its place.
STUBS=("$WORK"/bin/{go,softhsm2-util,real-go} "$WORK"/no-tmp/{mktemp,mkdir} "$WORK/no-dir/mktemp" "$WORK/no-chmod/chmod")
chmod +x "${STUBS[@]}" || die "chmod failed on the stubs"
for stub in "${STUBS[@]}"; do
	[ -x "$stub" ] || die "$stub cannot be executed"
	# The recipes run in ROOT, where a relative path has another meaning.
	found=$(cd "$ROOT" && PATH=$(stub_path "${stub%/*}") && type -P "${stub##*/}")
	[ "$found" = "$stub" ] || die "PATH finds '$found' and not the stub $stub"
done
probe_ends stubs

# command_path NAME prints the absolute path of a command. A relative entry of
# PATH gives a relative path, which is lost after a cd.
command_path() {
	local found
	found=$(type -P "$1") || die "$1 is not on PATH"
	[[ "$found" == /* ]] || found=$PWD/$found
	printf '%s' "$found"
}
# The lookup comes after the steps above: a run that ends there starts in
# another directory, where a relative entry of PATH finds no go.
REAL_GO=$(command_path go) || exit 1
export REAL_GO

# test_package DIR FILE TEST writes a package with one passing test to the
# module. The test has the build constraint of FILE, the repository's test file
# in DIR. The package also has a test without a constraint, which no selector of
# the recipes matches: go test passes when the tags leave the first test out, as
# it does in the repository, and runs the second when a recipe has no -run.
test_package() {
	local constraint
	constraint=$(grep -m 1 '^//go:build ' "$ROOT/$1$2") ||
		die "$1$2 has no build constraint"
	mkdir -p "$WORK/module/$1" || die "no directory for $1"
	printf 'package stub\n\nimport "testing"\n\nfunc TestNotSelected(t *testing.T) {}\n' \
		>"${WORK:?}/module/${1:?}/other_test.go" || die "no unselected test for $1"
	printf '%s\n\npackage stub\n\nimport "testing"\n\nfunc %s(t *testing.T) {}\n' \
		"$constraint" "$3" >"${WORK:?}/module/${1:?}/stub_test.go" || die "no test for $1"
}
mkdir "$WORK/module" || die "no directory for the module"
printf 'module example.test/stub\n\ngo 1.21\n' >"${WORK:?}/module/go.mod" || die "no go.mod"
test_package "$FIDO2_PKG" backend_test.go TestWebAuthnFlow_AllBackends_Stub
test_package "$CERT_PKG" pkcs11_cert_storage_test.go TestPKCS11CertStorage_Stub
test_package "$KEY_PKG" piv_pkcs11_commands_test.go TestPKCS11PIV_KeyOutlivesTheProcess

# run ARG... runs make with the stubs. GO is a name that PATH finds, because the
# recipes split a path that has a space. It sets RC, OUT (the output, both
# streams) and the calls file.
run() {
	: >"${CALLS:?}"
	OUT=$(PATH=$(stub_path "$WORK/bin") LC_ALL=C make --no-print-directory -C "$ROOT" GO=go "$@" 2>&1)
	RC=$?
}

# passes NAME: the last run succeeded.
passes() {
	if [ "$RC" -eq 0 ]; then ok "$1"; else no "$1" "exit 0" "exit $RC: $OUT"; fi
}

# fails_with NAME TEXT: the last run failed, and its output has TEXT.
fails_with() {
	if [ "$RC" -ne 0 ] && [[ "$OUT" == *"$2"* ]]; then
		ok "$1"
	else
		no "$1" "a failure with: $2" "exit $RC: $OUT"
	fi
}

# tested prints the packages the last run gave to go test, in order.
tested() {
	local line
	local -a pkgs=()
	while read -r line; do
		[[ "$line" == "go test "* ]] && pkgs+=("${line##* }")
	done <"$CALLS"
	echo "${pkgs[*]-}"
}

section "the self-test stops when it gets no temporary directory"
# probe STEP STUBS runs this script again, at most to the end of STEP, with the
# commands of the directory STUBS first on PATH. That run starts in the
# temporary directory, not in the repository. It sets RC, OUT and the calls.
probe() {
	: >"${CALLS:?}"
	OUT=$(cd "$WORK/tmp" && SELFTEST_PROBE="$1" PATH=$(stub_path "$WORK/$2") \
		"$BASH" "$ROOT/scripts/${BASH_SOURCE[0]##*/}" 2>&1)
	RC=$?
}
probe directory no-tmp
fails_with "a failing mktemp is an error" "mktemp -d failed"
eq "nothing is built from the empty path" "" "$(<"$CALLS")"
eq "the run ends at the failing mktemp" "mktemp -d failed: no temporary directory" "$OUT"
probe directory no-dir
fails_with "a temporary directory without an absolute path is an error" "no absolute path of the temporary directory"

section "a relative TMPDIR and a relative go become absolute"
TMPDIR=. probe stubs bin
eq "with TMPDIR=. PATH finds the stubs" "1 the self-test cannot run: the probe went past the step: stubs" "$RC $OUT"
if [[ "$REAL_GO" == /* && "$WORK" == /* ]]; then
	ok "the paths of this run are absolute"
else
	no "the paths of this run are absolute" "two absolute paths" "$REAL_GO $WORK"
fi

section "the self-test stops when a stub cannot be executed"
export CHMOD_RC
CHMOD_RC=0
probe stubs no-chmod
fails_with "a stub that is not executable is an error" "/bin/go cannot be executed"
CHMOD_RC=1
probe stubs no-chmod
fails_with "a failing chmod is an error" "chmod failed on the stubs"

section "the self-test stops when PATH does not find a stub"
# Without its check, each run ends at its step, before any make; the stubs of
# this run are on its PATH as well.
mkdir "$WORK/tmp/a:b" || die "no directory with a colon"
TMPDIR="$WORK/tmp/a:b" probe directory bin
fails_with "a colon in the temporary directory is an error" "the temporary directory has a colon in its name"
eq "a colon stops the run before any call" "" "$(<"$CALLS")"
# A function in the place of `type` tells that run of another command.
export OTHER_BIN="$WORK/bin"
# shellcheck disable=SC2329 # the started run calls it
type() { echo "$OTHER_BIN/$2"; }
export -f type
probe stubs bin
unset -f type
fails_with "a stub that PATH does not find is an error" "PATH finds '$WORK/bin/go' and not the stub $WORK/tmp/"
eq "a stub that PATH does not find stops the run before any call" "" "$(<"$CALLS")"

section "a run that a case starts ends at its step"
for step in directory stubs; do
	probe "$step" bin
	eq "the probe ends after the step $step" "1 the self-test cannot run: the probe went past the step: $step" "$RC $OUT"
done

probe_ends probes

section "the cases above pass when only a relative entry of PATH has go"
# The directory tools has the commands that the run needs up to here, without go.
mkdir -p "$WORK/tools" "$WORK/tmp/go/bin" || die "no directory for the tools"
for tool in cat chmod dirname grep mkdir mktemp rm; do
	tool_path=$(command_path "$tool") || exit 1
	ln -s "$tool_path" "$WORK/tools/$tool" || die "no link to $tool"
done
ln -s "$REAL_GO" "$WORK/tmp/go/bin/go" || die "no link to go"
PATH=./go/bin probe probes tools
if [[ "$OUT" == *"the probe went past the step: probes" && "$OUT" != *"  FAIL "* ]]; then
	ok "with PATH=./go/bin the cases above pass"
else
	no "with PATH=./go/bin the cases above pass" "no failed case up to the step probes" "exit $RC: $OUT"
fi

section "a target stops before any call unless WITH_PKCS11 is 1"
for target in integration-test-fido2-adapter integration-test-piv-pkcs11 integration-test-pkcs11; do
	for value in 0 false "" "1 0"; do
		run WITH_PKCS11="$value" "$target"
		fails_with "$target refuses WITH_PKCS11='$value'" "$target needs WITH_PKCS11=1"
		eq "$target WITH_PKCS11='$value' calls nothing" "" "$(<"$CALLS")"
	done
done

section "the default and WITH_PKCS11=1 run every test call"
run integration-test-pkcs11
passes "integration-test-pkcs11 by default"
eq "the default runs the three packages" "$FIDO2_PKG $CERT_PKG $KEY_PKG" "$(tested)"
if [[ "$(<"$CALLS")" == "softhsm2-util "* ]]; then
	ok "the token comes first"
else
	no "the token comes first" "softhsm2-util ..." "$(<"$CALLS")"
fi
# The cases below look for messages of make, which it translates.
if [[ "$(<"$CALLS")" == *$'\nLC_ALL=C\n'* ]]; then
	ok "make runs with LC_ALL=C"
else
	no "make runs with LC_ALL=C" "LC_ALL=C" "$(<"$CALLS")"
fi
run WITH_PKCS11=1 integration-test-pkcs11
passes "integration-test-pkcs11 WITH_PKCS11=1"

section "each test call fails by itself when no test ran, or when go fails"
# each_call TARGET PACKAGE checks the one call of TARGET that tests PACKAGE;
# its other calls pass.
each_call() {
	export EMPTY_PKG="$2"
	run "$1"
	unset EMPTY_PKG
	fails_with "$1 without a test in $2" "$1: no test in $2 matches"

	export SKIP_PKG="$2"
	run "$1"
	unset SKIP_PKG
	passes "$1 with a skipped test in $2"

	# make names the target whose recipe failed.
	export FAIL_PKG="$2"
	run "$1"
	unset FAIL_PKG
	fails_with "$1 with a failing go command on $2" "$1] Error 1"
}
each_call integration-test-fido2-adapter "$FIDO2_PKG"
each_call integration-test-piv-pkcs11 "$CERT_PKG"
each_call integration-test-piv-pkcs11 "$KEY_PKG"

section "GOFLAGS=-json does not make a good run look empty (real go)"
export GOFLAGS=-json GOTOOLCHAIN=local
run GO=real-go integration-test-pkcs11
passes "integration-test-pkcs11 with GOFLAGS=-json"
eq "the real go ran the three packages" "$FIDO2_PKG $CERT_PKG $KEY_PKG" "$(tested)"

section "flags of the caller without -v do not make a good run look empty (real go)"
for flags in "" "-v=false "; do
	run GO=real-go INTEGRATION_TEST_FLAGS="$flags-tags='integration linux pkcs11'" integration-test-pkcs11
	passes "integration-test-pkcs11 with the flags '$flags-tags=...'"
	eq "'$flags-tags=...' runs the three packages" "$FIDO2_PKG $CERT_PKG $KEY_PKG" "$(tested)"
done

section "without the pkcs11 tag no package has a test (real go)"
run GO=real-go PKCS11_TAG= integration-test-pkcs11
fails_with "integration-test-pkcs11 without the tag" "integration-test-fido2-adapter: no test in $FIDO2_PKG matches"
# -i goes on after a failed call, so that each package is tested.
run -i GO=real-go PKCS11_TAG= integration-test-pkcs11
for pkg in "$FIDO2_PKG" "$CERT_PKG" "$KEY_PKG"; do
	if [[ "$OUT" == *"no test in $pkg matches"* ]]; then
		ok "$pkg has no test without the tag"
	else
		no "$pkg has no test without the tag" "no test in $pkg matches" "$OUT"
	fi
done
if [[ "$OUT" != *TestNotSelected* ]]; then
	ok "no recipe runs a test that its selector leaves out"
else
	no "no recipe runs a test that its selector leaves out" "no TestNotSelected" "$OUT"
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
