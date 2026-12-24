#!/usr/bin/env bash
#
# Tests the two guards of the PKCS#11 test targets: a target stops before it
# starts anything unless WITH_PKCS11 is 1, and it fails when `go test` ran no
# test.
#
# make runs with a stub go and a stub softhsm2-util that record their calls.
# One case runs the real go command on a small module in the temporary
# directory. No network, no container and no SoftHSM.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { [ "$2" = "$3" ] && ok "$1" || no "$1" "$2" "$3"; }
section() { printf '\n%s\n' "$1"; }

# The settings of a calling make or shell must not reach the cases.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKELEVEL MAKEFILES WITH_PKCS11 GOFLAGS

REAL_GO=$(command -v go) || { echo "go is not on PATH" >&2; exit 1; }
WORK=$(mktemp -d) || { echo "mktemp -d failed: no temporary directory" >&2; exit 1; }
trap 'rm -rf "$WORK"' EXIT

FIDO2_PKG=./test/integration/fido2/
CERT_PKG=./test/integration/piv/
KEY_PKG=./cmd/xkey/cmd/

mkdir "$WORK/bin"
export CALLS="$WORK/calls"

# The stub go prints what `go test -v` prints for one passing test. The package
# is its last argument; EMPTY_PKG, SKIP_PKG and FAIL_PKG name the package whose
# run has no test, skips its test, or fails after its test started.
cat >"$WORK/bin/go" <<'EOF'
#!/bin/sh
echo "go $*" >>"$CALLS"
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

cat >"$WORK/bin/softhsm2-util" <<'EOF'
#!/bin/sh
echo "softhsm2-util $*" >>"$CALLS"
EOF

# real-go runs the target's own go command line in the module below.
cat >"$WORK/bin/real-go" <<EOF
#!/bin/sh
echo "go \$*" >>"\$CALLS"
cd "$WORK/module" && exec "$REAL_GO" "\$@"
EOF
chmod +x "$WORK/bin/go" "$WORK/bin/softhsm2-util" "$WORK/bin/real-go"

# test_package DIR TEST writes a package with one passing test to the module.
test_package() {
	mkdir -p "$WORK/module/$1"
	printf 'package stub\n\nimport "testing"\n\nfunc %s(t *testing.T) {}\n' "$2" >"$WORK/module/$1/stub_test.go"
}
mkdir "$WORK/module"
printf 'module example.test/stub\n\ngo 1.21\n' >"$WORK/module/go.mod"
test_package "$FIDO2_PKG" TestWebAuthnFlow_AllBackends_Stub
test_package "$CERT_PKG" TestPKCS11CertStorage_Stub
test_package "$KEY_PKG" TestPKCS11PIV_KeyOutlivesTheProcess

# run ARG... runs make with the stubs. It sets RC, OUT (the output, both
# streams) and the calls file.
run() {
	: >"$CALLS"
	OUT=$(PATH="$WORK/bin:$PATH" make --no-print-directory -C "$ROOT" GO="$WORK/bin/go" "$@" 2>&1)
	RC=$?
}

# passes NAME: the last run succeeded.
passes() {
	[ "$RC" -eq 0 ] && ok "$1" || no "$1" "exit 0" "exit $RC: $OUT"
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
# A second run of this script gets a mktemp that fails. Its mkdir, the first
# command that uses the directory, records the call and kills that run: without
# the stop it would go on to write below /, and to start itself again.
mkdir "$WORK/no-tmp"
printf '#!/bin/sh\nexit 1\n' >"$WORK/no-tmp/mktemp"
cat >"$WORK/no-tmp/mkdir" <<'EOF'
#!/bin/sh
echo "mkdir $*" >>"$CALLS"
kill -KILL "$PPID"
EOF
chmod +x "$WORK/no-tmp/mktemp" "$WORK/no-tmp/mkdir"
: >"$CALLS"
OUT=$(PATH="$WORK/no-tmp:$PATH" "$BASH" "${BASH_SOURCE[0]}" 2>&1)
RC=$?
fails_with "a failing mktemp is an error" "mktemp -d failed"
eq "nothing is built from the empty path" "" "$(<"$CALLS")"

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
[[ "$(<"$CALLS")" == "softhsm2-util "* ]] && ok "the token comes first" ||
	no "the token comes first" "softhsm2-util ..." "$(<"$CALLS")"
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
run GO="$WORK/bin/real-go" integration-test-pkcs11
passes "integration-test-pkcs11 with GOFLAGS=-json"
eq "the real go ran the three packages" "$FIDO2_PKG $CERT_PKG $KEY_PKG" "$(tested)"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
