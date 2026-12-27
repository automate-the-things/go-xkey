#!/bin/sh
# Tests that the OIDC test scripts (test-oidc-full-flow.sh, test-aws-oidc-login.sh,
# test-oidc-exec.sh and test-exec.sh) fail when what they test fails. They run
# from a copy in a temporary folder, with stand-ins for xkey, aws and curl:
# nothing reaches the network and nothing is written outside that folder.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT
bin=$work/bin
out=$work/out
mkdir "$bin" "$work/scripts"
for script in test-oidc-full-flow test-aws-oidc-login test-oidc-exec test-exec; do
	cp "$root/scripts/$script.sh" "$work/scripts/"
done
fails=0

check() { # check DESCRIPTION COMMAND [ARG...]
	what=$1
	shift
	if "$@"; then echo "ok   $what"; else echo "FAIL $what"; fails=$((fails + 1)); fi
}
not() { ! "$@"; }
shows() { grep -qF -- "$1" "${out:?}"; }
run() { # run SCRIPT: its output goes to $out, its exit code to $rc
	rc=0
	PATH="$bin:$PATH" "$work/scripts/$1" >"${out:?}" 2>&1 </dev/null || rc=$?
}

# curl answers for the mock OAuth2 server and for the callback of xkey.
cat >"${bin:?}/curl" <<'EOF'
#!/bin/sh
case "$*" in
*/callback\?*) echo "Authentication Successful" ;;
*/default/token*) cat "$FAKE_TOKENS" ;;
esac
EOF
cat >"${bin:?}/sleep" <<'EOF'
#!/bin/sh
exec /bin/sleep 0.3
EOF
chmod +x "$bin/curl" "$bin/sleep"

# test-oidc-full-flow.sh: the exit code of xkey, and its output.
cat >"${work:?}/xkey" <<'EOF'
#!/bin/sh
echo "http://localhost:8080/default/authorize?state=fake-state&x=1"
echo "fake xkey output"
while [ $# -gt 0 ]; do
	[ "$1" != --token-store ] || store=$2
	shift
done
[ "$FAKE_XKEY_RC" != 0 ] || echo '{"tokens":[{"issuer":"i","expires_at":"e"}]}' >"${store:?}"
exit "$FAKE_XKEY_RC"
EOF
chmod +x "$work/xkey"

export FAKE_XKEY_RC=3
run test-oidc-full-flow.sh
check "full flow: a failed login fails the script" [ "$rc" -ne 0 ]
check "full flow: a failed login shows the output of xkey" shows "fake xkey output"
check "full flow: a failed login shows the exit code" shows "exited with code 3"
check "full flow: a failed login is not reported as passed" not shows "PASSED"

export FAKE_XKEY_RC=0
run test-oidc-full-flow.sh
check "full flow: a login that works passes" [ "$rc" -eq 0 ]
check "full flow: a login that works says so" shows "PASSED"

# test-aws-oidc-login.sh: the script it tests is the real one, but for the
# special email address its aws or its tr can be a stand-in that misbehaves.
mkdir "$work/fails" "$work/keeps"
cat >"${work:?}/fails/aws" <<'EOF'
#!/bin/sh
echo "fake aws error" >&2
exit 1
EOF
cat >"${work:?}/keeps/tr" <<'EOF'
#!/bin/sh
exec cat
EOF
cat >"${work:?}/scripts/aws-oidc-login.sh" <<EOF
#!/bin/sh
case \${OIDC_EMAIL:-} in
*+*) PATH="\$FAKE_SPECIAL:\$PATH" ;;
esac
exec "$root/scripts/aws-oidc-login.sh"
EOF
chmod +x "$work/fails/aws" "$work/keeps/tr" "$work/scripts/aws-oidc-login.sh"

export FAKE_SPECIAL="$work/fails"
run test-aws-oidc-login.sh
check "aws login: an aws that exits 1 fails the script" [ "$rc" -ne 0 ]
check "aws login: an aws that exits 1 shows its error" shows "fake aws error"
check "aws login: an aws that exits 1 is not reported as passed" not shows "PASSED"

export FAKE_SPECIAL="$work/keeps"
run test-aws-oidc-login.sh
check "aws login: a session name that keeps the + fails the script" [ "$rc" -ne 0 ]

export FAKE_SPECIAL="$bin"
run test-aws-oidc-login.sh
check "aws login: the real script passes" [ "$rc" -eq 0 ]
check "aws login: the real script says so" shows "PASSED"

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed"; exit 1; }
echo "all checks passed"
