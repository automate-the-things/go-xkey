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
in=/dev/null
run() { # run SCRIPT: it reads $in, its output goes to $out, its exit code to $rc
	rc=0
	PATH="$bin:$PATH" "$work/scripts/$1" >"${out:?}" 2>&1 <"$in" || rc=$?
}

# curl answers for the mock OAuth2 server and for the callback of xkey.
cat >"${bin:?}/curl" <<'EOF'
#!/bin/sh
case "$*" in
*/callback\?*)
	case ${FAKE_CALLBACK:-} in
	fails) echo "fake curl error" >&2; exit 7 ;;
	refused) echo "fake refusal" ;;
	*) echo "Authentication Successful" ;;
	esac
	;;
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
echo "${FAKE_XKEY_URL-http://localhost:8080/default/authorize?state=fake-state&x=1}"
echo "fake xkey output"
if [ -n "${FAKE_XKEY_HANGS:-}" ]; then
	[ "$FAKE_XKEY_HANGS" != stubborn ] || trap '' TERM
	/bin/sleep 30 &
	printf '%s\n' "$$" "$!" >"${FAKE_PIDS:?}"
	wait
fi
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

# The flow stops while the login still runs, or after it ended by itself.
# The cases run side by side, each with its own files, and are checked after.
gone() { # gone: no process of the login of this case is left (a zombie is not)
	for try in 1 2 3 4 5 6 7 8 9 10; do
		left=
		while read -r pid; do
			case $(ps -o stat= -p "$pid") in '' | Z*) ;; *) left=$pid ;; esac
		done <"${FAKE_PIDS:?}"
		[ -n "$left" ] || return 0
		/bin/sleep 0.1
	done
	echo "process $left is left after try $try"
	return 1
}
states="ended:3 hangs:143 stubborn:137"
files() { # files CASE STATE: the files of one run
	out=$work/flow-$1-$2.out
	FAKE_PIDS=$work/flow-$1-$2.pids
	export FAKE_PIDS
}
start() { # start CASE: run the flow once for each state of the login
	for state in $states; do
		(
			state=${state%:*}
			files "$1" "$state"
			: >"${FAKE_PIDS:?}"
			FAKE_XKEY_RC=3
			FAKE_XKEY_HANGS=$state
			[ "$state" != ended ] || FAKE_XKEY_HANGS=
			export FAKE_XKEY_RC FAKE_XKEY_HANGS
			run test-oidc-full-flow.sh
			echo "$rc" >"${out:?}.rc"
		) &
	done
}
stops() { # stops CASE ERROR: the flow failed with ERROR, in each state of the login
	for state in $states; do
		code=${state#*:}
		state=${state%:*}
		files "$1" "$state"
		what_ran="full flow: $1, login $state"
		check "$what_ran: the script fails" [ "$(cat "$out.rc")" -ne 0 ]
		check "$what_ran: the error is shown" shows "ERROR: $2"
		check "$what_ran: the output of xkey is shown" shows "fake xkey output"
		check "$what_ran: the exit code is shown" shows "exited with code $code"
		[ "$state" = ended ] || check "$what_ran: the login did run" [ -s "$FAKE_PIDS" ]
		check "$what_ran: no process is left" gone
	done
}
FAKE_CALLBACK=fails start curl-fails
FAKE_CALLBACK=refused start callback-refused
FAKE_XKEY_URL="http://localhost:8080/default/authorize?x=1" start no-state
FAKE_XKEY_URL="no URL" start no-url
wait
stops curl-fails "Callback failed: curl exited with code 7"
stops callback-refused "Callback failed: fake refusal"
stops no-state "Could not extract state"
stops no-url "Could not extract authorization URL"
unset FAKE_CALLBACK FAKE_XKEY_URL
out=$work/out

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
*+*)
	PATH="\$FAKE_SPECIAL:\$PATH"
	dirname "\$AWS_SHARED_CREDENTIALS_FILE" >"\${FAKE_SEEN:?}"
	ls "\$(dirname "\$AWS_SHARED_CREDENTIALS_FILE")" >>"\${FAKE_SEEN:?}"
	;;
esac
exec "$root/scripts/aws-oidc-login.sh"
EOF
chmod +x "$work/fails/aws" "$work/keeps/tr" "$work/scripts/aws-oidc-login.sh"

# Its temporary folder is one of mktemp, beside a folder that is not its own.
mkdir -p "$work/tmp/neighbour"
echo keep >"${work:?}/tmp/neighbour/file"
export TMPDIR="$work/tmp" FAKE_SEEN="$work/seen"
only_neighbour() { [ "$(ls -A "$work/tmp")" = neighbour ] && [ -s "$work/tmp/neighbour/file" ]; }
seen() { grep -q -- "$1" "$FAKE_SEEN"; }

export FAKE_SPECIAL="$work/fails"
run test-aws-oidc-login.sh
check "aws login: an aws that exits 1 fails the script" [ "$rc" -ne 0 ]
check "aws login: an aws that exits 1 shows its error" shows "fake aws error"
check "aws login: an aws that exits 1 is not reported as passed" not shows "PASSED"
check "aws login: a failure removes the temporary folder and nothing else" only_neighbour

export FAKE_SPECIAL="$work/keeps"
run test-aws-oidc-login.sh
check "aws login: a session name that keeps the + fails the script" [ "$rc" -ne 0 ]

export FAKE_SPECIAL="$bin"
run test-aws-oidc-login.sh
check "aws login: the real script passes" [ "$rc" -eq 0 ]
check "aws login: the real script says so" shows "PASSED"
check "aws login: the temporary folder is one of mktemp" seen "^$work/tmp/tmp\\.[^/]*\$"
check "aws login: the output of the login is shown indented" shows "     Role ARN: arn:aws:iam::"
check "aws login: the output of the login is not written to a file" not seen '^output$'
check "aws login: the end removes the temporary folder and nothing else" only_neighbour

TMPDIR="$work/none"
run test-aws-oidc-login.sh
check "aws login: no temporary folder fails the script" [ "$rc" -ne 0 ]
check "aws login: no temporary folder is not reported as passed" not shows "PASSED"
TMPDIR="$work/tmp"

# test-exec.sh: every value xkey always sets, and the JSON payload on stdin.
in=$work/payload
payload='{"issuer":"i","client_id":"c","access_token":"fake-access","refresh_token":"fake-refresh","id_token":"fake-id"}'
printf '%s\n' "$payload" >"${in:?}"
export OIDC_PROVIDER=i OIDC_ISSUER=i OIDC_CLIENT_ID=c OIDC_SUBJECT=s \
	OIDC_ACCESS_TOKEN=fake-access OIDC_REFRESH_TOKEN=fake-refresh OIDC_ID_TOKEN=fake-id \
	OIDC_EXPIRES_AT=e OIDC_EXPIRES_IN=60 OIDC_SCOPES=openid

run test-exec.sh
check "exec: a complete environment passes" [ "$rc" -eq 0 ]
check "exec: no token value is shown" not shows "fake-"

for name in PROVIDER ISSUER CLIENT_ID SUBJECT ACCESS_TOKEN ID_TOKEN EXPIRES_AT EXPIRES_IN SCOPES; do
	eval "saved=\$OIDC_$name; OIDC_$name="
	run test-exec.sh
	check "exec: an empty OIDC_$name fails the script" [ "$rc" -ne 0 ]
	check "exec: an empty OIDC_$name is named" shows "ERROR: OIDC_$name is not set"
	eval "OIDC_$name=\$saved"
done

# A token of the payload that differs from the variable of the same name.
for name in access id refresh; do
	printf '%s\n' "$payload" | jq -c --arg name "${name}_token" '.[$name] = "fake-other"' >"${in:?}"
	run test-exec.sh
	check "exec: another $name token in the payload fails the script" [ "$rc" -ne 0 ]
	check "exec: another $name token in the payload is named" shows "ERROR: the ${name}_token of the payload"
	check "exec: another $name token in the payload is not shown" not shows "fake-"
done

# A login without a refresh token: the payload has none, the variable is empty
# or not set.
printf '%s\n' "$payload" | jq -c 'del(.refresh_token)' >"${in:?}"
run test-exec.sh
check "exec: a refresh token in the environment only fails the script" [ "$rc" -ne 0 ]
saved=$OIDC_REFRESH_TOKEN
OIDC_REFRESH_TOKEN=''
run test-exec.sh
check "exec: a login without a refresh token passes" [ "$rc" -eq 0 ]
unset OIDC_REFRESH_TOKEN
run test-exec.sh
check "exec: a login with no refresh token variable passes" [ "$rc" -eq 0 ]
printf '%s\n' "$payload" >"${in:?}"
run test-exec.sh
check "exec: a refresh token in the payload only fails the script" [ "$rc" -ne 0 ]
export OIDC_REFRESH_TOKEN="$saved"

for bad in '' 'not json' '{"issuer":"i","client_id":"c","access_token":"fake-access"}' \
	'{"issuer":"other","client_id":"c","access_token":"fake-access","id_token":"fake-id"}'; do
	printf '%s\n' "$bad" >"${in:?}"
	run test-exec.sh
	check "exec: the payload '$bad' fails the script" [ "$rc" -ne 0 ]
done
in=/dev/null

# test-oidc-exec.sh: the tokens of the server reach test-exec.sh.
export FAKE_TOKENS="$work/tokens"
claims=$(printf '%s' '{"sub":"s","iss":"i"}' | base64)
tokens() { # tokens ID_TOKEN: the answer of the token endpoint
	printf '{"access_token":"fake-access","refresh_token":"fake-refresh","id_token":"%s","expires_in":60}\n' "$1" >"${FAKE_TOKENS:?}"
}

tokens "fake-id.$claims.sig"
run test-oidc-exec.sh
check "oidc exec: a full token answer passes" [ "$rc" -eq 0 ]
check "oidc exec: a full token answer says so" shows "completed successfully"
check "oidc exec: no token value is shown" not shows "fake-"

tokens ""
run test-oidc-exec.sh
check "oidc exec: an empty ID token fails the script" [ "$rc" -ne 0 ]
check "oidc exec: an empty ID token is named" shows "ERROR: OIDC_ID_TOKEN is not set"
check "oidc exec: an empty ID token is not reported as success" not shows "completed successfully"

echo '{"id_token":"fake-id","error":"invalid_grant"}' >"${FAKE_TOKENS:?}"
run test-oidc-exec.sh
check "oidc exec: an answer without an access token fails the script" [ "$rc" -ne 0 ]
check "oidc exec: the error of the server is shown" shows "invalid_grant"
check "oidc exec: no token value is shown with the error" not shows "fake-"

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed"; exit 1; }
echo "all checks passed"
