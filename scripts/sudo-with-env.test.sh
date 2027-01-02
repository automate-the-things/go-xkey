#!/bin/sh
# Tests scripts/sudo-with-env.sh and the make targets that use it, with a fake
# sudo and a fake go: nothing runs as root. Every external command the script
# starts is replaced by one that logs its arguments and then runs the real one.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT
bin=$work/bin
tmp=$work/tmp
export SWE_ARGV="$work/argv" SWE_SEEN="$work/seen" SWE_MODE="$work/mode"
mkdir "$bin" "$tmp"
fails=0

check() { # check DESCRIPTION COMMAND [ARG...]
	what=$1
	shift
	if "$@"; then echo "ok   $what"; else echo "FAIL $what"; fails=$((fails + 1)); fi
}
not() { ! "$@"; }
logged() { grep -qF -- "$1" "$SWE_ARGV"; }
no_env_file() { [ -z "$(ls -A "$tmp")" ]; }
seen() { [ "$(cat "$SWE_SEEN")" = "$1" ]; }

for tool in mktemp sed rm env cat; do
	real=$(command -v "$tool")
	cat >"${bin:?}/${tool:?}" <<EOF
#!/bin/sh
printf '%s\\n' "$tool \$*" >>"\$SWE_ARGV"
exec "$real" "\$@"
EOF
done
cat >"${bin:?}/id" <<'EOF'
#!/bin/sh
echo "${SWE_UID:-1000}"
EOF

# sudo resets the environment, so the fake keeps only what the test needs.
cat >"$bin/sudo" <<'EOF'
#!/bin/sh
printf '%s\n' "sudo $*" >>"$SWE_ARGV"
[ "${SWE_SUDO:-ok}" != asks ] || exit 1
[ "$1" = -n ] && shift
[ "$1" != true ] || exit 0
case ${SWE_SUDO:-ok} in
fails) exit 7 ;;
interrupted) kill -"$SWE_SIGNAL" "$PPID"; exit 1 ;;
esac
for f in "$TMPDIR"/*; do stat -c %a "$f"; done >"$SWE_MODE"
exec /usr/bin/env -i PATH="$PATH" SWE_ARGV="$SWE_ARGV" SWE_SEEN="$SWE_SEEN" SWE_RC="${SWE_RC:-0}" SUDO=yes TMPDIR="$TMPDIR" "$@"
EOF

# go prints what reached it: under which user, two values, and what is unset.
cat >"$bin/go" <<'EOF'
#!/bin/sh
printf '%s\n' "go $*" >>"$SWE_ARGV"
[ "$1" = test ] || exit 0
printf '%s|%s|%s|%s' "${SUDO:-no}" "${GOPROXY-unset}" "${CC-unset}" "${CXX-unset}" >"$SWE_SEEN"
exit "${SWE_RC:-0}"
EOF
chmod +x "$bin"/*

token=swe-fake-token
proxy="https://user:$token@proxy.example"
odd="gcc -DX='a b' \"\$HOME\" \`x\` \\
second line"

from=$root
script=$root/scripts/sudo-with-env.sh
run() { # run NAME=value... : $script, over go test, started in $from, in a clean environment
	: >"$SWE_ARGV"
	: >"$SWE_SEEN"
	status=0
	(
		cd "$from"
		exec /usr/bin/env -i PATH="$bin:$PATH" TMPDIR="$tmp" SWE_ARGV="$SWE_ARGV" SWE_SEEN="$SWE_SEEN" SWE_MODE="$SWE_MODE" \
			GOPROXY="$proxy" CC="$odd" "$@" \
			"$script" "GOPROXY CC CXX" go test "two words" </dev/null
	) || status=$?
}

run SWE_RC=0
check "the command runs under sudo with the values, and an unset name stays unset" seen "yes|$proxy|$odd|unset"
check "the arguments pass through" logged "go test two words"
check "the file has mode 0600" [ "$(cat "$SWE_MODE")" = 600 ]
check "the value is in no argument list" not logged "$token"
check "the file is gone" no_env_file

run SWE_RC=5
check "the command's exit status is returned" [ "$status" = 5 ]
check "the file is gone after the command failed" no_env_file

run SWE_SUDO=fails
check "a failure of sudo is returned" [ "$status" = 7 ]
check "the file is gone after sudo failed" no_env_file

for signal in HUP INT TERM; do
	run SWE_SUDO=interrupted SWE_SIGNAL=$signal
	check "$signal ends the script with a failure" [ "$status" -gt 128 ]
	check "the file is gone after $signal" no_env_file
done

run SWE_SUDO=asks
check "where sudo would ask, the caller runs the command" seen "no|$proxy|$odd|unset"
run SWE_UID=0
check "root runs the command without sudo" seen "no|$proxy|$odd|unset"
check "and sudo is not called" not logged "sudo "

# The root script is found beside the script, not through the working directory.
from=$work
run SWE_RC=0
check "the script works from another directory" seen "yes|$proxy|$odd|unset"
check "the file is gone after a start from another directory" no_env_file

mkdir "$work/copy"
cp "$root/scripts/sudo-with-env.sh" "$root/scripts/sudo-with-env-root.sh" "$work/copy/"
script=copy/sudo-with-env.sh
run SWE_RC=0
check "the script works by a relative path from another directory" seen "yes|$proxy|$odd|unset"
check "the file is gone after a start by a relative path" no_env_file

rm -f -- "${work:?}/copy/sudo-with-env-root.sh"
run SWE_RC=0 2>"${work:?}/err"
check "a missing root script fails" [ "$status" = 127 ]
check "a missing root script is named in the error" grep -qF "copy/sudo-with-env-root.sh: not found" "$work/err"
check "a missing root script stops the command" seen ""
check "a missing root script stops the script before it makes a file" not logged "mktemp "
check "a missing root script leaves no file" no_env_file

run_missing() {
	PATH="$bin:$PATH" "$root/scripts/sudo-with-env.sh" "" swe-no-such-command 2>/dev/null
}
status=0
run_missing || status=$?
check "a command that does not exist fails" [ "$status" = 127 ]

refused() { # refused NAMES : the script fails with status 2 and runs nothing
	: >"$SWE_ARGV"
	status=0
	PATH="$bin:$PATH" "$root/scripts/sudo-with-env.sh" "$1" touch "$work/ran" </dev/null 2>/dev/null || status=$?
	[ "$status" = 2 ] && [ ! -e "$work/ran" ] && [ ! -e "$work/evaluated" ] && [ ! -s "$SWE_ARGV" ]
}
for name in 1CC C-C C.C 'CC}' "x}\$(touch\${IFS}$work/evaluated)" "CC;touch\${IFS}$work/evaluated"; do
	check "$name is refused as a variable name" refused "CXX $name"
done
check "names with letters, digits and underscores are accepted" \
	env PATH="$bin:$PATH" "$root/scripts/sudo-with-env.sh" "_a CC2 GO_1" true

for target in integration-test-xkmsd-logins integration-test-xkmsd-live-pairing integration-test-xkmsd-live-pairing-real; do
	: >"$SWE_ARGV"
	: >"$SWE_SEEN"
	status=0
	/usr/bin/env -i PATH="$bin:$PATH" HOME="$work" TMPDIR="$tmp" SWE_ARGV="$SWE_ARGV" SWE_SEEN="$SWE_SEEN" SWE_MODE="$SWE_MODE" \
		GOPROXY="$proxy" BIN_DIR="$work/build" \
		make --no-print-directory -C "$root" "$target" BIN_DIR="$work/build" </dev/null >"$work/out" 2>&1 || status=$?
	check "$target passes the values under sudo" seen "yes|$proxy|unset|unset"
	check "$target succeeds" [ "$status" = 0 ]
	check "$target shows the value in no argument list" not logged "$token"
	check "$target leaves no file" no_env_file
done

[ "$fails" = 0 ] || {
	echo "sudo-with-env: $fails checks failed" >&2
	exit 1
}
