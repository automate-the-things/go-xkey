#!/bin/sh
# sudo-with-env.sh "NAME ..." COMMAND [ARG...]
#
# Runs COMMAND as root with the caller's value of every NAME that is set, or
# as the caller where the caller is root or sudo would ask for a password.
#
# sudo resets the environment, and `sudo env NAME=value` shows the value to
# every user of the host (and to sudo's log). So the values go through a
# temporary file of mode 0600: the root shell reads and removes it before it
# starts COMMAND, and this script removes it if the root shell did not get
# that far. Only NAMEs and the file's path are ever arguments. A NAME that is
# unset stays unset.
set -eu

names=$1
shift
# The names are part of what eval runs below.
for name in $names; do
	(
		LC_ALL=C
		case $name in
		[!A-Za-z_]* | *[!A-Za-z0-9_]*) exit 1 ;;
		esac
	) || {
		echo "sudo-with-env: $name: not a variable name" >&2
		exit 2
	}
done
command=$(command -v "$1") || {
	echo "sudo-with-env: $1: not found" >&2
	exit 127
}
shift
set -- "$command" "$@"

if [ "$(id -u)" = 0 ] || ! sudo -n true 2>/dev/null; then
	exec "$@"
fi

env_file=
trap '[ -z "$env_file" ] || rm -f -- "${env_file:?}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
umask 077
env_file=$(mktemp "${TMPDIR:-/tmp}/sudo-with-env.XXXXXXXXXX")

# printf is a shell builtin and sed reads the value from its input, so no
# process gets the value as an argument.
for name in $names; do
	eval "[ -n \"\${$name+set}\" ]" || continue
	eval "value=\$$name"
	printf 'export %s=' "$name" >>"${env_file:?}"
	printf '%s\n' "$value" | sed "s/'/'\\\\''/g; 1s/^/'/; \$s/\$/'/" >>"${env_file:?}"
done

status=0
# shellcheck disable=SC2016 # the root shell expands these
sudo -n sh -c '. "$1" && rm -f -- "${1:?}" && shift && exec "$@"' sh "$env_file" "$@" || status=$?
exit "$status"
