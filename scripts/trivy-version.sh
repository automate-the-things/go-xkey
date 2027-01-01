#!/bin/sh
# Print the trivy version .trivy-version pins.
#
#   usage: scripts/trivy-version.sh [pin-file]
#
# The ONE reader of the pin, shared by scripts/install-trivy.sh and
# scripts/licence-inventory.sh, so both take the same file to the same
# version or refuse it alike. The file is read whole, as bytes: it must hold
# exactly one whitespace-delimited token, and that token must be a bare
# semver, each part 0 or a number with no leading zero. Nothing is scrubbed
# (verify, not normalise): a split `0.74 .0`, a second line, or a NUL byte anywhere in the file (which a NUL-delimited
# read stops at, and a command substitution silently drops) is refused, and
# the reason goes to stderr with a non-zero exit.

set -eu

FILE=${1:-$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)/.trivy-version}

if [ ! -r "${FILE}" ]; then
	echo "error: cannot read ${FILE}" >&2
	exit 1
fi
# The one read of the file, as hexadecimal bytes. It stands alone, not in a
# pipeline, so that a read that fails is seen; all checks use what it read.
if ! BYTES=$(LC_ALL=C od -An -v -tx1 < "${FILE}"); then
	echo "error: reading ${FILE} failed" >&2
	exit 1
fi
# The bytes as text: a digit, a dot, a blank for a space, tab or newline,
# and an x, which no version holds, for any other byte.
TEXT=
for byte in ${BYTES}; do
	case "${byte}" in
	00)
		echo "error: ${FILE} holds a NUL byte" >&2
		exit 1
		;;
	09 | 0a | 20) TEXT="${TEXT} " ;;
	2e) TEXT="${TEXT}." ;;
	3[0-9]) TEXT="${TEXT}${byte#3}" ;;
	*) TEXT="${TEXT}x" ;;
	esac
done
# awk counts every token and prints the one only when it is the only one
# and a bare semver; anything else prints nothing.
VERSION=$(printf '%s\n' "${TEXT}" | LC_ALL=C awk '{for(i=1;i<=NF;i++){n++;v=$i}} END{if(n==1 && v ~ /^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/)print v}')
if [ -z "${VERSION}" ]; then
	echo "error: ${FILE} must hold one bare semver (e.g. 0.74.0) and nothing else" >&2
	exit 1
fi
printf '%s\n' "${VERSION}"
