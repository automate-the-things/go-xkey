#!/usr/bin/env bash
#
# The look-up test of a released command-line binary (#543):
#
#   test/release/nss/check.sh BINARY
#
# It runs BINARY in the image of this directory, without a network, and passes
# when the binary finds the host name that only a name-service module of that
# image knows. A binary with a C library of its own does not find it. Needs
# docker; release.yml runs it on each architecture.
set -euo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NAME=release.xkey.test
# A loopback address that nothing else answers with, and a port where nothing
# listens: the error of the command then names the address it found.
ADDRESS=127.87.69.84
PORT=9

if [ $# != 1 ] || [ ! -f "$1" ]; then
	echo "usage: check.sh BINARY" >&2
	exit 2
fi

cid=
work=$(mktemp -d)
trap '[ -z "$cid" ] || docker rm -f "$cid" >/dev/null 2>&1 || true; rm -rf -- "${work:?}"' EXIT
binary=$work/xkey-cli
install -m 0755 -- "$1" "${work:?}/xkey-cli"
image=$(docker build -q --build-arg XKEYTEST_NAME="$NAME" --build-arg XKEYTEST_ADDRESS="$ADDRESS" "$DIR" </dev/null)

# look_up FILE [OPTION...] writes what the binary says when it looks the name
# up in a container with these options.
look_up() {
	local out=$1
	shift
	cid=$(docker create --network none "$@" "$image" \
		timeout 60 /xkey-cli oidc login --issuer "https://$NAME:$PORT" --client-id lookup-test </dev/null)
	docker cp "$binary" "$cid":/xkey-cli >/dev/null
	docker start -a "$cid" </dev/null >"${work:?}/${out:?}" 2>&1 || true
	docker rm -f "$cid" >/dev/null
	cid=
}

# First the test itself: Go's own resolver has to look for the name and not
# find it.
look_up go -e GODEBUG=netdns=go
if ! grep -qF "lookup $NAME" "$work/go" || grep -qF "$ADDRESS" "$work/go"; then
	echo "check.sh: without the module the name must be looked up and not found, so this shows nothing:" >&2
	cat "$work/go" >&2
	exit 1
fi

look_up system
if ! grep -qF "dial tcp $ADDRESS:$PORT" "$work/system"; then
	echo "check.sh: the binary does not find a name that a module of the system knows:" >&2
	cat "$work/system" >&2
	exit 1
fi
echo "${1##*/}: finds a name that only a name-service module of the system knows"
