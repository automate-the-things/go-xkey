#!/usr/bin/env bash
#
# Tests that the WITH_* toggles select xkey's build tags the same way however
# they are given, and that the opt-outs drop their tags.
#
# Ported from go-xkms test/scripts/xkey-build-tags.test.sh (go-xkms #2982
# removed it with xkey/). There the root Makefile built xkey with the tags
# `make -C xkey print-build-tags` printed, and the test checked the root
# forwarded every toggle to that sub-make. go-xkey's Makefile is that xkey
# Makefile, with no root above it, so the reference is its own
# print-build-tags with the toggles on the command line, and each case is
# checked against a makefile that includes it, with the toggles on the
# command line and as assignments (which a $(shell) child never inherits,
# and which a GNU make before 4.4 is the form command-line variables take).
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { [ "$2" = "$3" ] && ok "$1" || no "$1" "$2" "$3"; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# normalize collapses the whitespace runs the tag lists carry.
normalize() { tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//'; }

# xkey_tags TOGGLE... prints the tags xkey's Makefile selects on its own.
xkey_tags() {
	make -s --no-print-directory -C "$ROOT" "$@" print-build-tags | normalize
}

# including_makefile ASSIGNMENT... writes a makefile that sets ASSIGNMENTs,
# includes xkey's Makefile and prints its BUILD_TAGS, and prints its path.
including_makefile() {
	local mk
	mk=$(mktemp "$WORK/incl-XXXXXX.mk")
	for assignment in "$@"; do
		printf '%s := %s\n' "${assignment%%=*}" "${assignment#*=}" >>"$mk"
	done
	printf 'include %s/Makefile\nprint-xkey-tags: ; @echo $(BUILD_TAGS)\n' "$ROOT" >>"$mk"
	echo "$mk"
}

# incl_tags_cmdline TOGGLE... prints the including makefile's BUILD_TAGS
# with the toggles on the command line.
incl_tags_cmdline() {
	make -s --no-print-directory -C "$ROOT" -f "$(including_makefile)" "$@" print-xkey-tags | normalize
}

# incl_tags_assigned TOGGLE... prints the including makefile's BUILD_TAGS
# with the toggles set as makefile assignments rather than command-line
# variables.
incl_tags_assigned() {
	make -s --no-print-directory -C "$ROOT" -f "$(including_makefile "$@")" print-xkey-tags | normalize
}

check() {
	local name="$1"
	shift
	local want
	want=$(xkey_tags "$@")
	if [ -z "$want" ]; then
		no "$name (print-build-tags)" "a tag list" "nothing"
		return
	fi
	eq "$name (command line)" "$want" "$(incl_tags_cmdline "$@")"
	eq "$name (makefile assignment)" "$want" "$(incl_tags_assigned "$@")"
}

section "xkey tags match xkey's own selection"
check "defaults"
check "PKCS#11 and the AWS umbrella off" WITH_PKCS11=0 WITH_AWS=0
check "GCP umbrella off" WITH_GCP=0
check "Azure umbrella and MinIO off" WITH_AZURE=0 WITH_MINIO=0
check "individual object-storage toggles off" WITH_AWS_S3=0 WITH_GLACIER=0 WITH_GCP_STORAGE=0

section "opt-outs actually drop the tags"
TAGS=$(incl_tags_assigned WITH_PKCS11=0 WITH_AWS=0)
for tag in pkcs11 awss3 glacier; do
	eq "WITH_PKCS11=0 WITH_AWS=0 drops $tag" "0" "$(tr ' ' '\n' <<<"$TAGS" | grep -cx "$tag")"
done

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
