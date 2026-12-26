#!/usr/bin/env bash
#
# Self-test of scripts/release-build.sh (#117: every release up to
# v0.67.18-alpha shipped `xkey` without the desktop app, and nothing failed):
#   - its checks, on stand-in binaries whose build information, libraries and
#     --gui output each case sets: what a good binary of each variant passes,
#     and each defect that must stop the release;
#   - what it installs and builds for each variant, with stand-ins for apt-get,
#     dpkg, go, gcc and make that record their arguments;
#   - the C libraries it records from the linker's map and the loader;
#   - its tag list against the Makefile, and the workflow that calls it.
# No network, no container, and nothing is written to the checkout.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/scripts/release-build.sh"
WORKFLOW="$ROOT/.github/workflows/release.yml"
if [ $# -gt 0 ]; then
	echo "error: unknown argument: $*" >&2
	exit 2
fi
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# has NAME TEXT, hasnt NAME TEXT: the last run's output contains TEXT, or not.
has() { case $OUT in *"$2"*) ok "$1" ;; *) no "$1" "output with: $2" "$OUT" ;; esac; }
hasnt() { case $OUT in *"$2"*) no "$1" "output without: $2" "$OUT" ;; *) ok "$1" ;; esac; }
section() { printf '\n%s\n' "$1"; }
# must COMMAND... makes a fixture, and stops the self-test when it cannot: a
# check of a fixture that is not there can pass.
must() {
	"$@" && return
	echo "error: cannot make a fixture: $*" >&2
	exit 1
}

# `make lint-gates` exports its own flags and overrides; the runs below start
# without them.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEOVERRIDES MAKELEVEL GO_BUILD_TAGS
unset GOFIPS140 GOARCH CC VERSION COMMIT DATE TAGS

WORK=$(mktemp -d) || { echo "error: cannot make the work directory" >&2; exit 1; }
trap 'rm -rf "${WORK:?}"' EXIT
BIN="$WORK/bin"
must mkdir -p "$BIN"

# --- the stand-ins -----------------------------------------------------------

# stand_in NAME reads the body of a shell script from standard input.
# Each has map, which copies $WORK/map to the file that a linker flag in its
# argument names, as the linker would write it.
# shellcheck disable=SC2329 # must calls it
stand_in() {
	{
		cat <<'EOF' && cat
#!/bin/sh
map() {
	case $1 in *-Wl,-Map=*) ;; *) return 0 ;; esac
	to=${1#*-Wl,-Map=}
	[ ! -e "$WORK/map" ] || cp "$WORK/map" "${to%%\'*}"
}
EOF
	} >"${BIN:?}/${1:?}" && chmod +x "${BIN:?}/${1:?}"
}

# go: `go build` and every command that changes something are recorded, and
# the build information of any binary is $WORK/info.
must stand_in go <<'EOF'
case "$1 ${2:-}" in
"env GOHOSTARCH") echo amd64 ;;
"version -m") cat "$WORK/info" ;;
"list -m") echo example.test/m ;;
"build "*)
	{ echo "GOFIPS140=${GOFIPS140:-} CGO_ENABLED=${CGO_ENABLED:-}"; printf '%s\n' "$@"; } >"$WORK/calls"
	map "$*"
	while [ $# -gt 1 ]; do
		case $1 in -o) cp "$WORK/app" "$2" ;; esac
		shift
	done
	;;
*) echo "unexpected: go $*" >&2; exit 1 ;;
esac
EOF
must stand_in readelf <<'EOF'
cat "$WORK/dynamic"
EOF
must stand_in gcc <<'EOF'
cat "$WORK/archive"
EOF
must stand_in make <<'EOF'
{ echo "CC=${CC:-}"; printf '%s\n' "$@"; } >"$WORK/calls"
map "$*"
for arg; do
	case $arg in CLI_BIN=*) cp "$WORK/app" "${arg#CLI_BIN=}" ;; esac
done
EOF
# ldd answers with $WORK/loaded. For dpkg-query, libusb-1.0.a is from its own
# package, no package has unowned.a, every other file is from libc6-dev, and
# $WORK/fields and $WORK/usb-fields are the versions of the two.
must stand_in ldd <<'EOF'
cat "$WORK/loaded"
EOF
must stand_in dpkg-query <<'EOF'
case $1 in
-S) case $2 in */unowned.a) exit 1 ;; */libusb-1.0.a) echo "libusb-1.0-0-dev:amd64: $2" ;; *) echo "libc6-dev:amd64: $2" ;; esac ;;
-W) case $4 in libusb*) cat "$WORK/usb-fields" ;; *) cat "$WORK/fields" ;; esac ;;
esac
EOF
for tool in apt-get dpkg; do
	must stand_in "$tool" <<EOF
echo "$tool \$*" >>"\$WORK/calls"
EOF
done
export WORK

# run ARGUMENT... runs the script with the stand-ins; sets OUT and RC.
run() {
	OUT=$(PATH="$BIN:$PATH" "$SCRIPT" "$@" 2>&1)
	RC=$?
}
calls() { cat "$WORK/calls"; }

BACKENDS=pkcs8,tpm2,ble
DESKTOP=production,webkit2_41,usb,codec_json
GTK="libwebkit2gtk-4.1.so.0 libgtk-3.so.0 libglib-2.0.so.0 libudev.so.1 libc.so.6"

# info TAGS [SETTING]: the build information, as `go version -m` prints it.
# shellcheck disable=SC2329 # must calls it
info() {
	{
		printf '%s: go1.27.5\n\tpath\texample.test/m/cmd/xkey\n' "$WORK/app"
		printf '\tdep\t%s\tv1.0.0\n' "${MODULE:-example.test/dep}"
		printf '\tbuild\t-ldflags="-s -w"\n\tbuild\t-tags=%s\n\tbuild\tGOARCH=%s\n' "$1" "${ARCH:-amd64}"
		if [ -n "${2:-}" ]; then printf '\tbuild\t%s\n' "$2"; fi
	} >"$WORK/info"
}
# libraries NAME...: the dynamic section, as readelf prints it.
# shellcheck disable=SC2329 # must calls it
libraries() {
	if [ $# -eq 0 ]; then
		printf '\nThere is no dynamic section in this file.\n'
	else
		printf '\nDynamic section at offset 0x10 contains %d entries:\n  Tag        Type                         Name/Value\n' "$(($# + 1))"
		printf ' 0x0000000000000001 (NEEDED)             Shared library: [%s]\n' "$@"
		printf ' 0x000000000000000c (INIT)               0x406000\n'
	fi >"$WORK/dynamic"
}
# app EXIT LINE...: a binary that prints the lines and exits.
# shellcheck disable=SC2329 # must calls it
app() {
	local rc=$1
	shift
	{
		# shellcheck disable=SC2016 # the stand-in expands them
		printf '#!/bin/sh\n[ "$*" = --gui ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || exit 99\n'
		printf "echo '%s'\n" "$@"
		printf 'exit %s\n' "$rc"
	} >"$WORK/app" && chmod +x "$WORK/app"
}
# good VARIANT makes the fixture of a binary that is right.
good() {
	# shellcheck disable=SC2086 # one argument per library
	case $1 in
	standard) must info "$BACKENDS,$DESKTOP"; must libraries $GTK ;;
	fips) must info "$BACKENDS,$DESKTOP,fips" GOFIPS140=latest; must libraries $GTK ;;
	cli) must info "nogui,$BACKENDS"; must libraries ;;
	cli-fips) must info "nogui,$BACKENDS,fips" GOFIPS140=latest; must libraries ;;
	esac
	must app 2 '{"level":"INFO","msg":"backend registry populated","component":"gui"}' 'panic: failed to init GTK'
}
# refused TEXT: the check failed, and said why.
refused() {
	eq "fails" 1 "$RC"
	has "says why" "$1"
}

# --- check -------------------------------------------------------------------

export DISPLAY=:0 WAYLAND_DISPLAY=wayland-0
for variant in standard fips cli cli-fips; do
	section "check: a good $variant binary"
	good "$variant"
	run check "$variant" "$WORK/app"
	eq "passes" 0 "$RC"
	has "says so" "$variant: checked"
done

for tag in production webkit2_41 usb codec_json ble; do
	section "check: a standard binary without the $tag tag"
	good standard
	all=",$BACKENDS,$DESKTOP,"
	all=${all/",$tag,"/,}
	all=${all#,}
	must info "${all%,}"
	run check standard "$WORK/app"
	refused "the standard build lacks the $tag tag"
done

section "check: the standard binary of v0.67.18-alpha"
good standard
must info "$BACKENDS"
must libraries
must app 2 'xkey: this binary was built without GUI support.'
run check standard "$WORK/app"
refused "the standard build lacks the production tag"

section "check: a tag that only contains the name of another"
good standard
must info "$BACKENDS,nonproduction,production2,webkit2_41,usb,codec_json"
run check standard "$WORK/app"
refused "lacks the production tag"

section "check: a fips binary without production"
good fips
must info "$BACKENDS,webkit2_41,usb,codec_json,fips" GOFIPS140=latest
run check fips "$WORK/app"
refused "the fips build lacks the production tag"

for variant in fips cli-fips; do
	section "check: a $variant binary without GOFIPS140, and without the fips tag"
	good "$variant"
	case $variant in fips) tags="$BACKENDS,$DESKTOP" ;; *) tags="nogui,$BACKENDS" ;; esac
	must info "$tags,fips"
	run check "$variant" "$WORK/app"
	refused "the $variant build lacks GOFIPS140=latest"
	must info "$tags" GOFIPS140=latest
	run check "$variant" "$WORK/app"
	refused "the $variant build lacks the fips tag"
done

section "check: a desktop binary that does not name WebKitGTK"
good standard
must libraries libgtk-3.so.0 libc.so.6
run check standard "$WORK/app"
refused "does not name libwebkit2gtk-4.1.so.0"

section "check: a static desktop binary"
good standard
must libraries
run check standard "$WORK/app"
refused "does not name libwebkit2gtk-4.1.so.0"

for library in libicuuc.so.72 libcrypto.so.3 libtss2-esys.so.0 libusb-1.0.so.0 libwebkit2gtk-4.0.so.37 libc.so; do
	section "check: a desktop binary that names $library"
	good standard
	# shellcheck disable=SC2086 # one argument per library
	must libraries $GTK "$library"
	run check standard "$WORK/app"
	refused "the standard build names $library, which is not in DESKTOP_LIBRARIES"
done

section "check: a desktop binary with the tags that has no desktop app"
good standard
must app 2 'xkey: this binary was built without GUI support.'
run check standard "$WORK/app"
refused "says that it was built without GUI support"

section "check: a desktop binary that cannot start"
good standard
must app 127 'error while loading shared libraries: libgtk-3.so.0'
run check standard "$WORK/app"
refused "does not reach the desktop app (exit 127): error while loading shared libraries"

section "check: a desktop binary of another architecture"
good standard
ARCH=arm64 must info "$BACKENDS,$DESKTOP"
run check standard "$WORK/app"
refused "cannot start the standard build for arm64 here"

for module in github.com/wailsapp/wails/v2 example.test/WebKit; do
	section "check: a CLI binary that links $module"
	good cli
	MODULE=$module must info "nogui,$BACKENDS"
	run check cli "$WORK/app"
	refused "the cli build links the desktop app"
done

section "check: a CLI binary that is not static, and one without nogui"
good cli
must libraries libc.so.6
run check cli "$WORK/app"
refused "the cli build is not static; it names: libc.so.6"
good cli
must info "$BACKENDS"
run check cli "$WORK/app"
refused "the cli build lacks the nogui tag"

section "check: a binary go cannot read"
good standard
must rm -f "${WORK:?}/info"
run check standard "$WORK/app"
refused "cannot read the build information"

# --- build -------------------------------------------------------------------

export TAGS=$BACKENDS VERSION=1.2.3 COMMIT=abc DATE=2026-12-25T00:00:00Z
# recorded FILE...: what the linker and the loader say of the next build. The
# linker took code from the files; it opened libunused.a and took nothing.
recorded() {
	local file library
	{
		printf 'Archive member included to satisfy reference by file (symbol)\n\n'
		for file; do
			printf '%s(a.o)\n                              /tmp/go-link-1/000001.o (a)\n' "$WORK/lib/$file"
		done
		printf '\nMemory Configuration\n\nLOAD /tmp/go-link-1/go.o\nLOAD %s\nLOAD %s\n' "$WORK/lib/crt1.o" "$WORK/lib/libunused.a"
		printf ' .text          0x0000000000401000        0x1 %s(b.o)\n' "$WORK/lib/libunused.a"
	} >"$WORK/map"
	{
		printf '\tlinux-vdso.so.1 (0x00007ffd)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f00)\n'
		for library in $GTK; do printf '\t%s => %s (0x00007f00)\n' "$library" "$WORK/lib/$library"; done
	} >"$WORK/loaded"
	printf 'libc6-dev\t2.36-9\tamd64\tglibc\t2.36-9\n' >"$WORK/fields"
	printf 'libusb-1.0-0-dev\t2:1.0.26-1\tamd64\tlibusb-1.0\t2:1.0.26-1\n' >"$WORK/usb-fields"
	mkdir -p "$WORK/doc/libc6-dev" "$WORK/doc/libusb-1.0-0-dev" "$WORK/lib"
	printf 'GNU Lesser General\n Public License\n' >"$WORK/doc/libc6-dev/copyright"
	printf 'License: LGPL-2.1+\n' >"$WORK/doc/libusb-1.0-0-dev/copyright"
}
# unrecorded stops the self-test when recorded fails, as must does.
unrecorded() {
	echo "error: cannot make a fixture: recorded" >&2
	exit 1
}
export XKEY_DOC_DIR="$WORK/doc"
# shellcheck source=/dev/null
distribution=$(. /etc/os-release && printf '%s-%s' "$ID" "$VERSION_ID")
LIBC=$'\tlibc6-dev\t2.36-9\tamd64\tglibc\t2.36-9\t'"$distribution"$'\tLGPL-2.1-or-later'
LIBUSB=$'\tlibusb-1.0-0-dev\t2:1.0.26-1\tamd64\tlibusb-1.0\t2:1.0.26-1\t'"$distribution"$'\tLGPL-2.1-or-later'
recorded libc.a libusb-1.0.a || unrecorded
must touch "$WORK/libusb-1.0.a"
must cp /dev/null "$WORK/calls"
echo "$WORK/libusb-1.0.a" >"$WORK/archive"

for variant in standard fips; do
	section "build: $variant"
	good "$variant"
	run build "$variant" "$WORK/out/$variant"
	eq "passes" 0 "$RC"
	has "checks the binary" "$variant: checked"
	OUT=$(calls)
	want="$BACKENDS,$DESKTOP"
	setting="GOFIPS140= "
	case $variant in fips) want="$want,fips" setting="GOFIPS140=latest " ;; esac
	has "with the desktop tags" $'\n'"-tags"$'\n'"$want"$'\n'
	has "with the right GOFIPS140, and cgo" "${setting}CGO_ENABLED=1"
	has "with the version" "-X example.test/m/cmd/xkey/cmd.Version=1.2.3 -X example.test/m/cmd/xkey/cmd.Commit=abc -X example.test/m/cmd/xkey/cmd.Date=2026-12-25T00:00:00Z"
	has "links externally" "-linkmode external -extldflags '-L"
	hasnt "does not link statically" "-static"
	has "with a map" "-Wl,-Map=$WORK/out/$variant.map'"
	OUT=$(cat "$WORK/out/$variant.libraries")
	want=$'static\tcrt1.o'"$LIBC"$'\nstatic\tlibc.a'"$LIBC"$'\nstatic\tlibusb-1.0.a'"$LIBUSB"
	for library in $GTK; do want="$want"$'\nexternal\t'"$library$LIBC"; done
	eq "records the static and the shared libraries" "$want" "$OUT"
done

section "build: a C library that cannot be recorded"
good cli
must rm -f "${WORK:?}/map"
run build cli "$WORK/out/none"
refused "the linker wrote no map"
echo "LOAD /tmp/go-link-1/go.o" >"$WORK/map"
run build cli "$WORK/out/none"
refused "names no static library"
recorded unowned.a || unrecorded
run build cli "$WORK/out/none"
refused "no Debian package holds $WORK/lib/unowned.a"
recorded libc.a || unrecorded
printf 'libother-dev\t1\tamd64\tother\t1\n' >"$WORK/fields"
run build cli "$WORK/out/none"
refused "no licence is recorded for the Debian source package other"
recorded libc.a || unrecorded
echo "License: something else" >"$WORK/doc/libc6-dev/copyright"
run build cli "$WORK/out/none"
refused "does not name 'lesser general public license'"
recorded libc.a || unrecorded
must rm -f "${WORK:?}/doc/libc6-dev/copyright"
run build cli "$WORK/out/none"
refused "crt1.o (libc6-dev) has no licence"

section "build: a desktop binary with a library that is not installed"
good standard
recorded libc.a libusb-1.0.a || unrecorded
printf '\tlibgtk-3.so.0 => not found\n' >"$WORK/loaded"
run build standard "$WORK/out/none"
refused "the loader does not find libwebkit2gtk-4.1.so.0"
recorded libc.a libusb-1.0.a || unrecorded

section "build: a desktop binary that fails its check"
good standard
must info "$BACKENDS"
run build standard "$WORK/out/bad"
refused "lacks the production tag"

section "build: no static libusb"
good standard
echo libusb-1.0.a >"$WORK/archive"
run build standard "$WORK/out/none"
refused "no static libusb"

section "build: a desktop binary for another architecture"
good standard
GOARCH=arm64 run build standard "$WORK/out/cross"
refused "not cross-compiled for arm64"

for arch in amd64 arm64; do
	for variant in cli cli-fips; do
		section "build: $variant for $arch"
		good "$variant"
		GOARCH=$arch run build "$variant" "$WORK/out/$variant-$arch"
		eq "passes" 0 "$RC"
		OUT=$(calls)
		fips=0 cc=
		case $variant in *fips) fips=1 ;; esac
		case $arch in arm64) cc=aarch64-linux-gnu-gcc ;; esac
		has "with the compiler for it" "CC=$cc"$'\n'
		has "with make build-cli" $'\n'"build-cli"$'\n'"XKEY_FIPS=$fips"$'\n'"CLI_TAGS=$BACKENDS"$'\n'
		has "statically, with a map" "-extldflags '-static -Wl,-Map=$WORK/out/$variant-$arch.map'"
		OUT=$(cat "$WORK/out/$variant-$arch.libraries")
		eq "records the static libraries" $'static\tcrt1.o'"$LIBC"$'\nstatic\tlibc.a'"$LIBC"$'\nstatic\tlibusb-1.0.a'"$LIBUSB" "$OUT"
	done
done

for name in TAGS VERSION COMMIT DATE; do
	section "build: no $name"
	good standard
	OUT=$(PATH="$BIN:$PATH" env -u "$name" "$SCRIPT" build standard "$WORK/out/unset" 2>&1)
	RC=$?
	eq "fails" 1 "$RC"
	has "names it" "$name"
done

# --- packages ----------------------------------------------------------------

for case in "standard amd64" "fips amd64" "cli amd64" "cli-fips arm64"; do
	read -r variant arch <<<"$case"
	section "packages: $variant for $arch"
	must cp /dev/null "$WORK/calls"
	GOARCH=$arch run packages "$variant"
	eq "passes" 0 "$RC"
	OUT=$(calls)
	has "reads the package lists" "apt-get update"
	case $variant in
	cli*) hasnt "installs no GTK or WebKitGTK" gtk ;;
	*) has "installs GTK, WebKitGTK and libusb" "libgtk-3-dev libwebkit2gtk-4.1-dev libusb-1.0-0-dev" ;;
	esac
	case $arch in
	arm64)
		has "adds the architecture" "dpkg --add-architecture arm64"
		has "installs the cross compiler" "gcc-aarch64-linux-gnu libtss2-dev:arm64"
		;;
	*) hasnt "adds no architecture" --add-architecture ;;
	esac
done

# --- the command line --------------------------------------------------------

section "a wrong command line"
for args in "" "check" "check other $WORK/app" "check standard" "build standard" "other standard" "tags standard more"; do
	# shellcheck disable=SC2086 # one argument per word
	run $args
	eq "exits 2: '${args//"$WORK"/}'" 2 "$RC"
	has "prints the usage" "usage: release-build.sh"
done

# --- the Makefile, the app and the workflow ----------------------------------

section "the tags of a real release"
release_tags=$(sed -n 's/^  XKEY_RELEASE_TAGS: *//p' "$WORKFLOW")
if [ -n "$release_tags" ]; then ok "release.yml sets XKEY_RELEASE_TAGS"; else no "release.yml sets XKEY_RELEASE_TAGS" "a value" "none"; fi
# The object-store tags stay out of the release, as they always were; every
# other tag of the Makefile's desktop build has to be in it.
makefile_tags=$(make --no-print-directory -s -C "$ROOT" print-build-tags WITH_AWS=0 WITH_GCP=0 WITH_AZURE=0 WITH_MINIO=0 2>&1)
has_production=0
for variant in standard fips; do
	TAGS=$release_tags run tags "$variant"
	tags=",$OUT,"
	for tag in $makefile_tags; do
		case $tag in production) has_production=1 ;; esac
		case $tags in
		*",$tag,"*) ok "$variant has the Makefile's $tag" ;;
		*) no "$variant has the Makefile's $tag" "$tag" "$OUT" ;;
		esac
	done
	case $tags in *softphone*) no "$variant has no software phone" "no softphone" "$OUT" ;; *) ok "$variant has no software phone" ;; esac
done
eq "the Makefile's tags were read" 1 "$has_production"

section "the texts that the start check looks for"
# contains NAME FILE TEXT: the file contains the text.
contains() {
	case $(cat "$2") in *"$3"*) ok "$1" ;; *) no "$1" "$3" "not in $2" ;; esac
}
contains "a build without the app prints the first" "$ROOT/cmd/xkey/main.go" 'this binary was built without GUI support'
contains "the app logs the second" "$ROOT/pkg/gui/app.go" 'With("component", "gui")'

section "release.yml builds through the script"
# shellcheck disable=SC2016 # the workflow's own text
{
	contains "installs the packages" "$WORKFLOW" 'scripts/release-build.sh packages "$VARIANT"'
	contains "builds and checks" "$WORKFLOW" 'scripts/release-build.sh build "$VARIANT" dist/xkey'
}
case $(cat "$WORKFLOW") in
*"go build"*) no "has no build of its own" "no go build" "go build in release.yml" ;;
*) ok "has no build of its own" ;;
esac

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
