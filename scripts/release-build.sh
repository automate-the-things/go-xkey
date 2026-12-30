#!/usr/bin/env bash
#
# Builds and checks one released xkey binary (#117).
# .github/workflows/release.yml runs it in the pinned Go image (GO_IMAGE of
# scripts/tool-pins.sh, Debian bookworm); scripts/release-build.test.sh tests
# it on every pull request, without a release.
#
#   release-build.sh packages VARIANT         install the Debian packages (root)
#   release-build.sh build VARIANT OUTPUT     build OUTPUT, then check it
#   release-build.sh check VARIANT BINARY     check a built binary
#   release-build.sh tags VARIANT             print the build tags
#
# VARIANT:
#   standard, fips   desktop app and command line. Linked dynamically, since
#                    GTK and WebKitGTK cannot be linked statically, and built
#                    on the architecture they are for.
#   cli, cli-fips    command line only (make build-cli). Linked statically;
#                    arm64 is cross-compiled when the image is amd64.
#
# A desktop binary names no library outside DESKTOP_LIBRARIES. Everything else
# is linked statically, so one binary runs on distributions with different
# versions of, say, ICU or OpenSSL.
#
# Environment: TAGS (the key-backend tags, release.yml's XKEY_RELEASE_TAGS;
# required by build and tags), GOARCH (default: the architecture of the
# image), and for build VERSION, COMMIT and DATE.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# What the desktop variants add to TAGS: BUILD_TAGS of the Makefile without
# the tags that TAGS holds already and the object-store tags. The self-test
# compares the two. production is the one that makes Wails build the app.
DESKTOP_TAGS=production,webkit2_41,usb,codec_json

# The library that shows that a binary holds the desktop app.
WEBKIT_LIBRARY=libwebkit2gtk-4.1.so.0

# Every library a desktop binary may name (readelf -d, NEEDED). A name with
# the version of one distribution's release in it does not belong here.
DESKTOP_LIBRARIES="
	ld-linux-x86-64.so.2 ld-linux-aarch64.so.1
	libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 libresolv.so.2 librt.so.1
	libgcc_s.so.1
	$WEBKIT_LIBRARY libjavascriptcoregtk-4.1.so.0 libsoup-3.0.so.0
	libgtk-3.so.0 libgdk-3.so.0 libgdk_pixbuf-2.0.so.0
	libglib-2.0.so.0 libgobject-2.0.so.0 libgio-2.0.so.0 libgmodule-2.0.so.0
	libpango-1.0.so.0 libpangocairo-1.0.so.0 libharfbuzz.so.0 libatk-1.0.so.0
	libcairo.so.2 libcairo-gobject.so.2 libz.so.1
	libudev.so.1
"

die() {
	echo "release-build: $*" >&2
	exit 1
}

# desktop VARIANT, fips VARIANT: what the variant is.
desktop() { case $1 in standard | fips) return 0 ;; *) return 1 ;; esac; }
fips() { case $1 in *fips) return 0 ;; *) return 1 ;; esac; }

# build_tags VARIANT prints the tags, comma separated.
build_tags() {
	local tags=${TAGS:?TAGS: the key-backend tags of the release}
	if desktop "$1"; then tags="$tags,$DESKTOP_TAGS"; else tags="nogui,$tags"; fi
	if fips "$1"; then tags="$tags,fips"; fi
	printf '%s\n' "$tags"
}

# cross: this build is for another architecture than the image's.
cross() {
	local host
	host=$(go env GOHOSTARCH) || die "go env GOHOSTARCH failed"
	[ "${GOARCH:-$host}" != "$host" ]
}

packages() {
	export DEBIAN_FRONTEND=noninteractive
	local list=(ca-certificates file git build-essential pkg-config)
	local arch='' dev
	if desktop "$1"; then
		# libusb-1.0-0-dev holds the static libusb.
		list+=(libgtk-3-dev libwebkit2gtk-4.1-dev libusb-1.0-0-dev)
	else
		if cross; then
			arch=":$GOARCH"
			dpkg --add-architecture "$GOARCH" </dev/null
			case $GOARCH in
			arm64) list+=(gcc-aarch64-linux-gnu) ;;
			*) die "no cross compiler for $GOARCH" ;;
			esac
		fi
		for dev in libtss2-dev libicu-dev libusb-1.0-0-dev libssl-dev; do
			list+=("$dev$arch")
		done
	fi
	apt-get update </dev/null
	apt-get install -y --no-install-recommends "${list[@]}" </dev/null
}

# build_desktop VARIANT OUTPUT. The first directory the linker searches holds
# only the static libusb, so -lusb-1.0 takes that one. libusb itself needs
# libudev, which has no static library and comes with systemd; WebKitGTK's own
# libraries need it as well.
build_desktop() {
	local variant=$1 output=$2 archive package ldflags
	if cross; then
		die "$variant is built on its own architecture, not cross-compiled for $GOARCH"
	fi
	archive=$("${CC:-gcc}" -print-file-name=libusb-1.0.a) || die "cannot ask the compiler for libusb-1.0.a"
	# The compiler answers with the bare name when it has no such file.
	case $archive in
	/*) ;;
	*) die "no static libusb (libusb-1.0-0-dev)" ;;
	esac
	STATIC=$(mktemp -d) || die "cannot make a directory for the static libraries"
	trap 'rm -rf "${STATIC:?}"' EXIT
	ln -s "$archive" "${STATIC:?}/libusb-1.0.a"

	package=$(cd "$ROOT" && go list -m) || die "go list -m failed"
	package="$package/cmd/xkey/cmd"
	ldflags="-X $package.Version=$VERSION -X $package.Commit=$COMMIT -X $package.Date=$DATE"
	ldflags="$ldflags -s -w -linkmode external -extldflags '-L$STATIC -l:libudev.so.1'"
	if fips "$variant"; then export GOFIPS140=latest; fi
	(cd "$ROOT" && CGO_ENABLED=1 go build -buildvcs=false -tags "$(build_tags "$variant")" \
		-ldflags "$ldflags" -o "$output" ./cmd/xkey)
}

# build_cli VARIANT OUTPUT: the Makefile's CLI-only build, linked statically.
# It adds the nogui tag, and for XKEY_FIPS=1 GOFIPS140=latest and the fips tag.
build_cli() {
	local variant=$1 output=$2 fips=0
	if fips "$variant"; then fips=1; fi
	if cross; then
		case $GOARCH in
		arm64) export CC=aarch64-linux-gnu-gcc ;;
		*) die "no cross compiler for $GOARCH" ;;
		esac
	fi
	make -C "$ROOT" build-cli XKEY_FIPS="$fips" CLI_TAGS="$TAGS" CLI_BIN="$output" \
		CLI_LDFLAGS="-s -w -linkmode external -extldflags '-static'" \
		VERSION="$VERSION" GIT_COMMIT="$COMMIT" BUILD_DATE="$DATE"
}

build() {
	local variant=$1 output=$2
	: "${TAGS:?}" "${VERSION:?}" "${COMMIT:?}" "${DATE:?}"
	case $output in /*) ;; *) output="$PWD/$output" ;; esac
	mkdir -p "$(dirname "$output")"
	if desktop "$variant"; then
		build_desktop "$variant" "$output"
	else
		build_cli "$variant" "$output"
	fi
	check "$variant" "$output"
}

# needed BINARY prints the shared libraries it names, one per line.
needed() {
	local out
	out=$(LC_ALL=C readelf -d "$1") || return 1
	printf '%s\n' "$out" | sed -n 's/^.*(NEEDED).*\[\(.*\)\].*$/\1/p'
}

# starts_desktop BINARY starts the app without a display. It cannot open a
# window then, but it must get as far as the app: a build without it prints
# "built without GUI support", and one that cannot load its libraries or stops
# earlier never writes a log line of the app.
starts_desktop() {
	local home out rc=0
	home=$(mktemp -d) || die "cannot make a home directory for the start check"
	out=$(env -u DISPLAY -u WAYLAND_DISPLAY HOME="$home" XDG_RUNTIME_DIR="$home" \
		timeout -k 5 60 "$1" --gui </dev/null 2>&1) || rc=$?
	rm -rf "${home:?}"
	case $out in
	*"built without GUI support"*) die "$1 --gui says that it was built without GUI support" ;;
	*'"component":"gui"'*) echo "$1 --gui starts the desktop app (exit $rc, no display)" ;;
	*) die "$1 --gui does not reach the desktop app (exit $rc): ${out:0:2000}" ;;
	esac
}

check() {
	local variant=$1 binary=$2 info tags='' line arch='' libraries library known want
	info=$(go version -m "$binary") || die "cannot read the build information of $binary"
	while IFS= read -r line; do
		case $line in
		*$'\tbuild\t-tags='*) tags=${line#*-tags=} ;;
		*$'\tbuild\tGOARCH='*) arch=${line#*GOARCH=} ;;
		esac
	done <<<"$info"

	# Every variant pairs a phone over BLE: without the ble tag `xkey device
	# pair` and `--backend phone` are stubs.
	want=ble
	if desktop "$variant"; then want="$want,$DESKTOP_TAGS"; else want="$want,nogui"; fi
	if fips "$variant"; then want="$want,fips"; fi
	for want in ${want//,/ }; do
		case ",$tags," in
		*",$want,"*) ;;
		*) die "the $variant build lacks the $want tag (its tags: ${tags:-none})" ;;
		esac
	done
	if fips "$variant"; then
		case $info in
		*GOFIPS140=latest*) ;;
		*) die "the $variant build lacks GOFIPS140=latest" ;;
		esac
	fi

	libraries=$(needed "$binary") || die "cannot read the libraries of $binary"
	if ! desktop "$variant"; then
		case ${info,,} in
		*wails* | *webkit*) die "the $variant build links the desktop app" ;;
		esac
		[ -z "$libraries" ] || die "the $variant build is not static; it names: ${libraries//$'\n'/ }"
		echo "$variant: checked (tags: $tags; static)"
		return
	fi

	known=" ${DESKTOP_LIBRARIES//[[:space:]]/ } "
	while IFS= read -r library; do
		[ -n "$library" ] || continue
		case $known in
		*" $library "*) ;;
		*) die "the $variant build names $library, which is not in DESKTOP_LIBRARIES: link it statically" ;;
		esac
	done <<<"$libraries"
	case $'\n'"$libraries"$'\n' in
	*$'\n'"$WEBKIT_LIBRARY"$'\n'*) ;;
	*) die "the $variant build does not name $WEBKIT_LIBRARY: it has no desktop app" ;;
	esac

	[ "$arch" = "$(go env GOHOSTARCH)" ] || die "cannot start the $variant build for ${arch:-an unknown architecture} here"
	starts_desktop "$binary"
	echo "$variant: checked (tags: $tags; libraries: ${libraries//$'\n'/ })"
}

usage() {
	echo "usage: release-build.sh packages|tags VARIANT | build VARIANT OUTPUT | check VARIANT BINARY" >&2
	exit 2
}

case ${2:-} in
standard | fips | cli | cli-fips) ;;
*)
	echo "release-build: unknown variant: '${2:-}'" >&2
	usage
	;;
esac
case $1:$# in
packages:2) packages "$2" ;;
tags:2) build_tags "$2" ;;
build:3) build "$2" "$3" ;;
check:3) check "$2" "$3" ;;
*) usage ;;
esac
