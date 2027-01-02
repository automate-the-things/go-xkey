#!/usr/bin/env bash
#
# Builds and checks one released xkey binary (#117).
# .github/workflows/release.yml runs it in the pinned Go image (GO_IMAGE of
# scripts/tool-pins.sh, Debian bookworm); scripts/release-build.test.sh tests
# it on every pull request, without a release.
#
#   release-build.sh packages VARIANT         install the Debian packages (root)
#   release-build.sh build VARIANT OUTPUT     build OUTPUT, check it, and record
#                                             its C libraries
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
# build also writes OUTPUT.map, the linker's own map of the binary, and
# OUTPUT.libraries, which scripts/release-sbom.sh reads (#54): one line per
# static library or start file the linker took code from (static), and per
# shared library a desktop binary names (external), tab separated:
#
#   static|external  file  package  version  architecture  source-package
#   source-version  distribution  licence
#
# Environment: TAGS (the key-backend tags, release.yml's XKEY_RELEASE_TAGS;
# required by build and tags), GOARCH (default: the architecture of the
# image), for build VERSION, COMMIT and DATE, and XKEY_DOC_DIR (where the
# self-test has its copyright files; default /usr/share/doc).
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
	ldflags="$ldflags -s -w -linkmode external -extldflags '-L$STATIC -l:libudev.so.1 -Wl,-Map=$output.map'"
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
		CLI_LDFLAGS="-s -w -linkmode external -extldflags '-static -Wl,-Map=$output.map'" \
		VERSION="$VERSION" GIT_COMMIT="$COMMIT" BUILD_DATE="$DATE"
}

build() {
	local variant=$1 output=$2
	: "${TAGS:?}" "${VERSION:?}" "${COMMIT:?}" "${DATE:?}"
	case $output in /*) ;; *) output="$PWD/$output" ;; esac
	mkdir -p "$(dirname "$output")"
	# go build does not link again over a binary that is up to date, and would
	# leave no map.
	rm -f "${output:?}" "${output:?}.map" "${output:?}.libraries"
	if desktop "$variant"; then
		build_desktop "$variant" "$output"
	else
		build_cli "$variant" "$output"
	fi
	check "$variant" "$output"
	record "$variant" "$output"
}

# licence SOURCE-PACKAGE COPYRIGHT-FILE prints the SPDX licence of the
# libraries that the Debian source package builds. Debian's copyright file
# covers the whole source package, its tools and tests too, so the licence of
# the library itself is stated here, and the file has to hold the text that
# goes with it. A package that is not here stops the build: read its licence,
# add it, and name a static one in NOTICE.
licence() {
	local id text words
	case $1 in
	# Contained in the binary.
	glibc | cross-toolchain-base*) id=LGPL-2.1-or-later words='lesser general public license' ;;
	gcc-[0-9]*) id='GPL-3.0-or-later WITH GCC-exception-3.1' words='gcc runtime library exception' ;;
	libusb-1.0) id=LGPL-2.1-or-later words='lgpl-2.1' ;;
	# Loaded from the user's system by the desktop variants.
	webkit2gtk) id='LGPL-2.0-or-later AND LGPL-2.1-or-later AND BSD-2-Clause AND BSD-3-Clause' words='lgpl-2+' ;;
	gtk+3.0 | libsoup3 | pango1.0 | at-spi2-core) id=LGPL-2.0-or-later words='lgpl-2+' ;;
	gdk-pixbuf | glib2.0 | systemd) id=LGPL-2.1-or-later words='lgpl-2.1+' ;;
	cairo) id='LGPL-2.1-only OR MPL-1.1' words='mozilla public license' ;;
	harfbuzz) id=MIT words='mit' ;;
	zlib) id=Zlib words='zlib' ;;
	*)
		echo "release-build: no licence is recorded for the Debian source package $1" >&2
		return 1
		;;
	esac
	text=$(tr -s '[:space:]' ' ' <"$2") || return 1
	case ${text,,} in
	*"$words"*) printf '%s\n' "$id" ;;
	*)
		echo "release-build: $2 does not name '$words', which goes with $id" >&2
		return 1
		;;
	esac
}

# library KIND NAME PATH prints the record of one file of a C library.
library() {
	local path owner fields package package_version arch source source_version distribution id
	path=$(readlink -f "$3") || die "cannot resolve $3"
	# Debian 12 lists some libraries below /lib, which is a link to /usr/lib.
	owner=$(dpkg-query -S "$path" 2>/dev/null) || owner=$(dpkg-query -S "${path#/usr}" 2>/dev/null) ||
		die "no Debian package holds $3, which the binary links"
	owner=${owner%%: /*}
	fields=$(dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}' "${owner%%,*}") ||
		die "cannot read the version of ${owner%%,*}"
	IFS=$'\t' read -r package package_version arch source source_version <<<"$fields"
	# shellcheck source=/dev/null
	distribution=$(. /etc/os-release && printf '%s-%s' "$ID" "$VERSION_ID") || die "cannot read /etc/os-release"
	id=$(licence "$source" "${XKEY_DOC_DIR:-/usr/share/doc}/$package/copyright") || die "$2 ($package) has no licence"
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
		"$1" "$2" "$package" "$package_version" "$arch" "$source" "$source_version" "$distribution" "$id"
}

# record VARIANT BINARY writes BINARY.libraries. The map names every member
# the linker took from a static library at the start of a line, and every file
# it opened after LOAD; an object file it opened is part of the binary.
record() {
	local variant=$1 binary=$2 files file libraries first rest path n=0
	local -A loaded=()
	[ -s "$binary.map" ] || die "the linker wrote no map of $binary"
	files=$(sed -n -e 's/^\(\/.*\.a\)(.*$/\1/p' -e 's/^LOAD \(\/.*\.o\)$/\1/p' "$binary.map" | LC_ALL=C sort -u) ||
		die "cannot read $binary.map"
	: >"${binary:?}.libraries"
	while IFS= read -r file; do
		# The objects of the Go packages themselves.
		case $file in '' | */go-link-*/*) continue ;; esac
		library static "${file##*/}" "$file" >>"${binary:?}.libraries"
		n=$((n + 1))
	done <<<"$files"
	[ "$n" -gt 0 ] || die "$binary.map names no static library"
	desktop "$variant" || return 0

	libraries=$(LC_ALL=C ldd "$binary") || die "cannot resolve the libraries of $binary"
	while read -r first rest; do
		case $rest in
		'=> /'*) path=${rest#=> } && loaded[$first]=${path%% (*} ;;
		*) case $first in /*) loaded[${first##*/}]=$first ;; esac ;;
		esac
	done <<<"$libraries"
	libraries=$(needed "$binary") || die "cannot read the libraries of $binary"
	while IFS= read -r file; do
		[ -n "${loaded[$file]:-}" ] || die "the loader does not find $file"
		library external "$file" "${loaded[$file]}" >>"${binary:?}.libraries"
	done <<<"$libraries"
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
