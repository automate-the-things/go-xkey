#!/usr/bin/env bash
#
# Self-test of scripts/release-sbom.sh, which writes the SBOM of a released
# binary, and scripts/release-sbom-check.sh, which compares it with the binary
# (#54):
#   - what the generator writes for a desktop and a CLI-only binary, and that
#     the check accepts it;
#   - what the generator refuses: a component without a licence, a module the
#     inventory does not have, a missing input;
#   - what the check refuses: the good SBOM with one thing changed, or a binary
#     that is not the one it describes;
#   - the desktop tags of the inventory against those of the build, and the
#     workflow that calls both scripts.
# The binaries are stand-ins: go and readelf answer from files. No network,
# and nothing is written to the checkout.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GENERATE="$ROOT/scripts/release-sbom.sh"
CHECK="$ROOT/scripts/release-sbom-check.sh"
WORKFLOW="$ROOT/.github/workflows/release.yml"
if [ $# -gt 0 ]; then
	echo "error: unknown argument: $*" >&2
	exit 2
fi
command -v jq >/dev/null 2>&1 || { echo "error: jq is required" >&2; exit 1; }
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
section() { printf '\n%s\n' "$1"; }
# must COMMAND... makes a fixture, and stops the self-test when it cannot.
must() {
	"$@" && return
	echo "error: cannot make a fixture: $*" >&2
	exit 1
}

WORK=$(mktemp -d) || { echo "error: cannot make the work directory" >&2; exit 1; }
trap 'rm -rf "${WORK:?}"' EXIT
export WORK
BIN="$WORK/bin"
must mkdir -p "$BIN"

# --- the stand-ins and the inputs --------------------------------------------

# write NAME writes standard input to $WORK/NAME; `|` stands for a tab.
write() { tr '|' '\t' >"${WORK:?}/${1:?}" || { echo "error: cannot write $1" >&2; exit 1; }; }

# go version -m FILE and readelf -d FILE: the answers for FILE lie beside it.
cat >"${WORK:?}/bin/go" <<'EOF'
#!/bin/sh
[ "$1 $2" = "version -m" ] && cat "$3.info"
EOF
cat >"${WORK:?}/bin/readelf" <<'EOF'
#!/bin/sh
[ "$1" = "-d" ] && cat "$2.dynamic"
EOF
must chmod +x "$BIN/go" "$BIN/readelf"
unset GO
export PATH="$BIN:$PATH"
export VERSION=1.2.3-alpha DATE=2026-01-02T03:04:05Z
export COMMIT=0123456789abcdef0123456789abcdef01234567

# app: a fips desktop binary. One module is replaced, one has two licences.
write app <<<"a desktop binary"
write app.info <<'EOF'
app: go1.27.5
|path|example.com/xkey/cmd/xkey
|mod|example.com/xkey|(devel)|
|dep|example.com/One|v1.0.0|h1:one=
|dep|example.com/old|v1.1.0
|=>|example.com/new|v1.2.0+incompatible|h1:new=
|dep|example.com/two|v0.3.0|h1:two=
|build|-tags=production,fips
|build|CGO_ENABLED=1
|build|GOARCH=arm64
|build|GOFIPS140=v1.0.0-c2097c7c
EOF
write app.dynamic <<'EOF'
 0x0000000000000001 (NEEDED)             Shared library: [libgtk-3.so.0]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000000000000c (INIT)               0x1000
EOF
write app.map <<'EOF'
Archive member included to satisfy reference by file (symbol)

/usr/lib/a/libusb-1.0.a(core.o)
                              /tmp/go-link-1/000001.o (libusb_init)
/usr/lib/a/libusb-1.0.a(io.o)
                              /usr/lib/a/libusb-1.0.a(core.o) (usbi_x)

LOAD /usr/lib/a/crt1.o
LOAD /tmp/go-link-1/go.o
LOAD /usr/lib/a/libunused.a
EOF
write app.libraries <<'EOF'
static|crt1.o|libc6-dev|2.36-9+deb12u10|arm64|glibc|2.36-9+deb12u10|debian-12|LGPL-2.1-or-later
static|libusb-1.0.a|libusb-1.0-0-dev|2:1.0.26-1|arm64|libusb-1.0|2:1.0.26-1|debian-12|LGPL-2.1-or-later
external|libc.so.6|libc6|2.36-9+deb12u10|arm64|glibc|2.36-9+deb12u10|debian-12|LGPL-2.1-or-later
external|libgtk-3.so.0|libgtk-3-0|3.24.38-2|arm64|gtk+3.0|3.24.38-2|debian-12|LGPL-2.0-or-later
EOF

# cli: a CLI-only binary, without a FIPS module and without shared libraries.
write cli <<<"a command line binary"
write cli.info <<'EOF'
cli: go1.27.5
|path|example.com/xkey/cmd/xkey
|mod|example.com/xkey|(devel)|
|dep|example.com/One|v1.0.0|h1:one=
|build|-tags=nogui
|build|GOARCH=amd64
EOF
write cli.dynamic <<<"There is no dynamic section in this file."
write cli.map <<'EOF'
/usr/lib/a/libc.a(printf.o)
LOAD /usr/lib/a/crt1.o
EOF
write cli.libraries <<'EOF'
static|crt1.o|libc6-dev|2.36-9+deb12u10|amd64|glibc|2.36-9+deb12u10|debian-12|LGPL-2.1-or-later
static|libc.a|libc6-dev|2.36-9+deb12u10|amd64|glibc|2.36-9+deb12u10|debian-12|LGPL-2.1-or-later
EOF

write inventory <<'EOF'
go|example.com/One|v1.0.0|MIT|standard,fips,cli,cli-fips|-|allowed
go|example.com/old => example.com/new|v1.2.0+incompatible|Apache-2.0,MIT|standard,fips|-|allowed
go|example.com/two|v0.3.0|BSD-3-Clause|standard,fips|-|allowed
go|example.com/unused|v0.1.0|-|not-shipped|-|unknown
npm|@scope/kit|2.0.0|MIT|standard,fips|dev|allowed
npm|styles|4.0.0|MIT|standard,fips|dev|allowed
npm|vitest|9.0.0|MIT|not-shipped|dev|allowed
vendored|@go-xkms/sdk|v0.1.0|AGPL-3.0-only OR LicenseRef-go-xkms-Commercial|standard,fips|-|off-list
EOF
# The notices omit a package that only gives a stylesheet.
write notices <<'EOF'
# Third-party notices

## @scope/kit - 2.0.0 (MIT)

The text of the licence.
EOF

# generate VARIANT NAME [INVENTORY] sets OUT and RC, and writes NAME.json.
generate() {
	rm -f "${WORK:?}/${2:?}.json"
	OUT=$("$GENERATE" "$1" "xkey-$2" "$WORK/$2" "$WORK/${3:-inventory}" "$WORK/$2.json" 2>&1)
	RC=$?
}
# check VARIANT NAME [SBOM] sets OUT and RC.
check() {
	local notices=()
	case $1 in cli*) ;; *) notices=("$WORK/notices") ;; esac
	OUT=$("$CHECK" "$1" "xkey-$2" "$WORK/$2" "$WORK/$2.map" "$WORK/${3:-$2.json}" "${notices[@]}" 2>&1)
	RC=$?
}
# refused NAME TEXT: the last run failed and said TEXT.
refused() {
	case $RC:$OUT in
	1:*"$2"*) ok "$1" ;;
	*) no "$1" "exit 1 with: $2" "exit $RC with: $OUT" ;;
	esac
}
# value NAME WANT FILTER [SBOM]: what jq finds in the SBOM.
value() { eq "$1" "$2" "$(jq -r "$3" "$WORK/${4:-app.json}" 2>&1)"; }

# --- a good SBOM -------------------------------------------------------------

section "the SBOM of a desktop binary"
generate fips app
eq "the generator passes" 0 "$RC"
case $OUT in
*"4 Go"*"3 frontend, 2 static C, 2 external"*) ok "it counts the components" ;;
*) no "it counts the components" "4 Go, 3 frontend, 2 static C, 2 external" "$OUT" ;;
esac
check fips app
eq "the check accepts it" "0 xkey-app: the SBOM agrees with the binary" "$RC $OUT"
sha256=$(sha256sum <"$WORK/app")
value "it has the SHA-256 of the binary" "${sha256%% *}" '.metadata.component.hashes[0].content'
value "it names a replaced module as its replacement" "example.com/new v1.2.0+incompatible example.com/old@v1.1.0" \
	'.components[] | select(.properties[0].name == "xkey:go:replaces") | "\(.name) \(.version) \(.properties[0].value)"'
value "two licences of one module both apply" "Apache-2.0 AND MIT" '.components[] | select(.name == "example.com/new") | .licenses[0].expression'
value "the package URL is lower case and escaped" "pkg:golang/example.com/one@v1.0.0 pkg:npm/%40scope/kit@2.0.0" \
	'[.components[] | select(.name == "example.com/One" or .name == "@scope/kit") | .purl] | join(" ")'
value "it lists a package that only gives a stylesheet" 4.0.0 '.components[] | select(.name == "styles") | .version'
value "it lists nothing that does not ship" "" '.components[] | select(.name == "vitest" or .name == "example.com/unused") | .name'
value "a run-time library is external, without a version" "libc.so.6 null libgtk-3.so.0 null" \
	'[.components[] | select(.isExternal) | "\(.name) \(.version)"] | join(" ")'
value "a static library names its Debian package" "pkg:deb/debian/libusb-1.0-0-dev@2:1.0.26-1?arch=arm64&distro=debian-12&upstream=libusb-1.0" \
	'.components[] | select(.name == "libusb-1.0-0-dev") | .purl'
value "it has the Go version and the FIPS module" "go1.27.5 v1.0.0-c2097c7c" \
	'[.metadata.component.properties[] | select(.name == "xkey:go:version" or .name == "xkey:go:GOFIPS140") | .value] | join(" ")'

section "the SBOM of a CLI-only binary"
generate cli cli
eq "the generator passes" 0 "$RC"
check cli cli
eq "the check accepts it" "0 xkey-cli: the SBOM agrees with the binary" "$RC $OUT"
value "one component per Debian package, with its files" "libc6-dev crt1.o libc.a" \
	'.components[] | select(.purl | startswith("pkg:deb/")) | [.name, (.properties[] | select(.name == "xkey:file") | .value)] | join(" ")' cli.json
value "it lists no frontend package" 0 '[.components[] | select((.purl // "") | startswith("pkg:npm/"))] | length' cli.json
value "without a FIPS module it says off" off '.metadata.component.properties[] | select(.name == "xkey:go:GOFIPS140") | .value' cli.json

section "started from another directory"
must cp "$WORK/app.json" "$WORK/saved"
# from DIRECTORY SCRIPTS NAME: both scripts, started in DIRECTORY through the path
# SCRIPTS, find their jq programs and do what they did above.
from() {
	rm -f "${WORK:?}/app.json"
	OUT=$(cd "$1" && "$2/release-sbom.sh" fips xkey-app "$WORK/app" "$WORK/inventory" "$WORK/app.json" 2>&1)
	eq "in $3: the generator passes" 0 "$?"
	if cmp -s "$WORK/saved" "$WORK/app.json"; then ok "in $3: it writes the same SBOM"; else no "in $3: it writes the same SBOM" "the SBOM above" "$OUT"; fi
	OUT=$(cd "$1" && "$2/release-sbom-check.sh" fips xkey-app "$WORK/app" "$WORK/app.map" "$WORK/app.json" "$WORK/notices" 2>&1)
	eq "in $3: the check accepts it" "0 xkey-app: the SBOM agrees with the binary" "$? $OUT"
}
from "$WORK" "$ROOT/scripts" "the work directory"
from "$ROOT/scripts" . "scripts"
from "$ROOT/frontend" ../scripts "frontend"

# --- what the generator refuses ----------------------------------------------

section "the generator refuses"
# without NAME WANT FROM TO: the inventory with FROM replaced by TO.
without() {
	local text
	text=$(tr '\t' '|' <"$WORK/inventory")
	case $text in *"$3"*) ;; *) no "$1" "a fixture with: $3" "$text"; return ;; esac
	write other <<<"${text/"$3"/"$4"}"
	generate fips app other
	refused "$1" "$2"
	if [ -e "$WORK/app.json" ]; then no "$1: it writes nothing" "no file" "app.json"; fi
}
without "a module without a licence" "example.com/two v0.3.0" "v0.3.0|BSD-3-Clause" "v0.3.0|-"
without "a frontend package without a licence" "styles 4.0.0" "4.0.0|MIT" "4.0.0|-"
without "a module the inventory has in another version" "example.com/One v1.0.0" "One|v1.0.0" "One|v1.0.1"
must cp "$WORK/app.libraries" "$WORK/saved"
write app.libraries <<<"static|libusb-1.0.a|libusb-1.0-0-dev|1|arm64|libusb-1.0|1|debian-12|"
generate fips app
refused "a C library without a licence" "libusb-1.0-0-dev 1"
must cp /dev/null "$WORK/app.libraries"
generate fips app
refused "an empty list of C libraries" "app.libraries is missing or empty"
must cp "$WORK/saved" "$WORK/app.libraries"
generate other app
refused "an unknown variant" "unknown variant: 'other'"
OUT=$(COMMIT='' "$GENERATE" fips xkey-app "$WORK/app" "$WORK/inventory" "$WORK/app.json" 2>&1)
RC=$?
refused "no commit" COMMIT

# --- what the check refuses --------------------------------------------------

section "the check refuses"
generate fips app
eq "the generator passes again" 0 "$RC"

# changed NAME WANT FILTER [VARIANT BINARY]: the good SBOM, changed by the jq
# filter, is refused with WANT. drop(f) removes components with every
# reference to them, so that only the comparison with the binary can tell.
changed() {
	local variant=${4:-fips} name=${5:-app}
	jq 'def drop(f): (.components | map(select(f) | ."bom-ref")) as $gone
			| .components |= map(select(f | not))
			| .dependencies |= map(select(.ref as $ref | $gone | index($ref) | not)
				| if .dependsOn then .dependsOn -= $gone else . end);
		'"$3" "$WORK/$name.json" >"${WORK:?}/changed.json" || {
		no "$1" "a changed SBOM" "a jq error"
		return
	}
	if cmp -s <(jq -S . "$WORK/$name.json") <(jq -S . "$WORK/changed.json"); then
		no "$1" "a changed SBOM" "the same SBOM"
		return
	fi
	check "$variant" "$name" changed.json
	refused "$1" "$2"
}
changed "a missing module" "Missing from the SBOM: example.com/two v0.3.0" 'drop(.name == "example.com/two")'
changed "a missing replacement" "Missing from the SBOM: example.com/new" 'drop(.name == "example.com/new")'
changed "the replaced module in place of its replacement" "Not in the binary: example.com/old v1.1.0" \
	'(.components[] | select(.name == "example.com/new")) |= (.name = "example.com/old" | .version = "v1.1.0")'
changed "a module in another version" "Missing from the SBOM: example.com/One v1.0.0" \
	'(.components[] | select(.name == "example.com/One") | .version) = "v1.0.1"'
changed "a module the binary does not have" "Not in the binary: example.com/more v1.0.0" \
	'.components += [.components[1] + {name: "example.com/more", "bom-ref": "more"}] | .dependencies += [{ref: "more"}]'
changed "a missing standard library" "Missing from the SBOM: std 1.27.5" 'drop(.name == "std")'
changed "a wrong SHA-256" "the SHA-256 is '0000" '.metadata.component.hashes[0].content = "0" * 64'
changed "no SHA-256" "the SHA-256 is ''" 'del(.metadata.component.hashes)'
changed "a component without a licence" "example.com/One has no licence" \
	'(.components[] | select(.name == "example.com/One") | .licenses) = []'
changed "a component with an empty licence" "example.com/One has no licence" \
	'(.components[] | select(.name == "example.com/One") | .licenses) = [{license: {id: ""}}]'
changed "an asset without a licence" "xkey-app has no licence" 'del(.metadata.component.licenses)'
changed "a missing static library" "the static libraries differ. Missing from the SBOM: libusb-1.0.a" 'drop(.name == "libusb-1.0-0-dev")'
changed "a missing file of a static library" "Missing from the SBOM: libc.a" \
	'(.components[] | select(.name == "libc6-dev") | .properties) |= map(select(.value != "libc.a"))' cli cli
changed "a missing run-time library" "the external libraries differ. Missing from the SBOM: libgtk-3.so.0" 'drop(.name == "libgtk-3.so.0")'
changed "a missing frontend package" "@scope/kit - 2.0.0 is missing" 'drop(.name == "@scope/kit")'
changed "a missing vendored SDK" "@go-xkms/sdk is missing" 'drop(.name == "@go-xkms/sdk")'
changed "a frontend package in a CLI-only binary" "the cli build has no frontend" \
	'.components += [{type: "library", "bom-ref": "x", name: "x", version: "1", purl: "pkg:npm/x@1", licenses: [{license: {id: "MIT"}}]}] | .dependencies += [{ref: "x"}]' cli cli
changed "another asset's name" "the name is 'xkey-other'" '.metadata.component.name = "xkey-other"'
changed "another version" "the version is '9'" '.metadata.component.version = "9"'
for property in commit variant architecture go:version go:GOFIPS140; do
	changed "a wrong $property" "is 'wrong' in the SBOM" \
		'(.metadata.component.properties[] | select(.name == "xkey:'"$property"'") | .value) = "wrong"'
done
changed "another format" "bomFormat is not CycloneDX" '.bomFormat = "SPDX"'
changed "another version of the format" "specVersion is not 1.7" '.specVersion = "1.5"'
changed "no component" "it lists no component" '.components = [] | .dependencies = [{ref: .metadata.component."bom-ref"}]'
changed "a component without a type" "not of type library" 'del(.components[0].type)'
changed "a component without a name" "no name or bom-ref" 'del(.components[0].name)'
changed "a component without a version" "a component has no version" 'del(.components[0].version)'
changed "a component listed twice" "two components have one bom-ref" '.components += [.components[0]]'
changed "a dependency on nothing" "not listed" '.dependencies[0].dependsOn += ["nothing"]'
changed "a bad serial number" "serialNumber is not a UUID" '.serialNumber = "1"'

must cp /dev/null "$WORK/changed.json"
check fips app changed.json
refused "an empty file" "is missing or empty"
write changed.json <<<'{"bomFormat": "CycloneDX",'
check fips app changed.json
refused "a file that is not JSON" "is not JSON"
write changed.json <<<'[]'
check fips app changed.json
refused "JSON that is no object" "does not have the form of an SBOM"

must cp "$WORK/app" "$WORK/saved"
write app <<<"another desktop binary"
check fips app
refused "a binary that is not the one described" "the SHA-256 is"
must cp "$WORK/saved" "$WORK/app"
must cp "$WORK/app.map" "$WORK/saved"
write app.map <<<"LOAD /tmp/go-link-1/go.o"
check fips app
refused "a map without a static library" "names no static library"
must cp "$WORK/saved" "$WORK/app.map"
check fips app
eq "it accepts the good one again" 0 "$RC"

section "a wrong command line"
for script in "$GENERATE" "$CHECK"; do
	OUT=$("$script" fips 2>&1)
	eq "${script##*/} exits 2" 2 "$?"
done
OUT=$("$CHECK" fips xkey-app "$WORK/app" "$WORK/app.map" "$WORK/app.json" 2>&1)
eq "a desktop binary without its notices exits 2" 2 "$?"

# --- the inventory and the workflow ------------------------------------------

section "the inventory and the workflow"
# setting FILE prints the DESKTOP_TAGS line of a script.
setting() { sed -n 's/^DESKTOP_TAGS=//p' "$ROOT/scripts/$1"; }
tags=$(setting release-build.sh)
if [ -n "$tags" ]; then ok "the build has desktop tags"; else no "the build has desktop tags" "a value" "none"; fi
eq "the inventory reads the desktop variants with them" "$tags" "$(setting licence-inventory.sh)"

# line TEXT prints the number of the first line of release.yml that has TEXT.
line() {
	local n
	n=$(grep -nF -- "$1" "$WORKFLOW" | head -n 1)
	printf '%s\n' "${n%%:*}"
}
# ordered NAME TEXT...: release.yml has every TEXT, each after the one before.
ordered() {
	local name=$1 last=0 text at
	shift
	for text in "$@"; do
		at=$(line "$text")
		if [ -z "$at" ] || [ "$at" -le "$last" ]; then
			no "$name" "after line $last: $text" "line ${at:-none}"
			return
		fi
		last=$at
	done
	ok "$name"
}
mapfile -t steps <<'EOF'
scripts/release-build.sh build "$VARIANT" dist/xkey
scripts/release-sbom.sh "$VARIANT" "$ASSET" dist/xkey inventory.tsv dist/xkey.cdx.json
scripts/release-sbom-check.sh "$VARIANT" "$ASSET" dist/xkey dist/xkey.map dist/xkey.cdx.json
gh release upload "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --clobber "$name" "${name}.sha256" "${name}.cdx.json"
EOF
ordered "release.yml builds, writes the SBOM, checks it, then uploads both" "${steps[@]}"
ordered "the release notes say what the desktop binary needs before they list it" \
	'sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0' 'sudo dnf install gtk3 webkit2gtk4.1' '**Binaries**'

printf '\nrelease-sbom self-test: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
