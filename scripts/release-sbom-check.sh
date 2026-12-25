#!/usr/bin/env bash
#
# Compares the SBOM of a released xkey binary with the binary (#54). It shares
# nothing with scripts/release-sbom.sh, which wrote the SBOM, and does not read
# the library list that one read: it asks the binary, the linker's map and the
# frontend's notices itself.
#
#   release-sbom-check.sh VARIANT ASSET BINARY MAP SBOM [NOTICES]
#
#   VARIANT  standard, fips, cli or cli-fips (scripts/release-build.sh)
#   ASSET    the name the binary is published under
#   MAP      the linker's map of the binary (release-build.sh: BINARY.map)
#   NOTICES  standard and fips: frontend/dist/THIRD-PARTY-NOTICES.md, which
#            names the packages of the frontend bundle
#
# It fails, and says what is wrong, when:
#   - the file is not JSON, or lacks a field that CycloneDX 1.7 requires, or
#     one that names what the SBOM describes;
#   - the SHA-256 is not the binary's, or the architecture or variant is wrong;
#   - the Go modules are not exactly those of `go version -m`, a replaced
#     module as its replacement, with the Go version that built it;
#   - the static libraries are not exactly those of the map, or the external
#     libraries not exactly those the binary names;
#   - a package of the frontend's notices or the vendored SDK is missing, or a
#     CLI-only binary lists one;
#   - a component has no licence.
#
# Environment: VERSION and COMMIT of the release (required), and GO.
set -euo pipefail

GO=${GO:-go}

die() {
	echo "release-sbom-check: $*" >&2
	exit 1
}

usage() {
	echo "usage: release-sbom-check.sh VARIANT ASSET BINARY MAP SBOM [NOTICES]" >&2
	exit 2
}
[ $# -ge 5 ] || usage
variant=$1 asset=$2 binary=$3 map=$4 sbom=$5 notices=${6:-}
case $variant:$# in
standard:6 | fips:6 | cli:5 | cli-fips:5) ;;
*) usage ;;
esac
: "${VERSION:?}" "${COMMIT:?}"
for file in "$binary" "$map" "$sbom" ${notices:+"$notices"}; do
	[ -s "$file" ] || die "$file is missing or empty"
done

# ask FILTER [ARGUMENT...] prints what the jq filter gives for the SBOM.
ask() {
	local filter=$1
	shift
	jq -r "$@" "$filter" "$sbom"
}

# same WHAT WANT GOT: two lists, one entry per line, are equal in any order.
same() {
	local want got missing extra
	want=$(printf '%s\n' "$2" | LC_ALL=C sort)
	got=$(printf '%s\n' "$3" | LC_ALL=C sort)
	[ "$want" != "$got" ] || return 0
	missing=$(LC_ALL=C comm -23 <(printf '%s\n' "$want") <(printf '%s\n' "$got"))
	extra=$(LC_ALL=C comm -13 <(printf '%s\n' "$want") <(printf '%s\n' "$got"))
	die "$1 differ. Missing from the SBOM: ${missing:-none}. Not in the binary: ${extra:-none}"
}

# --- the form ----------------------------------------------------------------

ask . >/dev/null 2>&1 || die "$sbom is not JSON"
# bomFormat and specVersion are what the schema requires of the document, type
# and name of a component, alg and content of a hash, ref of a dependency.
# shellcheck disable=SC2016 # jq expands them
faults=$(ask '
def text: type == "string" and length > 0;
def fault($bad; $text): if $bad then $text else empty end;
([.metadata.component] + (.components // [])) as $all
| ($all | map(."bom-ref")) as $refs
| fault(.bomFormat != "CycloneDX"; "bomFormat is not CycloneDX"),
  fault(.specVersion != "1.7"; "specVersion is not 1.7"),
  fault(.version != 1; "version is not 1"),
  fault((.serialNumber // "" | tostring | test("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") | not); "serialNumber is not a UUID"),
  fault((.metadata.timestamp // "" | tostring | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$") | not); "metadata.timestamp is not a time"),
  fault((.components // [] | length) == 0; "it lists no component"),
  fault($all[0].type != "application"; "metadata.component is not an application"),
  fault(any($all[1:][]; .type != "library"); "a component is not of type library"),
  fault(any($all[]; (.name | text | not) or (."bom-ref" | text | not)); "a component has no name or bom-ref"),
  fault(any($all[]; .isExternal != true and (.version | text | not)); "a component has no version"),
  fault(($refs | unique | length) != ($refs | length); "two components have one bom-ref"),
  fault(([.dependencies[]?.ref] | sort) != ($refs | sort); "the dependencies do not name every component once"),
  fault((([.dependencies[]?.dependsOn[]?] | unique) - $refs) != []; "a dependency is on a component that is not listed"),
  ($all[] | select(
		(.licenses | type) != "array" or (.licenses | length) == 0
		or any(.licenses[]; (.license.id // .license.name // .expression) | text | not))
	| "\(.name // "a component") has no licence")
') || die "$sbom does not have the form of an SBOM"
[ -z "$faults" ] || die "$sbom: ${faults//$'\n'/; }"

# --- the asset ---------------------------------------------------------------

info=$("$GO" version -m "$binary") || die "cannot read the build information of $binary"
arch='' fips140=off modules='' module='' goversion=${info%%$'\n'*}
goversion=${goversion##* }
while IFS=$'\t' read -r _ key name release _; do
	case $key in
	dep)
		modules="$modules${module:+$module$'\n'}"
		module="$name $release"
		;;
	'=>') module="$name $release" ;;
	build)
		case $name in
		GOARCH=*) arch=${name#*=} ;;
		GOFIPS140=*) fips140=${name#*=} ;;
		esac
		;;
	esac
	# A tab is IFS whitespace: without this the empty first field would go.
done <<<"${info//$'\n\t'/$'\n-\t'}"
modules="$modules$module"
[ -n "$modules" ] || die "the build information of $binary names no module"

sha256=$(sha256sum <"$binary") || die "cannot hash $binary"
# expect WHAT WANT FILTER: the filter gives the value.
expect() {
	local got
	got=$(ask "$3") || die "cannot read the $1 in $sbom"
	[ "$got" = "$2" ] || die "the $1 is '$got' in the SBOM; it is '$2'"
}
expect SHA-256 "${sha256%% *}" '[.metadata.component.hashes[]? | select(.alg == "SHA-256") | .content] | join(" ")'
expect name "$asset" .metadata.component.name
expect version "$VERSION" .metadata.component.version
# property NAME prints the filter of a property of the asset.
property() { printf '[.metadata.component.properties[]? | select(.name == "xkey:%s") | .value] | join(" ")' "$1"; }
expect "tag commit" "$COMMIT" "$(property commit)"
expect variant "$variant" "$(property variant)"
expect architecture "$arch" "$(property architecture)"
expect "Go version" "$goversion" "$(property go:version)"
expect GOFIPS140 "$fips140" "$(property go:GOFIPS140)"

# --- the components ----------------------------------------------------------

got=$(ask '.components[] | select((.purl // "") | startswith("pkg:golang/")) | "\(.name) \(.version)"')
same "the Go modules" "std ${goversion#go}"$'\n'"$modules" "$got"

want=$(sed -n -e 's/^\(\/.*\.a\)([^()]*)$/\1/p' -e 's/^LOAD \(\/.*\.o\)$/\1/p' "$map" | LC_ALL=C sort -u)
static=
while IFS= read -r file; do
	case $file in */go-link-*/*) ;; *) static="$static${static:+$'\n'}${file##*/}" ;; esac
done <<<"$want"
[ -n "$static" ] || die "$map names no static library"
got=$(ask '.components[] | select((.purl // "") | startswith("pkg:deb/")) | .properties[]? | select(.name == "xkey:file") | .value')
same "the static libraries" "$static" "$got"

dynamic=$(LC_ALL=C readelf -d "$binary") || die "cannot read the libraries of $binary"
want=$(sed -n 's/^.*(NEEDED).*\[\(.*\)\].*$/\1/p' <<<"$dynamic")
got=$(ask '.components[] | select(.isExternal == true) | .name')
same "the external libraries" "$want" "$got"

# Every component is one of the four kinds above and below.
frontend=$(ask '.components[] | select(((.purl // "") | test("^pkg:(golang|deb)/") | not) and .isExternal != true) | "\(.name) - \(.version)"')
if [ -z "$notices" ]; then
	[ -z "$frontend" ] || die "the $variant build has no frontend, but the SBOM lists: ${frontend//$'\n'/, }"
else
	want=$(sed -n 's/^## \(.* - [^ ]*\) (.*)$/\1/p' "$notices")
	[ -n "$want" ] || die "$notices names no package"
	while IFS= read -r package; do
		case $'\n'"$frontend"$'\n' in
		*$'\n'"$package"$'\n'*) ;;
		*) die "the frontend package $package is missing from the SBOM" ;;
		esac
	done <<<"$want"
	case $'\n'"$frontend" in
	*$'\n@go-xkms/sdk - '*) ;;
	*) die "the vendored @go-xkms/sdk is missing from the SBOM" ;;
	esac
fi

echo "$asset: the SBOM agrees with the binary"
