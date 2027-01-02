#!/usr/bin/env bash
#
# Writes the SBOM of one released xkey binary (#54): CycloneDX 1.7, JSON.
# .github/workflows/release.yml runs it beside scripts/release-build.sh, in
# the same container, then scripts/release-sbom-check.sh, which compares the
# result with the binary; scripts/release-sbom.test.sh tests both. The jq
# program that makes the SBOM is release-sbom.jq, beside this script.
#
#   release-sbom.sh VARIANT ASSET BINARY INVENTORY OUTPUT
#
#   VARIANT    standard, fips, cli or cli-fips (scripts/release-build.sh)
#   ASSET      the name the binary is published under
#   BINARY     the binary; BINARY.libraries, which release-build.sh writes
#              beside it, names its C libraries
#   INVENTORY  the output of scripts/licence-inventory.sh, which gives the
#              licence of every Go module and npm package
#   OUTPUT     the SBOM, published as ASSET.cdx.json
#
# What the SBOM lists:
#   - the asset itself (metadata.component): version, tag commit, variant,
#     architecture, SHA-256, and the Go version, GOFIPS140 and build tags;
#   - every Go module that `go version -m BINARY` names, a replaced one as its
#     replacement, and Go's standard library;
#   - standard and fips: the npm packages of the frontend bundle and the
#     vendored @go-xkms/sdk;
#   - one component per Debian package of which the linker took a static
#     library or a start file, with those files;
#   - standard and fips: the shared libraries the binary names, as external
#     (isExternal): the user's system has them, the release does not ship them.
#
# A component without a licence stops it. Two licences that Trivy found in one
# module (`Apache-2.0,MIT`) both apply: `Apache-2.0 AND MIT`.
#
# Environment: VERSION, COMMIT and DATE of the release (required), and GO.
set -euo pipefail

GO=${GO:-go}

die() {
	echo "release-sbom: $*" >&2
	exit 1
}

[ $# -eq 5 ] || {
	echo "usage: release-sbom.sh VARIANT ASSET BINARY INVENTORY OUTPUT" >&2
	exit 2
}
variant=$1 asset=$2 binary=$3 inventory=$4 output=$5
: "${VERSION:?}" "${COMMIT:?}" "${DATE:?}"
case $variant in
standard | fips) desktop=true ;;
cli | cli-fips) desktop=false ;;
*) die "unknown variant: '$variant'" ;;
esac
command -v jq >/dev/null 2>&1 || die "jq is required"
for file in "$binary" "$binary.libraries" "$inventory"; do
	[ -s "$file" ] || die "$file is missing or empty"
done

WORK=$(mktemp -d) || die "cannot make a work directory"
trap 'rm -rf "${WORK:?}"' EXIT
"$GO" version -m "$binary" >"$WORK/info" || die "cannot read the build information of $binary"
sha256=$(sha256sum <"$binary") || die "cannot hash $binary"
sha256=${sha256%% *}

jq -n --rawfile info "$WORK/info" --rawfile inventory "$inventory" \
	--rawfile libraries "$binary.libraries" --argjson desktop "$desktop" \
	--arg variant "$variant" --arg asset "$asset" --arg sha256 "$sha256" \
	--arg version "$VERSION" --arg commit "$COMMIT" --arg date "$DATE" \
	-f "$(dirname "${BASH_SOURCE[0]}")/release-sbom.jq" >"$WORK/sbom" || die "cannot make the SBOM of $asset"

missing=$(jq -r '.components[] | select(.licenses | length == 0) | "  \(.name) \(.version // "")"' "$WORK/sbom") ||
	die "cannot read the SBOM of $asset"
[ -z "$missing" ] || die "$asset has components without a licence:"$'\n'"$missing"

mv "${WORK:?}/sbom" "${output:?}"
jq -r --arg asset "$asset" '
def count(f): map(select(f)) | length;
.components | "\($asset): "
	+ "\(count((.purl // "") | startswith("pkg:golang/"))) Go (the standard library among them), "
	+ "\(count(((.purl // "") | startswith("pkg:npm/")) or (."bom-ref" | startswith("vendored:")))) frontend, "
	+ "\(count((.purl // "") | startswith("pkg:deb/"))) static C, "
	+ "\(count(.isExternal)) external"' "$output"
