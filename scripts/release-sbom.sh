#!/usr/bin/env bash
#
# Writes the SBOM of one released xkey binary (#54): CycloneDX 1.7, JSON.
# .github/workflows/release.yml runs it beside scripts/release-build.sh, in
# the same container, then scripts/release-sbom-check.sh, which compares the
# result with the binary; scripts/release-sbom.test.sh tests both.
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

# shellcheck disable=SC2016 # jq expands them
jq -n --rawfile info "$WORK/info" --rawfile inventory "$inventory" \
	--rawfile libraries "$binary.libraries" --argjson desktop "$desktop" \
	--arg variant "$variant" --arg asset "$asset" --arg sha256 "$sha256" \
	--arg version "$VERSION" --arg commit "$COMMIT" --arg date "$DATE" '
def rows($text): $text | split("\n") | map(select(. != "") | split("\t"));
def property($name; $value): {name: ("xkey:" + $name), value: $value};
# A package URL keeps the slashes of a name and the colon of a version.
def urlpath: split("/") | map(@uri) | join("/");
def urlversion: @uri | gsub("%3A"; ":");
# The licences of a component: none for a dependency without one, which the
# script refuses below.
def licences($id):
	if ($id // "") == "" or $id == "-" then []
	elif ($id | test("[ ,]")) then [{expression: ($id | gsub(" *, *"; " AND "))}]
	elif ($id | startswith("LicenseRef-")) then [{license: {name: $id}}]
	else [{license: {id: $id}}] end;

(rows($inventory)) as $deps
| ($deps | map(select(.[0] == "go") | {key: (.[1] + "@" + .[2]), value: .[3]}) | from_entries) as $golicence
| rows($info) as $build
| ($build[0][0] | sub("^.*: go"; "")) as $goversion
| ($build | map(select(.[1] == "build") | .[2] | capture("^(?<key>[^=]*)=(?<value>.*)$")) | from_entries) as $setting
# A `=>` line is what was built in place of the module of the line before it.
| (reduce ($build[] | select(.[1] == "dep" or .[1] == "=>")) as $line ([];
	if $line[1] == "dep" then . + [{path: $line[2], version: $line[3], key: ($line[2] + "@" + $line[3])}]
	else .[:-1] + [.[-1] as $old | {
		path: $line[2], version: $line[3], replaces: $old.key,
		key: ($old.path + " => " + $line[2] + "@" + (if $line[3] == "(devel)" then "(local)" else $line[3] end))}]
	end)) as $modules
| ([{
	type: "library",
	name: "std",
	version: $goversion,
	description: "The standard library and runtime of the Go toolchain that built the binary",
	purl: ("pkg:golang/std@" + $goversion),
	licenses: licences("BSD-3-Clause")
	}]
	+ ($modules | map({
		type: "library",
		name: .path,
		version: .version,
		purl: ("pkg:golang/" + (.path | ascii_downcase | urlpath) + "@" + (.version | urlversion)),
		licenses: licences($golicence[.key])
		} + (if .replaces then {properties: [property("go:replaces"; .replaces)]} else {} end)))) as $go
| (if $desktop then
	($deps | map(select((.[4] | split(",") | index($variant)) and (.[0] == "npm" or .[0] == "vendored")))
	| map({
		type: "library",
		name: .[1],
		version: .[2],
		licenses: licences(.[3])
		} + (if .[0] == "npm" then {purl: ("pkg:npm/" + (.[1] | urlpath) + "@" + (.[2] | urlversion))}
			else {properties: [property("vendored"; "true")]} end))
	| unique_by([.name, .version]))
	else [] end) as $npm
| (rows($libraries) | group_by([.[0], (if .[0] == "external" then .[1] else .[2] end)])
	| map(.[0] as [$kind, $file, $package, $ver, $arch, $source, $sourcever, $distribution, $licence]
	| if $kind == "external" then {
		type: "library",
		name: $file,
		description: "Not in the binary: it is loaded from the system the binary runs on",
		scope: "required",
		isExternal: true,
		licenses: licences($licence),
		properties: [property("debian:source"; $source)]
		} else {
		type: "library",
		name: $package,
		version: $ver,
		description: "Linked statically",
		purl: ("pkg:deb/" + ($distribution | split("-")[0]) + "/" + ($package | @uri) + "@" + ($ver | urlversion)
			+ "?arch=" + $arch + "&distro=" + $distribution + "&upstream=" + ($source | @uri)),
		licenses: licences($licence),
		properties: ([property("debian:source"; $source + " " + $sourcever)] + map(property("file"; .[1])))
		} end)) as $c
| ($go + $npm + $c
	| map({type, "bom-ref": (.purl // ((if .isExternal then "external:" else "vendored:" end) + .name + (if .version then "@" + .version else "" end)))} + .)) as $components
| {
	"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
	bomFormat: "CycloneDX",
	specVersion: "1.7",
	# The same binary gets the same serial number: its hash, as a version 8 UUID.
	serialNumber: ("urn:uuid:" + $sha256[0:8] + "-" + $sha256[8:12] + "-8" + $sha256[13:16] + "-a" + $sha256[17:20] + "-" + $sha256[20:32]),
	version: 1,
	metadata: {
		timestamp: $date,
		lifecycles: [{phase: "build"}],
		tools: {components: [{type: "application", name: "scripts/release-sbom.sh", version: $version}]},
		component: {
			type: "application",
			"bom-ref": $asset,
			name: $asset,
			version: $version,
			purl: ("pkg:golang/github.com/automate-the-things/go-xkey@v" + ($version | urlversion) + "#cmd/xkey"),
			hashes: [{alg: "SHA-256", content: $sha256}],
			licenses: licences("AGPL-3.0-only OR LicenseRef-go-xkey-Commercial"),
			properties: [
				property("commit"; $commit),
				property("variant"; $variant),
				property("architecture"; $setting.GOARCH // ""),
				property("go:version"; "go" + $goversion),
				property("go:GOFIPS140"; $setting.GOFIPS140 // "off"),
				property("go:tags"; $setting["-tags"] // "")
			]
		}
	},
	components: $components,
	dependencies: ([{ref: $asset, dependsOn: ($components | map(."bom-ref"))}] + ($components | map({ref: ."bom-ref"})))
}' >"$WORK/sbom" || die "cannot make the SBOM of $asset"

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
