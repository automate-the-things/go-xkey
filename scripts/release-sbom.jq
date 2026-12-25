# The program of scripts/release-sbom.sh, which gives it its variables: it makes
# the SBOM of one released binary from the lists that the script collects.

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
}
