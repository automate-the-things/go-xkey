#!/usr/bin/env bash
#
# Self-test of scripts/licence-inventory.sh (#54). Runs it on small fixtures
# with stand-ins for go and trivy, so it needs no network, no module cache
# and no Trivy: it proves the status each kind of dependency gets, the
# variants column, and that a failing tool or an empty module list fails it
# while an off-list licence does not.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/scripts/licence-inventory.sh"
set +e
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# fails NAME: the last run exited non-zero.
fails() { if [ "$RC" -ne 0 ]; then ok "$1 ($RC)"; else no "$1" "non-zero" "$RC"; fi; }
section() { printf '\n%s\n' "$1"; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/modcache"

# The stand-in go: `go env GOMODCACHE|GOPATH`, `go mod download` (which
# writes its arguments to FAKE_GO_DOWNLOADS and exits FAKE_GO_DOWNLOAD_RC)
# and `go list`. go list prints
# FAKE_GO_LIST, plus FAKE_GO_LIST_AMD64 for GOARCH=amd64 and
# FAKE_GO_LIST_GUI when the tags leave out nogui, and exits FAKE_GO_RC.
cat >"$WORK/bin/go" <<'EOF'
#!/usr/bin/env bash
case "$1" in
env) if [ "${2:-}" = GOPATH ]; then echo "$FAKE_GOPATH"; else echo "$FAKE_MODCACHE"; fi ;;
mod)
	[ "${2:-}" = download ] || exit 2
	shift 2
	[ -z "${FAKE_GO_DOWNLOADS:-}" ] || printf '%s\n' "$@" >"$FAKE_GO_DOWNLOADS"
	exit "${FAKE_GO_DOWNLOAD_RC:-0}"
	;;
list)
	tags=
	for i in $(seq 1 $#); do
		[ "${!i}" != -tags ] || { j=$((i + 1)); tags=${!j}; }
	done
	mods=
	for a in "$@"; do [ "$a" != -m ] || mods=1; done
	if [ -n "$mods" ]; then
		cat "$FAKE_GO_MODS"
		exit "${FAKE_GO_RC:-0}"
	fi
	cat "$FAKE_GO_LIST"
	[ "$GOARCH" != amd64 ] || [ -z "${FAKE_GO_LIST_AMD64:-}" ] || cat "$FAKE_GO_LIST_AMD64"
	case ",$tags," in *,nogui,*) ;; *) [ -z "${FAKE_GO_LIST_GUI:-}" ] || cat "$FAKE_GO_LIST_GUI" ;; esac
	exit "${FAKE_GO_RC:-0}"
	;;
*) exit 2 ;;
esac
EOF
# The stand-in trivy prints FAKE_TRIVY_JSON and exits FAKE_TRIVY_RC; asked
# its version, it reports FAKE_TRIVY_VERSION, by default the pin.
PIN=$(tr -d '[:space:]' <"$ROOT/.trivy-version")
cat >"$WORK/bin/trivy" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = --version ]; then
	echo "Version: ${FAKE_TRIVY_VERSION:-$FAKE_TRIVY_PIN}"
	exit 0
fi
cat "$FAKE_TRIVY_JSON"
exit "${FAKE_TRIVY_RC:-0}"
EOF
# The trivy `make install-trivy` puts in GOPATH/bin always reports the pin.
mkdir -p "$WORK/gopath/bin" "$WORK/nogopath"
printf '#!/usr/bin/env bash
FAKE_TRIVY_VERSION= exec %q "$@"\n' "$WORK/bin/trivy" >"$WORK/gopath/bin/trivy"
chmod +x "$WORK/bin/go" "$WORK/bin/trivy" "$WORK/gopath/bin/trivy"

printf '# test list\nMIT  # comment\nApache-2.0\nBSD-3-Clause\n' >"$WORK/allowlist"
T=$'\t'
{
	echo "example.com/allowed${T}v1.0.0"
	echo "example.com/offlist${T}v2.0.0"
	echo "example.com/nolicence${T}v0.1.0"
	echo "example.com/notscanned${T}v0.2.0"
	echo "example.com/two-allowed${T}v1.1.0"
	echo "example.com/two-mixed${T}v1.2.0"
	echo "example.com/upstream${T}v1.0.0${T}example.com/fork${T}v1.0.1"
	echo "example.com/allowed${T}v1.0.0"
} >"$WORK/golist"
echo "example.com/guionly${T}v3.0.0" >"$WORK/golist-gui"
echo "example.com/amd64only${T}v5.0.0" >"$WORK/golist-amd64"
# The resolved module graph (go list -m all) holds what the variants link
# and a module only the tests use.
{
	LC_ALL=C sort -u "$WORK/golist" "$WORK/golist-gui" "$WORK/golist-amd64"
	echo "example.com/testonly${T}v0.3.0"
} >"$WORK/gomods"
: >"$WORK/empty"
cat >"$WORK/trivy.json" <<'EOF'
{"Results": [
 {"Target": "go.mod", "Class": "lang-pkgs", "Packages": [
  {"Name": "example.com/allowed", "Version": "v1.0.0", "Licenses": ["MIT"]},
  {"Name": "example.com/offlist", "Version": "v2.0.0", "Licenses": ["AGPL-3.0-only"]},
  {"Name": "example.com/nolicence", "Version": "v0.1.0"},
  {"Name": "example.com/two-allowed", "Version": "v1.1.0", "Licenses": ["Apache-2.0", "BSD-3-Clause"]},
  {"Name": "example.com/two-mixed", "Version": "v1.2.0", "Licenses": ["Apache-2.0", "TPM-2"]},
  {"Name": "example.com/upstream", "Version": "v1.0.0", "Licenses": ["AGPL-3.0-only"]},
  {"Name": "example.com/fork", "Version": "v1.0.1", "Licenses": ["Apache-2.0"]},
  {"Name": "example.com/guionly", "Version": "v3.0.0", "Licenses": ["MIT"]},
  {"Name": "example.com/amd64only", "Version": "v5.0.0", "Licenses": ["MIT"]},
  {"Name": "example.com/testonly", "Version": "v0.3.0", "Licenses": ["MIT"]}
 ]}
]}
EOF
echo '{"Results": []}' >"$WORK/trivy-none.json"
echo '{"Results": [{"Target": "go.mod", "Class": "lang-pkgs", "Packages": []}]}' >"$WORK/trivy-nopkgs.json"
cat >"$WORK/package-lock.json" <<'EOF'
{"lockfileVersion": 3, "packages": {
 "": {"name": "frontend", "license": "MIT"},
 "node_modules/shipped": {"version": "1.0.0", "license": "MIT"},
 "node_modules/devtool": {"version": "2.0.0", "license": "0BSD", "dev": true},
 "node_modules/a/node_modules/either": {"version": "3.0.0", "license": "(MIT OR Apache-2.0)", "dev": true},
 "node_modules/nolicence": {"version": "4.0.0", "dev": true},
 "node_modules/bundleddev": {"version": "5.0.0", "license": "MIT", "dev": true},
 "node_modules/unbundled": {"version": "6.0.0", "license": "MIT"},
 "node_modules/otherversion": {"version": "7.0.0", "license": "MIT"},
 "node_modules/shipped/node_modules/otherversion": {"version": "7.0.1", "license": "MIT"},
 "node_modules/cssonly": {"version": "8.0.0", "license": "MIT", "dev": true},
 "node_modules/shipped/node_modules/cssonly": {"version": "8.1.0", "license": "MIT", "dev": true},
 "node_modules/@scope/cssplugin": {"version": "9.0.0", "license": "MIT", "dev": true},
 "node_modules/cssprocessor": {"version": "10.0.0", "license": "MIT", "dev": true},
 "node_modules/aliased": {"name": "realpkg", "version": "11.0.0", "license": "MIT"},
 "node_modules/cssalias": {"name": "@real/stylepkg", "version": "12.0.0", "license": "MIT", "dev": true},
 "node_modules/cssdup": {"version": "13.0.0", "license": "MIT", "dev": true},
 "node_modules/shipped/node_modules/cssdup": {"version": "13.0.0", "license": "MIT", "dev": true},
 "node_modules/mixeddev": {"version": "14.0.0", "license": "MIT", "dev": true},
 "node_modules/shipped/node_modules/mixeddev": {"version": "14.0.0", "license": "MIT"},
 "node_modules/mixedcss": {"version": "15.0.0", "license": "MIT"},
 "node_modules/shipped/node_modules/mixedcss": {"version": "15.0.0", "license": "MIT", "dev": true},
 "node_modules/devtwice": {"version": "16.0.0", "license": "MIT", "dev": true},
 "node_modules/shipped/node_modules/devtwice": {"version": "16.0.0", "license": "MIT", "dev": true},
 "node_modules/mixedlic": {"version": "17.0.0"},
 "node_modules/devtool/node_modules/mixedlic": {"version": "17.0.0", "license": "MIT"},
 "node_modules/shipped/node_modules/mixedlic": {"version": "17.0.0", "license": "0BSD"},
 "node_modules/unbundled/node_modules/mixedlic": {"version": "17.0.0", "license": "MIT"},
 "node_modules/listlic": {"version": "18.0.0", "license": ["MIT", "ISC"]},
 "node_modules/shipped/node_modules/listlic": {"version": "18.0.0", "license": ["ISC", {"type": "0BSD"}]},
 "node_modules/exprlic": {"version": "19.0.0", "license": ["(MIT OR Apache-2.0)", "MIT"]},
 "node_modules/shipped/node_modules/exprlic": {"version": "19.0.0", "license": ["MIT", "Apache-2.0", "(MIT OR Apache-2.0)"]}
}}
EOF
# The stylesheets the production build resolved, as its record lists them
# (relative to frontend/): app.css imports cssonly, whose stylesheet imports
# @scope/cssplugin's. An unused stylesheet imports cssprocessor, which the
# build never reads, so the record leaves it out. The record names the npm
# alias cssalias by its installation directory, as the build resolved it,
# and one of cssdup's two installations of one version.
printf '%s\n' src/app.css node_modules/cssonly/index.css node_modules/@scope/cssplugin/css/base.css \
	node_modules/cssalias/dist/theme.css node_modules/shipped/node_modules/cssdup/a.css \
	node_modules/shipped/node_modules/mixedcss/a.css \
	src/views/local.css >"$WORK/stylesheets.txt"
printf '@import "cssprocessor";\n' >"$WORK/unused.css"
printf '%s\n' src/app.css node_modules/cssonly/index.css node_modules/@scope/cssplugin/css/base.css \
	node_modules/notlocked/index.css >"$WORK/stylesheets-unlocked.txt"
: >"$WORK/stylesheets-empty.txt"
# The app's stylesheet: a remote font, a package by name (as app.css imports
# Tailwind), a scoped package's file and a local stylesheet. The record must
# hold app.css and a stylesheet of each named package.
cat >"$WORK/app.css" <<'EOF'
@import url('https://fonts.example.com/css2?family=Inter');
@import "cssonly";
  @import '@scope/cssplugin/css/base.css';
@import "./views/local.css";
EOF
printf '%s\n' node_modules/cssonly/index.css node_modules/@scope/cssplugin/css/base.css >"$WORK/stylesheets-noapp.txt"
printf '%s\n' src/app.css node_modules/@scope/cssplugin/css/base.css \
	node_modules/shipped/node_modules/cssonly/index.css >"$WORK/stylesheets-notailwind.txt"
# The production build's notices (vite build.license): one `## name -
# version (licence)` heading per bundled package, then other sections.
cat >"$WORK/notices.md" <<'EOF'
# Licenses

The app bundles dependencies which contain the following licenses:

## shipped - 1.0.0 (MIT)

MIT License

## bundleddev - 5.0.0 (MIT)

## otherversion - 7.0.1 (MIT)

## realpkg - 11.0.0 (MIT)

## Source file copyright headers

### unbundled - 6.0.0
EOF
printf '# Licenses\n\n## Source file copyright headers\n' >"$WORK/notices-none.md"
# Notices naming a version the lockfile does not hold.
{
	cat "$WORK/notices.md"
	printf '\n## shipped - 1.0.9 (MIT)\n'
} >"$WORK/notices-unlocked.md"
# The vendored go-xkms SDK: a README naming the release, sources with a
# licence header, and a test file without one.
mkdir -p "$WORK/sdk"
echo 'Copied from sdk/ts/src/ in go-xkms v1.2.3-alpha, the release go.mod requires.' >"$WORK/sdk/README.md"
cat >"$WORK/sdk/ssh-console.ts" <<'EOF'
// Copyright (c) 2025 Example
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//
//  2. Commercial License
//     Contact licensing@example.com.

export const x = 1;
EOF
cp "$WORK/sdk/ssh-console.ts" "$WORK/sdk/protocol.ts"
echo 'import { x } from "./ssh-console";' >"$WORK/sdk/ssh-console.test.ts"
mkdir -p "$WORK/sdk-mixed" "$WORK/sdk-nover"
cp "$WORK/sdk/README.md" "$WORK/sdk/ssh-console.ts" "$WORK/sdk-mixed/"
printf '// Copyright (c) 2025 Example\n// SPDX-License-Identifier: MIT\nexport const y = 2;\n' >"$WORK/sdk-mixed/protocol.ts"
echo 'Copied from go-xkms.' >"$WORK/sdk-nover/README.md"
cp "$WORK/sdk/ssh-console.ts" "$WORK/sdk-nover/"
# The aliases the production build resolved, as its record lists them
# (name, tab, target relative to frontend/): the SDK directory comes from
# the @go-xkms/sdk aliases, every one of which is checked.
# shellcheck disable=SC2016 # $lib is the alias's name
printf '%s\t%s\n' '$lib' src/lib '@go-xkms/sdk/ssh-console' src/lib/vendor/go-xkms-sdk/ssh-console.ts >"$WORK/aliases.txt"
printf '%s\t%s\n' '@go-xkms/sdk/ssh-console' src/vendor/sdk/ssh-console.ts >"$WORK/aliases-moved.txt"
# shellcheck disable=SC2016 # $lib is the alias's name
printf '%s\t%s\n' '$lib' src/lib >"$WORK/aliases-noalias.txt"
printf '%s\t%s\n' '@go-xkms/sdk/ssh-console' src/gone/ssh-console.ts >"$WORK/aliases-gone.txt"
printf '%s\t%s\n' '@go-xkms/sdk' src/lib/vendor/go-xkms-sdk \
	'@go-xkms/sdk/ssh-console' src/lib/vendor/go-xkms-sdk/ssh-console.ts >"$WORK/aliases-dir.txt"
# A second SDK alias whose target is missing, or in another directory.
printf '%s\t%s\n' '@go-xkms/sdk/ssh-console' src/lib/vendor/go-xkms-sdk/ssh-console.ts \
	'@go-xkms/sdk/protocol' src/lib/vendor/go-xkms-sdk/no-such.ts >"$WORK/aliases-second-gone.txt"
printf '%s\t%s\n' '@go-xkms/sdk/ssh-console' src/lib/vendor/go-xkms-sdk/ssh-console.ts \
	'@go-xkms/sdk/protocol' src/lib/protocol.ts >"$WORK/aliases-split.txt"

# The checkout the inventory runs in: the script, and every input at the
# path it reads, since it takes none of them from the environment.
PINFILE=.trivy-version
NOTICES=frontend/dist/THIRD-PARTY-NOTICES.md
APPCSS=frontend/src/app.css
SDK=frontend/src/lib/vendor/go-xkms-sdk
SHEETS=frontend/node_modules/.cache/xkey-licence/stylesheets.txt
ALIASES=frontend/node_modules/.cache/xkey-licence/aliases.txt
BASE="$WORK/base"
REPO="$WORK/repo"
mkdir -p "$BASE/scripts" "$BASE/docs" "$BASE/frontend/dist" "$BASE/frontend/src/lib/vendor"
cp "$SCRIPT" "$BASE/scripts/licence-inventory.sh"
cp "$ROOT/scripts/trivy-version.sh" "$BASE/scripts/trivy-version.sh"
printf '%s\n' "$PIN" >"$BASE/$PINFILE"
echo 'module example.com/fixture' >"$BASE/go.mod"
cp "$WORK/allowlist" "$BASE/docs/licence-allowlist"
cp "$WORK/package-lock.json" "$BASE/frontend/package-lock.json"
cp "$WORK/notices.md" "$BASE/$NOTICES"
cp "$WORK/app.css" "$BASE/$APPCSS"
cp -R "$WORK/sdk" "$BASE/$SDK"
mkdir -p "$BASE/$(dirname "$SHEETS")"
cp "$WORK/stylesheets.txt" "$BASE/$SHEETS"
cp "$WORK/aliases.txt" "$BASE/$ALIASES"
cp "$WORK/unused.css" "$BASE/frontend/src/unused.css"

# run [@PATH=SOURCE...] [VAR=value...] copies the checkout, puts SOURCE (a
# file or a directory; an empty SOURCE removes PATH) at PATH in the copy,
# and runs the inventory there with the VAR=value settings. It leaves the
# output in $WORK/out and the exit code in RC.
run() {
	local a rel src envs=()
	rm -rf "$REPO"
	cp -R "$BASE" "$REPO"
	for a in "$@"; do
		case "$a" in
		@*=*)
			rel=${a%%=*}
			rel=${rel#@}
			src=${a#*=}
			rm -rf "${REPO:?}/$rel"
			if [ -n "$src" ]; then
				mkdir -p "$(dirname "$REPO/$rel")"
				cp -R "$src" "$REPO/$rel"
			fi
			;;
		*) envs+=("$a") ;;
		esac
	done
	env PATH="$WORK/bin:$PATH" GO="$WORK/bin/go" TRIVY="$WORK/bin/trivy" \
		XKEY_RELEASE_TAGS=tpm2,pkcs11 FAKE_MODCACHE="$WORK/modcache" \
		FAKE_GOPATH="$WORK/gopath" FAKE_TRIVY_PIN="$PIN" \
		FAKE_GO_LIST="$WORK/golist" FAKE_GO_LIST_GUI="$WORK/golist-gui" FAKE_GO_MODS="$WORK/gomods" \
		FAKE_TRIVY_JSON="$WORK/trivy.json" "${envs[@]}" "$REPO/scripts/licence-inventory.sh" >"$WORK/out" 2>"$WORK/err"
	RC=$?
}

# line ECOSYSTEM NAME prints the inventory line of NAME without its
# ecosystem and name.
line() {
	local e n rest
	while IFS=$'\t' read -r e n rest; do
		[ "$e" = "$1" ] && [ "$n" = "$2" ] && printf '%s\n' "$rest"
	done <"$WORK/out"
}

ALL=standard,fips,cli,cli-fips
section "statuses"
run
eq "an off-list licence does not fail the inventory" 0 "$RC"
eq "allowed licence" "v1.0.0${T}MIT${T}$ALL${T}-${T}allowed" "$(line go example.com/allowed)"
eq "off-list licence" "v2.0.0${T}AGPL-3.0-only${T}$ALL${T}-${T}off-list" "$(line go example.com/offlist)"
eq "no licence detected is unknown" "v0.1.0${T}-${T}$ALL${T}-${T}unknown" "$(line go example.com/nolicence)"
eq "a module Trivy did not report is unknown" "v0.2.0${T}-${T}$ALL${T}-${T}unknown" "$(line go example.com/notscanned)"
eq "two allowed licences are allowed" "v1.1.0${T}Apache-2.0,BSD-3-Clause${T}$ALL${T}-${T}allowed" "$(line go example.com/two-allowed)"
eq "an allowed and an off-list licence are off-list" "v1.2.0${T}Apache-2.0,TPM-2${T}$ALL${T}-${T}off-list" "$(line go example.com/two-mixed)"
eq "a replaced module carries its replacement's licence" "v1.0.1${T}Apache-2.0${T}$ALL${T}-${T}allowed" "$(line go 'example.com/upstream => example.com/fork')"
eq "a module only the GUI variants link" "v3.0.0${T}MIT${T}standard,fips${T}-${T}allowed" "$(line go example.com/guionly)"
eq "a module in the graph that no variant links is not shipped" "v0.3.0${T}MIT${T}not-shipped${T}-${T}allowed" "$(line go example.com/testonly)"
eq "a module listed twice is one line" 1 "$(line go example.com/allowed | wc -l | tr -d ' ')"
eq "an npm package the production bundle holds ships in the GUI variants" "1.0.0${T}MIT${T}standard,fips${T}-${T}allowed" "$(line npm shipped)"
eq "a dev npm package the bundle holds ships, and keeps its dev mark" "5.0.0${T}MIT${T}standard,fips${T}dev${T}allowed" "$(line npm bundleddev)"
eq "a non-dev npm package the bundle does not hold is not shipped" "6.0.0${T}MIT${T}not-shipped${T}-${T}allowed" "$(line npm unbundled)"
eq "a bundled name at another version does not ship this one" "7.0.0${T}MIT${T}not-shipped${T}-${T}allowed" "$(line npm otherversion | head -n 1)"
eq "the bundled version of that name ships" "7.0.1${T}MIT${T}standard,fips${T}-${T}allowed" "$(line npm otherversion | tail -n 1)"
eq "the vendored go-xkms SDK has a row with its release, its header's licence and the GUI variants" \
	"v1.2.3-alpha${T}AGPL-3.0-only OR LicenseRef-go-xkms-Commercial${T}standard,fips${T}-${T}off-list" "$(line vendored @go-xkms/sdk)"
eq "a package the build's stylesheets read ships, though the notices omit it" "8.0.0${T}MIT${T}standard,fips${T}dev${T}allowed" "$(line npm cssonly | head -n 1)"
eq "a nested copy of that package does not" "8.1.0${T}MIT${T}not-shipped${T}dev${T}allowed" "$(line npm cssonly | tail -n 1)"
eq "a package only another package's stylesheet imports ships" "9.0.0${T}MIT${T}standard,fips${T}dev${T}allowed" "$(line npm @scope/cssplugin)"
eq "a package only an unused stylesheet imports does not ship" "10.0.0${T}MIT${T}not-shipped${T}dev${T}allowed" "$(line npm cssprocessor)"
eq "an npm alias has the row of the package it installs, which the notices name" "11.0.0${T}MIT${T}standard,fips${T}-${T}allowed" "$(line npm realpkg)"
eq "an npm alias has no row of its own" "" "$(line npm aliased)"
eq "an npm alias whose stylesheet the build read ships under the package's name" "12.0.0${T}MIT${T}standard,fips${T}dev${T}allowed" "$(line npm @real/stylepkg)"
eq "dev npm package, off-list" "2.0.0${T}0BSD${T}not-shipped${T}dev${T}off-list" "$(line npm devtool)"
eq "nested npm package, allowed SPDX expression" "3.0.0${T}(MIT OR Apache-2.0)${T}not-shipped${T}dev${T}allowed" "$(line npm either)"
eq "npm package with no licence is unknown" "4.0.0${T}-${T}not-shipped${T}dev${T}unknown" "$(line npm nolicence)"
eq "two installations of one package version are one row, shipped when one ships" \
	"13.0.0${T}MIT${T}standard,fips${T}dev${T}allowed" "$(line npm cssdup)"
# The dev mark and the licence are not part of what a package is: one name
# and version is one row, dev only when every installation is.
eq "a dev and a non-dev installation of one package version are one row, not dev" \
	"14.0.0${T}MIT${T}not-shipped${T}-${T}allowed" "$(line npm mixeddev)"
eq "that row ships when only the dev installation does" \
	"15.0.0${T}MIT${T}standard,fips${T}-${T}allowed" "$(line npm mixedcss)"
eq "two dev installations of one package version are one dev row" \
	"16.0.0${T}MIT${T}not-shipped${T}dev${T}allowed" "$(line npm devtwice)"
eq "installations that state different licences are one row with each licence once" \
	"17.0.0${T}MIT,0BSD${T}not-shipped${T}-${T}off-list" "$(line npm mixedlic)"
eq "installations whose licence lists overlap name each licence once, in order" \
	"18.0.0${T}MIT,ISC,0BSD${T}not-shipped${T}-${T}off-list" "$(line npm listlic)"
eq "an SPDX expression in a licence list stays one licence" \
	"19.0.0${T}(MIT OR Apache-2.0),MIT,Apache-2.0${T}not-shipped${T}-${T}allowed" "$(line npm exprlic)"
eq "the output is sorted" "$(LC_ALL=C sort "$WORK/out")" "$(cat "$WORK/out")"

section "the vendored SDK the build resolves"
run @$ALIASES="$WORK/aliases-moved.txt" @frontend/src/vendor/sdk="$WORK/sdk" @$SDK=
eq "the directory of the alias the build resolved is read" 0 "$RC"
eq "the SDK row comes from the aliased directory" \
	"v1.2.3-alpha${T}AGPL-3.0-only OR LicenseRef-go-xkms-Commercial${T}standard,fips${T}-${T}off-list" "$(line vendored @go-xkms/sdk)"
run @$ALIASES="$WORK/aliases-dir.txt"
eq "an alias to the SDK directory and one to a file in it agree" 0 "$RC"
eq "the SDK row comes from the aliased directory" \
	"v1.2.3-alpha${T}AGPL-3.0-only OR LicenseRef-go-xkms-Commercial${T}standard,fips${T}-${T}off-list" "$(line vendored @go-xkms/sdk)"

section "module sources"
run FAKE_GO_DOWNLOADS="$WORK/downloads"
eq "every module of the graph is fetched, a replaced one as its replacement" \
	"example.com/allowed@v1.0.0 example.com/amd64only@v5.0.0 example.com/fork@v1.0.1 example.com/guionly@v3.0.0 example.com/nolicence@v0.1.0 example.com/notscanned@v0.2.0 example.com/offlist@v2.0.0 example.com/testonly@v0.3.0 example.com/two-allowed@v1.1.0 example.com/two-mixed@v1.2.0" \
	"$(LC_ALL=C sort "$WORK/downloads" | paste -sd' ' -)"

section "variants per architecture"
run FAKE_GO_LIST_AMD64="$WORK/golist-amd64"
eq "every architecture collapses to the variant" "v1.0.0${T}MIT${T}$ALL${T}-${T}allowed" "$(line go example.com/allowed)"
eq "a module one architecture links names it" "v5.0.0${T}MIT${T}standard/amd64,fips/amd64,cli/amd64,cli-fips/amd64${T}-${T}allowed" "$(line go example.com/amd64only)"

section "failures exit non-zero"
run FAKE_GO_RC=1
fails "a failing go list fails"
run FAKE_GO_DOWNLOAD_RC=1
fails "a failing module download fails"
run FAKE_TRIVY_RC=1
fails "a failing trivy fails"
run FAKE_TRIVY_JSON="$WORK/trivy-none.json"
fails "trivy without go.mod's modules fails"
run FAKE_TRIVY_JSON="$WORK/trivy-nopkgs.json"
fails "trivy with go.mod but no Go package fails"
run FAKE_GO_LIST="$WORK/empty" FAKE_GO_LIST_GUI=
fails "an empty module list fails"
run FAKE_GO_MODS="$WORK/empty"
fails "an empty module graph fails"
run @$NOTICES=
fails "without the production build's notices it fails"
run @$NOTICES="$WORK/notices-none.md"
fails "notices that name no bundled package fail"
run @$NOTICES="$WORK/notices-unlocked.md"
fails "a bundled package version with no lockfile row fails"
run @$SHEETS="$WORK/stylesheets-unlocked.txt"
fails "a package the build's stylesheets read with no lockfile row fails"
run @$SHEETS=
fails "without the build's stylesheet record it fails"
run @$SHEETS="$WORK/stylesheets-empty.txt"
fails "an empty stylesheet record fails"
run @$SDK="$WORK/sdk-mixed"
fails "vendored SDK files with different licence headers fail"
run @$SDK="$WORK/sdk-nover"
fails "a vendored SDK README that names no release fails"
run @$SDK=
fails "a vendored SDK directory that does not exist fails"
run @$ALIASES=
fails "without the build's alias record it fails"
run @$ALIASES="$WORK/aliases-noalias.txt"
fails "a build with no @go-xkms/sdk alias fails"
run @$ALIASES="$WORK/aliases-gone.txt"
fails "an alias to a directory that does not exist fails"
run @$ALIASES="$WORK/aliases-second-gone.txt"
fails "a second SDK alias whose target does not exist fails"
run @$ALIASES="$WORK/aliases-split.txt" @frontend/src/lib/protocol.ts="$WORK/sdk/protocol.ts"
fails "SDK aliases into two directories fail"
run @$APPCSS=
fails "without src/app.css it fails"
run @$SHEETS="$WORK/stylesheets-noapp.txt"
fails "a stylesheet record without src/app.css fails"
run @$SHEETS="$WORK/stylesheets-notailwind.txt"
fails "a stylesheet record without the package stylesheet src/app.css imports fails"
run TRIVY="$WORK/bin/no-such-trivy"
fails "a missing trivy fails"

section "the stylesheet imports of src/app.css"
# css CSS runs the inventory with CSS as src/app.css.
css() {
	printf '%s\n' "$1" >"$WORK/app-case.css"
	run @$APPCSS="$WORK/app-case.css"
}
# wants NAME CSS: CSS imports the package unrecorded, which the record does
# not hold, so the inventory must name it and fail.
wants() {
	css "$2"
	case "$RC:$(cat "$WORK/err")" in
	0:*) no "$1" "a failure naming unrecorded" "exit 0" ;;
	*"no stylesheet of unrecorded,"*) ok "$1" ;;
	*) no "$1" "a failure naming unrecorded" "$(cat "$WORK/err")" ;;
	esac
}
# takes NAME CSS: CSS imports no package the record lacks.
takes() {
	css "$2"
	eq "$1" 0 "$RC$([ "$RC" -eq 0 ] || cat "$WORK/err")"
}
wants "a quoted import is read" '@import "unrecorded";'
wants "an import with url() and a quoted name is read" '@import url("unrecorded/a.css");'
wants "an import with url() and single quotes is read" "@import url( 'unrecorded/a.css' ) screen;"
wants "an import with url() and a bare name is read" '@import url(unrecorded/a.css);'
wants "an import over several lines is read" $'@import\n  "unrecorded"\n  layer(base);'
wants "a url() import over several lines is read" $'@import url(\n  unrecorded/a.css\n);'
wants "the second import on one line is read" '@import "cssonly"; @import "unrecorded";'
wants "an import with no space before its name is read" '@import"unrecorded";'
wants "an upper-case import is read" '@IMPORT URL("unrecorded");'
wants "an import with a comment before its name is read" '@import /* the base */ "unrecorded";'
wants "an import after a comment on its line is read" '/* the base */ @import "unrecorded";'
wants "a comment opened in a string does not hide an import" $'@import "./a/*.css";\n@import "unrecorded"; /* x */'
wants "an import after a closed block is read" '@layer base { a { color: red } } @import "unrecorded";'
takes "an import in a comment is not read" '/* @import "unrecorded"; */'
takes "an import in a comment over several lines is not read" $'/*\n@import "unrecorded";\n@import url(unrecorded);\n*/'
takes "an import in a comment that never closes is not read" $'/* x\n@import "unrecorded";'
takes "an import in a string is not read" "a { content: '@import \"unrecorded\";'; }"
takes "an import inside a block is no import" $'a {\n@import "unrecorded";\n}'
takes "another at-rule is no import" $'@imported "unrecorded";\n@source "unrecorded";'
takes "remote, data and relative url() imports name no package" \
	$'@import url(https://fonts.example.com/a;b.css);\n@import url(//fonts.example.com/a.css);\n@import url(data:text/css,a);\n@import url(./views/local.css);'
printf 'a { color: red }\n' >"$WORK/local.css"
printf '@import url(local.css);\n@import "cssonly";\n' >"$WORK/app-local.css"
run @$APPCSS="$WORK/app-local.css" @frontend/src/local.css="$WORK/local.css"
eq "an import of a file beside src/app.css names no package" 0 "$RC"

section "the aliases in the stylesheet imports of src/app.css"
# aliased CSS [ALIAS TARGET]... runs the inventory with CSS as src/app.css,
# the aliases beside the SDK's, and a stylesheet at src/lib/theme.css.
aliased() {
	printf '%s\n' "$1" >"$WORK/app-case.css"
	shift
	{
		cat "$WORK/aliases-moved.txt"
		[ $# -eq 0 ] || printf '%s\t%s\n' "$@"
	} >"$WORK/aliases-case.txt"
	run @$APPCSS="$WORK/app-case.css" @$ALIASES="$WORK/aliases-case.txt" \
		@frontend/src/vendor/sdk="$WORK/sdk" @frontend/src/lib/theme.css="$WORK/local.css"
}
# names NAME PACKAGE: the last run failed for want of a stylesheet of PACKAGE.
names() {
	case "$RC:$(cat "$WORK/err")" in
	0:*) no "$1" "a failure naming $2" "exit 0" ;;
	*"no stylesheet of $2,"*) ok "$1" ;;
	*) no "$1" "a failure naming $2" "$(cat "$WORK/err")" ;;
	esac
}
# passes NAME: the last run passed; its message is shown when it did not.
passes() { eq "$1" 0 "$RC$([ "$RC" -eq 0 ] || cat "$WORK/err")"; }
# shellcheck disable=SC2016 # $lib is the alias's name
{
	aliased '@import "$lib/theme.css";' '$lib' src/lib
	passes "an alias to a stylesheet of the app names no package"
	aliased '@import "$lib/theme";' '$lib' src/lib
	passes "an aliased stylesheet of the app may leave out its ending"
	aliased '@import "$theme";' '$theme' src/lib/theme.css
	passes "an alias that is the whole import is applied"
	aliased '@import "$lib/theme.css";' '$lib' "$REPO/frontend/src/lib"
	passes "an alias to an absolute path is applied"
	aliased '@import "$lib/gone.css";' '$lib' src/lib
	fails "an alias to a stylesheet that does not exist fails"
}
aliased '@import "~style/index.css";' '~style' node_modules/cssonly
passes "an alias into a package is that package, which the record holds"
aliased '@import "~style/index.css";' '~style' node_modules/unrecorded
names "an alias into a package the record lacks names that package" unrecorded
aliased '@import "~style/base.css";' '~style' node_modules/@scope/cssplugin/css
passes "an alias into a directory of a scoped package is that package"
aliased '@import "~style/a.css";' '~style' node_modules/shipped/node_modules/cssdup
passes "an alias to a nested installation is that installation"
aliased '@import "~style/a.css";' '~style' node_modules/cssdup
names "an alias to the other installation of that package fails" cssdup
aliased '@import "~style/index.css";' '~style' unrecorded
names "an alias to a package's name is that package" unrecorded
aliased '@import "cssonly/index.css";' cssonly node_modules/unrecorded
names "an alias that shares a package's name wins over the package" unrecorded
aliased '@import "~s/deep/index.css";' '~s' node_modules/unrecorded '~s/deep' node_modules/cssonly
passes "the longest matching alias wins"
aliased '@import "~s/deep/index.css";' '~s/deep' node_modules/unrecorded '~s' node_modules/cssonly
names "the longest matching alias wins, in the other order too" unrecorded
aliased '@import "cssonly/index.css";' css node_modules/unrecorded cssonly/ind node_modules/unrecorded
passes "an alias matches only whole path parts"

section "the pinned trivy"
run FAKE_TRIVY_VERSION=0.1.0
fails "a trivy of another version than .trivy-version fails"
run TRIVY= FAKE_TRIVY_VERSION=0.1.0
eq "without TRIVY, the GOPATH/bin trivy is used, not the first on PATH" 0 "$RC"
run TRIVY= FAKE_TRIVY_VERSION=0.1.0 FAKE_GOPATH="$WORK/nogopath"
fails "without TRIVY or GOPATH/bin/trivy, a PATH trivy of another version fails"
# scripts/install-trivy.sh takes .trivy-version only when it holds one
# whitespace-delimited token: a split version must not join into the one
# trivy reports.
printf '0.74 .0\n' >"$WORK/trivy-version-split"
run @$PINFILE="$WORK/trivy-version-split" FAKE_TRIVY_VERSION=0.74.0
fails "a split version in .trivy-version fails"
printf '0.74.0\n0.75.0\n' >"$WORK/trivy-version-two"
run @$PINFILE="$WORK/trivy-version-two" FAKE_TRIVY_VERSION=0.74.0
fails "two versions in .trivy-version fail"
# A NUL byte ends a NUL-delimited read: what follows it must still count.
printf '0.74.0\0000.75.0\n' >"$WORK/trivy-version-nul"
run @$PINFILE="$WORK/trivy-version-nul" FAKE_TRIVY_VERSION=0.74.0
fails "a NUL byte and a second version after it in .trivy-version fail"
printf '0.74.0\000\n' >"$WORK/trivy-version-nul-end"
run @$PINFILE="$WORK/trivy-version-nul-end" FAKE_TRIVY_VERSION=0.74.0
fails "a NUL byte in .trivy-version fails"
# install-trivy.sh reads the pin with the same reader.
eq "scripts/trivy-version.sh refuses the NUL file install-trivy.sh would read" 1 \
	"$("$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-nul" >/dev/null 2>&1; echo $?)"
printf '  0.74.0  \n\n' >"$WORK/trivy-version-padded"
run @$PINFILE="$WORK/trivy-version-padded" FAKE_TRIVY_VERSION=0.74.0
eq "a version padded with whitespace is that version" 0 "$RC"
eq "scripts/trivy-version.sh prints the padded pin's version" 0.74.0 "$("$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-padded")"
# A NUL byte is refused even where the rest of the file is one version.
eq "scripts/trivy-version.sh refuses a NUL byte after the version" 1: \
	"$("$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-nul-end" 2>/dev/null; echo $?:)"
# A byte reader that fails must not let the pin pass unchecked: stand-ins
# for every tool that could read the bytes, first on PATH. The second kind
# prints a whole version before it fails.
printf '0.74.0\n' >"$WORK/trivy-version-plain"
mkdir -p "$WORK/noread" "$WORK/cutread"
for tool in tr od; do
	printf '#!/bin/sh\nexit 1\n' >"$WORK/noread/$tool"
	printf '#!/bin/sh\necho " 30 2e 37 34 2e 30 0a"\nexit 1\n' >"$WORK/cutread/$tool"
	chmod +x "$WORK/noread/$tool" "$WORK/cutread/$tool"
done
eq "scripts/trivy-version.sh refuses a pin whose byte reader fails" 1: \
	"$(PATH="$WORK/noread:$PATH" "$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-plain" 2>/dev/null; echo $?:)"
eq "scripts/trivy-version.sh refuses a pin whose byte reader fails after a version" 1: \
	"$(PATH="$WORK/cutread:$PATH" "$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-plain" 2>/dev/null; echo $?:)"
# Every byte that is no digit, dot or blank is refused, not dropped.
for bytes in 'v0.74.0' '0.74.0\r\n' '0.74.0\0303\0251' '0.74.0-rc1' '0.74.*' ''; do
	printf '%b' "$bytes" >"$WORK/trivy-version-bytes"
	eq "scripts/trivy-version.sh refuses '$bytes'" 1: \
		"$("$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-bytes" 2>/dev/null; echo $?:)"
done
# A part of a semver is 0 or starts with 1 to 9: a leading zero names no
# release of trivy.
for v in 00.74.0 01.74.0 0.074.0 0.00.0 0.74.00 0.74.01; do
	printf '%s\n' "$v" >"$WORK/trivy-version-zero"
	eq "scripts/trivy-version.sh refuses the leading zero of $v" 1: \
		"$("$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-zero" 2>/dev/null; echo $?:)"
done
for v in 0.0.0 10.20.30 1.0.105; do
	printf '%s\n' "$v" >"$WORK/trivy-version-good"
	eq "scripts/trivy-version.sh takes $v" "$v" "$("$ROOT/scripts/trivy-version.sh" "$WORK/trivy-version-good" 2>&1)"
done

section "only the checkout's own pin and settings"
# A setting naming another pin, config or input must not change the answer:
# the inventory reads the files at their paths in the checkout.
printf '0.1.0\n' >"$WORK/trivy-version-other"
run TRIVY_VERSION_FILE="$WORK/trivy-version-other" FAKE_TRIVY_VERSION=0.1.0
fails "TRIVY_VERSION_FILE does not replace .trivy-version"
run ALIASES="$WORK/aliases-noalias.txt" VENDORED_SDK="$WORK/sdk-nover"
eq "ALIASES and VENDORED_SDK do not replace the build's alias record and its SDK" \
	"v1.2.3-alpha${T}AGPL-3.0-only OR LicenseRef-go-xkms-Commercial${T}standard,fips${T}-${T}off-list" "$(line vendored @go-xkms/sdk)"
run CSS_SOURCES="$WORK" FRONTEND_NOTICES="$WORK/notices-unlocked.md" PACKAGE_LOCK="$WORK/no-such-lock.json" \
	LICENCE_ALLOWLIST="$WORK/no-such-allowlist" LICENCE_ARCHES=amd64 FAKE_GO_LIST_AMD64="$WORK/golist-amd64"
eq "settings naming other inputs are ignored" 0 "$RC"
eq "LICENCE_ARCHES does not narrow the architectures" "v5.0.0${T}MIT${T}standard/amd64,fips/amd64,cli/amd64,cli-fips/amd64${T}-${T}allowed" "$(line go example.com/amd64only)"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
exit $?
