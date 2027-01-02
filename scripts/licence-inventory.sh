#!/usr/bin/env bash
#
# Licence inventory of what the xkey release ships (#54; SPEC row `sbom`,
# handbook software/conventions/sbom-and-licences.md).
#
# Lists every module of the resolved Go module graph and every package of
# frontend/package-lock.json, with its licence, and marks each against
# docs/licence-allowlist. One tab-separated line per dependency, sorted:
#
#   ecosystem  name  version  licence  variants  npm-dev  status
#
# - Go modules come from `go list -m all`, the whole resolved graph, so
#   modules only tests or other build settings use are listed too. Where one
#   ships comes from `go list -deps ./cmd/xkey` with CGO_ENABLED=1 for each
#   release variant (.github/workflows/release.yml) on each architecture,
#   where XKEY_RELEASE_TAGS holds every key backend and ble, since every
#   release variant ships the BLE phone transport:
#     standard  XKEY_RELEASE_TAGS,DESKTOP_TAGS
#     fips      XKEY_RELEASE_TAGS,DESKTOP_TAGS,fips   GOFIPS140=latest
#     cli       nogui,XKEY_RELEASE_TAGS
#     cli-fips  nogui,XKEY_RELEASE_TAGS,fips   GOFIPS140=latest
#   `variants` names the variants that link the module; `name/arch` when
#   only some architectures do; `not-shipped` when no variant links it. A replaced module is shown `path => new`,
#   with the replacement's version and licence.
# - Their licences come from Trivy's license scanner over go.mod, which reads
#   each module's licence file in the module cache; `go mod download` fetches
#   every listed module's source first, and a failed download fails.
# - The go-xkms SDK source the GUI vendors (the directory the production
#   build resolved the @go-xkms/sdk aliases to, as vite.config.ts records
#   them) has a `vendored`
#   row: the release its README names, the licence its file headers state,
#   and the GUI variants. No lockfile names it.
# - Frontend packages come from package-lock.json's `license` fields.
#   `variants` is `standard,fips`, the variants that embed the GUI, for a
#   package the production bundle holds (a `## name - version (licence)`
#   heading of frontend/dist/THIRD-PARTY-NOTICES.md, the notices `make
#   frontend-build` writes), or a package installation the production
#   build read a stylesheet from (the record vite.config.ts writes), which
#   PostCSS inlines and the notices may omit, otherwise `not-shipped`. `npm-dev` is npm's `dev` mark, kept apart: a
#   dev package can still be bundled (svelte is). One name and version is
#   one row, `dev` only when every installation of it is. Go modules read `-` there.
#
# status: `allowed` when every licence named is on the list, `off-list` when
# one is not, `unknown` when none was detected. This is a report, not a gate:
# off-list and unknown lines do not fail it. A failing tool, an unreadable
# input or an empty module list does.
#
# Environment: XKEY_RELEASE_TAGS (required; the Makefile passes
# XKEY_INVENTORY_TAGS, XKEY_BACKEND_TAGS and ble), GO, TRIVY (default: GOPATH/bin/trivy, where
# `make install-trivy` puts it, else the first on PATH; it must report the
# version in .trivy-version). Every input file, the pin among them, is read
# at its path in this checkout and no setting names another, so one commit
# gives one answer.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GO=${GO:-go}
ALLOWLIST=$ROOT/docs/licence-allowlist
PACKAGE_LOCK=$ROOT/frontend/package-lock.json
FRONTEND_NOTICES=$ROOT/frontend/dist/THIRD-PARTY-NOTICES.md
TRIVY_VERSION_FILE=$ROOT/.trivy-version
STYLESHEETS=$ROOT/frontend/node_modules/.cache/xkey-licence/stylesheets.txt
ALIASES=$ROOT/frontend/node_modules/.cache/xkey-licence/aliases.txt
APP_CSS=$ROOT/frontend/src/app.css
ARCHES="amd64 arm64"
VARIANTS="standard fips cli cli-fips"
# DESKTOP_TAGS of scripts/release-build.sh; release-sbom.test.sh compares them.
DESKTOP_TAGS=production,webkit2_41,usb,codec_json

die() {
	echo "licence-inventory: $*" >&2
	exit 1
}

[ -n "${XKEY_RELEASE_TAGS:-}" ] || die "XKEY_RELEASE_TAGS is not set (make licence-inventory sets it)"
command -v jq >/dev/null 2>&1 || die "jq is required"
# Trivy: TRIVY, else the one `make install-trivy` puts in GOPATH/bin, else
# the first on PATH. Whichever it is must be the version in .trivy-version.
if [ -z "${TRIVY:-}" ]; then
	gopath=$("$GO" env GOPATH) || die "go env GOPATH failed"
	TRIVY="${gopath%%:*}/bin/trivy"
	[ -x "$TRIVY" ] || TRIVY=$(command -v trivy 2>/dev/null || true)
fi
if [ -z "$TRIVY" ] || { [ ! -x "$TRIVY" ] && ! command -v "$TRIVY" >/dev/null 2>&1; }; then
	die "trivy is required (make install-trivy)"
fi
# scripts/trivy-version.sh reads the pin, as scripts/install-trivy.sh does:
# the whole file must hold exactly one whitespace-delimited token (a split
# `0.74 .0`, a second line or a NUL byte is refused, not joined or cut
# short), and that token a bare semver.
pin=$("$ROOT/scripts/trivy-version.sh" "$TRIVY_VERSION_FILE") || die "$TRIVY_VERSION_FILE holds no valid trivy pin"
have=$("$TRIVY" --version 2>/dev/null) || die "$TRIVY --version failed"
have=${have#*Version: }
have=${have%%[[:space:]]*}
[ "$have" = "$pin" ] || die "$TRIVY is trivy $have, $TRIVY_VERSION_FILE pins $pin (make install-trivy)"
[ -r "$ALLOWLIST" ] || die "cannot read the allowlist $ALLOWLIST"
[ -r "$PACKAGE_LOCK" ] || die "cannot read $PACKAGE_LOCK"
[ -r "$FRONTEND_NOTICES" ] || die "cannot read $FRONTEND_NOTICES (make frontend-build writes it)"

# US separates the fields of the working files: a tab is IFS whitespace, so
# read would merge an empty field into its neighbour.
US=$'\x1f'
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# The allowlist: one SPDX identifier per line, `#` comments.
declare -A ALLOWED=()
while IFS= read -r line || [ -n "$line" ]; do
	line=${line%%#*}
	line=${line//[[:space:]]/}
	[ -n "$line" ] && ALLOWED[$line]=1
done <"$ALLOWLIST"
[ "${#ALLOWED[@]}" -gt 0 ] || die "the allowlist $ALLOWLIST names no licence"

# status LICENCES prints allowed, off-list or unknown. LICENCES is a comma
# list or an SPDX expression; every identifier in it must be allowed (an
# OR is read as an AND, and a WITH exception must itself be on the list).
status() {
	local words word n=0
	set -f
	words=${1//[(),]/ }
	for word in $words; do
		case "$word" in OR | AND | or | and | WITH | with) continue ;; esac
		n=$((n + 1))
		[ -n "${ALLOWED[$word]:-}" ] || {
			echo off-list
			return
		}
	done
	if [ "$n" -eq 0 ]; then echo unknown; else echo allowed; fi
}

# 1. The whole resolved module graph (test-only modules and those only other
# build settings use included), then the modules each variant links, on each
# architecture, which say only where a module ships.
(cd "$ROOT" && "$GO" list -m -f '{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{with .Replace}}{{"\t"}}{{.Path}}{{"\t"}}{{.Version}}{{end}}{{end}}' all) \
	>"$WORK/list" || die "go list -m all failed"
n=0
while IFS=$'\t' read -r path ver rpath rver; do
	[ -n "$path" ] || continue
	n=$((n + 1))
	printf '%s\x1f%s\x1f%s\x1f%s\n' "$path" "$ver" "${rpath:-}" "${rver:-}"
done <"$WORK/list" >"$WORK/graph"
[ "$n" -gt 0 ] || die "go list -m all named no module"

# go list -m all resolves versions from go.mod files alone, and Trivy reads
# each licence from the module's source in the cache, so fetch the source of
# every listed module (a replaced one as its replacement; a local
# replacement is already on disk) and fail when a download does: otherwise a
# test-only module's licence would depend on what this machine's cache holds.
fetch=()
while IFS=$US read -r path ver rpath rver; do
	if [ -n "$rpath" ]; then
		[ -z "$rver" ] || fetch+=("$rpath@$rver")
	else
		fetch+=("$path@$ver")
	fi
done <"$WORK/graph"
if [ "${#fetch[@]}" -gt 0 ]; then
	(cd "$ROOT" && "$GO" mod download "${fetch[@]}") >&2 || die "go mod download failed"
fi

tags=${XKEY_RELEASE_TAGS//[[:space:]]/,}
fmt='{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Version}}{{with .Replace}}{{"\t"}}{{.Path}}{{"\t"}}{{.Version}}{{end}}{{end}}{{end}}'
: >"$WORK/mods"
for arch in $ARCHES; do
	for variant in $VARIANTS; do
		case "$variant" in
		standard) vtags=$tags,$DESKTOP_TAGS ;;
		fips) vtags=$tags,$DESKTOP_TAGS,fips ;;
		cli) vtags=nogui,$tags ;;
		cli-fips) vtags=nogui,$tags,fips ;;
		esac
		fips140=
		case "$variant" in *fips) fips140=latest ;; esac
		(cd "$ROOT" && env CGO_ENABLED=1 GOOS=linux GOARCH="$arch" ${fips140:+GOFIPS140=$fips140} \
			"$GO" list -deps -tags "$vtags" -f "$fmt" ./cmd/xkey) >"$WORK/list" ||
			die "go list failed for $variant/$arch"
		n=0
		while IFS=$'\t' read -r path ver rpath rver; do
			[ -n "$path" ] || continue
			n=$((n + 1))
			printf '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\n' "$path" "$ver" "${rpath:-}" "${rver:-}" "$variant" "$arch"
		done <"$WORK/list" >>"$WORK/mods"
		[ "$n" -gt 0 ] || die "go list named no module for $variant/$arch"
	done
done

# 2. Their licences, from Trivy over go.mod and the module cache. Trivy finds
# the cache at $GOPATH/pkg/mod, so GOPATH points at a directory whose pkg/mod
# is the cache Go uses (GOMODCACHE may be elsewhere).
modcache=$("$GO" env GOMODCACHE) || die "go env GOMODCACHE failed"
[ -n "$modcache" ] || die "go env GOMODCACHE is empty"
mkdir -p "$WORK/gopath/pkg" "$WORK/scan"
ln -s "$modcache" "$WORK/gopath/pkg/mod"
cp "$ROOT/go.mod" "$WORK/scan/go.mod"
[ ! -f "$ROOT/go.sum" ] || cp "$ROOT/go.sum" "$WORK/scan/go.sum"
GOPATH="$WORK/gopath" "$TRIVY" fs --quiet --scanners license --format json "$WORK/scan" >"$WORK/trivy.json" ||
	die "trivy failed"
# A go.mod result with no package means Trivy extracted nothing (no go.sum,
# an unread module cache): every module would read unknown, so it fails.
jq -e 'any(.Results[]?; .Class == "lang-pkgs" and .Target == "go.mod" and ((.Packages // []) | length > 0))' \
	"$WORK/trivy.json" >/dev/null || die "trivy extracted no Go package from go.mod"
jq -r '.Results[] | select(.Class == "lang-pkgs" and .Target == "go.mod") | .Packages[]
	| [.Name, ((.Licenses // []) | join(","))] | join("\u001f")' "$WORK/trivy.json" >"$WORK/licences" ||
	die "cannot read trivy's output"
declare -A LICENCE=()
while IFS=$US read -r name lic; do
	[ -n "$name" ] && LICENCE[$name]=$lic
done <"$WORK/licences"

# 3. One line per module of the graph (and of any variant's list): the
# variants that link it, collapsed to the variant name when every
# architecture does, or not-shipped when none does.
declare -A SEEN=() MOD_LIC=() MOD_PATH=()
# addmod PATH VERSION REPLACEMENT-PATH REPLACEMENT-VERSION sets key.
addmod() {
	if [ -n "$3" ]; then
		key="$1 => $3"$'\t'"${4:-(local)}"
		MOD_LIC[$key]=${LICENCE[$3]:-}
	else
		key="$1"$'\t'"$2"
		MOD_LIC[$key]=${LICENCE[$1]:-}
	fi
	MOD_PATH[$key]=$1
}
while IFS=$US read -r path ver rpath rver; do
	addmod "$path" "$ver" "$rpath" "$rver"
done <"$WORK/graph"
while IFS=$US read -r path ver rpath rver variant arch; do
	addmod "$path" "$ver" "$rpath" "$rver"
	SEEN["$path"$'\t'"$variant/$arch"]=1
done <"$WORK/mods"

# The packages the production bundle holds: the `## name - version
# (licence)` headings of the notices vite's build.license writes.
declare -A BUNDLED=()
heading='^## (.+) - ([^ ]+) [(].*[)]$'
while IFS= read -r line || [ -n "$line" ]; do
	if [[ $line =~ $heading ]]; then
		BUNDLED["${BASH_REMATCH[1]}"$'\t'"${BASH_REMATCH[2]}"]=1
	fi
done <"$FRONTEND_NOTICES"
[ "${#BUNDLED[@]}" -gt 0 ] || die "$FRONTEND_NOTICES names no bundled package"

# The packages the production stylesheet holds: every stylesheet the
# production build read (app.css's `@import "tailwindcss"` and what that
# imports in turn), as vite.config.ts records them in STYLESHEETS, one path
# relative to frontend/ per line. The notices may omit such a package, as
# they omit tailwindcss. A stylesheet under node_modules ships the package
# installed there: its lockfile key, the path up to the package's name.
[ -r "$STYLESHEETS" ] || die "cannot read $STYLESHEETS (make frontend-build writes it)"
declare -A CSS_KEY=()
n=0 app_css=
while IFS= read -r line || [ -n "$line" ]; do
	[ -n "$line" ] || continue
	n=$((n + 1))
	[ "$line" != src/app.css ] || app_css=1
	case "$line" in node_modules/* | */node_modules/*) ;; *) continue ;; esac
	rest=${line##*node_modules/}
	case "$rest" in
	@*/*/*) name=${rest#*/} && name="${rest%%/*}/${name%%/*}" ;;
	@*) die "$STYLESHEETS: $line names no file in a package" ;;
	*/*) name=${rest%%/*} ;;
	*) die "$STYLESHEETS: $line names no file in a package" ;;
	esac
	CSS_KEY["${line%"$rest"}$name"]=1
done <"$STYLESHEETS"
[ "$n" -gt 0 ] || die "$STYLESHEETS names no stylesheet"
# The record must hold what the app's stylesheet ships: src/app.css, which
# main.ts imports, and a stylesheet of each package it @imports by name
# (Tailwind's), installed in frontend/node_modules. A build that records
# less (a hook that stopped seeing them) would mark Tailwind not shipped.
[ -r "$APP_CSS" ] || die "cannot read $APP_CSS"
[ -n "$app_css" ] || die "$STYLESHEETS does not hold src/app.css: the build recorded no stylesheet it ships"
# The imports are read from the stylesheet's tokens, not its lines: the
# string or url() after an @import outside every block, wherever the lines
# break, while a comment or another string that holds `@import` is one token.
# shellcheck disable=SC2016 # a jq program, not shell expansions
import_jq='
	reduce (match(
		"/\\*[^*]*\\*+(?:[^/*][^*]*\\*+)*/" + "|/\\*[\\s\\S]*"
		+ "|\"(?:[^\"\\\\\\n]|\\\\[\\s\\S])*\"?" + "|\u0027(?:[^\u0027\\\\\\n]|\\\\[\\s\\S])*\u0027?"
		+ "|url\\(\\s*(?![\"\u0027\\s])(?:[^)\\\\]|\\\\[\\s\\S])*\\)"
		+ "|@[-\\w]+|[{};]"; "gi") | .string) as $t
	({depth: 0, import: false, names: []};
		if $t | startswith("/*") then .
		elif $t == "{" then .depth += 1 | .import = false
		elif $t == "}" then .depth = ([.depth - 1, 0] | max) | .import = false
		elif $t == ";" then .import = false
		elif $t | startswith("@") then .import = (.depth == 0 and ($t | ascii_downcase) == "@import")
		elif .import then .import = false
			| .names += [$t | if test("^url"; "i") then sub("^url\\(\\s*"; ""; "i") | sub("\\s*\\)$"; "")
				else gsub("^[\"\u0027]|[\"\u0027]$"; "") end]
		else . end)
	| .names[]'
jq -Rrs "$import_jq" "$APP_CSS" >"$WORK/imports" || die "cannot read the imports of $APP_CSS"
# The aliases the production build resolved, which it records in ALIASES,
# one `name<TAB>target` per line, a path target relative to frontend/.
[ -r "$ALIASES" ] || die "cannot read $ALIASES (make frontend-build writes it)"
declare -A ALIAS=()
while IFS=$'\t' read -r find target || [ -n "$find" ]; do
	[ -z "$find" ] || ALIAS[$find]=$target
done <"$ALIASES"
while IFS= read -r spec; do
	case "$spec" in '' | //* | *://* | data:*) continue ;; esac
	# The build puts an alias's target in place of the alias before it looks
	# for the file. An alias matches whole path parts, and the longest wins.
	alias=
	for find in "${!ALIAS[@]}"; do
		case "$spec" in "$find" | "$find"/*) [ "${#find}" -le "${#alias}" ] || alias=$find ;; esac
	done
	modules=node_modules/
	if [ -n "$alias" ]; then
		spec=${ALIAS[$alias]}${spec#"$alias"}
		case "$spec" in
		node_modules/* | */node_modules/*)
			# A file of the package installed there.
			modules=${spec%"${spec##*node_modules/}"}
			spec=${spec##*node_modules/}
			;;
		*)
			# A stylesheet of the app, named with or without its ending, else
			# a package.
			case "$spec" in /*) file=$spec ;; *) file=$ROOT/frontend/$spec ;; esac
			if [ -f "$file" ] || [ -f "$file.css" ] || [ -f "$file/index.css" ]; then continue; fi
			;;
		esac
	else
		case "$spec" in . | ./* | ../* | /*) continue ;; esac
		# Vite takes a name that is a file beside app.css as that file.
		[ ! -f "${APP_CSS%/*}/$spec" ] || continue
	fi
	case "$spec" in
	@*/*) name=${spec#*/} && name="${spec%%/*}/${name%%/*}" ;;
	*) name=${spec%%/*} ;;
	esac
	[ -n "${CSS_KEY["$modules$name"]:-}" ] ||
		die "$STYLESHEETS holds no stylesheet of $name, which src/app.css imports: the build did not record what it ships"
done <"$WORK/imports"

# headerlicence FILE prints the licence the leading // comment of FILE
# states: its SPDX-License-Identifier, else the licences it names (go-xkms's
# header names AGPL-3.0 and a commercial licence), joined by OR when it says
# dual-licensed.
headerlicence() {
	local line hdr='' ids=() sep=,
	while IFS= read -r line; do
		case "$line" in //*) hdr+="${line#//}"$'\n' ;; *) break ;; esac
	done <"$1"
	if [[ $hdr =~ SPDX-License-Identifier:[[:space:]]*([^$'\n']*[^[:space:]]) ]]; then
		printf '%s\n' "${BASH_REMATCH[1]}"
		return
	fi
	case "$hdr" in *"GNU Affero General Public License v3.0"*) ids+=(AGPL-3.0-only) ;; esac
	case "$hdr" in *"Commercial License"*) ids+=(LicenseRef-go-xkms-Commercial) ;; esac
	case "$hdr" in *dual-licensed*) sep=" OR " ;; esac
	local IFS=$'\n'
	line="${ids[*]}"
	printf '%s\n' "${line//$'\n'/$sep}"
}

# The go-xkms SDK source the GUI vendors (the build resolves
# @go-xkms/sdk/ssh-console to it), which no lockfile names: the release its
# README names, and the licence its sources' headers state, which every
# source (tests aside) must share.
# The directory is the one the build bundles from: the production build
# records the aliases it resolved in ALIASES, one `name<TAB>target` per line,
# the target relative to frontend/. Every @go-xkms/sdk alias must point at
# a file or directory that exists, and all of them into one directory: no
# such alias, a missing target, or aliases into two directories fail, since
# the SDK row would go missing or be read from the wrong source.
VENDORED_SDK=
{
	while IFS=$'\t' read -r find target || [ -n "$find" ]; do
		case "$find" in @go-xkms/sdk | @go-xkms/sdk/*) ;; *) continue ;; esac
		[ -n "$target" ] || die "$ALIASES: the alias $find has no target"
		case "$target" in /*) ;; *) target="$ROOT/frontend/$target" ;; esac
		if [ -d "$target" ]; then
			dir=$target
		elif [ -e "$target" ]; then
			dir=${target%/*}
		else
			die "the build aliases $find to $target, which does not exist"
		fi
		[ -z "$VENDORED_SDK" ] || [ "$VENDORED_SDK" = "$dir" ] ||
			die "the build aliases @go-xkms/sdk into $VENDORED_SDK and $dir"
		VENDORED_SDK=$dir
	done <"$ALIASES"
	[ -n "$VENDORED_SDK" ] || die "$ALIASES has no @go-xkms/sdk alias to read the vendored SDK from"
}
[ -d "$VENDORED_SDK" ] || die "the vendored SDK directory $VENDORED_SDK does not exist"
[ -r "$VENDORED_SDK/README.md" ] || die "cannot read $VENDORED_SDK/README.md"
sdk_row=
{
	release='go-xkms (v[0-9]+[.][0-9]+[.][0-9]+([-+][0-9A-Za-z.-]*[0-9A-Za-z])?)'
	sdk_ver=
	while IFS= read -r line || [ -n "$line" ]; do
		if [[ $line =~ $release ]]; then
			sdk_ver=${BASH_REMATCH[1]}
			break
		fi
	done <"$VENDORED_SDK/README.md" || die "cannot read $VENDORED_SDK/README.md"
	[ -n "$sdk_ver" ] || die "$VENDORED_SDK/README.md names no go-xkms release"
	sdk_lic='' n=0
	for file in "$VENDORED_SDK"/*.ts; do
		case "$file" in *.test.ts) continue ;; esac
		[ -f "$file" ] || continue
		lic=$(headerlicence "$file")
		if [ "$n" -gt 0 ] && [ "$lic" != "$sdk_lic" ]; then
			die "$file states licence '${lic:--}', another vendored SDK file '${sdk_lic:--}'"
		fi
		sdk_lic=$lic n=$((n + 1))
	done
	[ "$n" -gt 0 ] || die "$VENDORED_SDK holds no source"
	sdk_row="vendored"$'\t'"@go-xkms/sdk"$'\t'"$sdk_ver"$'\t'"${sdk_lic:--}"$'\t'"standard,fips"$'\t'"-"$'\t'"$(status "$sdk_lic")"
}

{
	for key in "${!MOD_LIC[@]}"; do
		used=
		for variant in $VARIANTS; do
			all=1 some=
			for arch in $ARCHES; do
				if [ -n "${SEEN["${MOD_PATH[$key]}"$'\t'"$variant/$arch"]:-}" ]; then
					some="${some:+$some,}$variant/$arch"
				else
					all=
				fi
			done
			if [ -n "$all" ]; then
				used="${used:+$used,}$variant"
			elif [ -n "$some" ]; then
				used="${used:+$used,}$some"
			fi
		done
		lic=${MOD_LIC[$key]}
		printf 'go\t%s\t%s\t%s\t%s\t%s\n' "$key" "${lic:--}" "${used:-not-shipped}" - "$(status "$lic")"
	done

	# 4. The frontend's packages, from package-lock.json. An entry's key is
	# where it is installed; for an npm alias ("x": "npm:real@1") that is the
	# alias, and the entry's name is the package the notices name. The row
	# takes the name, and the stylesheet record is matched by the key.
	jq -r '.packages // {} | to_entries[]
		| select(.key | test("(^|/)node_modules/")) | select(.value.link != true)
		| [(.value.name // (.key | sub(".*node_modules/"; ""))), (.value.version // "-"),
		   (.value.license
			| if type == "array" then . else [.] end
			| map(if type == "object" then (.type // "") elif type == "string" then . else "" end)
			| join("\u001e")),
		   (if .value.dev == true then "dev" else "-" end), .key]
		| join("\u001f")' "$PACKAGE_LOCK" >"$WORK/npm" || die "cannot read $PACKAGE_LOCK"
	# One row per package name and version: two installations of one package
	# give one row, shipped when either installation ships, dev only when
	# both are, with every licence an installation states, once, in the
	# lockfile's order. RS separates the licences of a lockfile entry: each
	# is compared whole, so an SPDX expression stays one licence.
	RS=$'\x1e'
	declare -A NPM_USED=() NPM_DEV=() NPM_LIC=()
	while IFS=$US read -r name ver lic dev key; do
		id="$name$US$ver"
		[ "${NPM_DEV[$id]:-dev}" != dev ] || NPM_DEV[$id]=$dev
		while [ -n "$lic" ]; do
			one=${lic%%"$RS"*}
			case "$lic" in *"$RS"*) lic=${lic#*"$RS"} ;; *) lic= ;; esac
			case "$RS${NPM_LIC[$id]:-}$RS" in
			*"$RS$one$RS"*) ;;
			*) [ -z "$one" ] || NPM_LIC[$id]="${NPM_LIC[$id]:+${NPM_LIC[$id]}$RS}$one" ;;
			esac
		done
		if [ -n "${BUNDLED["$name"$'\t'"$ver"]:-}" ] || [ -n "${CSS_KEY[$key]:-}" ]; then
			NPM_USED[$id]=standard,fips
		else
			: "${NPM_USED[$id]:=not-shipped}"
		fi
	done <"$WORK/npm"
	for id in "${!NPM_USED[@]}"; do
		IFS=$US read -r name ver <<<"$id"
		lic=${NPM_LIC[$id]:-}
		lic=${lic//"$RS"/,}
		printf 'npm\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$ver" "${lic:--}" "${NPM_USED[$id]}" "${NPM_DEV[$id]}" "$(status "$lic")"
	done
	[ -z "$sdk_row" ] || printf '%s\n' "$sdk_row"
} | LC_ALL=C sort -u >"$WORK/out"

# Every package the notices name must have a row: a bundled name and version
# the lockfile does not hold would otherwise go missing.
declare -A NPM_ROW=()
while IFS=$'\t' read -r eco name ver _; do
	[ "$eco" != npm ] || NPM_ROW["$name"$'\t'"$ver"]=1
done <"$WORK/out"
missing=()
for key in "${!BUNDLED[@]}"; do
	[ -n "${NPM_ROW[$key]:-}" ] || missing+=("${key/$'\t'/ }")
done
if [ "${#missing[@]}" -gt 0 ]; then
	die "$FRONTEND_NOTICES names bundled packages $PACKAGE_LOCK does not hold: $(printf '%s\n' "${missing[@]}" | LC_ALL=C sort | paste -sd, -)"
fi
# And every package installation the build's stylesheets were read from.
declare -A NPM_KEY=()
while IFS=$US read -r _ _ _ _ key; do
	NPM_KEY[$key]=1
done <"$WORK/npm"
missing=()
for key in "${!CSS_KEY[@]}"; do
	[ -n "${NPM_KEY[$key]:-}" ] || missing+=("$key")
done
if [ "${#missing[@]}" -gt 0 ]; then
	die "$STYLESHEETS names stylesheets of packages $PACKAGE_LOCK does not hold: $(printf '%s\n' "${missing[@]}" | LC_ALL=C sort | paste -sd, -)"
fi

cat "$WORK/out"
allowed=0 offlist=0 unknown=0
while IFS=$'\t' read -r _ _ _ _ _ _ st; do
	case "$st" in
	allowed) allowed=$((allowed + 1)) ;;
	off-list) offlist=$((offlist + 1)) ;;
	*) unknown=$((unknown + 1)) ;;
	esac
done <"$WORK/out"
echo "licence-inventory: $allowed allowed, $offlist off-list, $unknown unknown (a report: off-list and unknown do not fail it)" >&2
