#!/usr/bin/env bash
#
# Decides which variants of a release are published (#543), from what the
# builds handed over, what the look-up test passed and what the release has.
# The last job of .github/workflows/release.yml runs it, and is the only one
# that writes to a release; scripts/release-publish.test.sh tests the script
# and that job's step on every pull request, without a release.
#
#   release-publish.sh release DIR
#       read the release RELEASE_TAG into DIR: DIR/id when there is one,
#       DIR/assets (name, state and id of each file, tab separated), and below
#       DIR/files the binaries and .sha256 files that are fully uploaded
#   release-publish.sh plan VERSION HANDED TESTED DIR
#       print what to do, one "ACTION ASSET" per line (below); fail when there
#       is no release and nothing to publish
#   release-publish.sh remove DIR FILE...
#       take the files out of the release, those of them that DIR lists
#   release-publish.sh notes planned|published VERSION PLAN
#       print the part of the release notes that lists the binaries: those the
#       release gets by PLAN, or those it has by a PLAN made afterwards
#   release-publish.sh check PLAN
#       fail, and name the variants, unless the release has all of them
#
# HANDED holds the files of each binary whose build passed: ASSET,
# ASSET.sha256 and ASSET.cdx.json. TESTED holds ASSET.sha256 for each
# command-line binary that passed the look-up test, with the SHA-256 it
# tested. A desktop binary is published when it was handed over, a
# command-line binary when the test passed for that SHA-256 as well.
#
# A variant is complete when the release has its binary and its .sha256 file,
# both fully uploaded, and the file holds the binary's SHA-256. ACTION is:
#   keep      it is complete, and is not replaced
#   sbom      it is complete but for the SBOM, which this run has
#   no-sbom   the same, but this run did not build that binary, so it has no
#             SBOM for it: nothing is changed, and check fails
#   checksum  the binary in the release is the one of this run: only its
#             .sha256 file is added or put right (and a line with sbom when
#             the SBOM is not there either)
#   upload    the release has nothing of it
#   replace   what the release has of it is taken out, then it is uploaded
#   remove    the same, but this run has no binary to upload
#   missing   the release has nothing of it, and this run has no binary
#
# Environment: for release and remove RELEASE_TAG, GITHUB_REPOSITORY and the
# token of gh.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

die() {
	echo "release-publish: $*" >&2
	exit 1
}

# assets VERSION prints every asset, as the build names them in release.yml,
# and after a tab what it is.
assets() {
	local arch
	for arch in amd64 arm64; do
		printf '%s\t%s\n' \
			"xkey-$1-linux-$arch" "desktop app and command line" \
			"xkey-$1-linux-$arch-fips" "desktop app and command line, FIPS 140-3 capable (GOFIPS140=latest, fips tag; set GODEBUG=fips140=only for strict mode)" \
			"xkey-cli-$1-linux-$arch" "command line only, for a server without a desktop" \
			"xkey-cli-$1-linux-$arch-fips" "command line only, FIPS 140-3 capable"
	done
}

# sum FILE prints the line that its .sha256 file has to hold.
sum() {
	local out
	out=$(sha256sum <"$1") || die "cannot hash $1"
	printf '%s  %s\n' "${out%% *}" "${1##*/}"
}

# holds FILE LINE: the file is there and holds just the line.
holds() { [ -f "$1" ] && [ "$(cat "$1")" = "$2" ]; }

read_release() {
	local dir=$1 id name state asset
	: "${RELEASE_TAG:?}" "${GITHUB_REPOSITORY:?}"
	[ ! -e "$dir" ] || die "$dir exists already"
	mkdir -p "$dir/files"
	: >"${dir:?}/assets"
	if ! id=$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$RELEASE_TAG" --jq .id 2>"${dir:?}/error"); then
		case $(cat "$dir/error") in
		*"HTTP 404"*) return 0 ;;
		*) die "cannot read the release $RELEASE_TAG: $(cat "$dir/error")" ;;
		esac
	fi
	gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$id/assets" --jq '.[] | [.name, .state, .id] | @tsv' \
		>"${dir:?}/assets" || die "cannot list the files of the release $RELEASE_TAG"
	while IFS=$'\t' read -r name state asset; do
		case $name:$state in
		*/* | *.cdx.json:*) continue ;;
		*:uploaded) ;;
		*) continue ;;
		esac
		gh api -H 'Accept: application/octet-stream' "repos/$GITHUB_REPOSITORY/releases/assets/$asset" \
			>"${dir:?}/files/${name:?}" || die "cannot download $name of the release $RELEASE_TAG"
	done <"$dir/assets"
	printf '%s\n' "$id" >"${dir:?}/id"
}

# listed DIR NAME [STATE]: the release has the file, and in that state.
listed() {
	local name state
	while IFS=$'\t' read -r name state _; do
		if [ "$name" = "$2" ] && [ "$state" = "${3:-$state}" ]; then return 0; fi
	done <"$1/assets"
	return 1
}

# decide ASSET HANDED TESTED DIR prints the lines of one variant.
decide() {
	local name=$1 handed=$2 tested=$3 dir=$4 ours='' theirs='' publish=0 remains=0 file
	if [ -f "$handed/$name" ]; then
		ours=$(sum "$handed/$name") || exit 1
		if ! holds "$handed/$name.sha256" "$ours" || [ ! -s "$handed/$name.cdx.json" ]; then
			echo "release-publish: $name was not handed over whole; it does not count" >&2
			ours=
		fi
	fi
	if [ -n "$ours" ]; then
		case $name in
		xkey-cli-*) if holds "$tested/$name.sha256" "$ours"; then publish=1; fi ;;
		*) publish=1 ;;
		esac
	fi
	if listed "$dir" "$name" uploaded; then theirs=$(sum "$dir/files/$name") || exit 1; fi
	for file in "$name" "$name.sha256" "$name.cdx.json"; do
		if listed "$dir" "$file"; then remains=1; fi
	done

	if [ -n "$theirs" ] && listed "$dir" "$name.sha256" uploaded && holds "$dir/files/$name.sha256" "$theirs"; then
		if listed "$dir" "$name.cdx.json" uploaded; then
			echo "keep $name"
		elif [ "$theirs" = "$ours" ]; then
			echo "sbom $name"
		else
			echo "no-sbom $name"
		fi
	elif [ "$publish" = 1 ] && [ "$theirs" = "$ours" ]; then
		echo "checksum $name"
		listed "$dir" "$name.cdx.json" uploaded || echo "sbom $name"
	elif [ "$publish" = 1 ]; then
		if [ "$remains" = 1 ]; then echo "replace $name"; else echo "upload $name"; fi
	elif [ "$remains" = 1 ]; then
		echo "remove $name"
	else
		echo "missing $name"
	fi
}

plan() {
	local version=$1 name lines all='' some=0
	[ -f "$4/assets" ] || die "$4 does not hold what the release has"
	while IFS=$'\t' read -r name _; do
		lines=$(decide "$name" "$2" "$3" "$4") || exit 1
		case $lines in "missing "*) ;; *) some=1 ;; esac
		all="$all$lines"$'\n'
	done <<<"$(assets "$version")"
	if [ "$some" = 0 ] && [ ! -e "$4/id" ]; then
		die "no variant was handed over and passed its tests: there is nothing to publish"
	fi
	printf '%s' "$all"
}

remove() {
	local dir=$1 file name asset
	: "${GITHUB_REPOSITORY:?}"
	shift
	for file; do
		while IFS=$'\t' read -r name _ asset; do
			[ "$name" = "$file" ] || continue
			gh api -X DELETE "repos/$GITHUB_REPOSITORY/releases/assets/$asset" </dev/null ||
				die "cannot take $file out of the release"
		done <"$dir/assets"
	done
}

# actions NAME PLAN prints the actions of one asset in one line.
actions() {
	local action name all=''
	while read -r action name; do
		if [ "$name" = "$1" ]; then all="$all $action"; fi
	done <"$2"
	[ -n "$all" ] || die "$2 does not name $1"
	printf '%s\n' "${all# }"
}

# has WHEN ACTIONS: the release has the variant after the plan was carried
# out (planned), or had it when the plan was made (published).
has() {
	case $1:$2 in
	planned:missing | planned:remove) return 1 ;;
	planned:* | published:keep | published:sbom | published:no-sbom) return 0 ;;
	*) return 1 ;;
	esac
}

notes() {
	local when=$1 version=$2 name what all limit there='' missing=''
	limit=$(sed -n 's/^GLIBC_LIMIT=//p' "$ROOT/scripts/release-build.sh")
	[ -n "$limit" ] || die "scripts/release-build.sh sets no GLIBC_LIMIT"
	while IFS=$'\t' read -r name what; do
		all=$(actions "$name" "$3") || exit 1
		if has "$when" "$all"; then
			there="$there- \`$name\`: $what"$'\n'
		else
			missing="$missing- \`$name\`: $what"$'\n'
		fi
	done <<<"$(assets "$version")"
	printf '%s\n' "$there"
	printf 'Every binary needs glibc %s or newer on the machine it runs on.\n' "$limit"
	if [ -n "$missing" ]; then
		printf '\n**Not in this release**, because their build or a test of it failed:\n\n%s' "$missing"
	fi
}

check() {
	local action name missing='' bare='' fault=''
	while read -r action name; do
		case $action in
		keep) ;;
		no-sbom) bare="$bare $name" ;;
		*) missing="$missing $name ($action)" ;;
		esac
	done <"$1"
	if [ -n "$missing" ]; then fault="the release does not have every variant whole:$missing"; fi
	if [ -n "$bare" ]; then
		fault="${fault:+$fault; }the release has no SBOM for these files:$bare; only a run that builds the same binary can add it"
	fi
	[ -z "$fault" ] || die "$fault"
}

usage() {
	echo "usage: release-publish.sh release DIR | plan VERSION HANDED TESTED DIR | remove DIR FILE... | notes planned|published VERSION PLAN | check PLAN" >&2
	exit 2
}

case ${1:-}:$# in
release:2) read_release "$2" ;;
plan:5) plan "$2" "$3" "$4" "$5" ;;
remove:[3-9]) remove "${@:2}" ;;
notes:4)
	case $2 in planned | published) ;; *) usage ;; esac
	notes "$2" "$3" "$4"
	;;
check:2) check "$2" ;;
*) usage ;;
esac
