#!/usr/bin/env bash
#
# Tests scripts/release-publish.sh (#543) without a release, a token or a
# network: a stand-in for gh keeps the release in a directory.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT=$ROOT/scripts/release-publish.sh
WORK=$(mktemp -d)
trap 'rm -rf -- "${WORK:?}"' EXIT

VERSION=1.2.3
VARIANTS=(
	"xkey-$VERSION-linux-amd64" "xkey-$VERSION-linux-amd64-fips"
	"xkey-cli-$VERSION-linux-amd64" "xkey-cli-$VERSION-linux-amd64-fips"
	"xkey-$VERSION-linux-arm64" "xkey-$VERSION-linux-arm64-fips"
	"xkey-cli-$VERSION-linux-arm64" "xkey-cli-$VERSION-linux-arm64-fips"
)
DESKTOP=xkey-$VERSION-linux-arm64
CLI=xkey-cli-$VERSION-linux-arm64

passed=0 failed=0
ok() { passed=$((passed + 1)); }
bad() {
	failed=$((failed + 1))
	echo "FAIL: $*" >&2
}
equal() { # WHAT GOT WANT
	if [ "$2" = "$3" ]; then ok; else bad "$1: got [$2], want [$3]"; fi
}
contains() { # WHAT TEXT PART
	case $2 in *"$3"*) ok ;; *) bad "$1: [$2] does not contain [$3]" ;; esac
}
lacks() { # WHAT TEXT PART
	case $2 in *"$3"*) bad "$1: [$2] contains [$3]" ;; *) ok ;; esac
}

# The stand-in keeps one release in $GH_RELEASE: id, notes, log (the calls
# that write) and for each file files/NAME, and state/NAME with its state and
# id. An upload of the file named in stop-at ends partly done.
mkdir "$WORK/bin"
cat >"${WORK:?}/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
R=${GH_RELEASE:?}
die() { echo "gh: $*" >&2; exit 1; }
repo=repos/owner/name
add() { # FILE STATE
	local id name=${1##*/}
	id=$(($(cat "$R/next") + 1))
	echo "$id" >"${R:?}/next"
	printf '%s %s\n' "$2" "$id" >"${R:?}/state/${name:?}"
	if [ "$2" = uploaded ]; then
		cat "$1" >"${R:?}/files/${name:?}"
	else
		head -c 3 "$1" >"${R:?}/files/${name:?}"
	fi
}
case "$1 ${2:-}" in
"api "*)
	shift
	jq=. method=GET path=
	while [ $# -gt 0 ]; do
		case $1 in
		--jq) jq=$2; shift ;;
		-X) method=$2; shift ;;
		-H) shift ;;
		--paginate) ;;
		*) path=$1 ;;
		esac
		shift
	done
	[ ! -e "$R/down" ] || die "Bad Gateway (HTTP 502)"
	case $method:$path in
	"GET:$repo/releases/tags/v1.2.3")
		[ -e "$R/id" ] || die "Not Found (HTTP 404)"
		jq -n --argjson id "$(cat "$R/id")" '{id: $id}' | jq -r "$jq"
		;;
	"GET:$repo/releases/$(cat "$R/id" 2>/dev/null)/assets")
		for file in "$R"/state/*; do
			[ -e "$file" ] || continue
			read -r state id <"$file"
			jq -n --arg name "${file##*/}" --arg state "$state" --argjson id "$id" '{name: $name, state: $state, id: $id}'
		done | jq -s . | jq -r "$jq"
		;;
	*":$repo/releases/assets/"*)
		for file in "$R"/state/*; do
			read -r state id <"$file"
			[ "$id" = "${path##*/}" ] || continue
			name=${file##*/}
			if [ "$method" = DELETE ]; then
				echo "delete $name" >>"${R:?}/log"
				rm -f -- "${R:?}/state/${name:?}" "${R:?}/files/${name:?}"
			else
				[ "$state" = uploaded ] || die "Not Found (HTTP 404)"
				cat "$R/files/$name"
			fi
			exit 0
		done
		die "Not Found (HTTP 404)"
		;;
	*) die "unknown call $method $path" ;;
	esac
	;;
"release create" | "release edit" | "release upload")
	verb=$2 tag=$3 clobber=0 notes= files=()
	shift 3
	[ "$tag" = v1.2.3 ] || die "unknown tag $tag"
	while [ $# -gt 0 ]; do
		case $1 in
		--repo) [ "$2" = owner/name ] || die "unknown repository $2"; shift ;;
		--notes-file) notes=$2; shift ;;
		--title) shift ;;
		--clobber) clobber=1 ;;
		--*) ;;
		*) files+=("$1") ;;
		esac
		shift
	done
	case $verb in
	create)
		[ ! -e "$R/id" ] || die "a release with the same tag name already exists"
		echo 7 >"${R:?}/id"
		;;
	*) [ -e "$R/id" ] || die "release not found" ;;
	esac
	if [ -n "$notes" ]; then cat "$notes" >"${R:?}/notes"; fi
	[ "$verb" = upload ] || { echo "$verb" >>"${R:?}/log"; exit 0; }
	for file in "${files[@]}"; do
		name=${file##*/}
		if [ -e "$R/state/$name" ] && [ "$clobber" = 0 ]; then die "asset under the same name already exists: $name"; fi
		if [ -e "$R/stop-at" ] && [ "$(cat "$R/stop-at")" = "$name" ]; then
			add "$file" starter
			die "the upload of $name stopped"
		fi
		echo "upload $name" >>"${R:?}/log"
		add "$file" uploaded
	done
	;;
*) die "unknown call $*" ;;
esac
EOF
chmod +x "${WORK:?}/bin/gh"
export PATH="$WORK/bin:$PATH" RELEASE_TAG=v$VERSION GITHUB_REPOSITORY=owner/name

# fresh starts a case: no release, and every variant handed over and tested.
CASE=
fresh() {
	local name
	CASE=$(mktemp -d "$WORK/case.XXXXXX")
	export GH_RELEASE=$CASE/release
	mkdir "$CASE/handed" "$CASE/tested" "$GH_RELEASE" "$GH_RELEASE/files" "$GH_RELEASE/state"
	echo 100 >"${GH_RELEASE:?}/next"
	: >"${GH_RELEASE:?}/log"
	for name in "${VARIANTS[@]}"; do hand_over "$name" "binary of $name"; done
}
# hand_over ASSET CONTENT: the build, and for a CLI the look-up test, passed.
hand_over() {
	printf '%s\n' "$2" >"${CASE:?}/handed/${1:?}"
	(cd "$CASE/handed" && sha256sum "$1") >"${CASE:?}/handed/${1:?}.sha256"
	echo "{}" >"${CASE:?}/handed/${1:?}.cdx.json"
	case $1 in xkey-cli-*) cp -- "${CASE:?}/handed/${1:?}.sha256" "${CASE:?}/tested/${1:?}.sha256" ;; esac
}
# no_build ASSET: its build failed. no_test ASSET: its look-up test failed.
no_build() { rm -f -- "${CASE:?}/handed/${1:?}" "${CASE:?}/handed/${1:?}.sha256" "${CASE:?}/handed/${1:?}.cdx.json" "${CASE:?}/tested/${1:?}.sha256"; }
no_test() { rm -f -- "${CASE:?}/tested/${1:?}.sha256"; }
# released NAME [STATE [CONTENT]]: the release has the file, by default whole
# and as it was handed over.
released() {
	echo 7 >"${GH_RELEASE:?}/id"
	local id
	id=$(($(cat "$GH_RELEASE/next") + 1))
	echo "$id" >"${GH_RELEASE:?}/next"
	printf '%s %s\n' "${2:-uploaded}" "$id" >"${GH_RELEASE:?}/state/${1:?}"
	if [ $# -ge 3 ]; then
		printf '%s\n' "$3" >"${GH_RELEASE:?}/files/${1:?}"
	else
		cp -- "${CASE:?}/handed/${1:?}" "${GH_RELEASE:?}/files/${1:?}"
	fi
}
whole() {
	local name
	for name; do
		released "$name"
		released "$name.sha256"
		released "$name.cdx.json"
	done
}

# plan reads the release and prints the plan; its errors go to CASE/errors.
plan() {
	rm -rf -- "${CASE:?}/before"
	"$SCRIPT" release "$CASE/before" 2>"${CASE:?}/errors" &&
		"$SCRIPT" plan "$VERSION" "$CASE/handed" "$CASE/tested" "$CASE/before" 2>>"${CASE:?}/errors"
}
# all ACTION [ASSET ACTION[,ACTION]]...: a plan with ACTION for every variant
# but the named ones.
all() {
	local name action part rest=$1
	shift
	for name in "${VARIANTS[@]}"; do
		action=$rest
		for ((part = 1; part < $#; part += 2)); do
			if [ "${!part}" = "$name" ]; then
				local next=$((part + 1))
				action=${!next}
			fi
		done
		printf '%s\n' "${action//,/ "$name"$'\n'} $name"
	done
}

# --- what a run publishes when a variant fails ---

fresh
equal "everything passed" "$(plan)" "$(all upload)"

fresh
no_build "$DESKTOP"
equal "a desktop leg failed" "$(plan)" "$(all upload "$DESKTOP" missing)"

fresh
no_test "$CLI"
equal "a look-up leg failed" "$(plan)" "$(all upload "$CLI" missing)"

fresh
printf '%064d  %s\n' 0 "$CLI" >"${CASE:?}/tested/${CLI:?}.sha256"
equal "a look-up result for another SHA-256" "$(plan)" "$(all upload "$CLI" missing)"

fresh
echo "another binary" >"${CASE:?}/handed/${DESKTOP:?}"
equal "a binary that is not the one of its .sha256" "$(plan)" "$(all upload "$DESKTOP" missing)"
contains "a binary that is not the one of its .sha256" "$(cat "$CASE/errors")" "$DESKTOP was not handed over whole"

fresh
rm -f -- "${CASE:?}/handed/${DESKTOP:?}.cdx.json"
equal "a binary without an SBOM" "$(plan)" "$(all upload "$DESKTOP" missing)"

fresh
for name in "${VARIANTS[@]}"; do no_build "$name"; done
if out=$(plan); then bad "nothing was handed over: the plan does not fail"; else ok; fi
equal "nothing was handed over" "$out" ""
contains "nothing was handed over" "$(cat "$CASE/errors")" "nothing to publish"

# --- what a later attempt does ---

fresh
whole "${VARIANTS[@]}"
equal "the release is whole" "$(plan)" "$(all keep)"

fresh
for name in "${VARIANTS[@]}"; do [ "$name" = "$DESKTOP" ] || whole "$name"; done
equal "a second attempt adds the missing variant" "$(plan)" "$(all keep "$DESKTOP" upload)"

fresh
whole "${VARIANTS[@]}"
hand_over "$DESKTOP" "a later build"
equal "a whole variant is not replaced by another build" "$(plan)" "$(all keep)"

fresh
whole "${VARIANTS[@]}"
for name in "${VARIANTS[@]}"; do no_build "$name"; done
equal "a whole release, and nothing was handed over" "$(plan)" "$(all keep)"

fresh
released "$DESKTOP"
equal "the upload stopped after the binary" "$(plan)" "$(all upload "$DESKTOP" checksum,sbom)"

fresh
released "$CLI"
no_test "$CLI"
equal "the upload stopped after the binary, which the look-up test does not pass" "$(plan)" "$(all upload "$CLI" remove)"

fresh
released "$DESKTOP" uploaded "another build"
equal "the binary alone, of another build" "$(plan)" "$(all upload "$DESKTOP" replace)"

fresh
released "$DESKTOP.sha256"
equal "a .sha256 alone" "$(plan)" "$(all upload "$DESKTOP" replace)"

fresh
released "$DESKTOP" starter "bin"
released "$DESKTOP.sha256"
equal "a partly uploaded binary" "$(plan)" "$(all upload "$DESKTOP" replace)"

fresh
whole "$DESKTOP"
released "$DESKTOP" uploaded "another build"
equal "a pair that does not match" "$(plan)" "$(all upload "$DESKTOP" replace)"
no_build "$DESKTOP"
equal "a pair that does not match, and no binary" "$(plan)" "$(all upload "$DESKTOP" remove)"

fresh
released "$DESKTOP"
released "$DESKTOP.sha256" starter "00"
released "$DESKTOP.cdx.json"
equal "a partly uploaded .sha256" "$(plan)" "$(all upload "$DESKTOP" checksum)"

fresh
released "$DESKTOP"
released "$DESKTOP.sha256"
equal "only the SBOM is missing" "$(plan)" "$(all upload "$DESKTOP" sbom)"
hand_over "$DESKTOP" "a later build"
equal "only the SBOM is missing, and the build is another" "$(plan)" "$(all upload "$DESKTOP" keep)"
contains "only the SBOM is missing, and the build is another" "$(cat "$CASE/errors")" "no SBOM for $DESKTOP"

fresh
: >"${GH_RELEASE:?}/down"
if out=$(plan); then bad "GitHub does not answer: no failure"; else ok; fi
contains "GitHub does not answer" "$(cat "$CASE/errors")" "cannot read the release"

# --- remove ---

fresh
whole "$DESKTOP" "$CLI"
plan >/dev/null
"$SCRIPT" remove "$CASE/before" "$DESKTOP" "$DESKTOP.sha256" "$DESKTOP.cdx.json" "$DESKTOP.none"
equal "remove takes out the named files" "$(cat "$GH_RELEASE/log")" "delete $DESKTOP
delete $DESKTOP.sha256
delete $DESKTOP.cdx.json"
equal "remove leaves the others" "$(cd "$GH_RELEASE/files" && echo ./*)" "./$CLI ./$CLI.cdx.json ./$CLI.sha256"

# --- notes and check ---

notes() {
	"$SCRIPT" notes "$1" "$VERSION" "$CASE/plan"
}
limit=$(sed -n 's/^GLIBC_LIMIT=//p' "$ROOT/scripts/release-build.sh")
fresh
all upload >"${CASE:?}/plan"
out=$(notes planned)
for name in "${VARIANTS[@]}"; do contains "the notes of a whole release" "$out" "- \`$name\`: "; done
contains "the notes of a whole release" "$out" "glibc $limit or newer"
lacks "the notes of a whole release" "$out" "Not in this release"

all upload "$DESKTOP" missing "$CLI" remove >"${CASE:?}/plan"
out=$(notes planned)
there=${out%%"**Not in this release**"*} missing=${out#*"**Not in this release**"}
for name in "${VARIANTS[@]}"; do
	case $name in
	"$DESKTOP" | "$CLI")
		lacks "the list of the binaries" "$there" "- \`$name\`: "
		contains "the list of what is missing" "$missing" "- \`$name\`: "
		;;
	*)
		contains "the list of the binaries" "$there" "- \`$name\`: "
		lacks "the list of what is missing" "$missing" "- \`$name\`: "
		;;
	esac
done

# After the upload, only what the release has counts.
all keep "$DESKTOP" upload "$CLI" checksum,sbom >"${CASE:?}/plan"
out=$(notes published)
contains "the notes after an upload that failed" "${out#*"**Not in this release**"}" "- \`$DESKTOP\`: "
contains "the notes after an upload that failed" "${out#*"**Not in this release**"}" "- \`$CLI\`: "
if out=$("$SCRIPT" check "$CASE/plan" 2>&1); then bad "check passes a release that is not whole"; else ok; fi
contains "check" "$out" "$DESKTOP (upload)"
contains "check" "$out" "$CLI (checksum)"
lacks "check" "$out" "(keep)"
all keep >"${CASE:?}/plan"
if "$SCRIPT" check "$CASE/plan"; then ok; else bad "check refuses a whole release"; fi

echo "release-publish: $passed passed, $failed failed"
[ "$failed" = 0 ]
