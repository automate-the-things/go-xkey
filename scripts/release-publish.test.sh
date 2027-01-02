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
equal "only the SBOM is missing, and the build is another" "$(plan)" "$(all upload "$DESKTOP" no-sbom)"
no_build "$DESKTOP"
equal "only the SBOM is missing, and there is no build" "$(plan)" "$(all upload "$DESKTOP" no-sbom)"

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
lacks "check" "$out" "no SBOM for"
all keep "$DESKTOP" no-sbom "$CLI" no-sbom >"${CASE:?}/plan"
lacks "the notes of a release without two SBOMs" "$(notes published)" "Not in this release"
if out=$("$SCRIPT" check "$CASE/plan" 2>&1); then bad "check passes a release without two SBOMs"; else ok; fi
contains "check without two SBOMs" "$out" "no SBOM for these files: $DESKTOP $CLI;"
all keep >"${CASE:?}/plan"
if "$SCRIPT" check "$CASE/plan"; then ok; else bad "check refuses a whole release"; fi

# --- the workflow: the order of the jobs, and who may write ---

WORKFLOW=$ROOT/.github/workflows/release.yml

# job FILE NAME prints the lines of one job, without the comments.
job() {
	awk -v job="$2" '
		/^jobs:/ { jobs = 1; next }
		jobs && /^  [a-z]/ { on = ($1 == job ":") }
		jobs && on && $1 !~ /^#/' "$1"
}
# faults FILE prints what is not as the plan of #543 has it.
faults() {
	local file=$1 name text runs
	[ "$(awk '/^jobs:/ { jobs = 1 } jobs && /^  [a-z]/ { printf "%s ", $1 }' "$file")" = "check-tag: licences: build-binaries: lookup-test: publish: " ] ||
		echo "the jobs are others, or in another order"
	runs="    if: \${{ !cancelled() && needs.check-tag.result == 'success' }}"
	while read -r name text; do
		[ "$(job "$file" "$name" | grep '^    needs:')" = "    needs: $text" ] || echo "$name does not wait for $text"
	done <<-'END'
		licences check-tag
		build-binaries [check-tag, licences]
		lookup-test [check-tag, build-binaries]
		publish [check-tag, build-binaries, lookup-test]
	END
	for name in lookup-test publish; do
		[ "$(job "$file" "$name" | grep '^    if:')" = "$runs" ] || echo "$name does not run after a failed leg"
	done
	[ "$(awk '/^permissions:/ { on = 1; next } /^[^ ]/ { on = 0 } on && NF' "$file")" = "  contents: read" ] ||
		echo "a job without permissions of its own may do more than read"
	for name in check-tag licences build-binaries lookup-test; do
		text=$(job "$file" "$name")
		if grep -qE '^    permissions:|write-all|: *write\>' <<<"$text"; then echo "$name has permissions of its own"; fi
		if grep -qE 'gh release|-X|--method' <<<"$text"; then echo "$name writes to a release"; fi
	done
	text=$(job "$file" publish | awk '/^    permissions:/ { on = 1; next } /^    [^ ]/ { on = 0 } on { print $1, $2 }')
	[ "$text" = "contents: write" ] || echo "publish may do something else than write the release"
	for name in build-binaries lookup-test; do
		text=$(job "$file" "$name")
		grep -q '^      fail-fast: false$' <<<"$text" || echo "a failed leg of $name ends the others"
	done
	[ "$(grep -c '^      matrix:' "$file")" = 2 ] || echo "there are not two matrices"
}
equal "the workflow" "$(faults "$WORKFLOW")" ""

# changed FAULT JOB SED: with that change to the job, the fault is reported.
changed() {
	sed "/^  $2:/,/^  [a-z#]/{$3
}" "$WORKFLOW" >"${WORK:?}/changed.yml"
	if cmp -s "$WORKFLOW" "$WORK/changed.yml"; then bad "the change for [$1] changes nothing"; fi
	contains "a workflow with a change" "$(faults "$WORK/changed.yml")" "$1"
}
changed "the jobs are others, or in another order" publish 's/^  publish:/  upload:/'
changed "lookup-test does not wait for [check-tag, build-binaries]" lookup-test 's/, build-binaries\]/]/'
changed "publish does not wait for [check-tag, build-binaries, lookup-test]" publish 's/, lookup-test\]/]/'
changed "publish does not run after a failed leg" publish 's/!cancelled() && //'
changed "publish does not run after a failed leg" publish 's/!cancelled()/always()/'
changed "lookup-test does not run after a failed leg" lookup-test '/^    if:/d'
changed "build-binaries has permissions of its own" build-binaries 's/^    strategy:/    permissions:\n      contents: write\n&/'
changed "lookup-test has permissions of its own" lookup-test 's/^    strategy:/    permissions: write-all\n&/'
changed "check-tag writes to a release" check-tag 's/^          set -euo pipefail/&\n          gh release create v1/'
changed "publish may do something else than write the release" publish 's/^      contents: write.*/&\n      packages: write/'
changed "a failed leg of build-binaries ends the others" build-binaries 's/fail-fast: false/fail-fast: true/'
changed "a failed leg of lookup-test ends the others" lookup-test '/fail-fast/d'
sed 's/^  contents: read/  contents: write/' "$WORKFLOW" >"${WORK:?}/changed.yml"
contains "a workflow with a change" "$(faults "$WORK/changed.yml")" "a job without permissions of its own"

# --- the publishing step of the workflow, run against the stand-in ---

awk '
	$0 == "      - name: Publish the variants that passed" { step = 1; next }
	step && $0 == "        run: |" { on = 1; next }
	on && /^ ? ? ? ? ? ? ? ? ?[^ ]/ { exit }
	on { print substr($0, 11) }' "$WORKFLOW" >"${WORK:?}/step.sh"
# The commits of the notes.
cat >"${WORK:?}/bin/git" <<'EOF'
#!/usr/bin/env bash
case $1 in
describe) echo v1.2.2 ;;
log) echo "* the change of the release (abc1234)" ;;
*) exit 1 ;;
esac
EOF
chmod +x "${WORK:?}/bin/git"

# attempt runs the publishing step once: 0 when it ends green.
attempt() {
	local checkout
	checkout=$(mktemp -d "$CASE/checkout.XXXXXX")
	mkdir "$checkout/scripts" "$checkout/publish"
	cp -- "$SCRIPT" "$ROOT/scripts/release-build.sh" "${checkout:?}/scripts/"
	cp -R -- "$CASE/handed" "$CASE/tested" "${checkout:?}/publish/"
	(cd "$checkout" && VERSION=$VERSION GH_TOKEN=none bash -e "$WORK/step.sh") >"${CASE:?}/output" 2>&1 </dev/null
}
# complete WHAT ASSET...: the release has these variants whole, and no others.
complete() {
	local what=$1 name want=''
	shift
	for name; do
		want+=$(printf '%s\n' "$name" "$name.cdx.json" "$name.sha256")$'\n'
		if ! (cd "$GH_RELEASE/files" && sha256sum --status -c "$name.sha256"); then bad "$what: $name does not match its .sha256"; fi
	done
	equal "$what: the files of the release" "$(cd "$GH_RELEASE/files" && printf '%s\n' ./* | LC_ALL=C sort)" "$(printf '%s' "$want" | sed 's|^|./|' | LC_ALL=C sort)"
	if grep -qv '^uploaded ' "$GH_RELEASE"/state/*; then bad "$what: a file is not fully uploaded"; else ok; fi
}
others() { # ASSET: every variant but this one
	local name
	for name in "${VARIANTS[@]}"; do [ "$name" = "$1" ] || echo "$name"; done
}

fresh
if attempt; then ok; else bad "everything passed: $(cat "$CASE/output")"; fi
complete "everything passed" "${VARIANTS[@]}"
out=$(cat "$GH_RELEASE/notes")
contains "the notes" "$out" "* the change of the release (abc1234)"
contains "the notes" "$out" "libwebkit2gtk-4.1-0 libusb-1.0-0\`"
contains "the notes" "$out" "webkit2gtk4.1 libusb1\`"
contains "the notes" "$out" "- \`$CLI\`: "
lacks "the notes" "$out" "Not in this release"
if attempt; then ok; else bad "a second attempt on a whole release: $(cat "$CASE/output")"; fi
equal "a second attempt writes no file" "$(grep -cv '^edit$\|^create$' "$GH_RELEASE/log")" "$((3 * ${#VARIANTS[@]}))"

for name in "$DESKTOP" "$CLI"; do
	fresh
	case $name in "$CLI") no_test "$name" ;; *) no_build "$name" ;; esac
	if attempt; then bad "without $name the job ends green"; else ok; fi
	mapfile -t rest < <(others "$name")
	complete "without $name" "${rest[@]}"
	contains "the notes without $name" "$(sed '1,/Not in this release/d' "$GH_RELEASE/notes")" "- \`$name\`: "
	: >"${GH_RELEASE:?}/log"
	hand_over "$name" "the second build"
	if attempt; then ok; else bad "the second attempt for $name: $(cat "$CASE/output")"; fi
	complete "the second attempt for $name" "${VARIANTS[@]}"
	lacks "the notes after the second attempt for $name" "$(cat "$GH_RELEASE/notes")" "Not in this release"
	equal "the second attempt for $name writes only it" "$(cat "$GH_RELEASE/log")" "upload $name
upload $name.sha256
upload $name.cdx.json
edit"
done

fresh
for name in "${VARIANTS[@]}"; do no_build "$name"; done
if attempt; then bad "nothing was handed over: the job ends green"; else ok; fi
if [ -e "$GH_RELEASE/id" ]; then bad "nothing was handed over: there is a release"; else ok; fi

# An upload that stops: the other variants are published, the job ends red,
# and the next attempt puts the variant right.
for file in "$DESKTOP" "$DESKTOP.sha256" "$DESKTOP.cdx.json"; do
	fresh
	echo "$file" >"${GH_RELEASE:?}/stop-at"
	if attempt; then bad "the upload of $file stopped: the job ends green"; else ok; fi
	contains "the upload of $file stopped" "$(cat "$CASE/output")" "could not upload $DESKTOP"
	rm -f -- "${GH_RELEASE:?}/stop-at"
	: >"${GH_RELEASE:?}/log"
	if attempt; then ok; else bad "the attempt after $file stopped: $(cat "$CASE/output")"; fi
	complete "the attempt after $file stopped" "${VARIANTS[@]}"
	out=$(grep "^upload $DESKTOP\$" "$GH_RELEASE/log" || true)
	case $file in
	"$DESKTOP") equal "a partly uploaded binary is replaced" "$out" "upload $DESKTOP" ;;
	*) equal "the binary is kept when $file stopped" "$out" "" ;;
	esac
done

# The release has a binary and its .sha256 but no SBOM. A run that built another
# binary, or none, changes neither file, publishes the other variants and ends
# red; a run that built the same binary adds the SBOM and ends green.
for name in "$DESKTOP" "$CLI"; do
	for build in another no; do
		what="no SBOM for $name, and $build build"
		fresh
		released "$name"
		released "$name.sha256"
		before=$(cat "$GH_RELEASE/state/$name" "$GH_RELEASE/state/$name.sha256" "$GH_RELEASE/files/$name" "$GH_RELEASE/files/$name.sha256")
		case $build in another) hand_over "$name" "a later build" ;; *) no_build "$name" ;; esac
		if attempt; then bad "$what: the job ends green"; else ok; fi
		contains "$what: the last line" "$(tail -n 1 "$CASE/output")" "no SBOM for these files: $name;"
		equal "$what: the two files" "$(cat "$GH_RELEASE/state/$name" "$GH_RELEASE/state/$name.sha256" "$GH_RELEASE/files/$name" "$GH_RELEASE/files/$name.sha256")" "$before"
		if [ -e "$GH_RELEASE/state/$name.cdx.json" ]; then bad "$what: the release has the SBOM of another binary"; else ok; fi
		mapfile -t rest < <(others "$name")
		equal "$what: the writes" "$(cat "$GH_RELEASE/log")" "$(for other in "${rest[@]}"; do printf 'upload %s\n' "$other" "$other.sha256" "$other.cdx.json"; done)
edit"
		: >"${GH_RELEASE:?}/log"
		hand_over "$name" "binary of $name"
		if attempt; then ok; else bad "$what, then the same build: $(cat "$CASE/output")"; fi
		complete "$what, then the same build" "${VARIANTS[@]}"
		equal "$what, then the same build: the writes" "$(cat "$GH_RELEASE/log")" "upload $name.cdx.json
edit"
	done
done

# --- the look-up test, with a stand-in for docker ---

# The stand-in answers for a binary that finds the name with Go's resolver
# when its file holds "go", and with the C library when it holds "system".
cat >"${WORK:?}/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
D=${DOCKER_DIR:?}
case $1 in
build) echo sha256:image ;;
create)
	[[ " $* " == *" --network none "* ]] || exit 1
	if [[ " $* " == *" GODEBUG=netdns=go "* ]]; then echo go; else echo system; fi >"${D:?}/resolver"
	echo container
	;;
cp) cat "$2" >"${D:?}/binary" ;;
start)
	if grep -qx silent "$D/binary"; then echo "Error: unknown command"; exit 1; fi
	if grep -qxf "$D/resolver" "$D/binary"; then
		echo "Error: dial tcp 127.87.69.84:9: connect: connection refused"
	else
		echo "Error: dial tcp: lookup release.xkey.test on 127.0.0.1:53: no such host"
	fi
	exit 1
	;;
rm) ;;
*) exit 1 ;;
esac
EOF
chmod +x "${WORK:?}/bin/docker"
mkdir "$WORK/docker"
export DOCKER_DIR=$WORK/docker
# look_up CONTENT runs the look-up test on a binary with that content.
look_up() {
	printf '%s\n' "$1" >"${WORK:?}/xkey-cli-looked-up"
	"$ROOT/test/release/nss/check.sh" "$WORK/xkey-cli-looked-up" 2>&1
}
if out=$(look_up system); then ok; else bad "a binary that uses the look-up of the system: $out"; fi
if out=$(look_up none); then bad "a binary with a look-up of its own passes"; else ok; fi
contains "a binary with a look-up of its own" "$out" "does not find a name"
if out=$(look_up $'go\nsystem'); then bad "a name that Go's resolver finds passes"; else ok; fi
contains "a name that Go's resolver finds" "$out" "this shows nothing"
if out=$(look_up silent); then bad "a binary that looks nothing up passes"; else ok; fi
contains "a binary that looks nothing up" "$out" "this shows nothing"

echo "release-publish: $passed passed, $failed failed"
[ "$failed" = 0 ]
