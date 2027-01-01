#!/usr/bin/env bash
#
# Self-test of extension/build.sh (#101): the Firefox build packs the code in
# src/ as it is now, not the code an earlier build left in dist/, and leaves
# the Chrome build in dist/ alone; the package holds no file that is gone.
# It runs on a copy of the extension in a temporary folder, with stand-ins for
# npm, the TypeScript compiler and zip. It needs node, which build.sh itself
# uses. No network, and nothing is written to the checkout.
set -uo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [ $# -gt 0 ]; then
	echo "error: unknown argument: $*" >&2
	exit 2
fi
if ! command -v node >/dev/null; then
	echo "error: node is not installed: extension/build.sh and this self-test need it" >&2
	exit 1
fi
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$1" "$2" "$3" >&2; }
eq() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "$2" "$3"; fi; }
# has NAME FILE TEXT, hasnt NAME FILE TEXT: FILE is there and contains TEXT, or
# is there and does not.
has() { if grep -qF -- "$3" "$2"; then ok "$1"; else no "$1" "$2 with: $3" "no such text"; fi; }
hasnt() {
	if [ ! -f "$2" ]; then
		no "$1" "$2 without: $3" "no such file"
	elif grep -qF -- "$3" "$2"; then
		no "$1" "$2 without: $3" "the text is there"
	else
		ok "$1"
	fi
}
section() { printf '\n%s\n' "$1"; }
# must COMMAND... makes a fixture, and stops the self-test when it cannot: a
# check of a fixture that is not there can pass.
must() {
	"$@" && return
	echo "error: cannot make a fixture: $*" >&2
	exit 1
}

WORK=$(mktemp -d) || { echo "error: cannot make the work directory" >&2; exit 1; }
trap 'rm -rf "${WORK:?}"' EXIT
BIN="$WORK/bin"
EXT="$WORK/extension"
must mkdir -p "$BIN" "$EXT"

# --- the stand-ins -----------------------------------------------------------

# The compiler: copies each source, but no test, to the output directory of
# tsconfig.json or of --outDir, as .js and .js.map. $WORK/tsc-fails makes it
# report a type error.
must tee "$WORK/tsc.js" >/dev/null <<'EOF'
const fs = require("fs");
const path = require("path");
if (fs.existsSync(path.join(process.env.WORK, "tsc-fails"))) {
  console.error("stand-in tsc: error TS2322");
  process.exit(2);
}
const args = process.argv.slice(2);
let out = JSON.parse(fs.readFileSync("tsconfig.json", "utf8")).compilerOptions.outDir;
if (args.length === 2 && args[0] === "--outDir") {
  out = args[1];
} else if (args.length !== 0) {
  console.error("stand-in tsc: unexpected arguments: " + args.join(" "));
  process.exit(1);
}
fs.mkdirSync(out, { recursive: true });
for (const f of fs.readdirSync("src")) {
  if (!f.endsWith(".ts") || f.endsWith(".test.ts")) continue;
  const js = path.join(out, f.replace(/\.ts$/, ".js"));
  fs.copyFileSync(path.join("src", f), js);
  fs.writeFileSync(js + ".map", "{}\n");
}
EOF

# npm install: puts the stand-in compiler where the real one goes.
must tee "$BIN/npm" >/dev/null <<'EOF'
#!/bin/sh
[ "${1:-}" = install ] || { echo "unexpected: npm $*" >&2; exit 1; }
mkdir -p node_modules/typescript/lib && cp "$WORK/tsc.js" node_modules/typescript/lib/tsc.js
EOF

# zip -qr ARCHIVE .: the archive is a tar of the packed files, names and
# contents. Like zip, it adds to an archive that is already there.
must tee "$BIN/zip" >/dev/null <<'EOF'
#!/bin/sh
[ $# -eq 3 ] && [ "$1" = -qr ] && [ "$3" = . ] || { echo "unexpected: zip $*" >&2; exit 1; }
find . -type f | sort | tar -rf "${2:?}" -T -
EOF
must chmod +x "$BIN/npm" "$BIN/zip"

# build BROWSER runs build.sh of the copy; its status is in RC.
build() {
	WORK="$WORK" PATH="$BIN:$PATH" "$EXT/build.sh" "$1" >"${WORK:?}/out" 2>&1 </dev/null
	RC=$?
}
# built NAME BROWSER: the build passes, or its output is shown.
built() {
	build "$2"
	eq "$1" 0 "$RC"
	[ "$RC" -eq 0 ] || cat "$WORK/out" >&2
}
# unpack puts the files of the Firefox package in $WORK/package and their names
# in $WORK/package.list.
unpack() {
	must rm -rf "${WORK:?}/package"
	must mkdir "$WORK/package"
	must tar -xf "$EXT/xkey-autofill.xpi" -C "$WORK/package"
	must tar -tf "$EXT/xkey-autofill.xpi" >"${WORK:?}/package.list"
}

must cp -r "$ROOT/extension/src" "$ROOT/extension/build.sh" "$ROOT/extension/manifest.json" \
	"$ROOT/extension/tsconfig.json" "$ROOT/extension/package.json" "$EXT/"

# --- the checks --------------------------------------------------------------

section "a Firefox build after a source change"
must tee -a "$EXT/src/popup.ts" >/dev/null <<<'// marker-one'
built "the Chrome build passes" chrome
has "the Chrome build has the code" "$EXT/dist/popup.js" marker-one
must tee -a "$EXT/src/popup.ts" >/dev/null <<<'// marker-two'
built "the Firefox build passes with a dist/ of older code" firefox
has "dist-firefox/ has the changed string" "$EXT/dist-firefox/popup.js" marker-two
has "dist-firefox/ has the source maps" "$EXT/dist-firefox/popup.js.map" "{}"
hasnt "the Firefox build does not write to dist/" "$EXT/dist/popup.js" marker-two
has "dist/ keeps the Chrome manifest" "$EXT/dist/manifest.json" service_worker
hasnt "dist-firefox/ has the Firefox manifest" "$EXT/dist-firefox/manifest.json" service_worker
unpack
has "the package has the changed string" "$WORK/package/popup.js" marker-two
hasnt "the package has the Firefox manifest" "$WORK/package/manifest.json" service_worker

section "a build for both browsers"
must tee -a "$EXT/src/popup.ts" >/dev/null <<<'// marker-three'
built "the build passes" all
has "dist/ has the changed string" "$EXT/dist/popup.js" marker-three
has "dist/ has the Chrome manifest" "$EXT/dist/manifest.json" service_worker
has "dist-firefox/ has the changed string" "$EXT/dist-firefox/popup.js" marker-three
hasnt "dist-firefox/ has the Firefox manifest" "$EXT/dist-firefox/manifest.json" service_worker

section "a Firefox build after an icon was removed"
unpack
has "the package of the earlier build has the icon" "$WORK/package.list" ./icons/icon-48.png
must rm "${EXT:?}/src/icons/icon-48.png"
built "the build passes" firefox
unpack
hasnt "the package no longer has the icon" "$WORK/package.list" ./icons/icon-48.png
has "the package keeps the other icons" "$WORK/package.list" ./icons/icon-16.png

section "a source that does not compile"
must touch "$WORK/tsc-fails"
build firefox
eq "the Firefox build stops with the compiler's status" 2 "$RC"
has "the output has the compiler's error" "$WORK/out" "error TS2322"
must rm -f "${WORK:?}/tsc-fails"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
