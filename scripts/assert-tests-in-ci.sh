#!/bin/sh
# assert-tests-in-ci.sh: fail when a package of the module with _test.go
# files is in no CI unit-test job (go-xkey #36: eight tested packages that
# no pull request ran).
#
# CI's unit-test job (image-tests) runs `make coverage-profile`, or on a
# scoped pull request `make test`, over GO_TEST_PKGS, split into shards by
# scripts/ci-test-shard.sh. A package with tests under the unit-test tags
# must be in GO_TEST_PKGS's expansion, or in GO_TEST_EXEMPT_PKGS, whose
# Makefile comment says why the shards leave it out. Tests behind a tag the
# unit suite does not build (an integration or e2e tag) belong to their own
# jobs and are not counted.
#
# Inputs (the Makefile's assert-tests-in-ci target passes them): GO_BUILD_TAGS
# (the unit-test tags), GO_TEST_PKGS, GO_TEST_EXEMPT_PKGS. Run it in the
# toolchain image (scripts/in-toolchain-image.sh): `go list` reads no network.
set -eu

tags=${GO_BUILD_TAGS?GO_BUILD_TAGS: the unit-test build tags}
pkgs=${GO_TEST_PKGS:?GO_TEST_PKGS: the unit-test package patterns}
exempt=${GO_TEST_EXEMPT_PKGS-}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

go list -tags "$tags" -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./... |
  awk 'NF' | sort -u > "$tmp/tested"
# shellcheck disable=SC2086 # the package lists are lists of patterns
go list -tags "$tags" $pkgs > "$tmp/run"
if [ -n "$exempt" ]; then
  # shellcheck disable=SC2086
  go list -tags "$tags" $exempt >> "$tmp/run"
fi
sort -u -o "$tmp/run" "$tmp/run"

missing=$(comm -23 "$tmp/tested" "$tmp/run")
if [ -n "$missing" ]; then
  echo "::error::packages with _test.go files that no CI unit-test job runs (add them to GO_TEST_PKGS in the Makefile, or to GO_TEST_EXEMPT_PKGS with the reason):"
  printf '%s\n' "$missing"
  exit 1
fi
echo "assert-tests-in-ci: $(wc -l < "$tmp/tested" | tr -d ' ') tested packages, every one in a CI unit-test job"
