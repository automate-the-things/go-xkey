#!/usr/bin/env bash
# ci-test-shard.sh <shard> <shards>: print the packages of GO_TEST_PKGS
# (default: the Makefile's print-test-pkgs) that unit-test shard
# <shard> of <shards> runs, on one line, space-separated (go-xkey #19).
#
# CI's unit-test job runs `make coverage-profile` (or, on a scoped pull
# request, `make test`) in <shards> parallel jobs, so no job runs the whole
# -race suite and every job ends well inside the 15-minute budget. Every
# package `go list` reports goes to exactly one shard, a package without a
# test file included (its statements count in the coverage total), so the
# shards together run what one `make coverage` ran. The split is a fixed
# function of the tree: packages are weighed by the size of their test
# files and dealt, heaviest first, to the lightest shard (ties to the lower
# shard, then by import path), so a rerun of the same tree runs the same
# split.
#
# Run it in the toolchain image (scripts/in-toolchain-image.sh), where the
# module cache is: `go list` reads no network.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <shard> <shards>" >&2
  exit 2
fi
shard=$1
shards=$2
case $shards in "" | 0 | *[!0-9]*) echo "shards must be a positive integer: $shards" >&2; exit 2 ;; esac
case $shard in "" | 0 | *[!0-9]*) echo "shard must be 1 to $shards: $shard" >&2; exit 2 ;; esac
if [ "$shard" -gt "$shards" ]; then
  echo "shard must be 1 to $shards: $shard" >&2
  exit 2
fi

pkgs=${GO_TEST_PKGS:-$(make -s --no-print-directory print-test-pkgs)}
tags=$(make -s --no-print-directory print-test-tags)

# go-xkey #36: shard 1 first proves every package with a _test.go file is in
# the Makefile's GO_TEST_PKGS or GO_TEST_EXEMPT_PKGS (make assert-tests-in-ci),
# so a tested package no shard runs fails the unit-test job. It checks the
# Makefile's list, not a scoped run's selection (GO_TEST_PKGS unset), and
# writes to stderr: stdout is the package list.
if [ "$shard" -eq 1 ]; then
  env -u GO_TEST_PKGS make -s --no-print-directory assert-tests-in-ci >&2
fi

# One line per package: <weight> <import path>. -e keeps a package go list
# cannot load (a tag set that excludes every file) in the list, so go test
# reports it, as a single `make coverage` run would. -race, as the shards'
# `go test -race` builds, so a test file behind `//go:build race` counts.
# shellcheck disable=SC2086 # GO_TEST_PKGS is a list of patterns
go list -e -race -tags "$tags" -f '{{.ImportPath}} {{.Dir}}{{range .TestGoFiles}} {{.}}{{end}}{{range .XTestGoFiles}} {{.}}{{end}}' $pkgs |
  while read -r path dir files; do
    w=0
    for f in $files; do
      w=$((w + $(stat -c %s "$dir/$f")))
    done
    echo "$w $path"
  done |
  sort -k1,1nr -k2,2 |
  awk -v want="$shard" -v n="$shards" '
    BEGIN { for (i = 1; i <= n; i++) load[i] = 0 }
    {
      best = 1
      for (i = 2; i <= n; i++) if (load[i] < load[best]) best = i
      load[best] += $1 + 1
      if (best == want) out = out (out == "" ? "" : " ") $2
    }
    END { if (out != "") print out }'
