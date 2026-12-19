#!/bin/sh
# Regenerates the govulncheck reports in examples/reports from the example
# modules in examples/linkcheck. Needs network: it installs govulncheck and
# downloads the Go vulnerability database. The reports change when the
# database changes, so the README examples and tests must be updated after
# running this.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
out="$root/examples/reports"
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
rm -f "$out"/*
mkdir -p "$out"

GOFLAGS= go build -o "$bin/govulndiff" ./plugin/scripts
GOBIN="$bin" GOFLAGS= go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
# govulncheck v1.1.4, the oldest version with an SBOM message, doesn't build
# with recent Go, so it is built and run with Go 1.22.12.
mkdir -p "$bin/old"
GOBIN="$bin/old" GOFLAGS= GOTOOLCHAIN=go1.22.12 go install golang.org/x/vuln/cmd/govulncheck@v1.1.4

export GOFLAGS=-mod=vendor GOTOOLCHAIN=local
rec() { # dir output [govulncheck arguments]
	dir=$1 file=$2
	shift 2
	(cd "examples/linkcheck/$dir" && "$bin/govulndiff" -record "$out/$file" -govulncheck "$bin/govulncheck" -- "$@")
}
for d in escape parse bump; do
	rec "$d" "$d.json.gz" ./...
done
# A second scan of the unchanged code, for the case that must stay quiet.
rec escape escape-again.json.gz ./...
# Package-level and binary scans.
rec parse parse-package-level.json.gz -scan package ./...
for d in escape parse; do
	(cd "examples/linkcheck/$d" && go build -o "$bin/linkcheck-$d" .)
	rec "$d" "$d-binary.json.gz" -mode binary "$bin/linkcheck-$d"
done
# Plain govulncheck output, without the end marker.
(cd examples/linkcheck/parse && "$bin/govulncheck" -format json ./...) | gzip -n -9 > "$out/parse-unrecorded.json.gz"
(cd examples/linkcheck/escape && "$bin/govulncheck" -format json ./...) | gzip -n -9 > "$out/escape-unrecorded.json.gz"
# The oldest supported govulncheck.
for d in escape parse; do
	(cd "examples/linkcheck/$d" && GOTOOLCHAIN=go1.22.12 "$bin/govulndiff" -record "$out/$d-v1.1.4.json.gz" -govulncheck "$bin/old/govulncheck" -- ./...)
done
# What a failed run leaves behind: code that doesn't build.
broken=$(mktemp -d)
printf 'module example.com/broken\n\ngo 1.22\n' > "$broken/go.mod"
printf 'package main\n\nfunc main() { undefinedThing() }\n' > "$broken/main.go"
(cd "$broken" && GOFLAGS= "$bin/govulncheck" -format json ./... > "$out/failed-build.json" 2> "$out/failed-build.stderr.txt") || true
(cd "$broken" && GOFLAGS= "$bin/govulndiff" -record "$out/never-written.json" -govulncheck "$bin/govulncheck" -- ./... > /dev/null 2>&1) || true
rm -rf "$broken"
# Text output, which people pass by mistake.
(cd examples/linkcheck/parse && "$bin/govulncheck" ./... > "$out/parse-text.txt") || true
ls -l "$out"
