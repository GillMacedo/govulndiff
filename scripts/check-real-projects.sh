#!/bin/sh
# Scans public projects at two release tags each with govulncheck v1.11.0,
# saves the gzipped reports in examples/real-projects, and runs govulndiff on
# each pair. Needs network (git clone, module downloads, the vulnerability
# database). Reports change when the database changes.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
out=examples/real-projects
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
GOBIN="$work/bin" GOFLAGS= go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
GOFLAGS= go build -o "$work/bin/govulndiff" ./plugin/scripts

scan() { # name repo tag commit
	git clone -q --depth 1 --branch "$3" "https://github.com/$2" "$work/$1-$3"
	got=$(git -C "$work/$1-$3" rev-parse HEAD)
	if [ "$got" != "$4" ]; then
		echo "$2 $3 is at $got, expected $4" >&2
		exit 1
	fi
	(cd "$work/$1-$3" && GOTOOLCHAIN=local GOFLAGS=-mod=mod "$work/bin/govulndiff" -record "$root/$out/$1-$3.json.gz" -govulncheck "$work/bin/govulncheck" -- ./...)
}

scan blackbox_exporter prometheus/blackbox_exporter v0.24.0 0b0467473916fd9e8526e2635c2a0b1c56011dff
scan blackbox_exporter prometheus/blackbox_exporter v0.25.0 ef3ff4fef195333fb8ee0039fb487b2f5007908f
scan node_exporter prometheus/node_exporter v1.7.0 7333465abf9efba81876303bb57e6fadb946041b
scan node_exporter prometheus/node_exporter v1.8.0 cadb1d1190ad95c66b951758f01ff4c94e55e6ce

cd "$root"
for p in "blackbox_exporter v0.24.0 v0.25.0" "node_exporter v1.7.0 v1.8.0"; do
	set -- $p
	go run ./plugin/scripts "$out/$1-$2.json.gz" "$out/$1-$3.json.gz" > "$out/$1-$2-to-$3.txt" || true
done
ls -l "$out"
