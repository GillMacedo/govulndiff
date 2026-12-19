package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"v0.17.0", "0.23.0", -1},
		{"v0.23.0", "0.23.0", 0},
		{"v0.24.0", "0.23.0", 1},
		{"v0.10.0", "0.9.0", 1},
		{"0", "0.0.0-20190125091013-d26f9f9a57f3", -1},
		{"v0.17.0", "0.0.0-20190125091013-d26f9f9a57f3", 1},
		{"v0.0.0-20180101000000-aaaaaaaaaaaa", "0.0.0-20190125091013-d26f9f9a57f3", -1},
		{"v1.22.0-rc.1", "1.22.0", -1},
		{"v1.22.0-rc.2", "1.22.0-rc.10", -1},
		{"v1.22.0-beta.1", "1.22.0-rc.1", -1},
		{"go1.22rc1", "1.22.0-rc.1", 0},
		{"go1.27.4", "1.27.5", -1},
		{"go1.22", "1.22.0", 0},
		{"v2.0.0+incompatible", "2.0.0", 0},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestInRange(t *testing.T) {
	ev := func(kv ...string) []map[string]string {
		var out []map[string]string
		for i := 0; i < len(kv); i += 2 {
			out = append(out, map[string]string{kv[i]: kv[i+1]})
		}
		return out
	}
	for _, c := range []struct {
		ver    string
		events []map[string]string
		want   bool
	}{
		{"v0.17.0", ev("introduced", "0", "fixed", "0.23.0"), true},
		{"v0.23.0", ev("introduced", "0", "fixed", "0.23.0"), false},
		{"v0.17.0", ev("introduced", "0", "fixed", "0.0.0-20190125091013-d26f9f9a57f3"), false},
		{"v1.21.5", ev("introduced", "0", "fixed", "1.21.9", "introduced", "1.22.0-0", "fixed", "1.22.2"), true},
		{"v1.21.9", ev("introduced", "0", "fixed", "1.21.9", "introduced", "1.22.0-0", "fixed", "1.22.2"), false},
		{"v1.22.1", ev("introduced", "0", "fixed", "1.21.9", "introduced", "1.22.0-0", "fixed", "1.22.2"), true},
		{"v1.22.2", ev("introduced", "0", "fixed", "1.21.9", "introduced", "1.22.0-0", "fixed", "1.22.2"), false},
		{"v1.5.0", ev("introduced", "1.2.0"), true},
		{"v1.1.0", ev("introduced", "1.2.0"), false},
	} {
		if got := inRange(c.ver, c.events); got != c.want {
			t.Errorf("inRange(%q, %v) = %v, want %v", c.ver, c.events, got, c.want)
		}
	}
}

func readGz(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestModuleFindingsMatchPrediction checks the rule that catches cut and
// edited reports against every real report in the repository: the module
// findings govulncheck wrote must be exactly the ones that the OSV entries'
// ranges and the SBOM's versions predict. Missing ones would be refused, and
// extra ones would mean the prediction is too weak to notice a cut.
func TestModuleFindingsMatchPrediction(t *testing.T) {
	files, _ := filepath.Glob("../../examples/reports/*.json.gz")
	more, _ := filepath.Glob("../../examples/real-projects/*.json.gz")
	files = append(files, more...)
	if len(files) < 10 {
		t.Fatalf("only %d reports found", len(files))
	}
	for _, f := range files {
		r, err := parse(f, readGz(t, f))
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		want := expectedModuleFindings(r)
		var extra []string
		for k := range r.Vulns {
			if !want[k] {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		if len(extra) > 0 {
			t.Errorf("%s: findings the prediction missed: %v", f, extra)
		}
		if len(want) == 0 {
			t.Errorf("%s: no module findings predicted", f)
		}
	}
}

func TestTextHint(t *testing.T) {
	for in, want := range map[string]string{
		"=== Symbol Results ===\n\nVulnerability #1":        "text output",
		"No vulnerabilities found.\n":                       "text output",
		"govulncheck: loading packages: \nThere are errors": "govulncheck error",
		`{"config": {}}`: "",
	} {
		got := textHint([]byte(in))
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("textHint(%q) = %q, want it to mention %q", in, got, want)
		}
	}
}
