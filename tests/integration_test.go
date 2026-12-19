// Package tests runs govulndiff end to end on real govulncheck reports. It
// builds the tool, compares the reports in examples/, checks the findings
// against an independent reading of the reports, checks exit codes, checks
// that every kind of bad, cut or failed input is refused, tests -record with
// a stand-in for govulncheck, and runs every "$ " line in the README.
package tests

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

var (
	tool    string
	fake    string
	goBin   string
	baseEnv []string
	tmpDir  string
)

const reports = "../examples/reports/"

func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func TestMain(m *testing.M) {
	code := func() int {
		var err error
		tmpDir, err = os.MkdirTemp("", "govulndiff-tests-")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(tmpDir)
		goBin = filepath.Join(runtime.GOROOT(), "bin", exe("go"))
		if _, err := os.Stat(goBin); err != nil {
			goBin = "go"
		}
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			switch k {
			case "GOFLAGS", "GOTOOLCHAIN", "GOWORK", "PATH":
				continue
			}
			baseEnv = append(baseEnv, kv)
		}
		path := filepath.Dir(goBin) + string(os.PathListSeparator) + os.Getenv("PATH")
		baseEnv = append(baseEnv, "PATH="+path, "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=")
		tool = filepath.Join(tmpDir, exe("govulndiff"))
		fake = filepath.Join(tmpDir, exe("fakegovulncheck"))
		for _, b := range [][2]string{{tool, "../plugin/scripts"}, {fake, "./testdata/fakegovulncheck"}} {
			cmd := exec.Command(goBin, "build", "-o", b[0], b[1])
			cmd.Env = baseEnv
			if out, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "building %s: %v\n%s", b[1], err, out)
				return 1
			}
		}
		return m.Run()
	}()
	os.Exit(code)
}

type runResult struct {
	stdout, stderr string
	code           int
}

func runEnv(t *testing.T, env []string, args ...string) runResult {
	t.Helper()
	cmd := exec.Command(tool, args...)
	cmd.Env = append(append([]string{}, baseEnv...), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("running govulndiff: %v", err)
		}
		code = ee.ExitCode()
	}
	return runResult{out.String(), errb.String(), code}
}

func runTool(t *testing.T, args ...string) runResult {
	t.Helper()
	return runEnv(t, nil, args...)
}

// runStdin runs the tool with stdin piped in.
func runStdin(t *testing.T, stdin []byte, args ...string) runResult {
	t.Helper()
	cmd := exec.Command(tool, args...)
	cmd.Env = append([]string{}, baseEnv...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return runResult{out.String(), errb.String(), ee.ExitCode()}
		}
		t.Fatalf("running govulndiff: %v", err)
	}
	return runResult{out.String(), errb.String(), 0}
}

// ---- an independent reading of the reports ----

// readReport returns a report's JSON, gunzipped.
func readReport(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(name, ".gz") {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if data, err = io.ReadAll(zr); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

// levels maps "osv module" to the highest level of its findings: 1 module,
// 2 package, 3 symbol.
func levels(t *testing.T, name string) map[string]int {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(readReport(t, name)))
	got := map[string]int{}
	for dec.More() {
		var m struct {
			Finding *struct {
				OSV   string `json:"osv"`
				Trace []struct {
					Module   string `json:"module"`
					Package  string `json:"package"`
					Function string `json:"function"`
				} `json:"trace"`
			} `json:"finding"`
		}
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		if m.Finding == nil {
			continue
		}
		top := m.Finding.Trace[0]
		l := 1
		if top.Function != "" {
			l = 3
		} else if top.Package != "" {
			l = 2
		}
		k := m.Finding.OSV + " " + top.Module
		if l > got[k] {
			got[k] = l
		}
	}
	return got
}

type expected struct{ new, gone, both []string }

// expect works out what govulndiff should report at gate level.
func expect(t *testing.T, base, head string, gate int) expected {
	b, h := levels(t, base), levels(t, head)
	var e expected
	keys := map[string]bool{}
	for k := range b {
		keys[k] = true
	}
	for k := range h {
		keys[k] = true
	}
	for k := range keys {
		switch {
		case h[k] >= gate && h[k] > b[k]:
			e.new = append(e.new, k)
		case b[k] >= gate && h[k] < b[k]:
			e.gone = append(e.gone, k)
		case b[k] >= gate && h[k] >= gate:
			e.both = append(e.both, k)
		}
	}
	sort.Strings(e.new)
	sort.Strings(e.gone)
	sort.Strings(e.both)
	return e
}

type change struct {
	OSV    string `json:"osv"`
	Module string `json:"module"`
	Base   string `json:"base"`
	Head   string `json:"head"`
	Reason string `json:"reason"`
}

type jsonResult struct {
	New   []change `json:"new"`
	Gone  []change `json:"gone"`
	Both  []change `json:"in_both"`
	Notes []string `json:"notes"`
}

func keysOf(cs []change) []string {
	out := []string{}
	for _, c := range cs {
		out = append(out, c.OSV+" "+c.Module)
	}
	sort.Strings(out)
	return out
}

func diffJSON(t *testing.T, args ...string) jsonResult {
	t.Helper()
	r := runTool(t, append([]string{"-json"}, args...)...)
	if r.code != 0 {
		t.Fatalf("govulndiff %v: exit %d\n%s", args, r.code, r.stderr)
	}
	var res jsonResult
	if err := json.Unmarshal([]byte(r.stdout), &res); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, r.stdout)
	}
	return res
}

func sameList(t *testing.T, what string, got, want []string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n got  %q\n want %q", what, got, want)
	}
}

func checkPair(t *testing.T, base, head string, gate int, extra ...string) jsonResult {
	t.Helper()
	level := map[int]string{1: "required", 2: "imported", 3: "called"}[gate]
	res := diffJSON(t, append(extra, "-level", level, base, head)...)
	e := expect(t, base, head, gate)
	sameList(t, "new", keysOf(res.New), e.new)
	sameList(t, "gone", keysOf(res.Gone), e.gone)
	sameList(t, "in both", keysOf(res.Both), e.both)
	return res
}

// ---- comparisons on real reports ----

func TestNewCallsAreReported(t *testing.T) {
	base, head := reports+"escape.json.gz", reports+"parse.json.gz"
	for _, gate := range []int{1, 2, 3} {
		checkPair(t, base, head, gate)
	}
	res := checkPair(t, base, head, 3)
	if len(res.New) != 10 {
		t.Errorf("want the 10 html.Parse vulnerabilities as new, got %d", len(res.New))
	}
	for _, c := range res.New {
		if c.Base != "imported" || c.Head != "called" {
			t.Errorf("%s: base %s head %s, want imported and called", c.OSV, c.Base, c.Head)
		}
	}
	if r := runTool(t, "-fail", base, head); r.code != 1 || !strings.Contains(r.stdout, "10 new in head") {
		t.Errorf("-fail: exit %d, want 1\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runTool(t, base, head); r.code != 0 {
		t.Errorf("without -fail: exit %d, want 0", r.code)
	}
}

func TestUpgradeIsGone(t *testing.T) {
	base, head := reports+"parse.json.gz", reports+"bump.json.gz"
	for _, gate := range []int{1, 2, 3} {
		checkPair(t, base, head, gate)
	}
	res := checkPair(t, base, head, 3)
	if len(res.Gone) != 9 || len(res.Both) != 1 || len(res.New) != 0 {
		t.Errorf("want 9 gone, 1 in both, 0 new; got %d, %d, %d", len(res.Gone), len(res.Both), len(res.New))
	}
	for _, c := range res.Gone {
		if !strings.Contains(c.Reason, "golang.org/x/net v0.55.0") {
			t.Errorf("%s: reason %q doesn't name the upgrade", c.OSV, c.Reason)
		}
	}
	if r := runTool(t, "-fail", base, head); r.code != 0 {
		t.Errorf("-fail on an upgrade with nothing new: exit %d, want 0\n%s", r.code, r.stderr)
	}
}

func TestUnchangedCodeStaysQuiet(t *testing.T) {
	r := runTool(t, "-fail", reports+"escape.json.gz", reports+"escape-again.json.gz")
	if r.code != 0 || !strings.Contains(r.stdout, "Nothing new") || strings.Contains(r.stdout, "gone") {
		t.Errorf("exit %d, want 0 and nothing new or gone\n%s%s", r.code, r.stdout, r.stderr)
	}
	for _, gate := range []int{1, 2, 3} {
		res := checkPair(t, reports+"escape.json.gz", reports+"escape-again.json.gz", gate)
		if len(res.New)+len(res.Gone) != 0 {
			t.Errorf("gate %d: %d new, %d gone in a rescan of the same code", gate, len(res.New), len(res.Gone))
		}
	}
}

func TestRealProjects(t *testing.T) {
	dir := "../examples/real-projects/"
	for _, p := range [][2]string{
		{"blackbox_exporter-v0.24.0.json.gz", "blackbox_exporter-v0.25.0.json.gz"},
		{"node_exporter-v1.7.0.json.gz", "node_exporter-v1.8.0.json.gz"},
	} {
		base, head := dir+p[0], dir+p[1]
		for _, gate := range []int{1, 2, 3} {
			checkPair(t, base, head, gate)
			checkPair(t, head, base, gate)
		}
		res := checkPair(t, base, head, 3)
		if len(res.New) != 0 || len(keysOf(res.Gone)) != 1 || keysOf(res.Gone)[0] != "GO-2024-2687 golang.org/x/net" {
			t.Errorf("%s: want only GO-2024-2687 gone, got new %v gone %v", p[1], keysOf(res.New), keysOf(res.Gone))
		}
		if r := runTool(t, "-fail", base, head); r.code != 0 {
			t.Errorf("%s: -fail exit %d, want 0", p[1], r.code)
		}
		// Going back to the older release makes the fixed one new again.
		if r := runTool(t, "-fail", head, base); r.code != 1 || !strings.Contains(r.stdout, "GO-2024-2687 (") || !strings.Contains(r.stdout, "  new, called  golang.org/x/net") {
			t.Errorf("%s reversed: -fail exit %d, want 1 with GO-2024-2687 new\n%s", p[1], r.code, r.stdout)
		}
	}
}

func TestBinaryScans(t *testing.T) {
	res := checkPair(t, reports+"escape-binary.json.gz", reports+"parse-binary.json.gz", 3)
	src := checkPair(t, reports+"escape.json.gz", reports+"parse.json.gz", 3)
	sameList(t, "binary scan finds the same new vulnerabilities as source", keysOf(res.New), keysOf(src.New))
}

func TestOldestGovulncheck(t *testing.T) {
	res := checkPair(t, reports+"escape-v1.1.4.json.gz", reports+"parse-v1.1.4.json.gz", 3)
	if len(res.New) == 0 {
		t.Error("no new findings between the v1.1.4 reports")
	}
	// Mixing versions works, with notes about the differences.
	res = checkPair(t, reports+"escape.json.gz", reports+"parse-v1.1.4.json.gz", 3)
	if len(res.Notes) < 2 {
		t.Errorf("want notes about Go and govulncheck versions, got %q", res.Notes)
	}
}

func TestAllowUnrecorded(t *testing.T) {
	base, head := reports+"escape-unrecorded.json.gz", reports+"parse-unrecorded.json.gz"
	r := runTool(t, base, head)
	if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "govulndiff -record") {
		t.Errorf("unrecorded reports: exit %d, want 2 with a hint to use -record\n%s", r.code, r.stderr)
	}
	checkPair(t, base, head, 3, "-allow-unrecorded")
	r = runTool(t, "-allow-unrecorded", base, head)
	if !strings.Contains(r.stdout, "base wasn't written by -record") {
		t.Errorf("the output should say the reports weren't recorded\n%s", r.stdout)
	}
}

// ---- input that must be refused ----

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func gz(data []byte) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(data)
	zw.Close()
	return b.Bytes()
}

// mustRefuse checks that every flag combination exits 2 with nothing on
// standard output.
func mustRefuse(t *testing.T, what string, args ...string) {
	t.Helper()
	for _, flags := range [][]string{nil, {"-fail"}, {"-json"}, {"-fail", "-json"}, {"-level", "required"}} {
		r := runTool(t, append(append([]string{}, flags...), args...)...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "nothing was compared") {
			t.Errorf("%s %v: exit %d, want 2 with nothing on stdout\nstdout: %s\nstderr: %s", what, flags, r.code, r.stdout, r.stderr)
			return
		}
	}
}

func TestRefusesBadInput(t *testing.T) {
	parse := readReport(t, reports+"parse.json.gz")
	unrecorded := readReport(t, reports+"parse-unrecorded.json.gz")
	text, _ := os.ReadFile(reports + "parse-text.txt")
	failed, _ := os.ReadFile(reports + "failed-build.json")
	failedErr, _ := os.ReadFile(reports + "failed-build.stderr.txt")
	rnd := make([]byte, 4096)
	rand.New(rand.NewSource(1)).Read(rnd)
	firstMsg := parse[:bytes.Index(parse, []byte("\n}\n"))+3]
	// A report with one module finding taken out: the first finding.
	i := bytes.Index(parse, []byte("{\n  \"finding\""))
	j := i + bytes.Index(parse[i:], []byte("\n}\n")) + 3
	edited := append(append([]byte{}, parse[:i]...), parse[j:]...)

	cases := map[string][]byte{
		"empty":                      {},
		"whitespace":                 []byte("\n \n\t\n"),
		"garbage text":               []byte("this is not a report\n"),
		"random bytes":               rnd,
		"NUL bytes":                  make([]byte, 512),
		"gzipped garbage":            gz([]byte("not json at all")),
		"cut gzip":                   gz(parse)[:5000],
		"gzip header only":           {0x1f, 0x8b},
		"govulncheck text output":    text,
		"failed build (stdout)":      failed,
		"failed build (stderr)":      failedErr,
		"SARIF":                      []byte(`{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []}` + "\n"),
		"OpenVEX":                    []byte(`{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}` + "\n"),
		"JSON array":                 []byte("[]\n"),
		"JSON number":                []byte("42\n"),
		"config only":                firstMsg,
		"go test -json of a failure": []byte(`{"Time":"2026-12-18T10:00:00Z","Action":"fail","Package":"example.com/x","Elapsed":0.1}` + "\n"),
		"build log":                  []byte("# example.com/x\n./main.go:3:1: syntax error: non-declaration statement outside function body\n"),
		"trailing garbage":           append(append([]byte{}, parse...), "garbage\n"...),
		"two reports joined":         append(append([]byte{}, parse...), parse...),
		"unrecorded, joined":         append(append([]byte{}, unrecorded...), unrecorded...),
		"no final newline":           bytes.TrimRight(parse, "\n"),
		"a finding removed":          edited,
		"unrecorded":                 unrecorded,
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	good := map[string]string{"base": reports + "escape.json.gz", "head": reports + "parse.json.gz"}
	for _, n := range names {
		p := writeFile(t, "bad.json", cases[n])
		mustRefuse(t, n+" as base", p, good["head"])
		mustRefuse(t, n+" as head", good["base"], p)
		if n != "unrecorded" && n != "unrecorded, joined" {
			mustRefuse(t, n+" as head, -allow-unrecorded", "-allow-unrecorded", good["base"], p)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	mustRefuse(t, "missing file as base", missing, good["head"])
	mustRefuse(t, "missing file as head", good["base"], missing)
	mustRefuse(t, "directory as head", good["base"], t.TempDir())

	// The same checks apply when a side is piped in with "-". Include the
	// empty and cut cases explicitly, and the unrecorded one, whose missing
	// end marker must be caught there too.
	stdinCases := map[string][]byte{
		"empty stdin": {},
		"cut stdin":   parse[:len(parse)/2],
		"cut gzip":    gz(parse)[:5000],
		"unrecorded":  unrecorded,
	}
	for n, data := range stdinCases {
		for _, flags := range [][]string{nil, {"-fail"}, {"-json"}} {
			res := runStdin(t, data, append(append([]string{}, flags...), "-", good["head"])...)
			if res.code != 2 || res.stdout != "" || !strings.Contains(res.stderr, "nothing was compared") {
				t.Errorf("%s as base from stdin %v: exit %d, want 2 with nothing on stdout\nstderr: %s", n, flags, res.code, res.stderr)
			}
			res = runStdin(t, data, append(append([]string{}, flags...), good["base"], "-")...)
			if res.code != 2 || res.stdout != "" || !strings.Contains(res.stderr, "nothing was compared") {
				t.Errorf("%s as head from stdin %v: exit %d, want 2 with nothing on stdout\nstderr: %s", n, flags, res.code, res.stderr)
			}
		}
	}

	// A recorded report piped in with "-" is accepted on either side.
	res := runStdin(t, readReport(t, reports+"escape.json.gz"), "-", good["head"])
	if res.code != 0 || res.stdout == "" {
		t.Errorf("base from stdin: exit %d, want 0\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	res = runStdin(t, readReport(t, reports+"parse.json.gz"), good["base"], "-")
	if res.code != 0 || res.stdout == "" {
		t.Errorf("head from stdin: exit %d, want 0\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
}

func TestRefusesMismatchedScans(t *testing.T) {
	mustRefuse(t, "package level vs symbol level", reports+"parse-package-level.json.gz", reports+"parse.json.gz")
	mustRefuse(t, "symbol level vs package level", reports+"parse.json.gz", reports+"parse-package-level.json.gz")
	mustRefuse(t, "binary vs source", reports+"escape-binary.json.gz", reports+"parse.json.gz")
	mustRefuse(t, "different main modules", reports+"escape.json.gz", "../examples/real-projects/node_exporter-v1.8.0.json.gz")
	mustRefuse(t, "different main modules, reversed", "../examples/real-projects/node_exporter-v1.8.0.json.gz", reports+"parse.json.gz")
	// A package-level scan can't say what is called, so the default level
	// must not report "Nothing new" for it.
	pkg := reports + "parse-package-level.json.gz"
	for _, args := range [][]string{{pkg, pkg}, {"-level", "called", pkg, pkg}} {
		r := runTool(t, args...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "-level imported") {
			t.Errorf("%v: exit %d, want 2 with a hint to use -level imported\n%s%s", args, r.code, r.stdout, r.stderr)
		}
	}
	checkPair(t, pkg, pkg, 2)
	checkPair(t, pkg, pkg, 1)
}

func TestNotesFewerPackagesScanned(t *testing.T) {
	data := readReport(t, reports+"escape.json.gz")
	old := []byte(`"roots": [
      "example.com/linkcheck"
    ]`)
	if !bytes.Contains(data, old) {
		t.Fatal("escape.json.gz has no roots list to change")
	}
	head := writeFile(t, "head.json", bytes.Replace(data, old, []byte(`"roots": [
      "example.com/linkcheck/other"
    ]`), 1))
	res := diffJSON(t, reports+"escape.json.gz", head)
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "didn't cover 1 of the packages") {
		t.Errorf("want a note about the package base scanned and head didn't, got %q", res.Notes)
	}
}

// messageEnds lists the byte offsets just after each top-level message.
func messageEnds(data []byte) []int {
	var ends []int
	for i := 0; ; {
		k := bytes.Index(data[i:], []byte("\n}\n"))
		if k < 0 {
			return ends
		}
		i += k + 3
		ends = append(ends, i)
	}
}

// cutPoints returns n evenly spaced offsets, the ends of the config, SBOM
// and progress messages, every message end from the first finding on, every
// tenth other message end, and the last few bytes.
func cutPoints(data []byte, n int) []int {
	pts := map[int]bool{}
	for i := 1; i <= n; i++ {
		pts[len(data)*i/(n+1)] = true
	}
	firstFinding := bytes.Index(data, []byte("{\n  \"finding\""))
	for i, e := range messageEnds(data) {
		if i < 4 || i%10 == 0 || e >= firstFinding {
			pts[e] = true
			pts[e-1] = true
		}
	}
	for _, d := range []int{1, 2, 3, 10} {
		pts[len(data)-d] = true
	}
	delete(pts, len(data))
	var out []int
	for p := range pts {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// TestRefusesCutReports cuts recorded reports at every message boundary and
// at many points in between, on each side in turn, plain and gzipped.
func TestRefusesCutReports(t *testing.T) {
	for _, c := range []struct{ base, head, cut string }{
		{"escape", "parse", "head"},
		{"escape", "parse", "base"},
		{"parse", "bump", "head"},
		{"parse", "bump", "base"},
		{"escape", "escape-again", "head"},
	} {
		base, head := reports+c.base+".json.gz", reports+c.head+".json.gz"
		victim := base
		if c.cut == "head" {
			victim = head
		}
		data := readReport(t, victim)
		dir := t.TempDir()
		pts := cutPoints(data, 60)
		for i, p := range pts {
			for _, zipped := range []bool{false, true} {
				if zipped && i%8 != 0 {
					continue
				}
				name := filepath.Join(dir, fmt.Sprintf("cut-%d.json", p))
				body := data[:p]
				if zipped {
					name += ".gz"
					body = gz(body)
				}
				if err := os.WriteFile(name, body, 0o644); err != nil {
					t.Fatal(err)
				}
				args := []string{"-fail", base, name}
				if c.cut == "base" {
					args = []string{"-fail", name, head}
				}
				r := runTool(t, args...)
				if r.code != 2 || r.stdout != "" {
					t.Errorf("%s->%s with the %s cut at %d of %d bytes (gzip %v): exit %d, want 2\n%s", c.base, c.head, c.cut, p, len(data), zipped, r.code, r.stdout)
				}
			}
		}
		// Cutting the gzip stream itself.
		raw, _ := os.ReadFile(victim)
		for _, p := range []int{10, len(raw) / 3, len(raw) / 2, len(raw) - 9, len(raw) - 1} {
			name := writeFile(t, "cutgz.json.gz", raw[:p])
			args := []string{"-fail", base, name}
			if c.cut == "base" {
				args = []string{"-fail", name, head}
			}
			if r := runTool(t, args...); r.code != 2 {
				t.Errorf("%s gzip cut at %d: exit %d, want 2", c.cut, p, r.code)
			}
		}
	}
}

// TestUnrecordedCuts checks what -allow-unrecorded still catches: every cut
// inside a message, every cut before govulncheck's check step, and every cut
// before all module findings are written.
func TestUnrecordedCuts(t *testing.T) {
	data := readReport(t, reports+"parse-unrecorded.json.gz")
	ends := map[int]bool{}
	for _, e := range messageEnds(data) {
		ends[e] = true
	}
	firstPkgOrSym := bytes.Index(data, []byte("\"package\": \"golang.org/x/net/html\"\n      }\n    ]"))
	dir := t.TempDir()
	for _, p := range cutPoints(data, 100) {
		if ends[p] && p > firstPkgOrSym {
			continue // a cut between two findings after the module findings: the documented gap
		}
		name := filepath.Join(dir, "cut.json")
		os.WriteFile(name, data[:p], 0o644)
		r := runTool(t, "-fail", "-allow-unrecorded", reports+"escape-unrecorded.json.gz", name)
		if r.code != 2 || r.stdout != "" {
			t.Errorf("cut at %d of %d (message end %v): exit %d, want 2\n%s", p, len(data), ends[p], r.code, r.stdout)
		}
	}
}

// TestHeadStoppedBeforeCalls builds what a govulncheck run killed during its
// call analysis leaves: every finding up to the first symbol finding.
func TestHeadStoppedBeforeCalls(t *testing.T) {
	data := readReport(t, reports+"parse-unrecorded.json.gz")
	var cut int
	for _, e := range messageEnds(data) {
		if bytes.Contains(data[e:min(e+400, len(data))], []byte(`"function"`)) {
			cut = e
			break
		}
	}
	if cut == 0 {
		t.Fatal("no symbol finding in parse-unrecorded.json.gz")
	}
	head := writeFile(t, "stopped.json", data[:cut])
	mustRefuse(t, "head stopped before call analysis", "-allow-unrecorded", reports+"parse-unrecorded.json.gz", head)
	r := runTool(t, "-allow-unrecorded", "-assume-complete", "-json", reports+"parse-unrecorded.json.gz", head)
	if r.code != 0 {
		t.Errorf("-assume-complete: exit %d, want 0\n%s", r.code, r.stderr)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---- -record ----

func TestRecord(t *testing.T) {
	src := reports + "parse-unrecorded.json.gz"
	full := readReport(t, src)
	dir := t.TempDir()
	rec := func(out string, env ...string) runResult {
		return runEnv(t, env, "-record", out, "-govulncheck", fake, "./...")
	}

	out := filepath.Join(dir, "head.json")
	if r := rec(out, "FAKE_REPORT="+src); r.code != 0 {
		t.Fatalf("record: exit %d\n%s", r.code, r.stderr)
	}
	outGz := filepath.Join(dir, "head.json.gz")
	if r := rec(outGz, "FAKE_REPORT="+src); r.code != 0 {
		t.Fatalf("record .gz: exit %d\n%s", r.code, r.stderr)
	}
	for _, f := range []string{out, outGz} {
		got := readReport(t, f)
		if !bytes.HasPrefix(got, full) || !bytes.Contains(got[len(full):], []byte("govulndiff: govulncheck exited with status 0")) {
			t.Errorf("%s: want the report followed by the end marker", f)
		}
		checkPair(t, reports+"escape.json.gz", f, 3)
	}

	refused := []struct {
		name string
		env  []string
	}{
		{"exit 1", []string{"FAKE_REPORT=" + src, "FAKE_EXIT=1"}},
		{"exit 3", []string{"FAKE_REPORT=" + src, "FAKE_EXIT=3"}},
		{"killed (137)", []string{"FAKE_REPORT=" + src, "FAKE_CUT=200000", "FAKE_EXIT=137"}},
		{"no output", nil},
		{"failed build", []string{"FAKE_REPORT=" + reports + "failed-build.json", "FAKE_EXIT=1"}},
		{"failed build, exit 0", []string{"FAKE_REPORT=" + reports + "failed-build.json"}},
		{"text output", []string{"FAKE_REPORT=" + reports + "parse-text.txt"}},
		{"cut inside a message, exit 0", []string{"FAKE_REPORT=" + src, "FAKE_CUT=300000"}},
		{"already recorded", []string{"FAKE_REPORT=" + reports + "parse.json.gz"}},
	}
	for _, c := range refused {
		p := filepath.Join(dir, "refused.json")
		r := rec(p, c.env...)
		if r.code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", c.name, r.code, r.stderr)
		}
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s: %s was written", c.name, p)
			os.Remove(p)
		}
	}
	// A recorded file is not overwritten by a failed run.
	if r := rec(out, "FAKE_REPORT="+src, "FAKE_EXIT=1"); r.code != 2 {
		t.Errorf("failed run over an existing file: exit %d", r.code)
	}
	checkPair(t, reports+"escape.json.gz", out, 3)

	for _, a := range []string{"-format", "-format=text", "-json"} {
		r := runEnv(t, nil, "-record", filepath.Join(dir, "x.json"), "-govulncheck", fake, "--", a, "./...")
		if r.code != 2 {
			t.Errorf("-record with %s: exit %d, want 2", a, r.code)
		}
	}
	r := runEnv(t, nil, "-record", filepath.Join(dir, "x.json"), "-govulncheck", filepath.Join(dir, "no-such-govulncheck"), "./...")
	if r.code != 2 {
		t.Errorf("missing govulncheck: exit %d, want 2", r.code)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"one.json"}, {"a", "b", "c"}, {"-level", "sometimes", "a", "b"}, {"-nosuchflag"}} {
		if r := runTool(t, args...); r.code != 2 || r.stdout != "" {
			t.Errorf("%v: exit %d, want 2 with nothing on stdout", args, r.code)
		}
	}
	if r := runTool(t, "-version"); r.code != 0 || r.stdout != "govulndiff 0.1.0\n" {
		t.Errorf("-version: %q", r.stdout)
	}
}

// ---- README ----

type readmeExample struct {
	line      int
	cmd, want string
}

func readmeExamples(t *testing.T) []readmeExample {
	data, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	var examples []readmeExample
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "    $ ") {
			continue
		}
		ex := readmeExample{line: i + 1, cmd: strings.TrimPrefix(lines[i], "    $ ")}
		var out []string
		j := i + 1
		for ; j < len(lines); j++ {
			l := lines[j]
			if strings.HasPrefix(l, "    $ ") || (l != "" && !strings.HasPrefix(l, "    ")) {
				break
			}
			out = append(out, strings.TrimPrefix(l, "    "))
		}
		for len(out) > 0 && out[len(out)-1] == "" {
			out = out[:len(out)-1]
		}
		ex.want = strings.Join(out, "\n")
		examples = append(examples, ex)
		i = j - 1
	}
	return examples
}

func TestReadmeExamples(t *testing.T) {
	examples := readmeExamples(t)
	if len(examples) < 4 {
		t.Fatalf("only %d README examples found", len(examples))
	}
	for _, ex := range examples {
		t.Run(fmt.Sprintf("line%d", ex.line), func(t *testing.T) {
			cmd := exec.Command("sh", "-c", ex.cmd)
			cmd.Dir = ".."
			cmd.Env = baseEnv
			out, _ := cmd.CombinedOutput()
			got := strings.TrimRight(string(out), "\n")
			if got != ex.want {
				t.Errorf("README line %d: %s\n--- got ---\n%s\n--- want ---\n%s", ex.line, ex.cmd, got, ex.want)
			}
		})
	}
}
