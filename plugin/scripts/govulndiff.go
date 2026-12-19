// Command govulndiff compares two govulncheck JSON reports, one for the base
// of a change and one for its head, and lists the vulnerabilities that the
// head reaches and the base didn't. It checks that both reports are complete
// govulncheck output before comparing them, and refuses with exit code 2
// when they aren't.
//
// Usage:
//
//	govulndiff [-fail] [-json] [-level called|imported|required] [-assume-complete] base.json head.json
//
// It uses only the standard library, so `go run govulndiff.go` works with no
// setup.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const version = "0.1.0"

// Levels of a finding, from govulncheck's module, package and symbol
// findings.
const (
	levelNone     = 0
	levelRequired = 1 // the module is required at an affected version
	levelImported = 2 // a vulnerable package is imported
	levelCalled   = 3 // a vulnerable function is called
)

var levelNames = []string{"not reported", "required", "imported", "called"}

func levelName(l int) string { return levelNames[l] }

// ---- govulncheck's JSON protocol (v1) ----

type config struct {
	ProtocolVersion string `json:"protocol_version"`
	ScannerName     string `json:"scanner_name"`
	ScannerVersion  string `json:"scanner_version"`
	DB              string `json:"db"`
	DBLastModified  string `json:"db_last_modified"`
	GoVersion       string `json:"go_version"`
	ScanLevel       string `json:"scan_level"`
	ScanMode        string `json:"scan_mode"`
}

type sbomModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

type sbom struct {
	GoVersion string       `json:"go_version"`
	Modules   []sbomModule `json:"modules"`
	Roots     []string     `json:"roots"`
}

type progress struct {
	Message string `json:"message"`
}

type osvEntry struct {
	ID        string   `json:"id"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

type position struct {
	Filename string `json:"filename"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}

type frame struct {
	Module   string    `json:"module"`
	Version  string    `json:"version"`
	Package  string    `json:"package"`
	Function string    `json:"function"`
	Receiver string    `json:"receiver"`
	Position *position `json:"position"`
}

type finding struct {
	OSV          string   `json:"osv"`
	FixedVersion string   `json:"fixed_version"`
	Trace        []*frame `json:"trace"`
}

// ---- a loaded report ----

type vuln struct {
	OSV      string
	Module   string
	Version  string
	Fixed    string
	Level    int
	Packages map[string]bool
	Symbols  map[string]string // symbol -> "called from X at file:line"
}

type report struct {
	Name        string
	Config      config
	Modules     map[string]string // module path -> version
	Roots       []string
	MainModule  string // the first SBOM module, which govulncheck lists first
	OSVs        map[string]*osvEntry
	Vulns       map[string]*vuln // key: osv + " " + module
	Findings    int
	LevelCounts [4]int
	Recorded    bool // ends with the marker that -record writes
}

// endMarker is the progress message that -record appends after govulncheck
// exits with status 0. Progress messages are informational in govulncheck's
// protocol, so other readers of the report ignore it.
const endMarker = "govulndiff: govulncheck exited with status 0"

func key(osv, module string) string { return osv + " " + module }

// errUntrusted is an input that can't be compared.
type errUntrusted struct{ msg string }

func (e *errUntrusted) Error() string { return e.msg }

func untrusted(format string, args ...any) error {
	return &errUntrusted{fmt.Sprintf(format, args...)}
}

// load reads and checks one govulncheck JSON report. A name of "-" reads
// that side from standard input, so a pipeline can feed a report in.
func load(name string) (*report, error) {
	var data []byte
	var err error
	if name == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(name)
	}
	if err != nil {
		return nil, untrusted("can't read it: %v", err)
	}
	return parse(name, data)
}

func parse(name string, data []byte) (*report, error) {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, untrusted("it looks gzipped but can't be read: %v", err)
		}
		data, err = io.ReadAll(zr)
		if err != nil {
			return nil, untrusted("its gzip data is cut off or corrupt: %v", err)
		}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, untrusted("it is empty. govulncheck writes at least a config message, so the scan didn't run or its output went elsewhere")
	}
	if hint := textHint(data); hint != "" {
		return nil, untrusted("%s", hint)
	}

	r := &report{
		Name:    name,
		Modules: map[string]string{},
		OSVs:    map[string]*osvEntry{},
		Vulns:   map[string]*vuln{},
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	n := 0
	var findings []*finding
	sawConfig, sawSBOM, sawCheck := false, false, false
	for {
		if r.Recorded {
			if dec.More() {
				return nil, untrusted("it has more messages after govulndiff's end marker, so it may be two reports joined together")
			}
		}
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if err == io.EOF {
			break
		}
		if err != nil {
			if n == 0 {
				return nil, untrusted("it isn't govulncheck JSON output (%v). Run govulncheck with -format json", err)
			}
			return nil, untrusted("it is cut off or corrupt after %d messages: %v", n, err)
		}
		n++
		var msg map[string]json.RawMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			return nil, untrusted("message %d is not a JSON object, so this isn't govulncheck JSON output", n)
		}
		if n == 1 {
			if _, ok := msg["runs"]; ok {
				return nil, untrusted("it is SARIF (govulncheck -format sarif). govulndiff reads -format json")
			}
			if _, ok := msg["@context"]; ok {
				return nil, untrusted("it is OpenVEX (govulncheck -format openvex). govulndiff reads -format json")
			}
		}
		if len(msg) != 1 {
			return nil, untrusted("message %d has %d fields; govulncheck messages have exactly one", n, len(msg))
		}
		for k, v := range msg {
			switch k {
			case "config":
				if n != 1 {
					return nil, untrusted("message %d is a second config; a govulncheck report has one, first", n)
				}
				if err := json.Unmarshal(v, &r.Config); err != nil {
					return nil, untrusted("its config message can't be read: %v", err)
				}
				sawConfig = true
			case "SBOM":
				if sawSBOM {
					return nil, untrusted("it has two SBOM messages, so it may be two reports joined together")
				}
				var s sbom
				if err := json.Unmarshal(v, &s); err != nil {
					return nil, untrusted("its SBOM message can't be read: %v", err)
				}
				for _, m := range s.Modules {
					r.Modules[m.Path] = m.Version
					if r.MainModule == "" {
						r.MainModule = m.Path
					}
				}
				r.Roots = s.Roots
				if r.Config.GoVersion == "" {
					r.Config.GoVersion = s.GoVersion
				}
				sawSBOM = true
			case "progress":
				var p progress
				if err := json.Unmarshal(v, &p); err != nil {
					return nil, untrusted("progress message %d can't be read: %v", n, err)
				}
				if strings.HasPrefix(p.Message, "Checking the ") && strings.Contains(p.Message, " against the vulnerabilities") {
					sawCheck = true
				}
				if p.Message == endMarker {
					r.Recorded = true
				}
			case "osv":
				var e osvEntry
				if err := json.Unmarshal(v, &e); err != nil {
					return nil, untrusted("osv message %d can't be read: %v", n, err)
				}
				if e.ID == "" {
					return nil, untrusted("osv message %d has no id", n)
				}
				r.OSVs[e.ID] = &e
			case "finding":
				var f finding
				if err := json.Unmarshal(v, &f); err != nil {
					return nil, untrusted("finding message %d can't be read: %v", n, err)
				}
				findings = append(findings, &f)
			default:
				return nil, untrusted("message %d is %q, which isn't part of govulncheck's JSON protocol", n, k)
			}
		}
		if !sawConfig {
			return nil, untrusted("its first message isn't a config message, so it isn't a whole govulncheck report")
		}
	}
	if data[len(data)-1] != '\n' {
		return nil, untrusted("it doesn't end with a newline, as govulncheck's output does, so it looks cut off")
	}

	c := r.Config
	if !strings.HasPrefix(c.ProtocolVersion, "v1.") {
		return nil, untrusted("its protocol version is %q; govulndiff reads version v1", c.ProtocolVersion)
	}
	switch c.ScanLevel {
	case "module", "package", "symbol":
	case "":
		return nil, untrusted("its config has no scan_level. Use govulncheck v1.1.4 or newer")
	default:
		return nil, untrusted("its scan level %q is unknown", c.ScanLevel)
	}
	switch c.ScanMode {
	case "source", "binary":
	default:
		return nil, untrusted("its scan mode is %q; only source and binary scans have findings to compare", c.ScanMode)
	}
	if !sawSBOM {
		return nil, untrusted("it has no SBOM message. Either govulncheck stopped before it loaded the code (a build error, a missing module) or it comes from govulncheck older than v1.1.4, which has no SBOM")
	}
	if !sawCheck {
		return nil, untrusted("it stops before govulncheck's \"Checking the code against the vulnerabilities\" step, so the scan didn't finish")
	}
	if len(r.Modules) == 0 {
		return nil, untrusted("its SBOM lists no modules")
	}

	r.Findings = len(findings)
	for i, f := range findings {
		if f.OSV == "" || len(f.Trace) == 0 || f.Trace[0] == nil || f.Trace[0].Module == "" {
			return nil, untrusted("finding %d has no vulnerability id or no trace", i+1)
		}
		if r.OSVs[f.OSV] == nil {
			return nil, untrusted("finding %d is for %s, but the report has no osv entry for it", i+1, f.OSV)
		}
		top := f.Trace[0]
		lvl := levelRequired
		if top.Function != "" {
			lvl = levelCalled
		} else if top.Package != "" {
			lvl = levelImported
		}
		k := key(f.OSV, top.Module)
		v := r.Vulns[k]
		if v == nil {
			if lvl != levelRequired {
				return nil, untrusted("%s in %s has a %s finding but no module finding before it; govulncheck reports the module first, so the report was edited or reordered", f.OSV, top.Module, levelName(lvl))
			}
			v = &vuln{OSV: f.OSV, Module: top.Module, Version: top.Version, Fixed: f.FixedVersion, Packages: map[string]bool{}, Symbols: map[string]string{}}
			r.Vulns[k] = v
		}
		if lvl > v.Level {
			v.Level = lvl
		}
		if top.Package != "" {
			v.Packages[top.Package] = true
		}
		if lvl == levelCalled {
			sym := symbolName(top)
			if _, ok := v.Symbols[sym]; !ok {
				v.Symbols[sym] = callSite(f.Trace)
			}
		}
	}

	// Every vulnerability that affects a required module version gets a
	// module finding, at every scan level. A report missing one of them was
	// cut off while govulncheck was writing findings, or edited.
	var missing []string
	for k := range expectedModuleFindings(r) {
		if r.Vulns[k] == nil {
			id, mod, _ := strings.Cut(k, " ")
			missing = append(missing, id+" ("+mod+"@"+r.Modules[mod]+")")
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, untrusted("it lists %d vulnerabilities that affect required module versions but has no finding for them, such as %s. The report is cut off or edited", len(missing), missing[0])
	}
	for _, v := range r.Vulns {
		r.LevelCounts[v.Level]++
	}
	return r, nil
}

// expectedModuleFindings lists the vulnerabilities, as keys, that affect a
// module at the version the report's SBOM gives. govulncheck writes a module
// finding for each of them.
func expectedModuleFindings(r *report) map[string]bool {
	want := map[string]bool{}
	for id, e := range r.OSVs {
		if e.Withdrawn != "" {
			continue
		}
		for mod, ver := range r.Modules {
			// Skip the main module's "" or "(devel)": govulncheck has no
			// version to check it against.
			if (strings.HasPrefix(ver, "v") || strings.HasPrefix(ver, "go")) && affects(e, mod, ver) {
				want[key(id, mod)] = true
			}
		}
	}
	return want
}

// textHint recognizes govulncheck's text output and build errors.
func textHint(data []byte) string {
	s := string(data)
	if len(s) > 4096 {
		s = s[:4096]
	}
	t := strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(t, "=== Symbol Results") || strings.HasPrefix(t, "=== Package Results") || strings.HasPrefix(t, "=== Module Results") ||
		strings.HasPrefix(t, "No vulnerabilities found") || strings.HasPrefix(t, "Scanning your code") || strings.HasPrefix(t, "Your code is affected"):
		return "it is govulncheck's text output. Run govulncheck with -format json"
	case strings.HasPrefix(t, "govulncheck:"):
		line := strings.SplitN(t, "\n", 2)[0]
		return "it holds a govulncheck error instead of a report: " + line
	}
	return ""
}

func symbolName(f *frame) string {
	pkg := path.Base(f.Package)
	if f.Receiver != "" {
		return pkg + "." + strings.TrimPrefix(f.Receiver, "*") + "." + f.Function
	}
	return pkg + "." + f.Function
}

func frameName(f *frame) string {
	name := symbolName(f)
	if f.Position != nil && f.Position.Filename != "" && f.Position.Line > 0 {
		return fmt.Sprintf("%s at %s:%d:%d", name, f.Position.Filename, f.Position.Line, f.Position.Column)
	}
	return name
}

// callSite describes where the vulnerable symbol is called from: the frame
// after it in the trace, and the entry point when that is further away.
func callSite(trace []*frame) string {
	if len(trace) < 2 || trace[1] == nil || trace[1].Function == "" {
		return ""
	}
	s := "called from " + frameName(trace[1])
	if len(trace) > 2 {
		last := trace[len(trace)-1]
		if last != nil && last.Function != "" {
			s += ", entry " + symbolName(last)
		}
	}
	return s
}

// ---- versions ----

// affects reports whether the OSV entry covers module mod at version ver.
func affects(e *osvEntry, mod, ver string) bool {
	for _, a := range e.Affected {
		if a.Package.Name != mod || (a.Package.Ecosystem != "" && a.Package.Ecosystem != "Go") {
			continue
		}
		for _, rg := range a.Ranges {
			if rg.Type != "SEMVER" {
				continue
			}
			if inRange(ver, rg.Events) {
				return true
			}
		}
	}
	return false
}

func inRange(ver string, events []map[string]string) bool {
	type ev struct {
		v     string
		fixed bool
	}
	var evs []ev
	for _, e := range events {
		if x, ok := e["introduced"]; ok {
			evs = append(evs, ev{v: x})
		}
		if x, ok := e["fixed"]; ok {
			evs = append(evs, ev{v: x, fixed: true})
		}
	}
	sort.SliceStable(evs, func(i, j int) bool { return compareVersions(evs[i].v, evs[j].v) < 0 })
	in := false
	for _, e := range evs {
		if compareVersions(ver, e.v) >= 0 {
			in = !e.fixed
		}
	}
	return in
}

type semver struct {
	major, minor, patch int
	pre                 string
}

func parseVersion(v string) semver {
	if strings.HasPrefix(v, "go") {
		v = goToSemver(v)
	}
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var s semver
	if i := strings.IndexByte(v, '-'); i >= 0 {
		s.pre = v[i+1:]
		v = v[:i]
	}
	parts := strings.SplitN(v, ".", 3)
	nums := []*int{&s.major, &s.minor, &s.patch}
	for i, p := range parts {
		n, _ := strconv.Atoi(p)
		*nums[i] = n
	}
	return s
}

// goToSemver turns a Go release name, as binary scans report the standard
// library's version, into a semantic version: go1.22 is 1.22.0 and
// go1.22rc1 is 1.22.0-rc.1.
func goToSemver(v string) string {
	v = strings.TrimPrefix(v, "go")
	pre := ""
	for _, tag := range []string{"rc", "beta"} {
		if i := strings.Index(v, tag); i >= 0 {
			pre = "-" + tag + "." + v[i+len(tag):]
			v = v[:i]
			break
		}
	}
	if strings.Count(v, ".") == 1 {
		v += ".0"
	}
	return v + pre
}

// compareVersions compares semantic versions with or without a leading v.
// "0" is the lowest version, as in OSV's introduced events.
func compareVersions(a, b string) int {
	if a == "0" || b == "0" {
		switch {
		case a == b:
			return 0
		case a == "0":
			return -1
		}
		return 1
	}
	x, y := parseVersion(a), parseVersion(b)
	for _, d := range [][2]int{{x.major, y.major}, {x.minor, y.minor}, {x.patch, y.patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case x.pre == y.pre:
		return 0
	case x.pre == "":
		return 1
	case y.pre == "":
		return -1
	}
	return comparePre(x.pre, y.pre)
}

func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] == bs[i] {
			continue
		}
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		switch {
		case aerr == nil && berr == nil:
			if an < bn {
				return -1
			}
			return 1
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		case as[i] < bs[i]:
			return -1
		default:
			return 1
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// ---- comparison ----

type change struct {
	OSV       string   `json:"osv"`
	Aliases   []string `json:"aliases,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Module    string   `json:"module"`
	Version   string   `json:"version,omitempty"`
	Fixed     string   `json:"fixed_version,omitempty"`
	Base      string   `json:"base"`
	Head      string   `json:"head"`
	Calls     []string `json:"calls,omitempty"`
	NewCalls  []string `json:"new_calls,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	NotInBase bool     `json:"not_in_base_database,omitempty"`
}

type side struct {
	File           string `json:"file"`
	Scanner        string `json:"scanner"`
	GoVersion      string `json:"go_version"`
	DBLastModified string `json:"db_last_modified"`
	ScanLevel      string `json:"scan_level"`
	ScanMode       string `json:"scan_mode"`
	Called         int    `json:"called"`
	Imported       int    `json:"imported"`
	Required       int    `json:"required"`
	Recorded       bool   `json:"recorded"`
}

type result struct {
	Base  side     `json:"base"`
	Head  side     `json:"head"`
	Level string   `json:"level"`
	Notes []string `json:"notes,omitempty"`
	New   []change `json:"new"`
	Gone  []change `json:"gone"`
	Both  []change `json:"in_both"`
}

func sideOf(r *report) side {
	return side{
		File:           r.Name,
		Scanner:        strings.TrimSpace(r.Config.ScannerName + " " + r.Config.ScannerVersion),
		GoVersion:      r.Config.GoVersion,
		DBLastModified: r.Config.DBLastModified,
		ScanLevel:      r.Config.ScanLevel,
		ScanMode:       r.Config.ScanMode,
		Called:         r.LevelCounts[levelCalled],
		Imported:       r.LevelCounts[levelImported],
		Required:       r.LevelCounts[levelRequired],
		Recorded:       r.Recorded,
	}
}

// checkPair refuses pairs that can't be compared, and reports that look like
// one scan stopped before its package or call analysis.
func checkPair(base, head *report, gate int, assumeComplete bool) []string {
	var errs []string
	if base.MainModule != head.MainModule {
		errs = append(errs, fmt.Sprintf("the reports are for different main modules (base %q, head %q), so one of them is probably the wrong file", base.MainModule, head.MainModule))
	}
	scanned := map[string]int{"module": levelRequired, "package": levelImported, "symbol": levelCalled}
	for _, r := range []*report{base, head} {
		if scanned[r.Config.ScanLevel] < gate {
			label := "base"
			if r == head {
				label = "head"
			}
			errs = append(errs, fmt.Sprintf("%s %s is a %s-level scan, which can't show what is %s. Compare with -level %s, or scan with -scan symbol", label, r.Name, r.Config.ScanLevel, levelName(gate), levelName(scanned[r.Config.ScanLevel])))
		}
	}
	if base.Config.ScanLevel != head.Config.ScanLevel {
		errs = append(errs, fmt.Sprintf("the reports were scanned at different levels (base %s, head %s). Scan both with the same -scan setting", base.Config.ScanLevel, head.Config.ScanLevel))
	}
	if base.Config.ScanMode != head.Config.ScanMode {
		errs = append(errs, fmt.Sprintf("the reports come from different scan modes (base %s, head %s)", base.Config.ScanMode, head.Config.ScanMode))
	}
	if len(errs) > 0 || assumeComplete {
		return errs
	}
	// Only the head is checked: a base cut short can only add findings to
	// "new", never hide one. compare adds a note for that case.
	if lvl, ov := missingPhase(head, base); ov != nil {
		what, step := "package-level (imported)", "import analysis"
		if lvl == levelCalled {
			what, step = "symbol-level (called)", "call analysis"
		}
		errs = append(errs, fmt.Sprintf("head %s has no %s findings at all, while base %s has them for vulnerabilities such as %s in %s@%s, which head still requires at the same version. That is what a govulncheck run stopped during %s looks like, for example after an out-of-memory kill. Rerun the scan, or pass -assume-complete if the change really removed them all", head.Name, what, base.Name, ov.OSV, ov.Module, ov.Version, step))
	}
	return errs
}

// missingPhase reports whether s has no findings at all at the package or
// symbol level while o has one for a vulnerability that s has at the level
// just below, at the same module version. It returns the missing level and
// an example from o.
func missingPhase(s, o *report) (int, *vuln) {
	for _, lvl := range []int{levelImported, levelCalled} {
		if lvl == levelImported && s.Config.ScanLevel == "module" || lvl == levelCalled && s.Config.ScanLevel != "symbol" {
			continue
		}
		if s.LevelCounts[lvl] > 0 || (lvl == levelImported && s.LevelCounts[levelCalled] > 0) {
			continue
		}
		var keys []string
		for k := range o.Vulns {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ov, sv := o.Vulns[k], s.Vulns[k]
			if ov.Level >= lvl && sv != nil && sv.Level == lvl-1 && sv.Version == ov.Version {
				return lvl, ov
			}
		}
	}
	return 0, nil
}

func compare(base, head *report, gate int) *result {
	res := &result{Base: sideOf(base), Head: sideOf(head), Level: levelName(gate), New: []change{}, Gone: []change{}, Both: []change{}}
	b, h := base.Config, head.Config
	if b.DBLastModified != h.DBLastModified {
		res.Notes = append(res.Notes, fmt.Sprintf("The scans used different database versions (base %s, head %s). Entries added in between can show as new without the change causing them; they are marked.", dateOf(b.DBLastModified), dateOf(h.DBLastModified)))
	}
	if b.GoVersion != h.GoVersion {
		res.Notes = append(res.Notes, fmt.Sprintf("The scans used different Go versions (base %s, head %s). Standard library findings follow the Go version.", b.GoVersion, h.GoVersion))
	}
	if b.ScannerVersion != h.ScannerVersion {
		res.Notes = append(res.Notes, fmt.Sprintf("The scans used different govulncheck versions (base %s, head %s).", b.ScannerVersion, h.ScannerVersion))
	}
	if added, removed := diffRoots(base.Roots, head.Roots); removed > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("Head's scan didn't cover %d of the packages base's scan covered (and covered %d new ones). If the change didn't delete them, the scans used different package patterns and findings in those packages weren't compared.", removed, added))
	} else if added > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("Head's scan covered %d packages base's scan didn't.", added))
	}

	if lvl, ov := missingPhase(base, head); ov != nil && !base.Recorded {
		res.Notes = append(res.Notes, fmt.Sprintf("Base has no %s findings at all. If the base scan was cut short, the findings below may not be new; %s is an example.", levelName(lvl), ov.OSV))
	}

	keys := map[string]bool{}
	for k := range base.Vulns {
		keys[k] = true
	}
	for k := range head.Vulns {
		keys[k] = true
	}
	for k := range keys {
		bv, hv := base.Vulns[k], head.Vulns[k]
		bl, hl := levelNone, levelNone
		if bv != nil {
			bl = bv.Level
		}
		if hv != nil {
			hl = hv.Level
		}
		ref := hv
		if ref == nil {
			ref = bv
		}
		c := change{OSV: ref.OSV, Module: ref.Module, Version: ref.Version, Fixed: ref.Fixed, Base: levelName(bl), Head: levelName(hl)}
		if e := head.OSVs[ref.OSV]; e != nil {
			c.Aliases, c.Summary = e.Aliases, e.Summary
		} else if e := base.OSVs[ref.OSV]; e != nil {
			c.Aliases, c.Summary = e.Aliases, e.Summary
		}
		switch {
		case hl >= gate && hl > bl:
			c.Calls = calls(hv, nil)
			if base.OSVs[ref.OSV] == nil {
				c.NotInBase = true
			}
			res.New = append(res.New, c)
		case bl >= gate && hl < bl:
			c.Version = bv.Version
			c.Fixed = bv.Fixed
			c.Calls = calls(bv, nil)
			c.Reason = goneReason(bv, hl, head)
			res.Gone = append(res.Gone, c)
		case bl >= gate && hl >= gate:
			c.Calls = calls(hv, nil)
			c.NewCalls = calls(hv, bv)
			res.Both = append(res.Both, c)
		}
	}
	for _, l := range [][]change{res.New, res.Gone, res.Both} {
		sort.Slice(l, func(i, j int) bool {
			if l[i].Module != l[j].Module {
				return l[i].Module < l[j].Module
			}
			return l[i].OSV < l[j].OSV
		})
	}
	return res
}

func dateOf(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	if ts == "" {
		return "unknown"
	}
	return ts
}

func diffRoots(a, b []string) (added, removed int) {
	in := map[string]int{}
	for _, r := range a {
		in[r] |= 1
	}
	for _, r := range b {
		in[r] |= 2
	}
	for _, v := range in {
		switch v {
		case 1:
			removed++
		case 2:
			added++
		}
	}
	return
}

// calls lists v's called symbols that aren't in old.
func calls(v, old *vuln) []string {
	if v == nil {
		return nil
	}
	var out []string
	for sym, site := range v.Symbols {
		if old != nil {
			if _, ok := old.Symbols[sym]; ok {
				continue
			}
		}
		if site != "" {
			out = append(out, sym+", "+site)
		} else {
			out = append(out, sym)
		}
	}
	sort.Strings(out)
	return out
}

func goneReason(bv *vuln, hl int, head *report) string {
	hver, ok := head.Modules[bv.Module]
	switch {
	case !ok:
		return "head doesn't require " + bv.Module
	case hver != bv.Version && hl == levelNone:
		return fmt.Sprintf("head requires %s %s, which this entry doesn't affect", bv.Module, hver)
	case hver != bv.Version:
		return fmt.Sprintf("head requires %s %s and is %s there", bv.Module, hver, levelName(hl))
	case hl == levelNone && head.OSVs[bv.OSV] == nil:
		return "head's report has no entry for it; its database may have dropped or withdrawn it"
	case hl == levelRequired:
		return "head no longer imports a vulnerable package; the module is still required at the same version"
	case hl == levelImported:
		return "head no longer calls a vulnerable function; the package is still imported at the same version"
	}
	return "head reports it as " + levelName(hl)
}

// ---- output ----

func printText(w io.Writer, res *result) {
	fmt.Fprintf(w, "govulndiff: %s -> %s\n", res.Base.File, res.Head.File)
	for _, s := range []struct {
		label string
		side  side
	}{{"base", res.Base}, {"head", res.Head}} {
		fmt.Fprintf(w, "  %s: %s, %s, database %s, %s scan: %d called, %d imported, %d required\n",
			s.label, s.side.Scanner, s.side.GoVersion, dateOf(s.side.DBLastModified), s.side.ScanLevel, s.side.Called, s.side.Imported, s.side.Required)
	}
	what := map[string]string{"called": "called", "imported": "imported or called", "required": "required, imported or called"}[res.Level]
	fmt.Fprintf(w, "  compared: vulnerabilities %s (-level %s)\n", what, res.Level)
	for _, s := range []struct {
		label string
		side  side
	}{{"base", res.Base}, {"head", res.Head}} {
		if !s.side.Recorded {
			fmt.Fprintf(w, "  note: %s wasn't written by -record (-allow-unrecorded), so a scan that stopped between two messages can't be ruled out.\n", s.label)
		}
	}
	for _, n := range res.Notes {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
	fmt.Fprintln(w)

	if len(res.New) == 0 {
		fmt.Fprintf(w, "Nothing new: head has no vulnerability %s that base didn't have at that level.\n", what)
	} else {
		fmt.Fprintf(w, "%d new in head\n", len(res.New))
		for _, c := range res.New {
			fmt.Fprintln(w)
			state := "new, " + c.Head
			if c.Base != levelName(levelNone) {
				state = fmt.Sprintf("now %s, was %s", c.Head, c.Base)
			}
			printChange(w, c, state)
			if c.NotInBase {
				fmt.Fprintln(w, "  The base scan's database didn't have this entry, so the base may have had it too. Rescan the base with the same database to tell.")
			}
		}
	}
	if len(res.Gone) > 0 {
		fmt.Fprintf(w, "\n%d gone in head\n", len(res.Gone))
		for _, c := range res.Gone {
			fmt.Fprintln(w)
			printChange(w, c, fmt.Sprintf("was %s, now %s", c.Base, c.Head))
			fmt.Fprintf(w, "  %s\n", c.Reason)
		}
	}
	if len(res.Both) > 0 {
		fmt.Fprintf(w, "\n%d %s in both\n", len(res.Both), res.Level)
		var mods []string
		byMod := map[string][]string{}
		for _, c := range res.Both {
			m := c.Module
			if c.Version != "" {
				m += " " + c.Version
			}
			if byMod[m] == nil {
				mods = append(mods, m)
			}
			byMod[m] = append(byMod[m], c.OSV)
		}
		for _, m := range mods {
			fmt.Fprintf(w, "  %s: %s\n", m, strings.Join(byMod[m], ", "))
		}
		for _, c := range res.Both {
			for _, nc := range c.NewCalls {
				fmt.Fprintf(w, "  %s also calls %s\n", c.OSV, nc)
			}
		}
	}
}

// maxCalls is how many calls the text output shows for one vulnerability.
const maxCalls = 3

func printChange(w io.Writer, c change, state string) {
	mod := c.Module
	if c.Version != "" {
		mod += " " + c.Version
	}
	fix := "no fixed version"
	if c.Fixed != "" {
		fix = "fixed in " + c.Fixed
	}
	id := c.OSV
	if len(c.Aliases) > 0 {
		id += " (" + strings.Join(c.Aliases, ", ") + ")"
	}
	fmt.Fprintf(w, "%s  %s  %s, %s\n", id, state, mod, fix)
	if c.Summary != "" {
		fmt.Fprintf(w, "  %s\n", c.Summary)
	}
	for i, call := range c.Calls {
		if i == maxCalls && len(c.Calls) > maxCalls+1 {
			fmt.Fprintf(w, "  and %d more calls (-json lists them all)\n", len(c.Calls)-maxCalls)
			break
		}
		fmt.Fprintf(w, "  %s\n", call)
	}
}

// ---- recording ----

// runRecord runs govulncheck, checks that it exited with status 0 and wrote
// a whole report, and saves the report with endMarker appended. Nothing is
// written when either check fails.
func runRecord(out, govulncheck string, args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "-json" || a == "--json" || strings.HasPrefix(a, "-format") || strings.HasPrefix(a, "--format") {
			fmt.Fprintf(stderr, "govulndiff: -record adds -format json itself; remove %s\n", a)
			return 2
		}
	}
	if len(args) == 0 {
		args = []string{"./..."}
	}
	cmd := exec.Command(govulncheck, append([]string{"-format", "json"}, args...)...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "govulndiff: %s failed (%v); %s was not written\n", govulncheck, err, out)
		return 2
	}
	data := buf.Bytes()
	r, err := parse(out, data)
	if err != nil {
		fmt.Fprintf(stderr, "govulndiff: %s exited with status 0 but its output can't be used: %v; %s was not written\n", govulncheck, err, out)
		return 2
	}
	if r.Recorded {
		fmt.Fprintf(stderr, "govulndiff: %s already wrote govulndiff's end marker; %s was not written\n", govulncheck, out)
		return 2
	}
	marker, _ := json.MarshalIndent(map[string]any{"progress": progress{Message: endMarker}}, "", "  ")
	data = append(append(data, marker...), '\n')
	if strings.HasSuffix(out, ".gz") {
		var zb bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&zb, gzip.BestCompression)
		zw.Write(data)
		zw.Close()
		data = zb.Bytes()
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".govulndiff-*")
	if err == nil {
		err = tmp.Chmod(0o644)
		if err == nil {
			_, err = tmp.Write(data)
		}
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp.Name(), out)
		}
		if err != nil {
			os.Remove(tmp.Name())
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "govulndiff: can't write %s: %v\n", out, err)
		return 2
	}
	fmt.Fprintf(stdout, "govulndiff: wrote %s: %s, %s scan, %d called, %d imported, %d required\n",
		out, strings.TrimSpace(r.Config.ScannerName+" "+r.Config.ScannerVersion), r.Config.ScanLevel,
		r.LevelCounts[levelCalled], r.LevelCounts[levelImported], r.LevelCounts[levelRequired])
	return 0
}

// ---- main ----

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("govulndiff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fail := fs.Bool("fail", false, "exit 1 when head has new findings")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	level := fs.String("level", "called", "lowest level to compare: called, imported or required")
	assume := fs.Bool("assume-complete", false, "don't refuse a head report that has no package-level or no symbol-level findings while the base has them")
	allowUnrecorded := fs.Bool("allow-unrecorded", false, "compare reports that weren't written by -record, accepting that a scan cut off between two messages can't be detected")
	record := fs.String("record", "", "run govulncheck -format json with the remaining arguments and save its report to `file`, with an end marker, if it succeeds")
	govulncheck := fs.String("govulncheck", "govulncheck", "the govulncheck command -record runs")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: govulndiff [-fail] [-json] [-level called|imported|required] [-assume-complete] [-allow-unrecorded] base.json head.json")
		fmt.Fprintln(stderr, "       use - for base.json or head.json to read that side from standard input")
		fmt.Fprintln(stderr, "       govulndiff -record file.json [-govulncheck cmd] [--] [govulncheck arguments, such as ./...]")
		fmt.Fprintln(stderr, "Compares two govulncheck -format json reports and lists what head reaches that base didn't.")
		fmt.Fprintln(stderr, "Exit codes: 0 done, 1 with -fail when head has new findings, 2 when the reports can't be compared.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "govulndiff", version)
		return 0
	}
	gate := map[string]int{"called": levelCalled, "imported": levelImported, "required": levelRequired}[*level]
	if gate == 0 {
		fmt.Fprintf(stderr, "govulndiff: -level must be called, imported or required, not %q\n", *level)
		return 2
	}
	if *record != "" {
		return runRecord(*record, *govulncheck, fs.Args(), stdout, stderr)
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 2
	}
	var reports [2]*report
	var problems []string
	for i, name := range fs.Args() {
		label := [2]string{"base", "head"}[i]
		r, err := load(name)
		if err != nil {
			var u *errUntrusted
			if !errors.As(err, &u) {
				problems = append(problems, fmt.Sprintf("%s %s: %v", label, name, err))
			} else {
				problems = append(problems, fmt.Sprintf("%s %s: %s", label, name, u.msg))
			}
			continue
		}
		recordName := name
		if name == "-" {
			recordName = "report.json"
		}
		if !r.Recorded && !*allowUnrecorded {
			problems = append(problems, fmt.Sprintf("%s %s: it wasn't written by govulndiff -record, so a govulncheck run that stopped between two messages can't be ruled out (its JSON has no end marker). Write it with: govulndiff -record %s ./... (or pass -allow-unrecorded to accept that risk)", label, name, recordName))
			continue
		}
		reports[i] = r
	}
	if len(problems) == 0 {
		problems = checkPair(reports[0], reports[1], gate, *assume)
	}
	if len(problems) > 0 {
		fmt.Fprintln(stderr, "govulndiff: nothing was compared, because the reports can't be trusted:")
		for _, p := range problems {
			fmt.Fprintf(stderr, "  %s\n", p)
		}
		return 2
	}
	res := compare(reports[0], reports[1], gate)
	if *asJSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(stderr, "govulndiff:", err)
			return 2
		}
		stdout.Write(buf.Bytes())
	} else {
		// One write, so a reader that stops early (such as head) doesn't
		// cut the output off midway with a broken pipe.
		var buf bytes.Buffer
		printText(&buf, res)
		stdout.Write(buf.Bytes())
	}
	if *fail && len(res.New) > 0 {
		return 1
	}
	return 0
}
