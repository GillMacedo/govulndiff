# govulndiff: show which Go vulnerabilities a pull request makes reachable, from two govulncheck reports

[![CI](https://github.com/GillMacedo/govulndiff/actions/workflows/ci.yml/badge.svg)](https://github.com/GillMacedo/govulndiff/actions/workflows/ci.yml) [![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**A Claude Code skill and Go CLI for Go teams that run `govulncheck` in CI and want to block only the vulnerabilities a change adds. `govulndiff` compares the govulncheck JSON report of the base branch with the report of the pull request and lists each vulnerability the head calls, imports or requires that the base didn't, with the call site, plus the ones the change fixed and why. It refuses empty, cut off, failed or mismatched reports with exit code 2 instead of calling them clean.**

On a repository with old findings, `govulncheck ./...` fails every pull request until all of them are fixed, so teams turn it off or add `|| true`. `govulncheck -format json` exits 0 even when vulnerable code is called, so a CI step that saves the JSON doesn't gate anything either. govulncheck has no baseline or ignore option. `govulndiff` reads two reports and answers the question a reviewer has: did this change make a known vulnerability reachable?

It also checks that each report is whole. govulncheck's JSON is a stream of messages with no end marker, so a scan killed partway through (for example by the out-of-memory kills reported in golang/go#79053) leaves a file that parses and simply has fewer findings. `govulndiff -record` runs govulncheck, keeps the report only if govulncheck exits with status 0, and appends an end marker that the comparison then requires.

## What you can ask Claude

- "Does this PR make any new Go vulnerability reachable compared to main?"
- "Compare these two govulncheck JSON files and tell me what changed."
- "This Dependabot bump of golang.org/x/net: which vulnerabilities does it actually fix for us?"
- "Add a CI step that fails only on vulnerabilities the pull request introduces, not old ones."
- "Why does govulndiff say my report can't be trusted?"

## Install

As a Claude Code plugin:

    claude plugin marketplace add GillMacedo/govulndiff
    claude plugin install govulndiff@govulndiff-marketplace

Or as a CLI with Go 1.22 or newer. It has no dependencies. In a clone:

    go build -o govulndiff ./plugin/scripts

You also need govulncheck v1.1.4 or newer to make reports: `go install golang.org/x/vuln/cmd/govulncheck@latest`.

## How to use it

Record a report for the base and one for the head, then compare them:

    git worktree add ../base origin/main
    (cd ../base && govulndiff -record ../base.json ./...)
    govulndiff -record ../head.json ./...
    govulndiff -fail ../base.json ../head.json

`-record FILE` runs `govulncheck -format json` with the arguments that follow (`./...` by default; put `--` before govulncheck flags such as `-- -C svc ./...`), checks that govulncheck exited with status 0 and wrote a whole report, and writes the report to `FILE` with an end marker. A name ending in `.gz` is gzipped. If anything fails, nothing is written. The marker is a govulncheck progress message, so other tools that read govulncheck JSON still accept the file.

The comparison prints what is new in the head, what is gone and why, and what both have. `-fail` exits 1 when something is new. I ran the four commands above on a local git repository holding the two `linkcheck` examples as two commits, with govulncheck v1.11.0. I haven't run them in GitHub Actions.

## Examples

`examples/linkcheck` holds three versions of a made-up command that uses `golang.org/x/net` v0.17.0. `escape` only calls `html.EscapeString`. `parse` adds a link listing that calls `html.Parse`. `bump` is `parse` with `golang.org/x/net` upgraded to v0.55.0. The reports in `examples/reports` are real govulncheck v1.11.0 output, recorded by `scripts/make-reports.sh` on 2026-12-18.

The change that adds `html.Parse` makes ten known vulnerabilities reachable that were only imported before:

    $ go run ./plugin/scripts examples/reports/escape.json.gz examples/reports/parse.json.gz | head -n 14
    govulndiff: examples/reports/escape.json.gz -> examples/reports/parse.json.gz
      base: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 0 called, 11 imported, 18 required
      head: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 10 called, 1 imported, 18 required
      compared: vulnerabilities called (-level called)
    
    10 new in head
    
    GO-2024-3333 (CVE-2024-45338, GHSA-w32m-9786-jp63)  now called, was imported  golang.org/x/net v0.17.0, fixed in v0.33.0
      Non-linear parsing of case-insensitive content in golang.org/x/net/html
      html.Parse, called from linkcheck.listLinks at main.go:32:24, entry linkcheck.main
    
    GO-2025-3595 (CVE-2025-22872)  now called, was imported  golang.org/x/net v0.17.0, fixed in v0.38.0
      Incorrect Neutralization of Input During Web Page Generation in x/net in golang.org/x/net
      html.Parse, called from linkcheck.listLinks at main.go:32:24, entry linkcheck.main

Findings that both reports have only at the required or imported level, such as the Go 1.27.4 standard library vulnerabilities this code doesn't call, aren't listed at the default level.

The upgrade to v0.55.0 fixes nine of the ten and leaves one called:

    $ go run ./plugin/scripts examples/reports/parse.json.gz examples/reports/bump.json.gz | head -n 13
    govulndiff: examples/reports/parse.json.gz -> examples/reports/bump.json.gz
      base: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 10 called, 1 imported, 18 required
      head: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 1 called, 1 imported, 15 required
      compared: vulnerabilities called (-level called)
    
    Nothing new: head has no vulnerability called that base didn't have at that level.
    
    9 gone in head
    
    GO-2024-3333 (CVE-2024-45338, GHSA-w32m-9786-jp63)  was called, now not reported  golang.org/x/net v0.17.0, fixed in v0.33.0
      Non-linear parsing of case-insensitive content in golang.org/x/net/html
      html.Parse, called from linkcheck.listLinks at main.go:32:24, entry linkcheck.main
      head requires golang.org/x/net v0.55.0, which this entry doesn't affect

    $ go run ./plugin/scripts examples/reports/parse.json.gz examples/reports/bump.json.gz | tail -n 2
    1 called in both
      golang.org/x/net v0.55.0: GO-2026-6860

A second scan of unchanged code stays quiet, and `-fail` exits 0:

    $ go run ./plugin/scripts -fail examples/reports/escape.json.gz examples/reports/escape-again.json.gz
    govulndiff: examples/reports/escape.json.gz -> examples/reports/escape-again.json.gz
      base: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 0 called, 11 imported, 18 required
      head: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 0 called, 11 imported, 18 required
      compared: vulnerabilities called (-level called)
    
    Nothing new: head has no vulnerability called that base didn't have at that level.

### Reports it refuses

What govulncheck writes to standard output when the code doesn't build:

    $ go run ./plugin/scripts examples/reports/escape.json.gz examples/reports/failed-build.json 2>&1
    govulndiff: nothing was compared, because the reports can't be trusted:
      head examples/reports/failed-build.json: it has no SBOM message. Either govulncheck stopped before it loaded the code (a build error, a missing module) or it comes from govulncheck older than v1.1.4, which has no SBOM
    exit status 2

A plain `govulncheck -format json` report, without the end marker:

    $ go run ./plugin/scripts examples/reports/escape.json.gz examples/reports/parse-unrecorded.json.gz 2>&1
    govulndiff: nothing was compared, because the reports can't be trusted:
      head examples/reports/parse-unrecorded.json.gz: it wasn't written by govulndiff -record, so a govulncheck run that stopped between two messages can't be ruled out (its JSON has no end marker). Write it with: govulndiff -record examples/reports/parse-unrecorded.json.gz ./... (or pass -allow-unrecorded to accept that risk)
    exit status 2

`go run` prints the tool's exit status and then exits 1 itself for any non-zero status, so build the tool when a script needs to tell 1 from 2.

## Real projects

`scripts/check-real-projects.sh` scans two releases each of two Prometheus exporters (Apache-2.0) at fixed commits with govulncheck v1.11.0 and Go 1.27.4, and saves the reports in `examples/real-projects/`. Between node_exporter v1.7.0 and v1.8.0, the upgrade of `golang.org/x/net` from v0.17.0 to v0.23.0 removed the HTTP/2 CONTINUATION flood, and nothing new became reachable:

    $ go run ./plugin/scripts examples/real-projects/node_exporter-v1.7.0.json.gz examples/real-projects/node_exporter-v1.8.0.json.gz | head -n 15
    govulndiff: examples/real-projects/node_exporter-v1.7.0.json.gz -> examples/real-projects/node_exporter-v1.8.0.json.gz
      base: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 19 called, 0 imported, 38 required
      head: govulncheck v1.11.0, go1.27.4, database 2026-12-16, symbol scan: 18 called, 0 imported, 36 required
      compared: vulnerabilities called (-level called)
    
    Nothing new: head has no vulnerability called that base didn't have at that level.
    
    1 gone in head
    
    GO-2024-2687 (CVE-2023-45288, GHSA-4v7x-pqxf-cx7m)  was called, now not reported  golang.org/x/net v0.17.0, fixed in v0.23.0
      HTTP/2 CONTINUATION flood in net/http
      http2.ConnectionError.Error, called from collector.getTotalArpEntriesRTNL at collector/arp_linux.go:107:31, entry collector.arpCollector.Update
      http2.ErrCode.String, called from log.safeString at json_logger.go:75:16, entry collector.mountStatsCollector.Update
      http2.FrameHeader.String, called from log.safeString at json_logger.go:75:16, entry collector.mountStatsCollector.Update
      and 18 more calls (-json lists them all)

blackbox_exporter v0.24.0 to v0.25.0 gives the same result for the same vulnerability (x/net v0.9.0 to v0.24.0). Compared the other way round, from the newer release to the older one, both report GO-2024-2687 as new and `-fail` exits 1. These reports were scanned years after the releases, with today's database and Go, so they show what govulndiff does with real reports, not what the projects shipped with.

## Usage

    govulndiff [-fail] [-json] [-level called|imported|required] [-assume-complete] [-allow-unrecorded] base.json head.json
    govulndiff -record file.json [-govulncheck cmd] [--] [govulncheck arguments]
    govulndiff -version

- `-level`: the lowest level to report. `called` (default) matches govulncheck's own exit code: vulnerable functions the code calls. `imported` adds vulnerable packages that are imported, `required` adds vulnerable module versions in the build. Reports made with `-scan package` need `-level imported` or `required`, and `-scan module` reports need `-level required`.
- `-fail`: exit 1 when the head has something new at that level.
- `-json`: print `new`, `gone`, `in_both`, `notes` and both sides' summaries as JSON, with every call site.
- `-record file`: run govulncheck and save its report, as above. `-govulncheck cmd` picks the govulncheck binary (`govulncheck` on `PATH` by default).
- `-allow-unrecorded`: compare plain govulncheck output. A report cut exactly between two messages after the module findings then can't be detected (see Limits).
- `-assume-complete`: accept a head report with no package-level or no symbol-level findings at all when the base has some for a module version the head still uses. Without it, that is refused, because it is what a scan stopped before its import or call analysis leaves.
- Pass `-` as `base.json` or `head.json` to read that side from standard input, for example `govulndiff -fail - head.json < base.json`.

Both reports can be plain or gzipped, and either side can be piped in with `-`. Exit codes: 0 done, 1 with `-fail` when something is new, 2 when the reports can't be compared.

## What it reports

| Section | Meaning |
|---|---|
| new in head | The head reaches the vulnerability at the chosen level and the base didn't, or reached it at a lower level ("now called, was imported"). Each call site is listed with the function that calls it and the entry point |
| gone in head | The base reached it and the head doesn't, with the reason: the head requires a version the entry doesn't affect, no longer requires the module, no longer imports the package, or no longer calls a vulnerable function |
| in both | Reached by both, grouped by module. New call sites of a vulnerability both already called are listed as "also calls" |
| notes | The scans used different database dates, Go versions or govulncheck versions, or the head's scan didn't cover packages the base's scan did (a different package pattern hides findings). Entries the base's database didn't have yet are marked, because the base may have had them too |

A vulnerability is one govulncheck ID in one module. Standard library findings follow the Go version that ran govulncheck, so scan both sides with the same Go unless the change is a Go upgrade.

## What it refuses

Each of these exits 2 with nothing on standard output, for either report, with and without `-fail` and `-json`:

- An empty report (a file or stdin), a missing file, a directory, garbage, random bytes, NUL bytes, broken gzip, and gzip or JSON cut off at any point.
- govulncheck's text output, SARIF or OpenVEX, `go test -json` output, a build log, or govulncheck's error message.
- A report without a config message first, without an SBOM (govulncheck stopped before loading the code, or is older than v1.1.4), or without govulncheck's "Checking the code against the vulnerabilities" step.
- A report that lists a vulnerability affecting a required module version without the module finding govulncheck always writes for it. This catches reports cut while govulncheck was writing findings, and edited ones. `TestModuleFindingsMatchPrediction` checks the rule against every report in this repository.
- Two reports joined into one file, a report without its final newline, and messages after the end marker.
- A report not written by `-record`, unless `-allow-unrecorded` is passed.
- Reports scanned at different levels (`-scan package` against `-scan symbol`) or modes (binary against source), or for different main modules.
- A `-scan package` or `-scan module` report compared at a level it can't show, such as the default `-level called`.
- A head report with no package-level or no symbol-level findings while the base has them for the same module version, unless `-assume-complete` is passed.

## Limits

- **With `-allow-unrecorded`, some cuts can't be seen.** A report cut exactly at the end of a message, after govulncheck's module findings, looks like a complete report with fewer package or symbol findings. govulndiff catches the case where all of them are missing, but not a cut after some of them. That is why it asks for `-record` by default.
- **It compares reports; it doesn't scan.** What counts as called, imported or affected is govulncheck's decision, including its limits with reflection, `unsafe` and function pointers.
- **Build settings aren't in the report.** Scans with different `-tags`, `-test` or `GOOS` can't be told apart; record both sides with the same flags.
- **Database changes between scans.** If the base report is older, entries published since then show as new, marked as missing from the base's database. Record both sides in the same CI run to avoid this.
- **Call sites are matched by vulnerable symbol.** A vulnerability called in both reports from a different place is "in both" and isn't listed again; only a newly called vulnerable symbol is.
- **Not tested** on Windows or macOS, in GitHub Actions, with govulncheck versions other than v1.1.4 and v1.11.0, on reports of `-mode binary` scans of real projects, through `go install` of the published module (that needs the published repo), or in a live Claude Code session.

## FAQ

**How do I make govulncheck fail only on new vulnerabilities?** govulncheck has no baseline option. Record a report on the base branch and one on the pull request with `govulndiff -record`, then run `govulndiff -fail base.json head.json`. It exits 1 only when the pull request makes a vulnerability reachable that the base didn't reach.

**Why does `govulncheck -format json` exit 0 when it finds vulnerabilities?** That is how govulncheck works: in JSON, SARIF and OpenVEX formats it exits 0 and leaves the decision to the reader. In text mode it exits 3 when vulnerable code is called. govulndiff's `-fail` gives a JSON-based step a failing exit code again.

**Can I ignore specific vulnerabilities?** Not by ID. govulndiff reports only what changed, so findings already on the base branch don't fail the pull request. Several govulncheck wrappers add ID-based ignore lists.

**Does it work with Dependabot or Renovate pull requests?** Yes, a dependency bump is a change like any other. The "gone" section shows which vulnerabilities the bump fixes for your code, and "new" shows anything it adds.

**Does it send my code anywhere?** The comparison reads two files and has no network code. `-record` runs govulncheck, which loads your packages and fetches the vulnerability database from vuln.go.dev, as it always does.

**Why not diff govulncheck's text output?** The text output is written for people: its wording and order can change between versions, and a cut or failed run is hard to tell from a clean one. The JSON format is govulncheck's documented protocol for tools.

## Tested on

- **The example reports** in `examples/reports`: real govulncheck v1.11.0 reports (source and binary mode, symbol and package level) and v1.1.4 reports run with Go 1.22.12. The integration tests compare the tool's new, gone and in-both lists with an independent reading of the reports, at all three levels.
- **Real projects:** prometheus/node_exporter v1.7.0 and v1.8.0 and prometheus/blackbox_exporter v0.24.0 and v0.25.0, in both directions.
- **The CI recipe** above, on a local git repository with git worktree and govulncheck v1.11.0.
- **`-record`** with a stand-in for govulncheck that exits with 0, 1, 3 and 137, writes nothing, a failed build, text output, or output cut partway, and with the real govulncheck v1.11.0 and v1.1.4 in `scripts/make-reports.sh`.
- **Go 1.22.12 and Go 1.27.4** on linux/arm64. All tests pass on both.
- **Bad input,** each as the base and as the head, with and without `-fail` and `-json`: every case listed under "What it refuses"; recorded reports cut at every message boundary from the first finding on, at every tenth earlier boundary and at 60 evenly spaced points, plain and (every eighth cut) gzipped; gzip files cut at five points; and plain reports cut at every point `-allow-unrecorded` claims to catch.

## Contributing

Contributions are welcome, from people and from people working with AI agents. See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are [listed here](https://github.com/GillMacedo/govulndiff/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

### How pull requests work

1. **Open a PR.** Fork the repo, work on a branch, and keep it to one change. Write a title that says what changes for users, because it becomes the changelog line: `feat:` goes under Added and `fix:` under Fixed.
2. **Automatic check.** Code changes need tests, and `make test` must pass. Changes over 30 lines need a linked open issue (`Closes #<number>`), and a PR can have at most 800 changed lines. If something is missing, a comment tells you what to fix.
3. **Review.** Claude reviews each PR automatically. Code PRs also get a security review and are tested in a sandbox. The review then merges the PR or asks for changes, and a small problem may become a follow-up issue instead. A PR with no new commit 14 days after a change request is closed, and you can reopen it. PRs that change CI, agent settings, npm or Python dependencies, vendored code or build files can't be merged this way, and a comment says so. The same goes for anything the security review doesn't clear.
4. **Release.** A merge that changes what users install becomes a new version within about two hours, with a GitHub Release and, if the project has one, its npm package. Docs and CI changes wait for the next release.

## AI disclosure

This project was largely generated with Claude Code and reviewed by its maintainer.

## About me

I'm Giulliano Macedo, and I build developer tools at GoTech Solutions. Follow along or get in touch:

- GitHub: [GillMacedo](https://github.com/GillMacedo)
- LinkedIn: [giulliano](https://www.linkedin.com/in/giulliano/)
- X: [@giumacedo](https://x.com/giumacedo)

If `govulndiff` saved you some prompts, a star helps others find it.

---

Built by [Giulliano Macedo](https://github.com/GillMacedo), GoTech Solutions · [LinkedIn](https://www.linkedin.com/in/giulliano/) · [X](https://x.com/giumacedo)
