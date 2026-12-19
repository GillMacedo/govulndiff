# govulndiff

Claude Code skill and Go CLI that compares two govulncheck JSON reports (base and head of a change) and lists the Go vulnerabilities the head newly calls, imports or requires, the ones it no longer reaches and why, and the ones both reach. It records reports with an end marker and refuses reports it can't trust.

## Architecture
`plugin/scripts/govulndiff.go` holds all the logic in one standard-library file, so `go run` needs no setup. `parse` reads one report (plain or gzipped), checks the message stream, and builds a `report` with one `vuln` per govulncheck ID and module at its highest level (required, imported, called). `expectedModuleFindings` predicts the module findings from the OSV ranges and the SBOM, and a missing one refuses the report. `checkPair` refuses mismatched scans and a head missing a whole phase (`missingPhase`). `compare` builds the new, gone and in-both lists, `printText` or JSON prints them. `runRecord` runs govulncheck for `-record` and appends `endMarker`. `plugin/skills/comparing-govulncheck-reports/SKILL.md` tells Claude when to run it and how to read the result. See `docs/architecture.md`.

## Commands
- `make test`: gofmt, vet (including the example modules, which vendor golang.org/x/net), unit tests, and integration tests in `tests/`, which build the tool, compare the real reports in `examples/` against an independent reading of them, check refusals and cuts, test `-record` with `tests/testdata/fakegovulncheck`, and run every `$ ` line in the README
- `make lint`: plugin and marketplace validation
- `make demo`: run the examples
- `scripts/make-reports.sh`: regenerate `examples/reports` with real govulncheck (needs network). The database changes, so README output and test counts may change with it
- `scripts/check-real-projects.sh`: scan public projects at fixed commits (needs network) into `examples/real-projects/`

## Conventions
- Standard library only. The comparison reads two files and writes only to standard output and standard error. `-record` runs govulncheck and writes one file, through a temporary file and a rename.
- Anything that can't be trusted exits 2 with "nothing was compared" on standard error and nothing on standard output. Never print "Nothing new", list "gone" entries, or exit 0 for such input. Add every new kind of bad input to `TestRefusesBadInput`.
- Reports in `examples/` are real govulncheck output. Don't edit them by hand; tests build edited copies in temporary directories.
- README examples are real output. If output changes, update the README, or `TestReadmeExamples` fails.
- Code must build and pass tests on Go 1.22. Tests must not assume the host's OS or architecture.

## Do and don't
- Do say what wasn't compared and why.
- Don't describe a vulnerability as exploitable or not. Reachability is govulncheck's analysis; the tool reports changes in it.

## Definition of done
`make test` and `make lint` pass, and `ROADMAP.md`, the README and docs are updated when relevant.
