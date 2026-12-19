# Architecture

`govulndiff` is one standard-library Go file, `plugin/scripts/govulndiff.go`, plus a skill that tells Claude when and how to run it.

## Reading a report

1. **Bytes.** A gzip header is unpacked. Empty input, govulncheck's text output and its error messages are recognized and refused with a specific reason.
2. **Messages.** `encoding/json`'s decoder reads the stream one value at a time. Each value must be an object with exactly one of govulncheck's message fields: `config`, `SBOM`, `progress`, `osv` or `finding`. The first must be `config`, there can be only one `SBOM`, and nothing may follow govulndiff's end marker. A decode error after the first message means the file is cut off or corrupt. The file must end with a newline, as govulncheck's output does.
3. **Config.** Protocol version v1, a scan level (module, package or symbol) and a scan mode of source or binary.
4. **Completeness.** The stream must have an SBOM (govulncheck loaded the code and is v1.1.4 or newer) and the "Checking the code (or binary) against the vulnerabilities" progress message.
5. **Findings.** Each finding's level comes from its first trace frame: a function means called, a package means imported, a module only means required. Findings are grouped into one `vuln` per govulncheck ID and module, at the highest level seen, with the vulnerable packages and called symbols and the first call site of each symbol. A finding must refer to an OSV entry in the same report, and a package or symbol finding must follow the module finding for the same vulnerability.
6. **Module findings.** `expectedModuleFindings` checks every OSV entry's SEMVER ranges against the module versions in the SBOM (Go release names such as `go1.27.4` are turned into semantic versions). govulncheck writes a module finding for each affected module version, so a missing one means the report was cut while findings were being written, or edited.

## Comparing

1. **Recorded.** Each report must end with the end marker that `-record` writes, unless `-allow-unrecorded` is passed.
2. **Pair.** Both reports must have the same scan level, mode and main module (the first module in the SBOM), and the scan level must be able to show the chosen `-level`: a package-level scan can't show calls. A head with no package or no symbol findings at all, while the base has them for a module version the head still uses, is refused unless `-assume-complete` is passed (`missingPhase`). The base isn't checked this way: a base cut short can only add entries to "new", and that case gets a note when the base isn't recorded.
3. **Lists.** For each ID and module in either report: new when the head's level is at or above `-level` and above the base's, gone when the base's is at or above `-level` and the head's is lower, in both otherwise when both are at or above it. Gone entries get a reason from the head's SBOM and level.
4. **Notes.** Different database dates, Go versions, govulncheck versions or scanned packages. New entries whose OSV the base report doesn't have are marked.

## Recording

`runRecord` runs `govulncheck -format json` with the user's arguments, buffers standard output, passes standard error through, and requires exit status 0. The output then goes through the same reader as a comparison. Only if it passes is it written, with the end marker appended as a govulncheck progress message, to a temporary file in the target directory that is then renamed. A name ending in `.gz` is gzipped.

## Why the checks are strict

The tool's purpose is to say that a change adds no reachable vulnerability, so a report that didn't come from a finished scan must not come out as "Nothing new". See `docs/decisions/0002-refuse-untrusted-reports.md` and `docs/decisions/0003-end-marker.md`.
