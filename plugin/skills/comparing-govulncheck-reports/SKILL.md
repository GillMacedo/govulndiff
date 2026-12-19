---
name: comparing-govulncheck-reports
description: Compares two govulncheck JSON reports, one for a base branch and one for a pull request or dependency bump, and lists the Go vulnerabilities the change newly calls, imports or requires, with call sites, plus the ones it fixes and why. Records reports with an end marker so a scan that was killed or cut off isn't read as clean. Use when the user asks whether a PR, branch or Dependabot/Renovate bump adds or fixes Go vulnerabilities, wants govulncheck in CI to fail only on new findings (a baseline), has two govulncheck -format json files to compare, or asks why govulncheck JSON output exits 0.
---

# Comparing govulncheck reports

govulncheck fails every pull request on a repository that already has findings, and `govulncheck -format json` exits 0 even when vulnerable code is called. The bundled tool compares a base report with a head report and lists only what changed. It refuses reports it can't trust (exit code 2), including scans that stopped partway, because govulncheck's JSON stream has no end marker.

## Record the reports

govulncheck must be installed (`go install golang.org/x/vuln/cmd/govulncheck@latest`) and it needs network for the vulnerability database. Record both sides with the same Go and in the same session, so the database matches:

    git worktree add ../govulndiff-base <base-ref>
    (cd ../govulndiff-base && go run "${CLAUDE_PLUGIN_ROOT}/scripts/govulndiff.go" -record ../base.json ./...)
    go run "${CLAUDE_PLUGIN_ROOT}/scripts/govulndiff.go" -record ../head.json ./...

- Arguments after the file go to govulncheck; put `--` before govulncheck flags (`-- -C svc -tags integration ./...`).
- `-record` writes nothing if govulncheck fails or its output isn't a whole report. Say why from its message.
- Ask before creating a worktree, and remove it afterwards with `git worktree remove ../govulndiff-base` if you created it.
- If the user already has plain govulncheck JSON files, they lack the end marker. Prefer recording them again; use `-allow-unrecorded` only if they can't, and tell them a report cut between two messages can't then be detected.

## Compare

    go run "${CLAUDE_PLUGIN_ROOT}/scripts/govulndiff.go" ../base.json ../head.json

- `-level called` (default) compares vulnerable functions that are called, like govulncheck's own exit code. `-level imported` or `-level required` also count imported packages or required module versions.
- Reports made with `-scan package` need `-level imported`; `-scan module` reports need `-level required`.
- `-json` lists every call site. `-fail` exits 1 when something is new, for CI.

Exit code 2 means nothing was compared. Explain the reason from the message (an empty or text-format file, a failed build, a cut off report, different scan levels or modes) and never describe that as clean.

## Read the result

1. **new in head**: the change makes this vulnerability reachable, or raises it from imported to called. Name the call site and the fixed version, and suggest upgrading the module to at least that version or avoiding the call.
2. **gone in head**: the base reached it and the head doesn't, with the reason (an upgrade past the fix, a module or import removed, a call removed).
3. **in both**: still reachable on both sides. These aren't caused by the change; mention them only if the user asks about all findings.
4. **notes**: different database dates, Go versions or govulncheck versions between the scans. Entries marked as missing from the base's database may already affect the base; suggest recording both sides again in one session.

## Limits to mention

- The tool compares govulncheck's findings; reachability is govulncheck's analysis, with its limits on reflection and function pointers.
- Standard library findings follow the Go version that ran govulncheck.
- With `-allow-unrecorded`, a report cut after some of its package or symbol findings can't be detected.
- A vulnerability the base already calls isn't listed again when the head calls it from a new place. Only a newly called vulnerable function shows up, as "also calls" under "in both".
