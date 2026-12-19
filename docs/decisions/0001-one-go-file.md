# 0001: One standard-library Go file

**Decision:** all logic lives in `plugin/scripts/govulndiff.go`, with no dependencies, run by the skill with `go run`.

**Why:** the people who use govulncheck have Go installed. A single file runs from the plugin directory with no build step and no module download, and is easy to review. govulncheck's JSON types are small, so they are declared here instead of importing `golang.org/x/vuln`, whose JSON package is internal.

**Cost:** the OSV range check and version comparison are written here. `TestModuleFindingsMatchPrediction` checks them against govulncheck's own module findings in every report in the repository.
