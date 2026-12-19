# govulndiff plugin

This plugin adds the `comparing-govulncheck-reports` skill to Claude Code. When the user asks whether a pull request or a dependency bump makes a Go vulnerability reachable, or wants govulncheck in CI to fail only on new findings, Claude runs the bundled `scripts/govulndiff.go` with `go run`. It records govulncheck reports for the base and the head with `-record`, compares them, and reports the vulnerabilities the head calls, imports or requires that the base didn't, with call sites, plus the ones the change fixed and why. It refuses empty, cut off, failed or mismatched reports with exit code 2.

Install it with `claude plugin marketplace add GillMacedo/govulndiff` and then `claude plugin install govulndiff@govulndiff-marketplace`.
