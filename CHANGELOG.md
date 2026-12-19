# Changelog

All notable changes are documented here, in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. This project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-19
### Added
- Compares two govulncheck `-format json` reports (plain or gzipped) and lists the vulnerabilities the head newly calls, imports or requires, the ones it no longer reaches with the reason, and the ones both reach
- `-record` runs govulncheck, keeps the report only if govulncheck exits with status 0 and wrote a whole report, and appends an end marker
- Refuses empty, garbage, text, SARIF and OpenVEX input, failed scans, reports cut off or edited, reports without the end marker (unless `-allow-unrecorded`), mismatched scan levels, modes or main modules, a level the scan can't show, and a head missing all package or symbol findings (unless `-assume-complete`), with exit code 2
- `-fail`, `-json` and `-level` flags
- Claude Code plugin with the `comparing-govulncheck-reports` skill
