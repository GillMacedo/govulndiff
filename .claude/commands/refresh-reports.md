Regenerate the example reports with real govulncheck and update everything that depends on them.

1. Run `scripts/make-reports.sh` and `scripts/check-real-projects.sh` (both need network).
2. Run `make test`. If `TestReadmeExamples` fails because the vulnerability database changed, replace the README output with the new real output, and update counts in the README and tests that changed.
3. Update the dates in `examples/README.md`.
