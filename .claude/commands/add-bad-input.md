Add a test for this input that govulndiff must refuse: $ARGUMENTS

1. Add the case to `TestRefusesBadInput` in `tests/integration_test.go`, built from the real reports in `examples/reports` and written to a temporary directory. Don't edit the files in `examples/`.
2. Run `make test`. The input must exit 2 with nothing on standard output, as the base and as the head, with and without `-fail` and `-json`. If it doesn't, fix `parse` or `checkPair` in `plugin/scripts/govulndiff.go`.
3. Add the case to "What it refuses" in the README.
