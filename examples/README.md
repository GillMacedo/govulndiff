# Examples

- `linkcheck/`: three versions of a made-up command (module `example.com/linkcheck`), each with `golang.org/x/net` vendored (BSD-3-Clause):
  - `escape/`: prints a title with `html.EscapeString`. It imports `golang.org/x/net/html` but calls none of its vulnerable functions. x/net v0.17.0.
  - `parse/`: adds a link listing that calls `html.Parse`. x/net v0.17.0.
  - `bump/`: `parse` with x/net upgraded to v0.55.0, which fixes nine of the ten `html.Parse` vulnerabilities.
- `reports/`: real govulncheck output for those modules, written on 2026-12-18 by `../scripts/make-reports.sh` with govulncheck v1.11.0 and Go 1.27.4 on linux/arm64, database of 2026-12-16:
  - `escape`, `parse`, `bump`, `escape-again` (a second scan of `escape`): recorded with `govulndiff -record`, gzipped.
  - `parse-package-level`: `parse` scanned with `-scan package`.
  - `escape-binary`, `parse-binary`: `-mode binary` scans of the built commands.
  - `escape-v1.1.4`, `parse-v1.1.4`: recorded with govulncheck v1.1.4 and Go 1.22.12.
  - `escape-unrecorded`, `parse-unrecorded`: plain `govulncheck -format json` output, without the end marker.
  - `failed-build.json` and `failed-build.stderr.txt`: what govulncheck writes to standard output and standard error for a module that doesn't compile.
  - `parse-text.txt`: govulncheck's text output for `parse`.
- `real-projects/`: reports from `../scripts/check-real-projects.sh` on 2026-12-18 for prometheus/blackbox_exporter v0.24.0 and v0.25.0 and prometheus/node_exporter v1.7.0 and v1.8.0 (Apache-2.0), recorded with `govulndiff -record`, with the comparison output of each pair. The reports quote function names and file positions from those projects and their dependencies.

The reports contain the Go vulnerability database's entries for the scanned modules, as govulncheck writes them.
