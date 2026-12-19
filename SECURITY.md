# Security

Report vulnerabilities through [GitHub's private vulnerability reporting](https://github.com/GillMacedo/govulndiff/security/advisories/new), not in a public issue.

The comparison reads two report files and has no network code. `-record` runs the govulncheck command you name (`govulncheck` on `PATH` by default), which loads your packages and fetches the Go vulnerability database, and writes one file. A wrong comparison is a normal bug, unless it reports a change as free of new vulnerabilities when its reports show otherwise, or accepts a report it should refuse: report those privately, because they could let a vulnerable change through a CI gate. A case where the tool runs, reads or sends something you didn't ask for is also a security issue.
