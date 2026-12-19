# 0003: Record reports with an end marker

**Decision:** `-record` runs govulncheck and appends a progress message, `govulndiff: govulncheck exited with status 0`, after a whole report. Comparisons require it by default.

**Why:** govulncheck's JSON stream has no end message, and its documentation says the order of messages isn't guaranteed. A scan killed between two messages, for example by an out-of-memory kill during call analysis, leaves a file that parses and has fewer findings. The module findings can be predicted and checked, but package and symbol findings can't be checked from the report alone. Only the exit status of the run tells a finished scan from a stopped one, so the report has to carry it.

**Why a progress message:** govulncheck's protocol says progress messages are informational and a stream must stay valid without them, so the recorded file still works with every other tool that reads govulncheck JSON.

**Cost:** users run govulncheck through `govulndiff -record` instead of directly, and need `-allow-unrecorded` for files they already have.
