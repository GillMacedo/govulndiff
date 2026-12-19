# 0002: Refuse reports that can't be trusted

**Decision:** exit 2 with nothing on standard output when either report is empty, not govulncheck JSON, from a failed or unfinished scan, cut off, edited, or not comparable with the other one.

**Why:** two earlier tools in this family passed their own tests and still reported a failed build, or an unreadable report, as all clear. A comparison that quietly reads half a report says "Nothing new" or lists fixes that didn't happen, which is worse than no answer for a CI gate.

**Cost:** some legitimate reports need a flag: plain govulncheck output needs `-allow-unrecorded`, and a change that removes every vulnerable call while keeping the import needs `-assume-complete`.
