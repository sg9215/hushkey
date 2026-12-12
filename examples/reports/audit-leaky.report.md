# hushkey audit - secret exposure report

File: examples/fixtures/transcript-leaky.txt (bytes: 642, lines: 13)
Drawer: 2 profile(s) resolved, 0 unresolved
Format scan: KZ-003 known tokens, KZ-004 private keys, KZ-005 secret assignments

## Findings

- [critical] KZ-001 demo-github - profile `demo-github` (env:HK_DEMO_GITHUB_TOKEN) - 1 occurrence(s) (line(s) 3) - preview `hk_...[39B]`
- [critical] KZ-002 demo-github - profile `demo-github` (env:HK_DEMO_GITHUB_TOKEN) - 1 occurrence(s) (line(s) 5) - preview `aGt...[52B]`
- [critical] KZ-004 PEM block - PEM block - 1 occurrence(s) (line(s) 8) - preview `---...[32B]`
- [high] KZ-003 GitHub PAT (ghp_) - GitHub PAT (ghp_) - 1 occurrence(s) (line(s) 6) - preview `ghp...[52B]`
- [medium] KZ-005 assignment - assignment - 1 occurrence(s) (line(s) 11) - preview `TES...[40B]`

## Summary

Findings: 5 (critical: 3, high: 1, medium: 1)

Verdict: EXPOSED - treat every confirmed live secret as burned: rotate it now, then re-run the audit.
