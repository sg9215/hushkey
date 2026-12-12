# Finding codes

`hushkey audit` reports findings with stable codes. Severities drive
the verdict, not the other way around: any finding at all means
**EXPOSED** (exit 2); no findings means **CLEAN** (exit 0).

| Code | Name | Severity | Trigger |
|---|---|---|---|
| KZ-001 | drawer-secret-exact | critical | byte-for-byte occurrence of a drawer-referenced secret (raw or newline-stripped form) |
| KZ-002 | drawer-secret-encoded | critical | base64 (std/urlsafe, padded/unpadded) or hex (lower/upper) encoding of a drawer-referenced secret |
| KZ-003 | known-token-format | high | string matching a known platform token format (ghp_, gho_, ghr_, ghs_, github_pat_, sk-, sk-ant-, AKIA, xox*, AIza, npm_, glpat-) |
| KZ-004 | private-key-material | critical | PEM private key block header |
| KZ-005 | secret-assignment | medium | `key=value` / JSON-style assignment whose value is secret-shaped (16+ chars of token alphabet) |

## Remediation

- **KZ-001 / KZ-002** - a secret you actually use has entered the
  transcript. Treat it as burned: rotate it now, remove the file from
  wherever it is shared, and re-run the audit. If the transcript is
  headed for an issue tracker, a gist or a support ticket, rotate
  *before* sharing.
- **KZ-003 / KZ-004** - a platform-format credential is present. If it
  is live, rotate. If it is a placeholder or a redacted example,
  allow-list it mentally and move on - the preview is masked, so check
  the quoted line in the transcript.
- **KZ-005** - a secret-shaped assignment. Frequently a false positive
  on configuration examples ("password = ***CHANGE-ME***"), version
  pins, or base64 blobs in notes. Review the line; if it is real,
  rotate.

## Exit codes

| Command | Code | Meaning |
|---|---|---|
| audit | 0 | CLEAN - no findings |
| audit | 2 | EXPOSED - findings present, read the report |
| audit | 3 | refusal - transcript missing/unreadable/oversized, drawer invalid |
| audit | 4 | usage error |
| exec | 0-255 | the child's own exit code (128+N when the child died on a signal) |
| exec | 124 | timed out and killed |
| exec | 125 | broker error (bad drawer, unresolvable reference) or output-cap kill |
| exec | 126 / 127 | child not executable / not found |
| init / list / codes | 0 / 3 / 4 | ok / operational refusal / usage |

## Limits (honest)

- Format scanning is shape-based: a random-looking password with no
  known prefix and no `key=value` shape is not detected.
- A secret split across lines, or transformed (reversed, rot13,
  character-coded), is not detected - only exact bytes and standard
  base64/hex encodings are tracked.
- Matching is capped (200 per pattern, 3 line numbers shown per
  finding) to keep audits bounded; occurrence counts are exact.
