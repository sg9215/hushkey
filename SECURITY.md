# Security policy

hushkey's whole purpose is keeping secrets out of agent context, so the
bar for its own security posture is high.

## Guarantees

- The drawer stores references only; the schema (exactly `source` and
  `inject_as`) has no field a secret could hide in. Literal secrets are
  refused at load time.
- Secret values exist in memory only during `exec`/`audit` and are never
  written to disk, printed, or logged. Error messages name profiles and
  references, never values. Audit previews are masked to three
  characters plus a length.
- The broker itself performs zero network calls and executes nothing
  except the argv the user requested - never a shell, never eval/exec.
  The test suite pins the import surface with an AST audit so this
  cannot drift silently.
- Everything is bounded: drawer size and profile count, secret file
  size, child output, runtime, transcript size, pattern matches.
- Writes are atomic (`init`) and refuse to overwrite existing files.
- Reports are deterministic - no timestamps, byte-replayable in CI.

## Trust boundary (read this before relying on it)

hushkey is a **transcript broker, not a sandbox**. The child process
holds the secret; a deliberately malicious command can transform it
(reversed, re-encoded in a private alphabet, one byte per line, or
exfiltrated over the network) and slip it past byte-level scrubbing. <!-- foundry:ignore -->
If you do not trust a command, do not run it - or run it in a real
sandbox. This is the same line every secret manager draws.

A CLEAN audit verdict means "no drawer secret and no known token
format found" - it is evidence, not proof of safety.

## Reporting a vulnerability

Please report privately via GitHub security advisories
("Security" tab -> "Report a vulnerability") rather than public
issues. Include reproduction steps and the affected commit. Reports
about the *documented* trust boundary above are known limitations -
see references/threat-model.md - but hardening ideas are welcome.

## Hardening checklist for deployments

- Keep the drawer at mode 0600 (`hushkey init` sets this; warnings
  appear if it drifts).
- Point `file:` references at files the agent user can read but that
  are not inside any shared folder or repository.
- Run `hushkey audit` over saved transcripts before sharing them, and
  treat any confirmed live secret as burned: rotate first.
- Prefer short-lived, narrowly scoped credentials behind every
  profile.
