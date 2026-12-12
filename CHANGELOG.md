# Changelog

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

Initial release.

- `exec`: reference-only drawer (env:/file:), secret injection into a
  minimal child environment, capped dual-stream capture, encoding-aware
  scrubbing (raw, newline-stripped, base64 std/urlsafe padded/unpadded,
  hex lower/upper) of all returned output, GNU-timeout-style exit codes.
- `audit`: transcript scan for drawer secrets (exact + encoded, exact
  occurrence counts, first three line numbers), 12 platform token
  formats, PEM private-key blocks, secret-shaped assignments; masked
  previews only; KZ-001..KZ-005 taxonomy; CLEAN/EXPOSED verdicts.
- `init` / `list` / `codes`: atomic 0600 drawer template; profile
  listing that never shows values; taxonomy on demand.
- Security: fail-closed drawer schema (no field a secret could hide
  in), no shell, no eval/exec, AST-pinned import surface, bounded
  everywhere, deterministic byte-replayable reports, no network calls
  by the broker itself.
- 96 tests (unit, CLI, adversarial, regression); CI matrix 3.10-3.13
  with example byte-replay and secret-free proofs.
