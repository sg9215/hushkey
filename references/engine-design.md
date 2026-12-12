# Engine design

Single file, standard library only, Python >= 3.10, no daemon, no
network calls of its own. Every path is bounded and deterministic.

## exec pipeline

```
drawer (references only)          child process
        |                                ^
        v                                | env (allowlist + secret)
  resolve secret (env: / file:)          |
        |                          stdout / stderr
        v                                | capped capture (threads)
  build variants                       ...
  raw, raw-rstripped                    |
  base64 x4, hex x2                     v
        |                          scrub every variant
        +-------------------------->  [hushkey:redacted]
                                         |
                                         v
                              agent transcript (clean)
```

1. **Validate argv first** (usage errors must not touch secrets), then
   load and validate the drawer (fail closed), then resolve each
   requested profile.
2. **Variants**: for every secret - the raw bytes, the
   newline-stripped bytes, and for values >= 8 bytes their standard
   base64, unpadded base64, urlsafe base64, unpadded urlsafe base64,
   lowercase hex and uppercase hex encodings; capped at 8 per kind,
   sorted longest-first.
3. **Spawn**: `subprocess.Popen` with an argv list - never a shell.
   stdin passes through. The environment is the minimal allowlist
   (PATH, HOME, TMPDIR, LANG, LC_*, TERM) plus the injected secret(s),
   unless `--inherit-env` / `--pass-env` opt in to more.
4. **Capture**: one reader thread per stream reads up to
   cap+1 bytes (default cap 1 MiB per stream). On overflow the child
   is killed; partial output is still scrubbed and returned, with a
   visible truncation notice, and exec exits 125.
5. **Scrub**: `bytes.replace` for every variant - linear time, no
   regex backtracking, immune to metacharacters inside secrets.
6. **Exit code**: the child's own code (`128+N` for signals); 124
   timeout kill; 125 broker error or cap kill; 126/127 spawn errors -
   mirroring GNU `timeout(1)` conventions.

## audit pipeline

Read the transcript (cap 64 MiB, refuse beyond) -> resolve every drawer
profile (unresolvable profiles are reported and skipped - an unreadable
secret cannot have leaked) -> count each secret variant with
`bytes.count` (exact counts, first 3 line numbers) -> run the format
scan (12 platform token patterns, PEM headers, secret-shaped
assignments; 200-match cap per pattern; overlapping matches deduped by
span) -> sort by severity rank then code -> render.

Reports contain no timestamps and no secret bytes: previews show the
first three characters and the match length only (`ghp...[52B]`).

## Determinism

Same inputs -> byte-identical reports. No clock reads in output paths,
no randomness, no dict-order dependence (profiles are processed in
sorted order). CI byte-replays the committed examples
(`examples/make-examples.sh`).

## Bounds table

| Resource | Bound | On breach |
|---|---|---|
| drawer file | 64 KiB | refuse (exit 3) |
| profiles per drawer | 64 | refuse |
| secret file | 1 MiB | refuse (exit 125) |
| child output | 1 MiB/stream (default, flag 1..65536 KiB) | truncate + notice, scrub what returns, exit 125 |
| child runtime | 600 s (default, flag 1..86400) | kill, exit 124 |
| transcript | 64 MiB (default, flag 1..1024) | refuse (exit 3) |
| pattern matches | 200 per pattern | cap (counted honestly) |

## Import surface

`argparse, base64, json, os, re, stat, subprocess, sys, threading,
time, pathlib` - nothing else. No socket, no http, no eval/exec, no
shell. The test suite pins this with an AST audit
(tests/test_security.py) so the guarantee cannot drift silently.
