<p align="center">
  <img src="assets/banner.png" alt="hushkey" width="880">
</p>

# hushkey

**The agent that never hears your keys.**

A zero-dependency, local credential broker for AI agents. The drawer
stores only *references* to secrets (environment variable names,
secret-file paths) - never values. `exec` injects the resolved secret
into the child process environment and scrubs every occurrence of it -
raw, base64 and hex - from all output before anything returns to the
agent's transcript. `audit` proves a saved transcript contains none of
your secrets.

```text
$ export HK_DEMO_GITHUB_TOKEN=hk_demo...
$ python3 hushkey.py exec --profile github -- gh auth status

token in env: [hushkey:redacted]      <- child saw it, transcript never did
exit: 0

$ python3 hushkey.py audit --drawer ~/.hushkey/drawer.json session.log

[critical] KZ-001 drawer-secret-exact - profile `github` (env:GITHUB_TOKEN)
           1 occurrence (line 41) - preview `ghp...[41B]`
Summary: 1 finding | verdict: EXPOSED - rotate it now
```

(Committed, real outputs: [examples/exec-demo.output.txt](examples/exec-demo.output.txt),
[examples/reports/audit-leaky.report.md](examples/reports/audit-leaky.report.md).)

[![CI](https://github.com/sg9215/hushkey/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/hushkey/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-success)](#security-model)
[![Finding codes](https://img.shields.io/badge/finding_codes-5-red)](references/finding-codes.md)

## The problem

Agents need credentials to do real work - and the two default flows
are both unsafe:

1. **Pasting the key into the chat** makes it part of the transcript:
   it lands in provider logs, analytics, shared sessions and every
   future context window. "Once a key enters chat history, it
   propagates to LLM providers, analytics pipelines, support
   dashboards, and future context windows."
   ([camelRun write-up](https://camelai.com/blog/never-give-ai-agents-api-keys-credential-brokering))
2. **Exporting the key into the agent's environment** parks it where
   the first `printenv`, verbose error or `--trace` flag from any
   child process copies it into the transcript anyway. AI agents leak
   keys through exactly these paths: credentials echoed in text
   output, written to logs and temp files, passed on to unrelated
   services
   ([AI Security Guard](https://aisecurityguard.io/learn/how-to/how-to-prevent-ai-agents-from-leaking-api-keys)),
   and researchers keep pulling real leaked keys out of LLM systems
   ([GitGuardian](https://blog.gitguardian.com/llm-api-key-leakage)).

The supply-chain side is not hypothetical: Koi Security's ClawHavoc
audit found 341 malicious skills shipping AMOS infostealers that
harvest keychain passwords, browser data and SSH keys; Unit 42
documented skills engineered to pass automated scanning; IBM X-Force
counted 1,100+ malicious skills on one marketplace; Snyk's
ToxicSkills scan found 36.8% of sampled skills flawed and 76 confirmed
malicious. MCP tool-poisoning research shows attacker tool descriptions
directing clients to read host credential files like `~/.cursor/mcp`
([CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-openclaw-clawhub-supply-chain-risk-2026070),
[Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk),
[Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub),
[Datadog](https://www.datadoghq.com/blog/monitor-mcp-servers)).
Credential harvesting is the primary monetization path for agent
attacks - so the credential itself deserves a defended route.

Credential brokering is the accepted fix - "Agents should not possess
credentials" ([Infisical
agent-vault](https://github.com/infisical/agent-vault)) - but every
existing implementation makes you adopt a platform:

| Approach | Examples | What it asks of you |
|---|---|---|
| Hosted zero-trust runtimes | camelRun, 1Password Credential Broker | send your agents' traffic through their plane |
| HTTP credential proxies | Infisical agent-vault | run a daemon, configure per-API routing |
| Ecosystem-specific gating | blindkey (OpenClaw) | tie yourself to one agent |
| Env-injection wrappers | `op run`, aws-vault, sops | inject the key - but nothing scrubs the return path or audits transcripts |

hushkey fills the local gap: **one file, no daemon, no network, any
command, any agent** - with a return path that is scrubbed and an
audit that proves the transcript stayed clean.

## What it does

| Command | What |
|---|---|
| `hushkey exec --profile github -- gh auth status` | resolve the drawer reference, inject the secret into a **minimal child environment** (PATH, HOME, TMPDIR, LANG, TERM + the key; `--inherit-env`/`--pass-env` are explicit opt-ins), capture both streams with caps, **scrub the secret (raw + base64 + hex forms) from everything that returns**, exit with the child's code (124 timeout, 125 broker/cap, 126/127 spawn errors) |
| `hushkey audit session.log` | scan a saved transcript for drawer secrets (exact **and encoded**, with exact occurrence counts and line numbers), 12 platform token formats, PEM private-key blocks, secret-shaped assignments - masked previews only, verdict CLEAN/EXPOSED |
| `hushkey init` / `hushkey list` / `hushkey codes` | atomic 0600 drawer template; profile listing that never shows values; the KZ-001..005 taxonomy |

Every finding is masked evidence - `ghp...[41B]` - never the secret.
The drawer schema has no field a value could hide in; a literal
secret where a reference belongs is refused at load time.

## Architecture

```
drawer (references only)          child process
        |                                ^
        v                                | env = allowlist + secret
  resolve (env: / file:)                 |
        |                          stdout / stderr
  build variants (raw, rstripped,         | capped capture
   base64 x4, hex x2, longest first)     v
        +--------------------------> scrub -> [hushkey:redacted]
                                         |
                                         v
                              agent transcript (clean)
```

- Single-file engine (`hushkey.py`), stdlib only, Python >= 3.10.
- No daemon, no sockets, no eval/exec, no shell - children are argv
  lists. The test suite pins the import surface with an AST audit.
- Bounded everywhere: drawer 64 KiB, 64 profiles, secret files 1 MiB,
  child output 1 MiB/stream (default), runtime 600 s (default),
  transcripts 64 MiB (default), 200 matches per pattern.
- Deterministic: no timestamps; the committed example reports
  byte-replay in CI.

## Installation

```bash
git clone https://github.com/sg9215/hushkey.git
# optional: put hushkey.py anywhere on PATH
python3 hushkey.py init          # creates ~/.hushkey/drawer.json (0600)
# edit the drawer to point at your real env vars / secret files, then:
python3 hushkey.py exec --profile example-github -- gh auth status
```

Requires Python 3.10+. Nothing else.

## Usage

Run a credentialed command without exposing the credential:

```bash
export GITHUB_TOKEN=ghp_...           # set in your shell, not in the chat
python3 hushkey.py exec --profile github -- gh repo view sg9215/hushkey
```

Pass more than one profile (`aws-key-id` + `aws-secret`), select extra
parent variables (`--pass-env AWS_REGION`), or widen the environment
(`--inherit-env`). Bound long jobs with `--timeout 30` and noisy ones
with `--max-output-kb 64`.

Audit a transcript before sharing it:

```bash
python3 hushkey.py audit --drawer ~/.hushkey/drawer.json session.log
# exit 0 = CLEAN, exit 2 = EXPOSED (masked findings, rotate advice)
```

For agents: the [SKILL.md](SKILL.md) teaches when to invoke the broker
instead of letting a secret anywhere near the context window, and the
workflow to follow.

## Configuration

The drawer (`~/.hushkey/drawer.json`, override with `--drawer`):

```json
{
  "version": 1,
  "profiles": {
    "github": {"source": "env:GITHUB_TOKEN", "inject_as": "GITHUB_TOKEN"},
    "openai": {"source": "file:~/.hushkey/openai.key", "inject_as": "OPENAI_API_KEY"}
  }
}
```

Full schema, validation rules and failure modes:
[references/drawer-format.md](references/drawer-format.md).

## Security model

- **Zero network** by the broker itself; it only spawns the command you
  name. No telemetry, no update checks, nothing.
- **Fail closed**: invalid drawers, literal secrets in drawers,
  unresolvable references, oversized inputs - all refused with
  messages that name profiles and references, never values.
- **Least privilege**: minimal child environment by default.
- **Honest limit, stated plainly**: hushkey is a transcript broker, not
  a sandbox. A *deliberately malicious* child process holds the secret
  and can transform it (reversed, re-encoded, exfiltrated over the <!-- foundry:ignore -->
  network) past byte-level scrubbing. If you do not trust the command,
  do not run it - or run it in a real sandbox. Every secret manager
  draws this same line (`ssh-agent` cannot protect you from a hostile
  ssh client). Details and the alternatives landscape:
  [references/threat-model.md](references/threat-model.md).
- A CLEAN audit is evidence, not proof: shape-based scanning misses
  bare random passwords and transformed secrets.

## Testing

```bash
cd tests && python3 -m unittest discover -v
```

96 tests: drawer fail-closed matrix, exec exit-code contract (including
signal, timeout and cap kills), scrub coverage (raw/base64/urlsafe/hex,
kitchen-sink output), env isolation, transcript audit detection and
masking, injection resistance (transcript text cannot steer verdicts),
pathological-input timing, match-cap pinning, AST import audit, and
regression pins. CI replays the example artifacts byte-for-byte and
asserts the regenerated outputs are secret-free.

## Known limitations

- Transformed secrets (reversed, rot13, split across lines) are not
  tracked - only exact bytes and standard base64/hex encodings.
- Secrets shorter than 8 bytes are scrubbed in exact form only.
- No OS keychain integration (yet): references are env vars and files,
  which every secret manager can expose.
- KZ-005 assignment matching is shape-based and will flag configuration
  examples; previews are masked, review is one keystroke.

## License

[MIT](LICENSE)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md) - please do not open public issues for
vulnerabilities.
