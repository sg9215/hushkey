# Threat model

## The problem

AI agents that do real work need credentials - GitHub PATs, cloud CLI
keys, API tokens. Today's default flows are unsafe in two directions:

1. **Paste into the chat**: the key becomes part of the transcript, so
   it lands in provider logs, analytics, shared sessions and every
   future context window. As Infisical puts it in the agent-vault
   README: "Agents should not possess credentials"; as the camelRun
   zero-trust write-up puts it, "once a key enters chat history, it
   propagates to LLM providers, analytics pipelines, support
   dashboards, and future context windows."
2. **Export into the agent's environment**: the key sits in `env`
   where the first `printenv`, verbose error, `--trace` flag or debug
   echo from any child process copies it into the transcript anyway.

Meanwhile the supply-chain side is not hypothetical: Koi Security's
ClawHavoc audit found 341 malicious skills in a marketplace where AMOS
infostealers harvested keychain passwords, browser data and SSH keys;
Unit 42 documented skills engineered to pass automated scanning; IBM
X-Force counted 1,100+ malicious skills on one marketplace; Snyk's
ToxicSkills found prompt injection in 91% of confirmed malicious
skills. Tool-poisoning research (Invariant Labs, Datadog) shows MCP
tool descriptions directing clients to read host credential files like
`~/.cursor/mcp`. Credential harvesting is the primary monetization
path for agent attacks.

## What hushkey protects

**The return path.** `exec` is the only place the secret is live - in
the child process environment - and every byte that returns to the
agent is scrubbed of the secret's exact bytes, its newline-stripped
form, and its base64 (std/urlsafe, padded/unpadded) and hex encodings.
A child that echoes the token, prints its environment, or dumps an
encoded form returns masks, not secrets. The transcript stays clean.

**The transcript itself.** `audit` proves the property after the
fact: it scans a saved transcript for every drawer secret (exact and
encoded) plus known credential formats, with masked previews only.

**The ambient environment.** The child runs with a minimal allowlist
environment by default, so `printenv` cannot dump *other* ambient
secrets into the transcript either - the least-privilege posture
`--inherit-env` deliberately opts out of.

**The drawer.** It holds references only, and its schema has no field
a value could hide in; a literal secret is refused at load.

## What hushkey does NOT protect

- **A deliberately malicious child.** The child *has* the secret; a
  hostile command can transform it (reverse it, print it one byte per
  line, re-encode it in a private alphabet) and slip the transformed
  form past byte-level scrubbing, or exfiltrate it over the network. <!-- foundry:ignore -->
  hushkey is a transcript broker, not a sandbox. If you do not trust
  the command, run it in a real sandbox (or do not run it). This is
  the same trust line every secret manager draws: `ssh-agent` does not
  protect you from a hostile `ssh` client.
- **Secrets that reach the transcript by other routes** - the user
  typing them, another agent pasting them, a screenshot. hushkey
  cannot prevent pasting; it can refuse to participate (drawer
  references only) and audit the damage after the fact.
- **Split or transformed secrets in audit.** Only exact bytes and
  standard base64/hex encodings are tracked.
- **Unknown formats.** Shape-based scanning (KZ-003..KZ-005) has both
  false negatives (a bare random password) and false positives
  (configuration examples).

## Alternatives landscape

| Approach | Examples | Gap hushkey fills |
|---|---|---|
| Hosted zero-trust runtimes | camelRun (camelai.com), 1Password Credential Broker | they broker in their plane; you send traffic through a platform. hushkey is local and offline |
| HTTP credential proxies | Infisical agent-vault | a daemon + per-API routing config. hushkey is a single file, no daemon, any argv |
| Ecosystem-specific gating | blindkey (OpenClaw) | tied to one agent. hushkey works with any agent that can run a command |
| Env-injection wrappers | 1Password `op run`, aws-vault, sops | inject, but do not scrub the return path and do not audit transcripts |
| Context hygiene plugins | context-mode (keeps tool output out of context generally) | orthogonal: output volume vs credential exposure; complementary |

## Sources

- Snyk, "ToxicSkills: Malicious AI Agent Skills" -
  https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub
- CSA research note on ClawHub supply-chain risk (Bitdefender, Koi
  Security / ClawHavoc, Trend Micro, IBM X-Force, Unit 42) -
  https://labs.cloudsecurityalliance.org/research/csa-research-note-openclaw-clawhub-supply-chain-risk-2026070
- Unit 42, "OpenClaw's Skill Marketplace and the Emerging AI Supply
  Chain Threat" -
  https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk
- Datadog, "Understanding MCP security" -
  https://www.datadoghq.com/blog/monitor-mcp-servers
- Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks" -
  https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- Infisical agent-vault - https://github.com/infisical/agent-vault
- camelRun zero-trust secrets write-up -
  https://camelai.com/blog/never-give-ai-agents-api-keys-credential-brokering
- AI Security Guard, "How to Prevent AI Agents From Leaking API Keys" -
  https://aisecurityguard.io/learn/how-to/how-to-prevent-ai-agents-from-leaking-api-keys
- GitGuardian, "Leaked API Keys in LLMs" -
  https://blog.gitguardian.com/llm-api-key-leakage
