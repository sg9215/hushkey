#!/usr/bin/env python3
"""hushkey - the agent that never hears your keys.

A zero-dependency, local credential broker for AI agents.

The drawer (~/.hushkey/drawer.json) stores only *references* to secrets
(environment variable names, secret-file paths) - never secret values.
`exec` injects the resolved secret into the child process environment
and scrubs every occurrence of it (and its base64/hex encodings) from the
output before anything returns to the agent's context. `audit` scans a
saved transcript for drawer secrets and known credential formats and
returns a masked, deterministic report.

Design contract:
- zero network calls by hushkey itself (it only spawns the user command)
- no shell, no eval/exec, argv lists only
- bounded: drawer size, profile count, secret file size, child output,
  runtime timeout, audit transcript size, pattern match counts
- deterministic: no timestamps, byte-replayable reports
- fail-closed: literal secrets in the drawer are refused; unknown
  profiles, unresolvable references and invalid transcripts are errors

Exit codes:
- exec: child exit code (128+N on signals); 124 timeout; 125 hushkey
  operational error or output-cap kill; 126 not executable; 127 not found
- audit: 0 CLEAN, 2 EXPOSED, 3 refusal, 4 usage
- init/list/codes: 0 ok, 3 operational, 4 usage

Python >= 3.10, standard library only.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

VERSION = "1.0.0"
TOOL = "hushkey"
MASK = b"[hushkey:redacted]"

DEFAULT_DRAWER = Path.home() / ".hushkey" / "drawer.json"

DRAWER_MAX_BYTES = 64 * 1024
DRAWER_MAX_PROFILES = 64
SECRET_FILE_MAX_BYTES = 1024 * 1024
MIN_ENCODE_BYTES = 8
MAX_VARIANTS_PER_KIND = 8
MATCH_CAP = 200

EXEC_TIMEOUT_DEFAULT = 600.0
EXEC_TIMEOUT_MIN, EXEC_TIMEOUT_MAX = 1.0, 86400.0
OUTPUT_CAP_KB_DEFAULT = 1024
OUTPUT_CAP_KB_MIN, OUTPUT_CAP_KB_MAX = 1, 65536
AUDIT_MAX_MB_DEFAULT = 64
AUDIT_MAX_MB_MIN, AUDIT_MAX_MB_MAX = 1, 1024

ENV_ALLOW = ("PATH", "HOME", "TMPDIR", "LANG", "TERM")
ENV_PREFIX_ALLOW = ("LC_",)

PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

FINDINGS = {
    "KZ-001": ("drawer-secret-exact", "critical",
               "byte-for-byte occurrence of a drawer-referenced secret"),
    "KZ-002": ("drawer-secret-encoded", "critical",
               "base64/hex encoding of a drawer-referenced secret"),
    "KZ-003": ("known-token-format", "high",
               "string matching a known platform token format"),
    "KZ-004": ("private-key-material", "critical",
               "PEM private key block"),
    "KZ-005": ("secret-assignment", "medium",
               "key=value or JSON assignment whose value is secret-shaped"),
}

TOKEN_PATTERNS = (
    ("GitHub PAT (ghp_)", re.compile(rb"ghp_[A-Za-z0-9]{30,255}")),
    ("GitHub OAuth token (gho_)", re.compile(rb"gho_[A-Za-z0-9]{30,255}")),
    ("GitHub refresh token (ghr_)", re.compile(rb"ghr_[A-Za-z0-9]{30,255}")),
    ("GitHub app token (ghs_)", re.compile(rb"ghs_[A-Za-z0-9]{30,255}")),
    ("fine-grained GitHub PAT (github_pat_)",
     re.compile(rb"github_pat_[A-Za-z0-9_]{20,255}")),
    ("OpenAI-style key (sk-)", re.compile(rb"sk-(?:proj-)?[A-Za-z0-9_-]{20,255}")),
    ("Anthropic key (sk-ant-)", re.compile(rb"sk-ant-[A-Za-z0-9_-]{20,255}")),
    ("AWS access key id (AKIA)", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("Slack token (xox)", re.compile(rb"xox[baprse]-[A-Za-z0-9-]{10,255}")),
    ("Google API key (AIza)", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("npm token (npm_)", re.compile(rb"npm_[A-Za-z0-9]{30,255}")),
    ("GitLab token (glpat-)", re.compile(rb"glpat-[A-Za-z0-9_-]{20,255}")),
)
PEM_RE = re.compile(rb"-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----")
ASSIGN_RE = re.compile(
    rb"(?:api[_-]?key|apikey|secret|token|passwd|password|pwd|access[_-]?key)"
    rb"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-+/=.]{16,255})")

DRAWER_TEMPLATE = {
    "version": 1,
    "profiles": {
        "example-github": {
            "source": "env:HUSHKEY_EXAMPLE_GITHUB_TOKEN",
            "inject_as": "GITHUB_TOKEN",
        },
        "example-openai": {
            "source": "file:~/.hushkey/openai.key",
            "inject_as": "OPENAI_API_KEY",
        },
    },
}


class Parser(argparse.ArgumentParser):
    """argparse that exits 4 on usage errors (stable CLI contract)."""

    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("hushkey: error: %s\n" % message)
        raise SystemExit(4)


def fail(code: int, message: str) -> None:
    sys.stderr.write("hushkey: %s\n" % message)
    raise SystemExit(code)


# --------------------------------------------------------------------------
# drawer
# --------------------------------------------------------------------------

def load_drawer(path: Path) -> dict:
    """Load and strictly validate the drawer. Fail-closed; never prints values."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        fail(3, "drawer not found: %s (run 'hushkey init')" % path)
    except OSError as exc:
        fail(3, "cannot read drawer %s: %s" % (path, exc.strerror))
    if len(raw) > DRAWER_MAX_BYTES:
        fail(3, "drawer exceeds %d bytes: %s" % (DRAWER_MAX_BYTES, path))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(3, "drawer is not valid UTF-8 JSON: %s" % exc)
    if not isinstance(data, dict) or data.get("version") != 1:
        fail(3, 'drawer must be a JSON object with "version": 1')
    profiles = data.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        fail(3, 'drawer must contain a non-empty "profiles" object')
    if len(profiles) > DRAWER_MAX_PROFILES:
        fail(3, "drawer has more than %d profiles" % DRAWER_MAX_PROFILES)
    for name, spec in profiles.items():
        if not isinstance(name, str) or not PROFILE_NAME_RE.match(name):
            fail(3, "invalid profile name %r (lowercase kebab-case, max 32)" % name)
        if not isinstance(spec, dict):
            fail(3, "profile '%s' must be an object" % name)
        if set(spec) != {"source", "inject_as"}:
            fail(3, "profile '%s' must have exactly 'source' and 'inject_as'; "
                    "drawers hold references, never secret values" % name)
        source = spec["source"]
        if (not isinstance(source, str) or len(source) < 5
                or not (source.startswith("env:") or source.startswith("file:"))):
            fail(3, "profile '%s': source must be 'env:VAR_NAME' or 'file:/path' - "
                    "literal secrets in the drawer are refused" % name)
        if source.startswith("env:") and not ENV_NAME_RE.match(source[4:]):
            fail(3, "profile '%s': invalid env variable name in source" % name)
        inject_as = spec["inject_as"]
        if not isinstance(inject_as, str) or not ENV_NAME_RE.match(inject_as):
            fail(3, "profile '%s': invalid inject_as environment variable name" % name)
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        sys.stderr.write("hushkey: warning: drawer permissions are looser "
                         "than 0600: %s\n" % path)
    return profiles


def resolve_secret(profile: str, spec: dict):
    """Resolve a drawer reference to raw secret bytes.

    Returns (raw | None, source_label, reason | None). Never prints values.
    """
    source = spec["source"]
    if source.startswith("env:"):
        name = source[4:]
        value = os.environ.get(name)
        if not value:
            return None, "env:%s" % name, "environment variable %s is not set" % name
        return value.encode("utf-8"), "env:%s" % name, None
    path = Path(os.path.expanduser(source[5:]))
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None, "file:%s" % path, "secret file not found: %s" % path
    except OSError as exc:
        return None, "file:%s" % path, "cannot read secret file: %s" % exc.strerror
    if len(raw) > SECRET_FILE_MAX_BYTES:
        return None, "file:%s" % path, "secret file exceeds 1 MiB"
    if not raw.rstrip(b"\r\n"):
        return None, "file:%s" % path, "secret file is empty"
    return raw, "file:%s" % path, None


# --------------------------------------------------------------------------
# scrubbing
# --------------------------------------------------------------------------

def secret_variants(raw: bytes):
    """(exact forms, encoded forms) of a secret, longest first.

    Exact forms: the raw bytes and the newline-stripped bytes.
    Encoded forms: base64 (std/urlsafe, padded/unpadded) and hex
    (lower/upper) of both. Secrets shorter than 8 bytes are only
    scrubbed in exact form to avoid mangling unrelated short strings.
    """
    stripped = raw.rstrip(b"\r\n")
    exact = {raw, stripped}
    encoded = set()
    for value in (stripped, raw):
        if len(value) < MIN_ENCODE_BYTES:
            continue
        b64 = base64.b64encode(value)
        ub64 = base64.urlsafe_b64encode(value)
        encoded.update({
            b64, b64.rstrip(b"="), ub64, ub64.rstrip(b"="),
            value.hex().encode(), value.hex().upper().encode(),
        })
    exact_sorted = sorted((v for v in exact if v), key=len, reverse=True)
    encoded_sorted = sorted(encoded, key=len, reverse=True)
    return exact_sorted[:MAX_VARIANTS_PER_KIND], encoded_sorted[:MAX_VARIANTS_PER_KIND]


def scrub(data: bytes, exact: list, encoded: list) -> bytes:
    """Replace every occurrence of every secret variant with MASK.

    bytes.replace only - linear time, no regex backtracking, immune to
    regex metacharacters inside secrets.
    """
    for variant in list(exact) + list(encoded):
        if variant:
            data = data.replace(variant, MASK)
    return data


# --------------------------------------------------------------------------
# exec
# --------------------------------------------------------------------------

def build_env(inherit: bool, pass_env: list, injection: dict) -> dict:
    """Child environment: minimal allowlist by default, injection on top."""
    if inherit:
        env = dict(os.environ)
    else:
        env = {}
        for key in ENV_ALLOW:
            if os.environ.get(key):
                env[key] = os.environ[key]
        for key in os.environ:
            if key.startswith(ENV_PREFIX_ALLOW):
                env[key] = os.environ[key]
    for name in pass_env:
        if not ENV_NAME_RE.match(name):
            fail(4, "invalid --pass-env variable name: %r" % name)
        if name not in os.environ:
            fail(125, "--pass-env variable not set: %s" % name)
        env[name] = os.environ[name]
    env.update(injection)
    return env


def read_capped(stream, cap: int):
    """Read up to cap+1 bytes from a pipe; returns (data, overflowed)."""
    buf = bytearray()
    while len(buf) <= cap:
        chunk = stream.read(65536)
        if not chunk:
            return bytes(buf), False
        buf += chunk
    return bytes(buf[:cap]), True


def cmd_exec(args) -> int:
    argv = list(args.cmd)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        fail(4, "no command given after --")
    profiles = load_drawer(Path(args.drawer))
    raws = []
    for profile in args.profile:
        if profile not in profiles:
            fail(125, "unknown profile: %s (known: %s)"
                 % (profile, ", ".join(sorted(profiles))))
        raw, _source, reason = resolve_secret(profile, profiles[profile])
        if raw is None:
            fail(125, "profile '%s': %s - refusing to run without the "
                      "credential it was asked to protect" % (profile, reason))
        raws.append((profile, profiles[profile]["inject_as"], raw))
    variants_exact, variants_encoded = [], []
    for _profile, _inject_as, raw in raws:
        exact, encoded = secret_variants(raw)
        variants_exact.extend(exact)
        variants_encoded.extend(encoded)
    injection = {inject_as: raw.rstrip(b"\r\n").decode("utf-8", "surrogateescape")
                 for _p, inject_as, raw in raws}
    env = build_env(args.inherit_env, args.pass_env, injection)
    cap = args.max_output_kb * 1024

    try:
        proc = subprocess.Popen(argv, env=env, stdin=None,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        fail(127, "command not found: %s" % argv[0])
    except PermissionError:
        fail(126, "command not executable: %s" % argv[0])
    except OSError as exc:
        fail(125, "cannot start %s: %s" % (argv[0], exc.strerror))

    result = {}

    def reader(tag, pipe):
        result[tag] = read_capped(pipe, cap)

    threads = [threading.Thread(target=reader, args=("out", proc.stdout)),
               threading.Thread(target=reader, args=("err", proc.stderr))]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + args.timeout
    timed_out = cap_killed = False
    while True:
        try:
            proc.wait(timeout=0.1)
            break
        except subprocess.TimeoutExpired:
            pass
        if any(result[tag][1] for tag in ("out", "err") if tag in result):
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            cap_killed = True
            break
        if time.monotonic() >= deadline:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            timed_out = True
            break
    for thread in threads:
        thread.join()

    out, out_over = result.get("out", (b"", False))
    err, err_over = result.get("err", (b"", False))
    if out_over:
        out += b"\n[hushkey: stdout truncated at %d bytes]" % cap
    if err_over:
        err += b"\n[hushkey: stderr truncated at %d bytes]" % cap
    out = scrub(out, variants_exact, variants_encoded)
    err = scrub(err, variants_exact, variants_encoded)
    if out:
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
    if err:
        sys.stderr.buffer.write(err)
        sys.stderr.buffer.flush()
    if timed_out:
        sys.stderr.write("hushkey: timed out after %gs and killed: %s\n"
                         % (args.timeout, " ".join(argv)))
        return 124
    if out_over or err_over:
        sys.stderr.write("hushkey: output cap (%d KiB per stream) exceeded%s - "
                         "partial output was scrubbed and returned\n"
                         % (args.max_output_kb,
                            "; process killed" if cap_killed else ""))
        return 125
    rc = proc.returncode
    if rc < 0:
        return 128 - rc
    return rc


# --------------------------------------------------------------------------
# audit
# --------------------------------------------------------------------------

def line_of(data: bytes, pos: int) -> int:
    return data.count(b"\n", 0, pos) + 1


def first_lines(data: bytes, needle: bytes, limit: int = 3) -> list:
    lines, pos = [], data.find(needle)
    while pos != -1 and len(lines) < limit:
        lines.append(line_of(data, pos))
        pos = data.find(needle, pos + 1)
    return lines


def preview(match: bytes) -> str:
    text = match.decode("utf-8", errors="backslashreplace")
    return "%s...[%dB]" % (text[:3], len(match))


def cmd_audit(args) -> int:
    transcript = Path(args.transcript)
    try:
        data = transcript.read_bytes()
    except FileNotFoundError:
        fail(3, "transcript not found: %s" % transcript)
    except OSError as exc:
        fail(3, "cannot read transcript %s: %s" % (transcript, exc.strerror))
    max_bytes = args.max_mb * 1024 * 1024
    if len(data) > max_bytes:
        fail(3, "transcript exceeds --max-mb %d (%d bytes) - split the file "
                "or raise the cap" % (args.max_mb, len(data)))

    if args.drawer is not None:
        profiles = load_drawer(Path(args.drawer))
    elif DEFAULT_DRAWER.is_file():
        profiles = load_drawer(DEFAULT_DRAWER)
    else:
        sys.stderr.write("hushkey: no drawer at %s - scanning token formats "
                         "only\n" % DEFAULT_DRAWER)
        profiles = {}

    resolved, unresolved = [], []
    for name in sorted(profiles):
        raw, source, reason = resolve_secret(name, profiles[name])
        if raw is None:
            unresolved.append({"profile": name, "source": source, "reason": reason})
        else:
            resolved.append((name, source, raw))

    findings = []
    for name, source, raw in resolved:
        exact, encoded = secret_variants(raw)
        for variant in exact:
            count = data.count(variant)
            if count:
                findings.append({
                    "code": "KZ-001", "severity": "critical",
                    "profile": name, "source": source,
                    "occurrences": count,
                    "lines": first_lines(data, variant),
                    "preview": preview(variant),
                })
        for variant in encoded:
            count = data.count(variant)
            if count:
                findings.append({
                    "code": "KZ-002", "severity": "critical",
                    "profile": name, "source": source,
                    "occurrences": count,
                    "lines": first_lines(data, variant),
                    "preview": preview(variant),
                })

    seen_spans = set()

    def overlaps(span):
        return any(s <= span[0] < e or s < span[1] <= e for s, e in seen_spans)

    for label, pattern in TOKEN_PATTERNS:
        kept = []
        for match in list(pattern.finditer(data))[:MATCH_CAP]:
            span = (match.start(), match.end())
            if overlaps(span):
                continue
            seen_spans.add(span)
            kept.append(match)
        if kept:
            findings.append({
                "code": "KZ-003", "severity": "high", "pattern": label,
                "occurrences": len(kept),
                "lines": [line_of(data, m.start()) for m in kept[:3]],
                "preview": preview(kept[0].group(0)),
            })
    for match in list(PEM_RE.finditer(data))[:MATCH_CAP]:
        findings.append({
            "code": "KZ-004", "severity": "critical", "pattern": "PEM block",
            "occurrences": 1, "lines": [line_of(data, match.start())],
            "preview": preview(match.group(0)[:32]),
        })
    for match in list(ASSIGN_RE.finditer(data))[:MATCH_CAP]:
        findings.append({
            "code": "KZ-005", "severity": "medium", "pattern": "assignment",
            "occurrences": 1, "lines": [line_of(data, match.start())],
            "preview": preview(match.group(1)),
        })

    severity_rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda f: (severity_rank[f["severity"]], f["code"],
                                 f.get("profile", f.get("pattern", ""))))

    counts = {s: 0 for s in ("critical", "high", "medium")}
    for finding in findings:
        counts[finding["severity"]] += 1
    verdict = "EXPOSED" if findings else "CLEAN"

    report = {
        "tool": TOOL,
        "version": VERSION,
        "file": {
            "path": args.transcript,
            "bytes": len(data),
            "lines": data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0),
        },
        "drawer": {
            "resolved": [name for name, _s, _r in resolved],
            "unresolved": unresolved,
        },
        "findings": findings,
        "summary": {
            "counts": counts,
            "total": len(findings),
            "verdict": verdict,
        },
    }
    if args.format == "json":
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        render_md(report)
    return 2 if findings else 0


def render_md(report: dict) -> None:
    out = []
    out.append("# hushkey audit - secret exposure report")
    out.append("")
    out.append("File: %s (bytes: %d, lines: %d)"
               % (report["file"]["path"], report["file"]["bytes"],
                  report["file"]["lines"]))
    drawer = report["drawer"]
    line = "Drawer: %d profile(s) resolved" % len(drawer["resolved"])
    if drawer["unresolved"]:
        line += (", %d unresolved (source unavailable - not scanned)"
                 % len(drawer["unresolved"]))
    else:
        line += ", 0 unresolved"
    out.append(line)
    out.append("Format scan: KZ-003 known tokens, KZ-004 private keys, "
               "KZ-005 secret assignments")
    out.append("")
    if report["findings"]:
        out.append("## Findings")
        out.append("")
        for finding in report["findings"]:
            who = finding.get("profile") or finding.get("pattern")
            if "profile" in finding:
                detail = "profile `%s` (%s)" % (finding["profile"],
                                                finding["source"])
            else:
                detail = finding["pattern"]
            lines = ", ".join(str(n) for n in finding["lines"])
            if finding["occurrences"] > len(finding["lines"]):
                lines += ", ..."
            out.append("- [%s] %s %s - %s - %d occurrence(s) (line(s) %s) - "
                       "preview `%s`"
                       % (finding["severity"], finding["code"], who, detail,
                          finding["occurrences"], lines, finding["preview"]))
        out.append("")
    out.append("## Summary")
    out.append("")
    counts = report["summary"]["counts"]
    out.append("Findings: %d (critical: %d, high: %d, medium: %d)"
               % (report["summary"]["total"], counts["critical"],
                  counts["high"], counts["medium"]))
    if report["summary"]["verdict"] == "EXPOSED":
        out.append("")
        out.append("Verdict: EXPOSED - treat every confirmed live secret as "
                   "burned: rotate it now, then re-run the audit.")
    else:
        out.append("")
        out.append("Verdict: CLEAN - no drawer secret and no known token "
                   "format found. This is evidence, not proof of safety.")
    sys.stdout.write("\n".join(out) + "\n")


# --------------------------------------------------------------------------
# init / list / codes
# --------------------------------------------------------------------------

def cmd_init(args) -> int:
    path = Path(args.drawer)
    if path.exists():
        fail(3, "refusing to overwrite existing drawer: %s" % path)
    if not path.parent.exists():
        os.makedirs(path.parent, mode=0o700, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(DRAWER_TEMPLATE, handle, indent=2)
        handle.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    print("drawer created: %s" % path)
    print("edit it to reference your real env vars / secret files - "
          "the drawer never stores values")
    return 0


def cmd_list(args) -> int:
    profiles = load_drawer(Path(args.drawer))
    for name in sorted(profiles):
        spec = profiles[name]
        print("%s  %s  ->  inject as %s"
              % (name, spec["source"], spec["inject_as"]))
    print("(secret values are never displayed)")
    return 0


def cmd_codes(args) -> int:
    for code, (name, severity, description) in FINDINGS.items():
        print("%s %-22s [%s] %s" % (code, name, severity, description))
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> Parser:
    parser = Parser(prog="hushkey",
                    description="the agent that never hears your keys - a "
                                "local, zero-dependency credential broker")
    parser.add_argument("--version", action="version",
                        version="hushkey %s" % VERSION)
    sub = parser.add_subparsers(dest="command")

    exec_p = sub.add_parser(
        "exec", help="run a command with a drawer secret injected into its "
                     "environment; the secret (and its encodings) is scrubbed "
                     "from all output before it returns")
    exec_p.add_argument("--drawer", default=str(DEFAULT_DRAWER),
                        help="drawer path (default: %(default)s)")
    exec_p.add_argument("--profile", action="append", required=True,
                        help="drawer profile to inject (repeatable)")
    exec_p.add_argument("--timeout", type=float, default=EXEC_TIMEOUT_DEFAULT,
                        help="kill the child after N seconds "
                             "(default: %(default)s)")
    exec_p.add_argument("--max-output-kb", type=int, default=OUTPUT_CAP_KB_DEFAULT,
                        help="per-stream output cap in KiB "
                             "(default: %(default)s)")
    exec_p.add_argument("--inherit-env", action="store_true",
                        help="pass the full parent environment to the child "
                             "(default: minimal allowlist)")
    exec_p.add_argument("--pass-env", action="append", default=[],
                        help="extra parent variable to pass through "
                             "(repeatable)")
    exec_p.add_argument("cmd", nargs=argparse.REMAINDER,
                        help="command to run, after '--'")
    exec_p.set_defaults(func=cmd_exec)

    audit_p = sub.add_parser(
        "audit", help="scan a saved transcript for drawer secrets and known "
                      "credential formats; masked, deterministic report")
    audit_p.add_argument("transcript", help="transcript/log file to scan")
    audit_p.add_argument("--drawer", default=None,
                         help="drawer path (default: %s if it exists, else "
                              "format scan only)" % DEFAULT_DRAWER)
    audit_p.add_argument("--format", choices=["md", "json"], default="md",
                         help="report format (default: %(default)s)")
    audit_p.add_argument("--max-mb", type=int, default=AUDIT_MAX_MB_DEFAULT,
                         help="refuse transcripts larger than N MiB "
                              "(default: %(default)s)")
    audit_p.set_defaults(func=cmd_audit)

    init_p = sub.add_parser("init", help="create a drawer template "
                                         "(references only, mode 0600)")
    init_p.add_argument("--drawer", default=str(DEFAULT_DRAWER),
                        help="drawer path (default: %(default)s)")
    init_p.set_defaults(func=cmd_init)

    list_p = sub.add_parser("list", help="list drawer profiles (never values)")
    list_p.add_argument("--drawer", default=str(DEFAULT_DRAWER),
                        help="drawer path (default: %(default)s)")
    list_p.set_defaults(func=cmd_list)

    codes_p = sub.add_parser("codes", help="print the finding-code taxonomy")
    codes_p.set_defaults(func=cmd_codes)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_usage(sys.stderr)
        sys.stderr.write("hushkey: error: a command is required "
                         "(exec, audit, init, list, codes)\n")
        return 4
    timeout = getattr(args, "timeout", None)
    if timeout is not None and not (EXEC_TIMEOUT_MIN <= timeout <= EXEC_TIMEOUT_MAX):
        fail(4, "--timeout must be between %g and %g seconds"
             % (EXEC_TIMEOUT_MIN, EXEC_TIMEOUT_MAX))
    cap_kb = getattr(args, "max_output_kb", None)
    if cap_kb is not None and not (OUTPUT_CAP_KB_MIN <= cap_kb <= OUTPUT_CAP_KB_MAX):
        fail(4, "--max-output-kb must be between %d and %d"
             % (OUTPUT_CAP_KB_MIN, OUTPUT_CAP_KB_MAX))
    max_mb = getattr(args, "max_mb", None)
    if max_mb is not None and not (AUDIT_MAX_MB_MIN <= max_mb <= AUDIT_MAX_MB_MAX):
        fail(4, "--max-mb must be between %d and %d"
             % (AUDIT_MAX_MB_MIN, AUDIT_MAX_MB_MAX))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
