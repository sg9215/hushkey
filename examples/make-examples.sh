#!/usr/bin/env bash
# Regenerate every committed example artifact from the committed fixtures.
# CI byte-replays these outputs; they must stay deterministic (no timestamps).
set -euo pipefail
cd "$(dirname "$0")/.."

export HK_DEMO_GITHUB_TOKEN="hk_demo_TESTTEST_token_4f7a9c2e8b1d6a3f"
export HK_DEMO_OPENAI_KEY="hk_demo_TESTTEST_key2_7712bb4e9d0c53aa"
HK=(python3 hushkey.py)

# 1) exec: a child that would happily print the token raw, base64 and hex.
#    Everything that comes back is scrubbed.
"${HK[@]}" exec --drawer examples/drawer.demo.json --profile demo-github -- \
  python3 -c "import os,base64; t=os.environ['GITHUB_TOKEN']; print('token:',t); print('b64:',base64.b64encode(t.encode()).decode()); print('hex:',t.encode().hex())" \
  > examples/exec-demo.output.txt

# 2) audit the leaky fixture: both reports must exit 2 (EXPOSED)
set +e
"${HK[@]}" audit --drawer examples/drawer.demo.json \
  examples/fixtures/transcript-leaky.txt > examples/reports/audit-leaky.report.md
rc_md=$?
"${HK[@]}" audit --drawer examples/drawer.demo.json --format json \
  examples/fixtures/transcript-leaky.txt > examples/reports/audit-leaky.report.json
rc_json=$?
set -e
if [ "$rc_md" -ne 2 ] || [ "$rc_json" -ne 2 ]; then
  echo "expected exit 2 for the leaky transcript, got $rc_md/$rc_json"; exit 1
fi

# 3) audit the clean fixture: must exit 0 (CLEAN)
"${HK[@]}" audit --drawer examples/drawer.demo.json \
  examples/fixtures/transcript-clean.txt > examples/reports/audit-clean.report.md

# 4) proof: no secret bytes (raw or encoded) in any regenerated artifact
python3 - <<'PY'
import base64
secret = b"hk_demo_TESTTEST_token_4f7a9c2e8b1d6a3f"
paths = (
    "examples/exec-demo.output.txt",
    "examples/reports/audit-leaky.report.md",
    "examples/reports/audit-leaky.report.json",
    "examples/reports/audit-clean.report.md",
)
for path in paths:
    blob = open(path, "rb").read()
    assert secret not in blob, "raw secret leaked into " + path
    assert base64.b64encode(secret) not in blob, "encoded secret in " + path
    assert secret.hex().encode() not in blob, "hex secret in " + path
print("all regenerated artifacts are secret-free")
PY

echo "examples regenerated"
