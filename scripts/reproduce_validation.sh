#!/usr/bin/env bash
# scripts/reproduce_validation.sh — one-command external validation for VATA Sentinel.
#
# Run from anywhere inside a clone of the repository:
#     bash scripts/reproduce_validation.sh
#
# What it does (all offline; no XAI_API_KEY or network needed):
#   Check 0  Verify SHA256SUMS.txt for the published validation/ artifacts.
#   Check 1  Verify the archived LIVE Grok signed report
#            (validation/live_grok_signed_report.json) against the trusted public key
#            (validation/operator.pub.json). Expected exit code: 0.
#   Check 2  Run the synthetic investigation offline with the deterministic provider
#            into a fresh temporary directory. Expected exit code: 0.
#   Check 3  Independently verify the newly generated deterministic signed report
#            against validation/operator.pub.json. Expected exit code: 0.
#   Check 4  Copy that report, flip EXACTLY ONE BYTE inside a finding's "reasoning"
#            string (the copy stays valid JSON), and verify it. Expected: rejected
#            fail-closed with a NON-ZERO exit code (20).
#
# Final exit code: 0 only if Checks 0-3 exit 0 AND Check 4 exits non-zero (rejected).
# Otherwise exits 1. All generated files live in a mktemp directory removed on exit,
# so the repository working tree is not modified.
#
# Tool selection: uses .venv/bin/vata-sentinel if present, else "vata-sentinel" on PATH,
# else "python -m vata_sentinel.cli" with .venv/bin/python or python3.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT" || exit 1

LIVE_REPORT="validation/live_grok_signed_report.json"
PUB_KEY="validation/operator.pub.json"

if [ -x ".venv/bin/vata-sentinel" ]; then
  VS=(.venv/bin/vata-sentinel)
elif command -v vata-sentinel >/dev/null 2>&1; then
  VS=(vata-sentinel)
else
  if [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; else PY="python3"; fi
  VS=("$PY" -m vata_sentinel.cli)
fi
if [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; else PY="python3"; fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vata-reproduce.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

FAILURES=0
pass() { echo "RESULT: PASS — $*"; }
fail() { echo "RESULT: FAIL — $*"; FAILURES=$((FAILURES + 1)); }

echo "========================================================================"
echo "VATA Sentinel — external validation reproduction"
echo "========================================================================"
echo "Repository root : $REPO_ROOT"
echo "Verifier command: ${VS[*]}"
echo "Temp directory  : $TMP_DIR (removed on exit)"
echo "Commit          : $(git rev-parse HEAD 2>/dev/null || echo 'n/a (not a git checkout)')"
echo

# ---------------------------------------------------------------- Check 0
echo "------------------------------------------------------------------------"
echo "[Check 0] Checksums of published validation artifacts"
echo "------------------------------------------------------------------------"
echo "$ cd validation && sha256sum -c SHA256SUMS.txt"
( cd validation && sha256sum -c SHA256SUMS.txt ) 2>&1
rc=$?
echo "exit code: $rc"
if [ "$rc" -eq 0 ]; then pass "checksums match"; else fail "checksum mismatch"; fi
echo

# ---------------------------------------------------------------- Check 1
echo "------------------------------------------------------------------------"
echo "[Check 1] Verify archived LIVE Grok signed report"
echo "------------------------------------------------------------------------"
echo "$ ${VS[*]} verify-report $LIVE_REPORT --pub $PUB_KEY"
"${VS[@]}" verify-report "$LIVE_REPORT" --pub "$PUB_KEY" 2>&1
rc=$?
echo "exit code: $rc"
"$PY" - "$LIVE_REPORT" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
es, lp = d["execution_summary"], d["llm_provider"]
print(f"report_id={d['report_id']} provider={lp['provider_name']} model={lp['model']} mode={lp['mode']} "
      f"steps={es['steps_taken']} tools={es['tool_calls_made']} tokens={es['tokens_used']} "
      f"termination={es['termination_reason']}")
print(f"canonical report_sha256={d['report_sha256']}")
print("verdicts: " + ", ".join(f"{f['claim_id']}={f['verdict']}" for f in d["qualified_findings"]))
PYEOF
if [ "$rc" -eq 0 ]; then pass "live Grok report verified"; else fail "live Grok report did not verify"; fi
echo

# ---------------------------------------------------------------- Check 2
echo "------------------------------------------------------------------------"
echo "[Check 2] Run offline synthetic investigation (deterministic provider)"
echo "------------------------------------------------------------------------"
echo "$ ${VS[*]} demo --provider deterministic --out-dir $TMP_DIR"
"${VS[@]}" demo --provider deterministic --out-dir "$TMP_DIR" > "$TMP_DIR/demo.stdout" 2> "$TMP_DIR/demo.stderr"
rc=$?
DET_REPORT="$TMP_DIR/signed_investigation_report.json"
grep -E 'LLM Provider|Execution|Report SHA-256' "$TMP_DIR/demo.stdout" || true
grep -E '^### \[' "$TMP_DIR/demo.stdout" || true
if [ -s "$TMP_DIR/demo.stderr" ]; then echo "--- demo stderr ---"; cat "$TMP_DIR/demo.stderr"; fi
echo "exit code: $rc"
if [ "$rc" -eq 0 ] && [ -f "$DET_REPORT" ]; then pass "deterministic investigation completed"; else fail "deterministic investigation failed"; fi
echo

# ---------------------------------------------------------------- Check 3
echo "------------------------------------------------------------------------"
echo "[Check 3] Independently verify the new deterministic signed report"
echo "------------------------------------------------------------------------"
echo "$ ${VS[*]} verify-report <tmp>/signed_investigation_report.json --pub $PUB_KEY"
"${VS[@]}" verify-report "$DET_REPORT" --pub "$PUB_KEY" 2>&1
rc=$?
echo "exit code: $rc"
if [ "$rc" -eq 0 ]; then pass "deterministic report verified"; else fail "deterministic report did not verify"; fi
echo

# ---------------------------------------------------------------- Check 4
echo "------------------------------------------------------------------------"
echo "[Check 4] One-byte tampering must be rejected (fail-closed)"
echo "------------------------------------------------------------------------"
TAMPERED="$TMP_DIR/tampered_one_byte.json"
"$PY" - "$DET_REPORT" "$TAMPERED" <<'PYEOF'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
report = json.loads(data.decode("utf-8"))
reason = report["qualified_findings"][0]["reasoning"]
needle = json.dumps(reason)[1:-1].encode("utf-8")
idx = data.find(needle)
if idx < 0:
    sys.exit("could not locate finding reasoning string")
# Flip one bit of the first ASCII letter in the reasoning string; stays valid JSON/UTF-8.
pos = next(i for i in range(idx, idx + len(needle)) if chr(data[i]).isalpha())
before = data[pos]
data[pos] ^= 0x01
open(dst, "wb").write(data)
diff = sum(1 for a, b in zip(open(src, "rb").read(), data) if a != b)
json.loads(data.decode("utf-8"))  # confirm still valid JSON
print(f"flipped byte offset {pos}: {chr(before)!r} -> {chr(data[pos])!r}; differing bytes: {diff}; tampered copy parses as valid JSON: True")
PYEOF
rc=$?
if [ "$rc" -ne 0 ]; then fail "could not create one-byte tampered copy"; fi
echo "$ ${VS[*]} verify-report <tmp>/tampered_one_byte.json --pub $PUB_KEY"
"${VS[@]}" verify-report "$TAMPERED" --pub "$PUB_KEY" 2>&1
rc=$?
echo "exit code: $rc"
if [ "$rc" -ne 0 ]; then pass "one-byte tampered report rejected (exit $rc)"; else fail "tampered report was ACCEPTED"; fi
echo

# ---------------------------------------------------------------- Summary
echo "========================================================================"
if [ "$FAILURES" -eq 0 ]; then
  echo "VALIDATION REPRODUCTION: SUCCESS (Checks 0-3 passed; Check 4 tamper rejected)"
  echo "Note: this reproduces verification and the deterministic pipeline only."
  echo "It does not re-run the live Grok investigation (that requires XAI_API_KEY)."
  echo "========================================================================"
  exit 0
else
  echo "VALIDATION REPRODUCTION: FAILURE ($FAILURES check(s) failed)"
  echo "========================================================================"
  exit 1
fi

