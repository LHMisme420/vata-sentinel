# VATA Sentinel — Operator Installation & Quick-Start Guide

## 1. Prerequisites
- Python `>= 3.11` (validated on Python `3.13.5`)
- `mcp-siu >= 0.27.0` (hardening commit `8874a20304d9202b5eaa89922e7d895e7b035cc6`)
- `mcp-authscan >= 1.1.61` (runtime dependency of `mcp-siu`)
- `vata-sentinel >= 0.2.0`

## 2. Installation (Local / Offline Wheel or Editable)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install vata-sentinel-0.2.0-py3-none-any.whl mcp_siu-0.27.0-py3-none-any.whl
```
If running from local repository checkouts without installing `mcp-siu` into the same venv, set `MCP_SIU_PATH=/path/to/mcp-siu`.

## 3. Unified Operator Workflows

### A. Run the Bundled Synthetic Demo
```bash
vata-sentinel demo --out-dir ./demo_run
# or write the demo result as a reproducible case bundle:
vata-sentinel demo --case-dir ./demo_case
```

### B. Run an End-to-End Investigation with Reproducible Case Bundle
```bash
vata-sentinel investigate incident_manifest.json \
  --provider deterministic \
  --sign-key ./keys/operator.key \
  --key-id vata-operator-1 \
  --case-dir ./cases/INC-2026-12-22
```
This writes:
- `signed_investigation_report.json` (schema `vata-sentinel-report-v1`)
- `investigation_summary.md` (sanitized human-readable summary)
- `SHA256SUMS.txt` (deterministic SHA-256 manifest)

### C. Fail-Closed Verification (Single Report or Case Bundle)
```bash
# Verify a reproducible case bundle (SHA256SUMS.txt + schema + hash + Ed25519 signature)
vata-sentinel verify --case-dir ./cases/INC-2026-12-22 --pub ./keys/operator.pub.json

# Verify a single signed JSON report (backward-compatible with v0.1.0)
vata-sentinel verify-report ./signed_investigation_report.json --pub ./keys/operator.pub.json
```

### D. Using Versioned D1 Issuing-Path Manifests & Ed25519 Token Verification
Include a `d1_telemetry` block under `artifacts` in `incident_manifest.json`:
```json
{
  "artifacts": {
    "d1_telemetry": [
      {
        "requests_path": "./raw_d1_requests.json",
        "canary_hits_path": "./raw_d1_canary_hits.json",
        "issuing_path_manifest_path": "./issuing_path_manifest.json",
        "verify_pubkey_pem_path": "./worker_ed25519.pub.pem",
        "verify_pubkey_id": "worker-k1",
        "require_crypto_verification": true
      }
    ]
  }
}
```

## 4. Documented CLI Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success — investigation completed or cryptographic verification passed (`CRYPTOGRAPHICALLY_VERIFIED`). |
| `2` | CLI usage / argument parsing error (`argparse`). |
| `4` | Strict verdict gate (`--strict-exit-codes`): one or more claims returned `NOT_ESTABLISHED` (safe abstention). |
| `5` | Strict verdict gate (`--strict-exit-codes`): one or more claims returned `CONTRADICTED`. |
| `10` | Invalid input: missing file, malformed JSON/manifest, non-object report JSON, missing or malformed report schema or other required packaged resource, missing or malformed public-key file, missing case-bundle directory, invalid budget, or invalid configuration. |
| `20` | Fail-closed verification failure — schema error, SHA-256 mismatch, `SHA256SUMS.txt` tamper/traversal, or invalid/missing Ed25519 signature. |
| `30` | Security boundary violation or unexpected runtime error. |

## 5. Secret & Configuration Hygiene
- Never paste `XAI_API_KEY` or signing private keys into chat, source control, or incident manifests.
- Pass `XAI_API_KEY` via environment variable only when using `--provider grok`.
- Store Ed25519 private signing keys outside the repository with `chmod 600`.

## 6. MCP AuthScan Report Trust Anchors
When an incident manifest references real mcp-authscan reports, set `artifacts.authscan_keys_path` to the signer's published mcp-authscan `keys.json` (a JSON list of `{key_id, alg, public_key}`), a `{"keys": [...]}` document, or a `key-history-v1` file. Report integrity and signature verification are delegated to `mcp_authscan.verify` (>=1.1.61) and `mcp-siu`. Each `siu_report_verification` evidence record reports `integrity_status` (`INTACT` / `ALTERED` / `NOT_CHECKED`) and `trust_level` (`CRYPTOGRAPHICALLY_VERIFIED` / `UNSIGNED` / `UNKNOWN_KEY` / `VERIFICATION_FAILED` / `VERIFICATION_UNAVAILABLE`). An intact unsigned report is never treated as tampered. Because it is unsigned, its authorship is not established, so claims that require cryptographic verification safely abstain (`NOT_ESTABLISHED`).
