# VATA Platform — Evidence-Verification Guide

This guide provides exact, reproducible commands to independently verify VATA Sentinel signed reports, reproducible case bundles, and archived evidence packages.

## 1. Verify a VATA Sentinel Reproducible Case Bundle
```bash
# Step 1: Verify SHA256SUMS.txt with standard OS tools
(cd /path/to/case_bundle && sha256sum -c SHA256SUMS.txt)

# Step 2: Run VATA Sentinel fail-closed bundle verifier (SHA256SUMS + schema + self-hash + Ed25519 signature)
vata-sentinel verify --case-dir /path/to/case_bundle --pub /path/to/operator.pub.json
# Expected exit code: 0
# Expected JSON fields: "valid": true, "manifest_ok": true, "trust_level": "CRYPTOGRAPHICALLY_VERIFIED"
```

## 2. Verify a Single Signed Report (Including Archived v0.1.0 Reports)
```bash
vata-sentinel verify-report validation/live_grok_signed_report.json --pub validation/operator.pub.json
# Expected exit code: 0
# Expected JSON fields: "valid": true, "schema_ok": true, "integrity_ok": true, "signature_ok": true, "trust_level": "CRYPTOGRAPHICALLY_VERIFIED"
```

## 3. Verify Prior MCP-SIU Evidence Packages (Read-Only)
```bash
for f in \
  /workspace/vata-siu-behavioral-detection/SHA256SUMS.txt \
  /workspace/vata-siu-behavioral-detection/prospective-2026-12-22/SHA256SUMS.txt \
  /workspace/vata-siu-behavioral-detection/provenance-enrichment-gate/SHA256SUMS.txt \
  /workspace/vata-siu-behavioral-detection/final-release-hardening/SHA256SUMS.txt; do
  (cd "$(dirname "$f")" && sha256sum -c SHA256SUMS.txt)
done
```

## 4. Verify Frozen MCP-SIU Behavioral Detector Integrity
```bash
git -C /workspace/mcp-siu diff 1d1432df..HEAD -- mcp_siu/config_url.py mcp_siu/engine.py mcp_siu/traffic.py | wc -c
# Expected output: 0
```

## 5. Verify Release-Prep Bundle Manifest & Signature
```bash
cd /workspace/vata-platform-release-prep
sha256sum -c SHA256SUMS.txt
```


## RC2: Verifying mcp-authscan Reports Referenced by an Investigation
VATA Sentinel delegates integrity and signature checks of real mcp-authscan reports to the authoritative engine. To reproduce its decision independently:

`@@`bash
python -m mcp_authscan.verify --json REPORT.json                 # packaged pinned key history
python -m mcp_authscan.verify --json --keys keys.json REPORT.json # signer's published keys.json
python -m mcp_siu [--keys keys.json] REPORT.json
`@@`

Compare `integrity.verdict` and `authenticity.verdict` with the `authscan_integrity` and `authscan_authenticity` fields of the Sentinel `siu_report_verification` evidence record.
