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

```bash
python -m mcp_authscan.verify --json REPORT.json                 # packaged pinned key history
python -m mcp_authscan.verify --json --keys keys.json REPORT.json # signer's published keys.json
python -m mcp_siu [--keys keys.json] REPORT.json
```

Compare `integrity.verdict` and `authenticity.verdict` with the `authscan_integrity` and `authscan_authenticity` fields of the Sentinel `siu_report_verification` evidence record.

## RC2: Interpreting AuthScan Report Verification Results

The `siu_report_verification` evidence record and the `report_integrity` claim verdict must be read together. The table lists the observed RC2/RC3 outcomes for real mcp-authscan reports.

| Case | mcp_authscan.verify (integrity, authenticity) | mcp-siu | Sentinel status | integrity_status / trust_level | report_integrity claim |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Signed, signer's published keys supplied | INTACT, SIGNED BY | CLEAN | VERIFIED | INTACT / CRYPTOGRAPHICALLY_VERIFIED | SUPPORTED |
| Signed, no keys supplied (signer not in packaged anchor) | INTACT, UNKNOWN KEY | SUSPECT | UNVERIFIED | INTACT / UNKNOWN_KEY | NOT_ESTABLISHED |
| Genuinely unsigned | INTACT, NOT SIGNED | CLEAN (S05_UNSIGNED soft); COMPROMISED (H01_AUTHSCAN_VERIFY_FAILED hard) if keys were supplied | UNVERIFIED | INTACT / UNSIGNED | NOT_ESTABLISHED |
| Previously signed, signature removed | INTACT, NOT SIGNED | same as genuinely unsigned | UNVERIFIED | INTACT / UNSIGNED | NOT_ESTABLISHED |
| Signature present but invalid / forged | INTACT, SIGNATURE INVALID | COMPROMISED | FAILED | INTACT / VERIFICATION_FAILED (effective_verdict SIGNATURE_INVALID) | CONTRADICTED |
| Content altered | ALTERED | COMPROMISED | TAMPERED | ALTERED / VERIFICATION_FAILED | CONTRADICTED |
| Graded content internally inconsistent (format stage UNREADABLE) | NOT CHECKED, NOT CHECKED | INDETERMINATE | UNVERIFIED | NOT_CHECKED / VERIFICATION_UNAVAILABLE | NOT_ESTABLISHED |

**Unsigned vs. missing (stripped) signature.** A report that was never signed and a previously signed report whose signature was removed produce identical verification evidence: both are `INTACT / UNSIGNED`. Sentinel cannot tell them apart, because nothing in an unsigned report records that a signature ever existed. When `authscan_keys_path` is supplied, mcp-siu reports `COMPROMISED` with `H01_AUTHSCAN_VERIFY_FAILED` for any unsigned report, because supplying keys makes mcp-authscan require a signature. Sentinel keeps that mcp-siu output in `siu_cli_verdict` / `siu_flags` but reports `INTACT / UNSIGNED`, because the authoritative engine reports the content as intact and unsigned. Operators who expect a signed report should compare `siu_cli_verdict` and treat `UNSIGNED` as "no signature present", not as "signature intact".

**Invalid signature.** A signature that is present but fails verification is different: Sentinel reports `FAILED` / `SIGNATURE_INVALID`, records `SIGNATURE_VERIFICATION_FAILED`, and the integrity claim is `CONTRADICTED`.

**Abstention is not authenticity.** `NOT_ESTABLISHED` means the claim was neither confirmed nor refuted. It is not evidence that a report is authentic, that it was originally unsigned, or that no signature was removed. Only `SUPPORTED` (intact and signed by a trusted key) supports authenticity.

**Internal inconsistency vs. tampering.** When mcp_authscan.verify rejects a report at the format stage because its graded content is incomplete or inconsistent, it does not evaluate integrity (`NOT CHECKED`). Sentinel then reports `UNVERIFIED` / `NOT_CHECKED` / `VERIFICATION_UNAVAILABLE` and the integrity claim is `NOT_ESTABLISHED`, unless mcp-siu raises a hard forgery indicator, in which case the result is `TAMPERED`. `TAMPERED` is reserved for independently established alteration: `integrity = ALTERED` from mcp_authscan.verify, or a hard mcp-siu forgery indicator.

**Limits of safe abstention.** Abstention avoids both false authenticity and false tampering claims, but it also means:
- a stripped signature is not flagged as tampering;
- an internally inconsistent report is not classified either way;
- `NOT_ESTABLISHED` must never be reported as "verified", "clean", or "authentic".

## RC3: Verifier Provenance

Report integrity and signature decisions are only as trustworthy as the verifier code that produced them. In RC3 Sentinel runs `mcp_authscan.verify` and mcp-siu only from installed distributions (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`) in its own Python environment, using an isolated interpreter and a sanitized environment. The `siu_report_verification` evidence records `compatibility.verifier_provenance`, which names the distribution, installed version and resolved module path of each engine. If an engine is missing or incompatible, its provenance shows `authorized: false`, the verification abstains (`VERIFICATION_UNAVAILABLE` or tool failure) and no report is marked verified.
