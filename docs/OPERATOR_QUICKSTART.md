# VATA Sentinel — Operator Installation & Quick-Start Guide

For supervised real-world evaluation, start with the [v0.3.0 operational pilot guide](PILOT.md). This guide also covers the broader investigation and verification workflows.

## 1. Prerequisites
- Python `>= 3.11` (validated on Python `3.13.5`)
- `mcp-siu >= 0.28.1` (released as `0.28.1` with the config_url detector hardening from `9280a748ce9e450f8e3314b86f64b9a466ef6839`; `mcp-siu 0.28.0` contains the detector blocked in the Dec 21 release review and does not satisfy this requirement)
- `mcp-authscan >= 1.1.61` (runtime dependency of `mcp-siu`)
- `vata-sentinel == 0.3.0` for the current pilot; use the published release wheel and verify its checksum. MCP integrations are optional for standalone gate-only evaluation.

## 2. Installation (Local / Offline Wheel or Editable)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
python -m pip install ./vata_sentinel-0.3.0-py3-none-any.whl
```
Install the platform integrations into the same environment as Sentinel, for example `pip install "vata-sentinel[platform]==0.3.0"` (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`). Source checkouts are not used.

> **RC3 verifier trust boundary:** mcp-siu and mcp-authscan are loaded only from installed, version-constrained distributions (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`) of Sentinel's own Python environment. Every verifier subprocess runs as an isolated interpreter (`sys.executable -I`) through a provenance gate, with `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE` and `MCP_SIU_PATH` removed from its environment, `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1` set, and a neutral working directory. The RC2 `/workspace/mcp-siu` fallback is removed; `MCP_SIU_PATH` and the `siu_repo_path` argument are ignored. If a required verifier is missing, too old, or resolves outside its installed distribution, Sentinel does not run it: the tool result is a failure (`VATA_VERIFIER_UNAVAILABLE`) and dependent claims abstain (`NOT_ESTABLISHED`); nothing is reported as verified. The compatibility field `siu_source` is always `installed`, and `compatibility.verifier_provenance` shows the distribution version and resolved module path actually used.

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

### E. Deterministic pre-action applicability gate (v0.3.0)

```bash
vata-sentinel gate-action alert.json signed-review.json --pub reviewer-keys.json --decision CLOSE
```

Use a trusted incident source and independently signed review with pinned keys. Only exit 0 and `allowed: true` permit proceeding to the caller's separate authorization controls; exit 4 requires review, 10 invalid input, 20 verification failure, and every other exit fails closed. During the pilot, record receipts only; do not execute actions. See [the pilot guide](PILOT.md) for historical replay and the review trust contract.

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
When an incident manifest references real mcp-authscan reports, set `artifacts.authscan_keys_path` to the signer's published mcp-authscan `keys.json` (a JSON list of `{key_id, alg, public_key}`), a `{"keys": [...]}` document, or a `key-history-v1` file. Report integrity and signature verification are delegated to `mcp_authscan.verify` (>=1.1.61) and `mcp-siu`. Each `siu_report_verification` evidence record reports `integrity_status` (`INTACT` / `ALTERED` / `NOT_CHECKED`) and `trust_level` (`CRYPTOGRAPHICALLY_VERIFIED` / `UNSIGNED` / `UNKNOWN_KEY` / `VERIFICATION_FAILED` / `VERIFICATION_UNAVAILABLE`). An intact unsigned report is never treated as tampered. Because it is unsigned, its authorship is not established, so claims that require cryptographic verification safely abstain (`NOT_ESTABLISHED`). A previously signed report whose signature was removed looks exactly like a genuinely unsigned report (`INTACT / UNSIGNED`, claim `NOT_ESTABLISHED`); Sentinel cannot detect signature removal. Supplying `authscan_keys_path` makes mcp-siu report `COMPROMISED` (`H01_AUTHSCAN_VERIFY_FAILED`) for unsigned reports, which Sentinel records in `siu_cli_verdict` but does not escalate. A present but invalid signature is `SIGNATURE_INVALID` (`FAILED`) and contradicts the integrity claim. `NOT_ESTABLISHED` is abstention, not proof of authenticity. See `docs/EVIDENCE_VERIFICATION.md`, "RC2: Interpreting AuthScan Report Verification Results".

## 7. Running the Test Suite

`mcp-authscan` and `mcp-siu` are not declared dependencies of `vata-sentinel` (`pyproject.toml` lists only `cryptography` and `jsonschema`). They are optional runtime integrations that Sentinel invokes as subprocesses.

- **Repository development venv** (`pip install -e ".[dev]"`): installs neither `mcp-authscan` nor `mcp-siu`. At RC3 the result is `44 passed, 41 skipped`: tests that execute real installed mcp-siu skip (including the 11 authoritative-engine tests, whose skip reason is "authoritative mcp_authscan.verify engine (>=1.1.61) and mcp-siu required"), as do RC3 isolation tests that need the installed distributions. A skipped test is not a passed test.
- **Clean isolated release verification**: install the RC3 wheels (`vata-sentinel` and the RC3 `mcp-siu` 0.27.0 build from `8874a203`) plus `mcp-authscan==1.1.61`, then run the suite from outside the source tree. All tests execute: `85 passed, 0 skipped`. This is the result that establishes RC3 release readiness.
- The current v0.3.0 repository CI workflow installs `.[dev,platform]`, runs pytest, the deterministic demo and signed report verification. The older RC3 counts above are historical, not a new v0.3.0 test receipt. The published v0.3.0 release workflow completed successfully on the tagged commit; no independent pilot has been completed.

## Read-only skill-bundle provenance check

```bash
vata-sentinel verify-skill-bundle ./skill_bundle --pub ./keys/publisher.pub.json
```

The bundle directory must contain `bundle-manifest.json` (a JSON object whose `files` map lists every file's SHA-256, excluding the manifest and envelope) and `bundle-envelope.json` (`key_id`, `manifest_sha256`, and an Ed25519 `signature` over the manifest bytes). The check reads files only and never executes or imports bundle content.

| Verdict | Exit | Meaning |
|---|---|---|
| `SUPPORTED` | 0 | Trusted signature and every file matches, with no added or missing files. |
| `CONTRADICTED` | 5 | Trusted signature, but files were changed, added or removed. |
| `NOT_ESTABLISHED` | 4 | Unsigned, untrusted or invalid signature, malformed or unsafe manifest, symlink, or unreadable bundle. |

A provenance match shows only that the bytes equal the attested bytes. It does not show that the content is benign or that any agent executed it.

For real GitHub-hosted skills.sh skills, use `inspect-skills-sh`, `record-skills-sh-audit` and `verify-skills-sh`. See [SKILLS_SH.md](SKILLS_SH.md).

## Declared labels vs observed evidence (opt-in claim type)

A claim with `claim_type` `declared_observed_consistency` is qualified by comparing declared labels with observed values. Put the declared labels in the claim's `parameters.declared`. Each evidence record may carry `details.declared` and `details.observed`.

- `CONTRADICTED`: a VERIFIED record observes a declared field with a different value.
- `NOT_ESTABLISHED`: declared labels are missing, no record is associated, a record is not VERIFIED, the observation is missing, or a declared field was not observed.
- `SUPPORTED`: every associated record is VERIFIED and observes every declared field with the same value.

For this claim type, a record's own `supports_claim_id` signal cannot make the claim SUPPORTED. A VERIFIED record whose `contradicts_claim_id` names the claim makes it `CONTRADICTED`. Values are compared strictly, so JSON `true`/`false` never matches `1`/`0`.

If the claim sets no `expected_artifact`, only evidence records that carry `details.declared` or `details.observed` are compared. If it sets `expected_artifact`, every selected record is compared, and a selected record without an observation leaves the claim `NOT_ESTABLISHED`. Other claim types keep their previous behavior, including generic claims that rely on `supports_claim_id`.
