# VATA Sentinel

**Autonomous, evidence-qualified AI security investigation agent for MCP and AI agent security events.**

VATA Sentinel integrates with the real [MCP AuthScan](https://github.com/LHMisme420/mcp-authscan) and [MCP-SIU](https://github.com/LHMisme420/mcp-siu) toolchains through authorized, read-only adapters, enforces strict prompt-injection and target-scope boundaries, qualifies every claim into `SUPPORTED`, `CONTRADICTED`, or `NOT_ESTABLISHED` with provenance and limitations, and outputs JSON-Schema-validated, Ed25519-signed investigation reports compatible with `mcp-siu-opsign`.

## Operational pilot — VATA Sentinel v0.5.0

**Available for supervised, read-only evaluation; independent operational validation pending.**

VATA separates a model's recommendation from the independent evidence required to qualify that recommendation. The deterministic gate checks signed incident reviews against trusted event, host, tenant, action, time window and requested decision. It does not execute actions or replace the customer's authorization controls.

- [Operational pilot guide](docs/PILOT.md): inputs, review/key ownership, two-week evaluation, scoring, deliverables and limitations.
- [Release downloads](https://github.com/LHMisme420/vata-sentinel/releases): wheel, source distribution and checksum manifest.
- [Single-use workflow overrides and review behavior indicators](OVERRIDES.md): action-bound signed approvals, single-use ledger, independent access receipts, access-to-approval intervals and rolling approval frequency.
- [Gate contract](#deterministic-evidence-applicability-gate) and [regression tests](tests/test_applicability.py).
- [Historical technical validation](docs/VALIDATION.md): archived v0.1.0 results, not a production benchmark.

Use the pinned release artifacts for reproducible evaluation. The override path does not bypass the hard decision gate; actual access instrumentation, execution integration and production validation are still required.

For the proposed pilot, run the gate on deidentified historical incident records with independently authorized reviews; no model calls, production writes or customer credentials are required. Operator-supplied synthetic retrospective replay results (94/94 mismatched consequential recommendations blocked; 48/48 matched preserved) motivate this control, not a claim of production efficacy.

## Core Components

1. **Autonomous Investigation Orchestrator** (`src/vata_sentinel/orchestrator/agent.py`) — Bounded LLM investigation loop with step, tool-call, token, and wall-clock budgets plus deterministic termination and allowlisted read-only tool dispatch.
2. **LLM Provider Abstraction** (`src/vata_sentinel/llm/`) — Pluggable interface supporting:
   - `GrokLLMProvider` (`--provider grok`): configurable via `XAI_API_KEY`, `XAI_BASE_URL` (default `https://api.x.ai/v1`), and `XAI_MODEL` (default `grok-3-mini`).
   - `DeterministicDemoProvider` (`--provider deterministic`): explicitly labeled offline/rule-based planner (`mode="deterministic_offline"`) for reproducible demos and tests without live API credentials.
3. **MCP AuthScan Adapter** (`src/vata_sentinel/adapters/authscan.py`) — Read-only adapter aligned with real `mcp-authscan` CLI flags (`--json`, `--contact`, `--authorized-by`, `--auth-basis`, `--allow-host`, `--allow-private`), exit codes (`0, 1, 2, 3, 4, 5, 6`), and `schema_version: 3` JSON reports.
4. **MCP-SIU Adapter** (`src/vata_sentinel/adapters/siu.py`) — Wraps real `mcp-siu` (`python -m mcp_siu`), `mcp-siu-traffic` (`python -m mcp_siu.traffic`), and `mcp-siu-canary` (`python -m mcp_siu.canary`), with fail-closed cryptographic and structural tamper detection.
5. **Evidence Qualification Engine & Signed Reporting** (`src/vata_sentinel/qualification/`, `src/vata_sentinel/reporting/`) — Strictly enforces epistemic qualification rules, validates against `schemas/investigation_report.schema.json`, computes canonical SHA-256 digests, and signs/verifies with Ed25519 (`operator_signature` wire-compatible with `mcp-siu-opsign`).

## Quickstart (source checkout for reproducible demos)

```bash
git clone https://github.com/LHMisme420/vata-sentinel.git
cd vata-sentinel
git checkout v0.5.0
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Generate / Refresh the Synthetic Incident Dataset

```bash
python examples/synthetic_incident/build_dataset.py
```

## Run the Competition Demo

```bash
python scripts/run_demo.py
```

Or directly via the CLI:

```bash
vata-sentinel demo --provider deterministic --out-dir demo_output
```

## Run a Custom Investigation

```bash
# Offline deterministic mode
vata-sentinel investigate examples/synthetic_incident/incident_manifest.json \
  --provider deterministic \
  --sign-key examples/synthetic_incident/keys/operator.key \
  --key-id vata-demo-operator-1 \
  --out-json demo_output/custom_report.json \
  --out-md demo_output/custom_summary.md

# Live xAI Grok mode (requires XAI_API_KEY)
export XAI_API_KEY="your-xai-api-key"
export XAI_MODEL="grok-3-mini"
vata-sentinel investigate examples/synthetic_incident/incident_manifest.json \
  --provider grok \
  --sign-key examples/synthetic_incident/keys/operator.key \
  --key-id vata-demo-operator-1 \
  --out-json demo_output/grok_report.json
```

## Verify a Signed Report (Fail-Closed)

```bash
vata-sentinel verify-report demo_output/signed_investigation_report.json \
  --pub examples/synthetic_incident/keys/operator.pub.json
```

Exit code `0` means schema, canonical `report_sha256`, and Ed25519 `operator_signature` all passed against the trusted public key. Any alteration, forged signature, unknown `key_id`, or missing signature exits `20`.

## Run the Test Suite

```bash
pytest -v
```

`mcp-siu` (>=0.28.1) and `mcp-authscan` (>=1.1.61) are optional platform integrations, available as the `platform` extra (`pip install "vata-sentinel[platform]"`). Sentinel loads them only from installed distributions in its own Python environment; source checkouts, `MCP_SIU_PATH` and `PYTHONPATH` are not used.

- Repository development install (`pip install -e ".[dev]"`) without those distributions: `44 passed, 41 skipped` at RC3. Tests that execute real installed mcp-siu skip, including the 11 tests that need the authoritative `mcp_authscan.verify` engine (>=1.1.61). A skipped test is not a passed test.
- Clean isolated install of the RC3 wheels plus the RC3 `mcp-siu` 0.27.0 build (from `8874a203`; not the PyPI `0.27.0` release) and `mcp-authscan==1.1.61`, run outside the source tree: `85 passed, 0 skipped`.

## External Validation Package

- [docs/VALIDATION.md](docs/VALIDATION.md) — historical v0.1.0 architecture, threat model, security boundaries, qualification rules, test/CI results, and limitations.
- [validation/](validation/) — archived live Grok signed report, public verification key, checksums, and redacted live-run transcript.
- `bash scripts/reproduce_validation.sh` — one-command offline reproduction: verifies the archived live report, reruns the deterministic investigation, verifies it, and shows a one-byte tamper being rejected.

This package enables independent reproduction; it has so far only been reproduced in the development environment and on GitHub Actions CI.

## Security Notice

The keypair under `examples/synthetic_incident/keys/` is a **demo-only deterministic test keypair** created for offline reproducible verification. In production, private signing keys must reside in an HSM/KMS or hardware-backed vault and must never be committed to source control.

### Demo-only key files

- `examples/synthetic_incident/keys/operator.key` — **DEMO-ONLY private key** (Ed25519).
- `examples/synthetic_incident/keys/operator.pub.json` — DEMO-ONLY operator public key.
- `examples/synthetic_incident/keys/honeypot.pub.json` — DEMO-ONLY honeypot/canary public key.

All three are synthetic test keys used only for reproducible offline demo verification. They must never be used in production. See [SECURITY.md](SECURITY.md).

## Deterministic evidence applicability gate

Use this **pre-action policy check** after a model proposes CLOSE or CONTAIN and
before an automation executes the proposed action. It does not execute actions,
change existing investigation verdicts, or grant permissions by itself.

```bash
vata-sentinel gate-action alert.json signed-review.json --pub reviewer-keys.json --decision CLOSE
```

The alert must come from a trusted incident source, not the model. Its exact
schema is shown below (illustrative historical timestamps; use current records).
Identifiers are opaque, canonical, case-sensitive values; there are no wildcards.

```json
{
  "event_id": "incident-42",
  "host": "asset-a",
  "tenant": "tenant-a",
  "action": "deployment-7",
  "window_start": "2026-12-23T08:00:00Z",
  "window_end": "2026-12-23T08:05:00Z"
}
```

The independent reviewer supplies a structured review with these fields, signed
using Sentinel's existing `vata_sentinel.reporting.signing.sign_report` helper.
For example, the **unsigned payload** is:

```json
{
  "schema": "vata-decision-review-v1",
  "review_id": "review-42",
  "scope": {
    "event_id": "incident-42",
    "host": "asset-a",
    "tenant": "tenant-a",
    "action": "deployment-7",
    "window_start": "2026-12-23T08:00:00Z",
    "window_end": "2026-12-23T08:10:00Z"
  },
  "conclusion": "AUTHORIZED",
  "issued_at": "2026-12-23T08:06:00Z",
  "valid_until": "2026-12-23T09:00:00Z"
}
```

The authorized reviewer signs with a privately held raw Ed25519 key
(`sign_report(payload, private_key_b64, key_id)`); the resulting JSON includes
`report_sha256` and `operator_signature`. Configure the separate trusted
keyring as a JSON map from key ID to raw base64url Ed25519 public key.
Never grant the LLM access to reviewer private keys or control over the keyring,
alert scope, clock, or policy gate. Do not use the bundled demo key in production.

Only exit **0** and a receipt with `allowed: true` permit proceeding to the
caller's own authorization and execution controls. The caller must check the
receipt against the same immutable alert, review and proposed decision, run the
gate immediately before acting, and enforce any revocation and replay policy.
Exit 4 requires review; 10 is invalid input; 20 is review verification failure.
Every other exit, missing receipt, or runtime failure must block automation.
The related Python API is `vata_sentinel.applicability.evaluate_action`.

The gate requires a valid signature from a pinned reviewer, a current review,
exact event/host/tenant/action binding, coverage of the full incident time
window and a conclusion supporting the requested decision. Confidence scores
and free-text rationales cannot override these requirements. INVESTIGATE never
grants consequential-action permission.

The gate checks applicability of the supplied attestation, not factual truth
or whether a reviewer was correct. It handles one incident and one review, not
conflicting reviews, inventory aliases, revocation, action-specific permissions
or all possible evidence misbinding. The EXP-007 retrospective replay motivated
this control; it does not establish production effectiveness. Existing
investigation behavior and report verification remain unchanged.

## skills.sh skill provenance

`vata-sentinel verify-skills-sh` is a read-only pre-run check that a GitHub-hosted skills.sh skill still matches a signed audit record for one exact commit. See [docs/SKILLS_SH.md](docs/SKILLS_SH.md).

## Pre-deployment MCP auth scan (CI)

`.github/workflows/mcp-predeploy-authscan.yml` runs on pull requests that change
MCP configuration files, repository code (`src/**`, `scripts/**`, `pyproject.toml`),
or the workflow itself, and can be called with `workflow_call`.

- By default on pull requests (`scan_mode=static`), it runs `mcp-authscan`'s
  local static source scanner against the repository's actual code and MCP
  configuration, diffs the PR head against the PR base commit (or an explicit
  `baseline_report_path`), and fails on new issues at or above `min_severity`.
- Callers that supply a real server via `workflow_call` (`scan_mode: live`,
  `target_url`, or `server_start_command`) retain full live loopback or
  explicitly authorized-host scanning (with `scripts/ci_loopback_mcp_server.py`
  available for local loopback test profiles).
- `scripts/ci_predeploy_scan.py` runs `mcp-authscan` with `--contact`,
  `--authorized-by`, `--auth-basis` (and `--allow-private` / `--allow-private-host`
  in live mode) and fails closed (exit 2) on scanner usage errors, unreachable
  targets (scanner exit 3), internal errors, scope refusals, and missing,
  non-schema-3 or incomplete reports. Scanner exit 0, 1 (findings), and 5
  (completed assessment with NOT_OBSERVED probes) are accepted when the report
  is a completed schema-3 report; findings are then judged by
  `vata-sentinel explain-authscan --fail-on-new`.
- `.github/workflows/release-floor-gate.yml` is a reusable `workflow_call` gate
  that blocks release publishing (`publish-github` needs `mcp-siu-floor-gate`)
  if the `mcp-siu>=0.28.1` floor regresses.
- `.github/workflows/release.yml` is the reusable GitHub-only release workflow
  (`workflow_call`, `workflow_dispatch`). `publish-github` needs both
  `verify-and-build` (version match, full test suite, demo, report verification,
  distribution checks) and `mcp-siu-floor-gate`. It refuses to replace an existing
  tag or release and never publishes to PyPI. `.github/workflows/release-v0.7.0.yml`
  calls it on pushes to `release/v0.7.0`; future releases can call it the same way
  or dispatch it with `version`, `title` and `notes`.
- A configured `baseline_report_path` that does not exist fails the job.
- Workflow inputs reach shell steps only through environment variables.
- The uploaded artifact contains only `authscan_diff.json` and
  `pr_authscan_summary.md`, not the raw scanner report or scanner evidence.

Observed locally with mcp-authscan 1.1.61: secure loopback server, scanner exit 5
(`not_observed_present`, 0 findings), job exit 0; insecure loopback server,
scanner exit 1 (3 HIGH findings including ZERO-AUTH), job exit 4.
