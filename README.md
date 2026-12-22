# VATA Sentinel

**Autonomous, evidence-qualified AI security investigation agent for MCP and AI agent security events.**

VATA Sentinel integrates with the real [MCP AuthScan](https://github.com/LHMisme420/mcp-authscan) and [MCP-SIU](https://github.com/LHMisme420/mcp-siu) toolchains through authorized, read-only adapters, enforces strict prompt-injection and target-scope boundaries, qualifies every claim into `SUPPORTED`, `CONTRADICTED`, or `NOT_ESTABLISHED` with provenance and limitations, and outputs JSON-Schema-validated, Ed25519-signed investigation reports compatible with `mcp-siu-opsign`.

## Core Components

1. **Autonomous Investigation Orchestrator** (`src/vata_sentinel/orchestrator/agent.py`) — Bounded LLM investigation loop with step, tool-call, token, and wall-clock budgets plus deterministic termination and allowlisted read-only tool dispatch.
2. **LLM Provider Abstraction** (`src/vata_sentinel/llm/`) — Pluggable interface supporting:
   - `GrokLLMProvider` (`--provider grok`): configurable via `XAI_API_KEY`, `XAI_BASE_URL` (default `https://api.x.ai/v1`), and `XAI_MODEL` (default `grok-3-mini`).
   - `DeterministicDemoProvider` (`--provider deterministic`): explicitly labeled offline/rule-based planner (`mode="deterministic_offline"`) for reproducible demos and tests without live API credentials.
3. **MCP AuthScan Adapter** (`src/vata_sentinel/adapters/authscan.py`) — Read-only adapter aligned with real `mcp-authscan` CLI flags (`--json`, `--contact`, `--authorized-by`, `--auth-basis`, `--allow-host`, `--allow-private`), exit codes (`0, 1, 2, 3, 4, 5, 6`), and `schema_version: 3` JSON reports.
4. **MCP-SIU Adapter** (`src/vata_sentinel/adapters/siu.py`) — Wraps real `mcp-siu` (`python -m mcp_siu`), `mcp-siu-traffic` (`python -m mcp_siu.traffic`), and `mcp-siu-canary` (`python -m mcp_siu.canary`), with fail-closed cryptographic and structural tamper detection.
5. **Evidence Qualification Engine & Signed Reporting** (`src/vata_sentinel/qualification/`, `src/vata_sentinel/reporting/`) — Strictly enforces epistemic qualification rules, validates against `schemas/investigation_report.schema.json`, computes canonical SHA-256 digests, and signs/verifies with Ed25519 (`operator_signature` wire-compatible with `mcp-siu-opsign`).

## Quickstart

```bash
cd /workspace/vata-sentinel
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

`mcp-siu` (>=0.28.0) and `mcp-authscan` (>=1.1.61) are optional platform integrations, available as the `platform` extra (`pip install "vata-sentinel[platform]"`). Sentinel loads them only from installed distributions in its own Python environment; source checkouts, `MCP_SIU_PATH` and `PYTHONPATH` are not used.

- Repository development install (`pip install -e ".[dev]"`) without those distributions: `44 passed, 41 skipped` at RC3. Tests that execute real installed mcp-siu skip, including the 11 tests that need the authoritative `mcp_authscan.verify` engine (>=1.1.61). A skipped test is not a passed test.
- Clean isolated install of the RC3 wheels plus the RC3 `mcp-siu` 0.27.0 build (from `8874a203`; not the PyPI `0.27.0` release) and `mcp-authscan==1.1.61`, run outside the source tree: `85 passed, 0 skipped`.

## External Validation Package

- [docs/VALIDATION.md](docs/VALIDATION.md) — architecture, threat model, security boundaries, qualification rules, test/CI results, and limitations.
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
