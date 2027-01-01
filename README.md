# VATA Sentinel

[![CI](https://github.com/LHMisme420/vata-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/LHMisme420/vata-sentinel/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/vata-sentinel)](https://pypi.org/project/vata-sentinel/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Evidence-qualified security investigations for MCP and AI agent incidents.**

VATA Sentinel takes the evidence you already have about an MCP or AI agent incident, such as scanner reports, traffic logs and canary hits, and decides what that evidence actually supports. Every claim ends up `SUPPORTED`, `CONTRADICTED` or `NOT_ESTABLISHED`, with the evidence behind it and its limitations. The result is a signed report that anyone holding your public key can verify.

The command-line tool is read-only. It does not block traffic or take actions for you.

## GitHub Action and command-line tool

This repository contains two related but different tools:

- **GitHub Action** ([VATA Sentinel MCP Pre-Deployment Check](https://github.com/marketplace/actions/vata-sentinel-mcp-pre-deployment-check)): runs MCP AuthScan in gate mode. It statically scans a repository for MCP and auth issues, compares the result with a baseline (the pull request base commit, or a report you supply), and fails the step when there are new findings. It writes a JSON diff, a Markdown summary and a SARIF file. It does not weigh incident evidence and does not produce a signed report. See [GitHub Action](docs/INTEGRATIONS.md#github-action) for usage.
- **Command-line tool** (`investigate`, `verify` and the other commands below): the evidence engine. It weighs the evidence about an incident, marks each claim `SUPPORTED`, `CONTRADICTED` or `NOT_ESTABLISHED`, and can emit an Ed25519-signed report.

## Quickstart

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install "vata-sentinel[platform]>=0.12.0"
vata-sentinel --version
```

This installs 0.12.0 or later when available on PyPI. If that version is not yet published on PyPI, install the GitHub release wheel after checking its `SHA256SUMS`. To pin an exact PyPI release, use `==` with that version.

The `platform` extra installs [MCP-SIU](https://github.com/LHMisme420/mcp-siu) and [MCP AuthScan](https://github.com/LHMisme420/mcp-authscan), which analyze traffic and verify scanner reports. Without it, claims that depend on them stay `NOT_ESTABLISHED`.

### Run the demo

The package ships a synthetic incident. The demo runs offline and needs no API key.

```bash
vata-sentinel demo --out-dir demo_run
```

You should see these verdicts:

| Claim | Verdict | What it shows |
|---|---|---|
| CLAIM-01 | `SUPPORTED` | A verified scanner report shows an unauthenticated MCP endpoint. |
| CLAIM-02 | `SUPPORTED` | Traffic logs show a probing pattern. |
| CLAIM-03 | `CONTRADICTED` | A report claimed to be clean was tampered with. |
| CLAIM-04 | `NOT_ESTABLISHED` | No evidence supports an attribution claim, so VATA abstains. |

### Sign and verify your own report

```bash
vata-sentinel keygen --out-dir keys --key-id operator-1
vata-sentinel export-demo --out-dir example
vata-sentinel investigate example/incident_manifest.json \
  --sign-key keys/operator.key --key-id operator-1 \
  --case-dir case-001 > /dev/null
vata-sentinel verify --case-dir case-001 --pub keys/operator.pub.json
vata-sentinel export-sarif case-001/signed_investigation_report.json --out case-001.sarif
```

`verify` exits `0` when the bundle, schema, digest and signature all check out, and `20` when verification fails. Keep `keys/operator.key` private. The keys inside `example/` are public demo keys.

## What it does

| Task | Command |
|---|---|
| Investigate an incident and sign the result | `investigate` |
| Verify a report or case bundle | `verify`, `verify-report` |
| Check that a signed review covers a proposed action | `gate-action` |
| Draft, backtest and approve detection rules | `draft-rule`, `test-rule`, `approve-rule` |
| Group related clients into campaigns | `campaigns` |
| Track analyst feedback on findings | `feedback-record`, `feedback-summary` |
| Get advisory response recommendations | `recommend` |
| Explain new MCP auth issues in CI | `explain-authscan` |
| Pin a reviewed agent skill and diff later updates | `record-skills-sh-audit`, `verify-skills-sh`, `diff-skills-sh` |
| Verify an engineering agent's change before you approve it | `verify-change`, `approve-change`, `check-approval` |
| Export results to SARIF | `export-sarif` |

Run `vata-sentinel --help` or `vata-sentinel <command> --help` for every option.

## Where it fits

Most MCP security tools scan servers and skills for weaknesses or sit in front of traffic to enforce policy. VATA Sentinel works after that: it weighs the evidence those tools produce and records a conclusion that can be checked later. Use it alongside a scanner or gateway, not instead of one.

## Documentation

- [Operator quickstart](docs/OPERATOR_QUICKSTART.md): installation, workflows and exit codes
- [Report and evidence specification](docs/SPECIFICATION.md): the input and output formats
- [Integrations](docs/INTEGRATIONS.md): GitHub Actions, SARIF and the Python API
- [skills.sh skill provenance](docs/SKILLS_SH.md)
- [Patched-claim verification and deployment evidence packs](docs/PATCHED_VERIFICATION.md): offline C1–C4 fix verification and combined authscan + artifact signed packs
- [Agent configuration integrity](docs/AGENT_CONFIG_INTEGRITY.md): offline Ed25519 hash pinning for files like `.claude/settings.json` and `.mcp.json`
- [Agent workflow](docs/AGENT_WORKFLOW.md): independent verification between a research agent, an engineering agent and you
- [Evidence verification](docs/EVIDENCE_VERIFICATION.md)
- [Architecture](docs/ARCHITECTURE.md) and [threat model](docs/THREAT_MODEL.md)
- [Operational pilot guide](docs/PILOT.md)
- [Single-use workflow overrides](OVERRIDES.md)
- [Changelog](CHANGELOG.md)

## Status

VATA Sentinel is pre-1.0. It is available for supervised, read-only evaluation, and independent operational validation is pending. The [historical validation package](docs/VALIDATION.md) covers v0.1.0 and is not a production benchmark. Operator-supplied synthetic replay results for the action gate (94/94 mismatched consequential recommendations blocked; 48/48 matched preserved) motivated that control and do not show production efficacy.

## Run your own investigation

Copy `example/incident_manifest.json`, point its `artifacts` at your own evidence, and list the claims you want checked. The [specification](docs/SPECIFICATION.md#incident-manifest) describes each field.

```bash
vata-sentinel investigate incident_manifest.json \
  --sign-key keys/operator.key --key-id operator-1 \
  --out-json report.json --out-md summary.md --strict-exit-codes
```

With `--strict-exit-codes`, the command exits `5` if any claim is `CONTRADICTED` and `4` if any is `NOT_ESTABLISHED`.

The default planner is deterministic and offline. `--provider grok` uses the xAI API instead and reads `XAI_API_KEY` from the environment. Either way, verdicts come from the deterministic qualification engine.

Only list live targets you are authorized to scan.

## Core components

1. **Autonomous Investigation Orchestrator** (`src/vata_sentinel/orchestrator/agent.py`) — Bounded LLM investigation loop with step, tool-call, token, and wall-clock budgets plus deterministic termination and allowlisted read-only tool dispatch.
2. **LLM Provider Abstraction** (`src/vata_sentinel/llm/`) — Pluggable interface supporting:
   - `GrokLLMProvider` (`--provider grok`): configurable via `XAI_API_KEY`, `XAI_BASE_URL` (default `https://api.x.ai/v1`), and `XAI_MODEL` (default `grok-3-mini`).
   - `DeterministicDemoProvider` (`--provider deterministic`): explicitly labeled offline/rule-based planner (`mode="deterministic_offline"`) for reproducible demos and tests without live API credentials.
3. **MCP AuthScan Adapter** (`src/vata_sentinel/adapters/authscan.py`) — Read-only adapter aligned with real `mcp-authscan` CLI flags (`--json`, `--contact`, `--authorized-by`, `--auth-basis`, `--allow-host`, `--allow-private`), exit codes (`0, 1, 2, 3, 4, 5, 6`), and `schema_version: 3` JSON reports.
4. **MCP-SIU Adapter** (`src/vata_sentinel/adapters/siu.py`) — Wraps real `mcp-siu` (`python -m mcp_siu`), `mcp-siu-traffic` (`python -m mcp_siu.traffic`), and `mcp-siu-canary` (`python -m mcp_siu.canary`), with fail-closed cryptographic and structural tamper detection.
5. **Evidence Qualification Engine & Signed Reporting** (`src/vata_sentinel/qualification/`, `src/vata_sentinel/reporting/`) — Strictly enforces epistemic qualification rules, validates against `schemas/investigation_report.schema.json`, computes canonical SHA-256 digests, and signs/verifies with Ed25519 (`operator_signature` wire-compatible with `mcp-siu-opsign`).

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

`record-skills-sh-audit` signs a record of one exact commit of a GitHub-hosted skills.sh skill. `verify-skills-sh` checks that the current files still match it, and `diff-skills-sh` shows what changed, line by line. See [docs/SKILLS_SH.md](docs/SKILLS_SH.md).

## Pre-deployment MCP auth scan (CI)

`.github/workflows/mcp-predeploy-authscan.yml` runs on pull requests that change
MCP configuration files, repository code (`src/**`, `scripts/**`, `pyproject.toml`),
or the workflow itself, and can be called with `workflow_call`. Callers in other repositories must set `vata_ref` to a VATA Sentinel commit SHA or tag. For static checks, the [GitHub Action](docs/INTEGRATIONS.md#github-action) is simpler.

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
  if the `mcp-siu>=0.29.0` floor regresses.
- `.github/workflows/release.yml` is the reusable GitHub-only release workflow
  (`workflow_call`, `workflow_dispatch`). `publish-github` needs both
  `verify-and-build` (version match, full test suite, demo, report verification,
  distribution checks) and `mcp-siu-floor-gate`. It refuses to replace an existing
  tag or release and never publishes to PyPI. A version-specific caller workflow can run it on a release branch push, or it can be dispatched with `version`, `title` and `notes`.
- A configured `baseline_report_path` that does not exist fails the job.
- Workflow inputs reach shell steps only through environment variables.
- The uploaded artifact contains only `authscan_diff.json` and
  `pr_authscan_summary.md`, not the raw scanner report or scanner evidence.

Observed locally with mcp-authscan 1.1.62: secure loopback server, scanner exit 5
(`not_observed_present`, 0 findings), job exit 0; insecure loopback server,
scanner exit 1 (3 HIGH findings including ZERO-AUTH), job exit 4.

## Development

```bash
git clone https://github.com/LHMisme420/vata-sentinel.git
cd vata-sentinel
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e ".[dev,platform]"
python3 -m pytest
python3 scripts/run_demo.py
```

Without the `platform` extra, tests that need MCP-SIU are skipped. `bash scripts/reproduce_validation.sh` reruns the archived v0.1.0 validation.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The key material under `examples/synthetic_incident/keys/` is demo-only and must never be used in production.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE)

### Artifact-bound verdicts

Bind an existing reviewed security verdict to the exact artifact SHA-256, assessment SHA-256, source registry, claim and expiry. Verify the binding offline against pinned reviewer keys and independent registry/claim expectations. See [Artifact-bound verdicts](docs/ARTIFACT_VERDICTS.md).

### Independent remediation assurance

`verify-remediation` evaluates whether current, separately pinned
patched-artifact, independent-review and deployment-binding attestations
support closing a specific remediation claim for a published CVE or reviewed GHSA. The command is offline and
does not test vulnerabilities or change incident state.
See [the remediation assurance guide](docs/REMEDIATION_ASSURANCE.md).

### Post-quantum decision reauthorization

The optional `gate-reauthorize` command uses a fresh ML-DSA-65 signed review under an explicitly pinned recovery policy, then applies the existing decision scope and freshness gate. It does not trust legacy signatures in recovery mode, restore evidence truth, or execute actions. See [ML-DSA reauthorization](docs/pq-reauthorization.md).
