# VATA Sentinel Architecture

## 1. System Overview

VATA Sentinel separates **untrusted reasoning and telemetry ingestion** from **deterministic security boundaries, cryptographic verification, and epistemic qualification**:

```
Incident Manifest + Authorized Scope
               │
               ▼
┌───────────────────────────────────────────┐
│   Autonomous Investigation Orchestrator   │  <── Budgets: steps, tools, tokens, wall-clock
│   (LLMProvider: Grok or Deterministic)    │  <── All tool outputs wrapped in <untrusted_telemetry>
└────────────────────┬──────────────────────┘
                     │ Strictly allowlisted read-only tool calls
                     ▼
┌───────────────────────────────────────────┐
│      Security Boundary Enforcement        │  <── Deny-by-default URL/host/path allowlist
│   (TargetAuthorizationPolicy + Validator) │  <── Blocks mutating flags & unknown tools
└──────────┬─────────────────────┬──────────┘
           ▼                     ▼
┌─────────────────────┐ ┌─────────────────────────┐
│ MCP AuthScan Adapter│ │     MCP-SIU Adapter     │
│ (read-only CLI +    │ │ (mcp-siu, traffic,      │
│  report ingestion)  │ │  canary, Ed25519 checks)│
└──────────┬──────────┘ └────────────┬────────────┘
           └───────────┬─────────────┘
                       ▼
┌───────────────────────────────────────────┐
│      Evidence Qualification Engine        │  <── Deterministic: SUPPORTED / CONTRADICTED /
│ (Strict epistemic rules, provenance, lims)│      NOT_ESTABLISHED (LLM cannot override)
└────────────────────┬──────────────────────┘
                     ▼
┌───────────────────────────────────────────┐
│      Signed Investigation Reporting       │  <── Draft 2020-12 JSON Schema validation
│ (Canonical JSON + SHA-256 + Ed25519 sig)  │  <── Wire-compatible with mcp-siu-opsign
└───────────────────────────────────────────┘
```

## 2. Grounded Upstream Tool Contracts

VATA Sentinel was built against the verified CLI interfaces and JSON schemas of both upstream repositories:

### MCP AuthScan (`github.com/LHMisme420/mcp-authscan`)
- **CLI entry point**: `mcp-authscan` (`mcp_authscan.cli_wrapper:main`), inspected at commit `8672b60` (`v1.1.20`).
- **Read-only invocation flags**: `--json`, `--contact EMAIL`, `--authorized-by NAME`, `--auth-basis BASIS`, `--allow-host HOST`, `--allow-private` (only when explicitly enabled in `TargetAuthorizationPolicy`).
- **Disallowed flags**: `--acquire-token` (interactive OAuth token exchange) and `--surface-baseline` (writes baseline file when absent) are blocked by `ReadOnlyViolationError`.
- **Exit codes (Contract 2026.11.02.3)**: `0` (pass), `1` (findings >= `--fail-on`), `2` (args/setup error), `3` (target validation failed), `4` (scan error), `5` (incomplete / not observed), `6` (egress refusal).
- **Report schema**: `schema_version: 3` JSON with `target`, `probes`, `findings`, `findings_count`, `counts`, `coverage`, `not_tested`, `authorization`, `exit_code`, `report_hash`, `hash_covers`, and optional `signature` / `operator_signature`.

### MCP-SIU (`github.com/LHMisme420/mcp-siu`)
- **CLI modules** inspected at commit `a00d3cd` (`v0.27.0`):
  - `mcp-siu` (`python -m mcp_siu REPORT.json [--keys KEYS.json]`): verdicts `CLEAN` (0), `SUSPECT` (10), `COMPROMISED` (20), `INDETERMINATE` (30); flags `H01`–`H03` (HARD) and `S01`–`S06` (SOFT).
  - `mcp-siu-traffic` (`python -m mcp_siu.traffic LOG.jsonl [--mcp-path /mcp] [--allow-origin ORIGIN]`): verdicts `CLEAN` (0), `PROBED` (10), `ATTACK_PATTERN_OBSERVED` (20), `INDETERMINATE` (30), plus `coverage.absent` / `coverage.partial`.
  - `mcp-siu-canary` (`python -m mcp_siu.canary TOKEN --pub PUB.json [--returned-at ISO] [--check ANS]`): Ed25519 verification over `b"mcp-siu-canary-v1|" + surface + "|" + ts36 + "|" + client8`; verdicts `VALID` / `VALID_CHALLENGE_COMPLETED` (0) or `INVALID_SIGNATURE` / `MALFORMED` / `VALID_BUT_RETURNED_BEFORE_ISSUE` (20).
  - `mcp-siu-opsign` (`mcp_siu/opsign.py`): canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) + raw 32-byte Ed25519 keys in unpadded URL-safe base64 + `operator_signature: {alg, key_id, public_key, sig, signed_sha256}`.
- **Observed version skew**: `mcp-siu` v0.27.0 delegates `H01_AUTHSCAN_VERIFY_FAILED` to `python -m mcp_authscan.verify --json`, which requires `mcp-authscan>=1.1.61`. When running alongside `mcp-authscan` v1.1.20, `mcp-siu` returns `INDETERMINATE` (exit 30). `MCPSIUAdapter` records this honestly as a limitation AND runs deterministic fail-closed Ed25519/structural checks (`H01`, `H02`, `H03`, `S01`, `S05`, `S06`) so tampered reports are still caught fail-closed.

## 3. Threat Model & Security Boundaries

| Threat | Defense Implemented in VATA Sentinel |
|---|---|
| Prompt injection inside MCP HTTP headers, JSON-RPC bodies, or probe excerpts | Telemetry scanned by `detect_prompt_injections()` and wrapped in non-executable `<untrusted_telemetry>` delimiters with tag escaping. LLM outputs are restricted to `ALLOWLISTED_READ_ONLY_TOOLS` via `validate_tool_call()`. Verdicts are computed deterministically by `EvidenceQualificationEngine`, never by LLM prose. |
| Scope creep / SSRF / scanning unauthorized targets | `TargetAuthorizationPolicy` is deny-by-default: blocks non-`http(s)` schemes, embedded credentials, private/loopback IPs (unless opted in), hosts/URLs outside the allowlist, and local path traversal outside `allowed_artifact_roots`. |
| State-changing actions against targets | `read_only=True` is invariant on `TargetAuthorizationPolicy`; mutating flags (`--acquire-token`, `--surface-baseline`) raise `ReadOnlyViolationError`. |
| Forged/tampered evidence or investigation reports | Fail-closed verification: canonical JSON `report_sha256` + Ed25519 `operator_signature` checked against trusted `key_id` public keys; tampered evidence is marked `TAMPERED` and cannot support claims. |
| Runaway LLM loops / cost exhaustion | Hard limits enforced per run on `max_steps`, `max_tool_calls`, `max_tokens`, and `max_wall_seconds`. |

## 4. Production Hardening Needs

1. **Key Management**: Move Ed25519 signing keys out of local files into an HSM, AWS KMS / GCP KMS, or hardware-backed signer with key rotation and revocation lists.
2. **Upstream Version Alignment**: Install `mcp-authscan>=1.1.61` in the runtime environment so `mcp-siu`'s native delegation to `mcp_authscan.verify` executes without `INDETERMINATE` fallback.
3. **Network & Process Sandboxing**: Run subprocess adapters inside isolated containers/seccomp sandboxes with egress firewall rules matching `TargetAuthorizationPolicy.allowed_hosts`.
4. **Live Grok API Verification & Observability**: Add integration tests against live xAI Grok endpoints in a CI staging environment, structured audit logging, rate-limit backoff, and OpenTimestamps (`mcp-siu-verify --ots`) anchoring for third-party timestamp proofs.
