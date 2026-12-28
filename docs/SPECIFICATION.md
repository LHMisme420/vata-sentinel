# VATA Sentinel report and evidence specification

This document describes the formats VATA Sentinel reads and writes, so other tools can produce and check them. It is a project specification maintained in this repository. It has not been adopted by any standards body.

The normative definition of the report is the JSON Schema in [`schemas/investigation_report.schema.json`](../schemas/investigation_report.schema.json). If this page and the schema disagree, the schema wins.

## Verdicts

Every claim in a report has exactly one verdict.

| Verdict | Meaning |
|---|---|
| `SUPPORTED` | Verified evidence supports the claim. |
| `CONTRADICTED` | Verified evidence refutes the claim, or the evidence it relies on was shown to be tampered with. |
| `NOT_ESTABLISHED` | The evidence is missing, unverified, failed or inconclusive. |

Rules that producers and consumers should keep:

1. Only evidence with `verification_status` `VERIFIED` can support a claim.
2. `NOT_ESTABLISHED` is an abstention. It must not be presented as "clean", "verified" or "authentic".
3. A verdict is about the claim as written. `SUPPORTED` on a claim that describes an attack means the attack is supported.
4. A language model may choose which evidence to gather. The verdict comes from deterministic rules.

## Incident manifest

`vata-sentinel investigate` reads an incident manifest. Relative paths resolve against the manifest's directory.

| Field | Required | Description |
|---|---|---|
| `incident_id` | yes | Non-empty identifier. |
| `summary` | no | Short description of the incident. |
| `claims` | yes | Non-empty list of claims. |
| `authorization_scope` | no | What the investigation may touch. |
| `artifacts` | no | Evidence files to examine. |

### Claims

| Field | Required | Description |
|---|---|---|
| `claim_id` | yes | Identifier used in the report. |
| `claim` | yes | The statement being checked. |
| `claim_type` | yes | Selects the qualification rule. |
| `expected_artifact` | no | Evidence file the claim refers to. |
| `parameters` | no | Options for the claim type. |

| `claim_type` | Checks | Parameters |
|---|---|---|
| `authscan_finding` | Whether an mcp-authscan report contains a finding | `probe_name` |
| `report_integrity` | Whether an mcp-authscan report is intact and signed by a trusted key | |
| `traffic_attack` | Whether traffic logs show an attack pattern | |
| `canary_verification` | Whether a canary token verifies | |
| `automated_config_url_retrieval` | Whether D1 telemetry shows automated configuration URL retrieval | `client`, `canary_hit_id`, `require_crypto_verification`, `assert_instruction_following` |
| `d1_token_cryptographic_validity` | Whether a D1 token verifies cryptographically | |
| `attribution` | Attribution or exfiltration claims. Always `NOT_ESTABLISHED`, because the supported evidence cannot establish them | |
| `declared_observed_consistency` | Whether declared labels match observed values | `declared` |
| any other value | Generic rule using `supports_claim_id` and `contradicts_claim_id` on verified evidence | |

### Authorization scope

`allowed_targets`, `allowed_hosts`, `allowed_artifact_roots` (defaults to the manifest directory), `allow_private_targets`, `authorized_by`, `auth_basis` and `contact`. Investigations are always read-only.

### Artifacts

| Key | Value |
|---|---|
| `authscan_reports` | List of mcp-authscan JSON report paths. |
| `authscan_keys_path` | The signer's published mcp-authscan `keys.json`. |
| `traffic_logs` | List of JSONL traffic logs for `mcp-siu-traffic`. Each line has `method`, `path`, `headers`, `body` and `status`. `mcp-siu-ingest` converts nginx, Apache and Cloudflare logs. |
| `canaries` | List of `{token_path, pub_key_path, returned_at}`. |
| `d1_telemetry` | List of D1 exports. See the [operator quickstart](OPERATOR_QUICKSTART.md). |
| `live_targets` | List of live endpoints to scan with mcp-authscan. Only use endpoints you are authorized to scan. |

Example:

```json
{
  "incident_id": "INC-0001",
  "summary": "Unexpected traffic to the MCP endpoint.",
  "authorization_scope": {
    "allowed_targets": ["https://mcp.example.com/mcp"],
    "allowed_hosts": ["mcp.example.com"],
    "allowed_artifact_roots": ["."],
    "authorized_by": "Security Operations",
    "auth_basis": "incident-response",
    "contact": "secops@example.com"
  },
  "artifacts": { "traffic_logs": ["traffic.jsonl"] },
  "claims": [
    {
      "claim_id": "C1",
      "claim": "Traffic to the MCP endpoint shows an attack pattern.",
      "claim_type": "traffic_attack",
      "expected_artifact": "traffic.jsonl"
    }
  ]
}
```

## Investigation report

`schema_version` is `vata-sentinel-report-v1`. Unknown fields are rejected.

| Field | Description |
|---|---|
| `schema_version` | Format identifier. |
| `report_id`, `incident_id` | Identifiers. |
| `generated_at` | RFC 3339 timestamp. |
| `agent_version` | Version of the producer. |
| `llm_provider` | `provider_name`, `model` and `mode` (`live_api` or `deterministic_offline`). |
| `authorization_scope` | Scope used. `read_only` must be `true`. |
| `execution_summary` | Termination reason and budget use. |
| `evidence_items` | Evidence records. |
| `qualified_findings` | One or more findings. |
| `security_events` | Boundary events seen during the run. |
| `limitations` | Report-wide limitations. |
| `report_sha256` | Digest of the report body. |
| `operator_signature` | Optional Ed25519 signature. Unsigned reports never verify. |

### Evidence item

`evidence_id`, `source_tool`, `kind`, `artifact_uri`, `sha256`, `collected_at`, `verification_status`, `summary`, `details` and `limitations`.

`verification_status` is `VERIFIED`, `UNVERIFIED`, `TAMPERED` or `FAILED`. `details` is an open object whose contents depend on `kind`.

### Finding

`claim_id`, `claim`, `verdict`, `evidence_ids`, `provenance`, `reasoning` and `limitations`. Each `provenance` entry repeats the evidence item's `evidence_id`, `source_tool`, `artifact_uri`, `sha256` and `verification_status`.

### Security event

`event_id`, `category`, `action` (`BLOCKED`, `CONTAINED` or `RECORDED`), `detail` and `timestamp`.

## Digest and signature

Canonical JSON is produced by Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` encoded as UTF-8. This is the same form `mcp-siu-opsign` uses. It is not RFC 8785, so implementations in other languages must reproduce Python's number formatting.

1. `report_sha256` is the lowercase hex SHA-256 of the canonical report without `report_sha256` and `operator_signature`.
2. The signed payload is the canonical report including `report_sha256` and without `operator_signature`.
3. `operator_signature` holds `alg` (`ed25519`), `key_id`, `public_key`, `sig` and `signed_sha256`, the SHA-256 of the signed payload.
4. Keys and signatures are raw bytes in unpadded URL-safe base64.

A verifier must:

- validate the report against the schema;
- recompute `report_sha256` and `signed_sha256`;
- look up `key_id` in a trusted keyring it was given separately, and never trust the embedded `public_key` on its own;
- reject the report if the embedded key differs from the trusted key;
- verify the Ed25519 signature over the signed payload.

`vata-sentinel verify-report` reports `trust_level` `CRYPTOGRAPHICALLY_VERIFIED`, `UNSIGNED` or `VERIFICATION_FAILED`.

Trusted key files can be a map from key ID to public key, as `vata-sentinel keygen` writes, a single `{key_id, alg, public_key}` object, or a list of such objects. `gate-action` accepts only the map form.

## Case bundle

A case bundle is a directory with:

- `signed_investigation_report.json`
- `investigation_summary.md`
- `SHA256SUMS.txt`, one `<sha256>  <name>` line per file

Verification fails if any listed file is missing or altered, if a path leaves the directory, if the report is not listed, or if the directory holds any file that is not listed. The checksum file is not itself signed, so only the report carries a signature.

## Other formats

| Format | Produced by |
|---|---|
| `vata-decision-review-v1`, `vata-decision-review-v2` | Reviewers, for `gate-action` |
| `vata-evidence-freshness-v1` | Operators, for `gate-action --freshness-policy` |
| `vata-action-gate-v1` | `gate-action` |
| `vata.detection_rule.v1` | `draft-rule`, `approve-rule` |
| `vata.campaigns.v1` | `campaigns` |
| `vata.feedback_summary.v1` | `feedback-summary` |
| `vata.recommendations.v1` | `recommend` |
| `vata.authscan_pr_explain.v1` | `explain-authscan` |
| `vata-skills-sh-audit-record-v1` | `record-skills-sh-audit` |
| `vata-workflow-*-v1` | [Agent workflow](AGENT_WORKFLOW.md) commands |

Request snapshots for `draft-rule`, `test-rule` and `campaigns` are `{"rows": [...]}` or `{"clients": {"<id>": {"rows": [...]}}}`. Rows carry `ts`, `client`, `method` and `path`. Canary hit snapshots are `{"rows": [...]}` with `hit_client`, `surface` and `valid`. Remove secrets before saving either.

## Compatibility

Changes that would make an existing `vata-sentinel-report-v1` report invalid need a new `schema_version`. Propose format changes in an issue before opening a pull request.
