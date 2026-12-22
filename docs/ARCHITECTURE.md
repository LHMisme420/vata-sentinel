# VATA Platform — Final Architecture

**Platform Version:** VATA Sentinel `0.2.0` + MCP-SIU `0.27.0` (frozen detector `1d1432df`, D1 hardening `8874a203`) + MCP AuthScan (`>=1.1.61` runtime requirement)  
**Report Schema:** `vata-sentinel-report-v1` (100% backward-compatible with `0.1.0` verified artifacts)

---

## 1. End-to-End Data Flow

```
+-----------------------------------+      +----------------------------------------+
|  1. Authorization Assessment      |      |  2. Telemetry Ingestion (Read-Only)    |
|  MCP AuthScan (mcp-authscan)      |      |  Cloudflare D1 Raw Exports             |
|  - Live read-only scan or         |      |  - requests.json                       |
|    signed report JSON             |      |  - canary_hits.json                    |
+-----------------+-----------------+      |  - d1-issuing-path-manifest-v1         |
                  |                        |  - Optional Worker Ed25519 pubkey PEM  |
                  v                        +-------------------+--------------------+
+-----------------------------------+                          |
|  AuthScanAdapter +                |                          v
|  MCPSIUAdapter.verify_authscan    |      +----------------------------------------+
|  - SHA-256 & Ed25519 verification |      |  MCPSIUAdapter.analyze_d1_provenance   |
|  - Report tamper detection        |      |  -> mcp_siu.d1_provenance (read-only)  |
+-----------------+-----------------+      |     * Versioned manifest + rotation    |
                  |                        |     * Ed25519 token trust boundary     |
                  |                        |     * Plaintext-path redaction         |
                  |                        |     * Frozen mcp_siu.config_url        |
                  |                        |     * pipeline_verdict_gate            |
                  |                        +-------------------+--------------------+
                  |                                            |
                  +---------------------+----------------------+
                                        |
                                        v
                  +--------------------------------------------+
                  |  3. Deterministic Evidence Qualification   |
                  |  vata_sentinel.qualification.engine        |
                  |  - SUPPORTED / CONTRADICTED /              |
                  |    NOT_ESTABLISHED                         |
                  |  - Safe abstention on incomplete/stale/    |
                  |    ambiguous/tampered evidence             |
                  |  - Never upgrades automated retrieval to   |
                  |    instruction-following or compromise     |
                  +---------------------+----------------------+
                                        |
                                        v
                  +--------------------------------------------+
                  |  4. Sanitized Signed Case-File Reporting   |
                  |  vata_sentinel.reporting                   |
                  |  - Defense-in-depth secret/PEM/path scrub  |
                  |  - Canonical JSON + report_sha256          |
                  |  - Ed25519 operator_signature              |
                  |  - Reproducible case bundle + SHA256SUMS   |
                  |  - Fail-closed CLI verifier (verify)       |
                  +--------------------------------------------+
```

## 2. Component Responsibilities & Trust Boundaries

| Layer | Component | Responsibility | Trust Boundary |
| :--- | :--- | :--- | :--- |
| **Authorization** | `MCPAuthScanAdapter` + `MCPSIUAdapter.verify_authscan_report` | Ingests read-only AuthScan reports; delegates report integrity and Ed25519 signature verification of real mcp-authscan reports to the authoritative `mcp_authscan.verify` engine (directly and via `mcp-siu`), and detects tampering only on authoritative evidence. | Fail-closed on tamper/signature mismatch; never mutates targets. |
| **Provenance Enrichment** | `mcp_siu.d1_provenance` (`8874a203`) | Read-only decoding of verifiable token prefixes, versioned issuing-path manifest lookup, Ed25519 token signature verification, plaintext-path redaction, coverage alerts. | Explicitly separates `CRYPTOGRAPHICALLY_VERIFIED` from `WORKER_ATTESTED` and `VERIFICATION_FAILED`. |
| **Behavioral Classification** | Frozen `mcp_siu.config_url` (`1d1432df`) | Deterministic `AUTOMATED_CONFIG_URL_RETRIEVAL` classification gated by `pipeline_verdict_gate`. | Frozen at `1d1432df` (0-byte diff); `instruction_following` always `NOT_ESTABLISHED`. |
| **Orchestration** | `InvestigationOrchestrator` | Bounded read-only tool dispatch (step/tool/token/wall-clock budgets), target scope enforcement, prompt-injection framing. | Untrusted LLMs cannot disable `redact_plaintext_paths` or invoke non-allowlisted tools. |
| **Qualification & Reporting** | `EvidenceQualificationEngine` + `vata_sentinel.reporting` | Deterministic claim qualification, defense-in-depth sanitization, canonical JSON + Ed25519 signing, case-bundle `SHA256SUMS.txt` generation and verification. | Fail-closed schema, hash, manifest, symlink, and signature verification. |


## RC2: AuthScan Report Verification Boundary (B2 fix)

For artifacts that declare a real mcp-authscan hash format (`hash_scheme`, e.g. `verdict-v4` schema 3, or legacy pre-schema-3 reports recognized by mcp-authscan), VATA Sentinel does **not** recompute `report_hash` itself. It runs the authoritative offline engine `python -m mcp_authscan.verify --json` (plus `mcp-siu`) and maps the results:

| mcp_authscan.verify integrity | authenticity | mcp-siu | Sentinel status | integrity_status | trust_level |
| :--- | :--- | :--- | :--- | :--- | :--- |
| INTACT | NOT SIGNED | CLEAN | UNVERIFIED | INTACT | UNSIGNED |
| INTACT | SIGNED BY (trusted anchor) | CLEAN | VERIFIED | INTACT | CRYPTOGRAPHICALLY_VERIFIED |
| INTACT | UNKNOWN KEY | SUSPECT | UNVERIFIED | INTACT | UNKNOWN_KEY |
| INTACT | SIGNATURE INVALID / DIVERGENCE / KEY NOT VALID / UNREADABLE | COMPROMISED | FAILED | INTACT | VERIFICATION_FAILED (effective_verdict SIGNATURE_INVALID) |
| ALTERED | any | COMPROMISED | TAMPERED | ALTERED | VERIFICATION_FAILED |
| INTACT | any | COMPROMISED via hard SIU indicator (e.g. H03 counts forgery, H02 splice) | TAMPERED | INTACT | VERIFICATION_FAILED |
| NOT CHECKED (format/catalog not evaluable) or verifier unavailable | - | not COMPROMISED | UNVERIFIED | NOT_CHECKED | VERIFICATION_UNAVAILABLE |

Trust anchors: `authscan_keys_path` accepts the real mcp-authscan formats, which are a published `keys.json` (a top-level JSON list of `{key_id, alg, public_key}`), `{"keys": [...]}`, and `key-history-v1`. If no anchor is supplied, the packaged, SHA-256-pinned mcp-authscan key history is used. A key file in the Sentinel `operator.pub.json` format is not passed to mcp-authscan as an anchor.

VATA Sentinel's bundled synthetic demo reports use the Sentinel `operator_signature` convention and no `hash_scheme`. mcp-authscan reports their format as unreadable, so they keep the existing local Sentinel checks.

## RC2: Packaged Resources (B1 fix)

The report schema and bundled demo dataset ship inside the wheel under `vata_sentinel/data/` and are resolved with `importlib.resources`, independent of the working directory. An explicit `--schema` path is authoritative. A missing or malformed schema or demo resource produces a structured JSON error on stderr and exit code `10`.
