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
| **Authorization** | `MCPAuthScanAdapter` + `MCPSIUAdapter.verify_authscan_report` | Ingests read-only AuthScan reports, validates content hashes, checks Ed25519 signatures, detects tampering. | Fail-closed on tamper/signature mismatch; never mutates targets. |
| **Provenance Enrichment** | `mcp_siu.d1_provenance` (`8874a203`) | Read-only decoding of verifiable token prefixes, versioned issuing-path manifest lookup, Ed25519 token signature verification, plaintext-path redaction, coverage alerts. | Explicitly separates `CRYPTOGRAPHICALLY_VERIFIED` from `WORKER_ATTESTED` and `VERIFICATION_FAILED`. |
| **Behavioral Classification** | Frozen `mcp_siu.config_url` (`1d1432df`) | Deterministic `AUTOMATED_CONFIG_URL_RETRIEVAL` classification gated by `pipeline_verdict_gate`. | Frozen at `1d1432df` (0-byte diff); `instruction_following` always `NOT_ESTABLISHED`. |
| **Orchestration** | `InvestigationOrchestrator` | Bounded read-only tool dispatch (step/tool/token/wall-clock budgets), target scope enforcement, prompt-injection framing. | Untrusted LLMs cannot disable `redact_plaintext_paths` or invoke non-allowlisted tools. |
| **Qualification & Reporting** | `EvidenceQualificationEngine` + `vata_sentinel.reporting` | Deterministic claim qualification, defense-in-depth sanitization, canonical JSON + Ed25519 signing, case-bundle `SHA256SUMS.txt` generation and verification. | Fail-closed schema, hash, manifest, symlink, and signature verification. |
