# Changelog

All notable changes to VATA Sentinel are documented in this file.

## [0.2.0] — 2026-12-22 (Pre-Release Candidate — Private Branch)

### Added
- **MCP-SIU D1 Provenance & Behavioral Detection Integration:** Added `MCPSIUAdapter.analyze_d1_provenance()` wrapping hardened `mcp_siu.d1_provenance` (`8874a203`) and the frozen `mcp_siu.config_url` detector (`1d1432df`), supporting versioned `d1-issuing-path-manifest-v1` rotation manifests, offline Ed25519 token verification, plaintext-path redaction, `coverage_alerts`, and `pipeline_verdict_gate`.
- **Evidence Qualification for D1 Telemetry:** Added `automated_config_url_retrieval` and `d1_token_cryptographic_validity` claim qualifiers in `EvidenceQualificationEngine`, preserving safe abstention (`NOT_ESTABLISHED`), explicit `token_assurance` attribution, and the invariant that `AUTOMATED_CONFIG_URL_RETRIEVAL` never upgrades to instruction-following or compromise.
- **Reproducible Case Bundles & Unified Verification:** Added `write_case_bundle()`, `verify_case_bundle()`, `--case-dir` on `vata-sentinel investigate`, and `vata-sentinel verify` supporting both single signed reports and full case-bundle `SHA256SUMS.txt` verification with explicit `trust_level` (`CRYPTOGRAPHICALLY_VERIFIED` / `UNSIGNED` / `VERIFICATION_FAILED`).
- **Defense-in-Depth Sanitization:** Added `sanitize_sensitive_text()` and `sanitize_evidence_payload()` scrubbing PEM private keys, query-string secrets, Bearer/API tokens, raw Ed25519 canary signatures, and sensitive dotfile/internal paths.
- **Structured CLI Errors & Documented Exit Codes:** Replaced raw tracebacks on malformed manifests with structured JSON stderr errors and explicit exit codes (`0`, `2`, `4`, `5`, `10`, `20`, `30`), plus `--strict-exit-codes`.
- **Security Hardening (Phase 4 Adversarial Review):** Prevented untrusted LLM tool calls from disabling `redact_plaintext_paths`, hardened `verify_case_bundle()` against symlink escapes and duplicate `SHA256SUMS.txt` entries, and normalized malformed canary manifest errors to exit code `10`.
- **Platform Release Documentation:** Added `docs/ARCHITECTURE.md`, `docs/OPERATOR_QUICKSTART.md`, `docs/RELEASE_NOTES.md`, `docs/THREAT_MODEL.md`, and `docs/EVIDENCE_VERIFICATION.md`.

### Compatibility
- Preserves `schema_version = "vata-sentinel-report-v1"` with 100% backward compatibility across all `0.1.0` fixtures and the archived `validation/live_grok_signed_report.json`.
- Frozen MCP-SIU detector files (`mcp_siu/config_url.py`, `mcp_siu/engine.py`, `mcp_siu/traffic.py`) remain completely unmodified (0-byte diff from `1d1432df`).

## [0.1.0] — 2026-12-20
- Initial public prototype of VATA Sentinel with AuthScan/SIU adapters, deterministic qualification, Ed25519 signed reports, and archived live Grok validation.
