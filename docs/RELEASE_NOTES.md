# VATA Platform Release Notes — v0.2.0 (Pre-Release Candidate)

**Release Candidate Date:** 2026-12-22 (America/New_York)  
**Status:** Prepared privately on local branches; awaiting human release authorization (not merged, pushed, tagged, or published).

## Component Versions & Commits
- **VATA Sentinel:** `0.2.0` (`feat/platform-completion-release-prep`)
- **MCP-SIU:** `0.27.0` (`feat/d1-provenance-hardening` @ `8874a20304d9202b5eaa89922e7d895e7b035cc6`, frozen detector `1d1432df`)
- **MCP AuthScan:** Runtime dependency `>=1.1.61` (`1.1.61` is the supported runtime, installed from PyPI and byte-identical to git tag `v1.1.61`). The separate local checkout at `/workspace/mcp-authscan` is the older `report-zero-auth` branch @ `8672b60b` (`1.1.20`); it is not the release runtime and has pre-existing uncommitted local changes (deleted `keycloak` submodule, modified `mcp_authscan/monolith.py`) that predate and are unrelated to this release.

## Highlights
1. End-to-end read-only integration of Cloudflare D1 provenance enrichment and the frozen `AUTOMATED_CONFIG_URL_RETRIEVAL` behavioral detector into VATA Sentinel's orchestrator, qualification engine, and signed reporting pipeline.
2. Explicit cryptographic trust boundaries across both D1 token verification (`CRYPTOGRAPHICALLY_VERIFIED` vs `WORKER_ATTESTED` vs `VERIFICATION_FAILED`) and Sentinel report/case-bundle verification.
3. Reproducible case-file bundles (`signed_investigation_report.json`, `investigation_summary.md`, `SHA256SUMS.txt`) verified fail-closed via `vata-sentinel verify --case-dir`.
4. Zero breaking changes to `vata-sentinel-report-v1` or existing `0.1.0` verified artifacts.
