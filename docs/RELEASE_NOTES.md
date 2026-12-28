> Historical notes from the 0.2.0 release candidate. See [CHANGELOG.md](../CHANGELOG.md) for current releases.

# VATA Platform Release Notes — v0.2.0-rc3 (Private Release Candidate 3)

**Release Candidate Date:** 2026-12-22 (America/New_York)  
**Status:** Prepared privately on local branches; awaiting human release authorization (not merged, pushed, tagged, or published).

## Component Versions & Commits
- **VATA Sentinel:** `0.2.0` (`feat/rc3-security-remediation`, private RC3 branch from RC2 `69676746`)
- **MCP-SIU:** `0.28.1` (`release/v0.28.1`, config_url detector hardening `9280a748ce9e450f8e3314b86f64b9a466ef6839`)
- **MCP AuthScan:** Runtime dependency `>=1.1.61` (`1.1.61` is the supported runtime, installed from PyPI and byte-identical to git tag `v1.1.61`). The separate local checkout at `/workspace/mcp-authscan` is the older `report-zero-auth` branch @ `8672b60b` (`1.1.20`); it is not the release runtime and has pre-existing uncommitted local changes (deleted `keycloak` submodule, modified `mcp_authscan/monolith.py`) that predate and are unrelated to this release.

## Highlights
1. End-to-end read-only integration of Cloudflare D1 provenance enrichment and the frozen `AUTOMATED_CONFIG_URL_RETRIEVAL` behavioral detector into VATA Sentinel's orchestrator, qualification engine, and signed reporting pipeline.
2. Explicit cryptographic trust boundaries across both D1 token verification (`CRYPTOGRAPHICALLY_VERIFIED` vs `WORKER_ATTESTED` vs `VERIFICATION_FAILED`) and Sentinel report/case-bundle verification.
3. Reproducible case-file bundles (`signed_investigation_report.json`, `investigation_summary.md`, `SHA256SUMS.txt`) verified fail-closed via `vata-sentinel verify --case-dir`.
4. Zero breaking changes to `vata-sentinel-report-v1` or existing `0.1.0` verified artifacts.

## RC2 Changes (B1/B2 remediation)
- **B1:** The report schema and demo dataset ship inside the wheel under `vata_sentinel/data/` and are resolved from the installed package, independent of the working directory. Missing or malformed resources return structured JSON errors with exit code `10`.
- **B2:** Integrity and signature verification of real mcp-authscan reports is delegated to `mcp_authscan.verify` (>=1.1.61) and `mcp-siu`. See `CHANGELOG.md` [0.2.0-rc2].

## RC2 Known Limitations
- An unsigned report and a previously signed report with its signature removed both appear as `INTACT / UNSIGNED`, and integrity claims abstain (`NOT_ESTABLISHED`). Abstention is not proof of authenticity.
- Reports rejected as internally inconsistent at the AuthScan format stage are `NOT_CHECKED`; Sentinel abstains rather than classifying them as tampered or intact.
- RC2 defect, fixed in RC3: when `/workspace/mcp-siu` existed, RC2 prepended it to the `PYTHONPATH` of Sentinel's mcp-siu and `mcp_authscan.verify` subprocesses, where it took precedence over the installed wheels.
- Repository-venv test runs skip tests that need the installed platform distributions (RC3: `44 passed, 41 skipped`). The clean isolated release verification runs all tests (RC3: `85 passed, 0 skipped`).

## RC3 Changes (verifier import-path remediation)
- RC3 verifier trust boundary: mcp-siu and mcp-authscan are loaded only from installed, version-constrained distributions (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`) of Sentinel's own Python environment. Every verifier subprocess runs as an isolated interpreter (`sys.executable -I`) through a provenance gate, with `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE` and `MCP_SIU_PATH` removed from its environment, `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1` set, and a neutral working directory. The RC2 `/workspace/mcp-siu` fallback is removed; `MCP_SIU_PATH` and the `siu_repo_path` argument are ignored. If a required verifier is missing, too old, or resolves outside its installed distribution, Sentinel does not run it: the tool result is a failure (`VATA_VERIFIER_UNAVAILABLE`) and dependent claims abstain (`NOT_ESTABLISHED`); nothing is reported as verified.
- New optional extra `platform` (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`) and 19 security regression tests in `tests/test_rc3_verifier_isolation.py`.
- Residual trust assumption: the Python environment that holds Sentinel and the installed mcp-siu / mcp-authscan distributions (including its site-packages and any editable-install source recorded by pip) must be trusted. An explicitly supplied mcp-authscan `binary` argument is an operator-selected executable.
