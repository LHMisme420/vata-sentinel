# Changelog

All notable changes to VATA Sentinel are documented in this file.

## [Unreleased]

## [0.12.0] - 2027-01-01

### Added
- Reviewed, non-withdrawn GHSA records are accepted by the offline remediation gate via `--ghsa-id`, including GHSA-only advisories. Existing CVE scopes and signed claim identifiers remain unchanged.

## [0.11.0] - 2026-12-31

### Added
- Opt-in ML-DSA-65 decision reauthorization with separately pinned recovery policy, post-epoch evidence freshness and existing deterministic scope checks. Legacy verification remains unchanged.

## [0.10.0] - 2026-12-31

### Added
- Offline `verify-remediation` closure eligibility gate over signed patched-artifact, independent-review and deployment-binding evidence (#16). Binds the decision to the exact published CVE revision, artifact and deployment scope; missing or inapplicable evidence prevents closure.
- Actual advisory-only CVE-2026-150238 replay retained as `NOT_ESTABLISHED` and synthetic positive/negative policy controls. Does not establish runtime effectiveness or organizational independence.

## [0.9.0] - 2026-12-30

### Added
- Artifact-bound security verdicts tying signed verdicts to exact artifact bytes and source registry (#12).
- Offline agent configuration integrity checks (`record-agent-config` / `verify-agent-config`) recording file digests for agent config files such as `.mcp.json` and `.claude/settings.json` without storing file contents (#13).
- Offline patched-claim verification (`check-patched`) and combined deployment evidence packs pairing artifact patch verification with `mcp-authscan` live auth posture (#14).

### Changed
- Raised `[platform]` dependency floors and runtime verifier gates to `mcp-authscan>=1.1.62` (static rule A11) and `mcp-siu>=0.29.0` (`weak_wave_links` / `traffic-0.9.0`), including the composite GitHub Action install and documentation pins.

## [0.8.0] — 2026-12-28

### Added
- `verify-change`, `sign-observation`, `approve-change` and `check-approval` for independently verifying an engineering agent's change before a person approves it, with a synthetic demo in `vata_sentinel.workflow_demo`. See [docs/AGENT_WORKFLOW.md](docs/AGENT_WORKFLOW.md).
- `vata-sentinel --version`, `keygen` to create a signing key and keyring, and `export-demo` to copy the bundled synthetic incident.
- SARIF 2.1.0 export through `export-sarif` and `explain-authscan --out-sarif`.
- A GitHub Action (`action.yml`) that runs the static pre-deployment check in other repositories.
- `diff-skills-sh`, a read-only line-by-line diff between a reviewed skills.sh skill and its current files.
- A `LICENSE` file for the MIT license the package already declared, plus package metadata and project links.
- [Report and evidence specification](docs/SPECIFICATION.md), [integrations guide](docs/INTEGRATIONS.md), [contributing guide](CONTRIBUTING.md), code of conduct, and issue and pull request templates.
- skills.sh adapter for GitHub-hosted skills: read-only `inspect-skills-sh`, `record-skills-sh-audit` to sign an operator-attested record of one exact commit and its files, and the read-only pre-run check `verify-skills-sh`. skills.sh audit data is advisory only because it does not identify the audited commit. See [docs/SKILLS_SH.md](docs/SKILLS_SH.md).
- Read-only `vata-sentinel verify-skill-bundle` command. It checks that a skill bundle matches a manifest signed by a trusted Ed25519 key, including hidden files and `node_modules`, and rejects symlinks and special files. `SUPPORTED` means the bytes match the signed manifest only; it does not mean the content is benign or was executed.
- Opt-in claim type `declared_observed_consistency`, which compares declared labels with observed values in verified evidence. A record's own `supports_claim_id` signal cannot make such a claim `SUPPORTED`. Other claim types are unchanged.

### Changed
- The pre-deployment workflow needs a `vata_ref` input when called from another repository, and installs that VATA Sentinel revision instead of the caller's code.
- The README has a quickstart that installs 0.8.0 or later from PyPI, so the documented commands are present, and operator docs no longer point to old releases or local development paths.
- `SECURITY.md` describes private vulnerability reporting.
- Case-bundle verification (`vata-sentinel verify --case-dir`) now rejects any file, symlink or special file in the bundle directory that `SHA256SUMS.txt` does not list. Bundles that carry extra files, such as analyst notes added after signing, now fail verification.
- An invalid case bundle now reports top-level `trust_level: VERIFICATION_FAILED` instead of possibly repeating the inner signed report's `CRYPTOGRAPHICALLY_VERIFIED`. The inner result remains in `report_verification.trust_level`. Exit codes are unchanged.
- `scripts/ci_predeploy_scan.py` prefers an `mcp-authscan` installed next to the running Python interpreter over one found earlier on `PATH`. An explicit `AUTHSCAN_BIN` still takes precedence. The scan status records the resolved scanner and its source.

## [0.7.0] — 2026-12-27

### Changed
- Restored the minimum `mcp-siu` version `>=0.28.1` from v0.3.1 (`73169a64`) in the `platform` extra, the verifier provenance gate, and the test skip conditions. Releases 0.4.0 through 0.6.0 were cut from a `main` that did not contain v0.3.1 and declared `>=0.28.0`. `mcp-siu 0.28.0` contains the `config_url.py` detector blocked in the Dec 21 release review, which trusted client-supplied `x-operator` / `x-lab-run` headers to exclude sessions. No other change to Sentinel behavior.
- Pre-deployment CI (`.github/workflows/mcp-predeploy-authscan.yml`) defaults to `mcp-authscan`'s local static scan of the repository's own code and MCP configuration, comparing pull request head with base. Live loopback or explicitly authorized-host scanning remains available to `workflow_call` callers.

### Added
- `scripts/check_siu_floor.py` regression gate, run by CI and by `release-floor-gate.yml` on `release/**` pushes. It fails closed unless the declared mcp-siu floors agree and are at least `0.28.1`, the synthetic clean, `x-operator` and `x-lab-run` cases are SUPPORTED with both the declared minimum and the latest mcp-siu, the invalid-token negative control stays NOT_ESTABLISHED, and mcp-siu `0.28.0` is refused by the runtime gate. Fixtures in `tests/fixtures/siu_floor/` are synthetic.
- Declarative detection rules: draft rules from confirmed findings, backtest them against saved data, and record explicit approval. Only approved rules are meant to be applied.
- Cross-client, cross-day behavioral campaign correlation.
- Analyst feedback ledger, accuracy metrics, and advisory adjustment suggestions.
- Evidence-backed advisory response recommendations (`RECOMMENDATION_ONLY`); canary hits from authorization tokens are flagged for separate review.
- Pre-deployment mcp-authscan explainer (`vata-sentinel explain-authscan`) and reusable CI workflow. `scripts/ci_predeploy_scan.py` fails closed on scanner errors, unreachable targets, unusable reports and missing configured baselines; workflow artifacts contain only the explanation files.
- Reusable GitHub release workflow `.github/workflows/release.yml` (`workflow_call` and `workflow_dispatch`), called by `.github/workflows/release-v0.7.0.yml` on pushes to `release/v0.7.0`. Publishing a GitHub release requires the full test suite, the demo and report verification, distribution checks, and the mcp-siu floor gate to pass, and the installed version must equal the requested version. It refuses to replace an existing tag or release and does not publish to PyPI. The one-time `release-v0.6.0.yml` is unchanged.

## [0.6.0] — 2026-12-27

### Added
- Optional trusted `--freshness-policy` for both action and override gates, with separate positive maximum ages for signed reviews and evidence observation timestamps.
- Signed v2 review envelope with `evidence_observed_at`; configured policies reject missing, expired, future or unverified freshness evidence. Overrides recheck the policy after acquiring the ledger lock.
- Receipts include the policy hash, age measurements and freshness status. Nine regression tests cover age boundaries, tampering, legacy behavior, invalid policies and override rechecks.

### Limitations
- The enforcement caller must require and pin the policy; legacy calls without one are explicitly labeled POLICY_NOT_CONFIGURED. A signed observation time is an attestation, not independent proof of source-clock accuracy or underlying telemetry truth. No ledger migration is needed. See [operator guidance](OVERRIDES.md).

## [0.5.0] — 2026-12-26

### Added
- Shadow-mode override review behavior metrics: signed evidence-access-to-approval intervals and per-key rolling approval frequency with configurable thresholds. Pilot defaults: under three seconds and 40 approvals in 180 seconds. Missing observations remain unavailable; key aliases are grouped by fingerprint.
- Explicit transactional `migrate-override-ledger` command upgrades a v1 ledger to v2 while retaining all spent IDs and prior dispositions. Stop older workers and back up existing state before upgrading. Do not reinitialize an existing ledger.
- Tests for bursts, slower controls, migrated state, missing access, and threshold boundaries.

### Limitations
- Timing indicators are not proof of human comprehension or misconduct and do not change authorization. Normal non-override approvals require separate trusted instrumentation; real-world telemetry, identity mapping, and clock calibration remain prerequisites. See [operator guidance](OVERRIDES.md).

## [0.4.0] — 2026-12-26

### Added
- Single-use signed workflow overrides, exact alert/review/evidence binding, a 15-minute maximum lifetime, and a persistent SQLite consumption ledger. Overrides cannot bypass the hard action gate.
- Independent signed evidence-access observations, separate pinned keys, and metrics for unique eligible approvals without verified access. Missing or invalid access evidence blocks the exception; missing evidence is not proof of no access.
- `init-override-ledger`, `gate-override`, and `override-metrics` CLI commands, tests and [operator guidance](OVERRIDES.md).

### Limitations
- Actual human-access instrumentation, organizational independence, execution reconciliation and production false-block performance require operator integration and pilot validation. Existing gate-action behavior is unchanged.

## [0.3.0] — 2026-12-23

### Added
- Deterministic signed-review applicability gate (`vata-sentinel gate-action`) and Python API for pre-action CLOSE and CONTAIN decisions. Exact incident, host, tenant and action binding, interval coverage, review freshness, trusted reviewer signature and conclusion must all agree. No model confidence can override a failed check.
- Explicit fail-closed CLI exit contract and machine-readable receipt, regression tests and integration guidance.

### Limitations
- The caller must enforce the gate before action execution using a trusted incident and pinned reviewer keys; the gate neither executes actions nor proves the factual truth of an attestation. Existing investigation/report behavior is unchanged.

## [0.2.0] — 2026-12-22 (Final release preparation — mcp-siu dependency floor)

### Changed
- Raised the minimum `mcp-siu` version from `>=0.27.0` to `>=0.28.0` in the `platform` extra, the verifier provenance gate, and the test skip conditions. PyPI `mcp-siu 0.27.0` is an earlier build (from `a00d3cd`) that does not contain the D1 provenance hardening from `8874a203`; `mcp-siu 0.28.0` is the version-only release of `8874a203`. With the raised floor, `pip` cannot silently resolve the older PyPI `0.27.0` build.
- No change to Sentinel behavior other than the version floor; the RC3 verifier isolation design is unchanged.

## [0.2.0-rc3] — 2026-12-22 (Private Release Candidate 3 — verifier import-path remediation)

### Security
- **Removed the RC2 subprocess import-path fallback:** `MCPSIUAdapter` no longer prepends `/workspace/mcp-siu` (or `MCP_SIU_PATH`, or the `siu_repo_path` argument) to the `PYTHONPATH` of mcp-siu and `mcp_authscan.verify` subprocesses. In RC2 that directory took precedence over the installed wheels, so writable code there could replace both verification engines.
- **Isolated verifier launch:** mcp-siu modules (`mcp_siu`, `mcp_siu.traffic`, `mcp_siu.canary`, `mcp_siu.d1_provenance`), `mcp_authscan.verify` and the default mcp-authscan CLI are started as `sys.executable -I` through a provenance gate. The environment is sanitized (all `PYTHON*` variables and `MCP_SIU_PATH` removed; `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1` set) and the subprocess working directory is the interpreter prefix, so neither the caller's working directory nor environment variables can inject verifier code, including into the `python -m mcp_authscan.verify` grandchild that mcp-siu starts itself.
- **Installed, version-constrained verifiers only:** the gate runs a verifier only when its distribution is installed in the running interpreter's environment (`mcp-siu>=0.27.0`, `mcp-authscan>=1.1.61`) and the module resolves inside that installation. Otherwise it exits `97` without importing the module, and Sentinel records a tool failure; dependent claims abstain.
- **Fail closed when mcp-siu is unavailable:** for real mcp-authscan reports, if the required mcp-siu verifier cannot be loaded from the authorized installed environment or returns no result, a positive authoritative result is no longer upgraded to VERIFIED / CRYPTOGRAPHICALLY_VERIFIED; Sentinel reports UNVERIFIED / VERIFICATION_UNAVAILABLE and the integrity claim abstains. Authoritative negative results (ALTERED, invalid signature) are kept.
- **Verifier provenance:** compatibility details now record `verifier_provenance` (distribution, installed version, resolved module path, authorization result) and any ignored source overrides.
- **mcp-authscan CLI:** no longer resolved from `PATH`; by default it runs the installed mcp-authscan distribution through the same isolated gate. An explicitly supplied `binary` argument is still honored with a sanitized environment.

### Added
- Optional dependency extra `platform`: `mcp-siu>=0.27.0` and `mcp-authscan>=1.1.61` (`pip install "vata-sentinel[platform]"`).
- Security regression tests `tests/test_rc3_verifier_isolation.py` (19 tests) covering forged verifiers via `PYTHONPATH`, `MCP_SIU_PATH`, the working directory, `siu_repo_path` and `/workspace/mcp-siu`, `PYTHONSTARTUP`/`PYTHONUSERBASE`/`PYTHONHOME`, CLI subprocess execution, missing and incompatible verifier distributions, and preserved report classifications.
- Tests that execute real mcp-siu now skip when the mcp-siu distribution is not installed, instead of relying on a source checkout.

### Documentation
- Applied the RC2 documentation audit corrections, updated for RC3 behavior: unsigned vs. stripped vs. invalid signatures, internal inconsistency vs. tampering, limits of abstention, verifier trust boundary and dependency requirements, repository-local vs. clean isolated test results, repaired code fences in `docs/EVIDENCE_VERIFICATION.md`, corrected test counts and abstention wording in `docs/THREAT_MODEL.md`.

## [0.2.0-rc2] — 2026-12-22 (Private Release Candidate 2 — B1/B2 remediation)

### Fixed
- **B1 — Packaged resources:** The wheel now bundles `vata_sentinel/data/schemas/investigation_report.schema.json` and `vata_sentinel/data/examples/synthetic_incident/`. All schema and demo lookups resolve through `importlib.resources` from the installed package, so `investigate`, `demo`, `verify-report`, and `verify` work from any working directory outside the source tree.
- **B1 — Structured resource errors:** A missing or malformed report schema, demo dataset, report file, public-key file, or case directory now returns a structured JSON error on stderr with documented exit code `10` instead of an uncaught traceback and exit `1`. The console entry point is wrapped so unexpected errors return exit `30` as structured JSON. Malformed report JSON and non-object report roots passed to `verify-report`/`verify` now exit `10` (invalid input).
- **B2 — Authoritative AuthScan verification:** Removed Sentinel's incompatible independent `report_hash` reconstruction for real mcp-authscan reports. Integrity and signature verification are delegated to `mcp_authscan.verify` (>=1.1.61) and `mcp-siu`. Genuine intact unsigned 1.1.61 reports are `INTACT`/`UNSIGNED`, and genuine signed reports with their published keys are `INTACT`/`CRYPTOGRAPHICALLY_VERIFIED`. Neither is escalated to `TAMPERED`/`COMPROMISED`. Altered reports remain `TAMPERED`, invalid signatures are `SIGNATURE_INVALID` (`FAILED`), and unknown keys are `UNKNOWN_KEY` (`UNVERIFIED`).
- **B2 — AuthScan public-key formats:** `load_public_keys()` and the SIU adapter accept the published mcp-authscan `keys.json` list form, `{"keys": [...]}`, and `key-history-v1`.

### Added
- `demo --case-dir` writes the demo result as a reproducible case bundle.
- Regression tests `tests/test_rc2_b1_b2_regressions.py` with real unsigned mcp-authscan 1.1.61 and signed 1.1.56 fixtures (`tests/fixtures/authscan/`), plus neutral-working-directory CLI tests.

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
