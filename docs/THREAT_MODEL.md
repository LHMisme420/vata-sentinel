# VATA Platform — Threat Model & Security Limitations

## 1. Security Objectives
1. **Read-Only Investigation:** Neither VATA Sentinel nor MCP-SIU D1 enrichment mutates targets, production D1 databases, or historical evidence.
2. **Evidence Qualification Integrity:** No fabricated provenance; ambiguous, stale, or unmapped inputs fail safe to abstention (`NOT_ESTABLISHED` / `ABSTAINED`). Independently established tampering (altered AuthScan content or a hard mcp-siu forgery indicator) yields `TAMPERED` evidence and `CONTRADICTED` integrity claims.
3. **Verdict Discipline:** `AUTOMATED_CONFIG_URL_RETRIEVAL` is strictly bounded to automated URL retrieval and NEVER implies instruction-following or host compromise.
4. **Confidentiality & Sanitization:** Raw Ed25519 token signatures, PEM private keys, API keys, query-string tokens, and unredacted sensitive paths must not leak into reports or logs.

## 2. Threat Matrix & Verified Controls

| Threat | Mitigation / Control | Status |
| :--- | :--- | :--- |
| Prompt injection in telemetry or AuthScan reports | `<untrusted_telemetry executable="false">` framing + regex detection + `PROMPT_INJECTION_DETECTED` security events + deterministic qualification outside the LLM. | **Verified** (unit & adversarial tests) |
| Untrusted LLM disabling plaintext-path redaction | `redact_plaintext_paths` removed from LLM tool schema and hard-coded `True` in `InvestigationOrchestrator._dispatch_tool`. | **Verified** (Phase 4 regression test) |
| Compromised Cloudflare Worker forging `valid=1` | Offline Ed25519 verification in `mcp_siu.d1_provenance` rejects forged/tampered tokens (`SIGNATURE_VERIFICATION_FAILED`); Sentinel abstains and marks `d1_token_cryptographic_validity = CONTRADICTED`. | **Verified** (unit & end-to-end tests) |
| Stale HMAC key rotation manifest | Versioned `d1-issuing-path-manifest-v1` enforces `effective_from <= issued_ts < effective_until`; out-of-window events abstain (`STALE_MAPPING`) and emit `STALE_MAPPING_DETECTED` / `COVERAGE_BELOW_THRESHOLD`. | **Verified** (unit & end-to-end tests) |
| Case-bundle tampering or `SHA256SUMS.txt` path traversal / symlink escape | `verify_case_bundle()` validates 64-hex digests, rejects duplicate entries, enforces `relative_to(root)` on every manifest entry and `signed_investigation_report.json`, and runs fail-closed Ed25519 signature verification. Since the round-2 internal pilot it also rejects any file, symlink or special file in the bundle directory that `SHA256SUMS.txt` does not list. | **Verified** (Phase 3 & 4 tests; unlisted-file regression tests added in the private round-2 branch) |
| Secret or sensitive-path leakage in reports | Two-layer redaction: `mcp_siu.d1_provenance` redacts plaintext paths & strips raw signatures; `vata_sentinel.security.sanitize_sensitive_text()` scrubs PEM keys, Bearer/API tokens, query secrets, raw canary sigs, and sensitive paths. | **Verified** (unit & end-to-end tests) |

## 3. Explicit Separation: Verified Controls vs. Untested Assumptions

### Verified Controls (Tested in Automated Suites & Offline Replays)
- Deterministic D1 provenance enrichment and frozen detector classification on historical Dec 19–21 (14 canary + 37 non-canary) and prospective Dec 22 (events `2738`, `2739`) raw D1 exports.
- Fail-closed rejection of forged Ed25519 token signatures, tampered reports, tampered `SHA256SUMS.txt`, duplicate manifest entries, and path-traversal payloads.
- Safe abstention on missing, stale, unmapped, client-mismatched, timestamp-inverted, and duplicated-candidate D1 telemetry.
- Zero regression across all 700 `mcp-siu` tests and the `vata-sentinel` suite: `85 passed` in the clean isolated RC3 install with the RC3 mcp-siu 0.27.0 build (from `8874a203`) and mcp-authscan 1.1.61; `44 passed and 41 skipped` in the repository development venv, which lacks `mcp-authscan` and `mcp-siu`.

### Untested Assumptions & Remaining Limitations
1. **Offline/Fixture Validation ≠ Real-World Production Accuracy:** 100% precision/recall on the Dec 19–21 (n=51) and Dec 22 (n=2) cohorts measures deterministic correctness on those observed cohorts, NOT generalized real-world false-positive or false-negative rates across unseen MCP deployments.
2. **Worker Key Provisioning:** In deployments where operators do not supply the Cloudflare Worker's Ed25519 public key (`verify_pubkey_pem_path`), D1 events remain `WORKER_ATTESTED` (relying on the Worker/D1 `valid=1` trust boundary).
3. **Manifest Synchronization:** Operators must update `d1-issuing-path-manifest-v1` when rotating Worker HMAC keys; drift safely abstains (raising `COVERAGE_BELOW_THRESHOLD` / `KEY_ROTATION_MISMATCH_SUSPECTED`) rather than fabricating links, which reduces recall until updated.
4. **Live xAI Grok LLM Non-Determinism:** Phase 3/4 tests validate the deterministic offline planner; live Grok API execution was previously validated and archived in `validation/live_grok_signed_report.json` (preserved untouched) and is not re-executed in offline CI.
5. **Local `mcp-authscan` Checkout Divergence:** The read-only local checkout at `/workspace/mcp-authscan` (`report-zero-auth`, `1.1.20`) has 12 pre-existing web/account-bridge/packaging test failures unrelated to core CLI scanning; production installations must use `mcp-authscan >= 1.1.61` as required by `mcp-siu >= 0.28.0`.

6. **Signature removal is indistinguishable from an unsigned report:** A previously signed mcp-authscan report whose signature was stripped is reported as `INTACT / UNSIGNED`, the same as a genuinely unsigned report, and the integrity claim abstains (`NOT_ESTABLISHED`). Sentinel does not flag the removal as tampering. Abstention is not proof of authenticity. A present but invalid signature is reported as `SIGNATURE_INVALID` and contradicts the integrity claim.
7. **Internally inconsistent reports:** If mcp_authscan.verify rejects a report at the format stage as incomplete or inconsistent, integrity is `NOT_CHECKED`. Sentinel abstains (`VERIFICATION_UNAVAILABLE`, claim `NOT_ESTABLISHED`) unless mcp-siu raises a hard forgery indicator. Internal inconsistency is therefore not classified as tampering, and it is not cleared either.
8. **Verifier import path (RC2 defect, fixed in RC3):** mcp-siu and mcp-authscan are loaded only from installed, version-constrained distributions (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`) of Sentinel's own Python environment. Every verifier subprocess runs as an isolated interpreter (`sys.executable -I`) through a provenance gate, with `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE` and `MCP_SIU_PATH` removed from its environment, `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1` set, and a neutral working directory. The RC2 `/workspace/mcp-siu` fallback is removed; `MCP_SIU_PATH` and the `siu_repo_path` argument are ignored. If a required verifier is missing, too old, or resolves outside its installed distribution, Sentinel does not run it: the tool result is a failure (`VATA_VERIFIER_UNAVAILABLE`) and dependent claims abstain (`NOT_ESTABLISHED`); nothing is reported as verified. Residual assumption: code already installed in Sentinel's Python environment, or an editable install's recorded source directory, is trusted.
9. **Optional test dependencies:** `mcp-authscan` and `mcp-siu` are optional runtime integrations, not declared `vata-sentinel` dependencies. Without them, tests that execute real mcp-siu or `mcp_authscan.verify` skip (repository venv at RC3: `44 passed, 41 skipped`). Release verification must use the clean isolated environment (RC3: `85 passed, 0 skipped`).
