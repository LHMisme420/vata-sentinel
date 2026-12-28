# VATA Platform — Architecture

This page describes the core investigation pipeline as of the 0.2.0 release. Later commands are listed in the [README](../README.md) and [CHANGELOG](../CHANGELOG.md).

**Platform Version:** VATA Sentinel `0.2.0` + MCP-SIU `0.28.1` (hardened detector from `9280a748`, released as `0.28.1`) + MCP AuthScan (`>=1.1.61` runtime requirement)  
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
| **Authorization** | `MCPAuthScanAdapter` + `MCPSIUAdapter.verify_authscan_report` | Both authoritative engines run only from installed distributions through an isolated subprocess (see `RC3: Verifier Trust Boundary` below). Ingests read-only AuthScan reports; delegates report integrity and Ed25519 signature verification of real mcp-authscan reports to the authoritative `mcp_authscan.verify` engine (directly and via `mcp-siu`), and detects tampering only on authoritative evidence. | Fail-closed on tamper/signature mismatch; never mutates targets. |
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

## RC2: mcp-siu / mcp-authscan Subprocess Resolution (RC2 behavior, fixed in RC3)

`MCPSIUAdapter` runs `python -m mcp_siu`, `python -m mcp_siu.traffic`, `python -m mcp_siu.canary`, `python -m mcp_siu.d1_provenance`, and `python -m mcp_authscan.verify` as subprocesses of the current interpreter. It resolves an optional source directory in this order: the `siu_repo_path` constructor argument, the `MCP_SIU_PATH` environment variable, then `/workspace/mcp-siu` if that directory exists. When a directory is resolved, it is prepended to the subprocess `PYTHONPATH` whether or not `mcp-siu` is installed. `PYTHONPATH` entries come before site-packages, so that directory takes precedence over the installed wheels.

## RC3: Verifier Trust Boundary

RC3 verifier trust boundary: mcp-siu and mcp-authscan are loaded only from installed, version-constrained distributions (`mcp-siu>=0.28.1`, `mcp-authscan>=1.1.61`) of Sentinel's own Python environment. Every verifier subprocess runs as an isolated interpreter (`sys.executable -I`) through a provenance gate, with `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE` and `MCP_SIU_PATH` removed from its environment, `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1` set, and a neutral working directory. The RC2 `/workspace/mcp-siu` fallback is removed; `MCP_SIU_PATH` and the `siu_repo_path` argument are ignored. If a required verifier is missing, too old, or resolves outside its installed distribution, Sentinel does not run it: the tool result is a failure (`VATA_VERIFIER_UNAVAILABLE`) and dependent claims abstain (`NOT_ESTABLISHED`); nothing is reported as verified.

The provenance gate checks each verifier before importing it and records the resolved module path in `compatibility.verifier_provenance`. mcp-siu itself starts `python -m mcp_authscan.verify` as a grandchild process; that grandchild does not inherit isolated mode, so the sanitized environment (`PYTHONSAFEPATH=1`, `PYTHONNOUSERSITE=1`, no `PYTHONPATH`) and the neutral working directory protect it. The trusted computing base is the Python environment in which Sentinel and the mcp-siu / mcp-authscan distributions are installed.
