# Patched-Claim Verification & Deployment Evidence Packs

Offline, read-only verification that a deployed npm or PyPI artifact actually contains an advisory fix — by content hash and source commit, not version string — plus a signed deployment evidence pack that joins `mcp-authscan` auth posture with the verified artifact verdict.

## Four-stage patched check (C1–C4)

| Stage | What it checks |
|---|---|
| **C1 Artifact identity** | Retained archive SHA-256 (and npm SHA-512 SRI) against expected registry digest, or per-file comparison of an installed tree against a verified distribution (using the verified wheel's `.dist-info/RECORD`, never the installed copy). |
| **C2 Artifact-to-commit mapping** | E2 full file comparison of shipped files against a local git commit via read-only git plumbing. Weak publisher claims (E3: `gitHead`, tags, `repository`) never satisfy C2. **E1 cryptographic provenance verification (Sigstore/PEP 740/npm) is not implemented yet** and yields `UNKNOWN` with `E1_VERIFICATION_NOT_IMPLEMENTED`. |
| **C3 Fix in source** | Checks `git merge-base --is-ancestor F K` **and** verifies every fix-manifest file blob at `K` matches `fixed_sha256` (catching reverts after `F` and refusing unreviewed backports/squash merges). |
| **C4 Fix in shipped artifact** | Verifies every fix-manifest file inside the verified distribution matches its expected fixed SHA-256 (catching fixes present in git source that never reached the published package). |

## Verdicts and exit codes

| Detailed verdict | PR #12 mapping | Exit code |
|---|---|---|
| `PATCHED_SUPPORTED` | `SUPPORTED` | `0` |
| `UNKNOWN` | `NOT_ESTABLISHED` | `4` |
| `PATCHED_CONTRADICTED` | `CONTRADICTED` | `5` |
| Invalid input / malformed JSON | — | `10` |

A contradiction (`FAIL`) in any stage always dominates `UNKNOWN` in other stages. Existing PR #12 `vata-artifact-verdict-v1` records and `verify-artifact-verdict` are unchanged; `vata-patched-verdict-v1` is a separate signed schema.

## Commands

```bash
# 1. Offline patched check
vata-sentinel check-patched evidence.json \
  --expected-registry https://registry.example.invalid/npm \
  --expected-repo https://git.example.invalid/owner/repo \
  --advisory advisory.json \
  --min-evidence E2

# 2. Sign a vata-patched-verdict-v1 record
vata-sentinel sign-patched-verdict evidence.json \
  --expected-registry https://registry.example.invalid/npm \
  --expected-repo https://git.example.invalid/owner/repo \
  --advisory advisory.json \
  --claim cve-check \
  --valid-until 2027-01-01T00:00:00Z \
  --sign-key operator.key --key-id operator-1 \
  --out patched-verdict.json

# 3. Verify a signed patched verdict offline
vata-sentinel verify-patched-verdict patched-verdict.json \
  --expected-registry https://registry.example.invalid/npm \
  --expected-repo https://git.example.invalid/owner/repo \
  --expected-claim cve-check \
  --expected-advisory ADV-2026-0001 \
  --pub operator.pub.json \
  --artifact pkg-1.2.4.tgz

# 4. Combine mcp-authscan report + verified artifact/patched verdict into one signed pack
vata-sentinel combine-deployment-evidence \
  --deployment prod-mcp-1 \
  --authscan-report authscan.json \
  --patched-verdict patched-verdict.json \
  --artifact pkg-1.2.4.tgz \
  --pub operator.pub.json \
  --expected-registry https://registry.example.invalid/npm \
  --expected-repo https://git.example.invalid/owner/repo \
  --expected-claim cve-check \
  --expected-advisory ADV-2026-0001 \
  --valid-until 2027-01-01T00:00:00Z \
  --sign-key operator.key --key-id operator-1 \
  --out deployment-pack.json

# 5. Verify the combined deployment evidence pack offline
vata-sentinel verify-deployment-evidence deployment-pack.json \
  --pub operator.pub.json \
  --expected-deployment prod-mcp-1
```

## Remaining spec phases (not yet implemented)

- **E1 provenance/attestation verification (SPEC §3 / Phase 3):** Offline Sigstore/Fulcio/Rekor verification for npm SLSA v1 provenance and PyPI PEP 740 attestations with a pinned trust root.
- **Optional network evidence collector (SPEC §6 / Phase 7):** `collect-patched-evidence` CLI to fetch registry metadata, attestations, and archives into a bundle without executing package code.
- **Signed reviewer backport/squash equivalence statements (SPEC D7):** Allowing reviewed non-ancestor backports to pass C3.
- **Reproducible builds (SPEC D4):** Out of scope for v1 (no package build backends are executed).

## Verification-pass notes (2026-12-30)

- **Auth posture.** `CREDENTIAL_REQUIRED` requires a live assessment (`LIVE_ENDPOINT_ASSESSMENT`) that observed an HTTP 401 challenge and no `ZERO-AUTH` finding or `ZERO_AUTH_DETECTED` discovery status. A 403 alone, a static source assessment, or a loopback target never counts as credential required. The earlier UI-TARS "fixed" deployment result used `authscan_clean_control_loopback.json`, which is the separate authenticated control server, not the fixed build. The fixed build's own loopback report (`authscan_fixed_src_loopback.json`) is `ZERO-AUTH`, so the combined deployment verdict is `CONTRADICTED`.
- **Unbound inputs.** The combiner does not bind the mcp-authscan endpoint to the artifact. Every deployment pack lists `deployment.artifact_binding` in `not_checked`.
- **Caller-asserted source fields.** C2 compares shipped file hashes with blobs read from the local git commit, and C3 runs `git merge-base --is-ancestor` and hashes the fix-manifest blobs at the candidate commit. Two caller-controlled gaps were closed: a missing `source.repo_url` now yields `UNKNOWN` (`SOURCE_REPO_MISSING`), and `source.ignore_artifact_paths` no longer removes files from the E2 comparison. The repository URL is still a string in the evidence bundle; the local clone's remote is not checked. The registry digest in the evidence bundle is saved registry metadata supplied with the bundle, not fetched by the tool.
- **C1 limit.** `ARCHIVE_MATCH` means the retained archive matches the digest recorded in the evidence bundle.

## Remediation closure

For a separate offline closure eligibility decision over the patched
verdict, independent review and deployment-binding receipts, see
[Independent remediation assurance](REMEDIATION_ASSURANCE.md).
