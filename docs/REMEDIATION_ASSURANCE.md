# Independent remediation assurance

A published fix, a matching artifact and a deployed effective control are
different claims. The offline closure gate reuses the C1–C4 patched-verdict
format and artifact-bound Ed25519 verdicts. It never executes a package, scans
a target, performs vulnerability testing, or independently judges an assessment.

## Required evidence

Three current, separately pinned attestations must refer to the same exact
artifact bytes, published CVE or reviewed GitHub advisory (GHSA) record revision, registry, repository and deployment:

| Role | Required signed record and retained evidence |
| --- | --- |
| patched_artifact | C1–C4 signed patched verdict with E2 source mapping and its retained evidence manifest |
| independent_review | Artifact-bound reviewer verdict and separate reviewed assessment of remediation effectiveness and regression coverage |
| deployment_binding | Artifact-bound deployment witness verdict and separate deployment/acquisition record demonstrating that the assessed bytes are the bytes actually deployed |

The caller obtains role keys, deployment ID, source registry and repository
from trusted policy, not the attestations. To obtain expected claim identifiers,
run the gate first with the intended scope (including the real deployment
identifier and artifact). It returns exit 4 and the three claim IDs.
Use those exact IDs in the existing `sign-patched-verdict` and
`sign-artifact-verdict` workflows, **only after authorized reviewers have
evaluated the actual evidence**. The patch role's evidence manifest must
match the canonical JSON digest of the signed patched verdict.
The independent review and deployment witness assessment files must be
the exact bytes signed by their reviewers.

Run the gate using the prepared records:

```sh
vata-sentinel verify-remediation cve.json \
  --cve-id CVE-2026-99999 \
  --expected-registry https://registry.example.invalid \
  --expected-repo https://git.example.invalid/project \
  --deployment deployment-1 --artifact reviewed-artifact.tar.gz \
  --receipt patched_artifact patched-verdict.json patch-evidence.json \
  --receipt independent_review independent-verdict.json review.json \
  --receipt deployment_binding deployment-verdict.json deployment.json \
  --role-key patched_artifact patch-pub.json \
  --role-key independent_review review-pub.json \
  --role-key deployment_binding deployment-pub.json
```

The above is an illustrative command with placeholder inputs.
Exit 0 means the supplied attestations satisfy this closure policy;
exit 4 means remediation is not established; exit 5 means contradicted;
exit 10 means invalid input. An unsupported claim or missing receipt cannot
authorize closure. The gate does not itself change incident or ticket status.

Distinct key material and assessment bytes are required for the three roles.
That rejects simple duplicate receipts but is **not proof of organizational
independence or independent underlying evidence sources**. The policy owner
must verify reviewer independence, trust-anchor custody, validity of
deployment evidence and adequacy of assessment coverage. The gate does not
establish runtime state from a local file or guarantee future security.
The existing patched-verdict checks are not rerun by this gate; it verifies
the signed attestation and its evidence binding.

## GHSA coverage

For a reviewed public GitHub Global Security Advisory REST JSON record use
`--ghsa-id` instead of `--cve-id`. Supply exactly one identifier. The gate
requires matching GHSA metadata and identifier, publication/revision times,
reviewed status and an explicit non-withdrawn status. If the record declares a
source repository, it must match the trusted repository (ignoring a trailing
slash). A linked CVE is not required. GHSA claims bind to the exact advisory
bytes and GHSA identity; existing CVE claim IDs are unchanged.

The same three signed, separately pinned evidence roles are required.
A public record alone cannot authorize closure. The gate does not authenticate
the source of a local advisory file; obtain it through trusted acquisition.

Actual example: [GHSA-vqqp-x5qm-5qp4](https://github.com/advisories/GHSA-vqqp-x5qm-5qp4)
(FastMCP). The advisory has no assigned CVE and requires both a patched
version and appropriate issuer configuration. Retrieve the public global
advisory JSON from GitHub's REST API, then run:

```sh
vata-sentinel verify-remediation fastmcp-ghsa.json \
  --ghsa-id GHSA-vqqp-x5qm-5qp4 \
  --expected-registry https://pypi.org \
  --expected-repo https://github.com/PrefectHQ/fastmcp
```

Advisory-only CLI replay returned exit 4 (`NOT_ESTABLISHED`). The actual
FastMCP and FastMCP-Slim 4.1.2 wheels were also independently downloaded and
their SHA-256 digests matched PyPI metadata. Both exact artifacts were supplied
to the gate, which returned `NOT_ESTABLISHED` for each. See the
[retained artifact-bound replays](evidence/GHSA-vqqp-x5qm-5qp4-remediation.json).
Release integrity is not an operational assessment; the result does not
show that the patch fails.

## Actual advisory case: CVE-2026-150238

On December 31, 2026, the published CVE Project record identified the affected
ByteDance package `@agent-infra/mcp-server-filesystem` through 1.2.29.
Its updated record credits Alessio Della Libera as finder and Leroy H. Mason
as analyst. Source: [official CVE record](https://www.cve.org/CVERecord?id=CVE-2026-150238)
and [CVE Project JSON](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/150xxx/CVE-2026-150238.json).

- Git blob SHA-1: `5972ffd5d7d13007e25042d2cb68371224b69258`.
- Exact retrieved JSON SHA-256: `f95c676bd069f9a04d8867ff10fd6500d14ec92b20e38bd0348c60d1db53141e`.
- Record update: 2026-12-31T03:10:14.950Z.
- The registry expectation in the receipt is the advisory collection URL,
  not verified package acquisition provenance.

Replay the advisory-only case with the retrieved record:

```sh
vata-sentinel verify-remediation CVE-2026-150238.json \
  --cve-id CVE-2026-150238 \
  --expected-registry https://www.npmjs.com \
  --expected-repo https://github.com/bytedance/UI-TARS-desktop
```

Actual result: [retained gate receipt](evidence/CVE-2026-150238-remediation.json),
exit 4, `NOT_ESTABLISHED`, `closure_eligible=false`. No exact deployed
artifact, current signed C1–C4 verdict, independent review or deployment
binding was supplied to this evaluation. The result establishes insufficient
evidence for closure, **not** that the vulnerability remains exploitable or
that no fix exists. The advisory is real; the policy's positive/negative
unit-test fixtures are synthetic. No live target or affected software was tested.
