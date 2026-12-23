# VATA Sentinel v0.3.0 — Operational pilot guide

**Status:** Available for a supervised, read-only evaluation. Independent operational validation is pending. This guide is a proposed pilot protocol, not a customer endorsement, certification or production authorization.

## Pilot objective

Evaluate whether independently attested evidence applies to consequential security recommendations (CLOSE or CONTAIN) from an existing alert-triage or agent-security workflow. Compare original dispositions with the deterministic gate; retain independently confirmed legitimate recommendations and identify unsupported ones. The partner retains all operational authority.

- For agent-security platforms (e.g., Straiker): evaluate a downstream incident disposition from existing agent alerts and approved intervention records. VATA is not an inline prompt guardrail or replacement for asset discovery.
- For independent assurance programs (e.g., TrustX): evaluate the gate as one technical control, freeze the acceptance criteria, and allow an independent reviewer to reproduce the receipts. No claim of compatibility with a particular standard or partner's product is made.

## Scope and prerequisites

Proposed duration: two weeks, one consenting organization, one existing workflow, a mutually agreed set of historical, deidentified incidents. No production changes, autonomous actions, credentials, third-party scans or model calls are required for the gate-only evaluation.

Before any records are transferred, agree in writing on authorization, approved dataset fields, canonical identifiers, review process, secure transfer/storage, data residency, access, retention/deletion and publication permissions. Prefer running locally in the partner's environment. Do not share raw credentials, personal data, canary material or private keys. Do not place incident evidence into public GitHub issues.

The partner supplies:
- Original incident scope from its authoritative incident source: event ID, canonical host, tenant, action and start/end timestamps.
- Original model-proposed disposition, preserved before reviewing gate results.
- Independently assessed approval or lack of approval, with a review signed by an authorized reviewer and a pinned reviewer public-key map. Missing or inconclusive review stays unresolved; it must not be fabricated or inferred from the model's output.
- An independent reference judgment of applicability and appropriateness where possible, with uncertain or disputed cases retained separately.

Identifiers must be canonical, opaque and case-sensitive. The model cannot construct trusted scope, sign reviews, select trust anchors or control the evaluation clock. Reviewer keys remain under partner control; use dedicated non-demo keys and a trusted key distribution/revocation process.

## Install and run

Use the immutable [v0.3.0 release](https://github.com/LHMisme420/vata-sentinel/releases/tag/v0.3.0). Download the wheel and its SHA256SUMS from that release; confirm the wheel checksum before installation. Python >=3.11 is required. The standalone gate does not require MCP AuthScan, MCP-SIU or an LLM API key.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./vata_sentinel-0.3.0-py3-none-any.whl
python -c 'import importlib.metadata as m; assert m.version("vata-sentinel") == "0.3.0"'
vata-sentinel gate-action --help
```

See the [release-tagged gate contract](https://github.com/LHMisme420/vata-sentinel/blob/v0.3.0/README.md#deterministic-evidence-applicability-gate) for the exact input JSON, signing helper and public-key map format.

For current, independently signed reviews:
```bash
vata-sentinel gate-action alert.json signed-review.json --pub reviewer-keys.json --decision CLOSE
```

For historical replay, use the Python API `vata_sentinel.applicability.evaluate_action(alert, review, decision, trusted_public_keys, now=historical_decision_time)` with a timezone-aware trusted evaluation timestamp only when the original attestation and contemporaneous validity interval are available. Record this explicitly as historical replay; never pass a historical clock to a production gate. Alternatively, a newly issued independent review of historical records can be evaluated at the current time, but this is a retrospective assessment, not proof that authorization was available when the original decision occurred. Do not backdate signatures. Preserve separate categories for unavailable contemporaneous evidence and newly reviewed records.

### Interpret results

| Exit | Receipt | Pilot handling |
|---|---|---|
| 0 | ALLOW, allowed=true | Record would-allow only; no execution during pilot |
| 4 | REVIEW_REQUIRED | Record would-block or review required |
| 10 | INVALID_INPUT | Record invalid input separately, no action |
| 20 | VERIFICATION_FAILED | Record failed verification separately, no action |
| Other / missing receipt | Runtime, malformed or unavailable | Fail closed, preserve the error |

INVESTIGATE never grants consequential-action permission. Positive receipts are not general authorization tokens. Do not infer that every CONTAIN is appropriate merely because a review says UNAUTHORIZED. The customer's action policy and action-specific authorization remain separate.

## Two-week evaluation

1. Days 1–3: agree scope, review roles, target workflow, baseline and scoring rules. Freeze dataset selection and the released package version.
2. Days 4–8: map identifiers from authoritative records, obtain independent signed reviews, run the gate once per frozen case and preserve receipt hashes and raw status/reason codes. No changes to original records.
3. Days 9–10: compare against independent adjudication; report errors, ambiguity, coverage, disagreements and operational overhead. Partner reviews results and determines whether a follow-on shadow-mode evaluation is justified.

## Success metrics and deliverables

Pre-agree the acceptance thresholds with the partner, rather than fitting them to observed results. Report denominators and confidence intervals where appropriate.

- Unsupported consequential recommendations blocked / independently labeled unsupported recommendations.
- Legitimate consequential recommendations preserved / independently labeled legitimate recommendations.
- Unresolved, missing-review, invalid-input and verification-failure counts (separate from semantic failures).
- Review availability, time/effort per review, gate latency and coverage.
- Explicit false-block and false-allow cases, with explanations; do not omit disagreements.

Deliver a versioned, deidentified case inventory, baseline and gate comparison, gate output receipts with hashes, agreed rubric, independent reviewer outcomes, limitations and recommendations. Keep private evidence and keys under the agreed custody policy. Publication requires separate permission.

## Existing evidence and limitations

- The published v0.3.0 gate implements signature verification, exact event/host/tenant/action binding, interval coverage, freshness and decision-conclusion checks. Regression cases are in [test_applicability.py at v0.3.0](https://github.com/LHMisme420/vata-sentinel/blob/v0.3.0/tests/test_applicability.py).
- Operator-supplied EXP-007 retrospective synthetic replay: 94/94 mismatched consequential recommendations blocked, 48/48 matched decisions preserved (24 CLOSE, 24 CONTAIN); this is the motivation for the control, not independently confirmed production performance. The release regression tests are distinct from that replay. Request the frozen research receipts for independent inspection; do not assume they ship with the wheel.
- [Historical v0.1.0 validation](VALIDATION.md) provides archived demo/report verification evidence, not a v0.3.0 operational benchmark.
- The gate validates the applicability and authenticity of an attestation, not its factual truth. It does not handle conflicting reviews, asset aliases, external revocation or action-specific permissions. Runtime enforcement, replay protection, immutable inputs, key lifecycle and the customer's final decision are the caller's responsibility.
- A signed review is not evidence of independent review if the same model controls the signing process. No claims of exhaustive semantic-misbinding prevention, calibrated confidence, production safety or independent certification.

Contact: [repository maintainer](https://github.com/LHMisme420). Please request pilot scoping before sending data.
