# ML-DSA security decision reauthorization

Sentinel provides an opt-in, offline recovery gate for organizations that
have withdrawn trust in a classical signing authority. It uses ML-DSA-65
and the existing deterministic decision applicability and freshness checks.
Install `vata-sentinel[pq]` to enable the tested cryptography backend.

## Trust policy

An operator establishes the recovery epoch and pins independently provisioned
ML-DSA-65 public keys through a trusted channel. The operator must not accept
the keyring, incident scope, clock, or recovery policy from the proposing model
or the deprecated authority. Key identifiers must be nonempty scope-style
identifiers. Keys are unpadded canonical base64url of raw 1952-byte public keys.

The policy JSON has these exact fields:

- `schema`: `vata-pq-reauthorization-policy-v1`
- `recovery_epoch`: timezone-qualified timestamp
- `reviewer_keys`: map of key identifier to pinned ML-DSA-65 public key
- `max_review_age_seconds`: positive integer
- `max_evidence_age_seconds`: positive integer

An independent reviewer reassesses the incident against trustworthy evidence
after the recovery epoch and constructs an **unsigned** `vata-decision-review-v2`
body: schema, review_id, scope, conclusion, issued_at, valid_until and
evidence_observed_at. The body uses the existing action gate's schema. Evidence
must be observed after the recovery epoch (inclusive), no earlier than the end
of the reviewed window, and no later than review issuance.

The Python API `vata_sentinel.reauthorization.sign_reauthorization_review`
accepts this body, an ML-DSA-65 private key object, key ID and trusted policy.
It produces the signed review; it does not store private keys. Do not re-sign
an old conclusion without independently reassessing the underlying evidence.
The new signature binds the canonical review, signature metadata and exact
policy SHA-256 in a dedicated domain. Changing the policy requires a new
signature. The experimental research wire format is not accepted.

## Gate

```sh
vata-sentinel gate-reauthorize alert.json review.json --policy recovery-policy.json --decision CLOSE
```

Use `CONTAIN` for an independently supported unauthorized conclusion. Only
exit 0 and an `ALLOW` receipt permit the specified action; other outcomes
must not trigger execution. The receipt includes policy hash, epoch, signature
verification, applicable scope and freshness results. `INVESTIGATE` is
non-consequential and returns a review-required receipt, not authorization.
The gate rejects unsupported algorithms, unknown keys, modified signatures,
incorrect scope/conclusion, expired reviews and evidence preceding recovery.
If ML-DSA support is unavailable, the gate fails closed.

## Boundaries

This is a new entry point: legacy Ed25519 report verification and action gates
are unchanged. A relying service must explicitly route consequential decisions
through the recovery gate and prohibit fallback to legacy approvals. The gate
does not execute actions or revoke keys across other services. It is not an
atomic single-use execution ledger; a relying service must enforce replay and
idempotency protections as appropriate. No new signature proves that the
underlying telemetry is true, that a reviewer is independent, or that a
compromised authority was successfully replaced. It does not recover trust by
itself, prove FIPS validation, or establish readiness for a real compromise.
