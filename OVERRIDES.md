# Single-use workflow overrides (pilot candidate)

VATA Sentinel's existing gate checks independently signed decision review applicability.
An override is an exception to a workflow hold, **not** an exception to the hard
authorization gate. A missing, expired, untrusted or misbound base review cannot
be bypassed. Existing `gate-action` behavior is unchanged. A caller must route
the emergency exception path exclusively through `gate-override`, enforce its
receipt before executing the exact immutable action, and retain executor-level
idempotency. No execution or production integration is provided by this command.

## Trust and configuration

- Three operator-configured, disjoint public-key sets: incident reviewer,
  override approver, and independent access observer. Distinct keys are enforced;
  distinct people, authority, and trustworthy observation must be established
  organizationally. Protect the keyrings, clock, database and evidence files from
  the model and untrusted reviewers. The current gate uses exact UTC timestamps;
  independently calibrated clocks are required for production.
- Explicitly initialize one shared, persistent SQLite ledger on a local durable
  filesystem in an operator-only directory (not a model workspace):
  `vata-sentinel init-override-ledger /trusted/state/overrides.sqlite`.
  Never reset this ledger, restore a stale snapshot, replicate it as independent
  copies, or use separate ledgers per worker. Missing, invalid, or unavailable
  state denies authorization. SQLite protects concurrent consumption on the same
  supported filesystem, not distributed storage, rollback or administrator tampering.
- Use the existing trusted alert/review format and canonical SHA-256 helpers.
  The alert's action identifier must uniquely identify the precise intended
  operation, not a broad privilege; alert and review contents must remain
  immutable until execution. The evidence packet is a trusted immutable file
  containing the complete material the approver must access.
- Create a signed grant with the existing `sign_report(payload, private_key_b64,
  key_id)` helper. Initial policy caps grant lifetime at 15 minutes. No retry
  is allowed on a previously recorded override ID, even when denied. Issue a new
  independently reviewed grant if appropriate. No automatic override creation.

Example unsigned grant (all digests are placeholders; timestamps illustrative):

```json
{
  "schema": "vata-single-use-override-v1",
  "override_id": "unique-override-42",
  "alert_sha256": "<canonical alert SHA-256>",
  "review_sha256": "<signed base review report_sha256>",
  "decision": "CLOSE",
  "evidence_sha256": "<raw evidence file SHA-256>",
  "reason": "Named emergency workflow hold exception",
  "issued_at": "2026-12-26T12:04:00Z",
  "valid_until": "2026-12-26T12:14:00Z"
}
```

A separate trusted observer (e.g. an authenticated document-access audit
service, not the model or the override approver) signs a receipt only after
observing authenticated access to the exact immutable evidence packet:

```json
{
  "schema": "vata-evidence-access-v1",
  "override_id": "unique-override-42",
  "alert_sha256": "<same canonical alert SHA-256>",
  "review_sha256": "<same signed base review report_sha256>",
  "decision": "CLOSE",
  "evidence_sha256": "<same raw evidence file SHA-256>",
  "reviewer_key_id": "<override approver's pinned key ID>",
  "opened_at": "2026-12-26T12:03:00Z"
}
```

The receipt must refer to access after the base review was issued and no later
than the override approval. The observer must authenticate and map the human
reviewer to the correct key ID. The CLI verifies signed observations; it does
not instrument Slack, browser or document viewers itself. Never manufacture
an access receipt merely because someone supplied an approval.

```bash
vata-sentinel gate-override alert.json review.json grant.json evidence.bin \
  --pub reviewer-keys.json --override-pub override-keys.json \
  --access-pub observer-keys.json --access signed-access.json \
  --ledger /trusted/state/overrides.sqlite --decision CLOSE
vata-sentinel override-metrics /trusted/state/overrides.sqlite
```

Only exit 0, `allowed: true`, and `consumed: true` indicate an eligible
override was atomically consumed. All other outcomes, missing receipts, or
process failures block. Exit 4: review required; 10: invalid input; 20:
verification failed; 30: ledger/runtime error. The caller must compare the
receipt hashes and action to the immutable request, run immediately before
acting, and enforce its own permission/revocation controls. Consumption occurs
before execution: a crash can spend an override without executing an action,
intentionally failing closed. A gate receipt is not a reusable bearer token.

## Pilot metrics

The ledger records unique eligible signed override approvals that passed the
hard gate and binding/freshness checks, including ones denied for missing or
invalid access evidence. Original signed artifacts must be retained separately.
The metric reports access verified, no verified access and invalid access
evidence; repeated attempts do not inflate the denominator. No verified access
is **not** proof the approver never opened evidence. Verified access is **not**
proof of comprehension, genuine institutional independence or correctness.
To measure true approve-without-opening, an independently complete access
telemetry source and adjudication of missing events are required. Invalid,
expired or inapplicable grants rejected before ledger evaluation are outside
this denominator; use caller audit logs to measure those separately.

Reconcile each consumed grant with the execution outcome and have an
independent operator review exceptions on the next business day. This
reconciliation and end-user instrumentation are operational responsibilities,
not automated by the current CLI. Validate false-block rate, invalid
approvals, and access telemetry coverage in shadow mode before enforcement.
No production or real SOC validation is claimed.

## Review timing and approval-frequency indicators

The upgraded ledger (schema v2) retains the verified override grant's signed
`issued_at`, the independent access receipt's `opened_at` when verified,
and the SHA-256 fingerprint of the pinned approving public key. No private
keys or evidence contents are stored. For existing schema-v1 ledgers, stop
older gate workers, preserve a secure consistent backup, and explicitly run:

```bash
vata-sentinel migrate-override-ledger /trusted/state/overrides.sqlite
```

Migration adds nullable columns transactionally; spent override IDs and
prior dispositions are preserved. Missing historical timing is reported
as unavailable, not reconstructed from ledger evaluation time. Migration
is idempotent; never replace an existing ledger with a fresh one. Older
v0.4.0 processes cannot use migrated state.

```bash
vata-sentinel override-metrics /trusted/state/overrides.sqlite \
  --rapid-seconds 3 --burst-count 40 --burst-window-seconds 180
```

Defaults are exploratory pilot thresholds, **not calibrated production
standards**. The metrics measure time from observed evidence access to
signed approval, not active reading time. Rapid means strictly under the
configured seconds. Frequency counts unique eligible signed override
approvals (including denied exceptions) per approving key within an
inclusive rolling window of signed approval timestamps. The count of
approvals at or above the burst threshold reflects the trailing window
at each approval, not the number of distinct incidents or burst episodes.
Using key fingerprints prevents aliases of the same key splitting the
count; one human using multiple keys cannot be resolved without external
identity mapping. Signed approval time must be accurate and independently
calibrated; an approver-controlled clock can bias these signals.

These indicators are **shadow-mode review signals only**. They do not
alter any authorization decision or prove a person rubber-stamped an
approval. The normal `gate-action` route is not included in this ledger
and requires separate trusted event instrumentation. Real-world validation
requires independently complete access and approval logs, human attribution,
and calibrated clocks. Use flags for review, not automatic discipline or
denial. No approval without verified evidence access is permitted by the
existing override gate, regardless of these metrics.

## Auditor-configured evidence freshness

The existing signed review validity interval still applies. To additionally
enforce maximum review age and maximum age of the underlying evidence, configure
a trusted policy file independently of the model and reviewer:

```json
{
  "schema": "vata-evidence-freshness-v1",
  "max_review_age_seconds": 3600,
  "max_evidence_age_seconds": 86400
}
```

These values are illustrative, not recommended universal thresholds. The
auditor/operator chooses positive integer seconds based on the action's risk.
Pass the file to **both** `gate-action` and `gate-override` using
`--freshness-policy /trusted/policy.json`. Python integrations pass
`freshness_policy=policy` to either evaluator. The trusted enforcement
service must require and pin this configuration; agents must not select,
edit, or omit it. No policy is configured by default for compatibility with
existing v1 integrations, and receipts explicitly report POLICY_NOT_CONFIGURED.

A policy-enabled evaluation requires an independently signed
`vata-decision-review-v2` envelope: all v1 fields plus
`evidence_observed_at` (timezone-aware ISO timestamp, covered by the
existing signature). The independent reviewer attests the **oldest relevant
observation time** of the evidence supporting its conclusion; it must not
substitute the review or signature timestamp for an unknown observation.
An observation after review issuance is rejected. A v1 review remains
compatible in legacy mode, but cannot pass a configured freshness policy.

A review's age and the signed observation's age must each be nonnegative
and strictly less than the configured maximum. The original signature,
validity interval, applicability, pinned reviewer, and conclusion checks
still apply. At the boundary or with missing observation time, the gate
returns REVIEW_REQUIRED; freshness is UNVERIFIED, not evidence of a false
claim. Malformed policy or invalid signatures fail closed. An override
cannot bypass either age limit; the hard gate is rechecked after acquiring
the ledger lock before consuming the grant. Receipts include the canonical
policy SHA-256, age measurements when available, freshness status and
reason codes. Override receipts carry the hard-gate reasons too.

This verifies a trusted reviewer's signed timestamp assertion, not the
truth of the source timestamp, artifact contents, or telemetry clock
calibration. It does not measure all evidence individually, prove
independence, enforce a production action, or guarantee a real-world
false-block rate. External enforcement must evaluate immediately before the
action and preserve receipts. No database migration is required.
