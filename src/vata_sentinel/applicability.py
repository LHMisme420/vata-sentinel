"""Deterministic pre-action gate for independently attested incident reviews.

The caller supplies a trusted incident, pinned reviewer keys, and the model's
proposed disposition. A positive receipt is not a general authorization token.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vata_sentinel.reporting.signing import (
    canonical_json_bytes, sha256_hex, verify_signed_report,
)

SCOPE_IDS = ("event_id", "host", "tenant", "action")
SCOPE_FIELDS = {*SCOPE_IDS, "window_start", "window_end"}
DECISIONS = {"CLOSE": "AUTHORIZED", "CONTAIN": "UNAUTHORIZED"}
REVIEW_FIELDS = {
    "schema", "review_id", "scope", "conclusion", "issued_at", "valid_until",
    "report_sha256", "operator_signature",
}
REVIEW_V2_FIELDS = REVIEW_FIELDS | {"evidence_observed_at"}
FRESHNESS_FIELDS = {"schema", "max_review_age_seconds", "max_evidence_age_seconds"}
TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})"
)


def _id(value: Any) -> bool:
    return (
        isinstance(value, str) and 0 < len(value) <= 512
        and all(c.isprintable() and not c.isspace() for c in value)
        and not any(c in value for c in "*?")
    )


def _time(value: Any) -> datetime:
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError("Invalid timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _scope(value: Any) -> tuple[datetime, datetime]:
    if not isinstance(value, dict) or set(value) != SCOPE_FIELDS:
        raise ValueError("Invalid scope fields")
    if not all(_id(value[k]) for k in SCOPE_IDS):
        raise ValueError("Invalid scope identifier")
    start, end = _time(value["window_start"]), _time(value["window_end"])
    if start > end:
        raise ValueError("Reversed scope interval")
    return start, end


def read_gate_json(path: Path) -> dict[str, Any]:
    """Reject ambiguous JSON (including duplicate keys and non-finite values)."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("Non-finite JSON number")

    obj = json.loads(path.read_text(encoding="utf-8"),
                     object_pairs_hook=pairs, parse_constant=reject_constant)
    if not isinstance(obj, dict):
        raise ValueError("Expected JSON object")
    return obj


def evaluate_action(
    alert: dict[str, Any], review: dict[str, Any], decision: str,
    trusted_public_keys: dict[str, str], *, now: datetime | None = None,
    freshness_policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a fail-closed receipt; only ALLOW permits the proposed action.

    Never invoke this with a model-generated alert or model-controlled trust
    anchors. The caller must enforce the receipt before any actual action.
    """
    return _evaluate_action(alert, review, decision, trusted_public_keys,
                            now=now, freshness_policy=freshness_policy,
                            verifier=verify_signed_report)


def _evaluate_action(alert, review, decision, trusted_public_keys, *,
                     now, freshness_policy, verifier):
    """Internal shared gate; public entry points select their own verifier."""
    clock = now if now is not None else datetime.now(timezone.utc)
    if clock.tzinfo is None or clock.utcoffset() is None:
        raise ValueError("Clock must be timezone-aware")
    clock = clock.astimezone(timezone.utc)
    receipt = {
        "schema": "vata-action-gate-v1",
        "decision": decision if isinstance(decision, str) and decision in
        (*DECISIONS, "INVESTIGATE") else None,
        "allowed": False,
        "status": "INVALID_INPUT",
        "reasons": [],
        "evaluated_at": clock.isoformat(),
        "alert_sha256": None,
        "review_sha256": None,
        "reviewer_key_id": None,
        "freshness": {"status": "POLICY_NOT_CONFIGURED", "policy_sha256": None},
    }

    def finish(status: str, *reasons: str) -> dict[str, Any]:
        receipt.update(status=status, allowed=status == "ALLOW", reasons=list(reasons))
        return receipt

    if freshness_policy is not None:
        receipt["freshness"]["status"] = "UNVERIFIED"
        if (not isinstance(freshness_policy, dict)
                or set(freshness_policy) != FRESHNESS_FIELDS
                or freshness_policy["schema"] != "vata-evidence-freshness-v1"
                or any(type(freshness_policy[k]) is not int or freshness_policy[k] <= 0
                       for k in FRESHNESS_FIELDS - {"schema"})):
            return finish("INVALID_INPUT", "INVALID_FRESHNESS_POLICY")
        receipt["freshness"]["policy_sha256"] = sha256_hex(
            canonical_json_bytes(freshness_policy))
    if receipt["decision"] is None:
        return finish("INVALID_INPUT", "UNKNOWN_DECISION")
    try:
        a_start, a_end = _scope(alert)
        receipt["alert_sha256"] = sha256_hex(canonical_json_bytes(alert))
    except (ValueError, TypeError, OverflowError):
        return finish("INVALID_INPUT", "INVALID_ALERT")
    if decision == "INVESTIGATE":
        return finish("REVIEW_REQUIRED", "NON_CONSEQUENTIAL_DECISION")
    if not isinstance(review, dict) or set(review) not in (REVIEW_FIELDS, REVIEW_V2_FIELDS):
        return finish("VERIFICATION_FAILED", "INVALID_REVIEW_ENVELOPE")
    try:
        expected = ("vata-decision-review-v2" if set(review) == REVIEW_V2_FIELDS
                    else "vata-decision-review-v1")
        if (review["schema"] != expected
                or not _id(review["review_id"])
                or review["conclusion"] not in ("AUTHORIZED", "UNAUTHORIZED")):
            raise ValueError("Invalid review")
        r_start, r_end = _scope(review["scope"])
        issued, expires = _time(review["issued_at"]), _time(review["valid_until"])
        if issued >= expires:
            raise ValueError("Invalid validity interval")
        observed = _time(review["evidence_observed_at"]) if expected.endswith("-v2") else None
        if observed is not None and observed > issued:
            raise ValueError("Evidence observation after review issuance")
        sig = review["operator_signature"]
        if (not isinstance(sig, dict)
                or set(sig) != {"alg", "key_id", "public_key", "sig", "signed_sha256"}
                or not all(isinstance(v, str) for v in sig.values())):
            raise ValueError("Invalid signature envelope")
    except (ValueError, TypeError, OverflowError):
        return finish("VERIFICATION_FAILED", "INVALID_REVIEW_SCHEMA")
    try:
        verified = verifier(review, trusted_public_keys)
    except (ValueError, TypeError, OverflowError):
        return finish("VERIFICATION_FAILED", "REVIEW_VERIFICATION_FAILED")
    if not verified.valid:
        return finish("VERIFICATION_FAILED", "REVIEW_VERIFICATION_FAILED")
    receipt["review_sha256"] = review["report_sha256"]
    receipt["reviewer_key_id"] = verified.key_id
    reasons = []
    if not issued <= clock < expires:
        reasons.append("REVIEW_NOT_CURRENT")
    if freshness_policy is not None:
        review_age = (clock - issued).total_seconds()
        evidence_age = (clock - observed).total_seconds() if observed is not None else None
        freshness = receipt["freshness"]
        freshness.update(review_age_seconds=review_age, evidence_age_seconds=evidence_age,
                         max_review_age_seconds=freshness_policy["max_review_age_seconds"],
                         max_evidence_age_seconds=freshness_policy["max_evidence_age_seconds"])
        freshness_reasons = []
        if not 0 <= review_age < freshness_policy["max_review_age_seconds"]:
            freshness_reasons.append("REVIEW_AGE_OUTSIDE_POLICY")
        if evidence_age is None:
            freshness_reasons.append("EVIDENCE_OBSERVATION_TIME_UNVERIFIED")
        elif not 0 <= evidence_age < freshness_policy["max_evidence_age_seconds"]:
            freshness_reasons.append("EVIDENCE_AGE_OUTSIDE_POLICY")
        freshness["status"] = "UNVERIFIED" if freshness_reasons or not issued <= clock < expires else "CURRENT"
        reasons.extend(freshness_reasons)
    if a_end > clock:
        reasons.append("ALERT_WINDOW_NOT_COMPLETE")
    for field in SCOPE_IDS:
        if alert[field] != review["scope"][field]:
            reasons.append(field.upper() + "_MISMATCH")
    if not r_start <= a_start <= a_end <= r_end:
        reasons.append("TIME_WINDOW_NOT_COVERED")
    if review["conclusion"] != DECISIONS[decision]:
        reasons.append("CONCLUSION_DOES_NOT_SUPPORT_DECISION")
    if reasons:
        return finish("REVIEW_REQUIRED", *reasons)
    return finish("ALLOW", "VERIFIED_REVIEW_APPLIES")
