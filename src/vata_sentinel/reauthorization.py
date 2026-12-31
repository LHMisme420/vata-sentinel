"""Explicit ML-DSA-65 decision reauthorization under a new trust policy.

No old signature or old disposition is an input to the authorization decision.
The caller must supply independent, trustworthy evidence and a pinned policy.
"""
from __future__ import annotations

import base64
import copy
import hmac
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from .applicability import (
    REVIEW_V2_FIELDS, _evaluate_action, _id, _scope, _time,
)
from .reporting.signing import (
    ReportVerificationResult, canonical_json_bytes, compute_report_sha256, sha256_hex,
)

ALG = "ml-dsa-65"
DOMAIN = b"VATA:decision-reauthorization:v1\x00"
POLICY_FIELDS = {"schema", "recovery_epoch", "reviewer_keys",
                 "max_review_age_seconds", "max_evidence_age_seconds"}
SIG_FIELDS = {"alg", "key_id", "public_key", "signed_sha256", "sig"}


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode(value: str, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise ValueError("Invalid encoded length")
    raw = base64.b64decode(value + "=" * (-len(value) % 4),
                          altchars=b"-_", validate=True)
    if len(raw) != size or _encode(raw) != value:
        raise ValueError("Invalid canonical encoding")
    return raw


def _policy(policy: dict[str, Any]):
    if not isinstance(policy, dict) or set(policy) != POLICY_FIELDS:
        raise ValueError("Invalid recovery policy")
    if policy["schema"] != "vata-pq-reauthorization-policy-v1":
        raise ValueError("Invalid recovery policy schema")
    epoch = _time(policy["recovery_epoch"])
    keys = policy["reviewer_keys"]
    if not isinstance(keys, dict) or not keys or len(keys) > 128:
        raise ValueError("Invalid reviewer keyring")
    for kid, pub in keys.items():
        if not _id(kid):
            raise ValueError("Invalid reviewer key identifier")
        _decode(pub, 1952)
    if any(type(policy[k]) is not int or not 0 < policy[k] <= 2**31 - 1
           for k in ("max_review_age_seconds", "max_evidence_age_seconds")):
        raise ValueError("Invalid recovery freshness limits")
    return epoch, keys, sha256_hex(canonical_json_bytes(policy))


def _message(report, policy_hash):
    sig = report["operator_signature"]
    body = {k: v for k, v in report.items() if k != "operator_signature"}
    binding = {k: sig[k] for k in SIG_FIELDS - {"sig"}}
    return DOMAIN + canonical_json_bytes({
        "body": body, "binding": binding, "policy_sha256": policy_hash,
    })


def sign_reauthorization_review(payload: dict[str, Any], private_key: Any,
                                key_id: str, policy: dict[str, Any]) -> dict[str, Any]:
    """Sign a fresh v2 review with an ML-DSA-65 key already pinned by the policy.

    Private key handling remains with the independent reviewer, not the gate.
    Existing signed envelopes are rejected rather than silently re-signed.
    """
    from cryptography.hazmat.primitives.asymmetric import mldsa

    _, keys, policy_hash = _policy(policy)
    if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
        raise ValueError("ML-DSA-65 private key required")
    if not isinstance(payload, dict) or set(payload) != REVIEW_V2_FIELDS - {
            "report_sha256", "operator_signature"}:
        raise ValueError("Unsigned v2 review required")
    if payload["schema"] != "vata-decision-review-v2":
        raise ValueError("Unsigned v2 review required")
    pub = _encode(private_key.public_key().public_bytes_raw())
    if keys.get(key_id) != pub:
        raise ValueError("Signing key is not pinned in recovery policy")
    report = copy.deepcopy(payload)
    report["report_sha256"] = compute_report_sha256(report)
    report["operator_signature"] = {
        "alg": ALG, "key_id": key_id, "public_key": pub,
        "signed_sha256": sha256_hex(canonical_json_bytes(report)),
        "sig": "",
    }
    report["operator_signature"]["sig"] = _encode(
        private_key.sign(_message(report, policy_hash)))
    return report


def _verify(report, keys, policy_hash):
    sig = report["operator_signature"]
    kid = sig["key_id"]
    integrity = report["report_sha256"] == compute_report_sha256(report)
    signature_ok = False
    error = "INVALID_RECOVERY_SIGNATURE"
    try:
        if sig["alg"] != ALG:
            error = "RECOVERY_ALGORITHM_NOT_ALLOWED"
        elif kid not in keys or not hmac.compare_digest(keys[kid], sig["public_key"]):
            error = "UNPINNED_RECOVERY_REVIEWER"
        elif not integrity or sig["signed_sha256"] != sha256_hex(canonical_json_bytes(
                {k: v for k, v in report.items() if k != "operator_signature"})):
            error = "RECOVERY_INTEGRITY_FAILED"
        else:
            from cryptography.hazmat.primitives.asymmetric import mldsa
            mldsa.MLDSA65PublicKey.from_public_bytes(_decode(keys[kid], 1952)).verify(
                _decode(sig["sig"], 3309), _message(report, policy_hash))
            signature_ok = True
    except (ImportError, AttributeError, UnsupportedAlgorithm):
        error = "ML_DSA_UNAVAILABLE"
    except (InvalidSignature, ValueError, TypeError, OverflowError):
        pass
    return ReportVerificationResult(
        valid=integrity and signature_ok, integrity_ok=integrity,
        signature_ok=signature_ok, schema_ok=True, key_id=kid,
        errors=() if signature_ok else (error,),
        trust_level="CRYPTOGRAPHICALLY_VERIFIED" if signature_ok else "VERIFICATION_FAILED",
    )


def evaluate_reauthorization(alert, review, decision, policy, *,
                             now: datetime | None = None) -> dict[str, Any]:
    """Fail closed unless a new review applies under an explicit recovery policy.

    The policy and incident must be independently supplied, not model controlled.
    No action is executed; callers must enforce the receipt and prohibit fallback.
    """
    clock = now if now is not None else datetime.now(timezone.utc)
    if clock.tzinfo is None or clock.utcoffset() is None:
        raise ValueError("Clock must be timezone-aware")
    clock = clock.astimezone(timezone.utc)
    recovery = {"algorithm": ALG, "policy_sha256": None, "recovery_epoch": None,
                "legacy_signatures_trusted": False, "signature_verified": False}
    def blocked(status, reason):
        return {"schema": "vata-reauthorization-gate-v1", "allowed": False,
                "status": status, "decision": decision if isinstance(decision, str)
                and decision in ("CLOSE", "CONTAIN", "INVESTIGATE") else None,
                "evaluated_at": clock.isoformat(), "reasons": [reason],
                "recovery": recovery}
    try:
        epoch, keys, digest = _policy(policy)
    except (ValueError, TypeError, OverflowError):
        return blocked("INVALID_INPUT", "INVALID_RECOVERY_POLICY")
    recovery.update(policy_sha256=digest, recovery_epoch=epoch.isoformat())
    if clock < epoch:
        return blocked("REVIEW_REQUIRED", "RECOVERY_EPOCH_NOT_REACHED")
    if not isinstance(review, dict) or set(review) != REVIEW_V2_FIELDS:
        return blocked("VERIFICATION_FAILED", "FRESH_V2_REVIEW_REQUIRED")
    errors = []
    def verifier(report, pinned):
        result = _verify(report, pinned, digest)
        recovery["signature_verified"] = result.signature_ok
        errors.extend(result.errors)
        return result
    freshness = {"schema": "vata-evidence-freshness-v1",
                 "max_review_age_seconds": policy["max_review_age_seconds"],
                 "max_evidence_age_seconds": policy["max_evidence_age_seconds"]}
    receipt = _evaluate_action(alert, review, decision, keys, now=clock,
                               freshness_policy=freshness, verifier=verifier)
    receipt.update(schema="vata-reauthorization-gate-v1", recovery=recovery)
    receipt["reasons"].extend(errors)
    if recovery["signature_verified"]:
        issued = _time(review["issued_at"])
        observed = _time(review["evidence_observed_at"])
        _, review_end = _scope(review["scope"])
        reasons = []
        if issued < epoch or observed < epoch:
            reasons.append("PRE_RECOVERY_REVIEW_OR_EVIDENCE")
        if observed < review_end:
            reasons.append("EVIDENCE_PRECEDES_REVIEW_WINDOW_END")
        if reasons:
            receipt.update(allowed=False, status="REVIEW_REQUIRED")
            receipt["reasons"] = [r for r in receipt["reasons"]
                                  if r != "VERIFIED_REVIEW_APPLIES"] + reasons
    return receipt
