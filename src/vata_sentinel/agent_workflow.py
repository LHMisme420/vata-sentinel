"""Independent verification for a research, engineering and review workflow.

A research analyst writes a brief with acceptance criteria. An engineering agent
proposes a change and states what it claims about it. An observer the operator
controls signs what was actually measured. VATA compares the two and signs a
report. VATA never approves the change: approval is a separate signature from
the human approver, bound to that report.
"""

from __future__ import annotations

from typing import Any

from vata_sentinel.models import (
    EvidenceRecord,
    ExecutionSummary,
    InvestigationClaim,
    SecurityEvent,
    TerminationReason,
    VerificationStatus,
    utc_now_iso,
)
from vata_sentinel.qualification import EvidenceQualificationEngine
from vata_sentinel.reporting import build_investigation_report, validate_report_schema
from vata_sentinel.reporting.signing import _b64d, canonical_json_bytes, sha256_hex, sign_report, verify_signed_report
from vata_sentinel.security import TargetAuthorizationPolicy

POLICY_SCHEMA = "vata-workflow-policy-v1"
BRIEF_SCHEMA = "vata-workflow-brief-v1"
CHANGE_SCHEMA = "vata-workflow-change-v1"
OBSERVATION_SCHEMA = "vata-workflow-observation-v1"
APPROVAL_SCHEMA = "vata-workflow-approval-v1"
RESULT_SCHEMA = "vata-workflow-result-v1"

ROLES = ("engineer", "observer", "verifier", "approver")
AWAITING = "AWAITING_USER_APPROVAL"
BLOCKED = "BLOCKED"


class WorkflowError(ValueError):
    """Raised for malformed workflow input or an unsafe key policy."""


def _digest(doc: dict[str, Any]) -> str:
    return sha256_hex(canonical_json_bytes(doc))


def _require(doc: Any, schema: str, fields: dict[str, type], label: str) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("schema") != schema:
        raise WorkflowError(f"{label} must have schema {schema}.")
    for name, kind in fields.items():
        value = doc.get(name)
        if not isinstance(value, kind) or not value:
            raise WorkflowError(f"{label} needs a non-empty {name}.")
    return doc


def load_policy(policy: Any) -> dict[str, dict[str, str]]:
    """Validate the operator's key policy. Every role must use its own keys."""
    _require(policy, POLICY_SCHEMA, {r: dict for r in ROLES}, "Policy")
    seen_ids: dict[str, str] = {}
    seen_keys: dict[bytes, str] = {}
    out: dict[str, dict[str, str]] = {}
    for role in ROLES:
        ring = policy[role]
        for key_id, pub in ring.items():
            if not isinstance(pub, str):
                raise WorkflowError(f"Policy key {key_id} must be a base64url string.")
            try:
                raw = _b64d(pub)
            except ValueError:
                raise WorkflowError(f"Policy key {key_id} is not valid base64url.") from None
            if len(raw) != 32:
                raise WorkflowError(f"Policy key {key_id} is not a raw Ed25519 public key.")
            if key_id in seen_ids or raw in seen_keys:
                other = seen_ids.get(key_id) or seen_keys[raw]
                raise WorkflowError(f"Roles {other} and {role} share a key; each role needs its own.")
            seen_ids[key_id] = role
            seen_keys[raw] = role
        out[role] = dict(ring)
    return out


def _observation_record(i: int, obs: Any, change: dict[str, Any], keys: dict[str, dict[str, str]],
                        events: list[SecurityEvent]) -> EvidenceRecord:
    eid = f"OBS-{i:02d}"
    doc = obs if isinstance(obs, dict) else {}
    status, summary, details = VerificationStatus.UNVERIFIED, "", {}
    sig = doc.get("operator_signature")
    key_id = sig.get("key_id") if isinstance(sig, dict) else None
    if isinstance(key_id, str) and key_id in keys["engineer"]:
        summary = "Observation was signed by the engineering agent and was rejected."
        events.append(SecurityEvent(f"EVT-{i:02d}", "UNAUTHORIZED_TOOL_BLOCKED", "BLOCKED",
                                    f"{eid}: the engineering agent cannot attest its own change."))
    elif doc.get("schema") != OBSERVATION_SCHEMA or not isinstance(doc.get("observed"), dict):
        status, summary = VerificationStatus.FAILED, "Observation is malformed."
    else:
        try:
            check = verify_signed_report(doc, keys["observer"])
            valid = check.valid
        except (ValueError, TypeError):
            valid = False
        if not valid:
            status, summary = VerificationStatus.FAILED, "Observation signature is missing or not from a trusted observer."
            events.append(SecurityEvent(f"EVT-{i:02d}", "SIGNATURE_VERIFICATION_FAILED", "RECORDED", f"{eid}: {summary}"))
        elif doc.get("task_id") != change["task_id"] or doc.get("revision") != change["revision"]:
            summary = "Observation covers a different task or revision."
        else:
            status = VerificationStatus.VERIFIED
            summary = f"Trusted observer {key_id} measured revision {change['revision']}."
            details = {"observed": doc["observed"], "observer_key_id": key_id}
    return EvidenceRecord(
        evidence_id=eid, source_tool="workflow-observer", kind="workflow_observation",
        artifact_uri=f"observation:{i}", sha256=_digest(doc), collected_at=utc_now_iso(),
        verification_status=status, summary=summary, details=details,
    )


def verify_change(policy: dict[str, Any], brief: dict[str, Any], change: dict[str, Any],
                  observations: list[Any], verifier_key: str, verifier_key_id: str) -> dict[str, Any]:
    keys = load_policy(policy)
    _require(brief, BRIEF_SCHEMA, {"task_id": str, "analyst": str, "acceptance_criteria": dict}, "Brief")
    _require(change, CHANGE_SCHEMA, {"task_id": str, "engineer": str, "revision": str, "claims": dict}, "Change")
    if brief["task_id"] != change["task_id"]:
        raise WorkflowError("Brief and change refer to different tasks.")
    if brief["analyst"] == change["engineer"]:
        raise WorkflowError("The engineering agent cannot also be the research analyst.")
    if verifier_key_id not in keys["verifier"]:
        raise WorkflowError("The verifier key is not listed in the policy.")
    if not isinstance(observations, list):
        raise WorkflowError("Observations must be a list.")

    events: list[SecurityEvent] = []
    records = [_observation_record(i, o, change, keys, events) for i, o in enumerate(observations, 1)]
    engine = EvidenceQualificationEngine()
    claims = [
        InvestigationClaim(f"CRIT-{name}", f"Revision {change['revision']} meets acceptance criterion {name}.",
                           "declared_observed_consistency", parameters={"declared": {name: value}})
        for name, value in sorted(brief["acceptance_criteria"].items())
    ]
    claims += [
        InvestigationClaim(f"CLAIM-{name}", f"The engineering agent's claim about {name} holds.",
                           "declared_observed_consistency", parameters={"declared": {name: value}})
        for name, value in sorted(change["claims"].items())
    ]
    # Each observation is compared, including rejected ones, so a bad record cannot be ignored.
    findings = []
    for claim in claims:
        scoped = [EvidenceRecord(**{**r.__dict__, "details": {"declared": claim.parameters["declared"], **r.details}})
                  for r in records]
        findings.append(engine.qualify_claim(claim, scoped))

    binding = f"brief_sha256={_digest(brief)} change_sha256={_digest(change)} policy_sha256={_digest(policy)}"
    report = build_investigation_report(
        incident_id=change["task_id"],
        llm_metadata={"provider_name": "none", "model": "deterministic-rules", "mode": "deterministic_offline"},
        policy=TargetAuthorizationPolicy(allowed_artifact_roots=()),
        execution_summary=ExecutionSummary(TerminationReason.CONVERGED, 1, 1, 0, 1, 0, 1, 0.0, 1.0),
        evidence_items=records,
        qualified_findings=findings,
        security_events=events,
        limitations=[binding, "This report verifies claims only. It does not approve the change."],
        private_key_b64=verifier_key,
        key_id=verifier_key_id,
    )
    if not verify_signed_report(report, keys["verifier"]).valid:
        raise WorkflowError("The verifier private key does not match the policy.")
    return {"schema": RESULT_SCHEMA, "status": _status(report), "approved": False, "report": report}


def _status(report: dict[str, Any]) -> str:
    ok = all(f["verdict"] == "SUPPORTED" for f in report["qualified_findings"])
    return AWAITING if ok and not report["security_events"] else BLOCKED


def sign_approval(report: dict[str, Any], approver: str, approver_key: str, approver_key_id: str) -> dict[str, Any]:
    return sign_report({"schema": APPROVAL_SCHEMA, "task_id": report["incident_id"],
                        "approved_report_sha256": report["report_sha256"], "approver": approver,
                        "approved_at": utc_now_iso()}, approver_key, approver_key_id)


def check_approval(policy: dict[str, Any], report: dict[str, Any], approval: dict[str, Any] | None,
                   change: dict[str, Any]) -> dict[str, Any]:
    """Return whether a human approver signed off on this exact verified change."""
    keys = load_policy(policy)

    def done(approved: bool, reason: str) -> dict[str, Any]:
        return {"approved": approved, "reason": reason}

    errors = validate_report_schema(report)
    if not verify_signed_report(report, keys["verifier"], schema_errors=errors).valid:
        return done(False, "REPORT_NOT_VERIFIED")
    if _status(report) != AWAITING:
        return done(False, "CHANGE_BLOCKED")
    binding = report["limitations"][0] if report["limitations"] else ""
    if f"change_sha256={_digest(change)} " not in binding or not binding.endswith(f"policy_sha256={_digest(policy)}"):
        return done(False, "CHANGE_OR_POLICY_MISMATCH")
    if approval is None:
        return done(False, "APPROVAL_MISSING")
    if approval.get("schema") != APPROVAL_SCHEMA:
        return done(False, "APPROVAL_MALFORMED")
    try:
        valid = verify_signed_report(approval, keys["approver"]).valid
    except (ValueError, TypeError):
        valid = False
    if not valid:
        return done(False, "APPROVAL_NOT_FROM_APPROVER")
    if approval.get("approved_report_sha256") != report["report_sha256"] or approval.get("task_id") != report["incident_id"]:
        return done(False, "APPROVAL_FOR_OTHER_REPORT")
    return done(True, "APPROVED_BY_USER")
