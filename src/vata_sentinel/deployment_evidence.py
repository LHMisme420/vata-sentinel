"""Combined MCP deployment evidence pack (RESEARCH.md Top Recommendation).

Produces one signed, offline-verifiable record per MCP deployment joining:
- endpoint authentication posture from an mcp-authscan JSON report;
- verified artifact or patched-claim verdict (vata-patched-verdict-v1 or
  PR #12 vata-artifact-verdict-v1);
- an explicit list of what was not checked.

Anything unproven remains NOT_ESTABLISHED. A contradiction in either auth
posture (unauthenticated endpoint) or artifact/patched state produces
CONTRADICTED.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vata_sentinel.applicability import _id, _time
from vata_sentinel.artifact_verdict import file_sha256, verify_artifact_verdict
from vata_sentinel.patched_verification import PR12_MAP, read_strict_json, verify_patched_verdict
from vata_sentinel.reporting.signing import sign_report, verify_signed_report

SCHEMA = "vata-deployment-evidence-pack-v1"
CHECK_SCHEMA = "vata-deployment-evidence-check-v1"
VERDICTS = ("SUPPORTED", "CONTRADICTED", "NOT_ESTABLISHED")
AUTH_POSTURES = ("CREDENTIAL_REQUIRED", "CREDENTIAL_NOT_REQUIRED", "NOT_ESTABLISHED")
LIVE_SCAN_MODES = ("LIVE_ENDPOINT_ASSESSMENT", "live")
UNBOUND_NOTE = (
    "deployment.artifact_binding: the mcp-authscan report is not bound to the artifact; "
    "nothing in this record shows that the scanned endpoint was running the artifact named here."
)

BODY_FIELDS = {
    "schema",
    "deployment_id",
    "deployment_verdict",
    "authscan",
    "artifact_evidence",
    "not_checked",
    "limitations",
    "issued_at",
    "valid_until",
}
SIGNED_FIELDS = BODY_FIELDS | {"report_sha256", "operator_signature"}

DEFAULT_UNCHECKED = [
    "Runtime process memory vs. on-disk artifact bytes was not verified.",
    "Inline traffic blocking and post-compromise lateral movement are out of scope.",
]

LIMITATIONS = [
    "This record joins an operator-supplied mcp-authscan report with a verified artifact verdict.",
    "It reflects the state of those inputs at the time they were produced, not continuous monitoring.",
    "A SUPPORTED verdict does not prove the deployment is free of other vulnerabilities.",
]


def summarize_authscan_report(report_path: Path) -> tuple[dict[str, Any], list[str]]:
    """Parse an mcp-authscan JSON report into auth posture + explicit unchecked items."""
    report_sha256 = file_sha256(report_path)
    doc = read_strict_json(report_path)
    if not isinstance(doc, dict) or not isinstance(doc.get("target"), str) or not doc["target"].strip():
        raise ValueError("Invalid mcp-authscan report: missing target")

    findings = [f for f in (doc.get("findings") or []) if isinstance(f, dict)]
    probes = [p for p in (doc.get("probes") or []) if isinstance(p, dict)]

    zero_auth_findings = [
        f for f in findings
        if str(f.get("rule") or f.get("ref") or f.get("vector_type") or "").upper() == "ZERO-AUTH"
    ]

    # Only a live endpoint assessment can show that a credential was demanded.
    # A 401 challenge counts; a 403 alone does not (it can be an origin, host or
    # authorization refusal that says nothing about credentials). Loopback is not
    # an authentication boundary, so the target address never affects posture.
    live = doc.get("scan_mode") in LIVE_SCAN_MODES
    credential_gated = False
    for pr in probes:
        status = pr.get("http_status")
        lim = str(pr.get("limitation") or "")
        det = str(pr.get("detail") or "")
        if status == 401 or "HTTP 401" in lim or "HTTP 401" in det or "=401" in det:
            credential_gated = True
            break

    zero_auth_discovery = doc.get("discovery_status") == "ZERO_AUTH_DETECTED"
    if zero_auth_findings or zero_auth_discovery:
        auth_posture = "CREDENTIAL_NOT_REQUIRED"
    elif live and credential_gated and doc.get("exit_code") not in (2, 3, 4, 6):
        auth_posture = "CREDENTIAL_REQUIRED"
    else:
        auth_posture = "NOT_ESTABLISHED"

    not_checked: list[str] = []
    for key in ("not_tested", "not_implemented", "excluded"):
        val = doc.get(key)
        if isinstance(val, list):
            for item in val:
                not_checked.append(f"authscan.{key}: {item}")
        elif isinstance(val, dict):
            for k, v in sorted(val.items()):
                not_checked.append(f"authscan.{key}.{k}: {v}")
    for p in probes:
        if str(p.get("status") or "").upper() == "EXCLUDED":
            name = str(p.get("name") or p.get("probe_id") or "unnamed-probe")
            lim = str(p.get("limitation") or p.get("detail") or "excluded")
            not_checked.append(f"authscan.probe_excluded({name}): {lim}")

    summary = {
        "report_sha256": report_sha256,
        "target": doc["target"],
        "scan_mode": doc.get("scan_mode"),
        "schema_version": doc.get("schema_version"),
        "exit_code": doc.get("exit_code"),
        "auth_posture": auth_posture,
        "findings_count": len(findings),
        "zero_auth_count": len(zero_auth_findings),
        "run_started_at": doc.get("run_started_at"),
    }
    return summary, sorted(set(not_checked))


def combine_deployment_evidence(
    *,
    deployment_id: str,
    authscan_report_path: Path,
    trusted_public_keys: dict[str, str],
    expected_registry: str,
    expected_claim: str,
    valid_until: str,
    private_key_b64: str,
    key_id: str,
    patched_verdict_path: Path | None = None,
    expected_repo: str | None = None,
    expected_advisory: str | None = None,
    artifact_verdict_path: Path | None = None,
    artifact_path: Path | None = None,
    assessment_path: Path | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Verify inputs and sign a combined vata-deployment-evidence-pack-v1 record."""
    if not _id(deployment_id):
        raise ValueError("Invalid deployment_id")
    if bool(patched_verdict_path) == bool(artifact_verdict_path):
        raise ValueError("Provide exactly one of patched_verdict_path or artifact_verdict_path")

    issued = issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_issued, t_valid = _time(issued), _time(valid_until)
    if t_issued is None or t_valid is None or t_valid <= t_issued:
        raise ValueError("valid_until must be a valid ISO-8601 timestamp after issued_at")

    auth_summary, not_checked = summarize_authscan_report(authscan_report_path)

    if patched_verdict_path is not None:
        if not expected_repo or not expected_advisory:
            raise ValueError("expected_repo and expected_advisory are required for patched_verdict_path")
        raw_rec = read_strict_json(patched_verdict_path)
        ver = verify_patched_verdict(
            raw_rec,
            expected_registry=expected_registry,
            expected_repo=expected_repo,
            expected_claim=expected_claim,
            expected_advisory=expected_advisory,
            trusted_public_keys=trusted_public_keys,
            artifact_path=artifact_path,
        )
        if ver["binding_verdict"] == "CONTRADICTED":
            art_verdict = "CONTRADICTED"
        elif ver["binding_verdict"] != "SUPPORTED":
            art_verdict = "NOT_ESTABLISHED"
        else:
            art_verdict = ver["pr12_verdict"] or "NOT_ESTABLISHED"
        if raw_rec.get("evidence_class") != "E1":
            not_checked.append("patched.e1_provenance: E1 cryptographic provenance attestation was not verified.")
        artifact_evidence = {
            "kind": "vata-patched-verdict-v1",
            "record_sha256": raw_rec.get("report_sha256"),
            "artifact_sha256": raw_rec.get("artifact_sha256"),
            "advisory_id": raw_rec.get("advisory_id"),
            "evidence_class": raw_rec.get("evidence_class"),
            "binding_verdict": ver["binding_verdict"],
            "patched_verdict": ver["patched_verdict"],
            "verdict": art_verdict,
            "reasons": ver["reasons"],
        }
    else:
        assert artifact_verdict_path is not None
        if artifact_path is None or assessment_path is None:
            raise ValueError("artifact_path and assessment_path are required for artifact_verdict_path")
        raw_rec = read_strict_json(artifact_verdict_path)
        ver = verify_artifact_verdict(
            raw_rec,
            artifact_path,
            assessment_path,
            expected_registry=expected_registry,
            expected_claim=expected_claim,
            trusted_public_keys=trusted_public_keys,
        )
        if ver["binding_verdict"] == "CONTRADICTED":
            art_verdict = "CONTRADICTED"
        elif ver["binding_verdict"] != "SUPPORTED":
            art_verdict = "NOT_ESTABLISHED"
        else:
            art_verdict = ver["attested_verdict"] or "NOT_ESTABLISHED"
        not_checked.append("artifact.source_mapping: PR #12 artifact verdict binds file bytes only; source-commit mapping not included.")
        artifact_evidence = {
            "kind": "vata-artifact-verdict-v1",
            "record_sha256": raw_rec.get("report_sha256"),
            "artifact_sha256": raw_rec.get("artifact_sha256"),
            "binding_verdict": ver["binding_verdict"],
            "verdict": art_verdict,
            "reasons": ver["reasons"],
        }

    # Combine auth posture and artifact verdict (fail-closed; contradiction dominates)
    auth_posture = auth_summary["auth_posture"]
    if auth_posture == "CREDENTIAL_NOT_REQUIRED" or art_verdict == "CONTRADICTED":
        deployment_verdict = "CONTRADICTED"
    elif auth_posture == "CREDENTIAL_REQUIRED" and art_verdict == "SUPPORTED":
        deployment_verdict = "SUPPORTED"
    else:
        deployment_verdict = "NOT_ESTABLISHED"

    # No input ties the scanned endpoint to the artifact bytes, so always disclose it.
    full_unchecked = sorted(set(not_checked) | set(DEFAULT_UNCHECKED) | {UNBOUND_NOTE})
    body = {
        "schema": SCHEMA,
        "deployment_id": deployment_id,
        "deployment_verdict": deployment_verdict,
        "authscan": auth_summary,
        "artifact_evidence": artifact_evidence,
        "not_checked": full_unchecked,
        "limitations": LIMITATIONS,
        "issued_at": issued,
        "valid_until": valid_until,
    }
    return sign_report(body, private_key_b64, key_id)


def verify_deployment_evidence(
    record: Any,
    trusted_public_keys: dict[str, str],
    *,
    expected_deployment: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed vata-deployment-evidence-pack-v1 record offline."""
    if expected_deployment is not None and not _id(expected_deployment):
        raise ValueError("Invalid expected_deployment")

    def done(binding: str, dep_verdict: str | None, *reasons: str) -> dict[str, Any]:
        return {
            "schema": CHECK_SCHEMA,
            "binding_verdict": binding,
            "deployment_verdict": dep_verdict,
            "reasons": list(reasons),
        }

    if not isinstance(record, dict) or set(record) != SIGNED_FIELDS or record.get("schema") != SCHEMA:
        return done("NOT_ESTABLISHED", None, "INVALID_RECORD_SCHEMA")
    if record.get("deployment_verdict") not in VERDICTS:
        return done("NOT_ESTABLISHED", None, "INVALID_VERDICT")

    try:
        sig_check = verify_signed_report(record, trusted_public_keys)
    except (ValueError, TypeError, KeyError, OverflowError):
        return done("NOT_ESTABLISHED", None, "SIGNATURE_VERIFICATION_FAILED")
    if not sig_check.valid:
        return done("NOT_ESTABLISHED", None, "SIGNATURE_VERIFICATION_FAILED")

    t_issued, t_valid = _time(record.get("issued_at")), _time(record.get("valid_until"))
    if t_issued is None or t_valid is None or t_valid <= t_issued:
        return done("NOT_ESTABLISHED", None, "INVALID_VALIDITY_WINDOW")
    cur_now = now or datetime.now(timezone.utc)
    if cur_now >= t_valid:
        return done("NOT_ESTABLISHED", None, "VERDICT_EXPIRED")

    if expected_deployment is not None and record.get("deployment_id") != expected_deployment:
        return done("NOT_ESTABLISHED", None, "DEPLOYMENT_ID_MISMATCH")

    return done("SUPPORTED", record["deployment_verdict"], "TRUSTED_SIGNATURE_AND_BINDING_MATCH")
