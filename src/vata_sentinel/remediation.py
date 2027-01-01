"""Offline remediation-closure policy over existing signed evidence.

No package execution, network activity, assessment generation or vulnerability testing.
"""
from datetime import datetime
from pathlib import Path
import hashlib
import re

from vata_sentinel.applicability import _id, _time, read_gate_json
from vata_sentinel.artifact_verdict import _clock, _registry, file_sha256, verify_artifact_verdict
from vata_sentinel.patched_verification import verify_patched_verdict
from vata_sentinel.reporting.signing import _b64d, canonical_json_bytes

ROLES = ("patched_artifact", "independent_review", "deployment_binding")


def evaluate_remediation(advisory: Path, *, cve_id: str | None = None, ghsa_id: str | None = None,
                         registry: str, repo: str,
                         deployment: str | None = None, artifact: Path | None = None,
                         receipts: dict | None = None, keys: dict | None = None,
                         now: datetime | None = None) -> dict:
    """Require three applicable, current, separately pinned attestations.

    receipts maps each role to (record path, assessment path). For patched_artifact,
    the assessment is the retained C1-C4 evidence manifest, not a new scan.
    keys maps each role to a pinned keyring from trusted policy.
    """
    clock = _clock(now)
    if (cve_id is None) == (ghsa_id is None):
        raise ValueError("Supply exactly one advisory identifier")
    if ((cve_id is not None and (not isinstance(cve_id, str)
            or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id)))
            or (ghsa_id is not None and (not isinstance(ghsa_id, str)
            or not re.fullmatch(r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}", ghsa_id)))
            or not _registry(registry) or not _registry(repo)):
        raise ValueError("Invalid trusted scope")
    if deployment is not None and not _id(deployment):
        raise ValueError("Invalid deployment")
    digest = file_sha256(advisory)
    record = read_gate_json(advisory)
    if cve_id is not None:
        metadata = record.get("cveMetadata", {})
        if (not isinstance(metadata, dict) or metadata.get("cveId") != cve_id
                or metadata.get("state") != "PUBLISHED"):
            raise ValueError("Expected matching published CVE record")
        identity = {"cve_id": cve_id}
        advisory_updated_at = metadata.get("dateUpdated")
        advisory_id = cve_id
    else:
        # Use the native GitHub Global Security Advisory REST record. Do not
        # convert it to a CVE or substitute a linked CVE for the GHSA identity.
        identifiers = record.get("identifiers")
        if (record.get("ghsa_id") != ghsa_id
                or record.get("type") != "reviewed"
                or "withdrawn_at" not in record or record["withdrawn_at"] is not None
                or not isinstance(identifiers, list)
                or any(not isinstance(i, dict) for i in identifiers)
                or [i.get("value") for i in identifiers if i.get("type") == "GHSA"] != [ghsa_id]):
            raise ValueError("Expected matching reviewed, non-withdrawn GHSA record")
        published = _time(record.get("published_at"))
        updated = _time(record.get("updated_at"))
        if not published <= updated <= clock:
            raise ValueError("Invalid GHSA publication or revision time")
        source = record.get("source_code_location")
        if source is not None and (not isinstance(source, str)
                or source.rstrip("/") != repo.rstrip("/")):
            raise ValueError("GHSA source repository mismatch")
        identity = {"ghsa_id": ghsa_id}
        advisory_updated_at = record["updated_at"]
        advisory_id = ghsa_id
    if file_sha256(advisory) != digest:
        raise ValueError("Advisory changed during evaluation")
    receipts, keys = receipts or {}, keys or {}
    if set(receipts) - set(ROLES) or set(keys) - set(ROLES):
        raise ValueError("Unknown receipt role")
    scope = {**identity, "advisory_sha256": digest, "registry": registry,
             "repo": repo, "deployment": deployment}
    scope_hash = hashlib.sha256(canonical_json_bytes(scope)).hexdigest()
    artifact_hash = file_sha256(artifact) if artifact is not None else None
    checks = {}
    signers, evidence_hashes = {}, {}
    for role in ROLES:
        claim = f"remediation-v1:{scope_hash}:{role}"
        row = {"expected_claim": claim, "verdict": "NOT_ESTABLISHED", "reasons": []}
        checks[role] = row
        if deployment is None or artifact is None or role not in receipts or not keys.get(role):
            row["reasons"] = ["MISSING_DEPLOYMENT_ARTIFACT_RECEIPT_OR_PINNED_KEY"]
            continue
        record_path, evidence = receipts[role]
        record = read_gate_json(record_path)
        assessment_hash = file_sha256(evidence)
        if role == "patched_artifact":
            v = verify_patched_verdict(record, expected_registry=registry, expected_repo=repo,
                expected_claim=claim, expected_advisory=advisory_id, trusted_public_keys=keys[role],
                artifact_path=artifact, now=clock)
            status = v["binding_verdict"]
            attested = v["pr12_verdict"]
            if status == "SUPPORTED":
                manifest_hash = hashlib.sha256(canonical_json_bytes(read_gate_json(evidence))).hexdigest()
                if record.get("evidence_sha256") != manifest_hash:
                    status = "CONTRADICTED"
                    v["reasons"] = ["PATCH_EVIDENCE_MISMATCH"]
                elif _time(record["issued_at"]) > clock or record["evidence_class"] != "E2":
                    status = "NOT_ESTABLISHED"
                    v["reasons"] = ["PATCH_REVIEW_NOT_CURRENT_OR_E2_NOT_VERIFIED"]
        else:
            v = verify_artifact_verdict(record, artifact, evidence, expected_registry=registry,
                    expected_claim=claim, trusted_public_keys=keys[role], now=clock)
            status, attested = v["binding_verdict"], v["attested_verdict"]
        row["verdict"] = attested if status == "SUPPORTED" else status
        row["reasons"] = v["reasons"]
        if status == "SUPPORTED":
            signer = record["operator_signature"]["key_id"]
            signers[role] = _b64d(keys[role][signer])
            evidence_hashes[role] = assessment_hash
            row.update(signer_key_id=signer, record_sha256=record["report_sha256"],
                       evidence_sha256=assessment_hash)
        if file_sha256(evidence) != assessment_hash or file_sha256(artifact) != artifact_hash:
            raise ValueError("Evidence changed during evaluation")

    reasons = []
    if len(set(signers.values())) != len(signers):
        reasons.append("REVIEW_ROLES_SHARE_SIGNING_KEY")
    if len(set(evidence_hashes.values())) != len(evidence_hashes):
        reasons.append("REVIEW_ROLES_SHARE_EVIDENCE_BYTES")
    if file_sha256(advisory) != digest:
        raise ValueError("Advisory changed during evaluation")
    verdict = ("CONTRADICTED" if any(c["verdict"] == "CONTRADICTED" for c in checks.values())
               else "SUPPORTED" if not reasons and all(c["verdict"] == "SUPPORTED" for c in checks.values())
               else "NOT_ESTABLISHED")
    return {"schema": "vata-remediation-assurance-v1", "scope": scope,
            "advisory_updated_at": advisory_updated_at,
            "evaluated_at": clock.isoformat(), "artifact_sha256": artifact_hash,
            "remediation_verdict": verdict, "closure_eligible": verdict == "SUPPORTED",
            "checks": checks, "reasons": reasons,
            "limitations": ["Attestations are not independently generated assessments.",
                "Distinct keys and evidence bytes do not prove organizational or source independence.",
                "Trusted policy must establish reviewer authority and acquisition provenance.",
                "No runtime verification, vulnerability test or security guarantee is performed."]}
