"""Bind a reviewed verdict to exact artifact and assessment bytes and registry.

This is an offline applicability check, not a package scanner or proof of origin.
The verifier must obtain registry and claim expectations independently of the
signed record. Nothing in either input file is executed or imported.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from vata_sentinel.applicability import _id, _time
from vata_sentinel.reporting.signing import sign_report, verify_signed_report

SCHEMA = "vata-artifact-verdict-v1"
VERDICTS = ("SUPPORTED", "CONTRADICTED", "NOT_ESTABLISHED")
BODY_FIELDS = {
    "schema", "artifact_sha256", "assessment_sha256", "source_registry",
    "claim", "verdict", "issued_at", "valid_until",
}
SIGNED_FIELDS = BODY_FIELDS | {"report_sha256", "operator_signature"}


def file_sha256(path: Path) -> str:
    """Hash a regular local file without following a final symlink or opening a FIFO."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Expected regular file")
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
        after = os.fstat(f.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("File changed while being hashed")
        return h.hexdigest()


def _registry(value: object) -> bool:
    # Exact URL identity: no loose host matching, wildcard, credentials, query,
    # fragments, implicit normalization, or ambiguous encoded URL components.
    if not isinstance(value, str) or not re.fullmatch(
        r"https://[A-Za-z0-9.:-]+(?:/[A-Za-z0-9._~/-]*)?", value
    ):
        return False
    try:
        parsed = urlsplit(value)
        return bool(parsed.hostname and not parsed.username and not parsed.password
                    and (parsed.port is None or 0 < parsed.port <= 65535)
                    and all(p not in (".", "..") for p in parsed.path.split("/")))
    except ValueError:
        return False


def _body_valid(record: dict) -> tuple[datetime, datetime]:
    if (record["schema"] != SCHEMA or not _registry(record["source_registry"])
            or not _id(record["claim"]) or record["verdict"] not in VERDICTS):
        raise ValueError("Invalid artifact verdict fields")
    for field in ("artifact_sha256", "assessment_sha256"):
        if not isinstance(record[field], str) or not re.fullmatch(r"[0-9a-f]{64}", record[field]):
            raise ValueError("Invalid digest")
    issued, expires = _time(record["issued_at"]), _time(record["valid_until"])
    if issued >= expires:
        raise ValueError("Invalid validity interval")
    return issued, expires


def _clock(now: datetime | None) -> datetime:
    value = now if now is not None else datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Clock must be timezone-aware")
    return value.astimezone(timezone.utc)


def sign_artifact_verdict(
    artifact: Path, assessment: Path, *, source_registry: str, claim: str,
    verdict: str, valid_until: str, private_key_b64: str, key_id: str,
    now: datetime | None = None,
) -> dict:
    """Attest an existing reviewed verdict, not generate or validate that verdict."""
    record = {
        "schema": SCHEMA,
        "artifact_sha256": file_sha256(artifact),
        "assessment_sha256": file_sha256(assessment),
        "source_registry": source_registry,
        "claim": claim,
        "verdict": verdict,
        "issued_at": _clock(now).isoformat(),
        "valid_until": valid_until,
    }
    _body_valid(record)
    if not _id(key_id):
        raise ValueError("Invalid signer identifier")
    return sign_report(record, private_key_b64, key_id)


def verify_artifact_verdict(
    record: dict, artifact: Path, assessment: Path, *,
    expected_registry: str, expected_claim: str, trusted_public_keys: dict[str, str],
    now: datetime | None = None,
) -> dict:
    """Return an applicability verdict; expose the attested verdict only on a match."""
    result = {
        "schema": "vata-artifact-verdict-check-v1",
        "binding_verdict": "NOT_ESTABLISHED",
        "attested_verdict": None,
        "record_sha256": None,
        "signer_key_id": None,
        "signature_verified": False,
        "evaluated_at": None,
        "expected_registry": None,
        "expected_claim": None,
        "attested_registry": None,
        "attested_claim": None,
        "valid_until": None,
        "artifact_sha256": None,
        "assessment_sha256": None,
        "reasons": [],
    }

    def done(status: str, *reasons: str) -> dict:
        result.update(binding_verdict=status, reasons=list(reasons))
        return result

    try:
        clock = _clock(now)
        result["evaluated_at"] = clock.isoformat()
        if not _registry(expected_registry) or not _id(expected_claim):
            return done("NOT_ESTABLISHED", "INVALID_TRUSTED_EXPECTATION")
        result.update(expected_registry=expected_registry, expected_claim=expected_claim)
        if not isinstance(record, dict) or set(record) != SIGNED_FIELDS:
            return done("NOT_ESTABLISHED", "INVALID_RECORD_SCHEMA")
        issued, expires = _body_valid(record)
        sig = record["operator_signature"]
        if (not isinstance(sig, dict)
                or set(sig) != {"alg", "key_id", "public_key", "sig", "signed_sha256"}
                or not all(isinstance(v, str) for v in sig.values())):
            return done("NOT_ESTABLISHED", "INVALID_SIGNATURE_ENVELOPE")
        verified = verify_signed_report(record, trusted_public_keys)
    except (ValueError, TypeError, KeyError, OverflowError):
        return done("NOT_ESTABLISHED", "RECORD_VERIFICATION_FAILED")
    if not verified.valid:
        return done("NOT_ESTABLISHED", "RECORD_VERIFICATION_FAILED")
    result.update(record_sha256=record["report_sha256"], signer_key_id=verified.key_id,
                  signature_verified=True, attested_registry=record["source_registry"],
                  attested_claim=record["claim"], valid_until=record["valid_until"])
    if not issued <= clock < expires:
        return done("NOT_ESTABLISHED", "VERDICT_NOT_CURRENT")

    reasons = []
    if record["source_registry"] != expected_registry:
        reasons.append("SOURCE_REGISTRY_MISMATCH")
    if record["claim"] != expected_claim:
        reasons.append("CLAIM_MISMATCH")
    try:
        result["artifact_sha256"] = file_sha256(artifact)
        result["assessment_sha256"] = file_sha256(assessment)
    except (OSError, ValueError):
        return done("NOT_ESTABLISHED", "ARTIFACT_OR_ASSESSMENT_UNREADABLE")
    for field in ("artifact_sha256", "assessment_sha256"):
        if result[field] != record[field]:
            reasons.append(field.upper() + "_MISMATCH")
    if reasons:
        return done("CONTRADICTED", *reasons)
    result["attested_verdict"] = record["verdict"]
    return done("SUPPORTED", "TRUSTED_RECORD_APPLIES_TO_EXACT_INPUTS")
