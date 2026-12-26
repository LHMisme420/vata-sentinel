"""Single-use exceptions to workflow holds, never to the hard action gate."""
from __future__ import annotations

import base64
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from vata_sentinel.applicability import _id, _time, evaluate_action
from vata_sentinel.reporting.signing import (
    canonical_json_bytes, sha256_hex, verify_signed_report,
)

SIGNATURE = {"report_sha256", "operator_signature"}
GRANT = SIGNATURE | {
    "schema", "override_id", "alert_sha256", "review_sha256", "decision",
    "evidence_sha256", "reason", "issued_at", "valid_until",
}
ACCESS = SIGNATURE | {
    "schema", "override_id", "alert_sha256", "review_sha256", "decision",
    "evidence_sha256", "reviewer_key_id", "opened_at",
}
MAX_TTL = timedelta(minutes=15)
APP_ID = 0x56415441


def initialize_ledger(path: Path) -> None:
    """Explicit provisioning only. Never overwrite or silently recreate state."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(f"PRAGMA application_id={APP_ID}")
        db.execute("PRAGMA user_version=1")
        db.execute("""CREATE TABLE approvals (
            override_id TEXT PRIMARY KEY, grant_hash TEXT NOT NULL,
            alert_hash TEXT NOT NULL, review_hash TEXT NOT NULL,
            evidence_hash TEXT NOT NULL, decision TEXT NOT NULL,
            reviewer_key_id TEXT NOT NULL, access_hash TEXT,
            access_status TEXT NOT NULL, disposition TEXT NOT NULL,
            evaluated_at TEXT NOT NULL
        )""")


def _connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=10)
    try:
        if (db.execute("PRAGMA application_id").fetchone()[0] != APP_ID
                or db.execute("PRAGMA user_version").fetchone()[0] != 1):
            raise ValueError("Invalid override ledger")
        db.execute("PRAGMA synchronous=FULL")
        return db
    except Exception:
        db.close()
        raise


def _key_bytes(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) != 32:
        raise ValueError("Invalid key")
    return raw


def _separate(*rings: dict[str, str]) -> bool:
    """Reject shared public keys across roles, including different key IDs."""
    sets = []
    for ring in rings:
        if not isinstance(ring, dict) or not ring or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in ring.items()
        ):
            return False
        sets.append({_key_bytes(v) for v in ring.values()})
    return not any(a & b for i, a in enumerate(sets) for b in sets[i+1:])


def _verified(obj: dict, keys: dict, fields: set, schema: str) -> bool:
    return (isinstance(obj, dict) and set(obj) == fields
            and obj["schema"] == schema
            and isinstance(obj.get("operator_signature"), dict)
            and set(obj["operator_signature"]) ==
                {"alg", "key_id", "public_key", "sig", "signed_sha256"}
            and all(isinstance(v, str) for v in obj["operator_signature"].values())
            and verify_signed_report(obj, keys).valid)


def evaluate_override(
    alert: dict[str, Any], review: dict[str, Any], decision: str,
    grant: dict[str, Any], access: dict[str, Any] | None,
    evidence_sha256: str, reviewer_keys: dict[str, str],
    override_keys: dict[str, str], access_keys: dict[str, str],
    ledger: Path, *, now: datetime | None = None,
) -> dict[str, Any]:
    """Consume a signed workflow exception once; record access evidence separately.

    All inputs, keyrings, ledger and clock must come from trusted infrastructure.
    Does not perform the action. Missing access evidence is not proof of no access.
    """
    def current():
        t = now if now is not None else datetime.now(timezone.utc)
        if t.utcoffset() is None:
            raise ValueError("Naive clock")
        return t.astimezone(timezone.utc)

    result = {"schema": "vata-override-gate-v1", "allowed": False,
              "status": "INVALID_INPUT", "reason": None, "override_id": None,
              "evidence_access": "NOT_EVALUATED", "consumed": False,
              "decision": decision if decision in ("CLOSE", "CONTAIN") else None}

    def finish(status, reason):
        result.update(status=status, reason=reason, allowed=status == "ALLOW")
        return result

    try:
        clock = current()
        if not _separate(reviewer_keys, override_keys, access_keys):
            return finish("INVALID_INPUT", "KEY_ROLES_NOT_SEPARATE")
        if not isinstance(evidence_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", evidence_sha256):
            return finish("INVALID_INPUT", "INVALID_EVIDENCE_DIGEST")
        base = evaluate_action(alert, review, decision, reviewer_keys, now=clock)
        if not base["allowed"]:
            return finish("REVIEW_REQUIRED", "HARD_GATE_DENIED")
        if not _verified(grant, override_keys, GRANT, "vata-single-use-override-v1"):
            return finish("VERIFICATION_FAILED", "INVALID_OVERRIDE_SIGNATURE_OR_SCHEMA")
        if not _id(grant["override_id"]) or not isinstance(grant["reason"], str) or not (
            0 < len(grant["reason"].strip()) <= 1000
        ):
            return finish("VERIFICATION_FAILED", "INVALID_OVERRIDE_FIELDS")
        issued, expires = _time(grant["issued_at"]), _time(grant["valid_until"])
        if not timedelta(0) < expires-issued <= MAX_TTL:
            return finish("REVIEW_REQUIRED", "INVALID_OVERRIDE_LIFETIME")
        result.update(override_id=grant["override_id"], alert_sha256=base["alert_sha256"],
                      review_sha256=base["review_sha256"], evidence_sha256=evidence_sha256,
                      grant_sha256=grant["report_sha256"])
        bindings = {"override_id": grant["override_id"], "alert_sha256": base["alert_sha256"],
                    "review_sha256": base["review_sha256"], "decision": decision,
                    "evidence_sha256": evidence_sha256}
        if any(grant[k] != v for k, v in bindings.items()):
            return finish("REVIEW_REQUIRED", "OVERRIDE_BINDING_MISMATCH")
        if not _time(review["issued_at"]) <= issued <= clock < expires:
            return finish("REVIEW_REQUIRED", "OVERRIDE_NOT_CURRENT")
        actor = grant["operator_signature"]["key_id"]
        access_status, access_hash = "NO_VERIFIED_ACCESS", None
        if access is not None:
            try:
                if (_verified(access, access_keys, ACCESS, "vata-evidence-access-v1")
                        and all(access[k] == v for k, v in bindings.items())
                        and access["reviewer_key_id"] == actor
                        and _time(review["issued_at"]) <= _time(access["opened_at"]) <= issued):
                    access_status, access_hash = "ACCESS_VERIFIED", access["report_sha256"]
                else:
                    access_status = "INVALID_ACCESS_EVIDENCE"
            except (ValueError, TypeError, KeyError, OverflowError):
                access_status = "INVALID_ACCESS_EVIDENCE"
        result.update(evidence_access=access_status, access_sha256=access_hash,
                      override_valid_until=expires.isoformat())

        db = _connect(Path(ledger))
        try:
            db.execute("BEGIN IMMEDIATE")
            clock = current()
            # Recheck both permissions after acquiring the serialization lock.
            if not issued <= clock < expires or not evaluate_action(
                alert, review, decision, reviewer_keys, now=clock
            )["allowed"]:
                return finish("REVIEW_REQUIRED", "PERMISSION_EXPIRED_WHILE_WAITING")
            if db.execute("SELECT 1 FROM approvals WHERE override_id=?",
                          (grant["override_id"],)).fetchone():
                return finish("REVIEW_REQUIRED", "OVERRIDE_ALREADY_EVALUATED")
            disposition = "CONSUMED" if access_status == "ACCESS_VERIFIED" else "DENIED"
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
                grant["override_id"], grant["report_sha256"], base["alert_sha256"],
                base["review_sha256"], evidence_sha256, decision, actor, access_hash,
                access_status, disposition, clock.isoformat(),
            ))
            db.commit()
            result["evaluated_at"] = clock.isoformat()
            if disposition == "CONSUMED":
                result["consumed"] = True
                return finish("ALLOW", "SINGLE_USE_OVERRIDE_CONSUMED")
            return finish("REVIEW_REQUIRED", "EVIDENCE_ACCESS_NOT_VERIFIED")
        finally:
            db.close()
    except (sqlite3.Error, OSError):
        return finish("LEDGER_ERROR", "OVERRIDE_LEDGER_UNAVAILABLE")
    except (ValueError, TypeError, KeyError, OverflowError):
        return finish("INVALID_INPUT", "INVALID_OVERRIDE_INPUT")


def override_metrics(ledger: Path) -> dict:
    """Unique eligible signed approvals recorded in this ledger, not all reviews."""
    db = _connect(Path(ledger))
    try:
        counts = dict(db.execute("SELECT access_status, COUNT(*) FROM approvals GROUP BY access_status"))
        dispositions = dict(db.execute("SELECT disposition, COUNT(*) FROM approvals GROUP BY disposition"))
        total = sum(counts.values())
        no_access = total - counts.get("ACCESS_VERIFIED", 0)
        return {"schema": "vata-override-metrics-v1", "unique_eligible_approvals": total,
                "access_status_counts": counts, "disposition_counts": dispositions,
                "without_verified_access": no_access,
                "without_verified_access_rate": no_access / total if total else None,
                "limitation": "Missing verified access is not proof of no access or no comprehension."}
    finally:
        db.close()
