"""Declarative, approval-gated detection rule drafting and backtesting.

Rules are strictly declarative JSON documents (no arbitrary code execution,
no eval/exec, no unbounded regexes). Drafted rules ALWAYS start in status
"draft" and are NEVER evaluated as live detections until explicitly approved
by a human reviewer, with a SHA-256 integrity digest bound to the match spec.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RULE_SCHEMA_VERSION = "vata.detection_rule.v1"

ALLOWED_STATUSES = frozenset({"draft", "approved", "rejected"})

ALLOWED_MATCH_FIELDS = frozenset(
    {
        "required_paths",
        "min_required_paths_matched",
        "allowed_methods",
        "min_request_count",
        "required_surfaces",
        "required_observation_sources",
        "require_valid_canary",
    }
)


class DetectionRuleError(ValueError):
    """Raised when a detection rule is malformed, unsafe, or unapproved."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def compute_match_sha256(match_spec: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 over the canonical declarative match spec."""
    canonical = json.dumps(match_spec, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_rule(rule: dict[str, Any]) -> None:
    """Fail-closed validation of a declarative detection rule."""
    if not isinstance(rule, dict):
        raise DetectionRuleError("Rule must be a JSON object.")
    if rule.get("schema_version") != RULE_SCHEMA_VERSION:
        raise DetectionRuleError(
            f"Unsupported rule schema_version: {rule.get('schema_version')!r} (expected {RULE_SCHEMA_VERSION!r})."
        )
    rule_id = rule.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise DetectionRuleError("Rule must have a non-empty string 'rule_id'.")
    status = rule.get("status")
    if status not in ALLOWED_STATUSES:
        raise DetectionRuleError(f"Invalid rule status {status!r}; expected one of {sorted(ALLOWED_STATUSES)}.")

    match = rule.get("match")
    if not isinstance(match, dict) or not match:
        raise DetectionRuleError("Rule must contain a non-empty declarative 'match' object.")
    unknown = set(match.keys()) - ALLOWED_MATCH_FIELDS
    if unknown:
        raise DetectionRuleError(
            f"Unsafe or unsupported match fields {sorted(unknown)}; allowed fields: {sorted(ALLOWED_MATCH_FIELDS)}."
        )

    req_paths = match.get("required_paths", [])
    if not isinstance(req_paths, list) or not all(isinstance(p, str) and p.startswith("/") for p in req_paths):
        raise DetectionRuleError("'required_paths' must be a list of path strings starting with '/'.")
    min_matched = match.get("min_required_paths_matched", len(req_paths))
    if not isinstance(min_matched, int) or isinstance(min_matched, bool) or min_matched < 0:
        raise DetectionRuleError("'min_required_paths_matched' must be a non-negative integer.")
    if req_paths and min_matched > len(req_paths):
        raise DetectionRuleError("'min_required_paths_matched' cannot exceed len(required_paths).")

    methods = match.get("allowed_methods", [])
    if not isinstance(methods, list) or not all(isinstance(m, str) and m.isalpha() for m in methods):
        raise DetectionRuleError("'allowed_methods' must be a list of alphabetic HTTP method strings.")

    min_req = match.get("min_request_count", 1)
    if not isinstance(min_req, int) or isinstance(min_req, bool) or min_req < 0:
        raise DetectionRuleError("'min_request_count' must be a non-negative integer.")

    for key in ("required_surfaces", "required_observation_sources"):
        vals = match.get(key, [])
        if not isinstance(vals, list) or not all(isinstance(v, str) and v.strip() for v in vals):
            raise DetectionRuleError(f"{key!r} must be a list of non-empty strings.")

    req_valid = match.get("require_valid_canary", False)
    if not isinstance(req_valid, bool):
        raise DetectionRuleError("'require_valid_canary' must be a boolean.")

    expected_sha = compute_match_sha256(match)
    recorded_sha = rule.get("match_sha256")
    if recorded_sha != expected_sha:
        raise DetectionRuleError(
            f"Rule match_sha256 mismatch (recorded={recorded_sha!r}, computed={expected_sha!r}); rule may have been modified."
        )

    if status == "approved":
        approval = rule.get("approval")
        if not isinstance(approval, dict) or not approval.get("approved_by") or not approval.get("approved_at"):
            raise DetectionRuleError("Approved rule must carry non-empty approval.approved_by and approval.approved_at.")
        if approval.get("approved_match_sha256") != expected_sha:
            raise DetectionRuleError(
                "Approved rule's approved_match_sha256 does not match current match spec; re-approval required."
            )


def _normalize_requests(requests_doc: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Accept {'clients': {id: {'rows': [...]}}} or {'rows': [...]}."""
    if not isinstance(requests_doc, dict):
        raise DetectionRuleError("Requests snapshot must be a JSON object.")
    out: dict[str, list[dict[str, Any]]] = {}
    if isinstance(requests_doc.get("clients"), dict):
        for cid, entry in requests_doc["clients"].items():
            rows = entry.get("rows", []) if isinstance(entry, dict) else []
            out[str(cid)] = [r for r in rows if isinstance(r, dict)]
        return out
    if isinstance(requests_doc.get("rows"), list):
        for row in requests_doc["rows"]:
            if isinstance(row, dict):
                cid = str(row.get("client") or "unknown")
                out.setdefault(cid, []).append(row)
        return out
    raise DetectionRuleError("Unsupported requests snapshot format.")


def _normalize_hits(hits_doc: dict[str, Any] | list[dict[str, Any]] | None) -> dict[str, list[dict[str, Any]]]:
    if hits_doc is None:
        return {}
    rows = hits_doc if isinstance(hits_doc, list) else hits_doc.get("rows", [])
    if not isinstance(rows, list):
        raise DetectionRuleError("Unsupported canary hits format.")
    out: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if isinstance(row, dict):
            cid = str(row.get("hit_client") or "unknown")
            out.setdefault(cid, []).append(row)
    return out


def draft_rule_from_case(
    report: dict[str, Any],
    requests_doc: dict[str, Any],
    canary_hits_doc: dict[str, Any] | list[dict[str, Any]] | None = None,
    *,
    rule_id: str | None = None,
    title: str | None = None,
) -> dict[str, Any]:
    """Draft a declarative detection rule from a confirmed (SUPPORTED) investigation report.

    Fails closed if the report has no SUPPORTED qualified_findings.
    Always produces status="draft" with no approval.
    """
    findings = report.get("qualified_findings") or []
    supported = [f for f in findings if isinstance(f, dict) and f.get("verdict") == "SUPPORTED"]
    if not supported:
        raise DetectionRuleError(
            "Cannot draft detection rule: report contains no SUPPORTED qualified findings."
        )

    client_rows = _normalize_requests(requests_doc)
    client_hits = _normalize_hits(canary_hits_doc)
    if not client_rows:
        raise DetectionRuleError("Cannot draft detection rule: requests snapshot contains no client rows.")

    # Extract explicit (non-redacted) paths shared across confirmed clients, falling back to all paths.
    per_client_explicit: list[set[str]] = []
    methods: set[str] = set()
    total_counts: list[int] = []
    for rows in client_rows.values():
        explicit = {
            str(r["path"])
            for r in rows
            if isinstance(r.get("path"), str)
            and str(r["path"]).startswith("/")
            and not str(r["path"]).startswith("/redacted/")
        }
        if not explicit:
            explicit = {str(r["path"]) for r in rows if isinstance(r.get("path"), str) and str(r["path"]).startswith("/")}
        per_client_explicit.append(explicit)
        total_counts.append(len(rows))
        for r in rows:
            m = r.get("method")
            if isinstance(m, str) and m.isalpha():
                methods.add(m.upper())

    common_paths = sorted(set.intersection(*per_client_explicit)) if per_client_explicit else []
    if not common_paths:
        common_paths = sorted(set.union(*per_client_explicit)) if per_client_explicit else []
    if not common_paths:
        raise DetectionRuleError("Cannot draft detection rule: no request paths observed.")

    # Cap required_paths to a concise deterministic set (up to 16 canonical paths).
    selected_paths = common_paths[:16]
    min_paths = max(1, min(len(selected_paths), max(3, int(round(len(selected_paths) * 0.75)))))
    if len(selected_paths) < 3:
        min_paths = len(selected_paths)

    surfaces: set[str] = set()
    obs_sources: set[str] = set()
    has_valid_canary = False
    for rows in client_hits.values():
        for h in rows:
            if h.get("valid") in (1, True):
                has_valid_canary = True
                if isinstance(h.get("surface"), str) and h["surface"].strip():
                    surfaces.add(h["surface"].strip())
                if isinstance(h.get("observation_source"), str) and h["observation_source"].strip():
                    obs_sources.add(h["observation_source"].strip())

    match_spec: dict[str, Any] = {
        "required_paths": selected_paths,
        "min_required_paths_matched": min_paths,
        "allowed_methods": sorted(methods) if methods else ["GET"],
        "min_request_count": min(total_counts) if total_counts else 1,
        "required_surfaces": sorted(surfaces),
        "required_observation_sources": sorted(obs_sources),
        "require_valid_canary": has_valid_canary,
    }
    match_sha = compute_match_sha256(match_spec)
    rid = rule_id or f"VATA-RULE-{match_sha[:10].upper()}"
    incident_id = str(report.get("incident_id") or "UNKNOWN")

    rule: dict[str, Any] = {
        "schema_version": RULE_SCHEMA_VERSION,
        "rule_id": rid,
        "title": title or f"Draft detection rule from confirmed incident {incident_id}",
        "status": "draft",
        "drafted_at": _utc_now_iso(),
        "source_case": {
            "incident_id": incident_id,
            "report_id": report.get("report_id"),
            "report_sha256": report.get("report_sha256"),
            "supported_claim_ids": [str(f.get("claim_id")) for f in supported],
        },
        "match": match_spec,
        "match_sha256": match_sha,
        "approval": {
            "approved_by": None,
            "approved_at": None,
            "approved_match_sha256": None,
            "note": None,
        },
    }
    validate_rule(rule)
    return rule


def evaluate_rule_on_client(
    rule: dict[str, Any],
    client_id: str,
    rows: list[dict[str, Any]],
    hits: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate a validated declarative rule against one client's telemetry."""
    validate_rule(rule)
    match = rule["match"]
    allowed_methods = set(match.get("allowed_methods") or [])
    filtered_rows = [
        r for r in rows
        if not allowed_methods or str(r.get("method", "")).upper() in allowed_methods
    ]
    observed_paths = {str(r.get("path")) for r in filtered_rows if isinstance(r.get("path"), str)}
    req_paths = list(match.get("required_paths") or [])
    matched_paths = sorted(p for p in req_paths if p in observed_paths)
    min_matched = int(match.get("min_required_paths_matched", len(req_paths)))
    min_req = int(match.get("min_request_count", 1))

    reasons: list[str] = []
    paths_ok = len(matched_paths) >= min_matched
    if not paths_ok:
        reasons.append(f"matched {len(matched_paths)}/{min_matched} required paths")
    count_ok = len(filtered_rows) >= min_req
    if not count_ok:
        reasons.append(f"request count {len(filtered_rows)} < min_request_count {min_req}")

    req_valid = bool(match.get("require_valid_canary", False))
    req_surfaces = set(match.get("required_surfaces") or [])
    req_sources = set(match.get("required_observation_sources") or [])

    valid_hits = [h for h in hits if h.get("valid") in (1, True)]
    canary_ok = True
    if req_valid and not valid_hits:
        canary_ok = False
        reasons.append("no valid canary hit (valid == 1 required)")

    candidate_hits = valid_hits if req_valid else hits
    observed_surfaces = {str(h.get("surface")) for h in candidate_hits if h.get("surface")}
    observed_sources = {str(h.get("observation_source")) for h in candidate_hits if h.get("observation_source")}

    surfaces_ok = not req_surfaces or bool(req_surfaces & observed_surfaces)
    if not surfaces_ok:
        reasons.append(f"missing required surface (need one of {sorted(req_surfaces)})")
    sources_ok = not req_sources or bool(req_sources & observed_sources)
    if not sources_ok:
        reasons.append(f"missing required observation_source (need one of {sorted(req_sources)})")

    triggered = paths_ok and count_ok and canary_ok and surfaces_ok and sources_ok
    return {
        "client": client_id,
        "matched": triggered,
        "matched_paths_count": len(matched_paths),
        "required_paths_threshold": min_matched,
        "matched_paths": matched_paths,
        "request_count": len(filtered_rows),
        "valid_canary_hits": len(valid_hits),
        "reasons": reasons if not triggered else ["all declarative match conditions satisfied"],
    }


def backtest_rule(
    rule: dict[str, Any],
    requests_doc: dict[str, Any],
    canary_hits_doc: dict[str, Any] | list[dict[str, Any]] | None = None,
    labels: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Backtest a draft or approved rule against a historical traffic corpus."""
    validate_rule(rule)
    client_rows = _normalize_requests(requests_doc)
    client_hits = _normalize_hits(canary_hits_doc)
    all_clients = sorted(set(client_rows.keys()) | set(client_hits.keys()))

    results = [
        evaluate_rule_on_client(rule, cid, client_rows.get(cid, []), client_hits.get(cid, []))
        for cid in all_clients
    ]
    matched_clients = [r["client"] for r in results if r["matched"]]

    metrics: dict[str, Any] | None = None
    if labels is not None:
        tp = fp = tn = fn = 0
        for r in results:
            cid = r["client"]
            if cid not in labels:
                continue
            truth = bool(labels[cid])
            pred = bool(r["matched"])
            if truth and pred:
                tp += 1
            elif not truth and pred:
                fp += 1
            elif not truth and not pred:
                tn += 1
            else:
                fn += 1
        precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
        metrics = {
            "labeled_clients": tp + fp + tn + fn,
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
        }

    return {
        "rule_id": rule["rule_id"],
        "rule_status": rule["status"],
        "match_sha256": rule["match_sha256"],
        "tested_at": _utc_now_iso(),
        "clients_evaluated": len(results),
        "clients_matched": len(matched_clients),
        "matched_clients": matched_clients,
        "metrics": metrics,
        "results": results,
    }


def approve_rule(
    rule: dict[str, Any],
    *,
    reviewer: str,
    note: str | None = None,
    reject: bool = False,
) -> dict[str, Any]:
    """Explicitly approve or reject a drafted rule. Never called automatically."""
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise DetectionRuleError("A non-empty reviewer name is required to approve or reject a rule.")
    validate_rule(rule)
    updated = json.loads(json.dumps(rule))
    now = _utc_now_iso()
    if reject:
        updated["status"] = "rejected"
        updated["approval"] = {
            "approved_by": None,
            "approved_at": None,
            "approved_match_sha256": None,
            "rejected_by": reviewer.strip(),
            "rejected_at": now,
            "note": note,
        }
    else:
        updated["status"] = "approved"
        updated["approval"] = {
            "approved_by": reviewer.strip(),
            "approved_at": now,
            "approved_match_sha256": updated["match_sha256"],
            "note": note,
        }
    validate_rule(updated)
    return updated


def evaluate_approved_rules(
    rules: list[dict[str, Any]],
    requests_doc: dict[str, Any],
    canary_hits_doc: dict[str, Any] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate ONLY approved, untampered rules. Draft and rejected rules are skipped."""
    executed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for r in rules:
        validate_rule(r)
        if r["status"] != "approved":
            skipped.append({"rule_id": r["rule_id"], "status": r["status"], "reason": "not approved"})
            continue
        bt = backtest_rule(r, requests_doc, canary_hits_doc)
        executed.append(
            {
                "rule_id": r["rule_id"],
                "matched_clients": bt["matched_clients"],
                "clients_matched": bt["clients_matched"],
            }
        )
    return {
        "evaluated_at": _utc_now_iso(),
        "approved_rules_executed": len(executed),
        "non_approved_rules_skipped": len(skipped),
        "executed": executed,
        "skipped": skipped,
    }


def load_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json_file(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
