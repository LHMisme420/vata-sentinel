"""Analyst feedback ledger, accuracy measurement, and advisory adjustment suggestions.

Records human analyst verdicts (true_positive, false_positive, uncertain) in an
append-only JSONL ledger and computes precision / false-positive-rate metrics.
Adjustment suggestions are strictly advisory (auto_applied=False) and never
modify detection rules or verifier behavior automatically.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FEEDBACK_SCHEMA_VERSION = "vata.feedback_summary.v1"
ALLOWED_LABELS = frozenset({"true_positive", "false_positive", "uncertain"})


class FeedbackError(ValueError):
    """Raised on invalid analyst feedback input or malformed ledger lines."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def record_feedback(
    ledger_path: Path,
    report: dict[str, Any],
    *,
    claim_id: str,
    label: str,
    analyst: str,
    rule_id: str | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """Append one analyst feedback entry for a claim in an investigation report."""
    if label not in ALLOWED_LABELS:
        raise FeedbackError(f"Invalid feedback label {label!r}; expected one of {sorted(ALLOWED_LABELS)}.")
    if not isinstance(analyst, str) or not analyst.strip():
        raise FeedbackError("Analyst identifier must be a non-empty string.")
    findings = report.get("qualified_findings") or []
    match = next((f for f in findings if isinstance(f, dict) and f.get("claim_id") == claim_id), None)
    if match is None:
        raise FeedbackError(f"Claim {claim_id!r} not found in report qualified_findings.")

    recorded_at = _utc_now_iso()
    incident_id = str(report.get("incident_id") or "UNKNOWN")
    report_sha = str(report.get("report_sha256") or "")
    rid = rule_id or str(match.get("claim_type") or "detector:default")

    seed = f"{recorded_at}|{incident_id}|{claim_id}|{label}|{analyst.strip()}".encode("utf-8")
    feedback_id = f"FB-{hashlib.sha256(seed).hexdigest()[:12].upper()}"

    entry = {
        "feedback_id": feedback_id,
        "recorded_at": recorded_at,
        "incident_id": incident_id,
        "report_sha256": report_sha,
        "claim_id": claim_id,
        "rule_id": rid,
        "original_verdict": str(match.get("verdict") or "UNKNOWN"),
        "label": label,
        "analyst": analyst.strip(),
        "notes": notes,
    }

    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def load_feedback_ledger(ledger_path: Path) -> list[dict[str, Any]]:
    """Read all entries from an append-only JSONL feedback ledger."""
    if not ledger_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for idx, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except ValueError as exc:
            raise FeedbackError(f"Malformed JSON on ledger line {idx}: {exc}") from exc
        if not isinstance(obj, dict) or obj.get("label") not in ALLOWED_LABELS:
            raise FeedbackError(f"Invalid feedback entry on ledger line {idx}.")
        entries.append(obj)
    return entries


def _compute_bucket_stats(entries: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for e in entries if e["label"] == "true_positive")
    fp = sum(1 for e in entries if e["label"] == "false_positive")
    unc = sum(1 for e in entries if e["label"] == "uncertain")
    decided = tp + fp
    precision = round(tp / decided, 4) if decided > 0 else None
    fpr = round(fp / decided, 4) if decided > 0 else None
    return {
        "total": len(entries),
        "decided": decided,
        "true_positives": tp,
        "false_positives": fp,
        "uncertain": unc,
        "precision": precision,
        "false_positive_rate": fpr,
    }


def summarize_feedback(
    ledger_path: Path,
    *,
    fp_rate_threshold: float = 0.25,
    min_samples: int = 3,
) -> dict[str, Any]:
    """Compute overall and per-rule accuracy plus advisory-only adjustment suggestions."""
    if not (0.0 <= fp_rate_threshold <= 1.0):
        raise FeedbackError("fp_rate_threshold must be in [0.0, 1.0].")
    if min_samples < 1:
        raise FeedbackError("min_samples must be >= 1.")

    entries = load_feedback_ledger(ledger_path)
    overall = _compute_bucket_stats(entries)

    by_rule_entries: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        rid = str(e.get("rule_id") or "detector:default")
        by_rule_entries.setdefault(rid, []).append(e)

    by_rule: dict[str, dict[str, Any]] = {}
    suggestions: list[dict[str, Any]] = []

    for rid in sorted(by_rule_entries.keys()):
        stats = _compute_bucket_stats(by_rule_entries[rid])
        by_rule[rid] = stats
        if stats["decided"] >= min_samples and stats["false_positive_rate"] is not None:
            if stats["false_positive_rate"] >= fp_rate_threshold:
                suggestions.append(
                    {
                        "rule_id": rid,
                        "severity": "REVIEW_RECOMMENDED",
                        "auto_applied": False,
                        "reason": (
                            f"False-positive rate {stats['false_positive_rate']:.2%} "
                            f"({stats['false_positives']}/{stats['decided']} decided) "
                            f"meets or exceeds threshold {fp_rate_threshold:.2%}."
                        ),
                        "suggested_actions": [
                            "Increase min_required_paths_matched or min_request_count on this rule.",
                            "Verify require_valid_canary is enabled and review required_surfaces scope.",
                            "Backtest any candidate edit with 'vata-sentinel test-rule' before re-approving.",
                        ],
                    }
                )

    return {
        "schema_version": FEEDBACK_SCHEMA_VERSION,
        "generated_at": _utc_now_iso(),
        "ledger_path": str(ledger_path),
        "policy": {
            "fp_rate_threshold": fp_rate_threshold,
            "min_samples": min_samples,
            "auto_apply_enabled": False,
        },
        "overall": overall,
        "by_rule": by_rule,
        "suggested_adjustments": suggestions,
    }
