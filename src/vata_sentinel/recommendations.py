"""Evidence-backed, recommendation-only response guidance.

Generates concrete, reversible response recommendations (such as credential
rotation/revocation review, client rate-limit/block review, separate
AUTHORIZATION_TOKEN triage, or detection-rule drafting) with explicit evidence
citations. Never executes blocking, revocation, or any production change.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

RECOMMENDATIONS_SCHEMA_VERSION = "vata.recommendations.v1"


class RecommendationError(ValueError):
    """Raised when recommendation input is malformed."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _action_id(seed: str) -> str:
    return f"ACT-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:10].upper()}"


def _extract_hit_rows(canary_hits_doc: dict[str, Any] | list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if canary_hits_doc is None:
        return []
    rows = canary_hits_doc if isinstance(canary_hits_doc, list) else canary_hits_doc.get("rows", [])
    if not isinstance(rows, list):
        raise RecommendationError("Unsupported canary hits format.")
    return [r for r in rows if isinstance(r, dict)]


def generate_recommendations(
    report: dict[str, Any],
    *,
    canary_hits_doc: dict[str, Any] | list[dict[str, Any]] | None = None,
    campaigns_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce strictly advisory, evidence-backed response recommendations."""
    if not isinstance(report, dict) or not isinstance(report.get("qualified_findings"), list):
        raise RecommendationError("Report must be a JSON object with a 'qualified_findings' list.")

    incident_id = str(report.get("incident_id") or "UNKNOWN")
    report_id = str(report.get("report_id") or "UNKNOWN")
    report_sha = str(report.get("report_sha256") or "")
    findings = [f for f in report["qualified_findings"] if isinstance(f, dict)]
    hits = _extract_hit_rows(canary_hits_doc)

    actions: list[dict[str, Any]] = []

    supported = [f for f in findings if f.get("verdict") == "SUPPORTED"]
    for f in supported:
        cid = str(f.get("claim_id") or "UNKNOWN")
        ev_ids = list(f.get("evidence_ids") or [])
        prov_hashes = [str(p.get("sha256")) for p in (f.get("provenance") or []) if isinstance(p, dict) and p.get("sha256")]
        base_refs = {
            "incident_id": incident_id,
            "report_id": report_id,
            "report_sha256": report_sha,
            "claim_id": cid,
            "evidence_ids": ev_ids,
            "provenance_sha256s": prov_hashes,
        }

        actions.append(
            {
                "action_id": _action_id(f"{incident_id}|{cid}|revoke_credential"),
                "action_type": "revoke_credential",
                "priority": "HIGH",
                "reversible": True,
                "requires_human_approval": True,
                "automated_execution": False,
                "target": f"Canary/decoy credentials and any matching secrets referenced by {cid}",
                "summary": "Audit and rotate/revoke any production credentials that share scope with the retrieved config-URL decoy.",
                "rationale": f"Claim {cid} is SUPPORTED ({f.get('claim', '')}). Automated config-URL retrieval indicates active harvesting of advertised MCP configuration.",
                "evidence_refs": base_refs,
                "preconditions": [
                    "Verify report cryptographic signature with 'vata-sentinel verify-report'.",
                    "Confirm whether any real tokens or endpoints were exposed alongside the decoy.",
                ],
            }
        )
        actions.append(
            {
                "action_id": _action_id(f"{incident_id}|{cid}|block_client"),
                "action_type": "block_client",
                "priority": "MEDIUM",
                "reversible": True,
                "requires_human_approval": True,
                "automated_execution": False,
                "target": f"Client(s) implicated in {cid}",
                "summary": "Consider temporary edge rate-limiting or blocking for the confirmed client fingerprint outside the honeypot.",
                "rationale": f"Claim {cid} is SUPPORTED by verified telemetry. Applying reversible rate-limiting on production MCP endpoints reduces automated harvesting risk while keeping the honeypot observational.",
                "evidence_refs": base_refs,
                "preconditions": [
                    "Do not modify honeypot collection unless intentionally ending observation.",
                    "Confirm client identifier is not shared with an authorized scanner.",
                ],
            }
        )
        actions.append(
            {
                "action_id": _action_id(f"{incident_id}|{cid}|draft_detection_rule"),
                "action_type": "draft_detection_rule",
                "priority": "MEDIUM",
                "reversible": True,
                "requires_human_approval": True,
                "automated_execution": False,
                "target": f"Declarative detection rule library for {incident_id}",
                "summary": "Draft a declarative detection rule from this confirmed case and backtest it before human approval.",
                "rationale": f"Confirmed finding {cid} provides a verified behavioral template for future detection.",
                "evidence_refs": base_refs,
                "preconditions": [
                    "Run 'vata-sentinel draft-rule' and 'vata-sentinel test-rule'.",
                    "Require explicit human approval via 'vata-sentinel approve-rule' before live use.",
                ],
            }
        )

    non_config_hits = [
        h for h in hits
        if h.get("observation_source") and h.get("observation_source") != "CONFIG_URL_FOLLOWED"
    ]
    for h in non_config_hits:
        hid = h.get("id")
        surface = h.get("surface") or "unknown"
        obs = h.get("observation_source")
        client = h.get("hit_client") or "unknown"
        actions.append(
            {
                "action_id": _action_id(f"{incident_id}|hit-{hid}|review_auth_token_hit"),
                "action_type": "review_auth_token_hit",
                "priority": "HIGH",
                "reversible": True,
                "requires_human_approval": True,
                "automated_execution": False,
                "target": f"Client {client} / surface {surface} (canary hit {hid})",
                "summary": f"Perform separate credential-use triage for {obs} canary hit {hid} on {surface}.",
                "rationale": (
                    f"Canary hit {hid} arrived via observation_source={obs} on surface={surface}, not CONFIG_URL_FOLLOWED. "
                    "A NOT_ESTABLISHED config-URL retrieval verdict does NOT clear this hit; it indicates direct presentation "
                    "of a decoy credential or token and requires separate review and credential hygiene checks."
                ),
                "evidence_refs": {
                    "incident_id": incident_id,
                    "report_id": report_id,
                    "report_sha256": report_sha,
                    "canary_hit_id": hid,
                    "surface": surface,
                    "observation_source": obs,
                    "hit_client": client,
                },
                "preconditions": [
                    "Inspect redacted request telemetry for the presenting client without exporting raw auth headers.",
                    "Rotate any matching production secret format if exposure is suspected.",
                ],
            }
        )

    if isinstance(campaigns_doc, dict) and campaigns_doc.get("campaigns"):
        for camp in campaigns_doc["campaigns"]:
            if not isinstance(camp, dict):
                continue
            camp_id = str(camp.get("campaign_id") or "UNKNOWN")
            actions.append(
                {
                    "action_id": _action_id(f"{incident_id}|{camp_id}|campaign_review"),
                    "action_type": "review_campaign",
                    "priority": "MEDIUM",
                    "reversible": True,
                    "requires_human_approval": True,
                    "automated_execution": False,
                    "target": f"Campaign {camp_id} ({camp.get('client_count')} clients)",
                    "summary": f"Review linked behavioral campaign {camp_id} across clients {', '.join(camp.get('clients', []))}.",
                    "rationale": (
                        f"Shared request-path similarity (mean Jaccard {camp.get('evidence_basis', {}).get('mean_pairwise_jaccard')}) "
                        "links these clients across days. Evaluate combined pattern without assuming common operator attribution."
                    ),
                    "evidence_refs": {
                        "incident_id": incident_id,
                        "campaign_id": camp_id,
                        "clients": camp.get("clients", []),
                        "active_days": camp.get("active_days", []),
                    },
                    "preconditions": ["Confirm behavioral overlap is not an authorized multi-node monitor."],
                }
            )

    if not actions:
        actions.append(
            {
                "action_id": _action_id(f"{incident_id}|monitor_only"),
                "action_type": "monitor_only",
                "priority": "LOW",
                "reversible": True,
                "requires_human_approval": False,
                "automated_execution": False,
                "target": incident_id,
                "summary": "Continue passive monitoring; no blocking or revocation is warranted by current evidence.",
                "rationale": "No SUPPORTED findings and no unreviewed non-config-URL canary hits were present in this report.",
                "evidence_refs": {
                    "incident_id": incident_id,
                    "report_id": report_id,
                    "report_sha256": report_sha,
                    "claim_ids": [str(f.get("claim_id")) for f in findings],
                },
                "preconditions": [],
            }
        )

    return {
        "schema_version": RECOMMENDATIONS_SCHEMA_VERSION,
        "generated_at": _utc_now_iso(),
        "execution_mode": "RECOMMENDATION_ONLY",
        "automated_execution": False,
        "incident_id": incident_id,
        "report_id": report_id,
        "report_sha256": report_sha,
        "recommendation_count": len(actions),
        "recommendations": actions,
    }


def render_recommendations_markdown(doc: dict[str, Any]) -> str:
    """Render recommendations JSON as a concise operator-facing Markdown document."""
    lines = [
        f"# VATA Response Recommendations — {doc['incident_id']}",
        "",
        f"- **Execution mode:** `{doc['execution_mode']}` (no actions are executed automatically)",
        f"- **Report ID:** `{doc['report_id']}`",
        f"- **Report SHA-256:** `{doc['report_sha256']}`",
        f"- **Recommendations:** {doc['recommendation_count']}",
        "",
    ]
    for rec in doc.get("recommendations", []):
        lines.append(f"## [{rec['priority']}] {rec['action_type']} (`{rec['action_id']}`)")
        lines.append(f"- **Target:** {rec['target']}")
        lines.append(f"- **Summary:** {rec['summary']}")
        lines.append(f"- **Rationale:** {rec['rationale']}")
        lines.append(f"- **Reversible:** {rec['reversible']} | **Requires human approval:** {rec['requires_human_approval']}")
        lines.append(f"- **Evidence refs:** `{json.dumps(rec['evidence_refs'], sort_keys=True)}`")
        if rec.get("preconditions"):
            lines.append("- **Preconditions:**")
            for p in rec["preconditions"]:
                lines.append(f"  - {p}")
        lines.append("")
    return "\n".join(lines)
