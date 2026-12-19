"""Investigation report builder, JSON Schema validator, and Markdown renderer."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import jsonschema

from vata_sentinel import __version__
from vata_sentinel.models import (
    EvidenceRecord,
    ExecutionSummary,
    QualifiedFinding,
    SecurityEvent,
    utc_now_iso,
)
from vata_sentinel.reporting.signing import compute_report_sha256, sign_report
from vata_sentinel.security import TargetAuthorizationPolicy


def _find_default_schema() -> Path:
    candidates = [
        Path(__file__).resolve().parents[3] / "schemas" / "investigation_report.schema.json",
        Path.cwd() / "schemas" / "investigation_report.schema.json",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return candidates[0]


DEFAULT_SCHEMA_PATH = _find_default_schema()


def validate_report_schema(
    report: dict[str, Any],
    schema_path: str | Path | None = None,
) -> list[str]:
    """Validate a report dict against schemas/investigation_report.schema.json.

    Returns a list of error strings (empty list means valid).
    """
    path = Path(schema_path) if schema_path else DEFAULT_SCHEMA_PATH
    schema = json.loads(path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(
        schema,
        format_checker=jsonschema.FormatChecker(),
    )
    return [f"{list(err.path)}: {err.message}" for err in validator.iter_errors(report)]


def build_investigation_report(
    *,
    incident_id: str,
    llm_metadata: dict[str, str],
    policy: TargetAuthorizationPolicy,
    execution_summary: ExecutionSummary,
    evidence_items: list[EvidenceRecord],
    qualified_findings: list[QualifiedFinding],
    security_events: list[SecurityEvent],
    limitations: list[str],
    private_key_b64: str | None = None,
    key_id: str | None = None,
    report_id: str | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Assemble, hash, optionally sign, and schema-validate a VATA Sentinel report."""
    report: dict[str, Any] = {
        "schema_version": "vata-sentinel-report-v1",
        "report_id": report_id or f"rpt-{uuid.uuid4().hex[:12]}",
        "incident_id": incident_id,
        "generated_at": generated_at or utc_now_iso(),
        "agent_version": __version__,
        "llm_provider": dict(llm_metadata),
        "authorization_scope": policy.to_scope_dict(),
        "execution_summary": execution_summary.to_dict(),
        "evidence_items": [e.to_dict() for e in evidence_items],
        "qualified_findings": [f.to_dict() for f in qualified_findings],
        "security_events": [s.to_dict() for s in security_events],
        "limitations": list(limitations),
        "report_sha256": "",
    }
    report["report_sha256"] = compute_report_sha256(report)

    if private_key_b64 and key_id:
        report = sign_report(report, private_key_b64=private_key_b64, key_id=key_id)

    errors = validate_report_schema(report)
    if errors:
        raise ValueError(f"Generated report failed JSON Schema validation: {errors}")
    return report


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render a concise human-readable Markdown summary of a VATA Sentinel report."""
    lines: list[str] = []
    lines.append(f"# VATA Sentinel Investigation Report: {report['incident_id']}")
    lines.append("")
    lines.append(f"- **Report ID**: `{report['report_id']}`")
    lines.append(f"- **Generated At**: {report['generated_at']}")
    lines.append(
        f"- **LLM Provider**: {report['llm_provider']['provider_name']} "
        f"(`{report['llm_provider']['model']}`, mode=`{report['llm_provider']['mode']}`)"
    )
    es = report["execution_summary"]
    lines.append(
        f"- **Execution**: {es['termination_reason']} "
        f"(steps={es['steps_taken']}/{es['max_steps']}, "
        f"tools={es['tool_calls_made']}/{es['max_tool_calls']}, "
        f"tokens={es['tokens_used']}/{es['max_tokens']})"
    )
    lines.append(f"- **Report SHA-256**: `{report['report_sha256']}`")
    sig = report.get("operator_signature")
    if sig:
        lines.append(f"- **Signature**: Ed25519 (`key_id={sig['key_id']}`)")
    else:
        lines.append("- **Signature**: UNSIGNED")
    lines.append("")
    lines.append("## Qualified Findings")
    lines.append("")
    for f in report["qualified_findings"]:
        lines.append(f"### [{f['verdict']}] {f['claim_id']}: {f['claim']}")
        lines.append(f"- **Evidence IDs**: {', '.join(f['evidence_ids']) if f['evidence_ids'] else 'None'}")
        lines.append(f"- **Reasoning**: {f['reasoning']}")
        if f["limitations"]:
            lines.append("- **Limitations**:")
            for lim in f["limitations"]:
                lines.append(f"  - {lim}")
        lines.append("")

    if report["security_events"]:
        lines.append("## Security Boundary Events")
        lines.append("")
        for ev in report["security_events"]:
            lines.append(f"- **[{ev['action']}] {ev['category']}** (`{ev['event_id']}`): {ev['detail']}")
        lines.append("")

    if report["limitations"]:
        lines.append("## Global Investigation Limitations")
        lines.append("")
        for lim in report["limitations"]:
            lines.append(f"- {lim}")
        lines.append("")

    return "\n".join(lines)
