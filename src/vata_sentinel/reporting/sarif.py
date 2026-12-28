"""SARIF 2.1.0 export for VATA Sentinel outputs.

SARIF files are derived, unsigned views. The signed investigation report stays
the authoritative record; each export carries the source report's digest.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote, urlparse

from vata_sentinel import __version__
from vata_sentinel.ci_explain import CI_EXPLAIN_SCHEMA_VERSION, _finding_key, _is_local_static_target, _normalize_location, _normalize_severity
from vata_sentinel.security import sanitize_sensitive_text

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
REPORT_SCHEMA_VERSION = "vata-sentinel-report-v1"

# A SUPPORTED claim can describe an attack, so no verdict is exported as passing.
VERDICT_LEVEL = {"SUPPORTED": "warning", "CONTRADICTED": "error", "NOT_ESTABLISHED": "note"}
SEVERITY_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


class SarifExportError(ValueError):
    """Raised when a document cannot be exported as SARIF."""


def _text(value: Any) -> str:
    return sanitize_sensitive_text(str(value or "")) or "(empty)"


def _location(uri: str, line: Any = 1) -> list[dict[str, Any]]:
    start = line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else 1
    return [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": start}}}]


def _log(rules: list[dict[str, Any]], results: list[dict[str, Any]], props: dict[str, Any]) -> dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VATA Sentinel",
                        "version": __version__,
                        "informationUri": "https://github.com/LHMisme420/vata-sentinel",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": props,
            }
        ],
    }


def _path_uri(path: str) -> str:
    return quote(path.replace("\\", "/"), safe="/:")


def report_to_sarif(report: dict[str, Any], report_uri: str) -> dict[str, Any]:
    """Export each qualified finding of an investigation report as one SARIF result."""
    if report.get("schema_version") != REPORT_SCHEMA_VERSION:
        raise SarifExportError(f"Expected a {REPORT_SCHEMA_VERSION} document.")
    findings = report.get("qualified_findings")
    if not isinstance(findings, list) or not findings:
        raise SarifExportError("Report has no qualified_findings.")
    uri = _path_uri(report_uri)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        if not isinstance(f, dict) or f.get("verdict") not in VERDICT_LEVEL or not f.get("claim_id"):
            raise SarifExportError("Malformed qualified finding.")
        verdict = f["verdict"]
        level = VERDICT_LEVEL[verdict]
        rule_id = f"vata/{verdict}"
        rules.setdefault(rule_id, {"id": rule_id, "name": verdict, "shortDescription": {"text": f"Claim verdict {verdict}"}})
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{verdict} {f['claim_id']}: {_text(f.get('claim'))} {_text(f.get('reasoning'))}"},
                "locations": _location(uri),
                "partialFingerprints": {"vataClaim/v1": f"{report.get('incident_id', '')}:{f['claim_id']}"},
                "properties": {
                    "claim_id": f["claim_id"],
                    "verdict": verdict,
                    "evidence_ids": list(f.get("evidence_ids") or []),
                    "limitations": [_text(x) for x in f.get("limitations") or []],
                },
            }
        )
    return _log(
        list(rules.values()),
        results,
        {
            "source_schema_version": REPORT_SCHEMA_VERSION,
            "report_id": report.get("report_id"),
            "incident_id": report.get("incident_id"),
            "report_sha256": report.get("report_sha256"),
            "signed": False,
        },
    )


def _finding_uri(finding: dict[str, Any], target: str, fallback: str) -> str:
    loc = str(finding.get("file") or "")
    if not loc or not _is_local_static_target(target) or urlparse(loc).scheme:
        return fallback
    rel = _normalize_location(loc, target).replace("\\", "/")
    if not rel or rel.startswith("/") or ".." in PurePosixPath(rel).parts:
        return fallback
    return _path_uri(rel)


def authscan_diff_to_sarif(
    diff: dict[str, Any],
    current_report: dict[str, Any] | None = None,
    baseline_report: dict[str, Any] | None = None,
    fallback_uri: str = "authscan_diff.json",
) -> dict[str, Any]:
    """Export new mcp-authscan findings from an explain-authscan diff.

    Raw evidence excerpts are left out. Source locations are included only when
    the current report is supplied and the finding names a relative file.
    """
    if diff.get("schema_version") != CI_EXPLAIN_SCHEMA_VERSION:
        raise SarifExportError(f"Expected a {CI_EXPLAIN_SCHEMA_VERSION} document.")
    explanations = diff.get("new_finding_explanations")
    if not isinstance(explanations, list):
        raise SarifExportError("Diff has no new_finding_explanations list.")
    fallback = _path_uri(fallback_uri)
    sources: list[dict[str, Any]] = []
    target = ""
    if current_report is not None:
        target = str(current_report.get("target") or "")
        base_target = str(baseline_report.get("target") or "") if isinstance(baseline_report, dict) else ""
        base = (baseline_report.get("findings") or []) if isinstance(baseline_report, dict) else []
        base_keys = {_finding_key(f, base_target) for f in base if isinstance(f, dict)}
        sources = [
            f for f in (current_report.get("findings") or [])
            if isinstance(f, dict) and _finding_key(f, target) not in base_keys
        ]
        if len(sources) != len(explanations):
            raise SarifExportError("Diff does not match the supplied mcp-authscan reports.")
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for i, e in enumerate(explanations):
        if not isinstance(e, dict):
            raise SarifExportError("Malformed finding explanation.")
        rule_id = str(e.get("rule") or "UNKNOWN")
        severity = _normalize_severity(e.get("severity"))
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": _text(e.get("title"))},
                "help": {"text": _text(e.get("remediation"))},
                "properties": {"owasp": str(e.get("owasp") or "Unspecified")},
            },
        )
        src = sources[i] if sources else {}
        uri = _finding_uri(src, target, fallback) if src else fallback
        results.append(
            {
                "ruleId": rule_id,
                "level": SEVERITY_LEVEL[severity],
                "message": {"text": f"{_text(e.get('explanation'))} Remediation: {_text(e.get('remediation'))}"},
                "locations": _location(uri, src.get("line") if uri != fallback else 1),
                "properties": {"severity": severity, "blocks_gate": bool(e.get("blocks_gate"))},
            }
        )
    return _log(
        list(rules.values()),
        results,
        {
            "source_schema_version": CI_EXPLAIN_SCHEMA_VERSION,
            "status": diff.get("status"),
            "min_severity": diff.get("min_severity"),
            "counts": diff.get("counts"),
        },
    )
