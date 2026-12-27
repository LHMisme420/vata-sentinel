"""Pre-deployment mcp-authscan diffing and PR-ready explanation generator.

Compares a head mcp-authscan JSON report against an optional baseline report,
enforces target-scope hygiene (local static paths, loopback, or explicitly
allowlisted hosts only), and produces a Markdown summary suitable for CI job
summaries and artifacts without posting public PR comments automatically.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

CI_EXPLAIN_SCHEMA_VERSION = "vata.authscan_pr_explain.v1"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class CIAuthscanError(ValueError):
    """Raised on invalid mcp-authscan input or out-of-scope scan target."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _normalize_severity(val: Any) -> str:
    s = str(val or "INFO").upper()
    return s if s in SEVERITY_RANK else "INFO"


def _is_local_static_target(target: str) -> bool:
    s = target.strip()
    if not s or "://" in s or "\x00" in s:
        return False
    parsed = urlparse(s)
    return not parsed.scheme


def validate_target_scope(target: str, allowed_hosts: set[str] | None = None) -> str:
    """Ensure the scanned target is a local static path, loopback, or explicitly authorized."""
    if not isinstance(target, str) or not target.strip():
        raise CIAuthscanError("Authscan report is missing a non-empty 'target' URL or path.")
    cleaned = target.strip()
    if _is_local_static_target(cleaned):
        parts = PurePosixPath(cleaned.replace("\\", "/")).parts
        if ".." in parts:
            raise CIAuthscanError(f"Local static target {target!r} must not contain '..' path traversal.")
        return "local-static"
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if not host:
        raise CIAuthscanError(f"Could not parse hostname from target {target!r}.")
    allow = {h.strip().lower() for h in (allowed_hosts or set()) if h.strip()}
    if host in LOOPBACK_HOSTS or host in allow:
        return host
    raise CIAuthscanError(
        f"Target host {host!r} is neither loopback nor in --allow-host; refusing to process unauthorized third-party scan."
    )


def _normalize_location(loc: str, target: str) -> str:
    if not loc or not target or not _is_local_static_target(target):
        return loc
    norm_loc = loc.replace("\\", "/")
    norm_tgt = target.strip().replace("\\", "/").rstrip("/")
    if norm_tgt and norm_tgt != "." and norm_loc.startswith(norm_tgt + "/"):
        return norm_loc[len(norm_tgt) + 1 :]
    return norm_loc


def _finding_key(f: dict[str, Any], target: str = "") -> tuple[str, str, str]:
    raw_loc = str(f.get("endpoint") or f.get("file") or "")
    return (
        str(f.get("rule") or f.get("ref") or "UNKNOWN"),
        str(f.get("title") or f.get("description") or ""),
        _normalize_location(raw_loc, target),
    )


def explain_authscan_diff(
    current_report: dict[str, Any],
    baseline_report: dict[str, Any] | None = None,
    *,
    min_severity: str = "MEDIUM",
    allowed_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Diff current vs baseline mcp-authscan reports and explain new authentication issues."""
    if not isinstance(current_report, dict):
        raise CIAuthscanError("Current mcp-authscan report must be a JSON object.")
    min_sev = _normalize_severity(min_severity)
    min_rank = SEVERITY_RANK[min_sev]

    target = str(current_report.get("target") or "")
    host = validate_target_scope(target, allowed_hosts=allowed_hosts)
    base_target = str(baseline_report.get("target") or "") if isinstance(baseline_report, dict) else ""

    cur_findings = [f for f in (current_report.get("findings") or []) if isinstance(f, dict)]
    base_findings = (
        [f for f in (baseline_report.get("findings") or []) if isinstance(f, dict)]
        if isinstance(baseline_report, dict)
        else []
    )

    base_keys = {_finding_key(f, base_target) for f in base_findings}
    cur_keys = {_finding_key(f, target) for f in cur_findings}

    new_all = [f for f in cur_findings if _finding_key(f, target) not in base_keys]
    resolved = [f for f in base_findings if _finding_key(f, base_target) not in cur_keys]
    unchanged = [f for f in cur_findings if _finding_key(f, target) in base_keys]

    new_blocking = [
        f for f in new_all if SEVERITY_RANK[_normalize_severity(f.get("severity"))] >= min_rank
    ]

    explanations: list[dict[str, Any]] = []
    for f in new_all:
        sev = _normalize_severity(f.get("severity"))
        rule = str(f.get("rule") or f.get("ref") or "UNKNOWN")
        owasp = str(f.get("owasp") or "Unspecified")
        title = str(f.get("title") or f.get("description") or rule)
        remediation = str(
            f.get("remediation")
            or "Review MCP OAuth/auth configuration and enforce strict validation before deployment."
        )
        evidence = str(f.get("evidence") or "")[:300]
        explanations.append(
            {
                "rule": rule,
                "severity": sev,
                "owasp": owasp,
                "title": title,
                "blocks_gate": SEVERITY_RANK[sev] >= min_rank,
                "explanation": f"New {sev} authentication/MCP issue ({rule} / {owasp}): {title}.",
                "evidence_excerpt": evidence,
                "remediation": remediation,
            }
        )

    status = "REGRESSION_DETECTED" if new_blocking else "PASS"
    return {
        "schema_version": CI_EXPLAIN_SCHEMA_VERSION,
        "generated_at": _utc_now_iso(),
        "target": target,
        "target_host": host,
        "status": status,
        "min_severity": min_sev,
        "counts": {
            "current_total": len(cur_findings),
            "baseline_total": len(base_findings),
            "new_total": len(new_all),
            "new_blocking": len(new_blocking),
            "resolved": len(resolved),
            "unchanged": len(unchanged),
        },
        "new_finding_explanations": explanations,
    }


def render_pr_explanation_markdown(diff_doc: dict[str, Any]) -> str:
    """Render a concise Markdown summary for CI job summary / PR review artifact."""
    c = diff_doc["counts"]
    lines = [
        "# VATA Pre-Deployment MCP AuthScan Summary",
        "",
        f"- **Status:** `{diff_doc['status']}`",
        f"- **Target:** `{diff_doc['target']}`",
        f"- **Gate threshold:** `{diff_doc['min_severity']}` and above",
        f"- **Counts:** {c['new_blocking']} new blocking / {c['new_total']} new total / {c['resolved']} resolved / {c['unchanged']} unchanged",
        "",
    ]
    exps = diff_doc.get("new_finding_explanations") or []
    if not exps:
        lines.append("No new authentication issues were introduced relative to baseline.")
    else:
        lines.append("## New Findings")
        lines.append("")
        for e in exps:
            lines.append(f"### [{e['severity']}] {e['rule']} — {e['title']}")
            lines.append(f"- **OWASP:** {e['owasp']}")
            lines.append(f"- **Blocks merge gate:** {e['blocks_gate']}")
            lines.append(f"- **Explanation:** {e['explanation']}")
            if e.get("evidence_excerpt"):
                lines.append(f"- **Evidence:** `{e['evidence_excerpt']}`")
            lines.append(f"- **Remediation:** {e['remediation']}")
            lines.append("")
    return "\n".join(lines) + "\n"
