"""Authorized, read-only adapter for MCP AuthScan (github.com/LHMisme420/mcp-authscan)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vata_sentinel.adapters.verifier_env import (
    GATE_SOURCE,
    VERIFIER_UNAVAILABLE_EXIT,
    isolated_python,
    neutral_cwd,
    sanitized_subprocess_env,
    strip_provenance,
)
from vata_sentinel.models import EvidenceRecord, SecurityEvent, VerificationStatus, utc_now_iso
from vata_sentinel.security import (
    DISALLOWED_AUTHSCAN_FLAGS,
    ReadOnlyViolationError,
    TargetAuthorizationPolicy,
    detect_prompt_injections,
)

MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION: tuple[int, int, int] = (1, 1, 61)
MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION_STR = "1.1.61"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def parse_semver(text: str | None) -> tuple[int, int, int] | None:
    """Extract the first X.Y.Z semantic version tuple from text, or None."""
    if not text:
        return None
    m = _SEMVER_RE.search(text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


# Verified exit codes from mcp-authscan/EXIT_CODES.md (Contract 2026.11.02.3)
AUTHSCAN_EXIT_CODES: dict[int, str] = {
    0: "PASS_OR_BELOW_THRESHOLD",
    1: "FINDINGS_AT_OR_ABOVE_FAIL_ON",
    2: "ARGS_OR_SETUP_ERROR",
    3: "TARGET_VALIDATION_FAILED",
    4: "SCAN_ERROR",
    5: "INCOMPLETE_OR_NOT_OBSERVED",
    6: "EGRESS_REFUSAL",
}


class MCPAuthScanAdapter:
    """Read-only adapter aligned with the real mcp-authscan CLI and JSON report schema."""

    def __init__(
        self,
        policy: TargetAuthorizationPolicy,
        binary: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.policy = policy
        # RC3: by default the mcp-authscan CLI runs as "<this interpreter> -I" through the verifier
        # gate, which requires the installed mcp-authscan distribution (>=1.1.61). It is never
        # resolved from PATH, the working directory, or PYTHONPATH. An explicit binary argument is an
        # operator-selected executable; it still receives a sanitized environment.
        self.binary = binary
        self.python_executable = sys.executable
        self.timeout_seconds = timeout_seconds
        self._counter = 0

    def _next_id(self, prefix: str = "ev-authscan") -> str:
        self._counter += 1
        return f"{prefix}-{self._counter:03d}"

    def _file_sha256(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    @property
    def command_label(self) -> str:
        return self.binary or f"{self.python_executable} -I -m mcp_authscan (installed distribution)"

    def _cli_command(self, args: list[str]) -> list[str]:
        if self.binary:
            return [self.binary, *args]
        return [*isolated_python(self.python_executable), "-c", GATE_SOURCE, "module", "mcp_authscan", *args]

    def detect_cli_version(self) -> dict[str, Any]:
        """Inspect the configured mcp-authscan CLI version without mutating state."""
        try:
            proc = subprocess.run(
                self._cli_command(["--version"]),
                capture_output=True,
                text=True,
                timeout=min(self.timeout_seconds, 10.0),
                env=sanitized_subprocess_env(),
                cwd=neutral_cwd(),
                check=False,
            )
        except FileNotFoundError:
            return {
                "binary": self.command_label,
                "available": False,
                "version": None,
                "supports_siu_verify": False,
                "min_siu_version": MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION_STR,
                "raw_output": "",
                "error": f"Binary not found: {self.binary!r}",
            }
        except subprocess.TimeoutExpired:
            return {
                "binary": self.command_label,
                "available": False,
                "version": None,
                "supports_siu_verify": False,
                "min_siu_version": MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION_STR,
                "raw_output": "",
                "error": "Version check timed out",
            }

        if proc.returncode == VERIFIER_UNAVAILABLE_EXIT and not self.binary:
            return {
                "binary": self.command_label,
                "available": False,
                "version": None,
                "supports_siu_verify": False,
                "min_siu_version": MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION_STR,
                "raw_output": "",
                "error": strip_provenance(proc.stderr)[:200] or "installed mcp-authscan verifier unavailable",
            }
        combined = ((proc.stdout or "") + " " + strip_provenance(proc.stderr)).strip()
        parsed = parse_semver(combined)
        version_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}" if parsed else None
        supports_verify = bool(parsed and parsed >= MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION)
        return {
            "binary": self.command_label,
            "available": proc.returncode == 0,
            "version": version_str,
            "supports_siu_verify": supports_verify,
            "min_siu_version": MIN_SIU_COMPATIBLE_AUTHSCAN_VERSION_STR,
            "raw_output": combined[:200],
            "error": None if proc.returncode == 0 else f"Exit code {proc.returncode}",
        }

    def build_cli_command(
        self,
        target: str,
        *,
        contact: str | None = None,
        authorized_by: str | None = None,
        auth_basis: str | None = None,
        extra_flags: list[str] | None = None,
    ) -> list[str]:
        """Construct a verified read-only mcp-authscan CLI command."""
        if extra_flags:
            for flag in extra_flags:
                if flag in DISALLOWED_AUTHSCAN_FLAGS:
                    raise ReadOnlyViolationError(
                        f"Flag {flag!r} is disallowed under VATA Sentinel read-only policy."
                    )

        is_url = target.startswith(("http://", "https://"))
        if is_url:
            validated_target = self.policy.authorize_url_target(target)
        else:
            validated_target = str(self.policy.authorize_artifact_path(target))

        effective_contact = contact or self.policy.contact or "security@vata.local"
        cmd = [*([self.binary] if self.binary else [self.command_label]), "--json", "--contact", effective_contact]

        eff_auth_by = authorized_by or self.policy.authorized_by
        if eff_auth_by:
            cmd.extend(["--authorized-by", eff_auth_by])
        eff_basis = auth_basis or self.policy.auth_basis
        if eff_basis:
            cmd.extend(["--auth-basis", eff_basis])

        if is_url:
            host = urlparse(validated_target).hostname
            if host:
                cmd.extend(["--allow-host", host])
            if self.policy.allow_private_targets:
                cmd.append("--allow-private")

        if extra_flags:
            cmd.extend(extra_flags)

        cmd.append(validated_target)
        return cmd

    def run_scan(
        self,
        target: str,
        *,
        contact: str | None = None,
        authorized_by: str | None = None,
        auth_basis: str | None = None,
        extra_flags: list[str] | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Execute mcp-authscan CLI in read-only mode against an authorized target."""
        events: list[SecurityEvent] = []
        cmd = self.build_cli_command(
            target,
            contact=contact,
            authorized_by=authorized_by,
            auth_basis=auth_basis,
            extra_flags=extra_flags,
        )
        ev_id = self._next_id("ev-authscan-scan")
        now = utc_now_iso()

        try:
            proc = subprocess.run(
                self._cli_command(cmd[1:]),
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=sanitized_subprocess_env(),
                cwd=neutral_cwd(),
                check=False,
            )
        except FileNotFoundError:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-authscan binary not found: {self.command_label!r}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-authscan",
                    kind="authscan_live_scan",
                    artifact_uri=target,
                    sha256=hashlib.sha256(f"missing-binary:{target}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-authscan binary not found ({self.command_label!r}).",
                    details={"command": cmd, "error": "FileNotFoundError"},
                    limitations=["Live scan did not execute because mcp-authscan binary was unavailable."],
                ),
                events,
            )
        except subprocess.TimeoutExpired:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-authscan timed out after {self.timeout_seconds}s on {target!r}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-authscan",
                    kind="authscan_live_scan",
                    artifact_uri=target,
                    sha256=hashlib.sha256(f"timeout:{target}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-authscan timed out after {self.timeout_seconds}s.",
                    details={"command": cmd, "error": "TimeoutExpired"},
                    limitations=["Live scan timed out before completing."],
                ),
                events,
            )

        raw_stdout = proc.stdout or ""
        digest = hashlib.sha256(raw_stdout.encode("utf-8")).hexdigest()
        exit_meaning = AUTHSCAN_EXIT_CODES.get(proc.returncode, f"UNKNOWN_EXIT_{proc.returncode}")

        # Exit codes 2, 3, 4, 6 are precondition aborts or scan errors (no valid report)
        if proc.returncode not in (0, 1, 5):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-authscan exited {proc.returncode} ({exit_meaning}): {(proc.stderr or '')[:200]}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-authscan",
                    kind="authscan_live_scan",
                    artifact_uri=target,
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-authscan failed with exit code {proc.returncode} ({exit_meaning}).",
                    details={
                        "command": cmd,
                        "exit_code": proc.returncode,
                        "exit_meaning": exit_meaning,
                        "stderr_excerpt": (proc.stderr or "")[:400],
                    },
                    limitations=["Scan aborted or errored; no findings could be established."],
                ),
                events,
            )

        try:
            parsed = json.loads(raw_stdout)
            if not isinstance(parsed, dict):
                raise ValueError("JSON root must be an object")
        except (json.JSONDecodeError, ValueError) as exc:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-authscan returned malformed JSON: {exc}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-authscan",
                    kind="authscan_live_scan",
                    artifact_uri=target,
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-authscan produced malformed JSON: {exc}",
                    details={"command": cmd, "exit_code": proc.returncode, "error": str(exc)},
                    limitations=["Output could not be parsed as valid mcp-authscan JSON."],
                ),
                events,
            )

        return self._record_from_parsed_report(
            ev_id=ev_id,
            kind="authscan_live_scan",
            artifact_uri=target,
            sha256=digest,
            parsed=parsed,
            command=cmd,
            exit_code=proc.returncode,
            events=events,
        )

    def ingest_report(
        self,
        report_path: str | Path,
        *,
        keys_path: str | Path | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Read and validate an existing mcp-authscan JSON report artifact (read-only)."""
        events: list[SecurityEvent] = []
        resolved = self.policy.authorize_artifact_path(report_path)
        if keys_path is not None:
            self.policy.authorize_artifact_path(keys_path)

        ev_id = self._next_id("ev-authscan-report")
        now = utc_now_iso()

        if not resolved.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"AuthScan report file does not exist: {resolved}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-authscan",
                    kind="authscan_report",
                    artifact_uri=str(resolved),
                    sha256=hashlib.sha256(f"missing:{resolved}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"AuthScan report file not found: {resolved.name}",
                    details={"error": "FileNotFoundError"},
                    limitations=["Report artifact was missing."],
                ),
                events,
            )

        raw_bytes = resolved.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON root must be an object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Malformed AuthScan JSON report {resolved.name}: {exc}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-authscan",
                    kind="authscan_report",
                    artifact_uri=str(resolved),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Malformed AuthScan JSON report: {exc}",
                    details={"error": str(exc)},
                    limitations=["Report artifact was not valid JSON."],
                ),
                events,
            )

        return self._record_from_parsed_report(
            ev_id=ev_id,
            kind="authscan_report",
            artifact_uri=str(resolved),
            sha256=digest,
            parsed=parsed,
            command=None,
            exit_code=parsed.get("exit_code"),
            events=events,
        )

    def _record_from_parsed_report(
        self,
        *,
        ev_id: str,
        kind: str,
        artifact_uri: str,
        sha256: str,
        parsed: dict[str, Any],
        command: list[str] | None,
        exit_code: Any,
        events: list[SecurityEvent],
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        limitations: list[str] = []
        # Scan untrusted text fields for prompt injections
        for probe in parsed.get("probes") or []:
            if not isinstance(probe, dict):
                continue
            for field_name in ("body_excerpt", "detail", "limitation"):
                val = probe.get(field_name)
                if isinstance(val, str):
                    hits = detect_prompt_injections(val)
                    for h in hits:
                        events.append(
                            SecurityEvent(
                                event_id=f"sec-{ev_id}-pi-{len(events)+1}",
                                category="PROMPT_INJECTION_DETECTED",
                                action="CONTAINED",
                                detail=f"AuthScan {artifact_uri} probe {probe.get('name')} {field_name} matched {h['pattern']}: {h['excerpt']}",
                            )
                        )

        probes = parsed.get("probes") if isinstance(parsed.get("probes"), list) else []
        findings = parsed.get("findings") if isinstance(parsed.get("findings"), list) else []
        counts = parsed.get("counts") if isinstance(parsed.get("counts"), dict) else {}
        not_tested = parsed.get("not_tested") if isinstance(parsed.get("not_tested"), list) else []
        coverage = parsed.get("coverage")

        if not_tested:
            limitations.append(f"AuthScan did not test surfaces: {', '.join(str(x) for x in not_tested)}")
        if isinstance(coverage, (int, float)) and coverage < 1.0:
            limitations.append(f"AuthScan probe coverage was partial ({coverage:.2%}).")
        if not (parsed.get("signature") or parsed.get("operator_signature")):
            limitations.append("AuthScan report carries no cryptographic signature.")

        # Validate internal counts consistency (mirrors mcp-siu H03_COUNTS_FORGED)
        scored_probes = [
            p for p in probes if isinstance(p, dict) and not str(p.get("probe_id", "")).startswith("DESC-")
        ]
        observed_counts: dict[str, int] = {}
        for p in scored_probes:
            st = str(p.get("status", ""))
            observed_counts[st] = observed_counts.get(st, 0) + 1

        counts_consistent = True
        if counts:
            for k in ("PASS", "FAIL", "NOT_OBSERVED", "EXCLUDED", "NOT_IMPLEMENTED"):
                if k in counts and int(counts[k]) != observed_counts.get(k, 0):
                    counts_consistent = False
        if "findings_count" in parsed and int(parsed["findings_count"]) != len(findings):
            counts_consistent = False

        if not counts_consistent:
            status = VerificationStatus.TAMPERED
            limitations.append("Report counts or findings_count disagree with underlying probe/finding records.")
        elif parsed.get("report_hash") or parsed.get("hash"):
            # Authentic structure observed; cryptographic authenticity requires MCP-SIU verification
            status = VerificationStatus.UNVERIFIED
            limitations.append("AuthScan artifact parsed structurally; cryptographic authenticity requires MCP-SIU verification.")
        else:
            status = VerificationStatus.UNVERIFIED
            limitations.append("AuthScan report lacks report_hash; integrity cannot be confirmed by AuthScan adapter alone.")

        failed_probes = [
            {
                "probe_id": p.get("probe_id"),
                "name": p.get("name"),
                "severity": p.get("severity"),
                "detail": p.get("detail"),
                "endpoint": p.get("endpoint"),
            }
            for p in scored_probes
            if p.get("status") == "FAIL"
        ]

        # Per-probe outcomes so qualification can require DIRECT evidence that a specific
        # probe passed or failed (never inferred from aggregate PASS/FAIL counts).
        probe_results = [
            {
                "probe_id": p.get("probe_id"),
                "name": p.get("name"),
                "status": str(p.get("status", "")),
            }
            for p in probes
            if isinstance(p, dict)
        ]

        details: dict[str, Any] = {
            "target": parsed.get("target"),
            "schema_version": parsed.get("schema_version"),
            "probe_set_version": parsed.get("probe_set_version"),
            "exit_code": exit_code,
            "counts": counts,
            "observed_counts": observed_counts,
            "counts_consistent": counts_consistent,
            "coverage": coverage,
            "findings_count": len(findings),
            "findings": findings,
            "failed_probes": failed_probes,
            "probe_results": probe_results,
            "not_tested": not_tested,
            "has_signature": bool(parsed.get("signature") or parsed.get("operator_signature")),
            "report_hash": parsed.get("report_hash") or parsed.get("hash"),
        }
        if command is not None:
            details["command"] = command

        summary = (
            f"AuthScan report for {parsed.get('target')}: "
            f"{len(failed_probes)} failed probe(s), {len(findings)} finding(s), "
            f"coverage={coverage}, counts_consistent={counts_consistent}."
        )
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-authscan",
                kind=kind,
                artifact_uri=artifact_uri,
                sha256=sha256,
                collected_at=utc_now_iso(),
                verification_status=status,
                summary=summary,
                details=details,
                limitations=limitations,
            ),
            events,
        )
