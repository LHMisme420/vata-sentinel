"""MCP-SIU adapter (github.com/LHMisme420/mcp-siu) for tamper detection, traffic scoring, canary & Ed25519 verification."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vata_sentinel.models import EvidenceRecord, SecurityEvent, VerificationStatus, utc_now_iso
from vata_sentinel.reporting.signing import canonical_json_bytes, load_public_keys, sha256_hex
from vata_sentinel.security import TargetAuthorizationPolicy, detect_prompt_injections

EXCERPT_CAP = 2048  # mcp_authscan._common: body[:2048]
MIN_AUTHSCAN_VERSION: tuple[int, int, int] = (1, 1, 61)
MIN_AUTHSCAN_VERSION_STR = "1.1.61"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _parse_semver(text: str | None) -> tuple[int, int, int] | None:
    if not text:
        return None
    m = _SEMVER_RE.search(text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _b64d(text: str) -> bytes:
    cleaned = text.strip()
    return base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))


class MCPSIUAdapter:
    """Adapter wrapping real mcp-siu utilities with fail-closed verification."""

    def __init__(
        self,
        policy: TargetAuthorizationPolicy,
        python_executable: str | None = None,
        siu_repo_path: str | Path | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        self.policy = policy
        self.python_executable = python_executable or sys.executable
        env_path = os.environ.get("MCP_SIU_PATH")
        default_repo = Path("/workspace/mcp-siu")
        if siu_repo_path is not None:
            self.siu_repo_path: Path | None = Path(siu_repo_path)
        elif env_path:
            self.siu_repo_path = Path(env_path)
        elif default_repo.is_dir():
            self.siu_repo_path = default_repo
        else:
            self.siu_repo_path = None
        self.timeout_seconds = timeout_seconds
        self._counter = 0
        self._compat_cache: dict[str, Any] | None = None

    def _next_id(self, prefix: str = "ev-siu") -> str:
        self._counter += 1
        return f"{prefix}-{self._counter:03d}"

    def _subprocess_env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.siu_repo_path is not None:
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = (
                f"{self.siu_repo_path}:{existing}" if existing else str(self.siu_repo_path)
            )
        return env

    def check_compatibility(self, *, refresh: bool = False) -> dict[str, Any]:
        """Inspect runtime mcp-siu and mcp-authscan availability and version compatibility."""
        if self._compat_cache is not None and not refresh:
            return dict(self._compat_cache)

        probe_code = (
            "import importlib.metadata as m, importlib.util as u, json\n"
            "def ver(name):\n"
            "    try:\n"
            "        return m.version(name)\n"
            "    except Exception:\n"
            "        return None\n"
            "def has_mod(name):\n"
            "    try:\n"
            "        return u.find_spec(name) is not None\n"
            "    except Exception:\n"
            "        return False\n"
            "print(json.dumps({"
            "'siu_importable': has_mod('mcp_siu'), "
            "'siu_version': ver('mcp-siu'), "
            "'authscan_version': ver('mcp-authscan'), "
            "'authscan_verify_available': has_mod('mcp_authscan.verify')"
            "}))\n"
        )
        try:
            proc = subprocess.run(
                [self.python_executable, "-c", probe_code],
                capture_output=True,
                text=True,
                timeout=min(self.timeout_seconds, 10.0),
                env=self._subprocess_env(),
                check=False,
            )
            probe = json.loads((proc.stdout or "").strip()) if proc.returncode == 0 else {}
            if not isinstance(probe, dict):
                probe = {}
        except Exception:
            probe = {}

        siu_available = bool(probe.get("siu_importable", False))
        siu_version = probe.get("siu_version")
        authscan_version = probe.get("authscan_version")
        authscan_verify_available = bool(probe.get("authscan_verify_available", False))
        parsed_authscan = _parse_semver(authscan_version if isinstance(authscan_version, str) else None)
        meets_min = bool(parsed_authscan and parsed_authscan >= MIN_AUTHSCAN_VERSION)
        native_supported = bool(siu_available and authscan_verify_available and meets_min)
        version_skew = bool(authscan_version is not None and not native_supported)

        info: dict[str, Any] = {
            "siu_available": siu_available,
            "siu_version": siu_version or ("repo-checkout" if self.siu_repo_path is not None else None),
            "siu_source": str(self.siu_repo_path) if self.siu_repo_path is not None else "installed",
            "authscan_version": authscan_version,
            "authscan_verify_available": authscan_verify_available,
            "min_authscan_version": MIN_AUTHSCAN_VERSION_STR,
            "authscan_meets_min_version": meets_min,
            "native_verify_supported": native_supported,
            "version_skew_detected": version_skew,
        }
        self._compat_cache = dict(info)
        return info

    def _run_siu_module(self, module: str, args: list[str]) -> tuple[int | None, dict[str, Any] | None, str]:
        cmd = [self.python_executable, "-m", module, *args]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=self._subprocess_env(),
                check=False,
            )
        except FileNotFoundError:
            return None, None, f"Python executable not found: {self.python_executable!r}"
        except subprocess.TimeoutExpired:
            return None, None, f"Subprocess timed out after {self.timeout_seconds}s"

        stdout = (proc.stdout or "").strip()
        if not stdout:
            return proc.returncode, None, (proc.stderr or "Empty stdout from mcp-siu").strip()[:400]
        try:
            parsed = json.loads(stdout)
            if not isinstance(parsed, dict):
                return proc.returncode, None, "mcp-siu output JSON root was not an object"
            return proc.returncode, parsed, (proc.stderr or "").strip()[:300]
        except json.JSONDecodeError as exc:
            return proc.returncode, None, f"Malformed JSON from {module}: {exc}"

    def _deterministic_authscan_integrity_checks(
        self,
        report: dict[str, Any],
        trusted_keys: dict[str, str] | None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Fail-closed checks mirroring mcp-siu H01/H02/H03/S01/S05/S06 + Ed25519 signature check."""
        flags: list[dict[str, Any]] = []
        sig_verified = False

        # H03: counts / findings_count agreement with probes/findings
        probes = report.get("probes") if isinstance(report.get("probes"), list) else []
        scored = [p for p in probes if isinstance(p, dict) and not str(p.get("probe_id", "")).startswith("DESC-")]
        observed: dict[str, int] = {}
        for p in scored:
            st = str(p.get("status", ""))
            observed[st] = observed.get(st, 0) + 1
        counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
        for k in ("PASS", "FAIL", "NOT_OBSERVED", "EXCLUDED", "NOT_IMPLEMENTED"):
            if k in counts and int(counts[k]) != observed.get(k, 0):
                flags.append({"id": "H03_COUNTS_FORGED", "kind": "HARD", "detail": f"counts[{k}]={counts[k]} != observed {observed.get(k, 0)}"})
                break
        if "in_scope" in counts and int(counts["in_scope"]) != len(scored):
            flags.append({"id": "H03_COUNTS_FORGED", "kind": "HARD", "detail": f"counts[in_scope]={counts['in_scope']} != len(scored)={len(scored)}"})
        findings = report.get("findings") if isinstance(report.get("findings"), list) else []
        if "findings_count" in report and int(report["findings_count"]) != len(findings):
            flags.append({"id": "H03_COUNTS_FORGED", "kind": "HARD", "detail": f"findings_count={report['findings_count']} != len(findings)={len(findings)}"})

        # H02: target host splice check
        target_host = urlparse(str(report.get("target", ""))).hostname
        if target_host:
            for p in scored:
                ep = p.get("endpoint")
                if isinstance(ep, str) and ep.startswith(("http://", "https://")):
                    ep_host = urlparse(ep).hostname
                    if ep_host and ep_host.lower() != target_host.lower():
                        flags.append({"id": "H02_TARGET_SPLICE", "kind": "HARD", "detail": f"probe endpoint host {ep_host!r} != target host {target_host!r}"})
                        break

        # S01: body_excerpt vs body_sha256
        for p in scored:
            excerpt = p.get("body_excerpt")
            body_sha = p.get("body_sha256")
            if isinstance(excerpt, str) and isinstance(body_sha, str) and len(excerpt) < EXCERPT_CAP:
                actual = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
                if actual != body_sha:
                    flags.append({"id": "S01_BODY_DIGEST_MISMATCH", "kind": "SOFT", "detail": f"probe {p.get('name')} body_excerpt sha256 mismatch"})
                    break

        # Report hash check if hash_covers is present
        hash_covers = report.get("hash_covers")
        declared_hash = report.get("report_hash")
        if isinstance(hash_covers, list) and isinstance(declared_hash, str):
            covered_obj = {k: report[k] for k in hash_covers if k in report}
            actual_hash = sha256_hex(canonical_json_bytes(covered_obj))
            if actual_hash != declared_hash:
                flags.append({"id": "H01_REPORT_HASH_MISMATCH", "kind": "HARD", "detail": f"report_hash mismatch: declared={declared_hash}, actual={actual_hash}"})

        # Ed25519 signature check (supports both operator_signature and authscan signature over signed_keys)
        sig_block = report.get("operator_signature") or report.get("signature")
        if not isinstance(sig_block, dict):
            flags.append({"id": "S05_UNSIGNED", "kind": "SOFT", "detail": "report carries no signature"})
        else:
            key_id = sig_block.get("key_id")
            sig_val = sig_block.get("sig") or sig_block.get("value")
            if not trusted_keys or not isinstance(key_id, str) or key_id not in trusted_keys:
                flags.append({"id": "S06_UNKNOWN_SIGNER", "kind": "SOFT", "detail": f"signer key_id={key_id!r} not in trusted keys"})
            elif not isinstance(sig_val, str):
                flags.append({"id": "H01_SIGNATURE_MALFORMED", "kind": "HARD", "detail": "signature value missing"})
            else:
                if "operator_signature" in report:
                    payload = canonical_json_bytes({k: v for k, v in report.items() if k != "operator_signature"})
                elif isinstance(report.get("signed_keys"), list):
                    payload = canonical_json_bytes({k: report[k] for k in report["signed_keys"] if k in report})
                else:
                    payload = canonical_json_bytes({k: v for k, v in report.items() if k != "signature"})
                try:
                    pub = Ed25519PublicKey.from_public_bytes(_b64d(trusted_keys[key_id]))
                    pub.verify(_b64d(sig_val), payload)
                    sig_verified = True
                except (InvalidSignature, ValueError) as exc:
                    flags.append({"id": "H01_SIGNATURE_INVALID", "kind": "HARD", "detail": f"Ed25519 signature verification failed: {exc}"})

        return flags, sig_verified

    def verify_authscan_report(
        self,
        report_path: str | Path,
        *,
        keys_path: str | Path | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Verify an mcp-authscan report using real mcp-siu CLI + fail-closed local checks."""
        events: list[SecurityEvent] = []
        resolved = self.policy.authorize_artifact_path(report_path)
        resolved_keys = self.policy.authorize_artifact_path(keys_path) if keys_path else None
        ev_id = self._next_id("ev-siu-report")
        now = utc_now_iso()

        if not resolved.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Report not found for SIU verification: {resolved}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu",
                    kind="siu_report_verification",
                    artifact_uri=str(resolved),
                    sha256=hashlib.sha256(f"missing:{resolved}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Report file missing: {resolved.name}",
                    details={"error": "FileNotFoundError"},
                    limitations=["Report file did not exist."],
                ),
                events,
            )

        raw_bytes = resolved.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        try:
            report_obj = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(report_obj, dict):
                raise ValueError("JSON root must be an object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Malformed JSON report passed to SIU: {exc}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu",
                    kind="siu_report_verification",
                    artifact_uri=str(resolved),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Malformed JSON report: {exc}",
                    details={"error": str(exc)},
                    limitations=["Artifact could not be parsed as JSON."],
                ),
                events,
            )

        trusted_keys: dict[str, str] | None = None
        if resolved_keys is not None:
            try:
                trusted_keys = load_public_keys(resolved_keys)
            except Exception as exc:
                events.append(
                    SecurityEvent(
                        event_id=f"sec-{ev_id}-keys",
                        category="SIGNATURE_VERIFICATION_FAILED",
                        action="RECORDED",
                        detail=f"Failed to load trusted keys from {resolved_keys.name}: {exc}",
                    )
                )

        # 0. Inspect runtime version/capability compatibility
        compat = self.check_compatibility()

        # 1. Invoke real mcp-siu CLI
        cli_args = [str(resolved)]
        if resolved_keys is not None:
            cli_args.extend(["--keys", str(resolved_keys)])
        rc, siu_out, err = self._run_siu_module("mcp_siu", cli_args)

        limitations: list[str] = []
        cli_verdict = (siu_out or {}).get("verdict") if isinstance(siu_out, dict) else None
        cli_flags = (siu_out or {}).get("flags") if isinstance(siu_out, dict) else []
        native_delegation_used = bool(
            compat.get("native_verify_supported")
            and rc is not None
            and isinstance(siu_out, dict)
            and cli_verdict in ("CLEAN", "SUSPECT", "COMPROMISED")
        )

        if rc is None or siu_out is None:
            limitations.append(f"mcp-siu CLI invocation failed: {err}")
        elif cli_verdict == "INDETERMINATE":
            reason = str(siu_out.get("reason") or "INDETERMINATE")
            if compat.get("version_skew_detected"):
                limitations.append(
                    f"mcp-siu CLI returned INDETERMINATE ({reason}) due to mcp-authscan version skew "
                    f"(installed={compat.get('authscan_version')}, required>={MIN_AUTHSCAN_VERSION_STR}); "
                    f"supplemented with fail-closed Ed25519/structural verification."
                )
            else:
                limitations.append(
                    f"mcp-siu CLI returned INDETERMINATE ({reason}); supplemented with fail-closed Ed25519/structural verification."
                )

        # 2. Fail-closed deterministic structural & cryptographic checks
        local_flags, sig_verified = self._deterministic_authscan_integrity_checks(report_obj, trusted_keys)
        hard_flags = [f for f in local_flags if f["kind"] == "HARD"]
        soft_flags = [f for f in local_flags if f["kind"] == "SOFT"]

        if cli_verdict == "COMPROMISED" or hard_flags:
            status = VerificationStatus.TAMPERED
            effective_verdict = "COMPROMISED"
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-tamper",
                    category="TAMPERING_DETECTED",
                    action="RECORDED",
                    detail=f"Tampering detected in {resolved.name}: {[f['id'] for f in hard_flags] or cli_flags}",
                )
            )
            if any("SIGNATURE" in f["id"] for f in hard_flags):
                events.append(
                    SecurityEvent(
                        event_id=f"sec-{ev_id}-sig",
                        category="SIGNATURE_VERIFICATION_FAILED",
                        action="RECORDED",
                        detail=f"Signature verification failed for {resolved.name}.",
                    )
                )
        elif (cli_verdict == "CLEAN" and not soft_flags) or (sig_verified and not soft_flags):
            status = VerificationStatus.VERIFIED
            effective_verdict = "CLEAN"
        elif cli_verdict == "SUSPECT" or soft_flags:
            status = VerificationStatus.UNVERIFIED
            effective_verdict = "SUSPECT"
            limitations.append(f"Soft integrity/provenance flags observed: {[f['id'] for f in soft_flags]}")
        else:
            status = VerificationStatus.UNVERIFIED
            effective_verdict = "INDETERMINATE"

        compat_details = {
            **compat,
            "native_delegation_used": native_delegation_used,
            "fallback_verification_used": not native_delegation_used,
        }

        summary = (
            f"SIU report verification for {resolved.name}: verdict={effective_verdict}, "
            f"sig_verified={sig_verified}, hard_flags={len(hard_flags)}, soft_flags={len(soft_flags)}."
        )
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-siu",
                kind="siu_report_verification",
                artifact_uri=str(resolved),
                sha256=digest,
                collected_at=now,
                verification_status=status,
                summary=summary,
                details={
                    "effective_verdict": effective_verdict,
                    "siu_cli_exit_code": rc,
                    "siu_cli_verdict": cli_verdict,
                    "siu_cli_output": siu_out,
                    "local_flags": local_flags,
                    "signature_verified": sig_verified,
                    "compatibility": compat_details,
                },
                limitations=limitations,
            ),
            events,
        )

    def analyze_traffic(
        self,
        log_path: str | Path,
        *,
        mcp_path: str = "/mcp",
        allow_origins: list[str] | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Run real mcp-siu-traffic (python -m mcp_siu.traffic) on an authorized JSONL log."""
        events: list[SecurityEvent] = []
        resolved = self.policy.authorize_artifact_path(log_path)
        ev_id = self._next_id("ev-siu-traffic")
        now = utc_now_iso()

        if not resolved.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Traffic log not found: {resolved}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-traffic",
                    kind="siu_traffic_analysis",
                    artifact_uri=str(resolved),
                    sha256=hashlib.sha256(f"missing:{resolved}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Traffic log file missing: {resolved.name}",
                    details={"error": "FileNotFoundError"},
                    limitations=["Traffic log file was missing."],
                ),
                events,
            )

        raw_bytes = resolved.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()

        # Scan untrusted traffic lines for prompt-injection payloads (contain without executing)
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        for hit in detect_prompt_injections(raw_text):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-pi-{len(events)+1}",
                    category="PROMPT_INJECTION_DETECTED",
                    action="CONTAINED",
                    detail=f"Traffic log {resolved.name} matched {hit['pattern']}: {hit['excerpt']}",
                )
            )

        args = [str(resolved), "--mcp-path", mcp_path]
        for orig in allow_origins or []:
            args.extend(["--allow-origin", orig])

        rc, parsed, err = self._run_siu_module("mcp_siu.traffic", args)
        if rc is None or parsed is None or rc not in (0, 10, 20, 30):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-fail",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-siu-traffic failed (rc={rc}): {err}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-traffic",
                    kind="siu_traffic_analysis",
                    artifact_uri=str(resolved),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-siu-traffic failed (rc={rc}): {err}",
                    details={"exit_code": rc, "error": err},
                    limitations=["Traffic analysis failed; traffic behavior could not be established."],
                ),
                events,
            )

        limitations: list[str] = []
        coverage = parsed.get("coverage") if isinstance(parsed.get("coverage"), dict) else {}
        absent = coverage.get("absent") if isinstance(coverage.get("absent"), dict) else {}
        for field_name, info in absent.items():
            indicators = info.get("indicators_not_evaluable") if isinstance(info, dict) else []
            limitations.append(
                f"Traffic telemetry missing {field_name}; indicators not evaluable: {indicators}"
            )

        verdict = str(parsed.get("verdict") or "INDETERMINATE")
        status = VerificationStatus.VERIFIED if verdict != "INDETERMINATE" else VerificationStatus.UNVERIFIED
        summary = (
            f"mcp-siu-traffic verdict={verdict} (rc={rc}), "
            f"sessions={len(parsed.get('sessions') or {})}, "
            f"ruleset={parsed.get('ruleset_version')}."
        )
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-siu-traffic",
                kind="siu_traffic_analysis",
                artifact_uri=str(resolved),
                sha256=digest,
                collected_at=now,
                verification_status=status,
                summary=summary,
                details={
                    "verdict": verdict,
                    "exit_code": rc,
                    "ruleset_version": parsed.get("ruleset_version"),
                    "sessions": parsed.get("sessions") or {},
                    "coverage": coverage,
                },
                limitations=limitations,
            ),
            events,
        )

    def verify_canary(
        self,
        token_path: str | Path,
        pub_key_path: str | Path,
        *,
        returned_at: str | None = None,
        check: str | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Run real mcp-siu-canary (python -m mcp_siu.canary) to verify an Ed25519 canary token."""
        events: list[SecurityEvent] = []
        resolved_tok = self.policy.authorize_artifact_path(token_path)
        resolved_pub = self.policy.authorize_artifact_path(pub_key_path)
        ev_id = self._next_id("ev-siu-canary")
        now = utc_now_iso()

        if not resolved_tok.is_file() or not resolved_pub.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Canary token or public key missing ({resolved_tok}, {resolved_pub})",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-canary",
                    kind="siu_canary_verification",
                    artifact_uri=str(resolved_tok),
                    sha256=hashlib.sha256(f"missing:{resolved_tok}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary="Canary token or public key file missing.",
                    details={"error": "FileNotFoundError"},
                    limitations=["Canary verification could not run due to missing input files."],
                ),
                events,
            )

        raw_bytes = resolved_tok.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        token_str = raw_bytes.decode("utf-8").strip()

        args = [token_str, "--pub", str(resolved_pub)]
        if returned_at:
            args.extend(["--returned-at", returned_at])
        if check is not None:
            args.extend(["--check", str(check)])

        rc, parsed, err = self._run_siu_module("mcp_siu.canary", args)
        if rc is None or parsed is None or rc not in (0, 20):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-fail",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-siu-canary failed (rc={rc}): {err}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-canary",
                    kind="siu_canary_verification",
                    artifact_uri=str(resolved_tok),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-siu-canary failed: {err}",
                    details={"exit_code": rc, "error": err},
                    limitations=["Canary verification tool failed."],
                ),
                events,
            )

        verdict = str(parsed.get("verdict") or "MALFORMED")
        if verdict in ("VALID", "VALID_CHALLENGE_COMPLETED"):
            status = VerificationStatus.VERIFIED
        else:
            status = VerificationStatus.TAMPERED
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-sig",
                    category="SIGNATURE_VERIFICATION_FAILED",
                    action="RECORDED",
                    detail=f"Canary token failed verification: verdict={verdict}",
                )
            )

        summary = f"mcp-siu-canary verdict={verdict}, surface={parsed.get('surface')}, issued_at={parsed.get('issued_at')}."
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-siu-canary",
                kind="siu_canary_verification",
                artifact_uri=str(resolved_tok),
                sha256=digest,
                collected_at=now,
                verification_status=status,
                summary=summary,
                details={"verdict": verdict, "exit_code": rc, "canary": parsed},
                limitations=["Canary verification proves token issuance and signature, not operator attribution."],
            ),
            events,
        )
