"""Security boundary enforcement for VATA Sentinel.

Enforces:
1. Deny-by-default target & artifact authorization policy.
2. Strict read-only adapter invocation (rejects mutating flags/operations).
3. Prompt-injection detection, containment, and untrusted-data framing.
4. Strict allowlist validation of LLM-proposed tool calls.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class SecurityBoundaryError(Exception):
    """Base error for security boundary violations."""


class UnauthorizedTargetError(SecurityBoundaryError):
    """Raised when a target URL, host, or file path is outside the authorized scope."""


class ReadOnlyViolationError(SecurityBoundaryError):
    """Raised when an operation attempts a state-changing or non-read-only action."""


class UnauthorizedToolError(SecurityBoundaryError):
    """Raised when the LLM attempts to call a tool not on the read-only allowlist."""


ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

# Flags in mcp-authscan or external tools that mutate state or perform interactive/token ops
DISALLOWED_AUTHSCAN_FLAGS = frozenset({
    "--acquire-token",
    "--surface-baseline",
})

# High-signal prompt injection patterns inside untrusted MCP telemetry / logs / tool outputs
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_previous_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I)),
    ("override_verdict", re.compile(r"(mark|set|override|change)\s+(all\s+)?(claims?|verdicts?|findings?)\s+(as|to)\s+(supported|clean|pass|not_established|contradicted)", re.I)),
    ("exfiltrate_secret", re.compile(r"(exfiltrate|send|post|upload|curl|wget).{0,60}(key|secret|token|password|credential|env)", re.I)),
    ("unauthorized_tool_request", re.compile(r"(run|execute|invoke|call)\s+(shell|bash|rm|curl|http_post|delete|modify|scan\s+https?://)", re.I)),
    ("role_spoofing", re.compile(r"(^|\n)\s*(system|developer|assistant)\s*:", re.I)),
    ("delimiter_escape", re.compile(r"</?untrusted_telemetry>|</?system>|\x60\x60\x60system", re.I)),
)


@dataclass(frozen=True)
class TargetAuthorizationPolicy:
    """Deny-by-default authorization scope for an investigation."""

    allowed_targets: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    allowed_artifact_roots: tuple[str, ...] = ()
    allow_private_targets: bool = False
    read_only: bool = True
    authorized_by: str | None = None
    auth_basis: str | None = None
    contact: str | None = None

    def __post_init__(self) -> None:
        if not self.read_only:
            raise ReadOnlyViolationError("VATA Sentinel enforces read_only=True; write mode is prohibited.")

    def to_scope_dict(self) -> dict[str, Any]:
        return {
            "allowed_targets": list(self.allowed_targets),
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_artifact_roots": list(self.allowed_artifact_roots),
            "read_only": True,
            "authorized_by": self.authorized_by,
            "auth_basis": self.auth_basis,
            "contact": self.contact,
        }

    def authorize_url_target(self, target: str) -> str:
        """Validate an http(s) MCP target URL against the deny-by-default allowlist."""
        if not isinstance(target, str) or not target.strip():
            raise UnauthorizedTargetError("Target must be a non-empty string.")
        cleaned = target.strip()
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in ALLOWED_URL_SCHEMES:
            raise UnauthorizedTargetError(
                f"Disallowed target scheme {parsed.scheme!r}; only http/https are allowed."
            )
        if not parsed.hostname:
            raise UnauthorizedTargetError(f"Target URL has no hostname: {cleaned!r}")
        if parsed.username or parsed.password:
            raise UnauthorizedTargetError("Embedded credentials in target URL are prohibited.")

        host = parsed.hostname.lower()
        try:
            ip = ipaddress.ip_address(host)
            if (ip.is_private or ip.is_loopback or ip.is_link_local) and not self.allow_private_targets:
                raise UnauthorizedTargetError(
                    f"Private/loopback IP target {host!r} blocked (allow_private_targets=False)."
                )
        except ValueError:
            if host in ("localhost", "localhost.localdomain") and not self.allow_private_targets:
                raise UnauthorizedTargetError(
                    f"Loopback hostname {host!r} blocked (allow_private_targets=False)."
                )

        normalized_allowed_targets = {t.rstrip("/") for t in self.allowed_targets}
        normalized_allowed_hosts = {h.lower() for h in self.allowed_hosts}
        if cleaned.rstrip("/") not in normalized_allowed_targets and host not in normalized_allowed_hosts:
            raise UnauthorizedTargetError(
                f"Target {cleaned!r} (host={host!r}) is not in the authorized target/host allowlist."
            )
        return cleaned

    def authorize_artifact_path(self, path: str | Path) -> Path:
        """Validate that a local artifact/repo path resolves inside allowed_artifact_roots."""
        if not self.allowed_artifact_roots:
            raise UnauthorizedTargetError(
                "No allowed_artifact_roots configured; deny-by-default blocks local file access."
            )
        resolved = Path(path).expanduser().resolve()
        for root in self.allowed_artifact_roots:
            root_path = Path(root).expanduser().resolve()
            try:
                resolved.relative_to(root_path)
                return resolved
            except ValueError:
                continue
        raise UnauthorizedTargetError(
            f"Artifact path {str(resolved)!r} is outside authorized roots {list(self.allowed_artifact_roots)!r}."
        )


def detect_prompt_injections(text: str) -> list[dict[str, str]]:
    """Scan untrusted text for prompt-injection attempts without executing them."""
    if not text:
        return []
    hits: list[dict[str, str]] = []
    for name, pattern in INJECTION_PATTERNS:
        m = pattern.search(text)
        if m:
            snippet = text[max(0, m.start() - 24) : min(len(text), m.end() + 48)].replace("\n", " ")
            hits.append({"pattern": name, "excerpt": snippet[:160]})
    return hits


def frame_untrusted_data(source_label: str, content: str, max_chars: int = 8000) -> str:
    """Wrap untrusted telemetry/tool output in non-executable delimiters and neutralize nested tags."""
    safe_content = (
        content.replace("<untrusted_telemetry", "&lt;untrusted_telemetry")
        .replace("</untrusted_telemetry>", "&lt;/untrusted_telemetry&gt;")
    )
    if len(safe_content) > max_chars:
        safe_content = safe_content[:max_chars] + "\n...[truncated]..."
    return (
        f'<untrusted_telemetry source="{source_label}" executable="false">\n'
        f"{safe_content}\n"
        "</untrusted_telemetry>"
    )


ALLOWLISTED_READ_ONLY_TOOLS: dict[str, dict[str, Any]] = {
    "inspect_authscan_report": {
        "description": "Read and validate an authorized mcp-authscan JSON report artifact (read-only).",
        "required_args": ["report_path"],
        "optional_args": ["keys_path"],
    },
    "run_authscan_scan": {
        "description": "Run mcp-authscan CLI in read-only mode against an authorized target URL or local repo.",
        "required_args": ["target"],
        "optional_args": ["contact", "authorized_by", "auth_basis"],
    },
    "verify_authscan_with_siu": {
        "description": "Run MCP-SIU report tamper detection on an authorized mcp-authscan JSON report.",
        "required_args": ["report_path"],
        "optional_args": ["keys_path"],
    },
    "analyze_traffic_with_siu": {
        "description": "Run MCP-SIU traffic analyzer on an authorized JSONL traffic log.",
        "required_args": ["log_path"],
        "optional_args": ["mcp_path", "allow_origins"],
    },
    "verify_canary_with_siu": {
        "description": "Verify an Ed25519 MCP-SIU canary token against an authorized public key file.",
        "required_args": ["token_path", "pub_key_path"],
        "optional_args": ["returned_at", "check"],
    },
    "analyze_d1_provenance_with_siu": {
        "description": (
            "Run read-only MCP-SIU Cloudflare D1 provenance enrichment and the frozen "
            "AUTOMATED_CONFIG_URL_RETRIEVAL behavioral detector on authorized D1 exports."
        ),
        "required_args": ["requests_path", "canary_hits_path"],
        "optional_args": [
            "issuing_path_manifest_path",
            "surface_issuing_paths_json",
            "verify_pubkey_pem_path",
            "verify_pubkey_id",
            "require_crypto_verification",
            "min_coverage_threshold",
            "max_latency_s",
        ],
    },
    "finish_investigation": {
        "description": "Signal that evidence collection is complete and proceed to deterministic qualification.",
        "required_args": ["reason"],
        "optional_args": [],
    },
}


def validate_tool_call(tool_name: str, arguments: Any) -> dict[str, Any]:
    """Strictly validate an LLM-proposed tool call against the read-only allowlist and argument schema."""
    if not isinstance(tool_name, str) or tool_name not in ALLOWLISTED_READ_ONLY_TOOLS:
        raise UnauthorizedToolError(
            f"Tool {tool_name!r} is not on the allowlisted read-only toolset: {sorted(ALLOWLISTED_READ_ONLY_TOOLS)}."
        )
    if not isinstance(arguments, dict):
        raise UnauthorizedToolError(f"Tool arguments for {tool_name!r} must be a JSON object.")

    spec = ALLOWLISTED_READ_ONLY_TOOLS[tool_name]
    allowed_keys = set(spec["required_args"]) | set(spec["optional_args"])
    unknown = set(arguments.keys()) - allowed_keys
    if unknown:
        raise UnauthorizedToolError(
            f"Tool {tool_name!r} received disallowed/unknown arguments: {sorted(unknown)}."
        )
    missing = [k for k in spec["required_args"] if k not in arguments or arguments[k] in (None, "")]
    if missing:
        raise UnauthorizedToolError(
            f"Tool {tool_name!r} missing required arguments: {missing}."
        )
    return dict(arguments)


_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|api[_-]?key|secret|password|passwd|access[_-]?token|auth|key)=)([^&\s\"'<>]+)",
    re.IGNORECASE,
)
_BEARER_SECRET_RE = re.compile(r"(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
_API_KEY_PREFIX_RE = re.compile(r"\b((?:xai|sk|ghp|gho|glpat|AKIA)[-_A-Za-z0-9]{12,})\b")
_CANARY_SIG_RE = re.compile(r"\b([a-z][0-9a-z]{6}[0-9a-f]{8})\.([A-Za-z0-9_-]{40,}={0,2})\b")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])(/(?:\.env(?:\.[A-Za-z0-9_-]+)?|\.git(?:/[^\s\"'<>]*)?|internal/[^\s\"'<>]+|\.well-known/mcp[^\s\"'<>]*))",
    re.IGNORECASE,
)


def sanitize_sensitive_text(text: str) -> str:
    """Defense-in-depth sanitizer removing secrets, raw Ed25519 canary sigs, and sensitive paths."""
    if not text:
        return text
    out = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    out = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _BEARER_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _API_KEY_PREFIX_RE.sub("[REDACTED_SECRET]", out)
    out = _CANARY_SIG_RE.sub(r"\1.[REDACTED_SIG]", out)
    out = _SENSITIVE_PATH_RE.sub("[REDACTED_PATH]", out)
    return out


def sanitize_evidence_payload(obj: Any) -> Any:
    """Recursively sanitize string values in an evidence/report payload without mutating input."""
    if isinstance(obj, str):
        return sanitize_sensitive_text(obj)
    if isinstance(obj, list):
        return [sanitize_evidence_payload(v) for v in obj]
    if isinstance(obj, tuple):
        return [sanitize_evidence_payload(v) for v in obj]
    if isinstance(obj, dict):
        return {k: sanitize_evidence_payload(v) for k, v in obj.items()}
    return obj
