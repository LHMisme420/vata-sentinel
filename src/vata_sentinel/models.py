"""Core domain models for VATA Sentinel investigations."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ClaimVerdict(str, Enum):
    SUPPORTED = "SUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    NOT_ESTABLISHED = "NOT_ESTABLISHED"


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    TAMPERED = "TAMPERED"
    FAILED = "FAILED"


class TerminationReason(str, Enum):
    CONVERGED = "CONVERGED"
    EXPLICIT_STOP = "EXPLICIT_STOP"
    STEP_BUDGET_EXHAUSTED = "STEP_BUDGET_EXHAUSTED"
    TOOL_BUDGET_EXHAUSTED = "TOOL_BUDGET_EXHAUSTED"
    TOKEN_BUDGET_EXHAUSTED = "TOKEN_BUDGET_EXHAUSTED"
    WALL_CLOCK_TIMEOUT = "WALL_CLOCK_TIMEOUT"
    ERROR = "ERROR"


@dataclass(frozen=True)
class InvestigationBudget:
    max_steps: int = 12
    max_tool_calls: int = 16
    max_tokens: int = 16000
    max_wall_seconds: float = 120.0

    def __post_init__(self) -> None:
        if self.max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        if self.max_tool_calls < 1:
            raise ValueError("max_tool_calls must be >= 1")
        if self.max_tokens < 1:
            raise ValueError("max_tokens must be >= 1")
        if self.max_wall_seconds <= 0:
            raise ValueError("max_wall_seconds must be > 0")


@dataclass(frozen=True)
class InvestigationClaim:
    claim_id: str
    claim: str
    claim_type: str
    expected_artifact: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass
class EvidenceRecord:
    evidence_id: str
    source_tool: str
    kind: str
    artifact_uri: str
    sha256: str
    collected_at: str
    verification_status: VerificationStatus
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source_tool": self.source_tool,
            "kind": self.kind,
            "artifact_uri": self.artifact_uri,
            "sha256": self.sha256,
            "collected_at": self.collected_at,
            "verification_status": self.verification_status.value,
            "summary": self.summary,
            "details": self.details,
            "limitations": list(self.limitations),
        }

    def to_provenance(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source_tool": self.source_tool,
            "artifact_uri": self.artifact_uri,
            "sha256": self.sha256,
            "verification_status": self.verification_status.value,
        }


@dataclass
class QualifiedFinding:
    claim_id: str
    claim: str
    verdict: ClaimVerdict
    evidence_ids: list[str]
    provenance: list[dict[str, Any]]
    reasoning: str
    limitations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "claim": self.claim,
            "verdict": self.verdict.value,
            "evidence_ids": list(self.evidence_ids),
            "provenance": list(self.provenance),
            "reasoning": self.reasoning,
            "limitations": list(self.limitations),
        }


@dataclass
class SecurityEvent:
    event_id: str
    category: str
    action: str
    detail: str
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExecutionSummary:
    termination_reason: TerminationReason
    steps_taken: int
    max_steps: int
    tool_calls_made: int
    max_tool_calls: int
    tokens_used: int
    max_tokens: int
    elapsed_seconds: float
    max_wall_seconds: float

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["termination_reason"] = self.termination_reason.value
        return d
