"""Abstract LLM provider interface for VATA Sentinel."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class LLMMessage:
    role: str  # "system" | "user" | "assistant" | "tool"
    content: str
    tool_call_id: str | None = None
    name: str | None = None
    # For role="assistant" messages that requested tool calls: the original tool_calls,
    # preserved so providers can replay them before the matching role="tool" responses.
    tool_calls: tuple["LLMToolCall", ...] = ()


@dataclass(frozen=True)
class LLMToolCall:
    call_id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class TokenUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass(frozen=True)
class LLMResponse:
    content: str
    tool_calls: tuple[LLMToolCall, ...] = ()
    usage: TokenUsage = field(default_factory=TokenUsage)
    finish_reason: str = "stop"


class LLMProvider(ABC):
    """Pluggable LLM provider abstraction."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Identifier of the provider (e.g. 'xai-grok', 'deterministic-offline')."""

    @property
    @abstractmethod
    def model(self) -> str:
        """Model identifier."""

    @property
    @abstractmethod
    def mode(self) -> str:
        """Either 'live_api' or 'deterministic_offline'."""

    def metadata(self) -> dict[str, str]:
        return {
            "provider_name": self.provider_name,
            "model": self.model,
            "mode": self.mode,
        }

    @abstractmethod
    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]],
        max_tokens: int = 1024,
    ) -> LLMResponse:
        """Execute a single reasoning/planning turn and return text and/or tool calls."""
