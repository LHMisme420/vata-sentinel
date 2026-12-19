"""Configurable xAI Grok LLM provider using OpenAI-compatible HTTP chat completions."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from .base import LLMMessage, LLMProvider, LLMResponse, LLMToolCall, TokenUsage


class GrokProviderError(RuntimeError):
    """Raised when the Grok API request fails or is misconfigured."""


class GrokLLMProvider(LLMProvider):
    """Live xAI Grok provider via OpenAI-compatible /chat/completions endpoint.

    Configuration (constructor args override environment variables):
      - XAI_API_KEY: required for live calls
      - XAI_BASE_URL: default 'https://api.x.ai/v1'
      - XAI_MODEL: default 'grok-3-mini'
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.environ.get("XAI_API_KEY", "")
        self._base_url = (base_url or os.environ.get("XAI_BASE_URL") or "https://api.x.ai/v1").rstrip("/")
        self._model = model or os.environ.get("XAI_MODEL") or "grok-3-mini"
        self._timeout = timeout_seconds

    @property
    def provider_name(self) -> str:
        return "xai-grok"

    @property
    def model(self) -> str:
        return self._model

    @property
    def mode(self) -> str:
        return "live_api"

    @staticmethod
    def serialize_messages(messages: list[LLMMessage]) -> list[dict[str, Any]]:
        """Serialize conversation history to OpenAI-compatible chat-completions messages.

        Multi-turn tool calling requires that every ``role="tool"`` message is preceded by the
        assistant message that issued the call, carrying its ``tool_calls`` array, and that the
        tool message references that call via ``tool_call_id``. Assistant messages that requested
        tools are serialized with ``tool_calls`` = [{"id", "type": "function",
        "function": {"name", "arguments": <JSON string>}}]; their ``content`` is ``null`` when empty.
        """
        wire: list[dict[str, Any]] = []
        for m in messages:
            if m.role == "assistant" and m.tool_calls:
                wire.append(
                    {
                        "role": "assistant",
                        "content": m.content if m.content else None,
                        "tool_calls": [
                            {
                                "id": tc.call_id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments, sort_keys=True),
                                },
                            }
                            for tc in m.tool_calls
                        ],
                    }
                )
                continue
            entry: dict[str, Any] = {"role": m.role, "content": m.content}
            if m.role == "tool":
                if m.tool_call_id:
                    entry["tool_call_id"] = m.tool_call_id
            elif m.tool_call_id:
                entry["tool_call_id"] = m.tool_call_id
            if m.name:
                entry["name"] = m.name
            wire.append(entry)
        return wire

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]],
        max_tokens: int = 1024,
    ) -> LLMResponse:
        if not self._api_key:
            raise GrokProviderError(
                "XAI_API_KEY is not configured. Set XAI_API_KEY to use GrokLLMProvider, "
                "or select DeterministicDemoProvider for offline reproducible runs."
            )

        wire_messages = self.serialize_messages(messages)

        payload: dict[str, Any] = {
            "model": self._model,
            "messages": wire_messages,
            "max_tokens": max_tokens,
            "temperature": 0.0,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        req = urllib.request.Request(
            url=f"{self._base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
                "User-Agent": "vata-sentinel/0.1.0",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:400]
            raise GrokProviderError(f"Grok API HTTP {exc.code}: {body}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GrokProviderError(f"Grok API network/timeout error: {exc}") from exc

        try:
            data = json.loads(raw)
            choice = data["choices"][0]
            msg = choice["message"]
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            raise GrokProviderError(f"Malformed Grok API response: {exc}") from exc

        tool_calls: list[LLMToolCall] = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except (json.JSONDecodeError, TypeError) as exc:
                raise GrokProviderError(f"Malformed tool_call arguments from Grok API: {exc}") from exc
            tool_calls.append(
                LLMToolCall(
                    call_id=str(tc.get("id") or f"call_{len(tool_calls) + 1}"),
                    name=str(fn.get("name") or ""),
                    arguments=parsed_args,
                )
            )

        usage_raw = data.get("usage") or {}
        usage = TokenUsage(
            prompt_tokens=int(usage_raw.get("prompt_tokens", 0)),
            completion_tokens=int(usage_raw.get("completion_tokens", 0)),
        )
        return LLMResponse(
            content=str(msg.get("content") or ""),
            tool_calls=tuple(tool_calls),
            usage=usage,
            finish_reason=str(choice.get("finish_reason") or "stop"),
        )
