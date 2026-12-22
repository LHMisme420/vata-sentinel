"""Deterministic offline provider for reproducible demos and automated tests.

Explicitly reports mode='deterministic_offline' and NEVER masquerades as a live Grok API call.
"""

from __future__ import annotations

import json
from typing import Any

from .base import LLMMessage, LLMProvider, LLMResponse, LLMToolCall, TokenUsage


class DeterministicDemoProvider(LLMProvider):
    """Rule-based offline planner that inspects incident artifacts via allowlisted read-only tools.

    Reads the structured investigation brief from the initial user message (ignoring untrusted
    telemetry blocks) and schedules one deterministic tool call per turn until all listed
    artifacts have been verified, then calls finish_investigation.
    """

    def __init__(self, planned_calls: list[tuple[str, dict[str, Any]]] | None = None) -> None:
        self._explicit_plan = list(planned_calls) if planned_calls is not None else None
        self._cursor = 0
        self._derived_plan: list[tuple[str, dict[str, Any]]] | None = None

    @property
    def provider_name(self) -> str:
        return "deterministic-offline"

    @property
    def model(self) -> str:
        return "rule-based-planner-v1"

    @property
    def mode(self) -> str:
        return "deterministic_offline"

    def _derive_plan_from_brief(self, messages: list[LLMMessage]) -> list[tuple[str, dict[str, Any]]]:
        plan: list[tuple[str, dict[str, Any]]] = []
        brief_obj: dict[str, Any] = {}
        for m in messages:
            if m.role == "user":
                try:
                    brief_obj = json.loads(m.content)
                    break
                except json.JSONDecodeError:
                    continue

        artifacts = brief_obj.get("artifacts") or {}
        keys_path = artifacts.get("authscan_keys_path")

        for report_path in artifacts.get("authscan_reports") or []:
            args: dict[str, Any] = {"report_path": report_path}
            if keys_path:
                args["keys_path"] = keys_path
            plan.append(("inspect_authscan_report", dict(args)))
            plan.append(("verify_authscan_with_siu", dict(args)))

        for log_path in artifacts.get("traffic_logs") or []:
            plan.append(("analyze_traffic_with_siu", {"log_path": log_path}))

        for canary in artifacts.get("canaries") or []:
            c_args: dict[str, Any] = {
                "token_path": canary["token_path"],
                "pub_key_path": canary["pub_key_path"],
            }
            if canary.get("returned_at"):
                c_args["returned_at"] = canary["returned_at"]
            if canary.get("check") is not None:
                c_args["check"] = str(canary["check"])
            plan.append(("verify_canary_with_siu", c_args))

        for d1_item in artifacts.get("d1_telemetry") or []:
            d1_args: dict[str, Any] = {
                "requests_path": d1_item["requests_path"],
                "canary_hits_path": d1_item["canary_hits_path"],
            }
            for opt_key in (
                "issuing_path_manifest_path",
                "surface_issuing_paths_json",
                "verify_pubkey_pem_path",
                "verify_pubkey_id",
                "require_crypto_verification",
                "min_coverage_threshold",
                "max_latency_s",
                "redact_plaintext_paths",
            ):
                if d1_item.get(opt_key) is not None:
                    d1_args[opt_key] = d1_item[opt_key]
            plan.append(("analyze_d1_provenance_with_siu", d1_args))

        for live_target in artifacts.get("live_targets") or []:
            plan.append(("run_authscan_scan", {"target": live_target}))

        plan.append(
            (
                "finish_investigation",
                {"reason": "All incident artifacts in authorized scope have been inspected and verified."},
            )
        )
        return plan

    def complete(
        self,
        messages: list[LLMMessage],
        tools: list[dict[str, Any]],
        max_tokens: int = 1024,
    ) -> LLMResponse:
        if self._explicit_plan is not None:
            plan = self._explicit_plan
        else:
            if self._derived_plan is None:
                self._derived_plan = self._derive_plan_from_brief(messages)
            plan = self._derived_plan

        prompt_tok = sum(max(1, len(m.content) // 4) for m in messages)
        if self._cursor < len(plan):
            tool_name, tool_args = plan[self._cursor]
            self._cursor += 1
            call = LLMToolCall(
                call_id=f"det_call_{self._cursor}",
                name=tool_name,
                arguments=tool_args,
            )
            return LLMResponse(
                content=f"[deterministic-offline] Executing step {self._cursor}: {tool_name}",
                tool_calls=(call,),
                usage=TokenUsage(prompt_tokens=min(prompt_tok, 400), completion_tokens=32),
                finish_reason="tool_calls",
            )

        return LLMResponse(
            content="[deterministic-offline] Investigation plan exhausted; stopping.",
            tool_calls=(),
            usage=TokenUsage(prompt_tokens=min(prompt_tok, 400), completion_tokens=16),
            finish_reason="stop",
        )
