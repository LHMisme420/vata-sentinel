"""Regression tests for code-review findings:

1. Grok multi-turn tool-call history must replay assistant messages with their tool_calls.
2. Evidence association must not rely on bare filenames (same filename in different dirs).
3. Probe-level CONTRADICTED requires direct PASS evidence for the requested probe.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from vata_sentinel.adapters import MCPAuthScanAdapter, MCPSIUAdapter
from vata_sentinel.llm import GrokLLMProvider
from vata_sentinel.models import (
    ClaimVerdict,
    EvidenceRecord,
    InvestigationClaim,
    VerificationStatus,
    utc_now_iso,
)
from vata_sentinel.orchestrator import InvestigationBrief, InvestigationOrchestrator
from vata_sentinel.qualification import EvidenceQualificationEngine
from vata_sentinel.security import TargetAuthorizationPolicy


# ---------------------------------------------------------------------------
# Finding 1: Grok multi-turn tool-call history
# ---------------------------------------------------------------------------
class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def _tool_call_response(call_id: str, name: str, args: dict[str, Any], content: str | None = None) -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": content,
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)},
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


def _final_response(content: str) -> dict[str, Any]:
    return {
        "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


def test_grok_multiturn_history_replays_assistant_tool_calls(
    demo_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = str(demo_dir / "authscan_verified.json")
    keys = str(demo_dir / "keys" / "operator.pub.json")
    scripted = [
        # Turn 1: assistant requests a tool with EMPTY content (the case the old code dropped entirely).
        _tool_call_response("call_turn1_abc", "inspect_authscan_report", {"report_path": report, "keys_path": keys}),
        # Turn 2: assistant requests another tool, with some content.
        _tool_call_response(
            "call_turn2_def", "verify_authscan_with_siu", {"report_path": report, "keys_path": keys}, content="Verifying."
        ),
        # Turn 3: assistant finishes with text.
        _final_response("Investigation complete."),
    ]
    captured: list[dict[str, Any]] = []

    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeHTTPResponse:
        captured.append(json.loads(req.data.decode("utf-8")))
        return _FakeHTTPResponse(scripted[len(captured) - 1])

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    provider = GrokLLMProvider(api_key="test-key-not-real", base_url="https://mock.invalid/v1")
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir),))
    orch = InvestigationOrchestrator(llm_provider=provider, policy=policy)
    brief = InvestigationBrief(
        incident_id="INC-GROK-HISTORY",
        summary="Mocked multi-turn tool calling",
        claims=[
            InvestigationClaim(
                "CLAIM-01",
                "zero-auth-initialize FAIL",
                "authscan_finding",
                "authscan_verified.json",
                {"probe_name": "zero-auth-initialize"},
            )
        ],
    )
    res = orch.run(brief)
    assert len(captured) == 3, f"expected 3 model turns, got {len(captured)}"

    def assert_call_then_tool(msgs: list[dict[str, Any]], call_id: str, tool_name: str) -> None:
        idx = [
            i
            for i, m in enumerate(msgs)
            if m.get("role") == "assistant"
            and any(tc.get("id") == call_id for tc in m.get("tool_calls") or [])
        ]
        assert idx, f"assistant message carrying tool_calls id={call_id} missing from history: {msgs}"
        i = idx[0]
        assistant = msgs[i]
        tc = next(tc for tc in assistant["tool_calls"] if tc["id"] == call_id)
        assert tc["type"] == "function"
        assert tc["function"]["name"] == tool_name
        assert isinstance(tc["function"]["arguments"], str)
        assert json.loads(tc["function"]["arguments"])["report_path"] == report
        assert i + 1 < len(msgs), "tool response missing after assistant tool_calls"
        tool_msg = msgs[i + 1]
        assert tool_msg["role"] == "tool"
        assert tool_msg["tool_call_id"] == call_id

    # Turn 2 request must contain turn-1 assistant tool_calls directly before its tool result.
    turn2 = captured[1]["messages"]
    assert_call_then_tool(turn2, "call_turn1_abc", "inspect_authscan_report")
    a1 = next(m for m in turn2 if m.get("role") == "assistant" and m.get("tool_calls"))
    assert a1["content"] is None  # empty assistant content serialized as null

    # Turn 3 request must contain BOTH prior rounds, in order.
    turn3 = captured[2]["messages"]
    assert_call_then_tool(turn3, "call_turn1_abc", "inspect_authscan_report")
    assert_call_then_tool(turn3, "call_turn2_def", "verify_authscan_with_siu")
    pos1 = next(i for i, m in enumerate(turn3) if m.get("role") == "tool" and m.get("tool_call_id") == "call_turn1_abc")
    pos2 = next(i for i, m in enumerate(turn3) if m.get("role") == "tool" and m.get("tool_call_id") == "call_turn2_def")
    assert pos1 < pos2
    roles = [m["role"] for m in turn3]
    assert roles[:2] == ["system", "user"]
    # Every tool message must be answerable to a preceding assistant tool_call id.
    seen_ids: set[str] = set()
    for m in turn3:
        if m["role"] == "assistant":
            seen_ids.update(tc["id"] for tc in m.get("tool_calls") or [])
        if m["role"] == "tool":
            assert m["tool_call_id"] in seen_ids

    # Deterministic qualification still applies to evidence gathered through mocked Grok turns.
    assert res.findings[0].verdict == ClaimVerdict.SUPPORTED


def test_grok_parallel_tool_calls_all_answered(demo_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = str(demo_dir / "authscan_verified.json")
    parallel = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": "call_p1", "type": "function", "function": {"name": "inspect_authscan_report", "arguments": json.dumps({"report_path": report})}},
                        {"id": "call_p2", "type": "function", "function": {"name": "analyze_traffic_with_siu", "arguments": json.dumps({"log_path": str(demo_dir / "traffic.jsonl")})}},
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }
    captured: list[dict[str, Any]] = []
    scripted = [parallel, _final_response("done")]

    def fake_urlopen(req: urllib.request.Request, timeout: float | None = None) -> _FakeHTTPResponse:
        captured.append(json.loads(req.data.decode("utf-8")))
        return _FakeHTTPResponse(scripted[len(captured) - 1])

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    orch = InvestigationOrchestrator(
        llm_provider=GrokLLMProvider(api_key="test-key-not-real", base_url="https://mock.invalid/v1"),
        policy=TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir),)),
    )
    orch.run(InvestigationBrief(incident_id="INC-PAR", summary="parallel", claims=[InvestigationClaim("C", "traffic", "traffic_attack", "traffic.jsonl")]))
    msgs = captured[1]["messages"]
    a_idx = next(i for i, m in enumerate(msgs) if m["role"] == "assistant" and m.get("tool_calls"))
    assert [tc["id"] for tc in msgs[a_idx]["tool_calls"]] == ["call_p1", "call_p2"]
    assert [m["tool_call_id"] for m in msgs[a_idx + 1 : a_idx + 3]] == ["call_p1", "call_p2"]
    assert all(m["role"] == "tool" for m in msgs[a_idx + 1 : a_idx + 3])


# ---------------------------------------------------------------------------
# Finding 2: no filename-only association
# ---------------------------------------------------------------------------
def _collect_pair(demo_dir: Path, root: Path) -> tuple[list[EvidenceRecord], dict[str, str]]:
    """Create dir_a/report.json (verified, zero-auth FAIL) and dir_b/report.json (tampered)."""
    dir_a = root / "dir_a"
    dir_b = root / "dir_b"
    dir_a.mkdir(parents=True)
    dir_b.mkdir(parents=True)
    shutil.copy(demo_dir / "authscan_verified.json", dir_a / "report.json")
    shutil.copy(demo_dir / "authscan_tampered.json", dir_b / "report.json")
    keys_dir = root / "keys"
    shutil.copytree(demo_dir / "keys", keys_dir)
    keys = keys_dir / "operator.pub.json"

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(root),))
    authscan = MCPAuthScanAdapter(policy=policy)
    siu = MCPSIUAdapter(policy=policy)
    a_as, _ = authscan.ingest_report(dir_a / "report.json", keys_path=keys)
    a_siu, _ = siu.verify_authscan_report(dir_a / "report.json", keys_path=keys)
    b_as, _ = authscan.ingest_report(dir_b / "report.json", keys_path=keys)
    b_siu, _ = siu.verify_authscan_report(dir_b / "report.json", keys_path=keys)
    assert a_as.sha256 != b_as.sha256
    assert a_siu.verification_status == VerificationStatus.VERIFIED
    assert b_siu.verification_status == VerificationStatus.TAMPERED
    ids = {"a_as": a_as.evidence_id, "a_siu": a_siu.evidence_id, "b_as": b_as.evidence_id, "b_siu": b_siu.evidence_id}
    # Order chosen so that filename-only matching would encounter the WRONG record first.
    return [b_siu, b_as, a_siu, a_as], ids


def test_same_filename_reports_are_not_cross_associated(demo_dir: Path, tmp_path: Path) -> None:
    evidence, ids = _collect_pair(demo_dir, tmp_path / "incident")
    eng = EvidenceQualificationEngine()
    root = tmp_path / "incident"

    # Claim about dir_a/report.json (verified, probe FAIL) by relative path with directory.
    claim_a = InvestigationClaim(
        "C-A", "zero-auth-initialize failed", "authscan_finding", "dir_a/report.json", {"probe_name": "zero-auth-initialize"}
    )
    fa = eng.qualify_claim(claim_a, evidence)
    assert fa.verdict == ClaimVerdict.SUPPORTED
    assert ids["b_siu"] not in fa.evidence_ids and ids["b_as"] not in fa.evidence_ids
    assert set(fa.evidence_ids) == {ids["a_as"], ids["a_siu"]}

    # Integrity claim about dir_b/report.json (tampered) by absolute path.
    claim_b = InvestigationClaim(
        "C-B", "dir_b report is authentic", "report_integrity", str(root / "dir_b" / "report.json")
    )
    fb = eng.qualify_claim(claim_b, evidence)
    assert fb.verdict == ClaimVerdict.CONTRADICTED
    assert ids["a_siu"] not in fb.evidence_ids and ids["a_as"] not in fb.evidence_ids

    # Integrity claim about dir_a/report.json must not inherit dir_b's tamper verdict.
    claim_a_int = InvestigationClaim("C-A-INT", "dir_a report is authentic", "report_integrity", "dir_a/report.json")
    fa_int = eng.qualify_claim(claim_a_int, evidence)
    assert fa_int.verdict == ClaimVerdict.SUPPORTED
    assert ids["b_siu"] not in fa_int.evidence_ids

    # Finding claim about the tampered dir_b report must not borrow dir_a's SIU verification.
    claim_b_find = InvestigationClaim(
        "C-B-F", "zero-auth-initialize failed", "authscan_finding", "dir_b/report.json", {"probe_name": "zero-auth-initialize"}
    )
    fb_find = eng.qualify_claim(claim_b_find, evidence)
    assert fb_find.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert ids["a_siu"] not in fb_find.evidence_ids


def test_strong_identifiers_evidence_id_and_sha256(demo_dir: Path, tmp_path: Path) -> None:
    evidence, ids = _collect_pair(demo_dir, tmp_path / "incident")
    eng = EvidenceQualificationEngine()
    by_id = {e.evidence_id: e for e in evidence}

    # Reference by AuthScan evidence ID.
    c_id = InvestigationClaim("C-ID", "zero-auth failed", "authscan_finding", ids["a_as"], {"probe_name": "zero-auth-initialize"})
    f_id = eng.qualify_claim(c_id, evidence)
    assert f_id.verdict == ClaimVerdict.SUPPORTED
    assert ids["b_siu"] not in f_id.evidence_ids

    # Reference by raw artifact SHA-256.
    c_sha = InvestigationClaim(
        "C-SHA", "dir_b authentic", "report_integrity", by_id[ids["b_as"]].sha256
    )
    f_sha = eng.qualify_claim(c_sha, evidence)
    assert f_sha.verdict == ClaimVerdict.CONTRADICTED
    assert ids["a_siu"] not in f_sha.evidence_ids


def test_ambiguous_bare_filename_fails_closed(demo_dir: Path, tmp_path: Path) -> None:
    evidence, _ids = _collect_pair(demo_dir, tmp_path / "incident")
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim(
        "C-AMB", "zero-auth-initialize failed", "authscan_finding", "report.json", {"probe_name": "zero-auth-initialize"}
    )
    f = eng.qualify_claim(claim, evidence)
    assert f.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert f.evidence_ids == []
    assert any("bare filename" in lim for lim in f.limitations)

    integ = InvestigationClaim("C-AMB-INT", "report is authentic", "report_integrity", "report.json")
    fi = eng.qualify_claim(integ, evidence)
    assert fi.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert any("bare filename" in lim for lim in fi.limitations)


def test_siu_record_with_same_path_but_different_bytes_not_bound(demo_dir: Path, tmp_path: Path) -> None:
    """If the file changed between ingest and SIU verification, the SIU record must not authenticate it."""
    evidence, ids = _collect_pair(demo_dir, tmp_path / "incident")
    by_id = {e.evidence_id: e for e in evidence}
    a_as = by_id[ids["a_as"]]
    a_siu = by_id[ids["a_siu"]]
    stale_siu = EvidenceRecord(
        evidence_id="ev-siu-stale",
        source_tool=a_siu.source_tool,
        kind=a_siu.kind,
        artifact_uri=a_siu.artifact_uri,
        sha256=hashlib.sha256(b"different bytes").hexdigest(),
        collected_at=utc_now_iso(),
        verification_status=VerificationStatus.VERIFIED,
        summary="stale",
        details=dict(a_siu.details),
    )
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C", "zero-auth failed", "authscan_finding", "dir_a/report.json", {"probe_name": "zero-auth-initialize"})
    f = eng.qualify_claim(claim, [a_as, stale_siu])
    assert f.verdict == ClaimVerdict.NOT_ESTABLISHED


# ---------------------------------------------------------------------------
# Finding 3: probe-level CONTRADICTED requires direct PASS of the requested probe
# ---------------------------------------------------------------------------
def _verified_report_with_probes(
    demo_dir: Path, tmp_path: Path, probes: list[dict[str, Any]], not_tested: list[str]
) -> list[EvidenceRecord]:
    """Build a signed-structure report variant from the verified demo report and collect evidence."""
    base = json.loads((demo_dir / "authscan_verified.json").read_text(encoding="utf-8"))
    base["probes"] = probes
    base["findings"] = []
    base["findings_count"] = 0
    counts = {"PASS": 0, "FAIL": 0, "NOT_OBSERVED": 0, "EXCLUDED": 0, "NOT_IMPLEMENTED": 0}
    for p in probes:
        counts[p["status"]] = counts.get(p["status"], 0) + 1
    base["counts"] = counts
    base["not_tested"] = not_tested
    # Drop integrity fields computed over the original content; SIU will judge authenticity.
    path = tmp_path / "variant_report.json"
    path.write_text(json.dumps(base, indent=2), encoding="utf-8")
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path), str(demo_dir)))
    as_rec, _ = MCPAuthScanAdapter(policy=policy).ingest_report(path)
    siu_rec, _ = MCPSIUAdapter(policy=policy).verify_authscan_report(path, keys_path=demo_dir / "keys" / "operator.pub.json")
    return [as_rec, siu_rec]


def _probe(name: str, status: str, pid: int) -> dict[str, Any]:
    return {"probe_id": pid, "name": name, "status": status, "severity": None, "detail": "", "endpoint": "https://mcp.demo.internal/mcp"}


def _force_siu_verified(records: list[EvidenceRecord]) -> list[EvidenceRecord]:
    """Mark the SIU record VERIFIED when report re-signing is unavailable, to isolate probe logic.

    The deterministic boundary is unchanged: qualification still requires a VERIFIED SIU record
    bound to the same artifact (path + SHA-256).
    """
    out = []
    for r in records:
        if r.kind == "siu_report_verification" and r.verification_status != VerificationStatus.VERIFIED:
            r = EvidenceRecord(
                evidence_id=r.evidence_id,
                source_tool=r.source_tool,
                kind=r.kind,
                artifact_uri=r.artifact_uri,
                sha256=r.sha256,
                collected_at=r.collected_at,
                verification_status=VerificationStatus.VERIFIED,
                summary=r.summary,
                details={**r.details, "test_forced_verified": True},
                limitations=list(r.limitations),
            )
        if r.kind == "authscan_report" and r.verification_status == VerificationStatus.TAMPERED:
            r.verification_status = VerificationStatus.UNVERIFIED
        out.append(r)
    return out


def test_unrelated_pass_counts_do_not_contradict_absent_probe(demo_dir: Path, tmp_path: Path) -> None:
    records = _force_siu_verified(
        _verified_report_with_probes(
            demo_dir,
            tmp_path,
            [_probe("probe-other", "PASS", 2), _probe("probe-other-2", "PASS", 3)],
            ["zero-auth-initialize"],
        )
    )
    as_rec = next(r for r in records if r.kind == "authscan_report")
    assert as_rec.details["counts"]["PASS"] > 0
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim(
        "C-P", "zero-auth-initialize FAIL", "authscan_finding", "variant_report.json", {"probe_name": "zero-auth-initialize"}
    )
    f = eng.qualify_claim(claim, records)
    assert f.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert any("not directly observed as PASS or FAIL" in lim for lim in f.limitations)


def test_requested_probe_not_tested_status_is_not_contradicted() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C-P2", "zero-auth FAIL", "authscan_finding", "r.json", {"probe_name": "zero-auth-initialize"})
    sha = "b" * 64
    as_ev = EvidenceRecord(
        "ev-as", "mcp-authscan", "authscan_report", "r.json", sha, utc_now_iso(), VerificationStatus.UNVERIFIED, "s",
        details={
            "counts": {"PASS": 3},
            "failed_probes": [],
            "findings": [],
            "probe_results": [
                {"probe_id": 1, "name": "zero-auth-initialize", "status": "NOT_OBSERVED"},
                {"probe_id": 2, "name": "probe-other", "status": "PASS"},
            ],
        },
    )
    siu_ev = EvidenceRecord(
        "ev-siu", "mcp-siu", "siu_report_verification", "r.json", sha, utc_now_iso(), VerificationStatus.VERIFIED, "s", details={}
    )
    f = eng.qualify_claim(claim, [as_ev, siu_ev])
    assert f.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert any("not directly observed as PASS or FAIL" in lim for lim in f.limitations)


def test_requested_probe_explicit_pass_contradicts_failure_claim() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C-P3", "zero-auth FAIL", "authscan_finding", "r.json", {"probe_name": "zero-auth-initialize"})
    sha = "c" * 64
    as_ev = EvidenceRecord(
        "ev-as", "mcp-authscan", "authscan_report", "r.json", sha, utc_now_iso(), VerificationStatus.UNVERIFIED, "s",
        details={
            "counts": {"PASS": 1, "FAIL": 1},
            "failed_probes": [{"name": "probe-other"}],
            "findings": [],
            "probe_results": [
                {"probe_id": 1, "name": "zero-auth-initialize", "status": "PASS"},
                {"probe_id": 2, "name": "probe-other", "status": "FAIL"},
            ],
        },
    )
    siu_ev = EvidenceRecord(
        "ev-siu", "mcp-siu", "siu_report_verification", "r.json", sha, utc_now_iso(), VerificationStatus.VERIFIED, "s", details={}
    )
    f = eng.qualify_claim(claim, [as_ev, siu_ev])
    assert f.verdict == ClaimVerdict.CONTRADICTED
    assert "status PASS" in f.reasoning


def test_real_demo_report_records_probe_results(demo_dir: Path) -> None:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir),))
    rec, _ = MCPAuthScanAdapter(policy=policy).ingest_report(demo_dir / "authscan_verified.json")
    results = {p["name"]: p["status"] for p in rec.details["probe_results"]}
    assert results["zero-auth-initialize"] == "FAIL"
    assert results["resource-binding"] == "PASS"
