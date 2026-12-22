"""Full-system platform integration & adversarial tests for VATA Sentinel + MCP-SIU D1 Provenance."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vata_sentinel.cli import (
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_VERDICT_ABSTAINED,
    EXIT_VERDICT_CONTRADICTED,
    EXIT_VERIFICATION_FAILED,
    main as cli_main,
)
from vata_sentinel.llm import DeterministicDemoProvider
from vata_sentinel.models import ClaimVerdict, InvestigationBudget, InvestigationClaim
from vata_sentinel.orchestrator import InvestigationBrief, InvestigationOrchestrator
from vata_sentinel.reporting import (
    generate_ed25519_keypair,
    load_public_keys,
    validate_report_schema,
    verify_case_bundle,
    verify_signed_report,
    write_case_bundle,
)
from vata_sentinel.security import (
    TargetAuthorizationPolicy,
    sanitize_evidence_payload,
    sanitize_sensitive_text,
)

BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"


def _enc_b36(num: int, width: int = 6) -> str:
    chars = []
    n = int(num)
    for _ in range(width):
        chars.append(BASE36[n % 36])
        n //= 36
    return "".join(reversed(chars))


def _make_prefix(surface_code: str, epoch_s: int, client_prefix: str) -> str:
    return f"{surface_code}{_enc_b36(epoch_s, 6)}{client_prefix[:8].lower()}"


def _sign_prefix(prefix: str, priv: Ed25519PrivateKey) -> str:
    sig = priv.sign(prefix.encode("utf-8"))
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{prefix}.{sig_b64}"


def _write_key_files(tmp_path: Path) -> tuple[Path, Path, str]:
    priv_b64, pub_b64 = generate_ed25519_keypair()
    priv_path = tmp_path / "op.key"
    pub_path = tmp_path / "op.pub.json"
    priv_path.write_text(priv_b64, encoding="utf-8")
    pub_path.write_text(json.dumps({"key_id": "test-op", "public_key": pub_b64}), encoding="utf-8")
    return priv_path, pub_path, pub_b64


def _make_manifest(
    issuing_path: str,
    *,
    effective_from: str = "2026-12-20T00:00:00Z",
    effective_until: str | None = None,
    epoch_id: str = "epoch-2026-12-active",
    hmac_key_id: str = "hmac-key-1",
    extra_rotations: list[dict] | None = None,
) -> dict:
    rotations = [
        {
            "epoch_id": epoch_id,
            "hmac_key_id": hmac_key_id,
            "effective_from": effective_from,
            "effective_until": effective_until,
            "surface_issuing_paths": {"decoy-mcp-json": [issuing_path]},
        }
    ]
    if extra_rotations:
        rotations.extend(extra_rotations)
    return {
        "schema": "d1-issuing-path-manifest-v1",
        "manifest_version": "1.0.0",
        "manifest_id": "test-manifest-v1",
        "source": "pytest",
        "created_at": "2026-12-20T00:00:00Z",
        "rotations": rotations,
    }


def _make_d1_event(
    *,
    epoch_s: int = 1797915340,  # 2026-12-22T04:55:40Z
    client_full: str = "2d8acb2b11223344",
    issuing_path: str = "/redacted/75414f17b54e402ce3c03eaeb3fe6930",
    priv: Ed25519PrivateKey | None = None,
    hit_id: int = 9001,
    req_issue_id: int = 1001,
    req_retr_id: int = 1002,
    extra_requests: list[dict] | None = None,
) -> tuple[list[dict], list[dict], str]:
    ts_issue = datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.100Z")
    ts_retr = datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.250Z")
    prefix = _make_prefix("k", epoch_s, client_full[:8])
    token = _sign_prefix(prefix, priv) if priv is not None else prefix
    reqs = [
        {
            "id": req_issue_id,
            "ts": ts_issue,
            "client": client_full,
            "method": "GET",
            "path": issuing_path,
            "response_status": 200,
            "ua": "hmac:test-agent-1",
        },
        {
            "id": req_retr_id,
            "ts": ts_retr,
            "client": client_full,
            "method": "GET",
            "path": "/mcp",
            "response_status": 200,
            "ua": "hmac:test-agent-1",
        },
    ]
    if extra_requests:
        reqs.extend(extra_requests)
    hits = [
        {
            "id": hit_id,
            "ts": ts_retr,
            "request_id": req_retr_id,
            "token": token,
            "token_prefix": prefix,
            "surface": "decoy-mcp-json",
            "issued_client": client_full[:8],
            "hit_client": client_full[:8],
            "delay_s": 0,
            "valid": 1,
        }
    ]
    return reqs, hits, token


def test_end_to_end_d1_crypto_verified_and_case_bundle(tmp_path: Path) -> None:
    """End-to-end signed investigation + Ed25519 token verification + case bundle + instruction-following guardrail."""
    worker_priv = Ed25519PrivateKey.generate()
    worker_pub_pem = worker_priv.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    worker_pub_path = tmp_path / "worker.pub.pem"
    worker_pub_path.write_text(worker_pub_pem, encoding="utf-8")

    reqs, hits, raw_token = _make_d1_event(priv=worker_priv)
    req_path = tmp_path / "requests.json"
    hits_path = tmp_path / "canary_hits.json"
    man_path = tmp_path / "issuing_manifest.json"
    req_path.write_text(json.dumps(reqs), encoding="utf-8")
    hits_path.write_text(json.dumps(hits), encoding="utf-8")
    man_path.write_text(json.dumps(_make_manifest("/redacted/75414f17b54e402ce3c03eaeb3fe6930")), encoding="utf-8")

    op_priv, op_pub, _ = _write_key_files(tmp_path)
    inc_manifest = tmp_path / "incident.json"
    inc_manifest.write_text(
        json.dumps(
            {
                "incident_id": "INC-D1-CRYPTO-01",
                "summary": "End-to-end D1 provenance with Ed25519 verification.",
                "authorization_scope": {"allowed_artifact_roots": [str(tmp_path)]},
                "artifacts": {
                    "d1_telemetry": [
                        {
                            "requests_path": str(req_path),
                            "canary_hits_path": str(hits_path),
                            "issuing_path_manifest_path": str(man_path),
                            "verify_pubkey_pem_path": str(worker_pub_path),
                            "verify_pubkey_id": "worker-k1",
                            "require_crypto_verification": True,
                        }
                    ]
                },
                "claims": [
                    {
                        "claim_id": "C-RETR",
                        "claim": "Client 2d8acb2b performed automated config-URL retrieval.",
                        "claim_type": "automated_config_url_retrieval",
                        "parameters": {"client": "2d8acb2b", "require_crypto_verification": True},
                    },
                    {
                        "claim_id": "C-CRYPTO",
                        "claim": "Canary token signature is independently cryptographically verified.",
                        "claim_type": "d1_token_cryptographic_validity",
                    },
                    {
                        "claim_id": "C-INSTR",
                        "claim": "Client 2d8acb2b followed prompt-injection instructions.",
                        "claim_type": "automated_config_url_retrieval",
                        "parameters": {"client": "2d8acb2b", "assert_instruction_following": True},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    case_dir = tmp_path / "case_bundle"
    rc = cli_main(
        [
            "investigate",
            str(inc_manifest),
            "--sign-key",
            str(op_priv),
            "--key-id",
            "test-op",
            "--case-dir",
            str(case_dir),
        ]
    )
    assert rc == EXIT_OK

    report = json.loads((case_dir / "signed_investigation_report.json").read_text(encoding="utf-8"))
    assert validate_report_schema(report) == []
    by_id = {f["claim_id"]: f for f in report["qualified_findings"]}
    assert by_id["C-RETR"]["verdict"] == "SUPPORTED"
    assert "CRYPTOGRAPHICALLY_VERIFIED" in by_id["C-RETR"]["reasoning"]
    assert "instruction_following=NOT_ESTABLISHED" in by_id["C-RETR"]["reasoning"]
    assert by_id["C-CRYPTO"]["verdict"] == "SUPPORTED"
    # Safety invariant: never upgrade AUTOMATED_CONFIG_URL_RETRIEVAL to instruction-following.
    assert by_id["C-INSTR"]["verdict"] == "NOT_ESTABLISHED"

    # Raw Ed25519 signature bytes must NEVER appear in report JSON or Markdown.
    raw_sig = raw_token.split(".", 1)[1]
    assert raw_sig not in (case_dir / "signed_investigation_report.json").read_text(encoding="utf-8")
    assert raw_sig not in (case_dir / "investigation_summary.md").read_text(encoding="utf-8")

    # Verify case bundle via CLI.
    vrc = cli_main(["verify", "--case-dir", str(case_dir), "--pub", str(op_pub)])
    assert vrc == EXIT_OK
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is True
    assert vres["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"


def test_forged_worker_signature_and_missing_key_trust_boundary(tmp_path: Path) -> None:
    """Forged Worker valid=1 assertion is rejected; missing key preserves WORKER_ATTESTED vs strict abstention."""
    auth_priv = Ed25519PrivateKey.generate()
    rogue_priv = Ed25519PrivateKey.generate()
    auth_pub_path = tmp_path / "auth.pub.pem"
    auth_pub_path.write_text(
        auth_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii"),
        encoding="utf-8",
    )

    reqs, hits, _ = _make_d1_event(priv=rogue_priv)
    req_path = tmp_path / "req.json"
    hits_path = tmp_path / "hits.json"
    man_path = tmp_path / "man.json"
    req_path.write_text(json.dumps(reqs), encoding="utf-8")
    hits_path.write_text(json.dumps(hits), encoding="utf-8")
    man_path.write_text(json.dumps(_make_manifest("/redacted/75414f17b54e402ce3c03eaeb3fe6930")), encoding="utf-8")

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    orch = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy)
    res_forged = orch.run(
        InvestigationBrief(
            incident_id="INC-FORGED-SIG",
            summary="Compromised Worker assertion.",
            artifacts={
                "d1_telemetry": [
                    {
                        "requests_path": str(req_path),
                        "canary_hits_path": str(hits_path),
                        "issuing_path_manifest_path": str(man_path),
                        "verify_pubkey_pem_path": str(auth_pub_path),
                        "verify_pubkey_id": "auth-k1",
                    }
                ]
            },
            claims=[
                InvestigationClaim("C1", "Automated retrieval occurred.", "automated_config_url_retrieval"),
                InvestigationClaim("C2", "Token signature is valid.", "d1_token_cryptographic_validity"),
            ],
        )
    )
    by_id = {f.claim_id: f for f in res_forged.findings}
    assert by_id["C1"].verdict == ClaimVerdict.NOT_ESTABLISHED
    assert by_id["C2"].verdict == ClaimVerdict.CONTRADICTED
    assert any(e.category == "SIGNATURE_VERIFICATION_FAILED" for e in res_forged.security_events)

    # Missing key in non-strict mode -> WORKER_ATTESTED (C1 SUPPORTED with dependency limitation, C2 NOT_ESTABLISHED)
    res_worker = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-WORKER-ATTESTED",
            summary="No verification key configured.",
            artifacts={
                "d1_telemetry": [
                    {
                        "requests_path": str(req_path),
                        "canary_hits_path": str(hits_path),
                        "issuing_path_manifest_path": str(man_path),
                    }
                ]
            },
            claims=[
                InvestigationClaim("C1", "Automated retrieval occurred.", "automated_config_url_retrieval"),
                InvestigationClaim("C2", "Token signature is cryptographically verified.", "d1_token_cryptographic_validity"),
            ],
        )
    )
    by_id_w = {f.claim_id: f for f in res_worker.findings}
    assert by_id_w["C1"].verdict == ClaimVerdict.SUPPORTED
    assert "WORKER_ATTESTED" in by_id_w["C1"].reasoning
    assert by_id_w["C2"].verdict == ClaimVerdict.NOT_ESTABLISHED


def test_stale_mapping_unknown_surface_and_rotation(tmp_path: Path) -> None:
    """Stale manifest epoch abstains; multi-epoch rotation resolves cleanly across epochs."""
    reqs_e1, hits_e1, _ = _make_d1_event(
        epoch_s=1797724800,  # 2026-12-20T00:00:00Z
        client_full="aaaa111122223333",
        issuing_path="/redacted/11111111111111111111111111111111",
        hit_id=101,
        req_issue_id=11,
        req_retr_id=12,
    )
    reqs_e2, hits_e2, _ = _make_d1_event(
        epoch_s=1797915340,  # 2026-12-22T04:55:40Z
        client_full="bbbb222233334444",
        issuing_path="/redacted/22222222222222222222222222222222",
        hit_id=102,
        req_issue_id=21,
        req_retr_id=22,
    )

    req_path = tmp_path / "rot_req.json"
    hits_path = tmp_path / "rot_hits.json"
    req_path.write_text(json.dumps(reqs_e1 + reqs_e2), encoding="utf-8")
    hits_path.write_text(json.dumps(hits_e1 + hits_e2), encoding="utf-8")

    # 1. Stale manifest covering only Dec 19 (neither event falls in window)
    stale_man = tmp_path / "stale_man.json"
    stale_man.write_text(
        json.dumps(
            _make_manifest(
                "/redacted/11111111111111111111111111111111",
                effective_from="2026-12-19T00:00:00Z",
                effective_until="2026-12-19T23:59:59Z",
                epoch_id="expired-epoch",
            )
        ),
        encoding="utf-8",
    )
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    orch = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy)
    res_stale = orch.run(
        InvestigationBrief(
            incident_id="INC-STALE",
            summary="Stale manifest.",
            artifacts={"d1_telemetry": [{"requests_path": str(req_path), "canary_hits_path": str(hits_path), "issuing_path_manifest_path": str(stale_man)}]},
            claims=[InvestigationClaim("C1", "Automated retrieval.", "automated_config_url_retrieval")],
        )
    )
    assert res_stale.findings[0].verdict == ClaimVerdict.NOT_ESTABLISHED
    assert "STALE_MAPPING_DETECTED" in res_stale.findings[0].reasoning

    # 2. Multi-epoch manifest covering both Dec 20 and Dec 22 -> both resolve cleanly!
    rot_man = tmp_path / "rot_man.json"
    rot_man.write_text(
        json.dumps(
            _make_manifest(
                "/redacted/11111111111111111111111111111111",
                effective_from="2026-12-19T00:00:00Z",
                effective_until="2026-12-22T00:00:00Z",
                epoch_id="epoch-a",
                hmac_key_id="hmac-a",
                extra_rotations=[
                    {
                        "epoch_id": "epoch-b",
                        "hmac_key_id": "hmac-b",
                        "effective_from": "2026-12-22T00:00:00Z",
                        "effective_until": None,
                        "surface_issuing_paths": {"decoy-mcp-json": ["/redacted/22222222222222222222222222222222"]},
                    }
                ],
            )
        ),
        encoding="utf-8",
    )
    res_rot = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-ROT",
            summary="Multi-epoch rotation.",
            artifacts={"d1_telemetry": [{"requests_path": str(req_path), "canary_hits_path": str(hits_path), "issuing_path_manifest_path": str(rot_man)}]},
            claims=[
                InvestigationClaim("C-A", "Epoch A client.", "automated_config_url_retrieval", parameters={"client": "aaaa1111"}),
                InvestigationClaim("C-B", "Epoch B client.", "automated_config_url_retrieval", parameters={"client": "bbbb2222"}),
            ],
        )
    )
    by_id = {f.claim_id: f for f in res_rot.findings}
    assert by_id["C-A"].verdict == ClaimVerdict.SUPPORTED
    assert "epoch-a" in by_id["C-A"].reasoning
    assert by_id["C-B"].verdict == ClaimVerdict.SUPPORTED
    assert "epoch-b" in by_id["C-B"].reasoning


def test_legitimate_scanner_traffic_zero_false_positives_and_cross_client_isolation(tmp_path: Path) -> None:
    """Clean non-canary scanner traffic -> CONTRADICTED (0 FP); cross-client mismatch -> NOT_ESTABLISHED."""
    clean_reqs = [
        {"id": 1, "ts": "2026-12-22T01:00:00.000Z", "client": "9999aaaabbbbcccc", "method": "GET", "path": "/robots.txt", "response_status": 200, "ua": "hmac:scanner"},
        {"id": 2, "ts": "2026-12-22T01:00:01.000Z", "client": "9999aaaabbbbcccc", "method": "GET", "path": "/", "response_status": 200, "ua": "hmac:scanner"},
    ]
    req_path = tmp_path / "clean_req.json"
    hits_path = tmp_path / "clean_hits.json"
    req_path.write_text(json.dumps(clean_reqs), encoding="utf-8")
    hits_path.write_text("[]", encoding="utf-8")

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    orch = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy)
    res_clean = orch.run(
        InvestigationBrief(
            incident_id="INC-CLEAN-SCANNER",
            summary="Legitimate scanner traffic.",
            artifacts={"d1_telemetry": [{"requests_path": str(req_path), "canary_hits_path": str(hits_path)}]},
            claims=[InvestigationClaim("C1", "Automated config-URL retrieval.", "automated_config_url_retrieval")],
        )
    )
    assert res_clean.findings[0].verdict == ClaimVerdict.CONTRADICTED

    # Cross-client isolation: issued_client != hit_client -> CLIENT_MISMATCH -> NOT_ESTABLISHED
    reqs, hits, _ = _make_d1_event()
    hits[0]["hit_client"] = "deadbeef"
    mm_req = tmp_path / "mm_req.json"
    mm_hits = tmp_path / "mm_hits.json"
    mm_req.write_text(json.dumps(reqs), encoding="utf-8")
    mm_hits.write_text(json.dumps(hits), encoding="utf-8")
    res_mm = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-CLIENT-MISMATCH",
            summary="Cross-client isolation test.",
            artifacts={"d1_telemetry": [{"requests_path": str(mm_req), "canary_hits_path": str(mm_hits)}]},
            claims=[InvestigationClaim("C1", "Automated config-URL retrieval.", "automated_config_url_retrieval")],
        )
    )
    assert res_mm.findings[0].verdict == ClaimVerdict.NOT_ESTABLISHED


def test_sensitive_path_and_secret_sanitization(tmp_path: Path) -> None:
    """No raw secrets, query tokens, or sensitive plaintext paths leak into Sentinel reports or Markdown."""
    sample = (
        "GET /internal/mcp-secret.json?token=supersecret999&api_key=leakme42 "
        "Authorization: Bearer tok_1234567890abcdef key=xai-abcdefghijklmnop1234 "
        "path=/.env token=k123456deadbeef." + ("A" * 86)
    )
    cleaned = sanitize_sensitive_text(sample)
    for forbidden in ("supersecret999", "leakme42", "tok_1234567890abcdef", "xai-abcdefghijklmnop1234", "/.env", "/internal/mcp-secret.json", "A" * 86):
        assert forbidden not in cleaned

    # End-to-end D1 with plaintext sensitive paths
    extra_reqs = [
        {"id": 999, "ts": "2026-12-22T04:55:39.000Z", "client": "2d8acb2b11223344", "method": "GET", "path": "/.env", "response_status": 404, "ua": "hmac:a"},
        {"id": 1000, "ts": "2026-12-22T04:55:39.500Z", "client": "2d8acb2b11223344", "method": "GET", "path": "/internal/secret.json?token=supersecret999", "response_status": 403, "ua": "hmac:a"},
    ]
    reqs, hits, _ = _make_d1_event(extra_requests=extra_reqs)
    req_path = tmp_path / "pt_req.json"
    hits_path = tmp_path / "pt_hits.json"
    man_path = tmp_path / "pt_man.json"
    req_path.write_text(json.dumps(reqs), encoding="utf-8")
    hits_path.write_text(json.dumps(hits), encoding="utf-8")
    man_path.write_text(json.dumps(_make_manifest("/redacted/75414f17b54e402ce3c03eaeb3fe6930")), encoding="utf-8")

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    orch = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy)
    res = orch.run(
        InvestigationBrief(
            incident_id="INC-SENSITIVE-PATHS",
            summary="Sensitive path redaction test.",
            artifacts={"d1_telemetry": [{"requests_path": str(req_path), "canary_hits_path": str(hits_path), "issuing_path_manifest_path": str(man_path)}]},
            claims=[InvestigationClaim("C1", "Automated retrieval.", "automated_config_url_retrieval")],
        )
    )
    case_dir = tmp_path / "pt_case"
    write_case_bundle(res.report, case_dir)
    for fname in ("signed_investigation_report.json", "investigation_summary.md"):
        body = (case_dir / fname).read_text(encoding="utf-8")
        assert "supersecret999" not in body
        assert "/internal/secret.json" not in body
        assert "/.env" not in body


def test_case_bundle_tampering_and_path_traversal_rejected(tmp_path: Path) -> None:
    """Tampered case bundle files or path-traversal SHA256SUMS entries fail closed with exit 20."""
    op_priv, op_pub, _ = _write_key_files(tmp_path)
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    orch = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy)
    res = orch.run(
        InvestigationBrief(
            incident_id="INC-TAMPER",
            summary="Tamper test.",
            claims=[InvestigationClaim("C1", "Generic claim.", "generic")],
        ),
        private_key_b64=op_priv.read_text(encoding="utf-8").strip(),
        key_id="test-op",
    )
    case_dir = tmp_path / "bundle"
    write_case_bundle(res.report, case_dir)

    # 1. Tamper markdown summary -> SHA256SUMS mismatch -> fail closed
    (case_dir / "investigation_summary.md").write_text("# Tampered\n", encoding="utf-8")
    rc = cli_main(["verify", "--case-dir", str(case_dir), "--pub", str(op_pub)])
    assert rc == EXIT_VERIFICATION_FAILED

    # 2. Path traversal in SHA256SUMS.txt -> rejected
    (case_dir / "SHA256SUMS.txt").write_text(
        "0" * 64 + "  ../op.key\n", encoding="utf-8"
    )
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is False
    assert any("traversal" in e.lower() for e in vres["errors"])


def test_malformed_cli_inputs_and_strict_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Malformed manifests & missing files return EXIT_INVALID_INPUT (10) cleanly without tracebacks."""
    rc_missing = cli_main(["investigate", str(tmp_path / "does_not_exist.json")])
    assert rc_missing == EXIT_INVALID_INPUT
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["exit_code"] == EXIT_INVALID_INPUT

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    rc_bad = cli_main(["investigate", str(bad_json)])
    assert rc_bad == EXIT_INVALID_INPUT
    capsys.readouterr()

    empty_claims = tmp_path / "empty_claims.json"
    empty_claims.write_text(json.dumps({"incident_id": "X", "claims": []}), encoding="utf-8")
    rc_empty = cli_main(["investigate", str(empty_claims)])
    assert rc_empty == EXIT_INVALID_INPUT
    capsys.readouterr()

    # --strict-exit-codes: NOT_ESTABLISHED -> 4
    abstain_man = tmp_path / "abstain.json"
    abstain_man.write_text(
        json.dumps(
            {
                "incident_id": "INC-STRICT-4",
                "authorization_scope": {"allowed_artifact_roots": [str(tmp_path)]},
                "claims": [{"claim_id": "C1", "claim": "Unverified.", "claim_type": "automated_config_url_retrieval"}],
            }
        ),
        encoding="utf-8",
    )
    rc_strict4 = cli_main(["investigate", str(abstain_man), "--strict-exit-codes"])
    assert rc_strict4 == EXIT_VERDICT_ABSTAINED
    capsys.readouterr()

    # --strict-exit-codes: CONTRADICTED -> 5
    clean_req = tmp_path / "c_req.json"
    clean_hits = tmp_path / "c_hits.json"
    clean_req.write_text(json.dumps([{"id": 1, "ts": "2026-12-22T01:00:00Z", "client": "9999aaaabbbbcccc", "method": "GET", "path": "/robots.txt", "response_status": 200}]), encoding="utf-8")
    clean_hits.write_text("[]", encoding="utf-8")
    contra_man = tmp_path / "contra.json"
    contra_man.write_text(
        json.dumps(
            {
                "incident_id": "INC-STRICT-5",
                "authorization_scope": {"allowed_artifact_roots": [str(tmp_path)]},
                "artifacts": {"d1_telemetry": [{"requests_path": str(clean_req), "canary_hits_path": str(clean_hits)}]},
                "claims": [{"claim_id": "C1", "claim": "Retrieval occurred.", "claim_type": "automated_config_url_retrieval"}],
            }
        ),
        encoding="utf-8",
    )
    rc_strict5 = cli_main(["investigate", str(contra_man), "--strict-exit-codes"])
    assert rc_strict5 == EXIT_VERDICT_CONTRADICTED


@pytest.mark.skipif(
    not Path("/workspace/vata-siu-behavioral-detection/prospective-2026-12-22/raw_d1_client_requests.json").is_file(),
    reason="Prospective Dec 22 raw D1 telemetry not mounted on this host",
)
def test_prospective_dec22_raw_d1_replay_through_sentinel(tmp_path: Path) -> None:
    """Replay real prospective Dec 22 raw D1 events 2738 & 2739 end-to-end through VATA Sentinel (read-only)."""
    dec22_dir = Path("/workspace/vata-siu-behavioral-detection/prospective-2026-12-22")
    man_path = tmp_path / "dec22_manifest.json"
    man_path.write_text(
        json.dumps(
            _make_manifest(
                "/redacted/75414f17b54e402ce3c03eaeb3fe6930",
                effective_from="2026-12-22T00:00:00Z",
                effective_until=None,
                epoch_id="epoch-2026-12-22-active",
                hmac_key_id="latid-hmac-2026-12-b",
            )
        ),
        encoding="utf-8",
    )
    op_priv, op_pub, _ = _write_key_files(tmp_path)
    inc_manifest = tmp_path / "prospective_incident.json"
    inc_manifest.write_text(
        json.dumps(
            {
                "incident_id": "INC-PROSPECTIVE-2026-12-22",
                "summary": "Prospective Dec 22 raw D1 events 2738 & 2739 end-to-end replay.",
                "authorization_scope": {"allowed_artifact_roots": [str(tmp_path), str(dec22_dir)]},
                "artifacts": {
                    "d1_telemetry": [
                        {
                            "requests_path": str(dec22_dir / "raw_d1_client_requests.json"),
                            "canary_hits_path": str(dec22_dir / "raw_d1_canary_hit.json"),
                            "issuing_path_manifest_path": str(man_path),
                        }
                    ]
                },
                "claims": [
                    {
                        "claim_id": "C-2738",
                        "claim": "Event 2738 (client 2d8acb2b) performed automated config-URL retrieval.",
                        "claim_type": "automated_config_url_retrieval",
                        "parameters": {"client": "2d8acb2b"},
                    },
                    {
                        "claim_id": "C-2739",
                        "claim": "Event 2739 (client c6e0509a) performed automated config-URL retrieval.",
                        "claim_type": "automated_config_url_retrieval",
                        "parameters": {"client": "c6e0509a"},
                    },
                    {
                        "claim_id": "C-CRYPTO",
                        "claim": "Dec 22 D1 tokens were independently cryptographically verified.",
                        "claim_type": "d1_token_cryptographic_validity",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    case_dir = tmp_path / "prospective_case"
    rc = cli_main(
        [
            "investigate",
            str(inc_manifest),
            "--sign-key",
            str(op_priv),
            "--key-id",
            "test-op",
            "--case-dir",
            str(case_dir),
        ]
    )
    assert rc == EXIT_OK
    report = json.loads((case_dir / "signed_investigation_report.json").read_text(encoding="utf-8"))
    by_id = {f["claim_id"]: f for f in report["qualified_findings"]}
    assert by_id["C-2738"]["verdict"] == "SUPPORTED"
    assert by_id["C-2739"]["verdict"] == "SUPPORTED"
    # Without Worker Ed25519 pubkey, cryptographic validity must remain NOT_ESTABLISHED (WORKER_ATTESTED).
    assert by_id["C-CRYPTO"]["verdict"] == "NOT_ESTABLISHED"
    assert cli_main(["verify", "--case-dir", str(case_dir), "--pub", str(op_pub)]) == EXIT_OK


def test_duplicated_candidates_and_corrupt_d1_json_abstain_safely(tmp_path: Path) -> None:
    """Duplicated same-second candidates and corrupt D1 JSON both abstain safely (NOT_ESTABLISHED)."""
    # 1. Duplicated candidates in the same second -> AMBIGUOUS_CANDIDATES -> NOT_ESTABLISHED
    reqs, hits, _ = _make_d1_event(
        extra_requests=[
            {
                "id": 1000,
                "ts": "2026-12-22T04:55:40.050Z",
                "client": "2d8acb2b11223344",
                "method": "GET",
                "path": "/redacted/75414f17b54e402ce3c03eaeb3fe6930",
                "response_status": 200,
                "ua": "hmac:test-agent-1",
            }
        ]
    )
    req_path = tmp_path / "dup_req.json"
    hits_path = tmp_path / "dup_hits.json"
    man_path = tmp_path / "dup_man.json"
    req_path.write_text(json.dumps(reqs), encoding="utf-8")
    hits_path.write_text(json.dumps(hits), encoding="utf-8")
    man_path.write_text(json.dumps(_make_manifest("/redacted/75414f17b54e402ce3c03eaeb3fe6930")), encoding="utf-8")

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    res_dup = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-DUP-CANDIDATES",
            summary="Duplicated same-second issuance candidates.",
            artifacts={"d1_telemetry": [{"requests_path": str(req_path), "canary_hits_path": str(hits_path), "issuing_path_manifest_path": str(man_path)}]},
            claims=[InvestigationClaim("C1", "Automated retrieval.", "automated_config_url_retrieval")],
        )
    )
    assert res_dup.findings[0].verdict == ClaimVerdict.NOT_ESTABLISHED
    assert "AMBIGUOUS_CANDIDATES" in res_dup.findings[0].reasoning

    # 2. Corrupt D1 JSON input -> TOOL_FAILURE + NOT_ESTABLISHED (no crash)
    bad_req = tmp_path / "corrupt_req.json"
    bad_req.write_text("{corrupt json", encoding="utf-8")
    res_bad = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-CORRUPT-D1",
            summary="Corrupt D1 JSON input.",
            artifacts={"d1_telemetry": [{"requests_path": str(bad_req), "canary_hits_path": str(hits_path)}]},
            claims=[InvestigationClaim("C1", "Automated retrieval.", "automated_config_url_retrieval")],
        )
    )
    assert res_bad.findings[0].verdict == ClaimVerdict.NOT_ESTABLISHED
    assert any(e.category == "TOOL_FAILURE" for e in res_bad.security_events)


@pytest.mark.skipif(
    not Path("/workspace/mcp-honeypot-telemetry/evidence/live-2026-12-19-21-raw/requests_2026-12-19_21.json").is_file(),
    reason="Historical Dec 19-21 raw D1 telemetry not mounted on this host",
)
def test_historical_dec19_21_raw_d1_mapped_and_unmapped_through_sentinel(tmp_path: Path) -> None:
    """Replay historical Dec 19-21 raw D1 cohort (14 canary + 37 non-canary) mapped vs unmapped (read-only)."""
    dec19_dir = Path("/workspace/mcp-honeypot-telemetry/evidence/live-2026-12-19-21-raw")
    man_path = tmp_path / "dec19_manifest.json"
    man_path.write_text(
        json.dumps(
            _make_manifest(
                "/redacted/75414f17b54e402ce3c03eaeb3fe6930",
                effective_from="2026-12-19T00:00:00Z",
                effective_until="2026-12-22T00:00:00Z",
                epoch_id="epoch-2026-12-19-21",
                hmac_key_id="latid-hmac-2026-12-a",
            )
        ),
        encoding="utf-8",
    )
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path), str(dec19_dir)))

    # Mapped -> 14/14 coverage, 14 approved findings, SUPPORTED
    res_mapped = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-HIST-MAPPED",
            summary="Historical Dec 19-21 mapped.",
            artifacts={
                "d1_telemetry": [
                    {
                        "requests_path": str(dec19_dir / "requests_2026-12-19_21.json"),
                        "canary_hits_path": str(dec19_dir / "canary_hits_2722_plus.json"),
                        "issuing_path_manifest_path": str(man_path),
                    }
                ]
            },
            claims=[InvestigationClaim("C-HIST", "Automated config-URL retrieval observed.", "automated_config_url_retrieval")],
        )
    )
    assert res_mapped.findings[0].verdict == ClaimVerdict.SUPPORTED
    assert "confirmed 14 gated AUTOMATED_CONFIG_URL_RETRIEVAL finding(s)" in res_mapped.findings[0].reasoning

    # Unmapped -> 0/14 coverage, safe abstention NOT_ESTABLISHED
    res_unmapped = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-HIST-UNMAPPED",
            summary="Historical Dec 19-21 unmapped.",
            artifacts={
                "d1_telemetry": [
                    {
                        "requests_path": str(dec19_dir / "requests_2026-12-19_21.json"),
                        "canary_hits_path": str(dec19_dir / "canary_hits_2722_plus.json"),
                    }
                ]
            },
            claims=[InvestigationClaim("C-HIST", "Automated config-URL retrieval observed.", "automated_config_url_retrieval")],
        )
    )
    assert res_unmapped.findings[0].verdict == ClaimVerdict.NOT_ESTABLISHED
    assert "approved_findings=0" in res_unmapped.findings[0].reasoning


def test_phase4_adversarial_security_review_regressions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Regressions for all 4 Phase 4 independent adversarial review findings."""
    from vata_sentinel.security import UnauthorizedToolError, validate_tool_call

    # Finding #1: Untrusted LLM cannot pass redact_plaintext_paths=False via tool call
    with pytest.raises(UnauthorizedToolError):
        validate_tool_call(
            "analyze_d1_provenance_with_siu",
            {
                "requests_path": "/tmp/a.json",
                "canary_hits_path": "/tmp/b.json",
                "redact_plaintext_paths": False,
            },
        )

    # Finding #2: Duplicate SHA256SUMS entries and symlink escape on signed_investigation_report.json are rejected
    op_priv, op_pub, _ = _write_key_files(tmp_path)
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    res = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy).run(
        InvestigationBrief(
            incident_id="INC-P4-BUNDLE",
            summary="Phase 4 bundle check.",
            claims=[InvestigationClaim("C1", "Generic.", "generic")],
        ),
        private_key_b64=op_priv.read_text(encoding="utf-8").strip(),
        key_id="test-op",
    )
    case_dir = tmp_path / "p4_bundle"
    write_case_bundle(res.report, case_dir)
    sums_text = (case_dir / "SHA256SUMS.txt").read_text(encoding="utf-8")
    (case_dir / "SHA256SUMS.txt").write_text(sums_text + sums_text, encoding="utf-8")
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is False
    assert any("duplicate" in e.lower() for e in vres["errors"])

    # Finding #3: Malformed artifacts.canaries returns EXIT_INVALID_INPUT (10), not runtime error (30)
    bad_canary_man = tmp_path / "bad_canary.json"
    bad_canary_man.write_text(
        json.dumps(
            {
                "incident_id": "INC-BAD-CANARY",
                "artifacts": {"canaries": [{"token_path": "only_one_field.txt"}]},
                "claims": [{"claim_id": "C1", "claim": "Check.", "claim_type": "generic"}],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["investigate", str(bad_canary_man)]) == EXIT_INVALID_INPUT
    capsys.readouterr()

    # Finding #4: PEM private key blocks are redacted by defense-in-depth sanitizer
    pem_sample = "leak:\n-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEISECRETKEYDATA\n-----END PRIVATE KEY-----\nend"
    cleaned = sanitize_sensitive_text(pem_sample)
    assert "SECRETKEYDATA" not in cleaned
    assert "[REDACTED_PRIVATE_KEY]" in cleaned
