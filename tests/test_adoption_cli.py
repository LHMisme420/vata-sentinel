"""Tests for --version, keygen, export-demo and SARIF export."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vata_sentinel import __version__
from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, main
from vata_sentinel.reporting import compute_report_sha256, load_public_keys, sign_report
from vata_sentinel.reporting.sarif import SarifExportError, authscan_diff_to_sarif, report_to_sarif

ROOT = Path(__file__).resolve().parents[1]
CI_FIX = ROOT / "tests" / "fixtures" / "ci_authscan"


def _report() -> dict:
    doc = json.loads((ROOT / "demo_output" / "signed_investigation_report.json").read_text(encoding="utf-8"))
    doc.pop("operator_signature", None)
    doc["report_sha256"] = compute_report_sha256(doc)
    return doc


def _write(path: Path, doc) -> Path:
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"vata-sentinel {__version__}"


def test_keygen_creates_private_key_and_usable_keyring(tmp_path, capsys):
    out = tmp_path / "keys"
    assert main(["keygen", "--out-dir", str(out), "--key-id", "operator-1"]) == EXIT_OK
    printed = capsys.readouterr().out
    priv = (out / "operator.key").read_text(encoding="utf-8").strip()
    assert priv not in printed
    if os.name == "posix":
        assert stat.S_IMODE((out / "operator.key").stat().st_mode) == 0o600
    keyring = json.loads((out / "operator.pub.json").read_text(encoding="utf-8"))
    assert list(keyring) == ["operator-1"]
    assert load_public_keys(out / "operator.pub.json") == keyring
    signed = _write(tmp_path / "r.json", sign_report(_report(), priv, "operator-1"))
    assert main(["verify-report", str(signed), "--pub", str(out / "operator.pub.json")]) == EXIT_OK


def test_keygen_keyring_is_accepted_by_gate_action(tmp_path):
    out = tmp_path / "keys"
    assert main(["keygen", "--out-dir", str(out), "--key-id", "reviewer-1"]) == EXIT_OK
    now = datetime.now(timezone.utc).replace(microsecond=0)
    iso = lambda d: d.isoformat().replace("+00:00", "Z")
    scope = {"event_id": "e1", "host": "asset-a", "tenant": "tenant-a", "action": "a1",
             "window_start": iso(now - timedelta(minutes=10)), "window_end": iso(now - timedelta(minutes=5))}
    review = {"schema": "vata-decision-review-v1", "review_id": "r1", "scope": scope, "conclusion": "AUTHORIZED",
              "issued_at": iso(now - timedelta(minutes=1)), "valid_until": iso(now + timedelta(hours=1))}
    priv = (out / "operator.key").read_text(encoding="utf-8").strip()
    alert = _write(tmp_path / "alert.json", scope)
    signed = _write(tmp_path / "review.json", sign_report(review, priv, "reviewer-1"))
    assert main(["gate-action", str(alert), str(signed), "--pub", str(out / "operator.pub.json"), "--decision", "CLOSE"]) == EXIT_OK


def test_keygen_refuses_overwrite_and_bad_ids(tmp_path):
    out = tmp_path / "keys"
    assert main(["keygen", "--out-dir", str(out), "--key-id", "operator-1"]) == EXIT_OK
    before = (out / "operator.key").read_bytes()
    assert main(["keygen", "--out-dir", str(out), "--key-id", "operator-2"]) == EXIT_INVALID_INPUT
    assert (out / "operator.key").read_bytes() == before
    for bad in ("", "has space", "keys"):
        assert main(["keygen", "--out-dir", str(tmp_path / "other"), "--key-id", bad]) == EXIT_INVALID_INPUT
    assert not (tmp_path / "other").exists()


def test_export_demo_copies_dataset_and_refuses_nonempty(tmp_path, demo_dir):
    out = tmp_path / "example"
    assert main(["export-demo", "--out-dir", str(out)]) == EXIT_OK
    assert (out / "incident_manifest.json").read_bytes() == (demo_dir / "incident_manifest.json").read_bytes()
    assert "vata-demo-operator-1" in load_public_keys(out / "keys" / "operator.pub.json")
    assert main(["export-demo", "--out-dir", str(out)]) == EXIT_INVALID_INPUT


def test_report_sarif_maps_each_verdict(tmp_path):
    doc = _report()
    src = _write(tmp_path / "r.json", doc)
    dst = tmp_path / "r.sarif"
    assert main(["export-sarif", str(src), "--out", str(dst)]) == EXIT_OK
    sarif = json.loads(dst.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["properties"]["report_sha256"] == doc["report_sha256"]
    assert run["properties"]["signed"] is False
    levels = {r["properties"]["verdict"]: r["level"] for r in run["results"]}
    assert levels == {"SUPPORTED": "warning", "CONTRADICTED": "error", "NOT_ESTABLISHED": "note"}
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rule_ids and r["locations"] for r in run["results"])


def test_report_sarif_redacts_bearer_values():
    doc = _report()
    secret = "Bearer " + "x" * 32
    doc["qualified_findings"][0]["reasoning"] = f"saw {secret}"
    text = report_to_sarif(doc, "r.json")["runs"][0]["results"][0]["message"]["text"]
    assert "x" * 32 not in text


def test_export_sarif_rejects_invalid_input(tmp_path):
    bad = _write(tmp_path / "bad.json", {"schema_version": "vata-sentinel-report-v1"})
    assert main(["export-sarif", str(bad), "--out", str(tmp_path / "o.sarif")]) == EXIT_INVALID_INPUT
    good = _write(tmp_path / "good.json", _report())
    assert main(["export-sarif", str(good), "--out", str(good)]) == EXIT_INVALID_INPUT
    assert main(["export-sarif", str(tmp_path / "missing.json"), "--out", str(tmp_path / "o.sarif")]) == EXIT_INVALID_INPUT
    with pytest.raises(SarifExportError):
        report_to_sarif({"schema_version": "other"}, "r.json")


def test_explain_authscan_sarif_has_location_and_no_evidence(tmp_path):
    current = CI_FIX / "schema3_static_vuln_exit0.json"
    raw = json.loads(current.read_text(encoding="utf-8"))
    dst = tmp_path / "a.sarif"
    diff = tmp_path / "d.json"
    assert main(["explain-authscan", "--current", str(current), "--out-json", str(diff), "--out-sarif", str(dst)]) == EXIT_OK
    text = dst.read_text(encoding="utf-8")
    result = json.loads(text)["runs"][0]["results"][0]
    assert result["ruleId"] == "A4" and result["level"] == "warning"
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "mcp_handler.py"
    assert loc["region"]["startLine"] == 4
    evidence = str(raw["findings"][0].get("evidence") or "")
    assert evidence and evidence not in text
    again = tmp_path / "b.sarif"
    assert main(["export-sarif", str(diff), "--out", str(again)]) == EXIT_OK
    assert len(json.loads(again.read_text(encoding="utf-8"))["runs"][0]["results"]) == 1


def test_explain_authscan_sarif_is_empty_without_new_findings(tmp_path):
    current = CI_FIX / "schema3_static_vuln_exit0.json"
    dst = tmp_path / "a.sarif"
    assert main(["explain-authscan", "--current", str(current), "--baseline", str(current), "--out-sarif", str(dst)]) == EXIT_OK
    assert json.loads(dst.read_text(encoding="utf-8"))["runs"][0]["results"] == []


def test_authscan_sarif_rejects_mismatched_source(tmp_path):
    current = CI_FIX / "schema3_static_vuln_exit0.json"
    diff = tmp_path / "d.json"
    main(["explain-authscan", "--current", str(current), "--out-json", str(diff)])
    clean = json.loads((CI_FIX / "schema3_static_clean_exit0.json").read_text(encoding="utf-8"))
    with pytest.raises(SarifExportError):
        authscan_diff_to_sarif(json.loads(diff.read_text(encoding="utf-8")), clean)
