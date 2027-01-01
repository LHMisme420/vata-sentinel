"""Synthetic unit controls for closure policy; no affected software is used."""
import json
import hashlib
from datetime import datetime, timezone

import pytest

from vata_sentinel.artifact_verdict import sign_artifact_verdict
from vata_sentinel.remediation import evaluate_remediation, ROLES
from vata_sentinel.reporting.signing import generate_ed25519_keypair, canonical_json_bytes
from vata_sentinel.patched_verification import sign_patched_verdict, CHECK_SCHEMA

NOW = datetime(2026, 12, 31, tzinfo=timezone.utc)
EXPIRY = "2027-01-02T00:00:00Z"

@pytest.fixture(params=["CVE", "GHSA"])
def case(tmp_path, request):
    def write(name, data):
        p = tmp_path / name
        p.write_text(json.dumps(data))
        return p
    identifier = "CVE-2026-99999" if request.param == "CVE" else "GHSA-xxxx-vvvv-wwww"
    id_field = "cve_id" if request.param == "CVE" else "ghsa_id"
    metadata = ({"cveMetadata": {"cveId": identifier, "state": "PUBLISHED"}}
                if request.param == "CVE" else
                {"ghsa_id": identifier, "cve_id": None, "type": "reviewed",
                 "published_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-02T00:00:00Z",
                 "withdrawn_at": None, "identifiers": [{"type": "GHSA", "value": identifier}]})
    adv = write("advisory.json", metadata)
    artifact = tmp_path / "artifact"
    artifact.write_bytes(b"synthetic inert artifact")
    kwargs = dict(registry="https://example.invalid",
                  repo="https://git.example.invalid/repo", deployment="lab-1", artifact=artifact, now=NOW)
    kwargs[id_field] = identifier
    draft = evaluate_remediation(adv, **kwargs)
    receipts, keys, private = {}, {}, {}
    for role in ROLES:
        sk, pk = generate_ed25519_keypair()
        private[role] = sk
        keys[role] = {role: pk}
        evidence = write(role + "-evidence.json", {"synthetic": role})
        claim = draft["checks"][role]["expected_claim"]
        if role == "patched_artifact":
            check = {"schema": CHECK_SCHEMA, "c1": {"artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "artifact_digest_original": None}, "expected_registry": kwargs["registry"],
                "advisory_id": identifier, "evidence_sha256": hashlib.sha256(canonical_json_bytes(json.loads(evidence.read_text()))).hexdigest(),
                "advisory_sha256": "a"*64, "patched_verdict": "PATCHED_SUPPORTED", "pr12_verdict": "SUPPORTED",
                "expected_repo": kwargs["repo"], "c2": {"source_commit": "a"*40},
                "c3": {"fix_commit": "b"*40}, "evidence_class": "E2"}
            rec = sign_patched_verdict(check, claim=claim, valid_until=EXPIRY,
                private_key_b64=sk, key_id=role, issued_at=NOW.isoformat())
        else:
            rec = sign_artifact_verdict(artifact, evidence, source_registry=kwargs["registry"],
                claim=claim, verdict="SUPPORTED", valid_until=EXPIRY,
                private_key_b64=sk, key_id=role, now=NOW)
        receipts[role] = (write(role+".json", rec), evidence)
    return adv, kwargs, receipts, keys, private

def run(case, **changes):
    adv, kw, receipts, keys, _ = case
    return evaluate_remediation(adv, **(kw | {"receipts": receipts, "keys": keys} | changes))

def test_complete(case):
    assert run(case)["closure_eligible"] is True

@pytest.mark.parametrize("role", ROLES)
def test_missing(case, role):
    assert run(case, receipts={k:v for k,v in case[2].items() if k != role})["closure_eligible"] is False

def test_advisory_only(case):
    assert run(case, artifact=None, deployment=None, receipts={}, keys={})["remediation_verdict"] == "NOT_ESTABLISHED"

def test_different_deployment(case):
    assert not run(case, deployment="other")["closure_eligible"]

def test_changed_advisory(case):
    case[0].write_text(json.dumps(json.loads(case[0].read_text()) | {"revision": 2}))
    assert not run(case)["closure_eligible"]

def test_changed_artifact(case):
    case[1]["artifact"].write_bytes(b"different")
    assert run(case)["remediation_verdict"] == "CONTRADICTED"

@pytest.mark.parametrize("role", ROLES)
def test_changed_evidence(case, role):
    case[2][role][1].write_text('{"changed":true}')
    assert run(case)["remediation_verdict"] == "CONTRADICTED"

def test_expired(case):
    assert not run(case, now=datetime(2027, 1, 3, tzinfo=timezone.utc))["closure_eligible"]

def test_untrusted(case):
    assert not run(case, keys={})["closure_eligible"]

def test_shared_key(case):
    _, kw, receipts, keys, private = case
    role = "deployment_binding"
    p, e = receipts[role]
    rec = sign_artifact_verdict(kw["artifact"], e, source_registry=kw["registry"],
        claim=json.loads(p.read_text())["claim"], verdict="SUPPORTED", valid_until=EXPIRY,
        private_key_b64=private["independent_review"], key_id=role, now=NOW)
    p.write_text(json.dumps(rec))
    keys[role] = {role: keys["independent_review"]["independent_review"]}
    assert "REVIEW_ROLES_SHARE_SIGNING_KEY" in run(case)["reasons"]

def test_same_evidence(case):
    _, kw, receipts, _, private = case
    role = "deployment_binding"
    p, e = receipts[role]
    e.write_bytes(receipts["independent_review"][1].read_bytes())
    rec = sign_artifact_verdict(kw["artifact"], e, source_registry=kw["registry"],
        claim=json.loads(p.read_text())["claim"], verdict="SUPPORTED", valid_until=EXPIRY,
        private_key_b64=private[role], key_id=role, now=NOW)
    p.write_text(json.dumps(rec))
    assert "REVIEW_ROLES_SHARE_EVIDENCE_BYTES" in run(case)["reasons"]

def test_explicit_contradiction(case):
    _, kw, receipts, _, private = case
    role = "independent_review"
    p, e = receipts[role]
    rec = sign_artifact_verdict(kw["artifact"], e, source_registry=kw["registry"],
        claim=json.loads(p.read_text())["claim"], verdict="CONTRADICTED", valid_until=EXPIRY,
        private_key_b64=private[role], key_id=role, now=NOW)
    p.write_text(json.dumps(rec))
    assert run(case)["remediation_verdict"] == "CONTRADICTED"

def test_ghsa_rejects_invalid_metadata(tmp_path):
    ghsa = "GHSA-xxxx-vvvv-wwww"
    valid = {"ghsa_id": ghsa, "cve_id": None, "type": "reviewed",
             "published_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-02T00:00:00Z",
             "withdrawn_at": None, "identifiers": [{"type": "GHSA", "value": ghsa}],
             "source_code_location": "https://github.com/example/project"}
    path = tmp_path / "advisory.json"
    kw = {"ghsa_id": ghsa, "registry": "https://pypi.org", "repo": valid["source_code_location"], "now": NOW}
    path.write_text(json.dumps(valid))
    result = evaluate_remediation(path, **kw)
    assert result["scope"]["ghsa_id"] == ghsa
    assert result["advisory_updated_at"] == valid["updated_at"]
    assert result["remediation_verdict"] == "NOT_ESTABLISHED"
    for edit in (
        {"ghsa_id": "GHSA-xxxx-vvvv-2222"},
        {"type": "unreviewed"},
        {"withdrawn_at": "2026-12-03T00:00:00Z"},
        {"published_at": None},
        {"updated_at": "2026-11-01T00:00:00Z"},
        {"updated_at": "2027-01-01T00:00:00Z"},
        {"identifiers": []},
        {"identifiers": [{"type": "GHSA", "value": "GHSA-xxxx-vvvv-2222"}]},
        {"identifiers": valid["identifiers"] * 2},
        {"source_code_location": "https://github.com/example/other"},
    ):
        path.write_text(json.dumps(valid | edit))
        with pytest.raises(ValueError):
            evaluate_remediation(path, **kw)
    path.write_text(json.dumps({k:v for k,v in valid.items() if k != "withdrawn_at"}))
    with pytest.raises(ValueError):
        evaluate_remediation(path, **kw)
    path.write_text(json.dumps(valid))
    with pytest.raises(ValueError):
        evaluate_remediation(path, **kw, cve_id="CVE-2026-99999")
    with pytest.raises(ValueError):
        evaluate_remediation(path, **(kw | {"ghsa_id": None}))


def test_scope_keeps_legacy_cve_claim_identity(case):
    adv, kw, _, _, _ = case
    result = run(case)
    id_field = "cve_id" if "cve_id" in kw else "ghsa_id"
    expected = {id_field: kw[id_field], "advisory_sha256": hashlib.sha256(adv.read_bytes()).hexdigest(),
                "registry": kw["registry"], "repo": kw["repo"], "deployment": kw["deployment"]}
    assert result["scope"] == expected
    digest = hashlib.sha256(canonical_json_bytes(expected)).hexdigest()
    assert result["checks"]["patched_artifact"]["expected_claim"] == f"remediation-v1:{digest}:patched_artifact"
