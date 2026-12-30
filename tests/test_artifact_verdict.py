from datetime import datetime, timedelta, timezone
import json
import os

import pytest

from vata_sentinel.artifact_verdict import sign_artifact_verdict, verify_artifact_verdict
from vata_sentinel.reporting.signing import generate_ed25519_keypair, sign_report
from vata_sentinel.cli import main

REGISTRY = "https://registry.example.invalid/"
CLAIM = "release-policy-v1"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def inputs(tmp_path):
    artifact = tmp_path / "demo-1.2.4.whl"
    artifact.write_bytes(b"original artifact bytes")
    assessment = tmp_path / "assessment.json"
    assessment.write_text('{"verdict":"SUPPORTED"}')
    secret, pub = generate_ed25519_keypair()
    return artifact, assessment, secret, {"reviewer": pub}


def signed(inputs, verdict="SUPPORTED"):
    artifact, assessment, secret, keys = inputs
    return sign_artifact_verdict(
        artifact, assessment, source_registry=REGISTRY, claim=CLAIM,
        verdict=verdict, valid_until=(NOW + timedelta(hours=1)).isoformat(),
        private_key_b64=secret, key_id="reviewer", now=NOW,
    )


def checked(inputs, record, **kwargs):
    artifact, assessment, _, keys = inputs
    params = dict(expected_registry=REGISTRY, expected_claim=CLAIM,
                  trusted_public_keys=keys, now=NOW)
    params.update(kwargs)
    return verify_artifact_verdict(record, artifact, assessment, **params)


@pytest.mark.parametrize("verdict", ["SUPPORTED", "CONTRADICTED", "NOT_ESTABLISHED"])
def test_matching_binding_preserves_attested_verdict(inputs, verdict):
    result = checked(inputs, signed(inputs, verdict))
    assert result["binding_verdict"] == "SUPPORTED"
    assert result["attested_verdict"] == verdict
    assert result["signature_verified"] is True


@pytest.mark.parametrize("index,reason", [(0, "ARTIFACT_SHA256_MISMATCH"),
                                          (1, "ASSESSMENT_SHA256_MISMATCH")])
def test_same_filename_different_bytes(inputs, index, reason):
    record = signed(inputs)
    inputs[index].write_bytes(b"changed bytes")
    result = checked(inputs, record)
    assert result["binding_verdict"] == "CONTRADICTED"
    assert reason in result["reasons"]
    assert result["attested_verdict"] is None


@pytest.mark.parametrize("kwargs,reason", [
    ({"expected_registry": "https://mirror.example.invalid/"}, "SOURCE_REGISTRY_MISMATCH"),
    ({"expected_registry": "https://registry.example.invalid/other"}, "SOURCE_REGISTRY_MISMATCH"),
    ({"expected_claim": "other-policy"}, "CLAIM_MISMATCH"),
])
def test_wrong_registry_or_claim(inputs, kwargs, reason):
    result = checked(inputs, signed(inputs), **kwargs)
    assert result["binding_verdict"] == "CONTRADICTED"
    assert reason in result["reasons"]
    assert result["attested_verdict"] is None


@pytest.mark.parametrize("field,value", [
    ("verdict", "CONTRADICTED"), ("source_registry", "https://other.invalid"),
    ("artifact_sha256", "0"*64), ("assessment_sha256", "0"*64),
    ("claim", "different"), ("valid_until", "2027-01-01T00:00:00Z"),
])
def test_tampered_record(inputs, field, value):
    record = signed(inputs)
    record[field] = value
    result = checked(inputs, record)
    assert result["binding_verdict"] == "NOT_ESTABLISHED"
    assert not result["signature_verified"]
    assert result["attested_verdict"] is None


def test_untrusted_signer_and_unsigned(inputs):
    record = signed(inputs)
    assert checked(inputs, record, trusted_public_keys={})["binding_verdict"] == "NOT_ESTABLISHED"
    del record["operator_signature"]
    assert checked(inputs, record)["binding_verdict"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("when", [NOW - timedelta(seconds=1), NOW + timedelta(hours=1)])
def test_future_or_expired(inputs, when):
    result = checked(inputs, signed(inputs), now=when)
    assert result["binding_verdict"] == "NOT_ESTABLISHED"
    assert result["attested_verdict"] is None


@pytest.mark.parametrize("registry", ["https://user:pw@registry.invalid/", "https://registry.invalid/?x=1",
                                     "http://registry.invalid", "https://registry.invalid/../other",
                                     "https://*.invalid/", ""])
def test_bad_registry(inputs, registry):
    record = signed(inputs)
    assert checked(inputs, record, expected_registry=registry)["binding_verdict"] == "NOT_ESTABLISHED"
    record["source_registry"] = registry
    record = sign_report(record, inputs[2], "reviewer")
    assert checked(inputs, record)["binding_verdict"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("kind", ["missing", "symlink", "fifo"])
def test_unreadable_or_special_file(inputs, tmp_path, kind):
    record = signed(inputs)
    artifact = inputs[0]
    artifact.unlink()
    if kind == "symlink":
        artifact.symlink_to(inputs[1])
    elif kind == "fifo":
        os.mkfifo(artifact)
    assert checked(inputs, record)["binding_verdict"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("verdict,exit_code", [("SUPPORTED", 0), ("CONTRADICTED", 5), ("NOT_ESTABLISHED", 4)])
def test_cli_roundtrip(inputs, tmp_path, capsys, verdict, exit_code):
    artifact, assessment, secret, keys = inputs
    key = tmp_path / "reviewer.key"
    key.write_text(secret)
    pub = tmp_path / "pub.json"
    pub.write_text(json.dumps(keys))
    record = tmp_path / "record.json"
    args = ["sign-artifact-verdict", str(artifact), str(assessment),
            "--source-registry", REGISTRY, "--claim", CLAIM, "--verdict", verdict,
            "--valid-until", (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),
            "--sign-key", str(key), "--key-id", "reviewer", "--out", str(record)]
    assert main(args) == 0
    capsys.readouterr()
    verify = ["verify-artifact-verdict", str(record), str(artifact), str(assessment),
              "--expected-registry", REGISTRY, "--expected-claim", CLAIM, "--pub", str(pub)]
    assert main(verify) == exit_code
    assert json.loads(capsys.readouterr().out)["attested_verdict"] == verdict
    assert main(args) == 10  # don't overwrite existing record
    artifact.write_bytes(b"replacement")
    assert main(verify) == 5
    assert json.loads(capsys.readouterr().out)["attested_verdict"] is None
