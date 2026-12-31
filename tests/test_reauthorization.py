import copy
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from vata_sentinel.applicability import evaluate_action
from vata_sentinel.cli import main_guarded
from vata_sentinel.reauthorization import evaluate_reauthorization, sign_reauthorization_review, _encode
from vata_sentinel.reporting.signing import generate_ed25519_keypair, sign_report


@pytest.fixture
def sample():
    now = datetime.now(timezone.utc)
    def ts(seconds):
        return (now + timedelta(seconds=seconds)).isoformat()
    sk = mldsa.MLDSA65PrivateKey.generate()
    policy = {"schema": "vata-pq-reauthorization-policy-v1",
              "recovery_epoch": ts(-300),
              "reviewer_keys": {"pq": _encode(sk.public_key().public_bytes_raw())},
              "max_review_age_seconds": 120, "max_evidence_age_seconds": 120}
    alert = {"event_id": "e", "host": "h", "tenant": "t", "action": "a",
             "window_start": ts(-600), "window_end": ts(-500)}
    body = {"schema": "vata-decision-review-v2", "review_id": "new-review",
            "scope": dict(alert), "conclusion": "AUTHORIZED", "issued_at": ts(-10),
            "evidence_observed_at": ts(-20), "valid_until": ts(60)}
    def sign(**changes):
        return sign_reauthorization_review(dict(body, **changes), sk, "pq", policy)
    def run(review, decision="CLOSE", config=None, scope=None, at=None):
        return evaluate_reauthorization(alert if scope is None else scope,
             review, decision, policy if config is None else config, now=at or now)
    return now, ts, sk, policy, alert, body, sign, run


@pytest.mark.parametrize("decision,conclusion", [("CLOSE", "AUTHORIZED"), ("CONTAIN", "UNAUTHORIZED")])
def test_recovery_positive(sample, decision, conclusion):
    now, ts, sk, policy, alert, body, sign, run = sample
    review = sign(conclusion=conclusion)
    result = run(review, decision)
    assert result["allowed"] and result["recovery"]["signature_verified"]
    assert not result["recovery"]["legacy_signatures_trusted"]
    assert result["freshness"]["status"] == "CURRENT"
    assert not evaluate_action(alert, review, decision, policy["reviewer_keys"], now=now)["allowed"]


@pytest.mark.parametrize("field", ["event_id", "host", "tenant", "action", "window_start", "window_end"])
@pytest.mark.parametrize("decision,conclusion", [("CLOSE", "AUTHORIZED"), ("CONTAIN", "UNAUTHORIZED")])
def test_scope_mismatch(sample, field, decision, conclusion):
    _, ts, _, _, alert, _, sign, run = sample
    scope = dict(alert)
    scope[field] = {"window_start": ts(-550), "window_end": ts(-550)}.get(field, "wrong")
    assert not run(sign(scope=scope, conclusion=conclusion), decision)["allowed"]


def test_no_legacy_fallback(sample):
    now, _, _, policy, alert, body, sign, run = sample
    old, pub = generate_ed25519_keypair()
    legacy = sign_report(body, old, "pq")
    assert evaluate_action(alert, legacy, "CLOSE", {"pq": pub}, now=now)["allowed"]
    assert not run(legacy)["allowed"]
    assert not run(sign(), config=dict(policy, reviewer_keys={"pq": pub}))["allowed"]


@pytest.mark.parametrize("field,value", [("alg", "ed25519"), ("key_id", "unknown"),
    ("public_key", "fake"), ("sig", "bad"), ("signed_sha256", "bad")])
def test_bad_envelope(sample, field, value):
    *_, sign, run = sample
    review = sign()
    review["operator_signature"][field] = value
    assert not run(review)["allowed"]


def test_hash_and_claim_tampering(sample):
    *_, sign, run = sample
    review = sign()
    review["conclusion"] = "UNAUTHORIZED"
    assert not run(review, "CONTAIN")["allowed"]
    assert not run(sign(), "CONTAIN")["allowed"]
    assert not run(sign(), "INVESTIGATE")["allowed"]


def test_policy_change_and_untrusted_key(sample):
    _, ts, _, policy, _, _, sign, run = sample
    review = sign()
    for config in (dict(policy, recovery_epoch=ts(-301)),
                   dict(policy, max_review_age_seconds=121),
                   dict(policy, reviewer_keys={"pq": _encode(mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw())}),
                   dict(policy, reviewer_keys={}), dict(policy, max_evidence_age_seconds=True)):
        assert not run(review, config=config)["allowed"]


def test_post_epoch_and_freshness(sample):
    now, ts, _, policy, alert, body, sign, run = sample
    for updates in ({"evidence_observed_at": ts(-301)}, {"issued_at": ts(-301), "evidence_observed_at": ts(-302)},
                    {"evidence_observed_at": ts(-120)}, {"issued_at": ts(-120), "evidence_observed_at": ts(-120)},
                    {"valid_until": ts(0)}, {"issued_at": ts(1)}, {"evidence_observed_at": ts(1)}):
        assert not run(sign(**updates))["allowed"]
    assert not run(sign(), at=now-timedelta(seconds=301))["allowed"]
    # The reviewed interval cannot end after the claimed observation.
    review = sign(scope=dict(alert, window_end=ts(-15)))
    assert "EVIDENCE_PRECEDES_REVIEW_WINDOW_END" in run(review)["reasons"]


def test_missing_runtime_fails_closed(sample):
    *_, sign, run = sample
    review = sign()
    with patch.object(mldsa.MLDSA65PublicKey, "from_public_bytes", side_effect=ImportError):
        result = run(review)
    assert not result["allowed"]
    assert "ML_DSA_UNAVAILABLE" in result["reasons"]


def test_signing_refuses_existing_envelopes_and_wrong_key(sample):
    _, _, _, policy, _, body, sign, _ = sample
    with pytest.raises(ValueError):
        sign_reauthorization_review(body, mldsa.MLDSA65PrivateKey.generate(), "pq", policy)
    with pytest.raises(ValueError):
        sign_reauthorization_review(sign(), mldsa.MLDSA65PrivateKey.generate(), "pq", policy)


def test_cli_end_to_end(sample, tmp_path, capsys):
    _, _, _, policy, alert, _, sign, _ = sample
    for name, value in (("alert", alert), ("review", sign()), ("policy", policy)):
        (tmp_path/name).write_text(json.dumps(value))
    args = ["gate-reauthorize", str(tmp_path/"alert"), str(tmp_path/"review"),
            "--policy", str(tmp_path/"policy"), "--decision", "CLOSE"]
    assert main_guarded(args) == 0
    assert json.loads(capsys.readouterr().out)["allowed"]
    review = sign()
    review["operator_signature"]["sig"] = "bad"
    (tmp_path/"review").write_text(json.dumps(review))
    assert main_guarded(args) != 0
    assert not json.loads(capsys.readouterr().out)["allowed"]
    (tmp_path/"policy").write_text('{"schema":"one","schema":"two"}')
    assert main_guarded(args) != 0
