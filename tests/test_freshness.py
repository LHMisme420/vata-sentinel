"""Regression tests for policy-controlled, signed evidence observation timestamps."""
import json
from datetime import datetime, timedelta
from unittest.mock import patch

import unittest
import test_applicability as action_tests
import test_overrides as override_tests
from vata_sentinel.applicability import evaluate_action
from vata_sentinel.cli import main_guarded
from vata_sentinel.overrides import override_metrics


def policy(review=600, evidence=600):
    return {"schema": "vata-evidence-freshness-v1",
            "max_review_age_seconds": review, "max_evidence_age_seconds": evidence}


class FreshnessTests(unittest.TestCase):
    setUp = action_tests.ApplicabilityTests.setUp
    ts = action_tests.ApplicabilityTests.ts
    review = action_tests.ApplicabilityTests.review
    def evaluate(self, review, config, decision="CLOSE", now=None):
        return evaluate_action(self.alert, review, decision, self.keys,
                               now=now or self.now, freshness_policy=config)

    def v2(self, decision="CLOSE", **kw):
        return self.review(decision, **dict({"schema": "vata-decision-review-v2",
                            "evidence_observed_at": self.ts(-4)}, **kw))

    def test_current_both_directions(self):
        for decision in ("CLOSE", "CONTAIN"):
            result = self.evaluate(self.v2(decision), policy(), decision)
            self.assertTrue(result["allowed"])
            self.assertEqual(result["freshness"]["status"], "CURRENT")
            self.assertEqual(result["freshness"]["evidence_age_seconds"], 240)
            self.assertEqual(len(result["freshness"]["policy_sha256"]), 64)

    def test_stale_observation_not_refreshed_by_new_signature(self):
        result = self.evaluate(self.v2(evidence_observed_at=self.ts(-60)), policy())
        self.assertFalse(result["allowed"])
        self.assertIn("EVIDENCE_AGE_OUTSIDE_POLICY", result["reasons"])
        self.assertEqual(result["freshness"]["status"], "UNVERIFIED")

    def test_expiry_boundary_and_review_age(self):
        self.assertTrue(self.evaluate(self.v2(), policy(evidence=241))["allowed"])
        self.assertFalse(self.evaluate(self.v2(), policy(evidence=240))["allowed"])
        self.assertIn("REVIEW_AGE_OUTSIDE_POLICY",
                      self.evaluate(self.v2(), policy(review=180))["reasons"])
        self.assertFalse(self.evaluate(self.v2(valid_until=self.ts(-1)), policy())["allowed"])

    def test_legacy_missing_observation(self):
        self.assertTrue(self.evaluate(self.review(), None)["allowed"])
        result = self.evaluate(self.review(), policy())
        self.assertFalse(result["allowed"])
        self.assertIn("EVIDENCE_OBSERVATION_TIME_UNVERIFIED", result["reasons"])

    def test_time_and_signature_validation(self):
        for observed in (self.ts(1), "unknown", None, "2026-12-27T00:00:00"):
            self.assertFalse(self.evaluate(self.v2(evidence_observed_at=observed), policy())["allowed"])
        changed = self.v2()
        changed["evidence_observed_at"] = self.ts(-3)
        self.assertEqual(self.evaluate(changed, policy())["status"], "VERIFICATION_FAILED")

    def test_invalid_policies_fail_closed(self):
        for config in ({}, policy(review=True), policy(evidence=0), policy(evidence=-1),
                       policy(review=1.5), dict(policy(), typo=1), "not a policy"):
            self.assertEqual(self.evaluate(self.v2(), config)["status"], "INVALID_INPUT")

    def test_cli_config_is_enforced(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            for n, obj in (("alert", self.alert), ("review", self.v2()), ("keys", self.keys),
                           ("policy", policy(evidence=1))):
                (p/n).write_text(json.dumps(obj))
            args = ["gate-action", str(p/"alert"), str(p/"review"), "--pub", str(p/"keys"),
                    "--decision", "CLOSE", "--freshness-policy", str(p/"policy")]
            self.assertEqual(main_guarded(args), 4)
            (p/"policy").write_text(json.dumps(policy()))
            self.assertEqual(main_guarded(args), 0)
            (p/"policy").write_text('{"schema":"vata-evidence-freshness-v1","max_review_age_seconds":3,"max_review_age_seconds":30}')
            self.assertEqual(main_guarded(args), 10)


class FreshnessOverrideTests(unittest.TestCase):
    setUp = override_tests.OverrideTests.setUp
    ts = override_tests.OverrideTests.ts
    sign = override_tests.OverrideTests.sign
    run_gate = override_tests.OverrideTests.run_gate
    def configured_review(self):
        body = {k: v for k, v in self.review.items() if k not in ("report_sha256", "operator_signature")}
        self.review = self.sign("review", dict(body, schema="vata-decision-review-v2",
                                               evidence_observed_at=self.ts(-7)))
        self.bind["review_sha256"] = self.review["report_sha256"]
        self.grant = self.sign("override", dict(self.grant_body, **self.bind))
        self.access = self.sign("access", dict(self.access_body, **self.bind))

    def test_stale_review_cannot_be_overridden_or_consumed(self):
        self.configured_review()
        r = self.run_gate(freshness_policy=policy(evidence=420))
        self.assertFalse(r["allowed"])
        self.assertEqual(r["freshness"]["status"], "UNVERIFIED")
        self.assertEqual(override_metrics(self.ledger)["unique_eligible_approvals"], 0)
        self.assertTrue(self.run_gate(freshness_policy=policy())["allowed"])

    def test_recheck_after_ledger_lock(self):
        self.configured_review()
        class Clock(datetime):
            reads = iter((self.now, self.now + timedelta(seconds=2)))
            @classmethod
            def now(cls, tz=None):
                return next(cls.reads)
        with patch("vata_sentinel.overrides.datetime", Clock):
            r = self.run_gate(now=None, freshness_policy=policy(evidence=421))
        self.assertEqual(r["reason"], "PERMISSION_EXPIRED_WHILE_WAITING")
        self.assertEqual(r["freshness"]["status"], "UNVERIFIED")
        self.assertEqual(override_metrics(self.ledger)["unique_eligible_approvals"], 0)
