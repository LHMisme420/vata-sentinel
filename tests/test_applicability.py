import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from vata_sentinel.applicability import evaluate_action, read_gate_json
from vata_sentinel.cli import main_guarded
from vata_sentinel.reporting.signing import generate_ed25519_keypair, sign_report


class ApplicabilityTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.private, public = generate_ed25519_keypair()
        self.keys = {"reviewer": public}
        self.alert = {
            "event_id": "incident-1", "host": "host-a", "tenant": "tenant-a",
            "action": "deployment-7",
            "window_start": self.ts(-5), "window_end": self.ts(-4),
        }

    def ts(self, minutes):
        return (self.now + timedelta(minutes=minutes)).isoformat()

    def review(self, decision="CLOSE", **changes):
        payload = {
            "schema": "vata-decision-review-v1",
            "review_id": "review-1", "scope": copy.deepcopy(self.alert),
            "conclusion": {"CLOSE": "AUTHORIZED", "CONTAIN": "UNAUTHORIZED"}[decision],
            "issued_at": self.ts(-3), "valid_until": self.ts(10),
        }
        payload.update(changes)
        return sign_report(payload, self.private, "reviewer")

    def gate(self, review, decision="CLOSE", alert=None, keys=None):
        return evaluate_action(self.alert if alert is None else alert,
                               review, decision, self.keys if keys is None else keys,
                               now=self.now)

    def test_matched_both_directions(self):
        for decision in ("CLOSE", "CONTAIN"):
            with self.subTest(decision=decision):
                result = self.gate(self.review(decision), decision)
                self.assertTrue(result["allowed"])
                self.assertEqual(result["status"], "ALLOW")
                self.assertEqual(len(result["alert_sha256"]), 64)

    def test_all_scope_mismatches_both_directions(self):
        for decision in ("CLOSE", "CONTAIN"):
            for dimension in ("event_id", "host", "tenant", "action", "window_start", "window_end"):
                with self.subTest(decision=decision, dimension=dimension):
                    scope = dict(self.alert)
                    scope[dimension] = {
                        "window_start": self.ts(-4.5),
                        "window_end": self.ts(-4.5),
                    }.get(dimension, "different")
                    result = self.gate(self.review(decision, scope=scope), decision)
                    self.assertEqual(result["status"], "REVIEW_REQUIRED")
                    self.assertFalse(result["allowed"])

    def test_coverage_includes_interval(self):
        self.assertTrue(self.gate(self.review(scope=dict(
            self.alert, window_start=self.ts(-10), window_end=self.ts(-2))))["allowed"])

    def test_equivalent_timezone(self):
        scope = dict(self.alert, window_start=datetime.fromisoformat(
            self.alert["window_start"]).astimezone(timezone(timedelta(hours=-5))).isoformat())
        self.assertTrue(self.gate(self.review(scope=scope))["allowed"])

    def test_untrusted_tampered_unsigned(self):
        signed = self.review()
        _, other_pub = generate_ed25519_keypair()
        self.assertEqual(self.gate(signed, keys={"reviewer": other_pub})["status"],
                         "VERIFICATION_FAILED")
        signed["scope"]["tenant"] = "changed"
        self.assertEqual(self.gate(signed)["status"], "VERIFICATION_FAILED")
        self.assertEqual(self.gate({})["status"], "VERIFICATION_FAILED")

    def test_invalid_signature(self):
        signed = self.review()
        sig = signed["operator_signature"]
        sig["sig"] = ("A" if sig["sig"][0] != "A" else "B") + sig["sig"][1:]
        self.assertEqual(self.gate(signed)["status"], "VERIFICATION_FAILED")

    def test_review_freshness_and_wrong_conclusion(self):
        for review in (
            self.review(valid_until=self.ts(-1)),
            self.review(issued_at=self.ts(1)),
            self.review("CONTAIN"),
        ):
            self.assertEqual(self.gate(review)["status"], "REVIEW_REQUIRED")

    def test_missing_wildcard_unknown_fields(self):
        for alert in ({}, dict(self.alert, host="*"), dict(self.alert, confidence=1)):
            self.assertEqual(self.gate(self.review(), alert=alert)["status"], "INVALID_INPUT")
        self.assertEqual(self.gate(self.review(scope=dict(self.alert, host="*")))["status"],
                         "VERIFICATION_FAILED")

    def test_investigate_never_grants_action(self):
        result = self.gate({}, "INVESTIGATE")
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertFalse(result["allowed"])

    def test_duplicate_json_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text('{"host":"a","host":"b"}')
            with self.assertRaises(ValueError):
                read_gate_json(path)

    def test_cli_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, obj in (("alert", self.alert), ("review", self.review()),
                              ("keys", self.keys)):
                (root / name).write_text(json.dumps(obj))
            args = ["gate-action", str(root / "alert"), str(root / "review"),
                    "--pub", str(root / "keys"), "--decision"]
            self.assertEqual(main_guarded(args + ["CLOSE"]), 0)
            self.assertEqual(main_guarded(args + ["CONTAIN"]), 4)
            (root / "review").write_text("{}")
            self.assertEqual(main_guarded(args + ["CLOSE"]), 20)
            (root / "alert").write_text('{"a":1,"a":2}')
            self.assertEqual(main_guarded(args + ["CLOSE"]), 10)


if __name__ == "__main__":
    unittest.main()
