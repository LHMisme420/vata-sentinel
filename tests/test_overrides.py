import copy
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from vata_sentinel.cli import main_guarded
from vata_sentinel.overrides import initialize_ledger, evaluate_override, override_metrics
from vata_sentinel.reporting.signing import (
    canonical_json_bytes, generate_ed25519_keypair, sha256_hex, sign_report,
)


class OverrideTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ledger = self.root / "ledger.db"
        initialize_ledger(self.ledger)
        self.now = datetime.now(timezone.utc)
        self.private = {}
        self.keys = {}
        for role in ("review", "override", "access"):
            sk, pk = generate_ed25519_keypair()
            self.private[role], self.keys[role] = sk, {role: pk}
        self.alert = {"event_id": "incident-1", "host": "h", "tenant": "t",
                      "action": "operation-abc", "window_start": self.ts(-8),
                      "window_end": self.ts(-7)}
        self.review = self.sign("review", {"schema": "vata-decision-review-v1",
            "review_id": "review-1", "scope": self.alert, "conclusion": "AUTHORIZED",
            "issued_at": self.ts(-6), "valid_until": self.ts(10)})
        self.evidence = b"approved evidence packet"
        self.digest = sha256_hex(self.evidence)
        self.bind = {"override_id": "override-1",
                     "alert_sha256": sha256_hex(canonical_json_bytes(self.alert)),
                     "review_sha256": self.review["report_sha256"],
                     "decision": "CLOSE", "evidence_sha256": self.digest}
        self.grant_body = {"schema": "vata-single-use-override-v1", **self.bind,
                           "reason": "Approved workflow hold exception",
                           "issued_at": self.ts(-2), "valid_until": self.ts(5)}
        self.access_body = {"schema": "vata-evidence-access-v1", **self.bind,
                            "reviewer_key_id": "override", "opened_at": self.ts(-3)}
        self.grant = self.sign("override", self.grant_body)
        self.access = self.sign("access", self.access_body)

    def ts(self, minutes):
        return (self.now + timedelta(minutes=minutes)).isoformat()

    def sign(self, role, body):
        return sign_report(body, self.private[role], role)

    def run_gate(self, **changes):
        args = dict(alert=self.alert, review=self.review, decision="CLOSE",
                    grant=self.grant, access=self.access, evidence_sha256=self.digest,
                    reviewer_keys=self.keys["review"], override_keys=self.keys["override"],
                    access_keys=self.keys["access"], ledger=self.ledger, now=self.now)
        args.update(changes)
        return evaluate_override(**args)

    def test_allow_once_and_persistence(self):
        self.assertTrue(self.run_gate()["allowed"])
        self.assertEqual(self.run_gate()["reason"], "OVERRIDE_ALREADY_EVALUATED")
        self.assertEqual(override_metrics(self.ledger)["unique_eligible_approvals"], 1)
        self.assertEqual(override_metrics(self.ledger)["disposition_counts"], {"CONSUMED": 1})

    def test_concurrent_replay(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            rs = list(pool.map(lambda _: self.run_gate(), range(8)))
        self.assertEqual(sum(r["allowed"] for r in rs), 1)
        self.assertEqual(override_metrics(self.ledger)["unique_eligible_approvals"], 1)

    def test_missing_access_denied_counted_once(self):
        self.assertEqual(self.run_gate(access=None)["evidence_access"], "NO_VERIFIED_ACCESS")
        self.assertFalse(self.run_gate()["allowed"])
        m = override_metrics(self.ledger)
        self.assertEqual(m["without_verified_access"], 1)
        self.assertEqual(m["without_verified_access_rate"], 1.0)
        self.assertEqual(m["disposition_counts"], {"DENIED": 1})

    def test_access_wrong_bindings(self):
        for field, value in (("reviewer_key_id", "someone-else"),
                             ("evidence_sha256", "0"*64), ("override_id", "other"),
                             ("alert_sha256", "0"*64), ("decision", "CONTAIN"),
                             ("opened_at", self.ts(-1))):
            with self.subTest(field=field):
                ledger = self.root / (field + ".db")
                initialize_ledger(ledger)
                a = self.sign("access", dict(self.access_body, **{field: value}))
                r = self.run_gate(access=a, ledger=ledger)
                self.assertFalse(r["allowed"])
                self.assertEqual(r["evidence_access"], "INVALID_ACCESS_EVIDENCE")

    def test_scope_mismatch_cannot_override(self):
        self.assertEqual(self.run_gate(alert=dict(self.alert, host="wrong"))["reason"], "HARD_GATE_DENIED")

    def test_conflicting_decision_cannot_override(self):
        self.assertEqual(self.run_gate(decision="CONTAIN")["reason"], "HARD_GATE_DENIED")

    def test_wrong_grant_binding(self):
        for field in ("alert_sha256", "review_sha256", "evidence_sha256", "decision"):
            g = self.sign("override", dict(self.grant_body, **{field: "wrong"}))
            self.assertFalse(self.run_gate(grant=g)["allowed"])

    def test_expired_future_and_excessive_ttl(self):
        for changes in ({"valid_until": self.ts(-1)}, {"issued_at": self.ts(1)},
                        {"valid_until": self.ts(30)}):
            self.assertFalse(self.run_gate(grant=self.sign("override", dict(self.grant_body, **changes)))["allowed"])

    def test_modified_signature(self):
        grant = copy.deepcopy(self.grant)
        grant["reason"] = "changed"
        self.assertEqual(self.run_gate(grant=grant)["status"], "VERIFICATION_FAILED")

    def test_tampered_access(self):
        access = copy.deepcopy(self.access)
        access["opened_at"] = self.ts(-4)
        self.assertFalse(self.run_gate(access=access)["allowed"])

    def test_roles_separate_even_key_alias(self):
        self.assertEqual(self.run_gate(access_keys={"alias": self.keys["override"]["override"]})["reason"],
                         "KEY_ROLES_NOT_SEPARATE")

    def test_missing_ledger_not_created(self):
        path = self.root / "missing.db"
        self.assertEqual(self.run_gate(ledger=path)["status"], "LEDGER_ERROR")
        self.assertFalse(path.exists())

    def test_reinitialization_refused(self):
        self.assertTrue(self.run_gate()["allowed"])
        with self.assertRaises(FileExistsError):
            initialize_ledger(self.ledger)
        self.assertFalse(self.run_gate()["allowed"])

    def test_cli(self):
        for name, obj in (("alert", self.alert), ("review", self.review),
                          ("grant", self.grant), ("access", self.access),
                          ("pub", self.keys["review"]), ("opub", self.keys["override"]),
                          ("apub", self.keys["access"])):
            (self.root/name).write_text(json.dumps(obj))
        (self.root/"evidence").write_bytes(self.evidence)
        path = lambda n: str(self.root/n)
        args = ["gate-override", path("alert"), path("review"), path("grant"),
                path("evidence"), "--pub", path("pub"), "--override-pub", path("opub"),
                "--access-pub", path("apub"), "--ledger", str(self.ledger),
                "--access", path("access"), "--decision", "CLOSE"]
        self.assertEqual(main_guarded(args), 0)
        self.assertEqual(main_guarded(args), 4)
        self.assertEqual(main_guarded(["override-metrics", str(self.ledger)]), 0)


if __name__ == "__main__":
    unittest.main()
