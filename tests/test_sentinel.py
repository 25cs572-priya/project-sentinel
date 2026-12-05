"""Run:  python -m unittest discover -s tests -v"""
import json
import unittest

from sentinel import rca
from sentinel.engine import Engine
from sentinel.llm import LLMClient


def engine(**kw):
    kw.setdefault("llm", LLMClient(api_key=""))
    return Engine(seed=3, persist=False, rca_async=False, **kw)


def run_until_done(e, limit=150, auto_approve=False):
    for _ in range(limit):
        e.tick()
        if auto_approve:
            for i in e.incidents.values():
                if i["status"] == "awaiting_approval":
                    e.approve(i["id"])
        if e.incidents and all(i["status"] in ("resolved", "escalated", "merged") for i in e.incidents.values()):
            return


class Tests(unittest.TestCase):
    def test_no_false_positives(self):
        e = engine()
        for _ in range(400):
            e.tick()
        self.assertEqual(len(e.incidents), 0)

    def test_autonomous_heal_low_risk(self):
        e = engine()
        e.inject("traffic_spike", "orders")
        run_until_done(e)
        inc = next(iter(e.incidents.values()))
        self.assertEqual(inc["status"], "resolved")
        self.assertFalse(inc["human_touch"])
        self.assertEqual(inc["rca"]["root_cause_service"], "orders")

    def test_high_risk_needs_approval(self):
        e = engine()
        e.inject("bad_deploy", "payments")
        for _ in range(60):
            e.tick()
        inc = next(iter(e.incidents.values()))
        self.assertEqual(inc["status"], "awaiting_approval")          # nothing executed without a human
        self.assertTrue(all(a["executed_tick"] is None for a in e.actions.values()))
        e.approve(inc["id"])
        run_until_done(e)
        self.assertEqual(inc["status"], "resolved")

    def test_reject_then_failed_verification_then_escalate(self):
        e = engine()
        e.inject("bad_deploy", "payments")
        for _ in range(60):
            e.tick()
        inc = next(iter(e.incidents.values()))
        e.reject(inc["id"])                                            # operator refuses the rollback
        run_until_done(e)                                              # fallback restart cannot fix a bad build
        acts = [a["action"] + ":" + a["status"] for a in e.actions.values()]
        self.assertIn("restart_service:failed", acts)
        self.assertEqual(inc["status"], "escalated")

    def test_two_overlapping_faults_both_healed(self):
        e = engine()
        e.inject("cache_down", "cache")
        e.inject("bad_deploy", "payments")
        run_until_done(e, 200, auto_approve=True)
        done = {(a["action"], a["target"]) for a in e.actions.values() if a["status"] == "succeeded"}
        self.assertEqual(done, {("restart_service", "cache"), ("rollback_deployment", "payments")})
        self.assertEqual(len(e.det.active), 0)

    def test_observe_mode_never_acts(self):
        e = engine(mode="observe")
        e.inject("cache_down", "cache")
        run_until_done(e, 80)
        self.assertTrue(all(a["executed_tick"] is None for a in e.actions.values()))
        self.assertEqual(next(iter(e.incidents.values()))["status"], "escalated")

    def test_undo_scale(self):
        e = engine()
        e.inject("traffic_spike", "orders")
        run_until_done(e)
        act = next(a for a in e.actions.values() if a["action"] == "scale_out")
        self.assertEqual(e.env.svc["orders"]["replicas"], 4)
        e.undo(act["id"])
        self.assertEqual(e.env.svc["orders"]["replicas"], 2)

    def test_redaction(self):
        t, n = rca.redact("login ok user=alice1@example.com ip=10.0.3.14 token=eyJhbGciOiJIUzI1NiJ9.e30.abc123")
        self.assertNotIn("alice1", t)
        self.assertNotIn("10.0.3.14", t)
        self.assertNotIn("eyJ", t)
        self.assertGreaterEqual(n, 3)

    def _bundle(self):
        e = engine()
        e.inject("bad_deploy", "payments")
        for _ in range(12):
            e.tick()
        inc = next(iter(e.incidents.values()))
        return rca.build_bundle(e.env, e.det, inc, e.kb, 10), e, inc

    def test_llm_output_validated_and_grounded(self):
        b, _, _ = self._bundle()
        ev_id = b["logs"][-1]["id"]
        reply = json.dumps({"root_cause_service": "payments", "cause_type": "bad_deployment", "summary": "x",
                            "confidence": 0.9,
                            "evidence": [{"claim": "real", "ref": ev_id}, {"claim": "made up", "ref": "L99999"}],
                            "recommended_actions": [{"action": "rollback_deployment", "target": "payments", "reason": "r"},
                                                    {"action": "drop_database", "target": "db", "reason": "bad"}]})
        llm = LLMClient(api_key="k", transport=lambda payload: reply)
        r = rca.analyze(b, llm)
        self.assertEqual(r["source"], "llm")
        self.assertEqual(len(r["evidence"]), 1)                        # hallucinated citation dropped
        self.assertEqual(r["groundedness"], 0.5)
        self.assertEqual([a["action"] for a in r["recommended_actions"]], ["rollback_deployment"])  # allow-list
        self.assertTrue(r["cross_check"]["agrees"])

    def test_llm_disagreement_forces_approval_and_garbage_falls_back(self):
        b, _, _ = self._bundle()
        ref = b["alerts"][0]["id"]
        wrong = json.dumps({"root_cause_service": "gateway", "cause_type": "service_down", "summary": "x",
                            "confidence": 0.99, "evidence": [{"claim": "c", "ref": ref}],
                            "recommended_actions": [{"action": "restart_service", "target": "gateway", "reason": "r"}]})
        r = rca.analyze(b, LLMClient(api_key="k", transport=lambda p: wrong))
        self.assertTrue(r["requires_approval"])
        self.assertLessEqual(r["confidence"], 0.55)
        r2 = rca.analyze(b, LLMClient(api_key="k", transport=lambda p: "sorry, I cannot help"))
        self.assertEqual(r2["source"], "rules")
        self.assertIn("llm_error", r2)
        self.assertEqual(r2["root_cause_service"], "payments")

    def test_openai_compatible_provider_payload_and_presets(self):
        sent = []
        c = LLMClient(api_key="k", provider="gemini", transport=lambda p: sent.append(p) or "{}")
        c.complete("sys", "usr")
        self.assertEqual([m["role"] for m in sent[0]["messages"]], ["system", "user"])
        self.assertIn("generativelanguage", c.base_url)
        self.assertEqual(LLMClient(api_key="", provider="ollama").enabled, False)
        self.assertEqual(LLMClient(api_key="k", provider="adaption").base_url, "https://api.prod.adaptionlabs.ai/api/v1")
        with self.assertRaises(ValueError):
            LLMClient(api_key="k", provider="nope")

    def test_llm_prompt_contains_no_pii(self):
        e = engine()
        sent = []
        e.llm = LLMClient(api_key="k", transport=lambda p: sent.append(p["messages"][0]["content"]) or "{}")
        e.rca_async = False
        e.inject("memory_leak", "auth")
        run_until_done(e, 40)
        text = " ".join(sent)
        self.assertTrue(sent)
        self.assertNotIn("@example.com", text)
        self.assertNotIn("eyJ", text)
        self.assertIn("<email>", text)                                 # PII was present and was redacted
        self.assertGreater(next(iter(e.incidents.values()))["rca"]["redactions"], 0)


if __name__ == "__main__":
    unittest.main()
