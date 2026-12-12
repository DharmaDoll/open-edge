from dataclasses import asdict
import unittest

from open_edge.model import Observation
from open_edge.rules import evaluate, transition


class PortPolicyTests(unittest.TestCase):
    def test_precedence_scope_evidence_and_missing(self):
        policies = [
            {"domain": "example.test", "allowed_ports": []},
            {"domain": "dev.example.test", "allowed_ports": [22]},
            {"host": "app.dev.example.test", "allowed_ports": [443]},
        ]
        def assess(host, result="open", previous=None, rules=policies):
            obs = Observation("example.test", host, "tcp", "22", result, "2026-01-01", "fixture", {}, 9)
            return evaluate([obs], previous or {}, "2026-01-01", ["PORT-POLICY-001"], port_policies=rules)

        self.assertEqual(assess("dev.example.test")[0].verdict, "pass")
        item, = assess("app.dev.example.test")
        self.assertEqual(item.verdict, "violation")
        self.assertEqual(item.evidence, [9])
        self.assertEqual(assess("example.test")[0].verdict, "violation")
        self.assertEqual(assess("notexample.test"), [])
        self.assertEqual(assess("example.test", rules=[]), [])
        prior = {item.key: asdict(item)}
        for results in [assess(item.host, "missing", prior),
                        evaluate([], prior, "2026-01-02", ["PORT-POLICY-001"], port_policies=policies)]:
            self.assertEqual(results[0].verdict, "unknown")
            self.assertEqual(transition("active", results[0].verdict, False), ("active", None))
