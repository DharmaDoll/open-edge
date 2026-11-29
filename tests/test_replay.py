from dataclasses import asdict, replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from open_edge.cli import execute
from open_edge.model import Config, Observation
from open_edge.replay import replay_run
from open_edge.rules import evaluate
from open_edge.store import Store


class ReplayTests(unittest.TestCase):
    def test_exact_replay_after_later_history_is_read_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            config = Config.load('fixtures/config.toml')
            _, first = execute(config, output, '2026-01-01', Path('fixtures/day1.json'))
            _, second = execute(config, output, '2026-01-02', Path('fixtures/day2-first.json'))
            db = output / 'history.sqlite3'
            before = db.read_bytes()
            with patch('socket.socket', side_effect=AssertionError('network forbidden')), patch('subprocess.Popen', side_effect=AssertionError('tools forbidden')):
                for run in (first, second):
                    replayed = replay_run(db, run)
                    self.assertTrue(replayed['matches_saved'])
                    self.assertTrue(replayed['evaluations'])
            self.assertEqual(db.read_bytes(), before)
            result = subprocess.run([sys.executable, '-m', 'open_edge', 'replay', '--output', str(output), '--run-id', first], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(result.stdout)['matches_saved'])
            self.assertEqual(db.read_bytes(), before)
            missing = subprocess.run([sys.executable, '-m', 'open_edge', 'replay', '--output', str(output / 'absent'), '--run-id', first], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertNotIn('Traceback', missing.stderr)

    def test_missing_input_and_changed_version_are_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / 'history.sqlite3'
            store = Store(db)
            config = Config.load('fixtures/config.toml')
            run = store.start('2026-01-01', config)
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                replay_run(db, run)
            store.save_evaluation_input(run, [], {}, '2026-01-01')
            with store.db:
                payload = {'rule_version': 'future', 'observations': [], 'previous': {}, 'day': '2026-01-01'}
                store.db.execute('UPDATE evaluation_inputs SET data=?', (json.dumps(payload),))
            with self.assertRaisesRegex(ValueError, 'version mismatch'):
                replay_run(db, run)
            store.close()

    def test_schema_one_upgrade_preserves_legacy_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / 'history.sqlite3'
            store = Store(db)
            run = store.start('2026-01-01', Config.load('fixtures/config.toml'))
            with store.db:
                store.db.execute('DROP TABLE evaluation_inputs')
                store.db.execute('PRAGMA user_version=1')
            store.close()
            store = Store(db)
            self.assertEqual(store.db.execute('PRAGMA user_version').fetchone()[0], 2)
            self.assertEqual(store.db.execute('SELECT id FROM runs').fetchone()[0], run)
            store.close()
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                replay_run(db, run)

    def test_dns_decision_uses_evidence_not_collector_verdict(self):
        base = Observation('example.test', 'old.example.test', 'dns', 'old.example.test', 'ok',
                           '2026-01-01T00:00:00Z', 'alternate-dns',
                           {'cname': 'gone.vendor.test', 'cname_query': {'rcode': 'NOERROR', 'values': ['gone.vendor.test']},
                            'target_answer': {'rcode': 'NXDOMAIN', 'values': []}}, id=1)
        for code, expected in [('NXDOMAIN', 'review'), ('NOERROR', 'pass'), ('SERVFAIL', 'unknown'), ('MISSING', 'unknown')]:
            observation = replace(base, evidence=base.evidence | {'target_answer': {'rcode': code, 'values': []}})
            evaluation = evaluate([observation], {}, '2026-01-01')[0]
            self.assertEqual(evaluation.verdict, expected)
            self.assertEqual(asdict(evaluation), asdict(evaluate([observation], {}, '2026-01-01')[0]))
