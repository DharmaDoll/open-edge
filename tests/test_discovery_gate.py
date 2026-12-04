import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from open_edge.adapters import Adapters
from open_edge.cli import execute
from open_edge.collectors import collect
from open_edge.model import Config
from tests.test_collectors import FakeRunner


class DiscoveryGateTests(unittest.TestCase):
    def test_boundary_and_history(self):
        for count in (1000, 1001):
            with self.subTest(count=count):
                config = Config(['example.test'])
                # Root and three distinct names from FakeRunner count toward the limit.
                known = [('example.test', f'h{i}.deep.example.test') for i in range(count - 4)]
                resolve = Mock(return_value=([], {}))
                scan = Mock(return_value=[])
                observe = Mock(return_value=[])
                observations, sources = collect(config, known, FakeRunner,
                    adapters=Adapters(resolve=resolve, scan=scan, observe=observe))
                self.assertEqual(len(observations), count)
                self.assertEqual(resolve.call_count, int(count == 1000))
                self.assertEqual(scan.call_count, int(count == 1000))
                self.assertEqual(observe.call_count, int(count == 1000))
                if count == 1001:
                    self.assertTrue(all(o.evidence['selected'] is False for o in observations))
                    self.assertEqual(sources[-1]['candidate_count'], 1001)

    def test_stopped_run_publishes_report_and_returns_four(self):
        config = Config(['example.test'])
        config.limits['discovery_stop_threshold'] = 1
        with tempfile.TemporaryDirectory() as directory:
            code, run_id = execute(config, directory, '2026-12-01',
                collector=lambda c, k: collect(c, k, FakeRunner))
            self.assertEqual(code, 4)
            report = Path(directory, 'reports', 'runs', run_id + '.html').read_text()
            self.assertIn('candidate_limit', report)
            self.assertEqual([c[0] for c in FakeRunner.instances[-1].calls], ['subfinder'])

    def test_failed_discovery_stops_before_dns(self):
        class FailedRunner(FakeRunner):
            def run(self, tool, names, args):
                self.records.append({'name': tool, 'status': 'failed'})
                return None
        resolve = Mock(side_effect=AssertionError('DNS must not run'))
        observations, sources = collect(Config(['example.test']), [], FailedRunner,
                                       adapters=Adapters(resolve=resolve))
        self.assertEqual(sources[-1]['code'], 'discovery_incomplete')
        self.assertFalse(observations[0].evidence['selected'])
