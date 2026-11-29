from collections import Counter
from dataclasses import asdict
from threading import Barrier, Lock
import unittest

from open_edge.adapters import httpx, naabu
from open_edge.adapters.scheduling import Schedule
from open_edge.model import Config
from open_edge.rules import evaluate


class SchedulingTests(unittest.TestCase):
    def test_shared_budget_and_ip_cooldown_across_stages(self):
        now = [0.0]
        def advance(seconds):
            now[0] += seconds
        config = Config(['a.test'], limits={'concurrency': 2, 'rate': 4, 'ip_interval_ms': 1000})
        schedule = Schedule(config, lambda: now[0], advance)
        schedule.wait('ip1')
        schedule.finished('ip1')
        schedule.wait('ip2')
        self.assertEqual(now[0], 0.25)
        schedule.wait('ip1')
        self.assertEqual(now[0], 1.0)

    def test_parallel_and_serial_have_same_judgments(self):
        owners = {'a.test': '8.8.8.8', 'alias.test': '8.8.8.8', 'b.test': '1.1.1.1'}
        answers = {'a': {'rcode': 'NOERROR'}, 'aaaa': {'rcode': 'NOERROR'}}
        addresses = {(host, host): ([ip], [], answers) for host, ip in owners.items()}
        def run(workers):
            config = Config(sorted(owners), [80, 443], [80, 443],
                            limits={'rate': 10000, 'timeout': 1, 'concurrency': workers, 'ip_interval_ms': 1})
            active, seen = set(), Counter()
            guard = Lock()
            barriers = {op: Barrier(workers, timeout=3) for op in ('tcp', 'web')}
            def work(ip, stage):
                with guard:
                    self.assertNotIn(ip, active)
                    active.add(ip)
                    seen[ip, stage] += 1
                    first = seen[ip, stage] == 1
                try:
                    if first:
                        barriers[stage].wait()
                finally:
                    with guard:
                        active.remove(ip)
            class Runner:
                def run(self, tool, targets, args):
                    if tool == 'naabu':
                        return []
                    ip = targets[0].split('/')[2].split(':')[0]
                    work(ip, 'web')
                    return [{'host_ip': ip, 'status_code': 200, 'title': 'test'}]
            runner = Runner()
            runner.config = config
            runner.schedule = Schedule(config)
            runner.schedule.configure(addresses, config.domains)
            def connect(ip, port, timeout):
                work(ip, 'tcp')
                return 'open'
            tcp = naabu.scan(runner, addresses, connect)
            web = httpx.observe(runner, tcp)
            self.assertEqual(seen['8.8.8.8', 'tcp'], 2)
            self.assertEqual(seen['8.8.8.8', 'web'], 4)
            return [asdict(e) for e in evaluate(tcp + web, {}, '2026-01-01')]
        self.assertEqual(run(1), run(2))
