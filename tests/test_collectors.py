from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from open_edge.collectors import collect, command, web_observation
from open_edge.model import Config, Observation, public_ip
from open_edge.rules import evaluate


class FakeRunner:
    instances = []

    def __init__(self, config, directory):
        self.config = config
        self.records = []
        self.calls = []
        self.instances.append(self)

    def run(self, tool, names, args):
        self.calls.append((tool,list(names),args))
        self.records.append({'name':tool,'status':'success'})
        if tool == 'subfinder':
            return [{'host':'a.example.test','sources':['crtsh']}, {'host':'a.EXAMPLE.test.'}, {'host':'evil-example.test'}, {'host':'private.example.test'}, {'host':'old.example.test'}]
        if tool == 'dnsx':
            if '-cname' in args:
                return [{'host':n,'status_code':'NOERROR','cname':['gone.vendor.test'] if n=='old.example.test' else []} for n in names]
            if names == ['gone.vendor.test']:
                return [{'host':names[0],'status_code':'NXDOMAIN'}]
            kind = 'aaaa' if '-aaaa' in args else 'a'
            return [{'host':n,'status_code':'NOERROR',kind:[] if kind=='aaaa' else ['127.0.0.1' if n=='private.example.test' else '8.8.8.8']} for n in names]
        if tool == 'naabu':
            return [{'ip':'8.8.8.8','port':443}, {'ip':'8.8.8.8','port':9999}]
        if tool == 'httpx':
            return [{'host_ip':'8.8.8.8','status_code':302,'title':'Hello','body_preview':'<script>bad()</script><p>Sign in</p>', 'location':'https://external.test/?secret=token'}]
        raise AssertionError(tool)


class CollectorTests(unittest.TestCase):
    def setUp(self):
        probe = patch('open_edge.adapters.tls.probe', return_value=('missing', {'reason': 'fixture'}))
        probe.start()
        self.addCleanup(probe.stop)
        self.config = Config.load('fixtures/config.toml')
        self.config.limits['rate'] = 1000000
        self.config.limits['ip_interval_ms'] = 1

    def test_scope_ports_dns_web(self):
        checks = []
        def connect(ip,port,timeout):
            checks.append((ip,port))
            return 'refused' if port==25 else 'missing'
        observations,sources = collect(self.config, [('example.test','historical.example.test')],FakeRunner,connect)
        runner = FakeRunner.instances[-1]
        hosts = {o.host for o in observations}
        self.assertNotIn('evil-example.test',hosts)
        self.assertIn('historical.example.test',hosts)
        scan = next(c for c in runner.calls if c[0]=='naabu')
        self.assertEqual(scan[1],['8.8.8.8'])
        self.assertEqual([args[args.index('-p') + 1] for tool, _, args in runner.calls if tool == 'naabu'], ['22','25','80','443','8080'])
        self.assertNotIn(('8.8.8.8',443),checks)
        self.assertTrue(all(port in self.config.tcp_ports for ip,port in checks))
        self.assertTrue(all(ip=='8.8.8.8' for ip,port in checks))
        self.assertEqual(next(o.result for o in observations if o.host=='a.example.test' and o.kind=='tcp' and o.target=='25'), 'refused')
        self.assertEqual(next(o.result for o in observations if o.host=='old.example.test' and o.kind=='dns'), 'ok')
        self.assertEqual(next(e.verdict for e in evaluate(observations, {}, '2026-01-01') if e.host=='old.example.test' and e.rule=='DNS-001'), 'review')
        web = next(o for o in observations if o.host=='a.example.test' and o.kind=='web' and o.result=='ok')
        self.assertEqual(web.evidence['text'],'Sign in')
        self.assertEqual(web.evidence['location'],'https://external.test/')
        http = next(c for c in runner.calls if c[0]=='httpx')
        self.assertIn('-nfs',http[2])
        self.assertIn('-sni',http[2])
        self.assertIn('-strip=html',http[2])
        self.assertIn('-bp=4000',http[2])
        self.assertEqual(http[2][http[2].index('-H') + 1], 'Host: a.example.test')
        for tool, names, args in runner.calls:
            if tool == 'dnsx':
                selected = next(kind for kind in ('a','aaaa','cname') if '-' + kind in args)
                excluded = set(args[args.index('-e') + 1].split(','))
                self.assertIn('-recon', args)
                self.assertIn('axfr', excluded)
                self.assertEqual({'a','aaaa','cname','ns','txt','srv','ptr','mx','soa','axfr','caa'} - excluded, {selected})
        self.assertFalse(any('external.test' in url for c in runner.calls if c[0]=='httpx' for url in c[1]))
        self.assertFalse(any(e.verdict=='violation' for e in evaluate(observations,{},'2026-01-01')))

    def test_discovery_adapter_can_be_replaced_without_changing_downstream(self):
        from open_edge.adapters import Adapters
        def alternate(runner, roots, known):
            runner.records.append({'name': 'inventory', 'status': 'success'})
            return [Observation(roots[0], roots[0], 'discovery', roots[0], 'found',
                                '2026-01-01T00:00:00Z', 'inventory', {})]
        observations, sources = collect(self.config, [], FakeRunner, lambda *_: 'refused',
                                       adapters=Adapters(discover=alternate))
        calls = FakeRunner.instances[-1].calls
        self.assertNotIn('subfinder', {tool for tool, _, _ in calls})
        self.assertEqual({tool for tool, _, _ in calls}, {'dnsx', 'naabu', 'httpx'})
        self.assertEqual(next(o.source for o in observations if o.kind == 'discovery'), 'inventory')
        self.assertTrue(any(o.kind == 'web' and o.result == 'ok' for o in observations))

    def test_targets_are_committed_before_downstream_failure(self):
        import sqlite3
        from contextlib import closing
        from open_edge.adapters import Adapters
        from open_edge.cli import execute
        from open_edge.collectors import collect_stages

        self.config.limits['max_hosts'] = 1
        with tempfile.TemporaryDirectory() as output:
            database = Path(output) / 'history.sqlite3'

            def inspect_then_fail(*args):
                with closing(sqlite3.connect(database)) as db:
                    rows = db.execute("""
                        SELECT host, json_extract(data, '$.evidence.selected')
                        FROM observations WHERE kind='discovery' ORDER BY host
                    """).fetchall()
                    self.assertEqual([host for host, selected in rows if selected], ['example.test'])
                    self.assertEqual(sum(selected == 0 for _, selected in rows), 3)
                    ips, = db.execute("""
                        SELECT json_extract(data, '$.evidence.public_ips') FROM observations WHERE kind='dns'
                    """).fetchone()
                    self.assertEqual(ips, '["8.8.8.8"]')
                raise RuntimeError('downstream interrupted')

            def synthetic_stages(config, known):
                return collect_stages(config, known, FakeRunner, adapters=Adapters(scan=inspect_then_fail))

            with patch('open_edge.collectors.collect_stages', synthetic_stages):
                with self.assertRaisesRegex(RuntimeError, 'downstream interrupted'):
                    execute(self.config, output, '2026-01-01')
            with closing(sqlite3.connect(database)) as db:
                self.assertEqual(db.execute('SELECT status FROM runs').fetchone()[0], 'failed')
                self.assertEqual(db.execute('SELECT count(*) FROM observations').fetchone()[0], 5)

    def test_empty_ports(self):
        self.config.tcp_ports = []
        self.config.web_ports = []
        collect(self.config,[],FakeRunner,lambda *_: self.fail('unexpected connect'))
        self.assertFalse(any(c[0] in ('naabu','httpx') for c in FakeRunner.instances[-1].calls))

    def test_host_limit_preserves_discoveries_and_marks_partial(self):
        self.config.limits['max_hosts'] = 1
        observations, sources = collect(self.config, [], FakeRunner, lambda *_: 'refused')
        self.assertIn('a.example.test', {o.host for o in observations if o.kind == 'discovery'})
        self.assertEqual({o.host for o in observations if o.kind == 'tcp'}, {'example.test'})
        scope = next(s for s in sources if s['name'] == 'scope')
        self.assertEqual(scope['status'], 'partial')
        self.assertEqual(scope['omitted'], 3)

    def test_command_uses_writable_private_config(self):
        import sys
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'xdg'
            code, stdout, _ = command([sys.executable, '-c',
                'import os,pathlib; p=pathlib.Path(os.environ["XDG_CONFIG_HOME"]); (p/"probe").write_text("ok"); print(p)'],
                config_dir=config)
            self.assertEqual(code, 0)
            self.assertEqual(stdout.strip(), str(config))
            self.assertEqual((config / 'probe').read_text(), 'ok')

    def test_tool_failure_retains_history(self):
        class FailedRunner(FakeRunner):
            def run(self,tool,names,args):
                if tool in ('subfinder','naabu'):
                    self.records.append({'name':tool,'status':'failed'})
                    return None
                return super().run(tool,names,args)
        obs,sources = collect(self.config,[('example.test','historical.example.test')],FailedRunner,lambda *_: self.fail('failed scan must remain missing'))
        self.assertIn('historical.example.test',{o.host for o in obs})
        self.assertTrue(all(o.kind == 'discovery' for o in obs))
        self.assertEqual(FailedRunner.instances[-1].calls, [])
        self.assertEqual([s['name'] for s in sources if s['status']=='failed'], ['subfinder'])
        self.assertEqual(sources[-1]['code'], 'discovery_incomplete')

    def test_dns_unknown_does_not_add_day(self):
        from dataclasses import asdict
        first = Observation('example.test','old.example.test','dns','old.example.test','dangling','2026-01-01T00:00:00Z','dnsx',{'cname':'gone.vendor.test'},id=1)
        evaluation = evaluate([first],{},'2026-01-01')[0]
        prior = {evaluation.key:asdict(evaluation)}
        self.assertEqual(evaluate([first],prior,'2026-01-01')[0].data['dates'],['2026-01-01'])
        first.result='missing'
        self.assertEqual(evaluate([first],prior,'2026-01-02')[0].verdict,'unknown')
        first.result='clear'
        self.assertEqual(evaluate([first],prior,'2026-01-03')[0].data['dates'],[])
        class UncertainCnameRunner(FakeRunner):
            def run(self, tool, names, args):
                rows = super().run(tool, names, args)
                if tool == 'dnsx' and '-cname' in args:
                    for row in rows:
                        row['status_code'] = 'SERVFAIL'
                return rows
        observations, sources = collect(self.config, [], UncertainCnameRunner, lambda *_: 'refused')
        self.assertTrue(all(o.result == 'missing' for o in observations if o.kind == 'dns'))
        self.assertTrue(any(s['status'] == 'partial' for s in sources))

    def test_bounded_subprocess(self):
        import sys
        self.assertEqual(command([sys.executable,'-c','print("ok")'])[1].strip(),'ok')
        with self.assertRaises(RuntimeError):
            command([sys.executable,'-c','print("x"*10000)'],limit=100)
        with self.assertRaises(RuntimeError):
            command([sys.executable,'-c','import time; time.sleep(5)'],timeout=.05)

    def test_ip_and_invalid_input(self):
        for address in ['127.0.0.1','10.0.0.1','169.254.169.254','::1','::ffff:127.0.0.1','224.0.0.1']:
            self.assertFalse(public_ip(address))
        with self.assertRaises(ValueError):
            Observation('example.test','badexample.test','tcp','443','open','2026-01-01T00:00:00Z','fixture').validate(self.config)
        with self.assertRaises(ValueError):
            Observation('example.test','example.test','tcp','12345','open','2026-01-01T00:00:00Z','fixture').validate(self.config)


if __name__ == '__main__':
    unittest.main()
