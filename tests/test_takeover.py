from dataclasses import asdict
import json
from pathlib import Path
import tempfile
import unittest

from open_edge.model import Config, Observation
from open_edge.replay import replay_run
from open_edge.rules import evaluate
from open_edge.store import Store


class TakeoverTest(unittest.TestCase):
    def test_history_and_evidence(self):
        profile = dict(suffix='hosting.example', status=404, title='Example service', message='No site configured')
        prior = {}
        def run(day, status, text, cname='app.hosting.example'):
            dns = Observation('example.test','app.example.test','dns','app.example.test','ok',day,'fixture',{'cname':cname},1)
            web = Observation(dns.root,dns.host,'web','https://app.example.test/','ok' if status else 'missing',
                              day,'fixture',dict(status=status,title='Example service',text=text),2)
            item, = evaluate([dns,web], prior, day, ['TAKEOVER-001'], [profile])
            prior[item.key] = asdict(item)
            return item
        self.assertEqual(run('01',404,'Not found').data['signal'],'external_cname_404')
        self.assertEqual(run('02',200,'Portal').verdict,'info')
        self.assertEqual(run('03',404,profile['message']).data['normal_day'],'02')
        self.assertEqual(run('03',404,profile['message']).data['dates'],['03'])
        self.assertEqual(run('04',None,'').verdict,'unknown')
        item = run('05',404,profile['message'])
        self.assertEqual(item.verdict,'review')
        self.assertTrue(item.data['gap'])
        self.assertEqual(item.data['dates'],['03','05'])
        self.assertEqual(run('06',404,profile['message'],'new.hosting.example').data['dates'],['06'])
        self.assertEqual(run('07',404,profile['message'],'nothosting.example').data['signal'],'external_cname_404')

    def test_unconfigured_404_and_scope(self):
        roots = ['example.test', 'other.example']
        dns = Observation(roots[0], roots[0], 'dns', roots[0], 'ok', '01', 'fixture', {}, 1)
        web = Observation(roots[0], roots[0], 'web', 'https://example.test/', 'ok', '01',
                          'fixture', {'status': 200}, 2)
        def assess(prior, day):
            return {e.rule: e for e in evaluate([dns, web], prior, day, roots=roots)}

        dns.evidence['cname'] = 'outside.example'
        prior = {e.key: asdict(e) for e in assess({}, '01').values()}
        web.evidence['status'] = 404
        first = assess(prior, '02')
        self.assertIn('200 → 404', first['WEB-001'].detail)
        item = first['TAKEOVER-001']
        self.assertEqual(item.data['signal'], 'external_cname_404')
        self.assertEqual(item.data['normal_day'], '01')
        prior[item.key] = asdict(item)
        self.assertEqual(assess(prior, '02')['TAKEOVER-001'].data['dates'], ['02'])
        self.assertEqual(assess(prior, '03')['TAKEOVER-001'].data['dates'], ['02', '03'])
        for cname in (None, 'app.other.example'):
            dns.evidence['cname'] = cname
            self.assertNotIn('TAKEOVER-001', assess({}, '04'))

    def test_builtin_zendesk_uses_cname_boundary_and_customer_response(self):
        host = 'support.example.test'
        dns = Observation('example.test', host, 'dns', host, 'ok', '01', 'fixture',
                          {'cname': 'tenant.zendesk.com'}, 1)
        web = Observation(dns.root, host, 'web', 'https://' + host, 'ok', '01', 'fixture',
                          {'status': 200, 'text': 'Welcome'}, 2)
        def assess(profiles=()):
            item, = evaluate([dns, web], {}, '01', ['TAKEOVER-001'], profiles)
            return item
        self.assertEqual(assess().verdict, 'info')
        for phrase in ['HELP CENTRE CLOSED', 'This Help Centre No Longer Exists']:
            web.evidence['text'] = phrase
            result = assess()
            self.assertEqual(result.data['profile']['template'], 'zendesk-takeover')
            self.assertEqual(result.data['matched_message'].upper(), phrase.upper())
            self.assertEqual(result.data['signal'], 'service_response')
            self.assertEqual(result.evidence, [1, 2])
        custom = dict(suffix='zendesk.com', title='Other', status=404, message='Other')
        self.assertEqual(assess([custom]).verdict, 'info')
        dns.evidence['cname'] = 'notzendesk.com'
        self.assertEqual(assess().verdict, 'info')
        web.evidence['status'] = 404
        self.assertEqual(assess().data['signal'], 'external_cname_404')

    def test_saved_candidate_replays_without_violation_notice(self):
        profile = dict(suffix='hosting.example', status=404, title='Example service', message='No site configured')
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / 'history.sqlite3'
            config = Config.load('fixtures/config.toml')
            config.takeover_profiles = [profile]
            store = Store(db)
            try:
                run = store.start('2026-01-03', config)
                dns = Observation('example.test', 'app.example.test', 'dns', 'app.example.test', 'ok',
                                  '2026-01-03T00:00:00Z', 'fixture', {'cname': 'app.hosting.example'})
                web = Observation(dns.root, dns.host, 'web', 'https://app.example.test/', 'ok',
                                  dns.observed_at, 'fixture', {'status': 404, 'title': profile['title'],
                                                               'text': profile['message']})
                observations = [dns, web]
                store.collect(run, observations, [])
                store.save_evaluation_input(run, observations, {}, '2026-01-03', ['TAKEOVER-001'], [profile])
                evaluations = evaluate(observations, {}, '2026-01-03', ['TAKEOVER-001'], [profile])
                store.finalize(run, evaluations, 'success')
                saved = json.loads(store.db.execute('SELECT data FROM evaluations WHERE run_id=?', (run,)).fetchone()[0])
                self.assertEqual(saved['verdict'], 'review')
                self.assertEqual(saved['evidence'], [dns.id, web.id])
                self.assertEqual(saved['data']['dates'], ['2026-01-03'])
                self.assertEqual(store.db.execute("SELECT count(*) FROM outbox WHERE kind='violation'").fetchone()[0], 0)
            finally:
                store.close()
            self.assertTrue(replay_run(db, run)['matches_saved'])
