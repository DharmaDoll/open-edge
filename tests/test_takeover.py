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
        self.assertEqual(run('01',404,'Not found').verdict,'info')
        self.assertEqual(run('02',200,'Portal').verdict,'info')
        self.assertEqual(run('03',404,profile['message']).data['normal_day'],'02')
        self.assertEqual(run('03',404,profile['message']).data['dates'],['03'])
        self.assertEqual(run('04',None,'').verdict,'unknown')
        item = run('05',404,profile['message'])
        self.assertEqual(item.verdict,'review')
        self.assertTrue(item.data['gap'])
        self.assertEqual(item.data['dates'],['03','05'])
        self.assertEqual(run('06',404,profile['message'],'new.hosting.example').data['dates'],['06'])
        self.assertEqual(run('07',404,profile['message'],'nothosting.example').verdict,'info')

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
