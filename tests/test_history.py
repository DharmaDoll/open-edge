import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from open_edge.cli import execute
from open_edge.model import Config, Observation, fingerprint, hostname, in_scope
from open_edge.report import publish
from open_edge.rules import Evaluation, evaluate, transition
from open_edge.store import Store, execution_lock


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name)
        self.config = Config.load('fixtures/config.toml')

    def test_six_runs_and_recovery(self):
        series = [('day1', 1, 0), ('day2-first', 2, 1), ('day2-repeat', 2, 0), ('day3-partial', 3, 0), ('day3-recovered', 3, 0), ('day4', 4, 1)]
        count = 0
        for name, day, increment in series:
            code, run = execute(self.config, self.output, f'2026-01-0{day}', Path('fixtures') / (name+'.json'))
            self.assertEqual(code, 1 if name == 'day3-partial' else 0)
            count += increment
            notices = [p for p in (self.output/'inbox').glob('*.html') if not p.name.startswith('daily-')]
            self.assertEqual(len(notices), count)
            self.assertTrue((self.output/'reports/runs'/f'{run}.html').exists())
            if name == 'day3-partial':
                with sqlite3.connect(self.output/'history.sqlite3') as connection:
                    states = {json.loads(key)[2]: state for key, state in connection.execute('SELECT key,state FROM findings')}
                self.assertEqual(states, {'a.example.test':'resolved', 'b.example.test':'active'})
        db = Store(self.output/'history.sqlite3')
        self.addCleanup(db.close)
        self.assertEqual(db.db.execute('SELECT count(*) FROM runs').fetchone()[0], 6)
        self.assertEqual(db.db.execute("SELECT count(*) FROM events WHERE kind='recurrence'").fetchone()[0], 1)
        self.assertEqual(db.db.execute("SELECT count(*) FROM findings WHERE state='active'").fetchone()[0], 1)
        # Re-delivery after write-before-ack crash replaces the same file.
        db.db.execute('UPDATE outbox SET delivered=0')
        db.db.commit()
        publish(db, self.output, '2026-01-06')
        self.assertEqual(len(list((self.output/'inbox').glob('*.html'))), 6)
        self.assertIn('実行なし', (self.output/'reports/days/2026-01-05.html').read_text())

    def test_transaction_rollback(self):
        store = Store(self.output/'test.sqlite3')
        self.addCleanup(store.close)
        run = store.start('2026-01-01', self.config)
        e = Evaluation('TEST-001','example.test','a.example.test','x','violation','test')
        with self.assertRaises(sqlite3.IntegrityError):
            store.finalize(run, [e,e], 'success')
        for table in ('findings','events','outbox','evaluations'):
            self.assertEqual(store.db.execute('SELECT count(*) FROM '+table).fetchone()[0], 0)
        self.assertEqual(store.db.execute('SELECT finalized FROM runs').fetchone()[0], 0)

    def test_lock_and_interruption(self):
        with execution_lock(self.output):
            with self.assertRaises(BlockingIOError):
                with execution_lock(self.output):
                    self.fail('duplicate lock admitted')
        store = Store(self.output/'test.sqlite3')
        self.addCleanup(store.close)
        store.start('2026-01-01', self.config)
        store.recover()
        self.assertEqual(store.db.execute('SELECT status FROM runs').fetchone()[0], 'interrupted')

    def test_rules_and_scope(self):
        self.assertEqual(hostname('A.EXAMPLE.test.'), 'a.example.test')
        self.assertFalse(in_scope('aexample.test','example.test'))
        self.assertEqual(transition('active','unknown',False), ('active',None))
        self.assertEqual(fingerprint('Home','Updated 2026-01-01'),fingerprint('Home','Updated 2026-01-02'))
        self.assertNotEqual(fingerprint('Home','Updated 2026-01-01'),fingerprint('Login','Password'))
        observations = [Observation('example.test','a.example.test','tcp',str(port),result,'2026-01-01T00:00:00Z','fixture',id=port) for port,result in [(443,'open'),(25,'refused'),(8080,'missing')]]
        results = evaluate(observations,{},'2026-01-01')
        self.assertEqual([e.detail for e in results if e.rule=='PORT-001'], ['検出あり','検出なし','欠測'])
        self.assertFalse(any(e.verdict=='violation' for e in results))

    def test_escaped_html(self):
        observations = [Observation('example.test','a.example.test','web','https://a.example.test:443/','ok','2026-01-01T00:00:00Z','fixture',{'title':'<img onerror=alert(1)>','text':'<b>hello</b>'})]
        code, run = execute(self.config,self.output,'2026-01-01',collector=lambda *_:(observations,[{'name':'mock','status':'success'}]))
        text = (self.output/'reports/runs'/f'{run}.html').read_text()
        self.assertNotIn('<img',text)
        self.assertIn('&lt;img',text)
        self.assertIn('Webタイトル', text)
        self.assertIn('<td>&lt;img onerror=alert(1)&gt;</td>', text)
        self.assertNotIn('<h2>Web の変化</h2>', text)
        self.assertNotIn('<h2>未観測範囲</h2>', text)
        self.assertEqual(code,0)


if __name__ == '__main__':
    unittest.main()

class ErrorAndExtensionTests(unittest.TestCase):
    def test_invalid_config_and_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'bad.toml'
            for field in ['tcp_ports = [65536]', 'tcp_ports = [true]', 'web_ports = [443]', 'tcp_ports = [1234]\nweb_ports = [1234]']:
                path.write_text('domains = ["example.test"]\n' + field)
                with self.assertRaises(ValueError):
                    Config.load(path)
            o = Observation('example.test','example.test','tcp','443','open','2026-01-01','fixture')
            with self.assertRaises(ValueError):
                o.validate(Config.load('fixtures/config.toml'))

    def test_new_rule_uses_existing_storage_notifications(self):
        from open_edge.rules import RULES
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            config = Config.load('fixtures/config.toml')
            execute(config,output,'2026-01-01',Path('fixtures/day1.json'))
            def added_rule(o, previous, day):
                return [Evaluation('CONFIG-002',o.root,o.host,'extra','violation','合成の追加ルール',[o.id])]
            with patch.dict(RULES, {'config-v1':added_rule}):
                execute(config,output,'2026-01-02',Path('fixtures/day1.json'))
            store = Store(output/'history.sqlite3')
            self.addCleanup(store.close)
            self.assertEqual(store.db.execute("SELECT count(*) FROM outbox WHERE kind='violation'").fetchone()[0],1)

    def test_failed_first_run_does_not_consume_baseline(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Config.load('fixtures/config.toml')
            code, _ = execute(config,Path(temporary),'2026-01-01',collector=lambda *_:([],[{'name':'tools','status':'failed'}]))
            self.assertEqual(code,2)
            execute(config,Path(temporary),'2026-01-02',Path('fixtures/day1.json'))
            store = Store(Path(temporary)/'history.sqlite3')
            self.addCleanup(store.close)
            self.assertEqual(store.db.execute("SELECT count(*) FROM outbox WHERE kind='violation'").fetchone()[0],0)
