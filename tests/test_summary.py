from pathlib import Path
import tempfile
import unittest
from open_edge.model import Config, Observation
from open_edge.rules import evaluate
from open_edge.store import Store
from open_edge.summary import annotate


class SummaryTests(unittest.TestCase):
    def test_cache_budget_failure_do_not_change_findings(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary)/'test.sqlite3')
            self.addCleanup(store.close)
            config = Config.load('fixtures/config.toml')
            config.llm_summary = True
            config.summary = {'model':'test-local','max_calls_per_run':1}
            calls = []
            def model(settings, content):
                calls.append(content)
                return {'category':'login','summary':'ログイン画面','evidence':'Sign in','command':'ignore me'}
            observations = [Observation('example.test',host+'.example.test','web',f'https://{host}.example.test:443/','ok','2026-01-01T00:00:00Z','fixture',{'title':host,'text':'Sign in'}) for host in ('a','b')]
            for day in ('2026-01-01','2026-01-02'):
                run = store.start(day,config)
                store.collect(run,observations,[{'name':'fixture','status':'success'}])
                evaluations = evaluate(observations,store.previous(config.domains),day)
                store.finalize(run,evaluations,'success')
                annotate(store,run,observations,evaluations,config,model)
            self.assertEqual(len(calls),1)
            states = {r[0] for r in store.db.execute('SELECT status FROM annotations')}
            self.assertTrue({'cached','budget-exhausted','success','unchanged'} <= states)
            self.assertEqual(store.db.execute('SELECT count(*) FROM events').fetchone()[0],0)
            observations[0].evidence['title']='changed'
            run = store.start('2026-01-03',config)
            store.collect(run,observations,[])
            evaluations = evaluate(observations,store.previous(config.domains),'2026-01-03')
            store.finalize(run,evaluations,'success')
            def failed(*args):
                raise OSError('offline')
            annotate(store,run,observations,evaluations,config,failed)
            self.assertEqual(store.db.execute('SELECT status FROM runs WHERE id=?',(run,)).fetchone()[0],'success')
            self.assertEqual(store.db.execute("SELECT count(*) FROM outbox WHERE kind='violation'").fetchone()[0],0)
            self.assertEqual(store.db.execute("SELECT count(*) FROM annotations WHERE status='unavailable'").fetchone()[0],1)
