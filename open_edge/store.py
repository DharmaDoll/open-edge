"""SQLite history, atomic findings/events/outbox and process locking."""
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import json
import sqlite3
import uuid
from .model import utc_now
from .rules import BUILTIN_PROFILES, VERSION, transition

SCHEMA = '''
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY, day TEXT NOT NULL, started TEXT NOT NULL, ended TEXT,
 status TEXT NOT NULL, config TEXT NOT NULL, rule_version TEXT NOT NULL,
 finalized INTEGER NOT NULL DEFAULT 0, report_ready INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS runs_day ON runs(day, started);
CREATE TABLE IF NOT EXISTS sources (
 id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 name TEXT NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hosts (
 root TEXT NOT NULL, host TEXT NOT NULL, PRIMARY KEY(root,host));
CREATE TABLE IF NOT EXISTS observations (
 id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
 root TEXT NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
 observed_at TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS observations_target ON observations(root,host,kind,target,observed_at);
CREATE TABLE IF NOT EXISTS evaluations (
 run_id TEXT NOT NULL REFERENCES runs(id), key TEXT NOT NULL, data TEXT NOT NULL,
 PRIMARY KEY(run_id,key));
CREATE TABLE IF NOT EXISTS findings (
 key TEXT PRIMARY KEY, state TEXT NOT NULL, first_seen TEXT NOT NULL,
 last_seen TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES runs(id));
CREATE TABLE IF NOT EXISTS events (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), key TEXT NOT NULL,
 kind TEXT NOT NULL, previous_state TEXT, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
 key TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), kind TEXT NOT NULL,
 payload TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS summaries (
 key TEXT PRIMARY KEY, model TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS annotations (
 run_id TEXT NOT NULL REFERENCES runs(id), observation_id INTEGER NOT NULL,
 status TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(run_id,observation_id));
CREATE TABLE IF NOT EXISTS evaluation_inputs (
 run_id TEXT PRIMARY KEY REFERENCES runs(id), data TEXT NOT NULL);
PRAGMA user_version=2;
'''


@contextmanager
def execution_lock(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / '.lock').open('a') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        version = self.db.execute('PRAGMA user_version').fetchone()[0]
        if version not in (0, 1, 2):
            raise ValueError('unsupported database schema')
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def recover(self):
        with self.db:
            self.db.execute("UPDATE runs SET status='interrupted',ended=? WHERE status='running'", (utc_now(),))
            for row in self.db.execute("SELECT id,day,status FROM runs WHERE report_ready=0 AND status!='running' ORDER BY rowid").fetchall():
                self.daily_notice(row['id'], row['day'], row['status'])

    def start(self, day, config):
        run_id = uuid.uuid4().hex
        with self.db:
            self.db.execute('INSERT INTO runs(id,day,started,status,config,rule_version) VALUES(?,?,?,?,?,?)', (run_id, day, utc_now(), 'running', json.dumps(config.snapshot()), VERSION))
        return run_id

    def collect(self, run_id, observations, sources):
        with self.db:
            for source in sources:
                self.db.execute('INSERT INTO sources(run_id,name,status,data) VALUES(?,?,?,?)', (run_id, source['name'], source['status'], json.dumps(source)))
            for o in observations:
                self.db.execute('INSERT OR IGNORE INTO hosts VALUES(?,?)', (o.root, o.host))
                cursor = self.db.execute('INSERT INTO observations(run_id,root,host,kind,target,observed_at,data) VALUES(?,?,?,?,?,?,?)', (run_id, o.root, o.host, o.kind, o.target, o.observed_at, json.dumps(asdict(o))))
                o.id = cursor.lastrowid
                self.db.execute('UPDATE observations SET data=? WHERE id=?', (json.dumps(asdict(o)), o.id))

    def save_evaluation_input(self, run_id, observations, previous, day, enabled=None, profiles=(), roots=()):
        # Exact inputs, independent of subsequently added runs and observations.
        payload = {'rule_version': VERSION, 'day': day, 'takeover_profiles': profiles, 'roots': roots, 'builtin_profiles': BUILTIN_PROFILES,
                   'observations': [asdict(o) for o in observations], 'previous': previous, 'enabled_rules': enabled}
        with self.db:
            self.db.execute('INSERT INTO evaluation_inputs VALUES(?,?)',
                            (run_id, json.dumps(payload, sort_keys=True)))

    def previous(self, roots):
        previous = {}
        rows = self.db.execute('SELECT e.data FROM evaluations e JOIN runs r ON r.id=e.run_id WHERE r.finalized=1 ORDER BY r.rowid')
        for row in rows:
            item = json.loads(row['data'])
            if item['root'] in roots and (item['verdict'] != 'unknown' or item['rule'] == 'TAKEOVER-001'):
                key = json.dumps([item['rule'], item['root'], item['host'], item['target']], ensure_ascii=False)
                previous[key] = item
        return previous

    def known_hosts(self, roots):
        return [(row['root'], row['host']) for row in self.db.execute('SELECT * FROM hosts') if row['root'] in roots]

    def daily_notice(self, run_id, day, status):
        missing_sources = [row['name'] for row in self.db.execute("SELECT name FROM sources WHERE run_id=? AND status IN ('partial','failed')", (run_id,))]
        missing_targets = []
        for row in self.db.execute('SELECT data FROM observations WHERE run_id=?', (run_id,)):
            item = json.loads(row['data'])
            if item['result'] in ('missing', 'unknown'):
                missing_targets.append({key: item[key] for key in ('host', 'kind', 'target')})
        payload = json.dumps({'day': day, 'status': status, 'missing_sources': missing_sources, 'missing_targets': missing_targets})
        self.db.execute('INSERT INTO outbox(key,run_id,kind,payload) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET run_id=excluded.run_id,payload=excluded.payload,delivered=0', ('daily-' + day, run_id, 'daily', payload))

    def finalize(self, run_id, evaluations, status):
        baseline = not self.db.execute('SELECT 1 FROM runs WHERE finalized=1 LIMIT 1').fetchone()
        run = self.db.execute('SELECT * FROM runs WHERE id=?', (run_id,)).fetchone()
        if run['finalized']:
            return
        with self.db:
            for e in evaluations:
                row = self.db.execute('SELECT * FROM findings WHERE key=?', (e.key,)).fetchone()
                previous_state = row['state'] if row else None
                state, event = transition(previous_state, e.verdict, baseline)
                record = asdict(e) | {'state': state, 'baseline': baseline}
                self.db.execute('INSERT INTO evaluations VALUES(?,?,?)', (run_id, e.key, json.dumps(record)))
                if state and e.verdict != 'unknown':
                    self.db.execute('INSERT INTO findings VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET state=excluded.state,last_seen=excluded.last_seen,run_id=excluded.run_id', (e.key, state, run['started'], run['started'], run_id))
                if event:
                    event_id = uuid.uuid4().hex
                    self.db.execute('INSERT INTO events VALUES(?,?,?,?,?,?)', (event_id, run_id, e.key, event, previous_state, state))
                    if event in ('new', 'recurrence'):
                        payload = json.dumps({'event': event, 'finding': record})
                        self.db.execute('INSERT INTO outbox(key,run_id,kind,payload) VALUES(?,?,?,?)', (event_id, run_id, 'violation', payload))
            finalized = any(e.verdict != 'unknown' for e in evaluations)
            self.db.execute('UPDATE runs SET status=?,ended=?,finalized=? WHERE id=?', (status, utc_now(), int(finalized), run_id))
            self.daily_notice(run_id, run['day'], status)

    def fail(self, run_id):
        with self.db:
            self.db.execute("UPDATE runs SET status='failed',ended=? WHERE id=? AND finalized=0", (utc_now(), run_id))
            row = self.db.execute('SELECT day,status FROM runs WHERE id=?', (run_id,)).fetchone()
            self.daily_notice(run_id, row['day'], row['status'])
