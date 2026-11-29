"""Read-only, network-free replay of the exact recorded rule inputs."""
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
from .model import Observation
from .rules import VERSION, evaluate


def replay_run(database, run_id):
    db = sqlite3.connect(Path(database).resolve().as_uri() + '?mode=ro', uri=True)
    try:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE name='evaluation_inputs'").fetchone()
        row = db.execute('SELECT data FROM evaluation_inputs WHERE run_id=?', (run_id,)).fetchone() if exists else None
        if row is None:
            raise ValueError('replay: saved evaluation inputs unavailable (legacy or incomplete run)')
        payload = json.loads(row[0])
        if payload['rule_version'] != VERSION:
            raise ValueError('replay: rule version mismatch; use the recorded code version')
        observations = [Observation(**item) for item in payload['observations']]
        evaluations = evaluate(observations, payload['previous'], payload['day'])
        actual = {e.key: asdict(e) for e in evaluations}
        saved = {}
        for key, data in db.execute('SELECT key,data FROM evaluations WHERE run_id=?', (run_id,)):
            item = json.loads(data)
            saved[key] = {k: item[k] for k in ('rule','root','host','target','verdict','detail','evidence','data')}
        return {'run_id': run_id, 'rule_version': VERSION, 'matches_saved': actual == saved,
                'evaluations': [actual[key] for key in sorted(actual)]}
    finally:
        db.close()
