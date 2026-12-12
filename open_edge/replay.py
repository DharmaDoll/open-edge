"""Read-only, network-free replay of the exact recorded rule inputs."""
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
from .model import Observation
from .rules import BUILTIN_PROFILES, VERSION, evaluate


def first_discoveries(db, run_id):
    return {tuple(row) for row in db.execute("""
        SELECT DISTINCT d.root,d.host FROM observations d JOIN runs r ON r.id=d.run_id
        WHERE r.id=? AND r.finalized=1 AND d.kind='discovery'
        AND json_extract(d.data,'$.source')='subfinder'
        AND NOT EXISTS (SELECT 1 FROM observations old JOIN runs p ON p.id=old.run_id
          WHERE p.rowid<r.rowid AND old.root=d.root AND old.host=d.host AND old.kind='discovery')
    """, (run_id,))}


def reassess(database, run_id, rules, new_only):
    from .rules import validate_rules
    validate_rules(rules)
    db = sqlite3.connect(Path(database).resolve().as_uri() + '?mode=ro', uri=True)
    try:
        row = db.execute('SELECT data FROM evaluation_inputs WHERE run_id=?', (run_id,)).fetchone()
        if not row:
            raise ValueError('指定実行に保存済み判定入力がありません')
        data = json.loads(row[0])
        targets = first_discoveries(db, run_id) if new_only else None
        obs = [Observation(**o) for o in data['observations'] if targets is None or (o['root'], o['host']) in targets]
        prior = {k:v for k,v in data['previous'].items() if targets is None or (v['root'],v['host']) in targets}
        evaluations = evaluate(obs, prior, data['day'], rules, data.get('takeover_profiles', []), data.get('roots', ()), data.get('builtin_profiles', BUILTIN_PROFILES), data.get('port_policies', ()))
        return {'run_id': run_id, 'rule_version': VERSION, 'rules': rules, 'evaluations': [asdict(e) for e in evaluations]}
    finally:
        db.close()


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
        evaluations = evaluate(observations, payload['previous'], payload['day'], payload.get('enabled_rules'), payload.get('takeover_profiles', []), payload.get('roots', ()), payload['builtin_profiles'], payload['port_policies'])
        actual = {e.key: asdict(e) for e in evaluations}
        saved = {}
        for key, data in db.execute('SELECT key,data FROM evaluations WHERE run_id=?', (run_id,)):
            item = json.loads(data)
            saved[key] = {k: item[k] for k in ('rule','root','host','target','verdict','detail','evidence','data')}
        return {'run_id': run_id, 'rule_version': VERSION, 'matches_saved': actual == saved,
                'evaluations': [actual[key] for key in sorted(actual)]}
    finally:
        db.close()
