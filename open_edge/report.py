"""Static, escaped reports and an idempotent local inbox."""
from datetime import date, datetime, timedelta
from html import escape
import json
import os
from pathlib import Path
import tempfile
from zoneinfo import ZoneInfo


def local_time(value, config):
    return datetime.fromisoformat(value).astimezone(ZoneInfo(config['report_timezone'])).isoformat()


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix='.pending-')
    try:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def page(title, body):
    return '<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>' + escape(title) + '</title><style>body{font-family:system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;line-height:1.6}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.5rem;text-align:left}pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#075caa}</style><h1>' + escape(title) + '</h1>' + body + '</html>'


def evidence_link(store, observation_id):
    row = store.db.execute('SELECT run_id FROM observations WHERE id=?', (observation_id,)).fetchone()
    if row is None:
        return ''
    return f'<a href="{row["run_id"]}.html#observation-{observation_id}">証拠 {observation_id}</a>'


def render_run(store, output, run):
    config = json.loads(run['config'])
    body = '<p>' + escape(f'{run["day"]} / {run["status"]} / {local_time(run["started"], config)}') + '</p>'
    body += '<p><a href="../days/' + run['day'] + '.html">日別索引</a></p>'
    evaluations = [json.loads(row['data']) for row in store.db.execute('SELECT data FROM evaluations WHERE run_id=?', (run['id'],))]
    sections = [('違反', lambda e: e.get('state') == 'active'), ('Web の変化', lambda e: e['rule'] == 'WEB-001'), ('ホスト別ポート', lambda e: e['rule'] == 'PORT-001'), ('公開・DNS の確認候補', lambda e: e['rule'] in ('DNS-001', 'EXPOSURE-001')), ('未観測範囲', lambda e: e['verdict'] == 'unknown')]
    sections.insert(-1, ('サービス設定不在の確認候補', lambda e: e['rule'] == 'TAKEOVER-001' and e['verdict'] == 'review'))
    for title, predicate in sections:
        body += '<h2>' + title + '</h2><table><tr><th>ホスト・対象</th><th>判定</th><th>証拠</th></tr>'
        for e in filter(predicate, evaluations):
            links = ' '.join(evidence_link(store, item) for item in e['evidence'])
            prior = e['data'].get('previous_evidence', [])
            links += ' '.join(evidence_link(store, item) for item in prior)
            detail = e['detail']
            if e['rule'] == 'DNS-001':
                detail += ' / 成立日 ' + ', '.join(e['data'].get('dates', []))
            body += '<tr><td>' + escape(e['host'] + ' ' + e['target']) + '</td><td>' + escape(detail) + '</td><td>' + links + '</td></tr>'
        body += '</table>'
    body += '<h2>工程結果</h2>'
    for row in store.db.execute('SELECT data FROM sources WHERE run_id=?', (run['id'],)):
        body += '<pre>' + escape(json.dumps(json.loads(row['data']), ensure_ascii=False, indent=2)) + '</pre>'
    body += '<h2>観測の証拠</h2>'
    for row in store.db.execute('SELECT id,data FROM observations WHERE run_id=?', (run['id'],)):
        observation = json.loads(row['data'])
        observation['local_time'] = local_time(observation['observed_at'], config)
        body += '<pre id="observation-' + str(row['id']) + '">' + escape(json.dumps(observation, ensure_ascii=False, indent=2)) + '</pre>'
    for row in store.db.execute('SELECT * FROM annotations WHERE run_id=?', (run['id'],)):
        annotation = json.loads(row['data'])
        body += '<p>AI の補足説明（固定判定とは別の参考情報） ' + escape(row['status']) + '</p>'
        for ref in annotation.get('result', {}).get('evidence_refs', []):
            observation_id = annotation.get('observation_refs', {}).get(ref)
            if observation_id is not None:
                body += evidence_link(store, observation_id) + ' '
        body += '<pre>' + escape(row['data']) + '</pre>'
    atomic_write(output / 'reports/runs' / (run['id'] + '.html'), page('実行 ' + run['id'], body))


def publish(store, output, through_day):
    runs = store.db.execute("SELECT * FROM runs WHERE status!='running' ORDER BY rowid").fetchall()
    for run in runs:
        if not run['report_ready']:
            render_run(store, output, run)
    by_day = {}
    for run in runs:
        by_day.setdefault(run['day'], []).append(run)
    if by_day:
        current = date.fromisoformat(min(by_day))
        end = max(date.fromisoformat(through_day), date.fromisoformat(max(by_day)))
        index = ''
        while current <= end:
            day = current.isoformat()
            entries = by_day.get(day, [])
            content = '<p>実行なし</p>'
            if entries:
                content = '<ul>' + ''.join('<li><a href="../runs/' + run['id'] + '.html">' + escape(local_time(run['started'], json.loads(run['config'])) + ' ' + run['status']) + '</a></li>' for run in entries) + '</ul>'
            atomic_write(output / 'reports/days' / (day + '.html'), page(day, content))
            index += '<li><a href="days/' + day + '.html">' + day + '</a> ' + ('実行なし' if not entries else str(len(entries)) + ' 回') + '</li>'
            current += timedelta(days=1)
        atomic_write(output / 'reports/index.html', page('日次履歴', '<ul>' + index + '</ul>'))
    with store.db:
        store.db.execute("UPDATE runs SET report_ready=1 WHERE status!='running'")
    for row in store.db.execute('SELECT * FROM outbox WHERE delivered=0').fetchall():
        payload = json.loads(row['payload'])
        if row['kind'] == 'daily':
            target = '../reports/days/' + payload['day'] + '.html'
            label = payload['day'] + ' ' + payload['status']
        else:
            target = '../reports/runs/' + row['run_id'] + '.html'
            label = payload['event'] + ' ' + payload['finding']['host']
        body = '<p><a href="' + target + '">' + escape(label) + '</a></p><pre>' + escape(json.dumps(payload, ensure_ascii=False, indent=2)) + '</pre>'
        atomic_write(output / 'inbox' / (row['key'] + '.html'), page('日次通知' if row['kind'] == 'daily' else '違反通知', body))
        with store.db:
            store.db.execute('UPDATE outbox SET delivered=1 WHERE key=?', (row['key'],))
