"""Render offline, filterable tables from one run's stored records."""
import json
from collections import defaultdict
from html import escape

from .rules import RULE_CONTRACTS, VERSION


def table(columns, rows, choices, empty):
    """Cells contain escaped text or evidence links built by the report."""
    headers = []
    for index, label in enumerate(columns):
        control = f'<input type="search" aria-label="{label}">'
        if index in choices:
            options = ''.join(f'<option>{escape(value)}</option>' for value in choices[index])
            control = f'<select aria-label="{label}"><option value="">すべて</option>{options}</select>'
        headers.append(f'<th>{label}<br>{control}</th>')
    content = ''.join('<tr>' + ''.join(f'<td>{cell}</td>' for cell in row) + '</tr>' for row in rows)
    return (f'<section data-filter><button type="button">条件をクリア</button> '
            f'<output>{len(rows)} / {len(rows)}</output><table><thead><tr>{"".join(headers)}</tr>'
            f'</thead><tbody>{content}</tbody></table><p hidden>一致する行はありません</p>'
            + ('' if rows else f'<p>{empty}</p>') + '</section>')


def discovery_table(store, run_id):
    hosts = {}
    for row in store.db.execute(
        "SELECT data FROM observations WHERE run_id=? AND kind='discovery' ORDER BY root,host,id",
        (run_id,),
    ):
        observation = json.loads(row['data'])
        evidence = observation['evidence']
        sources, selected = hosts.setdefault((observation['root'], observation['host']), (set(), set()))
        sources.update([observation['source'], *evidence.get('sources', [])])
        selected.add(evidence.get('selected'))
    rows = []
    for (_root, host), (sources, selected) in hosts.items():
        status = '選定' if True in selected else '対象外' if selected == {False} else '不明'
        rows.append((escape(host), escape(', '.join(sorted(sources))), status))
    return '<h2>サブドメイン一覧</h2>' + table(
        ('ホスト名', '取得元', '後続観測'), rows,
        {2: ['選定', '対象外', '不明']}, '列挙記録なし')


def rule_ids(run, config, evaluations):
    enabled = config.get('rules', {}).get('enabled')
    if enabled is None and run['rule_version'] == VERSION:
        enabled = RULE_CONTRACTS.keys() - {'TEST-001'}
    return sorted(set(enabled or ()) | {item['rule'] for item in evaluations})


def rule_navigation(run, config, evaluations):
    links = ''.join(f'<a href="#rule-{escape(rule)}">{escape(rule)}</a>'
                    for rule in rule_ids(run, config, evaluations))
    return '<nav class="rule-nav" aria-label="ルール別の判定">' + links + '</nav>'


def rule_tables(store, run, config, evaluations, link):
    groups = defaultdict(list)
    for item in evaluations:
        groups[item['rule']].append(item)
    parts = ['<h2>ルール別の判定</h2>']
    dns = {row['id']: json.loads(row['data']) for row in store.db.execute(
        "SELECT id,data FROM observations WHERE run_id=? AND kind='dns'", (run['id'],))}
    for rule in rule_ids(run, config, evaluations):
        rows = []
        for item in groups[rule]:
            evidence = [*item['evidence'], *item['data'].get('previous_evidence', [])]
            cells = [escape(item[key]) for key in ('host', 'target', 'verdict', 'detail')]
            if rule == 'DNS-001':
                observation = next((dns[i] for i in item['evidence'] if i in dns), None)
                record = observation.get('evidence', {}) if observation else {}
                for name in ('a', 'aaaa', 'cname'):
                    answer = record.get(name, {})
                    values = answer.get('values', []) if isinstance(answer, dict) else [answer] if isinstance(answer, str) else []
                    rcode = answer.get('rcode') if isinstance(answer, dict) else None
                    cells.append(escape(', '.join(values) if values else '記録なし' if rcode == 'NOERROR' else '欠測'))
                public_ips = record.get('public_ips')
                cells.append(escape(', '.join(public_ips) if public_ips else '記録なし' if public_ips == [] else '欠測'))
            cells.append(' '.join(link(i) for i in dict.fromkeys(evidence)))
            rows.append(cells)
        parts.append(f'<h3 id="rule-{escape(rule)}">{escape(rule)}'
                     ' <a class="back-to-top" href="#page-top">↑ ページのトップに戻る</a></h3>')
        if rule == 'DNS-001':
            parts.append('<p class="rule-note">DNS観測には dnsx を使用します。'
                         'A・AAAA・CNAME応答とCNAME参照先を判定します。</p>')
        columns = ['ホスト名', '対象', '判定', '理由']
        if rule == 'DNS-001':
            columns.extend(('A', 'AAAA', 'CNAME', '公開IP'))
        columns.append('証拠番号')
        parts.append(table(columns, rows,
                           {2: sorted({item['verdict'] for item in groups[rule]})}, '判定記録なし'))
    return ''.join(parts)
