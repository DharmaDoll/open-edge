"""Render offline, filterable tables from one run's stored records."""
import json
from collections import defaultdict
from html import escape

from .rules import RULE_CONTRACTS, VERSION


RULE_GUIDE = {
    'DNS-001': ('残存CNAME', 'dnsxでDNSを観測し、CNAMEの参照先がNXDOMAINなら残存候補として表示します。DNS応答が欠測した場合は判定不能です。'),
    'EXPOSURE-001': ('新規公開', '新たに見つかったホスト、到達できたTCPポート、取得できたWebページを確認候補として表示します。継続観測は情報として記録します。'),
    'PORT-001': ('ポート到達性', '設定したTCPポートの接続成功・接続拒否・欠測を記録します。22番への到達だけではSSHの認証方式を判定しません。'),
    'PORT-POLICY-001': ('ポート方針', '設定されたホスト・ドメインの許可ポートと、接続できたTCPポートを比較します。許可外のポートへの接続成功を違反として表示します。'),
    'TAKEOVER-001': ('サービス設定不在候補', '外部CNAMEとHTTP応答を照合します。既知サービスの設定不在を示す応答やHTTP 404を確認候補として表示します。404単独では確定しません。'),
    'TLS-001': ('TLS証明書', 'HTTPSの証明書について信頼性・ホスト名・有効期限を確認します。期限まで30日以内は確認候補、検証失敗は違反として表示します。'),
    'WEB-001': ('Webの変化', 'トップページのタイトルと本文抜粋を前回の観測と比較します。Webタイトルは今回取得した値を表示し、取得できなかった場合は欠測と表示します。'),
    'TEST-001': ('合成テスト', 'テスト用の合成観測による判定結果です。'),
}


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
    links = ''.join(f'<a href="#rule-{escape(rule)}">{escape(rule)}'
                    f' <small>{escape(RULE_GUIDE.get(rule, ("説明未登録",))[0])}</small></a>'
                    for rule in rule_ids(run, config, evaluations))
    return '<nav class="rule-nav" aria-label="ルール別の判定">' + links + '</nav>'


def rule_tables(store, run, config, evaluations, link):
    groups = defaultdict(list)
    for item in evaluations:
        groups[item['rule']].append(item)
    parts = ['<h2>ルール別の判定</h2>',
             '<p class="rule-note">判定の目安：violation は設定違反、review は確認候補、'
             'pass は今回の証拠で問題なし、info は観測情報、unknown は今回の証拠不足です。'
             'unknown を安全な状態とは扱いません。欠測した工程はページ末尾の工程結果で確認できます。</p>']
    dns = {row['id']: json.loads(row['data']) for row in store.db.execute(
        "SELECT id,data FROM observations WHERE run_id=? AND kind='dns'", (run['id'],))}
    web = {row['id']: json.loads(row['data']) for row in store.db.execute(
        "SELECT id,data FROM observations WHERE run_id=? AND kind='web'", (run['id'],))}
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
            if rule == 'WEB-001':
                observation = next((web[i] for i in item['evidence'] if i in web), None)
                title = observation.get('evidence', {}).get('title') if observation and observation['result'] == 'ok' else None
                cells.append(escape(title if title else 'タイトルなし' if observation and observation['result'] == 'ok' else '欠測'))
            cells.append(' '.join(link(i) for i in dict.fromkeys(evidence)))
            rows.append(cells)
        title, description = RULE_GUIDE.get(rule, ('説明未登録', 'このルールの説明は登録されていません。'))
        parts.append(f'<h3 id="rule-{escape(rule)}">{escape(rule)} · {escape(title)}'
                     ' <a class="back-to-top" href="#page-top">↑ ページのトップに戻る</a></h3>')
        parts.append(f'<p class="rule-note">{escape(description)}</p>')
        columns = ['ホスト名', '対象', '判定', '理由']
        if rule == 'DNS-001':
            columns.extend(('A', 'AAAA', 'CNAME', '公開IP'))
        if rule == 'WEB-001':
            columns.append('Webタイトル')
        columns.append('証拠番号')
        parts.append(table(columns, rows,
                           {2: sorted({item['verdict'] for item in groups[rule]})}, '判定記録なし'))
    return ''.join(parts)
