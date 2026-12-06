"""Pure rules. Register stable IDs, evidence contracts and synthetic examples here."""
from dataclasses import dataclass, field
import json
from .model import fingerprint

VERSION = '3'


@dataclass
class Evaluation:
    rule: str
    root: str
    host: str
    target: str
    verdict: str
    detail: str
    evidence: list[int] = field(default_factory=list)
    data: dict = field(default_factory=dict)

    @property
    def key(self):
        return json.dumps([self.rule, self.root, self.host, self.target], ensure_ascii=False)


def dns_result(observation):
    """Pure decision over DNS evidence; accept legacy synthetic snapshots."""
    evidence = observation.evidence
    query = evidence.get('cname_query', evidence.get('cname'))
    if not isinstance(query, dict):
        return observation.result if observation.result in ('clear', 'dangling', 'missing') else 'missing'
    if query.get('rcode') not in ('NOERROR', 'NXDOMAIN'):
        return 'missing'
    if not query.get('values'):
        return 'clear'
    target_code = evidence.get('target_answer', {}).get('rcode')
    return {'NXDOMAIN': 'dangling', 'NOERROR': 'clear'}.get(target_code, 'missing')


def evaluate_observation(observation, previous, day):
    o = observation
    evidence = [] if o.id is None else [o.id]
    common = dict(root=o.root, host=o.host, target=o.target, evidence=evidence)
    missing = o.result == 'missing'
    if o.kind == 'synthetic':
        return [Evaluation('TEST-001', **common, verdict=o.result, detail='合成違反の状態遷移')]
    if o.kind == 'tcp':
        result = {'open': '検出あり', 'refused': '検出なし', 'missing': '欠測'}[o.result]
        if o.target == '22':
            result += ' / SSH 認証方式は不明'
        return [Evaluation('PORT-001', **common, verdict='unknown' if missing else 'info', detail=result)]
    if o.kind == 'web':
        current = fingerprint(o.evidence.get('title', ''), o.evidence.get('text', ''))
        key = Evaluation('WEB-001', **common, verdict='', detail='').key
        prior = previous.get(key)
        changed = not prior or prior['data'].get('fingerprint') != current
        return [Evaluation('WEB-001', **common, verdict='unknown' if missing else 'info', detail='欠測' if missing else ('初観測・内容変更' if changed else '変更なし'), data={'fingerprint': current, 'changed': changed, 'previous_evidence': prior['evidence'] if prior else []})]
    if o.kind == 'dns':
        key = Evaluation('DNS-001', **common, verdict='', detail='').key
        prior = previous.get(key, {}).get('data', {})
        cname = o.evidence.get('cname')
        if isinstance(cname, dict):
            cname = None
        result = dns_result(o)
        missing = result == 'missing'
        candidate = result == 'dangling'
        dates = prior.get('dates', []) if prior.get('cname') == cname else []
        dates = sorted(set(dates + [day])) if candidate else []
        first = prior.get('first_evidence') if prior.get('cname') == cname else None
        first = first or evidence
        detail = f'残存 CNAME 候補（{len(dates)}観測日）' if candidate else ('欠測' if missing else '残存の証拠なし')
        return [Evaluation('DNS-001', **common, verdict='unknown' if missing else ('review' if candidate else 'pass'), detail=detail,
                           data={'cname': cname, 'dates': dates, 'first_evidence': first if candidate else [],
                                 'previous_evidence': first if candidate and first != evidence else []})]
    return []


# New collectors can emit the same evidence contract without changing storage.
RULES = {'observations-v1': evaluate_observation}
RULE_CONTRACTS = {
    'PORT-001': 'TCP open/refused/missing. Examples: 443 open, 25 refused, 8080 missing.',
    'WEB-001': 'URL, title, visible text. Date-only change is stable; title change differs.',
    'DNS-001': 'CNAME and target NXDOMAIN. SERVFAIL is unknown; recovery is pass.',
    'TAKEOVER-001': 'Same-run DNS and HTTP observations match an operator-configured unbound service response.',
    'EXPOSURE-001': 'Discovery/open TCP/successful Web and previous valid observation.',
    'TEST-001': 'Synthetic-only violation/pass/unknown for notification acceptance tests.',
}


def validate_rules(ids):
    if not isinstance(ids, list) or any(not isinstance(i, str) or i not in RULE_CONTRACTS or i == 'TEST-001' for i in ids):
        raise ValueError('rules.enabled: expected production rule IDs')
    return ids


def takeover(web, dns, profiles, previous, day):
    refs = [o.id for o in (dns, web) if o and o.id is not None]
    e = Evaluation('TAKEOVER-001', web.root, web.host, web.target, 'unknown', 'DNS・HTTP証拠不足', refs)
    prior = previous.get(e.key, {}).get('data', {})
    cname = dns.evidence.get('cname') if dns else None
    if not dns or dns.result == 'missing':
        e.data = {**prior, 'gap': True}
        return e
    matches = [p for p in profiles if isinstance(cname, str) and
               (cname == p['suffix'] or cname.endswith('.' + p['suffix']))]
    if not matches:
        if prior:
            e.verdict, e.detail = 'info', '参照先が対象サービス外に変更'
            return e
        return None
    profile = max(matches, key=lambda p: len(p['suffix']))
    if prior.get('cname') != cname or prior.get('profile') != profile:
        prior = {}
    e.data = {**prior, 'cname': cname, 'profile': profile}
    http = web.evidence
    if web.result != 'ok' or not http.get('title') or not http.get('text'):
        e.data['gap'] = True
        return e
    if http.get('status') == profile['status'] and http['title'] == profile['title'] and profile['message'] in http['text']:
        dates = sorted(set(prior.get('dates', []) + [day]))
        history = prior.get('normal_refs', []) + prior.get('first_refs', [])
        e.data.update(dates=dates, first_refs=prior.get('first_refs', refs), previous_evidence=history)
        e.detail = f"{cname} / 設定不在を示す応答「{profile['message']}」 / {len(dates)}観測日 ({dates[0]} ～ {dates[-1]})"
        if prior.get('normal_day'):
            e.detail += ' / 以前の通常応答 ' + prior['normal_day']
        if prior.get('gap'):
            e.detail += ' / 間に欠測あり'
        e.verdict = 'review'
    else:
        e.verdict, e.detail = 'info', '設定不在の応答条件に一致せず'
        e.data = {'cname': cname, 'profile': profile}
        if 200 <= http.get('status', 0) < 300:
            e.data.update(normal_day=day, normal_refs=refs)
    return e


def evaluate(observations, previous, day, enabled=None, profiles=()):
    results = {}
    dns = {(o.root,o.host): o for o in observations if o.kind == 'dns'}
    for o in observations:
        if profiles and o.kind == 'web' and (enabled is None or 'TAKEOVER-001' in enabled):
            item = takeover(o, dns.get((o.root,o.host)), profiles, previous, day)
            if item:
                results[item.key] = item
        for rule in RULES.values():
            for evaluation in rule(o, previous, day):
                results[evaluation.key] = evaluation
        visible = (o.kind, o.result) in {('discovery', 'found'), ('tcp', 'open'), ('web', 'ok')}
        if visible:
            target = o.kind + ':' + o.target
            e = Evaluation('EXPOSURE-001', o.root, o.host, target, 'review', '初めて観測', [o.id])
            prior = previous.get(e.key)
            if prior:
                e.verdict, e.detail = 'info', '観測継続'
                e.data['previous_evidence'] = prior['evidence']
            if o.kind == 'tcp':
                port_key = json.dumps(['PORT-001', o.root, o.host, o.target], ensure_ascii=False)
                if previous.get(port_key, {}).get('detail', '').startswith('検出なし'):
                    e.verdict, e.detail = 'review', '接続拒否の後に再到達'
            results[e.key] = e
    for key, prior in previous.items():
        if key not in results and prior['rule'] not in ('EXPOSURE-001', 'TAKEOVER-001'):
            results[key] = Evaluation(prior['rule'], prior['root'], prior['host'], prior['target'], 'unknown', '今回の証拠が欠測')
    return [e for e in results.values() if enabled is None or e.rule in enabled]


def transition(previous_state, verdict, baseline):
    if verdict == 'violation':
        event = None
        if previous_state != 'active':
            event = 'baseline' if baseline else ('recurrence' if previous_state == 'resolved' else 'new')
        return 'active', event
    if verdict == 'pass' and previous_state == 'active':
        return 'resolved', 'resolved'
    return previous_state, None
