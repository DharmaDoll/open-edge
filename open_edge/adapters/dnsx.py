"""DNS responses and validated addresses; vulnerability decisions live in rules."""
import ipaddress
from ..model import Observation, hostname, public_ip, utc_now


def dns_query(runner, names, record_type):
    if not names:
        return {}
    # dnsx 1.3.1 filters empty answers with explicit record selectors. Recon
    # preserves them; excluding every other type keeps this a single-type query.
    query_types = ('a', 'aaaa', 'cname', 'ns', 'txt', 'srv', 'ptr', 'mx', 'soa', 'axfr', 'caa')
    excluded = ','.join(kind for kind in query_types if kind != record_type)
    rows = runner.run('dnsx', sorted(names), ['-' + record_type, '-recon', '-e', excluded,
        '-rcode', 'noerror,nxdomain,servfail,refused', '-json', '-rl', str(runner.config.limits['rate']),
        '-t', str(runner.config.limits['concurrency']), '-retry', '1'])
    result = {}
    for row in rows or []:
        try:
            name = hostname(row['host'])
            if name in names:
                values = row.get(record_type, [])
                if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                    continue
                result[name] = {'rcode': str(row.get('status_code', '')).upper(), 'values': values}
        except (KeyError, ValueError, UnicodeError):
            continue
    missing = sorted(name for name in names if name not in result or result[name]['rcode'] not in ('NOERROR', 'NXDOMAIN'))
    if rows is not None and missing:
        runner.records[-1].update(status='partial', missing=missing, query_type=record_type)
    return result


def resolve(runner, hosts):
    observations = []
    names = {host for _, host in hosts}
    # Query types separately so one combined status cannot hide a failure.
    answers = {kind: dns_query(runner, names, kind) for kind in ('a', 'aaaa', 'cname')}
    targets = set()
    for answer in answers['cname'].values():
        for value in answer['values']:
            try:
                targets.add(hostname(value))
            except (ValueError, UnicodeError):
                pass
    target_answers = dns_query(runner, targets, 'a')
    addresses = {}
    for root, host in sorted(hosts):
        evidence = {kind: answers[kind].get(host, {'rcode': 'MISSING', 'values': []}) for kind in answers}
        cname_answer = evidence['cname']
        cnames = cname_answer['values']
        if cnames and cname_answer['rcode'] in ('NOERROR', 'NXDOMAIN'):
            try:
                target = hostname(cnames[-1])
                evidence.update(cname_query=cname_answer, cname=target,
                                target_answer=target_answers.get(target, {'rcode': 'MISSING', 'values': []}))
            except (ValueError, UnicodeError):
                evidence['target_answer'] = {'rcode': 'MISSING', 'values': []}
        complete = cname_answer['rcode'] in ('NOERROR', 'NXDOMAIN')
        if cnames:
            complete = complete and evidence.get('target_answer', {}).get('rcode') in ('NOERROR', 'NXDOMAIN')
        observations.append(Observation(root, host, 'dns', host, 'ok' if complete else 'missing', utc_now(), 'dnsx', evidence))
        accepted, rejected = [], []
        for kind in ('a', 'aaaa'):
            for value in evidence[kind]['values']:
                try:
                    if public_ip(value):
                        accepted.append(str(ipaddress.ip_address(value)))
                    else:
                        rejected.append(value)
                except ValueError:
                    rejected.append(value)
        addresses[(root, host)] = (sorted(set(accepted)), rejected, evidence)
    return observations, addresses
