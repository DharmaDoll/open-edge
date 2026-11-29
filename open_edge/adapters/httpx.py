"""Pinned-IP top-page observations; never follow redirects."""
from urllib.parse import urljoin
from ..model import Observation, SCHEMES, clean_url, display_text, utc_now


def web_observation(runner, root, host, port, ips):
    scheme = SCHEMES[port]
    original = f'{scheme}://{host}:{port}/'
    observation = Observation(root, host, 'web', original, 'missing', utc_now(), 'httpx', {'reason': 'no reachable address'})
    if ips:
        observation.evidence = {'reason': 'HTTP response unavailable'}
    for ip in ips:
        authority = '[' + ip + ']' if ':' in ip else ip
        url = f'{scheme}://{authority}:{port}/'
        host_header = host if port in (80, 443) else f'{host}:{port}'
        # These dynamic-value flags need explicit '=' values. Bare -strip can
        # consume the following -H flag in httpx 1.12.0, dropping the Host header.
        args = ['-nfs', '-json', '-sc', '-title', '-location', '-bp=4000', '-strip=html', '-H', f'Host: {host_header}', '-rl', str(runner.config.limits['rate']), '-t', '1', '-timeout', str(runner.config.limits['timeout']), '-rstr', '262144']
        if scheme == 'https':
            args += ['-sni', host]
        runner.schedule.wait(ip)
        try:
            rows = runner.run('httpx', [url], args)
        finally:
            runner.schedule.finished(ip)
        for row in rows or []:
            if row.get('failed') or not isinstance(row.get('status_code'), int):
                continue
            actual_ip = row.get('host_ip', row.get('host'))
            if actual_ip != ip:
                observation.evidence = {'reason': 'unexpected connected address'}
                continue
            observation.result = 'ok'
            observation.evidence = {'ip': ip, 'status': row['status_code'], 'title': display_text(row.get('title', '')), 'text': display_text(row.get('body_preview', '')), 'location': clean_url(urljoin(original, row.get('location', ''))) if row.get('location') else ''}
            return observation
    return observation


def observe(runner, tcp_observations):
    groups = {}
    for index, observation in enumerate(tcp_observations):
        port = int(observation.target)
        if port in runner.config.web_ports:
            ips = [c['ip'] for c in observation.evidence['checks'] if c['result'] == 'open']
            lane = ips[0] if len(ips) == 1 else None
            groups.setdefault(lane, []).append((index, observation, port, ips))

    def fetch(group):
        return [(index, web_observation(runner, o.root, o.host, port, ips))
                for index, o, port, ips in group]

    indexed = [item for group in runner.schedule.groups(groups, fetch) for item in group]
    return [observation for _, observation in sorted(indexed)]
