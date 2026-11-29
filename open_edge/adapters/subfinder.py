"""Passive discovery adapter; no DNS or service access."""
from ..model import Observation, hostname, in_scope, utc_now


def discover(runner, roots, known_hosts):
    hosts = set(known_hosts) | {(root, root) for root in roots}
    rows = runner.run('subfinder', roots, ['-json', '-cs', '-rl', str(runner.config.limits['rate'])])
    provenance = {}
    for row in rows or []:
        try:
            name = hostname(row['host'])
        except (KeyError, ValueError, UnicodeError):
            continue
        for root in roots:
            if in_scope(name, root):
                hosts.add((root, name))
                sources = row.get('sources', [])
                if not isinstance(sources, list):
                    sources = []
                provenance.setdefault(name, set()).update(s for s in sources if isinstance(s, str))
    return [Observation(root, host, 'discovery', host, 'found', utc_now(),
                        'subfinder' if host in provenance else 'history-or-root',
                        {'sources': sorted(provenance.get(host, []))}) for root, host in sorted(hosts)]
