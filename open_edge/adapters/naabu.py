"""Configured-port CONNECT observations with explicit missing/refused outcomes."""
import socket
from ..model import Observation, utc_now


def tcp_check(ip, port, timeout):
    try:
        family = socket.AF_INET6 if ':' in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect((ip, port))
        return 'open'
    except ConnectionRefusedError:
        return 'refused'
    except (TimeoutError, OSError):
        return 'missing'


def scan(runner, addresses, connector=tcp_check):
    config = runner.config
    observations = []
    ips = sorted({ip for accepted, _, _ in addresses.values() for ip in accepted})
    schedule = runner.schedule
    outcomes = {}
    # One batch per port. Each IP appears once per batch; batches never overlap.
    for port in config.tcp_ports:
        if not ips:
            break
        delay = max(schedule.next_start, max(schedule.ready.get(ip, 0) for ip in ips)) - schedule.clock()
        if delay > 0:
            schedule.sleep(delay)
        rows = runner.run('naabu', ips, ['-p', str(port), '-s', 'c', '-Pn', '-json',
                          '-rate', str(config.limits['rate']), '-c', '1',
                          '-timeout', str(config.limits['timeout'] * 1000), '-retries', '1'])
        found = {row.get('ip') for row in rows or [] if row.get('port') == port}
        schedule.next_start = schedule.clock() + schedule.spacing
        for ip in ips:
            schedule.finished(ip)
            outcomes[(ip, port)] = ('open', 'naabu', utc_now()) if ip in found else (
                'pending' if rows is not None else 'missing', 'naabu', utc_now())

    pending = {}
    for (ip, port), (result, _, _) in outcomes.items():
        if result == 'pending':
            pending.setdefault(ip, []).append((ip, port))

    def confirm(group):
        results = {}
        for ip, port in group:
            schedule.wait(ip)
            try:
                result = connector(ip, port, config.limits['timeout'])
                results[(ip, port)] = (result, 'socket', utc_now())
            finally:
                schedule.finished(ip)
        return results

    for results in schedule.groups(pending, confirm):
        outcomes.update(results)
    for (root, host), (accepted, rejected, dns) in sorted(addresses.items()):
        for port in config.tcp_ports:
            checks = [{'ip': ip, 'result': outcomes[(ip, port)][0], 'source': outcomes[(ip, port)][1], 'observed_at': outcomes[(ip, port)][2]} for ip in accepted]
            complete = not rejected and all(dns[kind]['rcode'] in ('NOERROR', 'NXDOMAIN') for kind in ('a','aaaa'))
            result = 'missing'
            if any(check['result'] == 'open' for check in checks):
                result = 'open'
            elif checks and complete and all(check['result'] == 'refused' for check in checks):
                result = 'refused'
            observations.append(Observation(root, host, 'tcp', str(port), result, utc_now(), 'naabu+socket', {'checks': checks, 'excluded_addresses': rejected, 'reason': 'incomplete or unreachable' if result == 'missing' else ''}))
    return observations
