"""Bounded ProjectDiscovery subprocesses and scoped, explicit-target collection."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import urljoin
from .model import Observation, SCHEMES, clean_url, display_text, hostname, in_scope, public_ip, utc_now

TOOLS = ('subfinder', 'dnsx', 'naabu', 'httpx')
MARKERS = {'subfinder': '-collect-sources', 'dnsx': '-exclude-type', 'naabu': '-scan-type', 'httpx': '-no-fallback-scheme'}


def command(argv, timeout=30, limit=8_000_000, config_dir=None):
    """Drain both streams with bounded memory, wall time and no shell expansion."""
    environment = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    if config_dir is not None:
        Path(config_dir).mkdir(parents=True, exist_ok=True)
        environment['XDG_CONFIG_HOME'] = str(Path(config_dir).resolve())
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, start_new_session=True)
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
            selector.register(process.stderr, selectors.EVENT_READ, 'stderr')
            deadline = time.monotonic() + timeout
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('tool timeout')
                for key, _ in selector.select(min(remaining, 1)):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    buffers[key.data].extend(chunk)
                    if sum(map(len, buffers.values())) > limit:
                        raise RuntimeError('tool output exceeded limit')
        process.wait(timeout=max(0.1, deadline-time.monotonic()))
        return process.returncode, bytes(buffers['stdout']).decode(errors='replace'), bytes(buffers['stderr']).decode(errors='replace')
    finally:
        if process.poll() is None:
            import signal
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        process.stdout.close()
        process.stderr.close()


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def lock_tools(config, output):
    with tempfile.TemporaryDirectory(prefix='open-edge-versions-', dir=Path(output).resolve().parent) as directory:
        versions = inspect_tools(config, directory)
    # Explicit lock operation creates a new file; upgrades require a new path.
    with Path(output).open('x') as stream:
        json.dump(versions, stream, indent=2)
        stream.write('\n')


def inspect_tools(config, directory):
    versions = {}
    for name in TOOLS:
        candidate = config.tools.get(name, name)
        executable = shutil.which(candidate)
        if not executable:
            raise ValueError(f'tools.{name}: executable missing')
        executable = str(Path(executable).resolve())
        code, out, err = command([executable, '-h'], config_dir=directory)
        if code or MARKERS[name] not in out + err:
            raise ValueError(f'tools.{name}: incompatible CLI (ProjectDiscovery required)')
        code, out, err = command([executable, '-version'], config_dir=directory)
        version = re.search(r'v?\d+\.\d+\.\d+', out + err)
        if code or not version:
            raise ValueError(f'tools.{name}: version unavailable')
        versions[name] = {'path': executable, 'version': version.group(), 'sha256': digest(executable)}
    return versions


class ToolRunner:
    def __init__(self, config, directory):
        self.config = config
        self.directory = Path(directory)
        self.records = []
        self.sequence = 0
        self.settings = self.directory / 'empty.yaml'
        self.settings.write_text('{}\n')
        with open(config.tools.get('lock', 'config/tools.lock.json')) as stream:
            self.lock = json.load(stream)

    def run(self, tool, names, args):
        self.sequence += 1
        record = {'name': tool, 'status': 'failed', 'inputs': list(names), 'args': args}
        self.records.append(record)
        try:
            pinned = self.lock[tool]
            if digest(pinned['path']) != pinned['sha256']:
                raise ValueError('binary differs from tools lock')
            record['version'] = pinned['version']
            record['sha256'] = pinned['sha256']
            input_file = self.directory / f'input-{self.sequence}.txt'
            input_file.write_text('\n'.join(names) + '\n')
            flag = '-dL' if tool == 'subfinder' else '-l'
            argv = [pinned['path'], flag, str(input_file), *args, '-silent', '-duc']
            if tool in ('subfinder', 'naabu', 'httpx'):
                argv += ['-config', str(self.settings)]
            if tool == 'subfinder':
                argv += ['-pc', self.config.tools.get('provider_config', str(self.settings))]
            code, stdout, _ = command(argv, self.config.limits['process_timeout'], config_dir=self.directory / 'xdg')
            record['exit_code'] = code
            if code:
                raise ValueError('tool returned a nonzero exit code')
            rows = [json.loads(line) for line in stdout.splitlines() if line.strip()]
            if any(not isinstance(row, dict) for row in rows):
                raise ValueError('invalid JSONL record')
            record['status'] = 'success'
            return rows
        except (ValueError, OSError, KeyError, RuntimeError) as error:
            # Raw stderr may contain provider credentials or response bodies.
            record['reason'] = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__ + ': cannot execute pinned tool'
            return None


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


def collect(config, known_hosts, runner_factory=ToolRunner, connector=tcp_check):
    work_dir = config.tools.get('work_dir')
    if work_dir:
        Path(work_dir).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='open-edge-', dir=work_dir) as temporary:
        try:
            runner = runner_factory(config, temporary)
        except (OSError, ValueError) as error:
            return [], [{'name': 'tools', 'status': 'failed', 'reason': type(error).__name__ + ': tools lock unavailable'}]
        observations = []
        hosts = set(known_hosts) | {(root, root) for root in config.domains}
        rows = runner.run('subfinder', config.domains, ['-json', '-cs', '-rl', str(config.limits['rate'])])
        provenance = {}
        for row in rows or []:
            try:
                name = hostname(row['host'])
            except (KeyError, ValueError, UnicodeError):
                continue
            for root in config.domains:
                if in_scope(name, root):
                    hosts.add((root, name))
                    provenance[name] = row.get('sources', [])
        for root, host in sorted(hosts):
            observations.append(Observation(root, host, 'discovery', host, 'found', utc_now(), 'subfinder' if host in provenance else 'history-or-root', {'sources': provenance.get(host, [])}))
        host_limit = config.limits.get('max_hosts')
        if host_limit is not None:
            roots = {(root, root) for root in config.domains}
            ordered = sorted(roots) + sorted(hosts - roots)
            omitted = ordered[host_limit:]
            hosts = set(ordered[:host_limit])
            if omitted:
                runner.records.append({'name': 'scope', 'status': 'partial', 'reason': 'configured max_hosts exceeded',
                                       'selected': len(hosts), 'omitted': len(omitted)})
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
            result = 'clear' if cname_answer['rcode'] in ('NOERROR', 'NXDOMAIN') else 'missing'
            if cnames and cname_answer['rcode'] in ('NOERROR', 'NXDOMAIN'):
                try:
                    target = hostname(cnames[-1])
                    target_answer = target_answers.get(target, {'rcode': 'MISSING', 'values': []})
                    evidence.update(cname_query=cname_answer, cname=target, target_answer=target_answer)
                    result = 'dangling' if target_answer['rcode'] == 'NXDOMAIN' else ('clear' if target_answer['rcode'] == 'NOERROR' else 'missing')
                except (ValueError, UnicodeError):
                    result = 'missing'
            observations.append(Observation(root, host, 'dns', host, result, utc_now(), 'dnsx', evidence))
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
        ips = sorted({ip for accepted, _, _ in addresses.values() for ip in accepted})
        found = set()
        scan_ok = False
        if ips and config.tcp_ports:
            rows = runner.run('naabu', ips, ['-p', ','.join(map(str, config.tcp_ports)), '-s', 'c', '-Pn', '-json', '-rate', str(config.limits['rate']), '-c', str(config.limits['concurrency']), '-timeout', str(config.limits['timeout'] * 1000), '-retries', '1'])
            scan_ok = rows is not None
            for row in rows or []:
                if row.get('ip') in ips and type(row.get('port')) is int and row['port'] in config.tcp_ports:
                    found.add((row['ip'], row['port']))
        outcomes = {}
        for ip in ips:
            for port in config.tcp_ports:
                if (ip, port) in found:
                    outcomes[(ip, port)] = ('open', 'naabu', utc_now())
                elif scan_ok:
                    result = connector(ip, port, config.limits['timeout'])
                    outcomes[(ip, port)] = (result, 'socket', utc_now())
                    time.sleep(1 / config.limits['rate'])
                else:
                    outcomes[(ip, port)] = ('missing', 'naabu', utc_now())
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
                if port in config.web_ports:
                    open_ips = [check['ip'] for check in checks if check['result'] == 'open']
                    observations.append(web_observation(runner, root, host, port, open_ips))
        for o in observations:
            o.validate(config)
        return observations, runner.records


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
        rows = runner.run('httpx', [url], args)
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
