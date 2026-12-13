"""Bounded ProjectDiscovery subprocesses and scoped, explicit-target collection."""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
import time
from threading import Lock
from .adapters.scheduling import Schedule
from .adapters import Adapters
from .progress import progress
from .adapters.naabu import tcp_check
from .adapters.httpx import web_observation as web_observation  # Keep existing import path.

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
        self.sequence_lock = Lock()
        self.settings = self.directory / 'empty.yaml'
        self.settings.write_text('{}\n')
        with open(config.tools.get('lock', 'config/tools.lock.json')) as stream:
            self.lock = json.load(stream)

    def run(self, tool, names, args):
        with self.sequence_lock:
            self.sequence += 1
            sequence = self.sequence
        record = {'name': tool, 'status': 'failed', 'inputs': list(names), 'args': args}
        self.records.append(record)
        try:
            pinned = self.lock[tool]
            if digest(pinned['path']) != pinned['sha256']:
                raise ValueError('binary differs from tools lock')
            record['version'] = pinned['version']
            record['sha256'] = pinned['sha256']
            input_file = self.directory / f'input-{sequence}.txt'
            input_file.write_text('\n'.join(names) + '\n')
            flag = '-dL' if tool == 'subfinder' else '-l'
            argv = [pinned['path'], flag, str(input_file), *args, '-silent', '-duc']
            if tool in ('subfinder', 'naabu', 'httpx'):
                argv += ['-config', str(self.settings)]
            if tool == 'subfinder':
                argv += ['-pc', self.config.tools.get('provider_config', str(self.settings))]
            code, stdout, _ = command(argv, self.config.limits['process_timeout'], config_dir=self.directory / f'xdg-{sequence}')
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


def collect_stages(config, known_hosts, runner_factory=ToolRunner, connector=tcp_check, adapters=None, *, targets=None, origin=None):
    adapters = adapters or Adapters()
    work_dir = config.tools.get('work_dir')
    if work_dir:
        Path(work_dir).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='open-edge-', dir=work_dir) as temporary:
        try:
            runner = runner_factory(config, temporary)
        except (OSError, ValueError) as error:
            yield [], [{'name': 'tools', 'status': 'failed', 'reason': type(error).__name__ + ': tools lock unavailable'}]
            return
        if targets is None:
            progress('サブドメイン列挙中')
            observations = adapters.discover(runner, config.domains, known_hosts)
        else:
            from .model import Observation, utc_now
            observations = [Observation(root, host, 'discovery', host, 'found', utc_now(), 'saved-selection', {})
                            for root, host in sorted(targets)]
            runner.records.append({'name': 'selection', 'status': 'success', 'source_run': origin})
        for observation in observations:
            observation.validate(config)
        hosts = {(o.root, o.host) for o in observations}
        threshold = config.limits.get('discovery_stop_threshold', 1000)
        candidate_count = len({host for _, host in hosts})
        progress(f'候補 {candidate_count} ホスト / 停止基準 {threshold} 件超')
        discovery_failed = any(r['status'] in ('failed', 'partial') for r in runner.records)
        if discovery_failed or candidate_count > threshold:
            progress('後続工程停止 ' + ('列挙不完全' if discovery_failed else '候補数超過'))
            for observation in observations:
                observation.evidence['selected'] = False
            runner.records.append({
                'name': 'discovery_gate', 'status': 'partial',
                'reason': 'discovery incomplete' if discovery_failed else 'candidate threshold exceeded; DNS/TCP/Web not started',
                'code': 'discovery_incomplete' if discovery_failed else 'candidate_limit',
                'candidate_count': candidate_count, 'threshold': threshold,
            })
            yield observations, runner.records
            return
        host_limit = config.limits.get('max_hosts')
        if host_limit is not None:
            roots = {(root, root) for root in config.domains} & hosts
            ordered = sorted(roots) + sorted(hosts - roots)
            omitted = ordered[host_limit:]
            hosts = set(ordered[:host_limit])
            if omitted:
                runner.records.append({'name': 'scope', 'status': 'partial', 'reason': 'configured max_hosts exceeded',
                                       'selected': len(hosts), 'omitted': len(omitted)})
        progress(f'DNS観測中 対象 {len(hosts)} 組（起点・ホスト）')
        dns, addresses = adapters.resolve(runner, hosts)
        for observation in observations:
            observation.evidence['selected'] = (observation.root, observation.host) in hosts
        for observation in dns:
            observation.validate(config)
            accepted, rejected, _ = addresses[(observation.root, observation.host)]
            observation.evidence.update(public_ips=list(accepted), excluded_addresses=list(rejected))
        boundary = len(runner.records)
        yield observations + dns, runner.records[:boundary]
        enabled = set(config.rules.get('enabled', []))
        if targets is not None and 'enabled' in config.rules and not enabled.intersection({'TLS-001', 'PORT-POLICY-001', 'PORT-001', 'WEB-001', 'EXPOSURE-001', 'TAKEOVER-001'}):
            return

        runner.schedule = Schedule(config)
        runner.schedule.configure(addresses, config.domains)
        progress(f'TCP観測中 設定ポート数 {len(config.tcp_ports)}')
        tcp = adapters.scan(runner, addresses, connector)
        progress(f'TCP終了 {len(tcp)} 件 / 欠測 {sum(o.result == "missing" for o in tcp)} 件')
        for observation in tcp:
            observation.validate(config)
        before_web = len(runner.records)
        yield tcp, runner.records[boundary:before_web]
        if 'enabled' not in config.rules or 'TLS-001' in enabled:
            progress('TLS観測中')
            tls = adapters.tls(runner, tcp)
            for observation in tls:
                observation.validate(config)
            yield tls, [{'name': 'tls', 'status': 'partial' if any(o.result == 'missing' for o in tls) else 'success',
                         'endpoints': len(tls)}]
        if targets is not None and 'enabled' in config.rules and not enabled.intersection({'WEB-001', 'EXPOSURE-001', 'TAKEOVER-001'}):
            return
        progress('Web観測中')
        web = adapters.observe(runner, tcp)
        progress(f'Web終了 {len(web)} 件 / 欠測 {sum(o.result == "missing" for o in web)} 件')
        for observation in web:
            observation.validate(config)
        web_records = sorted(runner.records[before_web:], key=lambda r: (r.get('inputs', []), r.get('args', [])))
        yield web, web_records


def collect(config, known_hosts, runner_factory=ToolRunner, connector=tcp_check, adapters=None):
    observations, sources = [], []
    for batch, records in collect_stages(config, known_hosts, runner_factory, connector, adapters):
        observations.extend(batch)
        sources.extend(records)
    return observations, sources
