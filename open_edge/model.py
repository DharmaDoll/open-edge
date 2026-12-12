"""Validated configuration and the collector-independent observation contract."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
import hashlib
import ipaddress
import json
import re
import tomllib
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo

SCHEMES = {80: 'http', 8080: 'http', 443: 'https', 8443: 'https'}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('observed_at: timezone required')
    return parsed.astimezone(timezone.utc).isoformat()


def hostname(value):
    if not isinstance(value, str):
        raise ValueError('hostname: string required')
    name = value.rstrip('.').encode('idna').decode('ascii').lower()
    if len(name) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in name.split('.')):
        raise ValueError('hostname: invalid DNS name')
    return name


def in_scope(name, root):
    return name == root or name.endswith('.' + root)


def public_ip(value):
    address = ipaddress.ip_address(value)
    return address.is_global and not (address.is_multicast or address.is_reserved or address.is_unspecified or address.is_loopback or address.is_link_local or address.is_private)


def clean_url(value):
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return ''
    host = parts.hostname
    if ':' in host:
        host = '[' + host + ']'
    port = parts.port
    authority = host if port is None else f'{host}:{port}'
    return urlunsplit((parts.scheme, authority, parts.path or '/', '', ''))


class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style', 'template'):
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'template'):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def display_text(value, limit=4000):
    parser = TextExtractor()
    parser.feed(str(value)[:262144])
    return ' '.join(' '.join(parser.parts).split())[:limit]


def fingerprint(title, text):
    # ISO-like dates are volatile; preserve other numbers, including versions.
    normalized = re.sub(r'\b\d{4}[-/]\d{2}[-/]\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:\d{2})?)?\b', '<date>', title + '\n' + text)
    return hashlib.sha256(' '.join(normalized.split()).encode()).hexdigest()


@dataclass
class Config:
    domains: list[str]
    tcp_ports: list[int] = field(default_factory=list)
    web_ports: list[int] = field(default_factory=list)
    report_timezone: str = 'Asia/Tokyo'
    rules: dict = field(default_factory=dict, kw_only=True)
    port_policies: list = field(default_factory=list, kw_only=True)
    takeover_profiles: list = field(default_factory=list, kw_only=True)
    tools: dict = field(default_factory=dict)
    limits: dict = field(default_factory=lambda: {'timeout': 10, 'rate': 10, 'concurrency': 10, 'process_timeout': 600, 'ip_interval_ms': 100})

    @classmethod
    def load(cls, path):
        with open(path, 'rb') as stream:
            data = tomllib.load(stream)
        # Accept pre-removal configuration files without enabling model calls.
        data.pop('llm_summary', None)
        data.pop('summary', None)
        config = cls(**data)
        if not isinstance(config.takeover_profiles, list):
            raise ValueError('takeover_profiles: expected array of tables')
        suffixes = set()
        for profile in config.takeover_profiles:
            if not isinstance(profile, dict) or set(profile) != {'suffix', 'status', 'title', 'message'}:
                raise ValueError('takeover_profiles: expected suffix, status, title and message')
            if any(not isinstance(profile[k], str) or not profile[k].strip() for k in ('suffix','title','message')):
                raise ValueError('takeover_profiles: empty or invalid text')
            profile['suffix'] = hostname(profile['suffix'])
            if profile['suffix'] in suffixes or '.' not in profile['suffix'] or type(profile['status']) != int or not 100 <= profile['status'] <= 599:
                raise ValueError('takeover_profiles: invalid suffix or HTTP status')
            suffixes.add(profile['suffix'])
        if not isinstance(config.port_policies, list):
            raise ValueError('port_policies: expected array of tables')
        seen = set()
        for policy in config.port_policies:
            if not isinstance(policy, dict) or set(policy) not in (
                {'host', 'allowed_ports'}, {'domain', 'allowed_ports'}
            ):
                raise ValueError('port_policies: specify host or domain, and allowed_ports')
            scope = 'host' if 'host' in policy else 'domain'
            policy[scope] = hostname(policy[scope])
            ports = policy['allowed_ports']
            if not isinstance(ports, list) or any(type(port) != int or not 1 <= port <= 65535 for port in ports):
                raise ValueError('port_policies.allowed_ports: expected ports in 1..65535')
            key = (scope, policy[scope])
            if key in seen:
                raise ValueError('port_policies: duplicate scope')
            seen.add(key)
        from .rules import validate_rules
        if not isinstance(config.rules, dict) or set(config.rules) - {'enabled'}:
            raise ValueError('rules: expected enabled')
        if 'enabled' in config.rules:
            validate_rules(config.rules['enabled'])
        if not isinstance(config.domains, list) or not config.domains:
            raise ValueError('domains: at least one root required')
        config.domains = sorted(set(hostname(name) for name in config.domains))
        for name in ('tcp_ports', 'web_ports'):
            ports = getattr(config, name)
            if not isinstance(ports, list) or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
                raise ValueError(name + ': expected integers in 1..65535')
            setattr(config, name, sorted(set(ports)))
        if not set(config.web_ports) <= set(config.tcp_ports):
            raise ValueError('web_ports: must be contained in tcp_ports')
        if not set(config.web_ports) <= SCHEMES.keys():
            raise ValueError('web_ports: unsupported scheme')
        ZoneInfo(config.report_timezone)
        if any(not isinstance(value, dict) for value in (config.tools, config.limits)):
            raise ValueError('tools, limits: TOML tables required')
        defaults = cls([]).limits
        config.limits = defaults | config.limits
        if any(type(value) is not int or value <= 0 for value in config.limits.values()):
            raise ValueError('limits: positive integers required')
        if config.limits.get('max_hosts', len(config.domains)) < len(config.domains):
            raise ValueError('limits.max_hosts: must accommodate every root domain')
        return config

    def snapshot(self):
        # Secrets are environment variables or provider files, never config values.
        return asdict(self)


@dataclass
class Observation:
    root: str
    host: str
    kind: str
    target: str
    result: str
    observed_at: str
    source: str
    evidence: dict = field(default_factory=dict)
    id: int | None = None

    def validate(self, config, synthetic=False):
        self.root, self.host = hostname(self.root), hostname(self.host)
        if self.root not in config.domains or not in_scope(self.host, self.root):
            raise ValueError('observation: out of scope')
        self.observed_at = timestamp(self.observed_at)
        allowed = {'discovery', 'dns', 'tcp', 'web', 'tls'}
        if synthetic:
            allowed.add('synthetic')
        if self.kind not in allowed:
            raise ValueError('observation.kind: unsupported')
        results = {'discovery': {'found', 'missing'}, 'tcp': {'open', 'refused', 'missing'},
                   'tls': {'ok', 'invalid', 'missing'}, 'web': {'ok', 'missing'}, 'dns': {'ok', 'clear', 'dangling', 'missing'},
                   'synthetic': {'violation', 'pass', 'unknown'}}
        if self.result not in results[self.kind]:
            raise ValueError('observation.result: unsupported value for kind')
        if not isinstance(self.evidence, dict):
            raise ValueError('evidence: object required')
        if self.kind == 'tcp':
            port = int(self.target)
            if port not in config.tcp_ports:
                raise ValueError('observation.target: unconfigured port')
            self.target = str(port)
        if self.kind == 'web':
            self.target = clean_url(self.target)
            parts = urlsplit(self.target)
            port = parts.port or (443 if parts.scheme == 'https' else 80)
            if parts.hostname != self.host or port not in config.web_ports or parts.scheme != SCHEMES[port]:
                raise ValueError('web target: outside configured endpoint')
            self.evidence = {key: self.evidence[key] for key in ('status', 'title', 'text', 'location', 'ip', 'reason') if key in self.evidence}
            for key in ('title', 'text'):
                self.evidence[key] = display_text(self.evidence.get(key, ''))
            self.evidence['location'] = clean_url(self.evidence.get('location', ''))
        return self


def load_fixture(path, config):
    with open(path) as stream:
        data = json.load(stream)
    observations = [Observation(**item).validate(config, synthetic=True) for item in data['observations']]
    sources = data.get('sources', [{'name': 'fixture', 'status': 'success'}])
    for source in sources:
        if source.get('status') not in ('success', 'partial', 'failed', 'skipped'):
            raise ValueError('sources.status: invalid')
    return observations, sources
