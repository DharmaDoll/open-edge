"""Verify one TLS handshake per selected public HTTPS address."""
import ipaddress
import socket
import ssl

from ..model import Observation, public_ip, utc_now


def inspect_peer(sock, host, context):
    with context.wrap_socket(sock, server_hostname=host) as tls:
        certificate = tls.getpeercert()
        return ssl.cert_time_to_seconds(certificate['notAfter'])


def probe(host, ip, port, timeout, context):
    evidence = {'ip': ip, 'port': port}
    try:
        address = ipaddress.ip_address(ip)
        if not public_ip(str(address)):
            return 'missing', {**evidence, 'reason': 'excluded address'}
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((str(address), port))
            expiry = inspect_peer(sock, host, context)
        return 'ok', {**evidence, 'not_after_epoch': expiry}
    except ssl.SSLCertVerificationError as error:
        return 'invalid', {**evidence, 'verify_code': error.verify_code, 'reason': error.verify_message}
    except (OSError, ValueError) as error:
        return 'missing', {**evidence, 'reason': str(error)}


def observe_tls(runner, tcp):
    context = ssl.create_default_context()
    results = []
    for o in tcp:
        port = int(o.target)
        if port not in runner.config.web_ports or port not in (443, 8443):
            continue
        for check in o.evidence['checks']:
            if check['result'] != 'open':
                continue
            ip = check['ip']
            runner.schedule.wait(ip)
            try:
                result, evidence = probe(o.host, ip, port, runner.config.limits['timeout'], context)
            finally:
                runner.schedule.finished(ip)
            results.append(Observation(o.root, o.host, 'tls', f'[{ip}]:{port}', result,
                                       utc_now(), 'python-ssl', evidence))
    return results
