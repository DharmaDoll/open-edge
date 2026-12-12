from datetime import datetime, timezone
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from open_edge.adapters.tls import probe
from open_edge.model import Observation
from open_edge.rules import evaluate


class CertificateTests(unittest.TestCase):
    def test_certificates_and_missing_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, request = root / 'key.pem', root / 'request.pem'
            subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
                            '-subj', '/CN=service.example.test', '-keyout', key, '-out', request],
                           check=True, capture_output=True)
            for days, name, trusted, verdict, detail in [
                (60, 'service.example.test', True, 'pass', '検証成功'),
                (15, 'service.example.test', True, 'review', '30日以内'),
                (-1, 'service.example.test', True, 'violation', '期限切れ'),
                (60, 'other.example.test', True, 'violation', 'ホスト名不一致'),
                (60, 'service.example.test', False, 'violation', '信頼チェーン'),
            ]:
                with self.subTest(days=days, name=name, trusted=trusted):
                    cert = root / 'cert.pem'
                    config = root / 'ca.cnf'
                    (root / 'index').write_text('')
                    (root / 'serial').write_text('01\n')
                    config.write_text(f'[ca]\ndefault_ca=local\n[local]\ndatabase={root}/index\n'
                                      f'serial={root}/serial\nnew_certs_dir={root}\ndefault_md=sha256\n'
                                      'policy=policy\nx509_extensions=leaf\n[policy]\ncommonName=supplied\n'
                                      '[leaf]\nsubjectAltName=DNS:service.example.test\n')
                    validity = ['-days', str(days)] if days > 0 else [
                        '-startdate', '200101000000Z', '-enddate', '210101000000Z']
                    subprocess.run(['openssl', 'ca', '-selfsign', '-batch', '-notext', '-config', config,
                                    '-keyfile', key, '-in', request, '-out', cert, *validity],
                                   check=True, capture_output=True)
                    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    server.load_cert_chain(cert, key)
                    names = []
                    server.set_servername_callback(lambda sock, host, ctx: names.append(host))
                    client = ssl.create_default_context(cafile=str(cert) if trusted else None)
                    a, b = socket.socketpair()
                    def serve():
                        try:
                            with server.wrap_socket(b, server_side=True):
                                pass
                        except ssl.SSLError:
                            pass
                    thread = threading.Thread(target=serve)
                    thread.start()
                    # Handshake on an already-connected local socket; record the selected endpoint.
                    with patch('open_edge.adapters.tls.socket.socket', return_value=a), patch.object(
                            type(a), 'connect', autospec=True) as connect:
                        result, evidence = probe(name, '8.8.8.8', 443, 2, client)
                        self.assertEqual(connect.call_args.args[-1], ('8.8.8.8', 443))
                    thread.join()
                    self.assertEqual(names, [name])
                    observation = Observation('example.test', name, 'tls', '[8.8.8.8]:443', result,
                                              datetime.now(timezone.utc).isoformat(), 'fixture', evidence, 1)
                    item, = evaluate([observation], {}, '2026-01-01', ['TLS-001'])
                    self.assertEqual(item.verdict, verdict)
                    self.assertIn(detail, item.detail)
            with patch('open_edge.adapters.tls.socket.socket', side_effect=TimeoutError()):
                result, _ = probe(name, '8.8.8.8', 443, 1, client)
                self.assertEqual(result, 'missing')
