import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class BatchScriptTests(unittest.TestCase):
    def test_logs_and_preserves_exit_codes(self):
        script = Path('scripts/run_batch.sh').resolve()
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            uv = directory / 'fake uv'
            uv.write_text('#!/bin/sh\nprintf "synthetic runner\\n"\nexit "$TEST_EXIT"\n')
            uv.chmod(0o700)
            for code in (0, 1, 2, 3, 4):
                output = directory / f'output {code}'
                result = subprocess.run(['sh', str(script), 'unused.toml', str(output)],
                    cwd='/tmp', env={**os.environ, 'OPEN_EDGE_UV': str(uv), 'TEST_EXIT': str(code)},
                    capture_output=True, text=True)
                self.assertEqual(result.returncode, code, result.stderr)
                logs = list((output / 'logs').glob('batch-*.log'))
                self.assertEqual(len(logs), 1)
                log = logs[0].read_text()
                self.assertIn('synthetic runner', log)
                self.assertIn(f'exit_code={code}', log)
                self.assertEqual(logs[0].stat().st_mode & 0o777, 0o600)
