import io
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError

from scripts.notify_batch import deliver, notify


class BatchNoticeTests(unittest.TestCase):
    def test_partial_run_retry_then_deduplicate(self):
        url = "https://hooks.slack.com/services/example"
        post = Mock(side_effect=[HTTPError(url, 503, "unavailable", {}, None), io.BytesIO(b"ok")])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            log = output / "test.log"
            log.write_text('runner started\n{"run_id":"run1","status_code":1}\n')
            with closing(sqlite3.connect(output / "history.sqlite3")) as db, db:
                db.execute("CREATE TABLE outbox(run_id,kind,payload)")
                db.execute("INSERT INTO outbox VALUES ('run1','daily',?)",
                           (json.dumps({"missing_sources": ["dnsx"], "missing_targets": [{"kind": "web"}]}),))
            def send(url, message):
                deliver(url, message, post=post, sleep=lambda _: None)
            for _ in range(2):
                notify(output, log, 1, url, send)
            self.assertEqual(post.call_count, 2)
            self.assertIn("欠測工程: dnsx, web", json.loads(post.call_args.args[0].data)["text"])

    def test_failure_before_database_and_notification_failure_preserves_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            uv = root / "uv"
            uv.write_text("#!/bin/sh\nexit 2\n")
            uv.chmod(0o700)
            result = subprocess.run(["sh", "scripts/run_batch.sh", "missing.toml", directory],
                                    env={**os.environ, "OPEN_EDGE_UV": str(uv),
                                         "OPEN_EDGE_SLACK_WEBHOOK_URL": "invalid"}, capture_output=True)
            self.assertEqual(result.returncode, 2)
            log, = (root / "logs").glob("*.log")
            self.assertIn("Slack通知失敗", log.read_text())
            send = Mock()
            notify(root, log, 2, "example", send)
            self.assertIn("実行失敗", send.call_args.args[1])
            self.assertFalse((root / "history.sqlite3").exists())
