"""Send a failure notice for one run_batch.sh invocation."""
import fcntl
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def describe(output, log, code):
    if code not in (1, 4):
        return f"実行失敗 (exit={code})"
    stages = set()
    if code == 4:
        stages.add("discovery_gate")
    run = None
    if log:
        with log.open() as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and record.get("status_code") == code:
                    run = record.get("run_id")
    if run:
        uri = (output / "history.sqlite3").resolve().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                row = db.execute("SELECT payload FROM outbox WHERE run_id=? AND kind='daily'", (run,)).fetchone()
                if row:
                    daily = json.loads(row[0])
                    stages.update(daily.get("missing_sources", []))
                    stages.update(t["kind"] for t in daily.get("missing_targets", []))
        except (sqlite3.Error, ValueError, KeyError):
            pass
    return f"部分失敗 (exit={code}) 欠測工程: " + (", ".join(sorted(stages)) or "不明")


def deliver(url, message, post=None, sleep=time.sleep):
    dest = urlsplit(url)
    if dest.scheme != "https" or dest.netloc not in ("hooks.slack.com", "hooks.slack-gov.com") or not dest.path.startswith("/services/"):
        raise ValueError("invalid Slack webhook")
    request = Request(url, json.dumps({"text": message}).encode(), {"Content-Type": "application/json"})
    post = post or build_opener(NoRedirect()).open
    for attempt in range(3):
        try:
            with post(request, timeout=5):
                return
        except HTTPError as error:
            if (error.code != 429 and not 500 <= error.code < 600) or attempt == 2:
                raise
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
        sleep(2 ** attempt)


def notify(output, log, code, url, send=deliver):
    if code in (0, 3):
        return
    message = "open-edge " + describe(output, log, code)
    if log is None:
        send(url, message)
        return
    # Cron retries create new logs. A repeated delivery of this log is the same failure.
    with log.with_suffix(".slack").open("a+") as marker:
        fcntl.flock(marker, fcntl.LOCK_EX)
        marker.seek(0)
        if marker.read().strip() == "sent":
            return
        send(url, message + " / " + log.name)
        marker.write("sent\n")


if __name__ == "__main__":
    try:
        notify(Path(sys.argv[1]), Path(sys.argv[2]) if sys.argv[2] else None,
               int(sys.argv[3]), os.environ["OPEN_EDGE_SLACK_WEBHOOK_URL"])
    except Exception:
        sys.exit("Slack通知失敗。Webhookと接続状態を確認してください。")
