"""CLI-only progress for long-running collection stages."""
from contextlib import contextmanager
from contextvars import ContextVar
import sys
from threading import Event, Thread
from time import monotonic


_reporter = ContextVar('reporter', default=None)


def progress(message):
    report = _reporter.get()
    if report:
        report(message)


@contextmanager
def monitor(interval=30):
    start = monotonic()
    stopped = Event()
    current = '準備中'

    def emit(message):
        print(f'[経過 {int(monotonic() - start)}秒] {message}', file=sys.stderr, flush=True)

    def update(message):
        nonlocal current
        current = message
        emit(message)

    def heartbeat():
        while not stopped.wait(interval):
            emit(f'処理継続中 / 直近の進捗 {current}')

    thread = Thread(target=heartbeat, daemon=True)
    thread.start()
    token = _reporter.set(update)
    try:
        yield
    finally:
        stopped.set()
        thread.join()
        _reporter.reset(token)
