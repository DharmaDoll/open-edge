"""Run with uv run python -m open_edge."""
import argparse
from datetime import date, datetime
import json
from pathlib import Path
import sys
import sqlite3
from zoneinfo import ZoneInfo
from .model import Config, load_fixture
from .report import publish
from .rules import evaluate
from .store import Store, execution_lock


def execute(config, output, day, fixture=None, collector=None):
    output = Path(output).resolve()
    with execution_lock(output):
        store = Store(output / 'history.sqlite3')
        try:
            store.recover()
            publish(store, output, day)
            # Reject invalid fixture data before starting an observation run.
            prepared = load_fixture(fixture, config) if fixture else None
            run_id = store.start(day, config)
            try:
                if prepared is None:
                    if collector is None:
                        from .collectors import collect
                        collector = collect
                    prepared = collector(config, store.known_hosts(config.domains))
                observations, sources = prepared
                store.collect(run_id, observations, sources)
                previous = store.previous(config.domains)
                store.save_evaluation_input(run_id, observations, previous, day)
                evaluations = evaluate(observations, previous, day)
                missing = any(o.result in ('missing', 'unknown') for o in observations)
                failed_sources = any(s['status'] in ('partial', 'failed') for s in sources)
                status = 'partial' if missing or failed_sources else 'success'
                if failed_sources and not observations:
                    status = 'failed'
                store.finalize(run_id, evaluations, status)
                if config.llm_summary:
                    from .summary import annotate
                    annotate(store, run_id, observations, evaluations, config, previous=previous, sources=sources)
                publish(store, output, day)
                return {'success': 0, 'partial': 1, 'failed': 2}[status], run_id
            except Exception:
                store.fail(run_id)
                publish(store, output, day)
                raise
        finally:
            store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='open-edge 日次観測')
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run')
    run.add_argument('--config', required=True, type=Path)
    run.add_argument('--output', required=True, type=Path)
    run.add_argument('--date', type=date.fromisoformat)
    run.add_argument('--fixture', type=Path)
    report = sub.add_parser('report', help='履歴から HTML と未配送通知を再生成')
    report.add_argument('--output', required=True, type=Path)
    report.add_argument('--through', type=date.fromisoformat, default=date.today())
    lock = sub.add_parser('tools-lock', help='指定したバイナリの版と SHA256 を固定')
    lock.add_argument('--config', required=True, type=Path)
    lock.add_argument('--output', required=True, type=Path)
    replay = sub.add_parser('replay', help='保存済み入力のオフライン再判定（読み取り専用）')
    replay.add_argument('--output', required=True, type=Path)
    replay.add_argument('--run-id', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'replay':
            from .replay import replay_run
            result = replay_run(args.output / 'history.sqlite3', args.run_id)
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
            return 0 if result['matches_saved'] else 1
        if args.command == 'tools-lock':
            from .collectors import lock_tools
            lock_tools(Config.load(args.config), args.output)
            print(args.output)
            return 0
        if args.command == 'report':
            with execution_lock(args.output):
                store = Store(args.output / 'history.sqlite3')
                try:
                    store.recover()
                    with store.db:
                        store.db.execute('UPDATE runs SET report_ready=0')
                    publish(store, args.output, args.through.isoformat())
                finally:
                    store.close()
            return 0
        config = Config.load(args.config)
        day = args.date or datetime.now(ZoneInfo(config.report_timezone)).date()
        code, run_id = execute(config, args.output, day.isoformat(), args.fixture)
        print(json.dumps({'run_id': run_id, 'status_code': code, 'report': str(args.output.resolve() / 'reports/runs' / (run_id + '.html'))}))
        return code
    except BlockingIOError:
        print('同じ出力先で実行中です', file=sys.stderr)
        return 3
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, sqlite3.Error) as error:
        print(f'実行失敗: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
