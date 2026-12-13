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
from .progress import monitor, progress
from .rules import evaluate
from .store import Store, execution_lock
from .replay import first_discoveries, reassess


def compact_tcp(batch, records):
    """Keep host-level detections and one bounded TCP coverage record."""
    tcp = [o for o in batch if o.kind == 'tcp']
    calls = [r for r in records if r['name'] == 'naabu']
    if not tcp and not calls:
        return batch, records
    counts = {result: 0 for result in ('open', 'refused', 'missing')}
    for o in tcp:
        counts[o.result] += 1
    # IP lists already exist in the DNS snapshot. Retain call parameters
    # and failures without copying every input IP for each configured port.
    batches = [{k: v for k, v in r.items() if k != 'inputs'} for r in calls]
    failed = any(r['status'] in ('failed', 'partial') for r in calls)
    coverage = {'name': 'tcp', 'status': 'partial' if counts['missing'] or failed else 'success',
                'host_port_counts': counts, 'naabu_calls': batches}
    return ([o for o in batch if o.kind != 'tcp' or o.result == 'open'],
            [r for r in records if r['name'] != 'naabu'] + [coverage])


def execute(config, output, day, fixture=None, collector=None, new_from=None):
    output = Path(output).resolve()
    with execution_lock(output):
        store = Store(output / 'history.sqlite3')
        try:
            store.recover()
            publish(store, output, day)
            # Reject invalid fixture data before starting an observation run.
            prepared = load_fixture(fixture, config) if fixture else None
            targets = None
            if new_from:
                targets = {(r,h) for r,h in first_discoveries(store.db, new_from) if r in config.domains}
                if not targets:
                    raise ValueError('指定実行に設定範囲内の新規ホストがありません')
            run_id = store.start(day, config)
            progress(f'RUN開始 {run_id}')
            try:
                if prepared is not None:
                    stages = [prepared]
                elif collector is not None:
                    stages = [collector(config, store.known_hosts(config.domains))]
                else:
                    from .collectors import collect_stages
                    if targets is None:
                        stages = collect_stages(config, store.known_hosts(config.domains))
                    else:
                        stages = collect_stages(config, [], targets=targets, origin=new_from)
                observations, sources = [], []
                had_observations = False
                for batch, records in stages:
                    had_observations |= bool(batch)
                    batch, records = compact_tcp(batch, records)
                    store.collect(run_id, batch, records)
                    progress(f'保存完了 観測 {len(batch)} 件 / 工程記録 {len(records)} 件')
                    observations.extend(batch)
                    sources.extend(records)
                progress('ルール判定中')
                detected_ports = {(o.root, o.host, o.target) for o in observations if o.kind == 'tcp'}
                # Without individual negative evidence, a prior port cannot be reassessed.
                previous = {
                    key: prior for key, prior in store.previous(config.domains).items()
                    if prior['rule'] != 'PORT-001'
                    or (prior['root'], prior['host'], prior['target']) in detected_ports
                }
                if targets is not None:
                    previous = {k:v for k,v in previous.items() if (v['root'],v['host']) in targets}
                enabled = config.rules.get('enabled')
                store.save_evaluation_input(run_id, observations, previous, day, enabled, config.takeover_profiles, config.domains, port_policies=config.port_policies)
                evaluations = evaluate(observations, previous, day, enabled, config.takeover_profiles, config.domains, port_policies=config.port_policies)
                missing = any(o.result in ('missing', 'unknown') for o in observations)
                failed_sources = any(s['status'] in ('partial', 'failed') for s in sources)
                status = 'partial' if missing or failed_sources else 'success'
                if failed_sources and not had_observations:
                    status = 'failed'
                store.finalize(run_id, evaluations, status)
                progress(f'レポート生成中 判定 {len(evaluations)} 件')
                publish(store, output, day)
                progress(f'RUN終了 {run_id} {status}')
                if any(s.get('code') == 'candidate_limit' for s in sources):
                    return 4, run_id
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
    run.add_argument('--new-from', metavar='RUN_ID')
    run.add_argument('--rule', action='append')
    assess = sub.add_parser('reassess')
    assess.add_argument('--output', required=True, type=Path)
    assess.add_argument('--run-id', required=True)
    assess.add_argument('--rule', action='append', required=True)
    assess.add_argument('--new-only', action='store_true')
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
        if args.command == 'reassess':
            print(json.dumps(reassess(args.output / 'history.sqlite3', args.run_id, args.rule, args.new_only), ensure_ascii=False))
            return 0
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
        if args.rule:
            from .rules import validate_rules
            config.rules = {'enabled': validate_rules(args.rule)}
        if args.new_from and args.fixture:
            raise ValueError('--new-from and --fixture cannot be combined')
        with monitor():
            code, run_id = execute(config, args.output, day.isoformat(), args.fixture, new_from=args.new_from)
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
