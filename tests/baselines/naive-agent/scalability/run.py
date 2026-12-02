"""Run prepared snapshot proofs one at a time on a fixed remote CPU."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import subprocess
import sys
import time

BENCH = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BENCH))
from measure import typecheck


def read(path):
    return json.loads(path.read_bytes())


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + '\n')


def now():
    return datetime.now(timezone.utc).isoformat()


def events(study, event, **data):
    with (study / 'events.jsonl').open('a') as stream:
        stream.write(json.dumps(dict(utc=now(), event=event, **data)) + '\n')


def machine():
    commands = {'cpu': ['lscpu'], 'memory': ['free', '-b'], 'kernel': ['uname', '-a'],
                'lean': ['lean', '--version'], 'compiler': ['cc', '--version'],
                'filesystem': ['df', '-B1', '.']}
    return dict(utc=now(), hostname=os.uname().nodename, affinity=sorted(os.sched_getaffinity(0)),
                observations={k: subprocess.run(v, text=True, capture_output=True).stdout
                              for k, v in commands.items()})


def run_case(study, case, epoch, bundled=False):
    ident = case['id']
    dest = study / epoch / ident
    final = dest / 'case.json'
    if final.exists():
        return read(final)
    prepared = study / 'prepared' / ident
    programs = sorted(prepared.glob('*/prepared.json'))
    if len(programs) != 12 or case['preparation_errors']:
        raise ValueError('Expected twelve complete prepared checks: ' + ident)
    dest.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    began_utc = now()
    load_before = os.getloadavg()
    results = {}
    events(study, 'case_begin', id=ident, control=case['control'])
    bundle_wall = None
    if bundled:
        from bundle import run
        results, bundle_wall = run(prepared, dest, BENCH.parents[2])
        programs = []
        for name, row in results.items():
            events(study, 'suite_end', id=ident, suite=name, status=row['status'], typecheck_ns=row['typecheck_ns'])
    for program in programs:
        spec = read(program)
        source = program.parent / spec['source']
        evidence = program.parent / 'evidence.json'
        for path, expected in ((source, spec['source_sha256']), (evidence, spec['evidence_sha256'])):
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError('Prepared input changed: ' + str(path))
        name = program.parent.name
        existing = dest / name / 'result.json'
        if existing.exists():
            result = read(existing)
        else:
            events(study, 'suite_begin', id=ident, suite=name)
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            result = typecheck(source, dest / name, read(evidence), set(spec['expected_lines']))
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            result.update(user_cpu_seconds=after.ru_utime-before.ru_utime,
                          system_cpu_seconds=after.ru_stime-before.ru_stime)
            write(existing, result)
            events(study, 'suite_end', id=ident, suite=name, status=result['status'],
                   typecheck_ns=result['typecheck_ns'], wall_seconds=result['wall_seconds'])
        results[name] = result
        print(json.dumps(dict(id=ident, suite=name, status=result['status'],
                              seconds=None if result['typecheck_ns'] is None else result['typecheck_ns']/1e9)), flush=True)
    complete = all(r['status'] in ('pass', 'rejected', 'inconclusive') and r['typecheck_ns'] is not None
                   for r in results.values())
    result = dict(id=ident, network=case['network'], number=case['number'], key=case['key'],
                  control=case['control'], complete=complete, started_utc=began_utc, ended_utc=now(),
                  verdict=('rejected' if any(r['status']=='rejected' for r in results.values()) else
                           'inconclusive' if any(r['status']=='inconclusive' for r in results.values()) else 'pass') if complete else 'incomplete',
                  verification_seconds=sum(r['typecheck_ns']/1e9 for r in results.values()) if complete else None,
                  process_seconds=bundle_wall if bundled else sum(r['wall_seconds'] for r in results.values()),
                  bundled=bundled,
                  case_wall_seconds=time.monotonic()-started, load_before=load_before,
                  load_after=os.getloadavg(), affinity=sorted(os.sched_getaffinity(0)),
                  metrics=case['metrics'], suites=results)
    write(final, result)
    events(study, 'case_end', id=ident, complete=complete, verdict=result['verdict'],
           verification_seconds=result['verification_seconds'])
    return result


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument('study', type=Path)
    p.add_argument('--epoch', default='remote-v1')
    p.add_argument('--cpu', type=int, default=2)
    p.add_argument('--only')
    p.add_argument('--controls-only', action='store_true')
    p.add_argument('--skip-controls', action='store_true')
    p.add_argument('--bundle', action='store_true')
    p.add_argument('--watch-count', type=int)
    args = p.parse_args()
    study = args.study.resolve()
    os.sched_setaffinity(0, {args.cpu})
    os.environ['TDN_BENCHMARK_LEAN_TIMEOUT'] = '3600'
    lock = (study / 'serial-verification.lock').open('a')
    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    write(study / (args.epoch + '-machine.json'), machine())
    if args.watch_count:
        while True:
            records = [read(path) for path in sorted((study / 'prepared-cases').glob('*.json'))]
            completed = {p.parent.name: read(p) for p in (study / args.epoch).glob('*/case.json')}
            if any(not c['complete'] or c['control'] and c['verdict'] != 'pass' for c in completed.values()):
                raise RuntimeError('Resolve the saved failed measurement before resuming the queue')
            measured_count = sum(not c['control'] for c in completed.values())
            if measured_count == args.watch_count:
                events(study, 'queue_complete', epoch=args.epoch, violations=measured_count)
                return
            if measured_count > args.watch_count:
                raise ValueError('More measured violations than the registered panel')
            eligible = []
            for case in records:
                if case['id'] in completed:
                    continue
                control_id = 'control-' + Path(case['origin']).name + '-' + case['network'] + '-' + case['control_variant']
                if case['control'] or control_id in completed and completed[control_id]['verdict'] == 'pass':
                    eligible.append(case)
            if not eligible:
                time.sleep(5)
                continue
            eligible.sort(key=lambda c: (not c['control'], hashlib.sha256(('20261130/' + c['id']).encode()).hexdigest()))
            case = eligible[0]
            result = run_case(study, case, args.epoch, args.bundle)
            print(json.dumps(dict(id=case['id'], complete=result['complete'], verdict=result['verdict'],
                                  verification_seconds=result['verification_seconds'], completed=measured_count)), flush=True)
            if not result['complete'] or case['control'] and result['verdict'] != 'pass':
                raise RuntimeError('Fix verification before continuing: ' + case['id'])
        return
    all_cases = [read(path) for path in sorted((study / 'prepared-cases').glob('*.json'))]
    cases = [c for c in all_cases if not args.only or c['id'] == args.only]
    controls = [c for c in cases if c['control']]
    measured = [c for c in cases if not c['control']]
    random.Random(20261130).shuffle(measured)
    if args.skip_controls:
        controls = []
    if args.controls_only:
        measured = []
    for case in controls + measured:
        result = run_case(study, case, args.epoch, args.bundle)
        if not result['complete'] or case['control'] and result['verdict'] != 'pass':
            raise RuntimeError('Fix the incomplete or failing verification before continuing: ' + case['id'])
    events(study, 'queue_complete', epoch=args.epoch, controls=len(controls), violations=len(measured))


if __name__ == '__main__':
    main()
