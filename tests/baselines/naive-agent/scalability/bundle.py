"""Execute the twelve unchanged proof bodies in one Lean process per snapshot."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time

from scale.native_runtime import options


def read(path):
    return json.loads(path.read_bytes())


def run(prepared, destination, root):
    destination.mkdir(parents=True, exist_ok=True)
    programs = sorted(prepared.glob('*/prepared.json'))
    imports, bodies = {'import TDN.Tools.BenchmarkRuntime'}, []
    for program in programs:
        spec = read(program)
        source = program.parent / spec['source']
        evidence = program.parent / 'evidence.json'
        if (sha256(source.read_bytes()).hexdigest() != spec['source_sha256'] or
                sha256(evidence.read_bytes()).hexdigest() != spec['evidence_sha256']):
            raise ValueError('Prepared evidence or proof changed')
        lines = source.read_text().splitlines()
        imports.update(line for line in lines if line.startswith('import '))
        bodies.append((program.parent.name, spec, evidence,
                       [line for line in lines if not line.startswith('import ')]))
    lines = [*sorted(imports), '', 'set_option Elab.async false', '']
    sections = {}
    def progress(name, stage):
        return ['run_cmd do', '  let stamp ← IO.monoNanosNow',
                '  IO.FS.withFile ' + json.dumps(str(destination / 'progress.log')) +
                ' .append (fun stream => stream.putStrLn (' + json.dumps(name + ' ' + stage + ' ') +
                ' ++ toString stamp))', '']
    for index, (name, spec, evidence, body) in enumerate(bodies):
        lines += ['section suite_' + str(index)]
        first = len(lines) + 1
        lines += progress(name, 'import_begin')
        for line in body:
            if 'TDN_BEGIN ' in line:
                lines += progress(name, 'proof_begin')
            line = line.replace('from "evidence.json"', 'from ' + json.dumps(str(evidence)))
            line = line.replace('TDN_BEGIN ', 'TDN_' + name + '_BEGIN ')
            line = line.replace('TDN_END ', 'TDN_' + name + '_END ')
            lines.append(line)
            if 'TDN_' + name + '_END ' in line:
                lines += progress(name, 'proof_end')
        last = len(lines)
        lines += ['end suite_' + str(index), '']
        sections[name] = dict(first=first, last=last, **spec)
    target = destination / 'SnapshotVerification.lean'
    target.write_text('\n'.join(lines) + '\n')
    native_options, runtime = options()
    command = ['lake', 'env', 'lean', *native_options, '-j1', '-DElab.async=false',
               '-DmaxRecDepth=100000', '-DmaxHeartbeats=10000000', '--json', str(target)]
    began = time.monotonic()
    process = subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=7200)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
    wall = time.monotonic() - began
    (destination / 'lean.jsonl').write_text(stdout)
    (destination / 'stderr.txt').write_text(stderr)
    messages = [json.loads(line) for line in stdout.splitlines() if line.startswith('{')]
    errors = [row for row in messages if row.get('severity') == 'error']
    results = {}
    accounted = []
    for name, spec in sections.items():
        def stamp(which):
            prefix = 'TDN_' + name + '_' + which + ' '
            found = [int(row['data'].split()[-1]) for row in messages
                     if str(row.get('data', '')).startswith(prefix)]
            return found[0] if len(found) == 1 else None
        begin, end = stamp('BEGIN'), stamp('END')
        own_errors = [row for row in errors if spec['first'] <= row.get('pos', {}).get('line', 0) <= spec['last']]
        accounted.extend(own_errors)
        failures = [row for row in own_errors
                    if 'evaluated that the proposition' in row.get('data', '') and 'is false' in row['data']]
        complete = begin is not None and end is not None and end >= begin
        status = 'pass' if complete and not own_errors else 'checker_error'
        if complete and failures and len(failures) == len(own_errors):
            status = 'rejected'
        if any(str(e.get('data', '')).startswith(('cannot decode ', 'invalid JSON:', 'missing evidence record:')) for e in own_errors):
            status = 'import_error'
        elif complete and own_errors and all(str(e.get('data', '')).startswith('TDN_INCONCLUSIVE ') for e in own_errors):
            status = 'inconclusive'
        if timed_out and not complete:
            status = 'timeout'
        failed_names = []
        for row in failures:
            preceding = lines[spec['first']-1:row['pos']['line']]
            failed_names.append(next((line for line in reversed(preceding)
                                      if re.match(r'^(lemma|theorem|example)\b', line)), 'unnamed assertion'))
        if any(re.match(r'lemma compiled_policy_checked\b', name) for name in failed_names):
            status = 'checker_error'
        result = dict(status=status, typecheck_ns=end-begin if complete else None,
                      wall_seconds=None, failed_obligations=failed_names, errors=own_errors,
                      source_sha256=spec['source_sha256'], evidence_sha256=spec['evidence_sha256'],
                      native_runtime=runtime, bundle_sha256=sha256(target.read_bytes()).hexdigest(),
                      line_range=[spec['first'], spec['last']], returncode=process.returncode)
        folder = destination / name
        folder.mkdir(exist_ok=True)
        (folder / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        results[name] = result
    unassigned = [e for e in errors if e not in accounted]
    meta = dict(command=command, native_runtime=runtime, wall_seconds=wall,
                returncode=process.returncode, unassigned_errors=unassigned,
                source_sha256=sha256(target.read_bytes()).hexdigest(), timeout_seconds=7200)
    (destination / 'bundle.json').write_text(json.dumps(meta, indent=2) + '\n')
    if unassigned:
        raise ValueError('Lean errors outside a proof section: ' + str(unassigned)[:1000])
    return results, wall
