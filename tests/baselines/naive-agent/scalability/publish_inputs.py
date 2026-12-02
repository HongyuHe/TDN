"""Transfer completed inputs atomically to the serial CloudLab measurement queue."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import time


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    parser.add_argument('--watch', action='store_true')
    args = parser.parse_args()
    study = args.study.resolve()
    host = 'hy@pc49.cloudlab.umass.edu'
    remote = '/var/tmp/tdn-scalability/20261130T170205Z'
    registry = study / 'uploaded-inputs.json'
    uploaded = json.loads(registry.read_text()) if registry.exists() else {}
    while True:
        candidates = [p for p in sorted((study / 'prepared-cases').glob('*.json')) if p.stem not in uploaded]
        batch = []
        for path in candidates:
            case = json.loads(path.read_text())
            if case['preparation_errors']:
                raise ValueError('Incomplete input: ' + case['id'])
            subprocess.run([sys.executable, str(Path(__file__).with_name('normalize_prepared.py')),
                            str(study), '--only', case['id']], check=True, stdout=subprocess.DEVNULL)
            batch.append(path)
        if batch:
            identity = str(time.time_ns())
            archive = study / 'commands' / ('inputs-' + identity + '.tar.gz')
            with tarfile.open(archive, 'w:gz', compresslevel=1) as output:
                for path in batch:
                    folder = study / 'prepared' / path.stem
                    output.add(folder, arcname='prepared/' + path.stem)
                    output.add(path, arcname='incoming-metadata/' + path.name)
            subprocess.run(['scp', '-q', str(archive), host + ':' + remote + '/' + archive.name], check=True)
            command = ('tar -xzf ' + remote + '/' + archive.name + ' -C ' + remote + '/measurements && '
                       'python3 -c ' + "'from pathlib import Path; import os; r=Path(\"" + remote +
                       '/measurements\"); (r/\"prepared-cases\").mkdir(exist_ok=True); '
                       '[os.replace(p,r/\"prepared-cases\"/p.name) for p in (r/\"incoming-metadata\").glob(\"*.json\")]' + "'")
            subprocess.run(['ssh', '-o', 'BatchMode=yes', host, command], check=True)
            for path in batch:
                uploaded[path.stem] = dict(utc=datetime.now(timezone.utc).isoformat(), archive=archive.name)
            registry.write_text(json.dumps(uploaded, indent=2) + '\n')
            print(json.dumps(dict(uploaded=len(uploaded), batch=len(batch), bytes=archive.stat().st_size)), flush=True)
        measured = sum(not key.startswith('control-') for key in uploaded)
        if not args.watch or measured == 108:
            return
        time.sleep(30)


if __name__ == '__main__':
    main()
