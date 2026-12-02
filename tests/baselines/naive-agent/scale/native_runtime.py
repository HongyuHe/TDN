"""Build and identify the native computations used by the snapshot proof programs."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[4]
MODULE = 'TDN.Tools.BenchmarkRuntime'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(directory):
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    commands = []

    def run(command):
        commands.append(command)
        subprocess.run(command, cwd=ROOT, check=True)

    started = time.monotonic()
    run(['lake', 'build', MODULE])
    setup = ROOT/'.lake/build/ir'/Path(*MODULE.split('.')).with_suffix('.setup.json')
    info = json.loads(setup.read_bytes())
    modules = {name: Path(artifacts[0][0]) for name, artifacts in info['importArts'].items()}
    modules[MODULE] = ROOT/'.lake/build/lib/lean'/Path(*MODULE.split('.')).with_suffix('.olean')
    run(['lake', 'build', *('+'+name+':c.o.export' for name in sorted(modules))])
    objects = [Path(str(path).replace('/lib/lean/', '/ir/').removesuffix('.olean')+'.c.o.export')
               for name, path in sorted(modules.items())]
    if any(not path.is_file() for path in objects):
        raise ValueError('A native object is missing after the checked build')
    response = directory/'objects.rsp'
    response.write_text('\n'.join(json.dumps(str(path)) for path in objects)+'\n')
    output = directory/('libTdnBenchmarkRuntime.dylib' if sys.platform == 'darwin' else 'libTdnBenchmarkRuntime.so')
    run(['leanc', '-shared', '-o', str(output), '@'+str(response)])
    manifest = dict(module=MODULE, initializer='initialize_tdn_TDN_Tools_BenchmarkRuntime',
                    library=str(output), library_sha256=digest(output),
                    modules={str(path): digest(path) for path in modules.values()},
                    objects={str(path): digest(path) for path in objects},
                    seconds=time.monotonic()-started, commands=commands)
    path = directory/'manifest.json'
    path.write_text(json.dumps(manifest, indent=2)+'\n')
    return path


def options():
    name = os.environ.get('TDN_BENCHMARK_NATIVE_MANIFEST')
    if not name:
        return [], None
    path = Path(name)
    manifest = json.loads(path.read_bytes())
    library = Path(manifest['library'])
    if digest(library) != manifest['library_sha256']:
        raise ValueError('The benchmark native library changed')
    for module, expected in manifest['modules'].items():
        if digest(Path(module)) != expected:
            raise ValueError('Rebuild the native benchmark runtime after changing '+module)
    return ['--plugin='+str(library)+'='+manifest['initializer']], {
        'manifest': str(path), 'manifest_sha256': digest(path),
        'library_sha256': manifest['library_sha256']}


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    print(build(args.directory))
