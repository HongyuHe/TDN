"""Build the standalone, diagram-first transition-system report."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CONTENT = Path(__file__).parent / 'transition_systems'
OUTPUT = ROOT / 'lavish/tdn_transition_systems.html'
spec = importlib.util.spec_from_file_location('transition_content', CONTENT / 'data.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def source_names(value):
    names = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ('source', 'stateSource') and item:
                names.add(item)
            elif key == 'refs':
                names.update(item)
            else:
                names.update(source_names(item))
    elif isinstance(value, list):
        for item in value:
            names.update(source_names(item))
    return names


def build(refresh=True):
    sources = {}
    for name in sorted(source_names(module.DATA)):
        short = name.removeprefix('TDN.')
        candidates = [key for key in module.SOURCE_FILES if short.startswith(key)]
        if not candidates:
            raise ValueError(f'Missing source module: {name}')
        file = module.SOURCE_FILES[max(candidates, key=len)]
        sources[name] = dict(file=file, start=1, end=1, lines=[])
    template = (CONTENT / 'template.html').read_text()
    encode = lambda value: json.dumps(value, ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/')
    text = template.replace('__REPORT_DATA__', encode(module.DATA))
    text = text.replace('__THEORY_VERSION__', 'v' + (ROOT / 'THEORY_VERSION').read_text().strip())
    text = text.replace('__SOURCE_DATA__', encode(sources)).replace('__ROOT__', json.dumps(str(ROOT)))
    with tempfile.TemporaryDirectory(prefix='.transition-report-', dir=OUTPUT.parent) as directory:
        staged = Path(directory) / OUTPUT.name
        staged.write_text(text)
        if refresh:
            sys.path.insert(0, str(Path(__file__).parent))
            from refresh_abstraction_sources import refresh as refresh_sources
            refresh_sources(staged)
        staged.replace(OUTPUT)
    print(f'Built {OUTPUT.relative_to(ROOT)}: {len(module.SYSTEMS)} systems, {len(module.MAPS)} relationship maps')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument('--skip-source-refresh', action='store_true')
    args = parser.parse_args()
    build(not args.skip_source_refresh)
