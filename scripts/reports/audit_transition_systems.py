"""Check the generated transition diagrams, source excerpts, and script syntax."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / 'lavish/tdn_transition_systems.html'
text = PATH.read_text()
load = lambda id: json.loads(re.search(fr'id="{id}">(.*?)</script>', text, re.S)[1])
data, sources = load('report-data'), load('arch-sources')
for name, source in sources.items():
    lines = (ROOT / source['file']).read_text().splitlines()
    actual = lines[source['start'] - 1:source['end']]
    assert actual == source['lines'] and actual, name
    declaration = name.rsplit('.', 1)[-1]
    assert declaration in actual[0], (name, actual[0])


def check_refs(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ('source', 'stateSource') and item:
                assert item in sources, item
            elif key == 'refs':
                assert all(ref in sources for ref in item), item
            else:
                check_refs(item)
    elif isinstance(value, list):
        for item in value:
            check_refs(item)


check_refs(data)
views = 0
transitions = 0
for view in [*data['systems'].values(), *data['maps'].values()]:
    for graph in view.get('facets', [view]):
        nodes = {node['id'] for node in graph['nodes']}
        assert len(nodes) == len(graph['nodes'])
        edge_ids = {edge['id'] for edge in graph['edges']}
        assert len(edge_ids) == len(graph['edges'])
        for edge in graph['edges']:
            assert edge['a'] in nodes and edge['b'] in nodes, edge
        views += 1
        transitions += len(graph['edges'])
assert len(data['systems']) == 25
assert len({s['color'] for s in data['systems'].values()}) == 25
assert 'blob:' not in text
assert '<title>TDN v' + (ROOT / 'THEORY_VERSION').read_text().strip() in text
scripts = re.findall(r'<script>(.*?)</script>', text, re.S)
with tempfile.TemporaryDirectory() as directory:
    for i, script in enumerate(scripts):
        path = Path(directory) / f'report-{i}.js'
        path.write_text(script)
        subprocess.run(['node', '--check', str(path)], check=True, capture_output=True)
print(f'Passed: {len(sources)} Lean source ranges, {views} diagrams, {transitions} transition/relationship definitions, JavaScript syntax')
