"""Refresh the abstraction report's VS Code links and excerpts from Lean declaration metadata."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def refresh(path):
    text = path.read_text()
    pattern = r'(id="arch-sources">)(.*?)(</script>)'
    sources = json.loads(re.search(pattern, text, re.S)[2])
    names = {key: key.split('@')[0] if key.endswith('@34') else key.replace('@', '.') for key in sources}
    modules = sorted({entry['file'][:-5].replace('/', '.') for entry in sources.values()})
    query = '\n'.join('import ' + name for name in ['Lean', *modules])
    query += '''
open Lean Elab Command
run_cmd do
  let names : List String := [''' + ',\n    '.join(json.dumps(name) for name in names.values()) + ''']
  for item in names do
    let name := item.toName
    let mod ← findModuleOf? name
    if let some r ← findDeclarationRanges? name then
      IO.println s!"LOC|{item}|{mod.getD .anonymous}|{r.selectionRange.pos.line}|{r.range.endPos.line}|{r.range.endPos.column}"
    else
      throwError "Missing declaration metadata: {item}"
'''
    with tempfile.TemporaryDirectory(prefix='tdn-report-sources-') as directory:
        script = Path(directory) / 'Locations.lean'
        script.write_text(query)
        result = subprocess.run(['lake', 'env', 'lean', str(script)], cwd=ROOT, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
    locations = {}
    for line in result.stdout.splitlines():
        if line.startswith('LOC|'):
            _, name, module, start, end, column = line.split('|')
            locations[name] = (module.replace('.', '/') + '.lean', int(start), int(end) - (int(column) == 0))
    for key, entry in sources.items():
        file, start, end = locations[names[key]]
        lines = (ROOT / file).read_text().splitlines()
        if key.endswith('@34'):
            start = next(i for i in range(start, end + 1) if re.match(r'\s*\| 34 =>', lines[i - 1]))
            end = next((i - 1 for i in range(start + 1, end + 1) if re.match(r'\s*\| \d+ =>', lines[i - 1])), end)
        if end - start > 28:
            end = next((i for i in range(start, end + 1) if ':= by' in lines[i - 1]), min(end, start + 27))
        while end > start and not lines[end - 1].strip():
            end -= 1
        entry.update(file=file, start=start, end=end, lines=lines[start - 1:end])
    def anchor(match):
        tag, key, label = match.groups()
        entry = sources[key]
        href = f'vscode://file{ROOT}/{entry["file"]}:{entry["start"]}:1'
        tag = re.sub(r'href="[^"]*"', lambda _: f'href="{href}"', tag)
        if re.fullmatch(r'[\w.]+\.lean:\d+', label):
            label = f'{Path(entry["file"]).name}:{entry["start"]}'
        return tag + label + '</a>'
    text = re.sub(r'(<a\b[^>]*\bdata-src="([^"]+)"[^>]*>)([^<]*)</a>', anchor, text)
    text = re.sub(pattern, lambda m: m[1] + json.dumps(sources, ensure_ascii=False, separators=(',', ':')).replace('</', '<\\/') + m[3], text, flags=re.S)
    path.write_text(text)
    print(f'Refreshed {len(sources)} Lean declarations in {path.relative_to(ROOT)}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument('report', nargs='?', type=Path, default=ROOT / 'lavish/tdn_abstractions.html')
    refresh(parser.parse_args().report.resolve())
