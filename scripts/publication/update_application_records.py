"""Refresh application signatures and proof dependencies from the current Lean build."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def main():
    version = 'v' + (ROOT / 'THEORY_VERSION').read_text().strip()
    directory = ROOT / 'data/publication' / version
    applications = json.loads((directory / 'applications.json').read_text())
    proof_map = json.loads((directory / 'proof_map.json').read_text())
    names = {item['name'] for group in applications for item in group['applications_and_exact_binders']}
    for group in proof_map:
        names.add(group['general_theorem'])
        for item in group['concrete_applications'] + group.get('new_supporting_applications', []):
            names.add(item['name'] if isinstance(item, dict) else item)
    with tempfile.TemporaryDirectory(prefix='tdn-application-audit-') as temporary:
        input_path = Path(temporary) / 'names.txt'
        output_path = Path(temporary) / 'audit.json'
        input_path.write_text('\n'.join(sorted(names)) + '\n')
        environment = {**os.environ, 'TDN_PROOF_NAMES': str(input_path), 'TDN_PROOF_AUDIT': str(output_path)}
        subprocess.run(['lake', 'env', 'lean', 'scripts/construction/export_proof_audit.lean'],
                       cwd=ROOT, env=environment, check=True)
        audit = json.loads(output_path.read_text())
    roots = {row['name']: row for row in audit['roots']}
    assert set(roots) == names and not audit['unexpected_axiom_roots']
    declarations = {row['name']: row for row in audit['declarations']}
    sources = {}
    for declaration in declarations.values():
        module = declaration.get('module')
        if module and module.startswith('TDN'):
            path = module.replace('.', '/') + '.lean'
            sources[path] = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
    for group in applications:
        group['applications_and_exact_binders'] = [roots[item['name']]
                                                   for item in group['applications_and_exact_binders']]
        group['current_kernel_audit'] = {
            'version': version,
            'validation': f'data/publication/{version}/refactor_validation.json',
            'method': 'Current Lean theorem signatures and transitive axioms; native decisions re-evaluated.',
        }
    for group in proof_map:
        for item in group['concrete_applications'] + group.get('new_supporting_applications', []):
            if isinstance(item, dict) and 'source_file' in item:
                item['source_file'] = declarations[item['name']]['module'].replace('.', '/') + '.lean'
    write_json(directory / 'applications.json', applications)
    write_json(directory / 'proof_map.json', proof_map)
    validation = {
        'schema': 1,
        'version': version,
        'status': 'PASS',
        'scope': 'Compilation, current signatures and proof trust for the retained general proofs and applications. Independent source-interpretation reviews retain their original records and digests.',
        'proof_count': len(roots),
        'dependency_declaration_count': len(declarations),
        'native_decision_count': audit['native_decision_count'],
        'unexpected_axiom_roots': audit['unexpected_axiom_roots'],
        'trusted_computation': audit['trusted_computation'],
        'proofs': sorted(roots),
        'source_hashes': dict(sorted(sources.items())),
        'applications_sha256': hashlib.sha256((directory / 'applications.json').read_bytes()).hexdigest(),
    }
    write_json(directory / 'refactor_validation.json', validation)
    print(f'Refreshed {len(roots)} proof signatures and {len(sources)} dependency source hashes for {version}.')


if __name__ == '__main__':
    main()
