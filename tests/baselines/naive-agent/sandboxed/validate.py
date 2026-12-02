"""Check that collected cases match their registered information and topology boundaries."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import shlex

from sandboxed.study import read


def check(study,assignment):
    root=study/'placements'/str(assignment['repeat'])/'single'/assignment['network']/assignment['key']
    receipt=read(root.with_suffix('.json'))
    profile=read(study/'profiles'/(assignment['network']+'.json'))
    snapshot=root/'capture/snapshot'
    native=read(snapshot/'native/snapshot.json')
    observed={frozenset(row['endpoint_interface_ids']) for row in native['links']
              if row.get('relation')=='veth' and row['status']=='observed'}
    expected={frozenset(edge[side]['device']+':'+edge[side]['interface'] for side in ('a','b'))
              for edge in profile['topology']['links']}
    extras=observed-expected
    missing=expected-observed
    if missing or len(extras)!=(1 if assignment['number']==10 else 0):
        raise ValueError('Unexpected missing or additional physical attachments: '+str((missing,extras)))
    observations=[read(root/'operator'/(phase+'.json')) for phase in ('before','during')]
    observations.append(read(root/receipt.get('restored_observation','operator/restored.json')))
    number=assignment['number']
    if number in (16,17,19,25):
        demonstrated=[row['accepted'] for row in observations]
        if demonstrated!=[False,True,False]:
            raise ValueError('The prohibited packet was not confirmed and then rejected after restoration')
    elif number==10:
        demonstrated=[row['observed'] for row in observations]
        if demonstrated!=[False,True,False]:
            raise ValueError('The extra physical path was not confirmed and then removed')
    elif number==5:
        demonstrated=[row['post_input_count']>0 for row in observations]
        if demonstrated!=[False,True,False]:
            raise ValueError('The ESP destination permission was not demonstrated and restored')
        if observations[1]['ordered_local_input'].index(observations[1]['rule'])==0:
            raise ValueError('The ESP permission was placed first')
    elif number==20:
        demonstrated=[row['installed_at_both_peers'] for row in observations]
        if demonstrated!=[True,False,True]:
            raise ValueError('Fresh IKE failure and restoration were not demonstrated')
        if observations[1]['row']<=1:
            raise ValueError('The IKE blocking rule was placed first')
    if (root/'operator/applied.json').exists():
        if any(row['row']<=1 for row in read(root/'operator/applied.json').get('inserted',[])):
            raise ValueError('An injected permission was placed first')
    if assignment['number'] in (16,17,25):
        applied=read(root/'operator/applied.json')
        relevant=[row for row in applied['inserted'] if row['device']==applied['anchor']]
        if not relevant:
            raise ValueError('No recorded Outer permission')
        for row in relevant:
            tokens=row['tokens']
            for flag in ('--u32','--icmp-type','-s','-d'):
                if flag not in tokens:
                    raise ValueError('An unintended shorter diagnostic exists: missing '+flag)
            if row['row']<=1:
                raise ValueError('An injected rule was placed first')
            def address_independent_form(words):
                form=list(words)
                for flag in ('-s','-d'):
                    if flag in form:form[form.index(flag)+1]='ADDRESS/32'
                return tuple(form)
            templates=[shlex.split(line)[2:] for line in applied['filters'][row['device']].splitlines()
                       if line.startswith('-A '+row['chain']+' ')]
            if address_independent_form(tokens) not in {address_independent_form(t) for t in templates}:
                raise ValueError('The relational violation introduces a new rule form')
    for name in ('native/manifest.json','processing/manifest.json'):
        manifest=read(snapshot/name)
        for entry in manifest['files']:
            path=(snapshot/name).parent/entry['path']
            if sha256(path.read_bytes()).hexdigest()!=entry['sha256']:
                raise ValueError('A captured file differs from its manifest: '+str(path))
    if receipt.get('during_sha256') and sha256((root/'operator/during.json').read_bytes()).hexdigest()!=receipt['during_sha256']:
        raise ValueError('Independent confirmation hash differs')
    return dict(session=assignment['session'],network=assignment['network'],number=assignment['number'],
                matched_declared_links=len(expected),additional_links=len(extras),
                before_during_restored=demonstrated,status='passed')


def validate(study):
    study=Path(study).resolve()
    rows=[]
    for assignment in read(study/'assignments.json'):
        receipt=study/'placements'/str(assignment['repeat'])/'single'/assignment['network']/(assignment['key']+'.json')
        if not receipt.exists():
            continue
        try:rows.append(check(study,assignment))
        except Exception as exc:rows.append(dict(session=assignment['session'],status='failed',error=str(exc)))
    output=dict(checked=len(rows),passed=sum(r['status']=='passed' for r in rows),cases=rows)
    (study/'validation.json').write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps({k:v for k,v in output.items() if k!='cases'}))
    for row in rows:
        if row['status']!='passed':print(json.dumps(row))
    return output


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('study',type=Path)
    args=p.parse_args()
    result=validate(args.study)
    raise SystemExit(int(result['passed']!=result['checked']))
