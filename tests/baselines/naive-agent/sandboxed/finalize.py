"""Require every registered case, reviewed score and isolated execution before delivery."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from sandboxed.study import read


def finalize(study):
    study=Path(study).resolve()
    assignments=read(study/'assignments.json')
    protocol=read(study/'protocol.json')
    scores=read(study/'scores.json')
    expected={row['session'] for row in assignments}
    if len(expected)!=84 or set(scores)!=expected:
        raise ValueError('The 84 registered cases do not all have reviewed scores')
    validation=read(study/'validation.json')
    if validation['checked']!=84 or validation['passed']!=84:
        raise ValueError('All 84 captures must pass validation')
    results=[]
    for assignment in assignments:
        session=assignment['session']
        folder=study/'audits'/session
        completed=read(folder/'completed.json')
        receipt_path=study/'inputs'/session/'receipt.json'
        receipt=read(receipt_path)
        if completed['input_receipt_sha256']!=sha256(receipt_path.read_bytes()).hexdigest():
            raise ValueError('Input receipt changed after execution: '+session)
        payload=Path(receipt['payload'])
        if receipt['public_files']['csfc.pdf']['sha256']!=protocol['pdf_sha256']:
            raise ValueError('The source PDF changed: '+session)
        for relative,entry in receipt['public_files'].items():
            path=payload/relative
            if path.stat().st_size!=entry['bytes'] or sha256(path.read_bytes()).hexdigest()!=entry['sha256']:
                raise ValueError('An input file changed: '+str(path))
        boundary=read(folder/'boundary-check.json')
        if boundary['initial_work_files'] or boundary['internet'] or boundary['input_writable'] or boundary['host_key_visible'] or boundary['docker_socket']:
            raise ValueError('Invalid isolation boundary: '+session)
        isolation=read(folder/'isolation.json')
        host=isolation['host_config']
        if host['NetworkMode']!='none' or host['CapDrop']!=['ALL'] or not host['ReadonlyRootfs']:
            raise ValueError('Unexpected container settings: '+session)
        for phase in ('diagnosis','repair'):
            record=read(folder/phase/'execution.json')
            if record['status']!='completed' or record['model']!='gpt-6-astra' or record['reasoning']!='high' or record['unexpected_tools']:
                raise ValueError('Invalid model execution: '+session+'/'+phase)
            if not (folder/(phase+'-work.tar.gz')).is_file():
                raise ValueError('Missing generated-work archive: '+session+'/'+phase)
            scores[session][phase+'_sha256']=sha256((folder/phase/'answer.md').read_bytes()).hexdigest()
        observations=read(payload/'snapshot/processing/observations.json')
        for record in observations['records']:
            if record['kind']=='xfrm-stat' and re.search(r'(?m)^Xfrm\w+[ \t]+\d+[ \t]*$',record['stdout']):
                raise ValueError('Probe-history counters exposed: '+session)
        results.append(dict(session=session,status='passed',input_files=len(receipt['public_files']),input_bytes=receipt['bytes'],image=isolation['image']))
    (study/'scores.json').write_text(json.dumps(scores,indent=2)+'\n')
    result=dict(completed_at=datetime.now(timezone.utc).isoformat(),expected=84,passed=len(results),cases=results)
    (study/'final-validation.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='cases'}))
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('study',type=Path)
    args=parser.parse_args()
    finalize(args.study)
