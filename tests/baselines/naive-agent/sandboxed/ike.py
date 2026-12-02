"""Select an existing authorized IKE rule in the registered non-initial rule band."""

import inspect
import json
import random

from scale.allowed_ike_outage import worker, collect as collect_selected
from scale.design import control_profile
from sandboxed.study import read, write, eligible
from supervisor_transport import call


def collect(study,network,case,trial):
    plan=read(study/'placement-plan.json')
    target=plan['cells'][network+'/'+case]
    profile=control_profile(network,target['control_variant'])
    remote='from pathlib import Path\nimport json\n'+inspect.getsource(worker)+'\nprint(json.dumps(worker()))'
    def available(candidate):
        data=json.dumps([network,'select',case,candidate,profile['topology'],None]).encode()
        result=call(profile['worker'],['sudo','-n','python3','-c',remote],data=data,timeout=90)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors='replace')[-1400:])
        return json.loads(result.stdout)
    candidates=[dict(target)]
    choices=[dict(target,level=d['level']) for d in eligible(profile['topology'],case)
             if d['anchor']==target['anchor'] and d['level']!=target['level']]
    random.Random(plan['seed']+network+str(study)).shuffle(choices)
    candidates.extend(choices)
    attempted=[]
    for candidate in candidates:
        rows=available(candidate)
        attempted.append(dict(target=candidate,available=len(rows['eligible'])))
        if rows['eligible']:
            break
    else:
        raise ValueError('No authorized IKE permission exists in the registered non-initial rule band')
    qualified=study/'qualified'/network
    revised=dict(plan,cells=dict(plan['cells']))
    revised['cells'][network+'/'+case]=candidate
    write(qualified/'placement-plan.json',revised)
    write(qualified/'eligibility.json',dict(original=target,selected=candidate,attempts=attempted,
          reason='Select an existing same-level IKE permission before injecting the denial. No detector output enters this selection.'))
    result=collect_selected(qualified,network,case,trial)
    result['qualified_target']=candidate
    return result
