"""Verify completed detector records, reviewed scores, captures and matching Lean controls."""

from argparse import ArgumentParser
from collections import Counter
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path

from scale.experiment_results import summarize,read


def digest(path):return sha256(path.read_bytes()).hexdigest()


def validate(study):
    results=[]
    for stage,expected in [('dense-existing-20',24),('hard-seven',27)]:
        folder=study/stage;protocol=read(folder/'protocol.json');data=summarize(folder)
        if len(data['rows'])!=expected:raise ValueError('Unexpected condition count: '+stage)
        seen=set();outcomes=Counter()
        for row in data['rows']:
            n,k=row['network'],row['condition'];a=row['astra'];t=row['tdn']
            if a['status']!='completed' or a.get('repair',{}).get('status')!='completed':raise ValueError('Unfinished audit: '+n+'/'+k)
            if not a.get('review',{}).get('complete'):raise ValueError('Missing review: '+n+'/'+k)
            if a['session'] in seen:raise ValueError('Duplicate final session')
            seen.add(a['session'])
            for f in [Path(a['execution']),Path(a['execution']).parent/'repair/execution.json']:
                e=read(f)
                if e['unexpected_tools'] or e['model']!='gpt-6-astra' or e['reasoning']!='high':raise ValueError('Unexpected detector access or model')
                if e.get('reader_source_sha256')!=protocol['reader_source_sha256']:raise ValueError('The audit used a different snapshot query service')
                if e['document_sha256']!=protocol['pdf_sha256']:raise ValueError('The audit used a different source document')
            if t['status']not in ('pass','detected','missed'):raise ValueError('Unfinished Lean verdict: '+n+'/'+k+' '+t['status'])
            if not t['complete_timing']:raise ValueError('Missing Lean timing: '+n+'/'+k)
            errors={name:v['status']for name,v in t['suites'].items()if v['status']not in ('pass','rejected','inconclusive')}
            if errors:raise ValueError('Importer or proof implementation error: '+str(errors))
            control_dir=folder/('lean-'+data['tdn_epoch'])/row['control_variant']/'controls'/(n+'-frozen')
            target_dir=Path(t['verification']).parent
            for name,value in t['suites'].items():
                result_path=Path(value.get('result_file',target_dir/name/'result.json'))
                actual=read(result_path);clean=read(control_dir/name/'result.json')
                if actual['native_runtime']!=clean['native_runtime']:
                    raise ValueError('The healthy control and faulty snapshot used different native runtimes')
                if actual['native_runtime']['manifest_sha256']!=protocol['native_manifest_sha256']:
                    raise ValueError('The proof used a different registered native runtime')
                for field in ('status','typecheck_ns','source_sha256','evidence_sha256'):
                    if actual[field]!=value[field]:raise ValueError('The aggregate verdict differs from its program record')
            receipt=read(folder/'preflight-sessions'/('view-'+str(data['view_revision']))/n/(k+'.json'))
            capture=Path(receipt['capture'])
            if not read(capture/'capture.json')['converged']:raise ValueError('Unsettled final capture')
            if digest(folder/'raw'/receipt['bundle'])!=receipt['bundle'].removesuffix('.json.gz'):raise ValueError('Snapshot bundle changed')
            if k in data['cases']:
                operator=capture.parent/'operator';r=read(folder/'single'/n/(k+'.json'))
                restoration=capture.parent/r.get('restored_observation','operator/restored.json')
                if digest(operator/'during.json')!=r['during_sha256']:raise ValueError('Independent evidence changed')
                restored_hash=digest(restoration)
                if r.get('restored_sha256',restored_hash)!=restored_hash:raise ValueError('Restoration evidence changed')
                outcomes['individual']+=1;outcomes['astra_detections']+=a['review']['faults'][k]['detected'];outcomes['astra_repairs']+=a['review']['faults'][k]['repair_accepted'];outcomes['tdn_rejections']+=t['status']=='detected'
            elif k=='combined':outcomes['concurrent']+=1
            else:
                if t['status']!='pass':raise ValueError('Healthy control does not pass')
                outcomes['controls']+=1
        results.append(dict(stage=stage,conditions=len(data['rows']),outcomes=dict(outcomes),protocol_sha256=digest(folder/'protocol.json')))
    return dict(checked_at=datetime.now(timezone.utc).isoformat(),stages=results,checks='Final snapshot convergence, immutable bundle and independent-observation hashes, actual model/access, complete diagnosis/repair reviews, complete Lean timings, no final importer/proof implementation errors, and passing matched healthy controls.')


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('study',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    result=validate(a.study.resolve())
    with a.output.open('x')as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(result,indent=2))
