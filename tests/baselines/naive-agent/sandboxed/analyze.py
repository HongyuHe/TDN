"""Combine frozen diagnoses, reviewed scores and measured command activity."""

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import argparse
import json
from pathlib import Path
import statistics
import tarfile

from sandboxed.study import read, NETWORKS, CASES
from scale.topology_metrics import metrics


def activity(folder):
    actions=folder/'commands/actions.jsonl'
    rows=[json.loads(line) for line in actions.read_text().splitlines()] if actions.exists() else []
    commands=[r for r in rows if r['tool']=='execute']
    return dict(calls=len(rows),shell_commands=len(commands),image_views=sum(r['tool']=='image' for r in rows),
                script_executions=sum(any(x in r['arguments'].get('command','') for x in ('python3 ','python ','bash /work','node ')) for r in commands),
                command_seconds=sum(r['seconds'] for r in rows),
                command_errors=sum(r.get('result',{}).get('exit_code',0)!=0 for r in commands),
                transport_errors=sum(r.get('transport_error',False) for r in rows))


def generated_files(folder,phase):
    archive=folder/(phase+'-work.tar.gz')
    if not archive.exists():
        return []
    files=[]
    with tarfile.open(archive,'r:gz') as tar:
        for entry in tar.getmembers():
            if not entry.isfile() or '.command-output/' in entry.name:
                continue
            suffix=Path(entry.name).suffix
            if suffix in {'.py','.sh','.js','.ipynb','.md','.csv','.tsv'}:
                blob=tar.extractfile(entry).read()
                relative=Path(entry.name)
                if relative.is_absolute() or '..' in relative.parts:
                    raise ValueError('Unsafe generated file path in '+str(archive))
                destination=folder/(phase+'-files')/relative
                destination.parent.mkdir(parents=True,exist_ok=True)
                if not destination.exists():
                    destination.write_bytes(blob)
                elif destination.read_bytes()!=blob:
                    raise ValueError('Extracted analysis script differs from its archive')
                files.append(dict(path=entry.name,bytes=len(blob),sha256=sha256(blob).hexdigest(),file=str(destination),
                                  kind='script' if suffix in {'.py','.sh','.js','.ipynb'} else 'document'))
    return files


def summarize(rows):
    output=dict(cases=len(rows),completed=sum(r['status']=='completed' for r in rows),reviewed=sum(r.get('score') is not None for r in rows))
    scored=[r for r in rows if r.get('score') is not None]
    output.update(detected=sum(bool(r['score']['detected']) for r in scored),
                  repair_accepted=sum(bool(r['score']['repair_accepted']) for r in scored))
    for phase in ('diagnosis','repair'):
        values=[r[phase]['duration_seconds'] for r in rows if r.get(phase,{}).get('status')=='completed']
        calls=[r[phase]['command_calls'] for r in rows if r.get(phase,{}).get('status')=='completed']
        if values:
            output[phase]=dict(median_seconds=statistics.median(values),min_seconds=min(values),max_seconds=max(values),
                               total_seconds=sum(values),median_commands=statistics.median(calls),total_commands=sum(calls))
    return output


def analyze(study):
    study=Path(study).resolve()
    assignments=read(study/'assignments.json')
    scores=read(study/'scores.json') if (study/'scores.json').exists() else {}
    rows=[]
    topologies={}
    for assignment in assignments:
        session=assignment['session']
        folder=study/'audits'/session
        row=dict(assignment,status='pending',score=scores.get(session))
        for phase in ('diagnosis','repair'):
            p=folder/phase/'execution.json'
            if p.exists():
                row[phase]=read(p)
                row[phase]['activity']=activity(folder/phase)
                row[phase]['generated_files']=generated_files(folder,phase)
                row[phase]['scripts']=[f for f in row[phase]['generated_files'] if f['kind']=='script']
                row[phase]['answer_file']=str(folder/phase/'answer.md')
                answer=folder/phase/'answer.md'
                row[phase]['answer_sha256']=sha256(answer.read_bytes()).hexdigest() if answer.exists() else None
        if (folder/'completed.json').exists():
            row['status']='completed'
        source=study/'placements'/str(assignment['repeat'])/'single'/assignment['network']/assignment['key']
        if source.with_suffix('.json').exists():
            row['capture']=read(source.with_suffix('.json'))
            applied=source/'operator/applied.json'
            if applied.exists():
                change=read(applied)
                row['injected_change']={k:change.get(k) for k in ('anchor','selection','inserted','links')}
                for insertion in row['injected_change'].get('inserted',[]):
                    insertion['original_chain_rules']=sum(line.startswith('-A '+insertion['chain']+' ')
                         for line in change['filters'][insertion['device']].splitlines())
            if row['capture'].get('qualified_target'):
                row['planned_target']=row['target']
                row['target']=row['capture']['qualified_target']
            if assignment['network'] not in topologies or (assignment['number']==10 and assignment['repeat']==1):
                topologies[assignment['network']]=metrics(source/'capture/snapshot/native')
        input_receipt=study/'inputs'/session/'receipt.json'
        if input_receipt.exists():
            r=read(input_receipt)
            row['input']=dict(files=len(r['public_files']),bytes=r['bytes'],receipt=str(input_receipt))
        rows.append(row)
    summaries={net:summarize([r for r in rows if r['network']==net]) for net in NETWORKS}
    variants=[]
    for number,key,requirement,rg in CASES:
        group=[r for r in rows if r['key']==key]
        item=dict(number=number,key=key,requirement=requirement,rg=rg,**summarize(group),
                  by_network={net:summarize([r for r in group if r['network']==net]) for net in NETWORKS})
        item['all_placements_detected']=all(r.get('score') and r['score']['detected'] for r in group)
        item['all_placements_repaired']=all(r.get('score') and r['score']['repair_accepted'] for r in group)
        variants.append(item)
    result=dict(generated_at=datetime.now(timezone.utc).isoformat(),study=str(study),protocol=read(study/'protocol.json'),
                total=summarize(rows),by_network=summaries,variants=variants,topologies=topologies,cases=rows)
    (study/'analysis.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result['total']))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('study',type=Path)
    args=p.parse_args()
    analyze(args.study)
