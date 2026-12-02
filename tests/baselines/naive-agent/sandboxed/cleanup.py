"""Remove completed remote scratch copies after verifying the retained local archives."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import tarfile

from sandboxed.audit import remote
from sandboxed.study import read


REMOVE = r'''
import json,pathlib,re,shutil,subprocess,sys
roots=json.load(sys.stdin)
ids=subprocess.check_output(['docker','ps','-aq'],text=True).split()
containers=json.loads(subprocess.check_output(['docker','inspect',*ids],text=True)) if ids else []
mounted=[m['Source'] for c in containers for m in c.get('Mounts',[])]
results=[]
for value in roots:
    if not re.fullmatch(r'/var/tmp/tdn-sandbox-seven/audit-[a-f0-9]{24}/[a-f0-9]{24}',value):
        raise ValueError('Unexpected scratch path')
    root=pathlib.Path(value)
    if any(p==value or p.startswith(value+'/') for p in mounted):
        results.append(dict(path=value,status='still-mounted'))
        continue
    if root.is_symlink() or str(root.resolve())!=value:
        raise ValueError('Unexpected scratch symlink')
    if root.exists():
        shutil.rmtree(root)
        results.append(dict(path=value,status='removed'))
    else:
        results.append(dict(path=value,status='already-absent'))
print(json.dumps(results))
'''


def cleanup(study, dry_run=False):
    study=Path(study).resolve()
    candidates=[]
    for completed in sorted((study/'audits').glob('*/completed.json')):
        folder=completed.parent
        receipt=folder/'remote-scratch-cleanup.json'
        if receipt.exists() and read(receipt)['status'] in ('removed','already-absent'):
            continue
        archives={}
        for phase in ('diagnosis','repair'):
            path=folder/(phase+'-work.tar.gz')
            with tarfile.open(path,'r:gz') as archive:
                for member in archive:
                    if member.isfile():
                        stream=archive.extractfile(member)
                        while stream.read(1024*1024):
                            pass
            archives[path.name]=sha256(path.read_bytes()).hexdigest()
        isolation=read(folder/'isolation.json')
        source=next(m['Source'] for m in isolation['host_config']['Mounts'] if m['Target']=='/input')
        root=str(Path(source).parent)
        if not re.fullmatch(r'/var/tmp/tdn-sandbox-seven/audit-[a-f0-9]{24}/[a-f0-9]{24}',root):
            raise ValueError('Unexpected remote scratch path')
        candidates.append((root,folder,archives))
    if dry_run:
        print(json.dumps(dict(verified_completed_archives=len(candidates),paths=[x[0] for x in candidates])))
        return
    if not candidates:
        return
    result=json.loads(remote(['sudo','-n','python3','-c',REMOVE],data=json.dumps([x[0] for x in candidates]).encode(),timeout=180))
    for row,(_,folder,archives) in zip(result,candidates):
        row.update(utc=datetime.now(timezone.utc).isoformat(),retained_local_archives=archives)
        (folder/'remote-scratch-cleanup.json').write_text(json.dumps(row,indent=2)+'\n')
    print(json.dumps(dict(verified_completed_archives=len(candidates),results=result)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('study',type=Path)
    parser.add_argument('--dry-run',action='store_true')
    args=parser.parse_args()
    cleanup(args.study,args.dry_run)
