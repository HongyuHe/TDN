"""Prepare a deployed replica, then collect its registered individual violations."""

import argparse
from pathlib import Path
import time

from sandboxed.study import activate, read, event
from sandboxed.control import execute
from sandboxed.capture import run as capture


def run(study,network):
    study=activate(study)
    deadline=time.monotonic()+6000
    log=study/'commands'/('provision-'+network+'.log')
    while True:
        text=log.read_text() if log.exists() else ''
        if '"ike_installation_evidence"' in text:
            break
        if 'Traceback (most recent call last)' in text or time.monotonic()>deadline:
            raise RuntimeError('Provisioning did not complete: '+text[-1200:])
        time.sleep(10)
    if network=='10xLevels-Dense':
        from scale.dense_runtime import run as dense
        profile=read(study/'profiles'/(network+'.json'))
        for action in ('install','initiate'):
            output=study/'preparation'/('dense-'+action+'.jsonl')
            if not output.exists():
                event(study,'dense_preparation_started',action=action)
                dense(action,output,registered_profile=profile)
                event(study,'dense_preparation_completed',action=action)
    if not (study/'preparation'/(network+'-diagnostics-install.json')).exists():
        execute(study,network,'install')
    capture(study,network)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('study',type=Path)
    p.add_argument('network')
    a=p.parse_args()
    run(a.study,a.network)
