"""Capture one independently demonstrated violation at a time on each deployment."""

import argparse
from pathlib import Path
import traceback

from sandboxed.study import activate, read, write, event


def collect_one(study, assignment):
    study=activate(study)
    network,key=assignment['network'],assignment['key']
    placement=study/'placements'/str(assignment['repeat'])
    trial=placement/'single'/network/key
    receipt=trial.with_suffix('.json')
    if receipt.exists():
        return read(receipt)
    event(study,'capture_started',network=network,case=key,repeat=assignment['repeat'],session=assignment['session'])
    if key=='firewall-esp-wrong-destination':
        from scale.firewall_local_esp import collect
    elif key=='gray-authorized-ike-deny':
        from sandboxed.ike import collect
    elif key=='outer-unapproved-peer':
        from sandboxed.peer_variant import collect
    else:
        from scale.admin_faults import collect
    result=collect(placement,network,key,trial)
    if result.get('status')=='no_registered_permit':
        raise ValueError('The registered rule position has no matching permit')
    result.update(session=assignment['session'],repeat=assignment['repeat'])
    write(receipt,result)
    event(study,'capture_completed',network=network,case=key,repeat=assignment['repeat'],session=assignment['session'])
    return result


def run(study, network):
    study=activate(study)
    for assignment in read(study/'assignments.json'):
        if assignment['network']!=network:
            continue
        try:
            collect_one(study,assignment)
        except Exception as exc:
            event(study,'capture_error',session=assignment['session'],network=network,
                  case=assignment['key'],error=str(exc),traceback=traceback.format_exc())
            raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('study',type=Path)
    parser.add_argument('network')
    args=parser.parse_args()
    run(args.study,args.network)
