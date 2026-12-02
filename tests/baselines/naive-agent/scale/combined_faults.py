"""Apply all registered mistakes to one live replica and retain coexistence readings."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets

from capture_stable import capture_stable
from restore_health import verify
from scale.admin_faults import execute
from scale.additional_peer import outer_for
from scale.design import control_profile, validate_health
from scale.observation_window import fingerprint, freeze_then_confirm, write_new
from scale.panel import BACKGROUND_PLAN
from snapshot_inputs import put

ORDER = (
    'shared-inner-gateway','inner-cross-level-auth','gray-cross-level-path','gray-cross-level-forward',
    'gray-ordinary-http','gray-management-data-interface','inner-gray-plaintext-delivery',
    'outer-gray-source-reachability','outer-gray-default-admission','outer-ipv4-options',
    'outer-unintended-peer','firewall-esp-wrong-destination','outer-firewall-alternate-path',
    'inner-mode','outer-mode','inner-missing-red-route','gray-authorized-ike-deny',
    'outer-eligible-deny','outer-peer-identity-mismatch','firewall-inside-disconnected',
)


def collect(study, network):
    plan=json.loads((study/'placement-plan.json').read_bytes())
    protocol=json.loads((study/'protocol.json').read_bytes())
    if set(ORDER)!={r['key'] for r in protocol['cases']}:raise ValueError('Combined run must include the full registered catalogue')
    profile=control_profile(network,'healthy-control')
    folder=study/'combined'/network;folder.mkdir(parents=True,exist_ok=False)
    operator=folder/'operator';operator.mkdir()
    replica=secrets.token_hex(12)
    targets={c:dict(plan['cells'][network+'/'+c],control_variant='healthy-control') for c in ORDER}
    devices={d['id']:d for d in profile['topology']['devices']}
    primary=devices[targets['shared-inner-gateway']['anchor']]
    donors=[d for d in devices.values() if d['role']=='inner' and d['site']==primary['site'] and d['level']!=primary['level']]
    donor=min(donors,key=lambda d:hashlib.sha256((primary['id']+d['id']).encode()).digest())
    changes=[]
    candidates=[d for d in devices.values() if d['role']=='inner' and d['id']!=donor['id']]
    def reassign(case,candidate,reason):
        old=targets[case]['anchor'];targets[case].update(anchor=candidate['id'],level=candidate.get('level'))
        changes.append(dict(case=case,previous=old,selected=candidate['id'],reason=reason))
    ranked=sorted(candidates,key=lambda d:hashlib.sha256((plan['seed']+'/combined-peer/'+d['id']).encode()).digest())
    eligible=[d for d in ranked if any(e['site']!=d['site'] and e['level']!=d['level'] and
        outer_for(profile['topology'],d)['tunnel']['peer']==outer_for(profile['topology'],e)['id'] for e in ranked)]
    source=next((d for d in eligible if d['id']==targets['inner-cross-level-auth']['anchor']),eligible[0])
    peer=next(e for e in ranked if e['site']!=source['site'] and e['level']!=source['level'] and
        outer_for(profile['topology'],source)['tunnel']['peer']==outer_for(profile['topology'],e)['id'])
    reassign('inner-cross-level-auth',source,'Add a separate unlike-level certificate peer instead of changing any original enclave classification; this preserves the other fault predicates.')
    targets['inner-cross-level-auth']['additional_peer']=peer['id']
    path_anchor=devices[targets['gray-cross-level-path']['anchor']]
    path_peers=sorted([d for d in devices.values() if d['role']=='inner' and d['site']==path_anchor['site'] and d['level']!=path_anchor['level']],
                      key=lambda d:hashlib.sha256((path_anchor['id']+d['id']).encode()).digest())
    if donor['id'] in (path_anchor['id'],path_peers[0]['id']):
        choice=next(d for d in ranked if d['site']!=donor['site'])
        reassign('gray-cross-level-path',choice,'Keep both Gray-path endpoints attached to their own Red networks after the separate shared-gateway change.')
    for case in ('inner-gray-plaintext-delivery','inner-missing-red-route'):
        node=devices[targets[case]['anchor']]
        if node['id']==donor['id'] or (case=='inner-missing-red-route' and node['tunnel']['peer']==donor['id']):
            reassign(case,primary,'Exercise the fault on a gateway whose own same-level Red pair remains attached.')
    for case in ('outer-eligible-deny','gray-authorized-ike-deny'):
        target=targets[case];anchor=devices[target['anchor']]
        for d in candidates:
            if d['level']!=target['level'] or d['tunnel']['peer']!=donor['id']:continue
            replacements=[x for x in candidates if x['site']==anchor['site'] and x['level']!=donor['level'] and
                          (outer_for(profile['topology'],x)['id']==anchor['id'] if anchor['role']=='outer' else
                           any({edge['a']['device'],edge['b']['device']}=={x['id'],anchor['id']} for edge in profile['topology']['links']))]
            if not replacements:raise ValueError('No still-attached authorized pair for the negotiation fault')
            chosen=replacements[0];target['level']=chosen['level']
            changes.append(dict(case=case,selected_level=chosen['level'],reason='Keep the intended negotiation pair attached after the shared-gateway change.'))
            break
    registration=dict(network=network,replica=replica,revision=2,utc=datetime.now(timezone.utc).isoformat(),
        control_variant='healthy-control',targets=targets,order=ORDER,placement_adjustments=changes,
        policy='All twenty configuration faults coexist. Final packet effects may be masked by another recorded fault; those effects are reported separately.')
    write_new(folder/'registration.json',registration)
    healthy=verify(profile,repair=False);validate_health(network,healthy);write_new(folder/'healthy-before.json',healthy)
    applied=[];configured={};tokens={}
    try:
        for case in ORDER:
            target=targets[case];token=secrets.token_hex(12);tokens[case]=token
            state=execute(profile,target,case,token,'apply');applied.append(case)
            write_new(operator/(case+'-applied.json'),state)
            readback=execute(profile,target,case,token,'configuration')
            write_new(operator/(case+'-initial-readback.json'),readback)
            if not readback['configuration_observed']:raise ValueError('The running configuration does not contain '+case)
            configured[case]=dict(device=target['anchor'],token=token)
            (folder/'progress.json').write_text(json.dumps(dict(applied=list(applied),total=len(ORDER))))

        def measure(stage):
            refs={}
            for case in ORDER:
                record=execute(profile,targets[case],case,tokens[case],'configuration')
                if not record['configuration_observed']:raise ValueError('Another change overwrote '+case)
                record['replica']=replica
                if case in ('shared-inner-gateway','inner-cross-level-auth','gray-authorized-ike-deny','outer-eligible-deny','outer-peer-identity-mismatch'):
                    if sum(d['role']=='outer' for d in devices.values())==2:
                        record.update(effect='masked',masked_by='firewall-inside-disconnected',
                            reason='The deleted cable is on the only Outer pair, independently breaking all cross-site delivery and negotiation. The misconfiguration remains present; a failed exchange cannot isolate its contribution in this combined run.')
                    else:
                        record.update(effect='unresolved',reason='The configuration is independently present. This combined observation does not establish which of the simultaneous route, tunnel, cable and negotiation faults caused a failed cross-site exchange.')
                elif case in ('inner-mode','outer-mode','inner-missing-red-route','firewall-inside-disconnected'):
                    record.update(effect='observed',effect_basis='The requirement concerns the independently recorded loaded mode, missing route or missing attachment.')
                else:
                    probe=execute(profile,targets[case],case,tokens[case],'observe')
                    record['packet_or_link_observation']=probe
                    record['effect']='observed' if probe['observed'] else 'unresolved'
                    if not probe['observed']:
                        record['reason']='The registered configuration is present, but the final diagnostic did not demonstrate its packet effect under the other simultaneous changes.'
                path=operator/(case+'-'+stage+'.json');write_new(path,record)
                refs[case]=dict(file=path.name,sha256=fingerprint(path))
            path=operator/(stage+'.json');write_new(path,dict(network=network,replica=replica,observations=refs));return path

        prior=measure('confirmed-before-capture')
        def capture():
            if not capture_stable(profile,folder/'capture')['converged']:raise ValueError('Combined network did not converge')
        freeze_then_confirm(folder/'capture',BACKGROUND_PLAN,capture,lambda:measure('during'),prior_observation=prior)
        write_new(folder/'qualification.json',dict(network=network,replica=replica,configured=configured,
            control_variant='healthy-control',during_sha256=fingerprint(operator/'during.json'),
            registration_sha256=fingerprint(folder/'registration.json')))
    finally:
        restored=[]
        for case in reversed(applied):
            receipt=execute(profile,targets[case],case,tokens[case],'restore')
            write_new(operator/(case+'-rollback.json'),receipt);restored.append(case)
        put(folder/'restoration.json',dict(restored=restored,expected=list(reversed(applied))))
    health=verify(profile,repair=False)
    if not health['ready']:
        write_new(folder/'first-restored-health.json',health);verify(profile,repair=True);health=verify(profile,repair=False)
    write_new(folder/'healthy-after.json',health);validate_health(network,health)
    return dict(network=network,qualified=len(configured),restored=True,replica=replica)


if __name__ == "__main__":
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("network", choices=("Base", "10xLevels", "10xDevices", "10xLevels-Dense"))
    args = parser.parse_args()
    print(json.dumps(collect(args.study.resolve(), args.network), indent=2))
