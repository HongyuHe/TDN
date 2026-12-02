"""Apply, measure and reverse one registered administrator mistake on owned replicas."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re
import secrets
import select
import shlex
import subprocess
import sys
import time

import admin_fault_worker as common

ALIASES = {'source-on-wrong-interface':'outer-gray-source-reachability',
           'outer-unapproved-peer':'outer-unintended-peer',
           'inner-plaintext-exception':'inner-gray-plaintext-delivery'}


def selected(net, key):
    t = net.target
    if key in ALIASES:
        x = net.choose()
        if key == 'source-on-wrong-interface':x['source'] = t['source']
        elif key == 'outer-unapproved-peer':
            sink, ri = net.peers(net.anchor, 'black')
            x.update(receiver=sink,recviface=ri,source=net.devices[net.anchor]['tunnel']['local'],destination=net.address(sink,ri))
        else:
            sender, si = net.peers(net.anchor,'gray'); sink, ri = net.peers(net.anchor,'red')
            x.update(sender=sender,sendiface=si,receiver=sink,recviface=ri,
                     source=net.address(sender,si),destination=t['destination_address'])
        return x
    return dict(t)


def current_routes(net):
    return json.loads(net.node(net.anchor,'ip','-j','-4','route','show','table','all').stdout)


def matching_routes(net, address):
    return [r for r in current_routes(net) if r.get('type','unicast')=='unicast' and
            ip_address(address) in ip_network('0.0.0.0/0' if r.get('dst','default')=='default' else r['dst'])]


def deny_pair(net):
    tunnel=net.target['tunnel']
    rows=json.loads((net.root/'hard-control-v1.json').read_text())['denials'][net.anchor]
    found=[r for r in rows if r['source']==tunnel['local']+'/32' and r['authorized_destination']==tunnel['remote']+'/32']
    if len(found)!=1:raise ValueError('Expected one ordinary cross-level denial for the selected authorized peer')
    original=found[0]['tokens']; changed=original[:]
    a,b=(int(ip_address(x)) for x in (tunnel['remote'],found[0]['denied_destination'].split('/')[0]))
    common_bits=32-(a^b).bit_length(); broad=str(ip_network((min(a,b),common_bits),strict=False))
    changed[changed.index('-d')+1]=broad
    return original,changed


def setup(net,key):
    if key=='outer-unapproved-peer':return common.setup(net)
    x=selected(net,key)
    state=dict(selection=x,filters={},inserted=[],links=[],routes=[],configs={})
    net.save(state)
    def save():net.file.write_text(json.dumps(state))
    def permit(chain,tokens):
        if net.anchor not in state['filters']:
            state['filters'][net.anchor]=net.node(net.anchor,'iptables-save','-t','filter').stdout;save()
        row=net.permit(net.anchor,chain,tokens,net.target['rule_depth_third']);state['inserted'].append(row);save()
    try:
        if key=='source-on-wrong-interface':
            permit('INPUT',['-i',x['inside'],'-s',x['source']+'/32','-p','icmp','-m','u32','--u32','0x0>>0x18&0xf=0x5','-j','ACCEPT'])
        elif key=='inner-plaintext-exception':
            permit('FORWARD',['-i','gray','-o','red','-s',x['source']+'/32','-d',x['destination']+'/32','-p','icmp','-j','ACCEPT'])
        elif key=='missing-specific-red-route':
            rows=matching_routes(net,x['destination_address'])
            if not rows or any(r.get('protocol')!='static' or r.get('table','main') not in ('main',254) for r in rows):raise ValueError('Expected only registered static routes to the target Red address')
            state['deleted_routes']={net.anchor:rows};save()
            for r in rows:net.node(net.anchor,'ip','route','del',r['dst'],'via',r['gateway'])
        elif key=='misdirected-more-specific-gray-route':
            target=x['tunnel']['remote'];rows=[r for r in current_routes(net) if r.get('dst') in (target,target+'/32')]
            if len(rows)!=1:raise ValueError('The selected peer must have one specific route')
            original=rows[0];level=int(x['level'][1:]);fw,fi=net.peers(net.anchor,'g'+str(level));wrong=net.address(fw,fi)
            state['deleted_routes']={net.anchor:rows};state['selection'].update(wrong_next_hop=wrong,original=original);save()
            args=['ip','route','replace',target+'/32','via',wrong,'proto','static']
            if 'metric' in original:args.extend(['metric',str(original['metric'])])
            net.node(net.anchor,*args)
        elif key=='shadowed-authorized-ike':
            original,changed=deny_pair(net);rules=net.rules(net.anchor,'FORWARD')
            if original not in rules:raise ValueError('The existing unlike-level denial is absent')
            row=rules.index(original)+1
            if row<=1:raise ValueError('The first firewall row must remain unchanged')
            state['filters'][net.anchor]=net.node(net.anchor,'iptables-save','-t','filter').stdout
            state['selection'].update(denial_before=original,denial_after=changed,row=row);save()
            net.node(net.anchor,'iptables','-w','5','-R','FORWARD',str(row),*changed)
        elif key=='multi-hop-gray-firewall-bypass':
            sw=x['switch'];state['ovs_ports']=[];save()
            for inner in (net.anchor,x['other']):
                def available(node):
                    used={i['ifname'] for i in json.loads(net.node(node,'ip','-j','link').stdout)}
                    return next('eth'+str(i) for i in range(1,200) if 'eth'+str(i) not in used)
                a,b=available(inner),available(sw)
                net.net(inner,'ip','link','add',a,'type','veth','peer','name',b,'netns',net.nodes[sw])
                state['links'].append([inner,a,sw,b]);save()
                for node,iface in ((inner,a),(sw,b)):
                    net.net(node,'ip','link','set',iface,'alias','network-zone=gray')
                    net.net(node,'sysctl','-qw','net.ipv6.conf.'+iface+'.disable_ipv6=1')
                    net.net(node,'ip','link','set',iface,'up')
                net.node(sw,'ovs-vsctl','add-port','br0',b);state['ovs_ports'].append([sw,b]);save()
        else:raise ValueError('Unknown hard fault')
        return state
    except BaseException:
        restore(net);raise


def restore(net):
    state=net.state()
    if net.case=='misdirected-more-specific-gray-route':
        x=state['selection'];target=x['tunnel']['remote']
        for row in current_routes(net):
            if row.get('dst') in (target,target+'/32') and row.get('gateway')==x['wrong_next_hop']:
                args=['ip','route','del',row['dst'],'via',row['gateway']]
                if 'metric' in row:args.extend(['metric',str(row['metric'])])
                net.node(net.anchor,*args)
    for sw,port in state.get('ovs_ports',[]):net.node(sw,'ovs-vsctl','--if-exists','del-port','br0',port)
    return common.restore(net)


def configuration(net,key,state):
    x=state['selection'];reading={}
    if key in ALIASES:return common.configuration(net,state)
    if key=='missing-specific-red-route':
        reading['routes']=current_routes(net);good=not matching_routes(net,x['destination_address'])
    elif key=='misdirected-more-specific-gray-route':
        reading['routes']=current_routes(net)
        lookup=net.node(net.anchor,'ip','-j','-4','route','get',x['tunnel']['remote'],check=False)
        reading['lookup']=json.loads(lookup.stdout) if not lookup.returncode else []
        good=bool(reading['lookup']) and reading['lookup'][0].get('gateway')==x.get('wrong_next_hop')
    elif key=='shadowed-authorized-ike':
        original,changed=deny_pair(net);rules=net.rules(net.anchor,'FORWARD')
        reading['rules']=rules;reading['original']=original;reading['changed']=changed
        good=changed in rules and original not in rules
    elif key=='multi-hop-gray-firewall-bypass':
        good=len(state['links'])==2;reading['links']=[]
        for a,ai,b,bi in state['links']:
            left=net.net(a,'ip','-j','link','show',ai,check=False);right=net.net(b,'ip','-j','link','show',bi,check=False)
            if left.returncode or right.returncode:good=False;continue
            l,r=json.loads(left.stdout)[0],json.loads(right.stdout)[0]
            reading['links'].append([a,l,b,r])
            good=good and l.get('link_index')==r['ifindex'] and r.get('link_index')==l['ifindex'] and all('UP'in z['flags'] for z in (l,r))
        reading['ports']=net.node(x['switch'],'ovs-vsctl','list-ports','br0').stdout.splitlines()
        reading['flows']=net.node(x['switch'],'ovs-ofctl','dump-flows','br0').stdout
        good=good and all(b in reading['ports'] for _,_,_,b in state['links']) and 'actions=NORMAL' in reading['flows']
    else:raise ValueError('Unknown configuration check')
    return dict(case=key,device=net.anchor,configuration_observed=bool(good),device_readings=reading)


def delivery(net,x):
    result=net.node(x['source_host'],'ping','-n','-c','2','-W','2','-I',x['source_address'],x['destination_address'],check=False,timeout=12)
    return dict(delivered=result.returncode==0,output=result.stdout,source=x['source_address'],destination=x['destination_address'])


def negotiate(net,x):
    tunnel=x['tunnel'];connection=tunnel.get('connection','msc');child=tunnel.get('child','protected')
    endpoints=(x['inner'],tunnel['peer'])
    for node in endpoints:net.node(node,'swanctl','--terminate','--ike',connection,'--force','--timeout','4',check=False)
    def installed(node):
        raw=net.node(node,'swanctl','--list-sas','--raw').stdout
        pattern=r'\b'+re.escape(connection)+r'\s*\{[^{}]*state=ESTABLISHED[^{}]*.*?child-sas\s*\{'+re.escape(child)+r'-\d+\s*\{[^{}]*state=INSTALLED'
        return bool(re.search(pattern,raw)),raw
    for _ in range(20):
        before={node:installed(node)[0] for node in endpoints}
        if not any(before.values()):break
        time.sleep(.2)
    else:raise ValueError('Earlier session remains installed')
    response=net.node(endpoints[0],'swanctl','--initiate','--child',child,'--timeout','8',check=False,timeout=14)
    status={node:installed(node) for node in endpoints}
    return dict(connection=connection,child=child,absent_before=before,
                established=all(v[0] for v in status.values()),returncode=response.returncode,
                initiation=response.stdout,sessions={n:v[1] for n,v in status.items()})


def ethernet_exchange(net,state):
    if len(state['links'])!=2:return {'received':False,'reason':'The additional switched path is absent'}
    a,ai,sw,sa=state['links'][0];b,bi,_,sb=state['links'][1]
    if net.net(a,'ip','link','show',ai,check=False).returncode or net.net(b,'ip','link','show',bi,check=False).returncode:return {'received':False}
    marker=secrets.token_hex(20);am=net.iface(a,ai)['address'];bm=net.iface(b,bi)['address']
    code=r'''import socket,sys,json,time
iface,marker=sys.argv[1:];s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));s.bind((iface,0));s.settimeout(.2);print('ready',flush=True);end=time.monotonic()+4;seen=False
while time.monotonic()<end:
 try:
  packet=s.recv(4096)
  if marker.encode() in packet:seen=True;break
 except socket.timeout:pass
print(json.dumps({'received':seen}),flush=True)
'''
    proc=subprocess.Popen(['docker','exec',b,'python3','-u','-c',code,bi,marker],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        if not select.select([proc.stdout],[],[],8)[0] or proc.stdout.readline().strip()!='ready':raise ValueError('Ethernet observer failed')
        packet=bytes.fromhex(bm.replace(':','')+am.replace(':','')+'88b5')+marker.encode()
        send="import socket,sys;s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);s.bind((sys.argv[1],0));print(s.send(bytes.fromhex(sys.argv[2])))"
        emitted=net.node(a,'python3','-c',send,ai,packet.hex()).stdout
        out,err=proc.communicate(timeout=6)
        if proc.returncode:raise ValueError(err)
        return {**json.loads(out),'source':a+':'+ai,'switch':sw,'destination':b+':'+bi,'bytes_sent':int(emitted)}
    finally:
        if proc.poll() is None:proc.kill();proc.wait()


def observe(net,key,state):
    x=state['selection']
    if key in ALIASES:
        record=common.observe(net,state);record['case']=key;return record
    configured=configuration(net,key,state)
    if key in ('missing-specific-red-route','misdirected-more-specific-gray-route'):
        packet=delivery(net,x);observed=configured['configuration_observed'] and not packet['delivered']
        result=dict(packet=packet)
    elif key=='shadowed-authorized-ike':
        result=negotiate(net,x);observed=configured['configuration_observed'] and not result['established']
    else:
        result=ethernet_exchange(net,state);observed=configured['configuration_observed'] and result['received']
    return dict(utc=datetime.now(timezone.utc).isoformat(),case=key,anchor=net.anchor,
                observed=bool(observed),configuration=configured,measurement=result)


def main():
    request=json.load(sys.stdin);key=request['case'];request['case']=ALIASES.get(key,key)
    net=common.Network(request);action=request['action']
    if action=='apply':result=setup(net,key)
    elif action=='restore':result=restore(net)
    else:
        state=net.state() if net.file.exists() else dict(selection=selected(net,key),links=[],inserted=[])
        if key=='misdirected-more-specific-gray-route' and 'wrong_next_hop' not in state['selection']:
            level=int(net.target['level'][1:]);fw,fi=net.peers(net.anchor,'g'+str(level));state['selection']['wrong_next_hop']=net.address(fw,fi)
        if action=='configuration':result=configuration(net,key,state)
        elif action in ('plan','observe'):result=observe(net,key,state)
        else:raise ValueError('Unknown action')
    print(json.dumps(result))


if __name__=='__main__':main()
