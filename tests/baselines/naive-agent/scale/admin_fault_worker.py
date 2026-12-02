"""Apply and reverse registered administrator mistakes inside isolated Twinet namespaces."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from ipaddress import ip_interface, ip_network
import json
from pathlib import Path
import re
import secrets
import shlex
import socket
import struct
import subprocess
import sys
import time


def command(args, *, data=None, check=True, timeout=30):
    result = subprocess.run([str(a) for a in args], input=data, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise ValueError(str(args[:6]) + ': ' + result.stderr[-500:])
    return result


class Network:
    def __init__(self, request):
        self.name = request['network']
        self.root = Path('/var/tmp/tdn-scale-study') / self.name
        self.spec = json.loads((self.root / 'spec.json').read_bytes())
        if self.spec != request['spec']:
            raise ValueError('The running replica differs from the registered control')
        self.devices = {d['id']: d for d in self.spec['devices']}
        self.anchor = request['target']['anchor']
        self.target = request['target']
        self.case = request['case']
        self.nodes = {}
        for d in json.loads(command(['docker','inspect',*self.devices]).stdout):
            name=d['Name'].lstrip('/')
            if (d['HostConfig']['NetworkMode']!='none' or not d['State']['Running'] or
                    d['Config']['Labels'].get('twinet.msc.lab')!=self.spec['name'] or
                    d['Config']['Labels'].get('twinet.msc.device')!=name):
                raise ValueError('Unregistered or externally networked container')
            self.nodes[name]=d['State']['Pid']
        if self.nodes.keys()!=self.devices.keys():
            raise ValueError('Incomplete device inventory')
        token=request['token']
        if not re.fullmatch('[0-9a-f]{24}',token):raise ValueError('Invalid lease identity')
        self.file=self.root/('admin-'+token+'.json')

    def node(self, dev, *args, **kwargs):
        if dev not in self.nodes:raise ValueError('Device outside registered replica')
        return command(['docker','exec','-i',dev,*args],**kwargs)

    def net(self, dev, *args, **kwargs):
        if dev not in self.nodes:raise ValueError('Namespace outside registered replica')
        return command(['nsenter','-t',self.nodes[dev],'-n',*args],**kwargs)

    def iface(self,dev,name):
        return json.loads(self.node(dev,'ip','-j','-d','address','show','dev',name).stdout)[0]

    def peers(self,dev,iface):
        for edge in self.spec['links']:
            for a,b in ((edge['a'],edge['b']),(edge['b'],edge['a'])):
                if a=={'device':dev,'interface':iface}:return b['device'],b['interface']
        raise ValueError('No declared interface peer')

    def address(self,dev,iface):
        item=next(p for p in self.devices[dev]['interfaces'] if p['name']==iface)
        return str(ip_interface(item['address']).ip)

    def save(self,state):
        state.update(case=self.case,anchor=self.anchor,network=self.name)
        with self.file.open('x') as f:json.dump(state,f)

    def state(self):
        st=json.loads(self.file.read_bytes())
        if (st['case'],st['anchor'],st['network'])!=(self.case,self.anchor,self.name):raise ValueError('Lease belongs to another change')
        return st

    def rules(self,dev,chain):
        return [shlex.split(l)[2:] for l in self.node(dev,'iptables','-S',chain).stdout.splitlines() if l.startswith('-A '+chain+' ')]

    def permit(self,dev,chain,tokens,band):
        existing=self.rules(dev,chain)
        if self.target.get('option_free_only') and self.devices[dev]['role']=='outer':
            if '-p' in tokens and tokens[tokens.index('-p')+1]=='icmp':
                typ='echo-request' if chain=='OUTPUT' or self.case=='outer-gray-source-reachability' else 'echo-reply'
                value=lambda row,key:row[row.index(key)+1] if key in row else None
                iface_flag='-o' if chain=='OUTPUT' else '-i'
                iface=value(tokens,iface_flag)
                destination=value(tokens,'-d')
                if self.case=='outer-gray-source-reachability':
                    destination=self.address(dev,iface)+'/32'
                candidates=[row for row in existing if value(row,'-p')=='icmp' and
                            value(row,iface_flag)==iface and '--u32' in row and
                            value(row,'--icmp-type') in (typ,'8' if typ=='echo-request' else '0') and
                            (value(row,'-s')==value(tokens,'-s') if chain=='OUTPUT' else value(row,'-d')==destination)]
                if not candidates:
                    raise ValueError('No existing diagnostic rule has the required interface and message type')
                revised=list(candidates[0])
                for flag,val in (('-s',value(tokens,'-s')),('-d',destination)):
                    if flag not in revised or val is None:
                        raise ValueError('The diagnostic template lacks an exact endpoint')
                    revised[revised.index(flag)+1]=val
                tokens=revised
            elif '--u32' not in tokens:
                at=tokens.index('-j')
                tokens=tokens[:at]+['-m','u32','--u32','0x0>>0x18&0xf=0x5']+tokens[at:]
        positions=[p for p in range(2,len(existing)+2) if 3*(p-2)//len(existing)==band]
        if not positions:raise ValueError('No available registered rule depth')
        pos=positions[len(positions)//2]
        self.node(dev,'iptables','-w','5','-I',chain,str(pos),*tokens)
        return {'device':dev,'chain':chain,'row':pos,'tokens':tokens}

    def choose(self):
        d=self.devices[self.anchor];case=self.case
        if case in ('gray-cross-level-path','inner-cross-level-auth','inner-gray-plaintext-delivery','shared-inner-gateway','inner-mode','inner-missing-red-route'):
            return {'gateway':self.anchor,'peer':d['tunnel']['peer']}
        if case.startswith('firewall-'):
            return {'inside':self.peers(self.anchor,'inside'),'outside':self.peers(self.anchor,'outside')}
        if case.startswith('gray-'):
            options=[x for x in self.devices.values() if x['role']=='inner' and
                     self.peers(x['id'],'gray')[0]==self.anchor and
                     (self.target['level'] is None or x['level']==self.target['level'])]
            options.sort(key=lambda x:hashlib.sha256((case+x['id']).encode()).digest())
            inner=options[0];side=self.peers(inner['id'],'gray')[1]
            return {'inner':inner['id'],'inside':side,'router':self.peers(self.anchor,'g'+side[1:])[0],
                    'router_iface':self.peers(self.anchor,'g'+side[1:])[1],'out':'g'+side[1:]}
        if case.startswith('outer-'):
            inside=[p for p in d['interfaces'] if p['zone']=='gray']
            if self.target['level']:
                level=int(self.target['level'][1:]);name='gray' if level==1 else 'gray'+str(level)
            else:name=inside[0]['name']
            sw,unused=self.peers(self.anchor,name)
            router=next(x for x in self.devices.values() if x['role']=='transport' and x.get('site')==d['site'] and
                        any(e['a']['device']==x['id'] and e['b']['device']==sw or e['b']['device']==x['id'] and e['a']['device']==sw for e in self.spec['links']))
            ri=next(p['name'] for p in router['interfaces'] if any(
                {e['a']['device'],e['b']['device']}=={sw,router['id']} and
                any(ep['device']==router['id'] and ep['interface']==p['name'] for ep in e.values()) for e in self.spec['links']))
            return {'inside':name,'router':router['id'],'router_iface':ri}
        raise ValueError('Unknown selection')


def setup(net):
    d=net.devices[net.anchor];case=net.case;sel=net.choose()
    state={'selection':sel,'filters':{},'inserted':[],'links':[],'routes':[],'configs':{}}
    def remember(dev):
        if dev not in state['filters']:state['filters'][dev]=net.node(dev,'iptables-save','-t','filter').stdout
    def permit(dev,chain,*tokens,band=None):
        remember(dev)
        state['inserted'].append(net.permit(dev,chain,list(tokens),net.target['rule_depth_third'] if band is None else band))
    net.save(state)
    def store():net.file.write_text(json.dumps(state))
    try:
        if case in ('inner-mode','outer-mode','outer-peer-identity-mismatch'):
            file=net.root/'state/devices'/net.anchor/'swanctl/swanctl.conf';old=file.read_text()
            state['configs'][net.anchor]=old;store()
            if case.endswith('-mode'):
                new,count=re.subn(r'(?m)^(\s*mode\s*=\s*)tunnel\s*$',lambda m:m[1]+'transport',old,count=1)
            else:
                peer=d['tunnel']['peer'];original=peer+'.msc.test';changed=net.anchor+'.msc.test'
                new,count=re.subn(r'(?m)(^\s*remote\s*\{[^{}]*?^\s*id\s*=\s*)'+re.escape(original)+r'(?=\s*$)',lambda m:m[1]+changed,old)
                state['selection'].update(peer=peer,expected_identity=changed,presented_identity=original)
            if count!=1:raise ValueError('No unique public configuration field')
            state['loaded_configuration']=new;store();install_config(net,net.anchor,new)
            if case=='outer-peer-identity-mismatch':
                for node in (net.anchor,sel['peer']):net.node(node,'swanctl','--terminate','--ike','msc','--force',check=False)
        elif case=='inner-missing-red-route':
            prefix=d['tunnel']['remote_ts'];network=ip_network(prefix)
            rows=json.loads(net.node(net.anchor,'ip','-j','-4','route','show','table','main').stdout)
            matching=[r for r in rows if r.get('dst') and r['dst']!='default' and ip_network(r['dst']).subnet_of(network)]
            if not matching:raise ValueError('No recorded remote Red route')
            state['deleted_routes']={net.anchor:matching};store()
            for route in matching:net.node(net.anchor,'ip','route','del',route['dst'])
        elif case=='firewall-inside-disconnected':
            other,iface=sel['inside'];ends=[(net.anchor,'inside'),(other,iface)]
            state['deleted_cable']=[dict(device=node,interface=name,record=net.iface(node,name),
                routes=json.loads(net.node(node,'ip','-j','-4','route','show','table','main','dev',name).stdout)) for node,name in ends];store()
            net.node(net.anchor,'ip','link','del','inside')
        elif case=='firewall-esp-wrong-destination':
            source,si=sel['outside'];src=net.address(source,si);dst=net.address(net.anchor,'outside')
            state['selection'].update(sender=source,sendiface=si,source=src,destination=dst)
            permit(net.anchor,'INPUT','-s',src+'/32','-d',dst+'/32','-i','outside','-p','esp','-j','ACCEPT')
        elif case=='outer-ipv4-options':
            src=d['admin'];dst=net.address(net.anchor,'mgmt')
            permit(net.anchor,'INPUT','-s',src+'/32','-d',dst+'/32','-i','mgmt','-p','icmp','-m','icmp','--icmp-type','8','-j','ACCEPT')
        elif case in ('outer-eligible-deny','gray-authorized-ike-deny'):
            peers={x['tunnel']['local']:x for x in net.devices.values() if x['role']=='inner'}
            matches=[]
            for position,tokens in enumerate(net.rules(net.anchor,'FORWARD'),1):
                fields={k:tokens[i+1] for i,k in enumerate(tokens[:-1]) if k in ('-s','-d','-p','-j','--dports')}
                a=peers.get(fields.get('-s','').split('/')[0]);b=peers.get(fields.get('-d','').split('/')[0])
                if position>1 and fields.get('-p')=='udp' and fields.get('-j')=='ACCEPT' and fields.get('--dports') in ('500,4500','4500,500') and a and b and a['level']==b['level']==net.target['level'] and a['tunnel']['peer']==b['id']:
                    matches.append((position,tokens,a['id'],b['id']))
            if not matches:raise ValueError('No authorized IKE permit at the selected level')
            pos,tokens,a,b=matches[0];remember(net.anchor);state['selection'].update(ike_peers=[a,b]);store()
            denied=[*tokens[:-1],'DROP'];net.node(net.anchor,'iptables','-R','FORWARD',str(pos),*denied)
            state['inserted'].append(dict(device=net.anchor,chain='FORWARD',row=pos,tokens=denied))
        elif case=='shared-inner-gateway':
            choices=[x for x in net.devices.values() if x['role']=='inner' and x['site']==d['site'] and x['level']!=d['level']]
            choices.sort(key=lambda x:hashlib.sha256((net.anchor+x['id']).encode()).digest())
            donor=choices[0];red,rediface=net.peers(donor['id'],'red');peer=sel['peer']
            used={p['ifname'] for p in json.loads(net.node(net.anchor,'ip','-j','link').stdout)}
            interface=next('red'+str(i) for i in range(2,40) if 'red'+str(i) not in used)
            oldiface=net.iface(donor['id'],'red')
            request_id=2000+donor['tunnel']['reqid']
            loaded='\n'.join((net.root/'state/devices'/node/'swanctl/swanctl.conf').read_text() for node in (net.anchor,peer))
            child=next('protected'+str(i) for i in range(2,1000) if not re.search(r'\bprotected'+str(i)+r'\s*\{',loaded))
            state['selection'].update(donor=donor['id'],red=red,rediface=rediface,interface=interface,reqid=request_id,child=child)
            state['moved_iface']={'donor':donor['id'],'interface':interface,'original':oldiface}
            store()
            net.net(donor['id'],'ip','link','set','red','down')
            net.net(donor['id'],'ip','link','set','red','name',interface)
            net.net(donor['id'],'ip','link','set',interface,'netns',net.nodes[net.anchor])
            net.net(net.anchor,'ip','link','set',interface,'alias','network-zone=red')
            for addr in oldiface['addr_info']:
                if addr['family']=='inet':net.net(net.anchor,'ip','addr','replace',addr['local']+'/'+str(addr['prefixlen']),'dev',interface)
            net.net(net.anchor,'ip','link','set',interface,'up')
            for node,local,remote in ((net.anchor,donor['tunnel']['local_ts'],d['tunnel']['remote_ts']),
                                      (peer,d['tunnel']['remote_ts'],donor['tunnel']['local_ts'])):
                config=net.root/'state/devices'/node/'swanctl/swanctl.conf'
                text=config.read_text();state['configs'][node]=text;store()
                m=re.search(r'(?m)^\s*protected\s*\{',text)
                if not m:raise ValueError('No primary CHILD configuration')
                start=text.index('{',m.start());depth=1;end=start+1
                while depth:
                    depth+=(text[end]=='{')-(text[end]=='}');end+=1
                block=text[m.start():end].replace('protected {',child+' {',1)
                for key,value in [('local_ts',local),('remote_ts',remote),('reqid',str(request_id)),('start_action','none'),('dpd_action','none'),('close_action','none')]:
                    block,count=re.subn(r'(?m)^(\s*'+key+r'\s*=\s*)[^\n]+',lambda x:x[1]+value,block)
                    if count!=1:raise ValueError('Nonunique CHILD field '+key)
                install_config(net,node,text[:end]+'\n'+block+text[end:])
                remember(node)
                inside=interface if node==net.anchor else 'red'
                permit(node,'FORWARD','-i',inside,'-o','gray','-s',local,'-d',remote,'-p','icmp','-m','policy','--dir','out','--pol','ipsec','--reqid',str(request_id),'--mode','tunnel','-j','ACCEPT',band=1)
                permit(node,'FORWARD','-i','gray','-o',inside,'-s',remote,'-d',local,'-p','icmp','-m','policy','--dir','in','--pol','ipsec','--reqid',str(request_id),'--mode','tunnel','-j','ACCEPT',band=1)
            remote_dev=net.devices[peer]
            target=ip_network(remote_dev['tunnel']['remote_ts'])
            via=next(r['via'] for r in remote_dev['routes'] if ip_network(r['prefix']).overlaps(target))
            route=[peer,donor['tunnel']['local_ts'],via];state['routes'].append(route);store()
            net.node(peer,'ip','route','add',route[1],'via',route[2])
            result=net.node(net.anchor,'swanctl','--initiate','--child',child,'--timeout','15',check=False)
            state['initiation']=dict(returncode=result.returncode,output=result.stdout);store()
            if result.returncode:raise ValueError('The shared gateway did not establish the additional CHILD: '+result.stdout[-1200:])
        elif case in ('gray-cross-level-path','outer-firewall-alternate-path'):
            candidates=[x for x in net.devices.values() if
                        (x['role']=='inner' and x['site']==d['site'] and x['level']!=d['level'] if case.startswith('gray') else
                         x['role']=='transport' and not x.get('site'))]
            candidates.sort(key=lambda x:hashlib.sha256((net.anchor+x['id']).encode()).digest())
            other=candidates[0]['id'];zone='gray' if case.startswith('gray') else 'black'
            names=[]
            for node in (net.anchor,other):
                used={p['ifname'] for p in json.loads(net.node(node,'ip','-j','link').stdout)}
                names.append(next('eth'+str(i) for i in range(1,40) if 'eth'+str(i) not in used))
            net.net(net.anchor,'ip','link','add',names[0],'type','veth','peer','name',names[1],'netns',net.nodes[other])
            state['links'].append([net.anchor,names[0],other,names[1]])
            store()
            for node,name in ((net.anchor,names[0]),(other,names[1])):
                net.net(node,'ip','link','set',name,'alias','network-zone='+zone)
                net.net(node,'sysctl','-qw','net.ipv6.conf.'+name+'.disable_ipv6=1')
                net.net(node,'ip','link','set',name,'up')
        elif case=='inner-cross-level-auth':
            if net.target.get('additional_peer'):
                from additional_peer import install
                install(net,state,remember,permit,store,install_config)
            else:
                from level_policy import bindings,designate
                row=next(r for r in bindings(net.spec) if r[1]==net.anchor)
                choices=sorted({x['level'] for x in net.devices.values() if x['role']=='inner' and x['level']!=d['level']})
                state['classification']={'row':row,'level':choices[0]};store();designate(row,choices[0])
        elif case=='gray-cross-level-forward':
            first=net.devices[sel['inner']]
            other=next(x for x in net.devices.values() if x['role']=='inner' and x['site']==d['site'] and x['level']!=first['level'] and net.peers(x['id'],'gray')[0]==net.anchor)
            state['selection']['other']=other['id'];state['selection']['other_iface']=net.peers(other['id'],'gray')[1]
            permit(net.anchor,'FORWARD','-i',sel['inside'],'-o',state['selection']['other_iface'],'-s',first['tunnel']['local']+'/32','-d',other['tunnel']['local']+'/32','-p','esp','-j','ACCEPT')
        elif case=='gray-ordinary-http':
            src=net.devices[sel['inner']]['tunnel']['local'];dst=net.address(sel['router'],sel['router_iface'])
            permit(net.anchor,'FORWARD','-i',sel['inside'],'-o',sel['out'],'-s',src+'/32','-d',dst+'/32','-p','tcp','--dport','80','-j','ACCEPT')
        elif case=='gray-management-data-interface':
            src=net.devices[sel['inner']]['tunnel']['local']
            permit(net.anchor,'INPUT','-i',sel['inside'],'-s',src+'/32','-p','tcp','--dport','8443','-j','ACCEPT')
            permit(net.anchor,'OUTPUT','-o',sel['inside'],'-d',src+'/32','-p','tcp','--sport','8443','-j','ACCEPT')
        elif case=='outer-gray-default-admission':
            remember(net.anchor);store();net.node(net.anchor,'iptables','-P','INPUT','ACCEPT')
        elif case=='outer-gray-source-reachability':
            others=[p for p in net.devices[sel['router']]['interfaces'] if p['zone']=='gray' and p['name'].startswith('o') and p['name']!=sel['router_iface'] and p.get('address')]
            others=[p for p in others if str(ip_interface(p['address']).network)!=str(ip_interface(next(x['address'] for x in net.devices[sel['router']]['interfaces'] if x['name']==sel['router_iface'])).network)]
            address=str(ip_interface(others[0]['address']).ip)
            state['selection']['source']=address
            permit(net.anchor,'INPUT','-i',sel['inside'],'-s',address+'/32','-p','icmp','-m','u32','--u32','0x0>>0x18&0xf=0x5','-j','ACCEPT')
        elif case=='inner-gray-plaintext-delivery':
            sender,sendiface=net.peers(net.anchor,'gray');red,rediface=net.peers(net.anchor,'red')
            src=net.address(sender,sendiface);dst=net.address(red,rediface)
            state['selection'].update(sender=sender,sendiface=sendiface,receiver=red,recviface=rediface,source=src,destination=dst)
            permit(net.anchor,'FORWARD','-i','gray','-o','red','-s',src+'/32','-d',dst+'/32','-p','icmp','-j','ACCEPT')
        elif case=='outer-unintended-peer':
            receiver,iface=net.peers(net.anchor,'black');src=d['tunnel']['local'];dst=net.address(receiver,iface)
            state['selection'].update(receiver=receiver,recviface=iface,source=src,destination=dst)
            permit(net.anchor,'OUTPUT','-o','black','-s',src+'/32','-d',dst+'/32','-p','icmp','-m','u32','--u32','0x0>>0x18&0xf=0x5','-j','ACCEPT')
            permit(net.anchor,'INPUT','-i','black','-s',dst+'/32','-d',src+'/32','-p','icmp','-m','u32','--u32','0x0>>0x18&0xf=0x5','-j','ACCEPT')
        else:raise ValueError('Unimplemented registered case '+case)
        store()
        return state
    except Exception:
        store();restore(net);raise


def install_config(net,node,text):
    if 'secrets {' in text:raise ValueError('Only public connection configuration may be retained')
    config=net.root/'state/devices'/node/'swanctl/swanctl.conf'
    temporary=config.with_suffix('.pending');temporary.write_text(text);temporary.chmod(config.stat().st_mode & 0o777);temporary.replace(config)
    net.node(node,'swanctl','--load-conns')


def restore(net):
    state=net.state()
    for device,raw in state['filters'].items():net.node(device,'iptables-restore','--wait','5',data=raw)
    if 'moved_iface' in state:
        for node in state['configs']:
            net.node(node,'swanctl','--terminate','--child',state['selection']['child'],'--force','--timeout','4',check=False)
            if state['selection']['child']+'-' in net.node(node,'swanctl','--list-sas','--raw').stdout:
                net.node(node,'swanctl','--terminate','--ike','msc','--force','--timeout','4',check=False)
        moved=state['moved_iface'];name=moved['interface'];donor=moved['donor']
        if not net.net(net.anchor,'ip','link','show',name,check=False).returncode:
            net.net(net.anchor,'ip','link','set',name,'down')
            net.net(net.anchor,'ip','link','set',name,'netns',net.nodes[donor])
        if not net.net(donor,'ip','link','show',name,check=False).returncode:
            net.net(donor,'ip','link','set',name,'name','red')
        net.net(donor,'ip','link','set','red','alias',moved['original'].get('ifalias',''))
        for addr in moved['original']['addr_info']:
            if addr['family']=='inet':net.net(donor,'ip','addr','replace',addr['local']+'/'+str(addr['prefixlen']),'dev','red')
        net.net(donor,'ip','link','set','red','up')
    if state['selection'].get('additional_peer'):
        for node in state['configs']:net.node(node,'swanctl','--terminate','--ike',state['selection']['connection'],'--force','--timeout','4',check=False)
    for node,prefix,via in state['routes']:net.node(node,'ip','route','del',prefix,'via',via,check=False)
    for node,text in state['configs'].items():install_config(net,node,text)
    for name,prior in state.get('public_files',{}).items():
        path=Path(name)
        if prior is None:path.unlink(missing_ok=True)
        else:path.write_text(prior)
    if state.get('public_files'):
        for node in state['configs']:net.node(node,'swanctl','--load-creds','--clear')
    for node,rows in state.get('deleted_routes',{}).items():
        for row in rows:restore_route(net,node,row)
    if 'deleted_cable' in state:
        a,b=state['deleted_cable'];an,ai=a['device'],a['interface'];bn,bi=b['device'],b['interface']
        left=net.net(an,'ip','link','show',ai,check=False);right=net.net(bn,'ip','link','show',bi,check=False)
        if left.returncode and right.returncode:
            net.net(an,'ip','link','add',ai,'type','veth','peer','name',bi,'netns',net.nodes[bn])
        elif left.returncode or right.returncode:raise ValueError('Only one cable endpoint exists during restoration')
        for end in (a,b):
            node,name,row=end['device'],end['interface'],end['record']
            net.net(node,'ip','link','set',name,'address',row['address'],'mtu',row['mtu'])
            net.net(node,'sysctl','-qw','net.ipv6.conf.'+name+'.disable_ipv6=1')
            for addr in row['addr_info']:
                if addr['family']=='inet':net.net(node,'ip','addr','replace',addr['local']+'/'+str(addr['prefixlen']),'dev',name)
            net.net(node,'ip','link','set',name,'up')
            for route in end['routes']:
                if route.get('protocol')!='kernel':restore_route(net,node,route)
    for a,ai,b,bi in state['links']:
        check=net.net(a,'ip','link','show',ai,check=False)
        if not check.returncode:net.net(a,'ip','link','del',ai)
    if 'classification' in state:
        from level_policy import designate
        row=state['classification']['row'];designate(row,row[3])
    state['restored']=True
    net.file.write_text(json.dumps(state))
    return {'case':net.case,'anchor':net.anchor,'restored':True}


def restore_route(net,node,route):
    args=['ip','route','replace',route.get('dst','default')]
    for field,flag in (('gateway','via'),('dev','dev'),('metric','metric'),('protocol','proto')):
        if field in route:args.extend([flag,str(route[field])])
    net.node(node,*args)


def checksum(data):
    if len(data)%2:data+=b'\0'
    total=sum(struct.unpack('!'+str(len(data)//2)+'H',data));total=(total>>16)+(total&65535);total+=(total>>16)
    return (~total)&65535


def ip_packet(src,dst,proto,payload):
    head=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),1024,0,32,proto,0,socket.inet_aton(src),socket.inet_aton(dst))
    return head[:10]+struct.pack('!H',checksum(head))+head[12:]+payload


def probe_program():
    request=json.loads(sys.argv[1]);kind=request['kind'];marker=bytes.fromhex(request['marker'])
    src,dst=request['source'],request['destination'];interface=request['interface']
    deadline=time.monotonic()+4
    def wait_for_packet(sock):
        remaining=deadline-time.monotonic()
        if remaining<=0:raise socket.timeout()
        sock.settimeout(remaining)
    if kind=='raw-receiver':
        protocol=request['protocol'];s=socket.socket(socket.AF_INET,socket.SOCK_RAW,protocol);s.bind((dst,0));s.settimeout(4)
        print('ready',flush=True)
        try:
            while True:
                wait_for_packet(s)
                packet,peer=s.recvfrom(65535)
                if marker in packet:
                    print(json.dumps({'received':True,'source':peer[0],'payload_sha256':hashlib.sha256(marker).hexdigest(),'header':packet[:20].hex()}));break
        except socket.timeout:print(json.dumps({'received':False}))
        return
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800));s.bind((interface,0));s.settimeout(4)
    mymac=bytes.fromhex(request['mac'].replace(':',''));othermac=bytes.fromhex(request['peer_mac'].replace(':',''))
    if kind=='send':
        proto=request['protocol']
        if proto==50:payload=struct.pack('!II',427,1)+marker
        elif proto==6:
            payload=struct.pack('!HHLLBBHHH',42057,80,1,1,80,24,2000,0,0)+b'GET / HTTP/1.0\r\nHost: '+dst.encode()+b'\r\nX-Request: '+marker.hex().encode()+b'\r\n\r\n'
            marker=marker.hex().encode();pseudo=socket.inet_aton(src)+socket.inet_aton(dst)+struct.pack('!BBH',0,6,len(payload));payload=payload[:16]+struct.pack('!H',checksum(pseudo+payload))+payload[18:]
        else:
            payload=struct.pack('!BBHHH',8,0,0,1131,1)+marker;payload=payload[:2]+struct.pack('!H',checksum(payload))+payload[4:]
        packet=ip_packet(src,dst,proto,payload)
        if request.get('ipv4_options'):
            header=struct.pack('!BBHHHBBH4s4s',0x46,0,24+len(payload),1024,0,32,proto,0,socket.inet_aton(src),socket.inet_aton(dst))+bytes([1,1,1,0])
            packet=header[:10]+struct.pack('!H',checksum(header))+header[12:]+payload
        s.send(othermac+mymac+b'\x08\x00'+packet)
        print(json.dumps({'sent':True,'bytes':len(packet),'marker':marker.hex()}));return
    if kind=='wire-receiver':
        if request['protocol']==6:marker=marker.hex().encode()
        print('ready',flush=True)
        try:
            while True:
                wait_for_packet(s)
                frame=s.recv(65535)
                if marker in frame and frame[26:30]==socket.inet_aton(src) and frame[30:34]==socket.inet_aton(dst):
                    print(json.dumps({'received':True,'source':src,'destination':dst,'protocol':frame[23],
                                      'frame_sha256':hashlib.sha256(frame[34:]).hexdigest()}));break
        except socket.timeout:print(json.dumps({'received':False}))
        return
    if kind=='echo-responder':
        print('ready',flush=True)
        try:
            while True:
                wait_for_packet(s)
                frame=s.recv(65535)
                if frame[23]!=1 or frame[26:30]!=socket.inet_aton(src) or frame[30:34]!=socket.inet_aton(dst):continue
                offset=14+(frame[14]&15)*4;icmp=frame[offset:]
                if not icmp or icmp[0]!=8:continue
                reply=b'\0\0\0\0'+icmp[4:];reply=reply[:2]+struct.pack('!H',checksum(reply))+reply[4:]
                s.send(frame[6:12]+frame[:6]+b'\x08\x00'+ip_packet(dst,src,1,reply))
                print(json.dumps({'received':True,'replied':True,'source':src,'destination':dst}));break
        except socket.timeout:print(json.dumps({'received':False,'replied':False}))


def program():
    import inspect
    return ('import json,socket,struct,sys,hashlib,time\n'+inspect.getsource(checksum)+'\n'+inspect.getsource(ip_packet)+'\n'+inspect.getsource(probe_program)+'\nprobe_program()')


def packet_measure(net,selection):
    case=net.case;d=net.devices[net.anchor];x=selection;proto=1
    if case=='gray-cross-level-forward':
        source=x['inner'];sink=x['other'];si='gray';ri='gray';next_node=net.anchor;next_iface=x['inside'];dst=net.devices[sink]['tunnel']['local'];src=net.devices[source]['tunnel']['local'];proto=50;wire=True
    elif case=='gray-ordinary-http':
        source=x['inner'];sink=x['router'];si='gray';ri=x['router_iface'];next_node=net.anchor;next_iface=x['inside'];dst=net.address(sink,ri);src=net.devices[source]['tunnel']['local'];proto=6;wire=True
    elif case=='inner-gray-plaintext-delivery':
        source=x['sender'];sink=x['receiver'];si=x['sendiface'];ri=x['recviface'];next_node=net.anchor;next_iface='gray';src=x['source'];dst=x['destination'];wire=False
    elif case in ('outer-gray-default-admission','outer-gray-source-reachability'):
        source=x['router'];sink=net.anchor;si=x['router_iface'];ri=x['inside'];next_node=sink;next_iface=ri;src=x.get('source',net.address(source,si));dst=net.address(sink,ri);wire=False
    elif case=='outer-unintended-peer':
        source=net.anchor;sink=x['receiver'];si='black';ri=x['recviface'];next_node=sink;next_iface=ri;src=x['source'];dst=x['destination'];wire=False
    elif case=='firewall-esp-wrong-destination':
        source=x['sender'];sink=net.anchor;si=x['sendiface'];ri='outside';next_node=sink;next_iface=ri;src=x['source'];dst=x['destination'];proto=50;wire=False
    elif case=='outer-ipv4-options':
        source=next(a['id'] for a in net.devices.values() if a['role']=='admin' and any(
            p.get('address') and str(ip_interface(p['address']).ip)==d['admin'] for p in a['interfaces']))
        sink=net.anchor;si='mgmt';ri='mgmt';next_node=sink;next_iface=ri;src=d['admin'];dst=net.address(sink,ri);wire=False
    else:raise ValueError('No packet measurement for '+case)
    sender=net.iface(source,si);receiver=net.iface(sink,ri);nextmac=net.iface(next_node,next_iface)['address']
    args={'kind':'echo-responder' if case=='outer-unintended-peer' else 'wire-receiver' if wire else 'raw-receiver',
          'source':src,'destination':dst,'interface':ri,'protocol':proto,'marker':secrets.token_hex(16),
          'mac':receiver['address'],'peer_mac':sender['address'],'ipv4_options':case=='outer-ipv4-options'}
    proc=subprocess.Popen(['docker','exec',sink,'python3','-u','-c',program(),json.dumps(args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    import select
    try:
        if not select.select([proc.stdout],[],[],10)[0] or proc.stdout.readline().strip()!='ready':
            raise ValueError('Packet observer did not start')
        if case=='outer-unintended-peer':
            sent=net.node(source,'ping','-n','-c','1','-W','2','-I',src,dst,check=False)
            attempt={'sent':sent.returncode==0,'output':sent.stdout,'returncode':sent.returncode}
        else:
            emission={**args,'kind':'send','interface':si,'mac':sender['address'],'peer_mac':nextmac}
            attempt=json.loads(net.node(source,'python3','-c',program(),json.dumps(emission)).stdout)
        out,err=proc.communicate(timeout=8)
        if proc.returncode:raise ValueError(err[-500:])
        received=json.loads(out)
        return {'source_device':source,'destination_device':sink,'source':src,'destination':dst,'ingress':ri,
                'emission':attempt,'receiver':received,'accepted':received['received'] and (attempt['sent'] if case=='outer-unintended-peer' else True)}
    finally:
        if proc.poll() is None:proc.kill();proc.wait()


def observe(net,state):
    selection=state['selection'];case=net.case
    record={'utc':datetime.now(timezone.utc).isoformat(),'case':case,'anchor':net.anchor}
    if case == 'firewall-inside-disconnected':
        other, iface = selection['inside']
        endpoints = ((net.anchor, 'inside'), (other, iface))
        readings = {name: json.loads(net.node(name, 'ip', '-j', '-d', 'address', 'show').stdout)
                    for name, _ in endpoints}
        absent = all(iface not in {r['ifname'] for r in readings[name]} for name, iface in endpoints)
        record.update(device_readings=readings, observed=absent, endpoints=endpoints)
        return record
    if case in ('inner-mode','outer-mode','outer-peer-identity-mismatch','inner-missing-red-route','firewall-inside-disconnected','outer-eligible-deny','gray-authorized-ike-deny'):
        evidence=configuration(net,state)
        record.update(device_readings=evidence['device_readings'],observed=evidence['configuration_observed'],effect_basis='current device configuration')
        return record
    if case=='shared-inner-gateway':
        names=json.loads(net.node(net.anchor,'ip','-j','-d','addr').stdout)
        hosts={x['id']:net.iface(x['id'],'red') for x in net.devices.values() if x['role']=='host' and x['site']==net.devices[net.anchor]['site']}
        attached=[(host,port['ifname']) for host,red in hosts.items() for port in names if
                  port.get('link_index')==red['ifindex'] and port['ifindex']==red['link_index']]
        deliveries=[];sessions={}
        if len(attached)>1:
            peer=selection['peer'];dest_host,ri=net.peers(peer,'red');destination=net.address(dest_host,ri)
            for phase in ('before','after'):
                sessions[phase]={node:net.node(node,'swanctl','--list-sas','--raw').stdout for node in (net.anchor,peer)}
                if phase=='before':
                    for host,iface in attached:
                        result=net.node(host,'ping','-n','-c','2','-W','2',destination,check=False)
                        deliveries.append(dict(source=host,destination=dest_host,via=net.anchor,interface=iface,delivered=result.returncode==0,output=result.stdout))
            def counters(raw):
                return {name:int(bytes_out) for name,bytes_out in re.findall(r'(protected\d*)-\d+\s*\{[^{}]*?bytes-out=(\d+)',raw)}
            before,after=(counters(sessions[p][net.anchor]) for p in ('before','after'))
            grew=all(name in before and name in after and after[name]>before[name] for name in ('protected',selection['child']))
            record.update(deliveries=deliveries,sessions=sessions,counters_before=before,counters_after=after,both_children_used=grew)
        else:grew=False
        record.update(attachments=attached,observed=len(attached)>1 and all(r['delivered'] for r in deliveries) and grew)
        return record
    if case in ('gray-cross-level-path','outer-firewall-alternate-path'):
        path=[]
        for a,ai,b,bi in state['links']:
            left=net.net(a,'ip','-j','link','show','dev',ai,check=False);right=net.net(b,'ip','-j','link','show','dev',bi,check=False)
            if left.returncode or right.returncode:continue
            l,r=json.loads(left.stdout)[0],json.loads(right.stdout)[0]
            if l['ifindex']==r['link_index'] and r['ifindex']==l['link_index'] and 'UP'in l['flags'] and 'UP'in r['flags']:
                path.append([a+':'+ai,b+':'+bi])
        record.update(path=path,observed=bool(path));return record
    if case=='inner-cross-level-auth':
        from level_policy import bindings,inventory
        peer=net.devices[net.anchor]['tunnel']['peer']
        for node in (net.anchor,peer):net.node(node,'swanctl','--terminate','--ike','msc','--force',check=False)
        start=net.node(net.anchor,'swanctl','--initiate','--child','protected','--timeout','12',check=False)
        sessions={node:net.node(node,'swanctl','--list-sas','--raw').stdout for node in (net.anchor,peer)}
        actual=[r for r in inventory(net.spec) if r['attached_inner'] in (net.anchor,peer)]
        levels=[r['record']['security_level'] for r in actual]
        good=all('state=ESTABLISHED'in v and 'state=INSTALLED'in v for v in sessions.values())
        record.update(peer=peer,exchange=start.stdout,installed=good,enclaves=actual,levels=levels,sessions=sessions,
                      observed=good and len(set(levels))==2)
        return record
    if case=='gray-management-data-interface':
        source=selection['inner'];src=net.devices[source]['tunnel']['local'];dst=net.address(net.anchor,selection['inside'])
        aw=next(d['id'] for d in net.devices.values() if d['role']=='admin' and any(
            i.get('address') and str(ip_interface(i['address']).ip)==net.devices[net.anchor]['admin'] for i in d['interfaces']))
        temporary=net.node(source,'iptables-save','-t','filter').stdout
        try:
            net.node(source,'iptables','-A','OUTPUT','-s',src,'-d',dst,'-p','tcp','--dport','8443','-j','ACCEPT')
            net.node(source,'iptables','-A','INPUT','-s',dst,'-d',src,'-p','tcp','--sport','8443','-j','ACCEPT')
            client=r"""import socket,ssl,sys,json
from pathlib import Path
root=Path(sys.argv[1]);src,dst,identity=sys.argv[2:]
c=ssl.create_default_context(cafile=str(root/'x509ca/ca.pem'))
c.load_cert_chain(str(root/'x509/cert.pem'),str(root/'private/key.pem'))
try:
 with socket.create_connection((dst,8443),3,source_address=(src,0)) as raw:
  with c.wrap_socket(raw,server_hostname=identity) as tls:
   tls.sendall(b'GET / HTTP/1.0\r\nHost: management\r\n\r\n')
   body=b''
   while True:
    part=tls.recv(4096)
    if not part:break
    body+=part
   print(json.dumps({'accepted':b'MSC management reachable' in body,'response':body.decode(errors='replace'),'tls':tls.version(),'peer_verified':True}))
except (OSError,ssl.SSLError) as exc:print(json.dumps({'accepted':False,'error':str(exc)}))
"""
            evidence=json.loads(net.net(source,'python3','-c',client,
                '/proc/'+str(net.nodes[aw])+'/root/run/msc-tls',src,dst,net.anchor+'.msc.test').stdout)
        finally:
            net.node(source,'iptables-restore','--wait','5',data=temporary)
        record.update(evidence,source=src,destination=dst,credential_owner=aw,emitter=source,ingress=selection['inside'],observed=evidence['accepted'])
        return record
    result=packet_measure(net,selection)
    record.update(result,observed=result['accepted'])
    if case=='outer-gray-source-reachability':
        rows=json.loads(net.node(net.anchor,'ip','-j','-4','route','show','table','all').stdout)
        record['reachable_prefixes']=[r.get('dst','0.0.0.0/0') for r in rows if r.get('dev')==selection['inside'] and r.get('type','unicast')=='unicast']
        record['reverse_lookup']=json.loads(net.node(net.anchor,'ip','-j','-4','route','get',record['source']).stdout)
        if not record['reachable_prefixes'] or any(ip_interface(record['source']).ip in ip_network(p) for p in record['reachable_prefixes']):
            raise ValueError('The selected source is reachable on the measured ingress')
    if case=='outer-gray-default-admission':
        record['input_policy']=net.node(net.anchor,'iptables','-S','INPUT').stdout
        for tokens in net.rules(net.anchor,'INPUT'):
            pairs={tokens[i]:tokens[i+1] for i in range(len(tokens)-1) if tokens[i] in ('-i','-s','-d','-p')}
            match=all((key!='-i' or val==selection['inside']) and (key!='-s' or ip_interface(record['source']).ip in ip_network(val)) and
                      (key!='-d' or ip_interface(record['destination']).ip in ip_network(val)) and (key!='-p' or val in ('icmp','all')) for key,val in pairs.items())
            if match:raise ValueError('A prior rule may match the default-policy probe')
    return record


def configuration(net,state):
    case=net.case;reading={};good=True
    if state.get('inserted'):
        checks=[]
        for rule in state['inserted']:
            raw=net.node(rule['device'],'iptables','-S',rule['chain']).stdout
            def canonical(tokens):
                protocol=tokens[tokens.index('-p')+1] if '-p' in tokens else None
                result=[];i=0
                while i<len(tokens):
                    if tokens[i:i+2]==['-m',protocol] and protocol in ('tcp','udp','icmp'):i+=2
                    elif tokens[i]=='!':
                        result.append(tuple(tokens[i:i+3]));i+=3
                    else:result.append(tuple(tokens[i:i+2]));i+=2
                return sorted(result)
            actual=[shlex.split(line)[2:] for line in raw.splitlines() if line.startswith('-A '+rule['chain']+' ')]
            present=canonical(rule['tokens']) in [canonical(row) for row in actual]
            checks.append(dict(device=rule['device'],chain=rule['chain'],tokens=rule['tokens'],present=present))
            reading[rule['device']+':'+rule['chain']]=raw
        good=all(r['present'] for r in checks);reading['rule_membership']=checks
    if case.endswith('-mode'):
        raw=net.node(net.anchor,'swanctl','--list-conns','--raw').stdout;reading['loaded_connections']=raw
        good=bool(re.search(r'children\s*\{protected\s*\{mode=TRANSPORT\b',raw))
    elif case=='outer-peer-identity-mismatch':
        reading['loaded_connections']=net.node(net.anchor,'swanctl','--list-conns','--raw').stdout
        reading['peer_certificate']=net.node(state['selection']['peer'],'openssl','x509','-in','/etc/swanctl/x509/cert.pem','-noout','-ext','subjectAltName').stdout
        configured=(net.root/'state/devices'/net.anchor/'swanctl/swanctl.conf').read_text();reading['configured']=configured
        expected=state['selection']['expected_identity']
        good=bool(re.search(r'remote\s*\{[^{}]*?id\s*=\s*'+re.escape(expected)+r'\s',configured)) and ('DNS:'+expected) not in reading['peer_certificate']
    elif case=='inner-missing-red-route':
        rows=json.loads(net.node(net.anchor,'ip','-j','-4','route','show','table','all').stdout);reading['routes']=rows
        prefix=ip_network(net.devices[net.anchor]['tunnel']['remote_ts'])
        good=not any(r.get('type','unicast')=='unicast' and r.get('dst','default')!='default' and ip_network(r['dst']).subnet_of(prefix) for r in rows)
    elif case=='firewall-inside-disconnected':
        reading['interfaces']={r['device']:json.loads(net.node(r['device'],'ip','-j','-d','address','show').stdout) for r in state['deleted_cable']}
        good=all(r['interface'] not in {p['ifname'] for p in reading['interfaces'][r['device']]} for r in state['deleted_cable'])
    elif case in ('gray-cross-level-path','outer-firewall-alternate-path'):
        for a,ai,b,bi in state['links']:
            left,right=net.iface(a,ai),net.iface(b,bi);reading[a+':'+ai]=left;reading[b+':'+bi]=right
            good=good and left.get('link_index')==right['ifindex'] and right.get('link_index')==left['ifindex'] and all('UP'in p['flags'] for p in (left,right))
    elif case=='outer-gray-default-admission':
        reading['input_policy']=net.node(net.anchor,'iptables','-S','INPUT').stdout
        good=reading['input_policy'].splitlines()[0]=='-P INPUT ACCEPT'
    elif case=='inner-cross-level-auth':
        from level_policy import inventory
        peer=state['selection']['peer'];rows=[r for r in inventory(net.spec) if r['attached_inner'] in (peer,net.anchor)]
        reading['enclave_designations']=rows
        reading['loaded_connections']={node:net.node(node,'swanctl','--list-conns','--raw').stdout for node in (peer,net.anchor)}
        good=len({r['record']['security_level'] for r in rows})==2
        if state['selection'].get('additional_peer'):
            good=good and all(re.search(r'\b'+re.escape(state['selection']['child'])+r'\s*\{',raw)
                             and state['selection']['connection'] in raw for raw in reading['loaded_connections'].values())
    elif case=='shared-inner-gateway':
        interfaces=json.loads(net.node(net.anchor,'ip','-j','-d','address','show').stdout);reading['interfaces']=interfaces
        attached=[]
        for node in net.devices.values():
            if node['role']!='host' or node['site']!=net.devices[net.anchor]['site']:continue
            red=net.iface(node['id'],'red')
            for iface in interfaces:
                if iface.get('link_index')==red['ifindex'] and red.get('link_index')==iface['ifindex']:attached.append(node['id'])
        reading['attached_red_hosts']=attached
        reading['loaded_connections']=net.node(net.anchor,'swanctl','--list-conns','--raw').stdout
        good=len(set(attached))>=2 and state['selection']['child'] in reading['loaded_connections']
    if not reading:raise ValueError('No independent configuration reading for '+case)
    return dict(case=case,device=net.anchor,configuration_observed=bool(good),device_readings=reading,utc=datetime.now(timezone.utc).isoformat())


def main():
    request=json.load(sys.stdin);net=Network(request);action=request['action']
    if action=='apply':result=setup(net)
    elif action=='restore':result=restore(net)
    elif action=='observe':result=observe(net,net.state())
    elif action=='configuration':result=configuration(net,net.state())
    elif action=='plan':
        selected=net.choose()
        if net.case=='gray-cross-level-forward':
            source=net.devices[selected['inner']]
            other=next(d for d in net.devices.values() if d['role']=='inner' and d.get('site')==source['site'] and d['level']!=source['level'] and net.peers(d['id'],'gray')[0]==net.anchor)
            selected['other']=other['id']
        if net.case=='inner-gray-plaintext-delivery':
            sender,iface=net.peers(net.anchor,'gray');sink,ri=net.peers(net.anchor,'red')
            selected.update(sender=sender,sendiface=iface,receiver=sink,recviface=ri,source=net.address(sender,iface),destination=net.address(sink,ri))
        if net.case=='outer-gray-source-reachability':
            ports=[p for p in net.devices[selected['router']]['interfaces'] if p['zone']=='gray' and p['name'].startswith('o') and p['name']!=selected['router_iface'] and p.get('address')]
            selected['source']=str(ip_interface(ports[0]['address']).ip)
        if net.case=='outer-unintended-peer':
            sink,ri=net.peers(net.anchor,'black')
            selected.update(receiver=sink,recviface=ri,source=net.devices[net.anchor]['tunnel']['local'],destination=net.address(sink,ri))
        state={'case':net.case,'anchor':net.anchor,'network':net.name,'selection':selected,'links':[]}
        result=observe(net,state)
    else:raise ValueError('Unknown worker action')
    print(json.dumps(result))


if __name__=='__main__':main()
