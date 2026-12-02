"""Create an additional certificate-authenticated peer while preserving enclave designations."""
from ipaddress import ip_interface,ip_network
from pathlib import Path
import json
import re


def outer_for(spec,inner):
    return next(d for d in spec['devices'] if d['role']=='outer' and d['site']==inner['site'] and
                any(ip_interface(inner['tunnel']['local']).ip in ip_network(f['local']) for f in d['tunnel']['flows']))


def install(net,state,remember,permit,store,install_config):
    source=net.devices[net.anchor];peer=net.devices[net.target['additional_peer']]
    if source['role']!=peer['role'] or source['role']!='inner' or source['level']==peer['level'] or source['site']==peer['site']:
        raise ValueError('Expected two opposite-site Inner gateways at different levels')
    a,b=outer_for(net.spec,source),outer_for(net.spec,peer)
    if a['tunnel']['peer']!=b['id']:raise ValueError('The extra peer must use an existing Outer pair')
    reqid=3000+source['tunnel']['reqid']
    loaded='\n'.join((net.root/'state/devices'/node/'swanctl/swanctl.conf').read_text() for node in (source['id'],peer['id']))
    connection=next('msc'+str(i) for i in range(2,1000) if not re.search(r'\bmsc'+str(i)+r'\s*\{',loaded))
    child=next('protected'+str(i) for i in range(2,1000) if not re.search(r'\bprotected'+str(i)+r'\s*\{',loaded))
    state['selection'].update(peer=peer['id'],additional_peer=True,connection=connection,child=child,reqid=reqid)
    state['public_files']={};store()
    for local,remote in ((source,peer),(peer,source)):
        name=local['id'];t=local['tunnel'];r=remote['tunnel'];remember(name)
        for directory,filename,other in (('x509ca','ca-peer.pem','ca.pem'),('x509crl','crl-peer.pem','ca.crl.pem')):
            incoming=net.root/'state/devices'/remote['id']/'swanctl'/directory/other
            content=incoming.read_text()
            if 'PRIVATE KEY' in content:raise ValueError('The peer import accepts public CA and revocation records only')
            destination=net.root/'state/devices'/name/'swanctl'/directory/filename
            state['public_files'][str(destination)]=destination.read_text() if destination.exists() else None;store()
            destination.write_text(content);destination.chmod(0o600)
        net.node(name,'swanctl','--load-creds')
        original=(net.root/'state/devices'/name/'swanctl/swanctl.conf').read_text()
        state['configs'][name]=original;store()
        extra=f'''
 {connection} {{
  version = 2
  local_addrs = {t['local']}
  remote_addrs = {r['local']}
  proposals = aes256gcm16-prfsha384-ecp384
  reauth_time = 3h
  rekey_time = 0s
  dpd_delay = 10s
  mobike = no
  local {{ auth = ecdsa-384-sha384
   certs = cert.pem
   id = {name}.msc.test
  }}
  remote {{ auth = ecdsa-384-sha384
   id = {remote['id']}.msc.test
   cacerts = ca-peer.pem
   revocation = strict
  }}
  children {{
   {child} {{
    local_ts = {t['local_ts']}
    remote_ts = {r['local_ts']}
    mode = tunnel
    reqid = {reqid}
    esp_proposals = aes256gcm16-ecp384
    rekey_time = 50m
    life_time = 1h
    start_action = none
    dpd_action = none
    close_action = none
   }}
  }}
 }}
'''
        end=original.rfind('}');install_config(net,name,original[:end]+extra+original[end:])
        via=next(x['via'] for x in local['routes'] if ip_network(x['prefix']).overlaps(ip_network(t['remote_ts'])))
        for prefix in (r['local_ts'],r['local']+'/32'):
            state['routes'].append([name,prefix,via]);store();net.node(name,'ip','route','add',prefix,'via',via)
        for proto,ports in (('esp',[]),('udp',['-m','multiport','--dports','500,4500'])):
            permit(name,'INPUT','-s',r['local']+'/32','-d',t['local']+'/32','-i','gray','-p',proto,*ports,'-j','ACCEPT',band=1)
            permit(name,'OUTPUT','-s',t['local']+'/32','-d',r['local']+'/32','-o','gray','-p',proto,*ports,'-j','ACCEPT',band=1)
        for chain_source,chain_dest,inside,outside,direction in ((t['local_ts'],r['local_ts'],'red','gray','out'),(r['local_ts'],t['local_ts'],'gray','red','in')):
            permit(name,'FORWARD','-s',chain_source,'-d',chain_dest,'-i',inside,'-o',outside,'-p','icmp','-m','policy',
                   '--dir',direction,'--pol','ipsec','--reqid',str(reqid),'--mode','tunnel','-j','ACCEPT',band=1)
        gf,inside=net.peers(name,'gray');router,ri=net.peers(gf,'g'+inside[1:])
        outward=json.loads(net.node(gf,'ip','-j','route','get',r['local']).stdout)[0]['dev']
        inbound=net.peers(router,json.loads(net.node(router,'ip','-j','route','get',t['local']).stdout)[0]['dev'])[1]
        outer=outer_for(net.spec,local)
        router_out=json.loads(net.node(router,'ip','-j','route','get',r['local']).stdout)[0]['dev']
        sw,_=net.peers(router,router_out)
        outer_out=next(ep['interface'] for link in net.spec['links'] for ep in link.values()
                       if ep['device']==outer['id'] and any(x['device']==sw for x in link.values()))
        outer_in=json.loads(net.node(outer['id'],'ip','-j','route','get',t['local']).stdout)[0]['dev']
        for proto,ports in (('esp',[]),('udp',['-m','multiport','--dports','500,4500'])):
            for device,i,o,src,dst,policy in (
                (gf,inside,outward,t['local'],r['local'],[]),(gf,inbound,inside,r['local'],t['local'],[]),
                (outer['id'],outer_out,'black',t['local'],r['local'],['-m','policy','--dir','out','--pol','ipsec','--reqid',str(outer['tunnel']['reqid']),'--mode','tunnel']),
                (outer['id'],'black',outer_in,r['local'],t['local'],['-m','policy','--dir','in','--pol','ipsec','--reqid',str(outer['tunnel']['reqid']),'--mode','tunnel'])):
                header=['-m','u32','--u32','0x0>>0x18&0xf=0x5'] if device==outer['id'] else []
                permit(device,'FORWARD','-s',src+'/32','-d',dst+'/32','-i',i,'-o',o,'-p',proto,*ports,*policy,*header,'-j','ACCEPT',band=1)
    result=net.node(source['id'],'swanctl','--initiate','--child',child,'--timeout','15',check=False)
    state['initiation']=dict(returncode=result.returncode,output=result.stdout);store()
    if result.returncode:raise ValueError('The extra unlike-level peer did not authenticate: '+result.stdout[-1500:])
    states={d['id']:net.node(d['id'],'swanctl','--list-sas','--raw').stdout for d in (source,peer)}
    if not all(re.search(r'\b'+re.escape(child)+r'-\d+\s*\{[^{}]*state=INSTALLED',raw) for raw in states.values()):raise ValueError('Missing installed peer CHILD at one endpoint')
    state['authenticated_readback']=states;store()
