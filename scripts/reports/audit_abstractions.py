"""Check report structure, editor links, embedded source ranges and JavaScript syntax."""
from pathlib import Path
from collections import Counter
import json, re, subprocess, sys, html
from html.parser import HTMLParser
p=Path(__file__).parent
root=Path.cwd()
s=Path(sys.argv[1] if len(sys.argv)>1 else "lavish/tdn_abstractions.html").read_text()
def data(key): return json.loads(re.search(r'id="'+key+r'">(.*?)</script>',s,re.S)[1])
src=data('arch-sources');atlas=data('at-data');rels=data('at-connections-data');models=atlas['models'];rules=atlas['rules']
class Auditor(HTMLParser):
 def __init__(self):
  super().__init__();self.ids=[];self.hrefs=[];self.tables=[];self.js=None;self.js_text=[]
 def handle_starttag(self,tag,attrs):
  a=dict(attrs)
  if a.get('id'):self.ids.append(a['id'])
  if tag=='a' and a.get('href'):self.hrefs.append(a)
  if tag=='tr' and a.get('data-cat'):self.tables.append(a['data-cat'])
  if tag=='script':self.js=a.get('type','js')
 def handle_endtag(self,tag):
  if tag=='script':self.js=None
 def handle_data(self,d):
  if self.js=='js': self.js_text.append(d)
v=Auditor();v.feed(s)
assert len(set(v.ids))==len(v.ids),[(k,n) for k,n in Counter(v.ids).items() if n>1]
for script in v.js_text:
 r=subprocess.run(['node','--check'],input=script,capture_output=True,text=True);assert r.returncode==0,r.stderr
for a in v.hrefs:
 href=a['href']
 if href.startswith('vscode://file'):
  target,ln,col=href.removeprefix('vscode://file').rsplit(':',2);target=Path(target)
  assert target.is_file() and target.is_relative_to(root) and int(ln)<=len(target.read_text().splitlines()) and col=='1',href
  if 'data-src' in a:
   z=src[a['data-src']];assert (target.relative_to(root).as_posix(),int(ln))==(z['file'],z['start']),(a,z)
 elif href.startswith('#'):
  key=href[1:];assert key in v.ids or (key.startswith('sm-') and key[3:] in models),key
 else:raise ValueError(href)
for k,e in src.items():
 lines=(root/e['file']).read_text().splitlines()
 assert lines[e['start']-1:e['end']]==e['lines'],k
for k,label in re.findall(r'<a [^>]*data-src="([^"]+)"[^>]*>([\w.]+\.lean:\d+)</a>',s):
 e=src[k]; assert label==f'{Path(e["file"]).name}:{e["start"]}',(k,label)
for m in models.values():
 assert m['decl'] in src
 assert all(k in src for k in m['refs'])
 def registered(m):
  return (registered(models[m['base']]) if 'base' in m else [])+[r if isinstance(r,str) else r['id'] for r in m['rules']]
 assert all(x in registered(m) for x in m['walk'])
for r in rules.values():assert r['src'] in src,r['src']
for c in rels:assert all('TDN.'+k in src for k in c['refs'])
assert len(models)==29 and len(v.tables)==20
assert s.index('id="at-explorer"') < s.index('id="sec-abstractions"')
assert 'class="contents-abstractions"' in s
assert {c:v.tables.count(c) for c in set(v.tables)}=={'engine':5,'cert':3,'adapter':3,'specialized':2,'invariant':3,'core':4}
for retired in ('DataPlaneForwarding.lts','MultiProtocolForwarding.lts','IpTransition.execute','IpTransition.lts','EncapStackPreservation.lean','EnclaveIsolationInvariants.lean','IpsecEgress.segment','The active TDN library has 28','Explore from state','saved-header','TunnelForwardingStep','OperationProjection','OperationAdmission','LinkStepAdmitted','HeaderStepAdmitted','TrackingAdmitted'):
 assert retired not in s,retired
print(len(src),'indexed Lean ranges;',sum(a['href'].startswith('vscode:') for a in v.hrefs),'static editor links;',len(models),'explorer views;',len(v.tables),'catalog entries;',len(v.js_text),'parsed scripts')
