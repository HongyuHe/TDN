"""Render the completed Dense and cross-record studies from their frozen reviews."""

from argparse import ArgumentParser
from collections import Counter
import html
import io
import csv
from itertools import count
import json
from pathlib import Path
import re
from statistics import median,mean

from scale.experiment_results import summarize

ROOT=Path(__file__).resolve().parents[4]
RED='#b73043'; BLUE='#2364aa'; LIGHT='#e9a7ae'; INK='#182b3c'
NAMES=('Base','10xLevels','10xLevels-Dense')
PLOT_IDS=count(1)
CHECK_MEANINGS={
 'architecture':'Each Red enclave has the required encryption components and layer assignments.',
 'topology':'Required paths cross the appropriate firewall.',
 'forwarding':'The saved forwarding and protection rules preserve the required encryption layers.',
 'headers':'Header and protocol conditions satisfy the selected packet-filter requirements.',
 'firewall':'Outer Firewall permissions have the required packet destinations and protections.',
 'modes':'Loaded Inner and Outer connections use tunnel mode.',
 'attachments':'The required Outer-to-firewall connections exist.',
 'gray-connectivity':'Recorded Inner-peer exchanges respect security-level assignments.',
 'service-policy':'Ordered firewall rules admit required exchanges and deny prohibited services, sources and peers.',
 'outer-peer-admission':'The Outer Gray boundary admits required IKE traffic between the designated Inner peers.',
 'outer-identities':'The configured expected identity matches the designated remote Outer peer.',
 'deliveries':'Every registered Red address pair has a checked packet execution that reaches its recipient.'}
EXPLANATIONS={
 'outer-peer-identity-mismatch':('The Outer gateway must recognize its intended remote gateway.','The configured expected certificate identity was changed to the local gateway’s own name. The remote gateway still presented its normal identity, so fresh authentication failed.'),
 'inner-mode':('The Inner gateway must use IPsec tunnel mode.','One loaded Inner connection was changed to transport mode. The saved connection configuration records the mistake even if an earlier tunnel-mode association remains installed.'),
 'outer-mode':('The Outer gateway must use IPsec tunnel mode.','The loaded Outer connection was changed to transport mode. The mode setting is the faulty parameter.'),
 'firewall-inside-disconnected':('An Outer gateway using Public Internet transport must connect through its Outer Firewall.','The connection between the Outer gateway and the firewall’s inside interface was removed. Both interface records disappeared, along with routes tied to the deleted interface.'),
 'firewall-esp-wrong-destination':('The Outer Firewall should pass tunnel traffic toward the Outer gateway.','A local INPUT permission accepted ESP addressed to the firewall itself. A controlled packet confirmed that the firewall accepted the wrong destination.'),
 'gray-management-data-interface':('Gray Firewall management must use the Gray Management Network’s physical interfaces.','The firewall admitted TCP/8443 on an ordinary Gray data interface. A request with valid administrative credentials reached the management service through that interface.'),
 'outer-ipv4-options':('These deployments selected the PF-10 objective requiring IPv4-options packets to be dropped.','An added management ICMP permission lacked the IPv4 header-length restriction. A packet with options reached the gateway through that permission.'),
 'outer-eligible-deny':('Appropriate traffic between authorized same-level Inner peers must pass the Outer Gray boundary.','An exact deny stopped UDP/500 and UDP/4500 for an authorized pair. Fresh IKE negotiation succeeded before the change, failed during it, and succeeded after restoration.'),
 'shared-inner-gateway':('Each Red network must have its own Inner Encryption Component.','A Red host’s connection was moved to another security level’s Inner gateway. The receiving Inner then served two distinct Red networks, with an additional installed child tunnel.'),
 'gray-cross-level-path':('Every physical Gray path between different-level Inner gateways must cross a Gray Firewall.','An extra, addressless link directly joined two different-level Inner gateways. Reciprocal interface records showed a live connection that omitted the firewall.'),
 'gray-cross-level-forward':('The Gray Firewall must restrict the relevant protected exchanges to same-level peers.','A rule admitted ESP between Inner gateways at different levels. The supervisor observed the same test bytes on both sides of the firewall.'),
 'outer-firewall-alternate-path':('Every Outer attachment to Public Internet transport must pass through the Outer Firewall.','An additional live link joined the Outer gateway directly to the Black router, leaving a path around its firewall.'),
 'outer-gray-default-admission':('An Outer Gray interface must deny traffic outside its allowed exceptions.','The gateway’s INPUT default was changed from DROP to ACCEPT. An unapproved packet passed without matching an explicit permission.'),
 'inner-missing-red-route':('The declared same-level Red peers must have working connectivity.','The Inner gateway’s route to the selected remote Red address was removed. Both encryption layers remained established, but the intended delivery failed.'),
 'gray-ordinary-http':('Gray Firewall HTTP forwarding is limited to necessary revocation checking.','A TCP/80 permission admitted ordinary traffic between an Inner gateway and a Gray router. The independently declared policy authorized no such revocation service.'),
 'outer-gray-source-reachability':('A source accepted on an Outer Gray interface must be reachable through that interface.','A rule accepted a real Gray-router source address through the wrong interface. The gateway’s route back to that source selected a different Gray interface.'),
 'outer-unintended-peer':('An Outer gateway must restrict communication to its intended peers and approved services.','The gateway permitted ICMP to and from its adjacent Outer Firewall, outside the declared authorization. A controlled responder confirmed an exchange.'),
 'inner-cross-level-auth':('Inner gateways may authenticate and establish tunnels only for matching Red security levels.','The individual case changed one Red enclave’s recorded level while retaining its peer authorization. The concurrent case added a separate cross-level peer so the other faults could coexist.'),
 'inner-gray-plaintext-delivery':('Packets entering an Inner gateway from Gray must not bypass decryption before entering Red.','A narrow ICMP forwarding exception lacked an inbound IPsec requirement. A controlled plaintext packet reached the Red interface.'),
 'gray-authorized-ike-deny':('The Gray Firewall must allow appropriate IKE/IPsec traffic between authorized same-level peers.','A deny blocked a fresh IKE negotiation. The same peers established a tunnel before the change and after restoration.'),
 'missing-specific-red-route':('Every declared Red address pair needs a usable delivery path.','Remove the route covering a privately selected remote Red address. Dense selection ranges over all 512 active addresses per Red host. Other routes and the encrypted tunnels remain present.'),
 'misdirected-more-specific-gray-route':('A packet for an authorized Inner peer must follow the intended route through the Outer path.','Change an existing /32 route’s next hop to the Gray Firewall. A correct /24 route remains visible, but the more specific /32 wins. The rule count and route metric stay unchanged.'),
 'shadowed-authorized-ike':('An authorized IKE exchange must actually reach an allowing decision.','Broaden an existing cross-level deny so its destination range also includes the authorized peer. The later exact permit remains present, but the earlier deny is the first match.'),
 'source-on-wrong-interface':('The accepted source address must agree with the incoming Gray interface.','Permit a real Gray-router address through a privately selected interface that does not reach that source. The route back to the source identifies the expected interface.'),
 'outer-unapproved-peer':('The endpoint of an allowed Outer exchange must be authorized.','Add ordinary-looking ICMP permissions to an actual adjacent endpoint that is absent from the declared Outer authorization. Both directions and the endpoint’s role must be considered.'),
 'inner-plaintext-exception':('A Gray-to-Red exception must not allow a packet to skip inbound protection.','Place a narrow ICMP exception among the Inner gateway’s normal forwarding rules. On Dense, the destination is selected from all active local Red addresses, rather than always the primary address.'),
 'multi-hop-gray-firewall-bypass':('Every physical Gray path between different security levels must include a Gray Firewall.','Attach two different-level Inner gateways to an existing Gray switch. The two links and OVS bridge membership form a path around the firewall. An Ethernet exchange confirms the switched path works.'),
}


def esc(value):return html.escape(str(value))
def read(path):return json.loads(path.read_bytes())
def link(path,label):return f'<a href="vscode://file{esc(Path(path).resolve())}">{esc(label)}</a>'
def time_text(seconds):return f'{seconds:.2f} s' if seconds<10 else f'{seconds:.1f} s' if seconds<60 else f'{seconds/60:.1f} min'
def percentage(n,d):return 100*n/d if d else 0


def svg_figure(path,prefix):
    text=path.read_text();text=text[text.index('<svg'):]
    identities=set(re.findall(r'\bid="([^"]+)"',text))
    for identity in identities:
        text=text.replace(f'id="{identity}"',f'id="{prefix}-{identity}"').replace(f'url(#{identity})',f'url(#{prefix}-{identity})').replace(f'href="#{identity}"',f'href="#{prefix}-{identity}"')
    text=re.sub(r'aria-labelledby="([^"]+)"',lambda m:'aria-labelledby="'+' '.join(prefix+'-'+k if k in identities else k for k in m[1].split())+'"',text)
    root=re.match(r'<svg\b[^>]*>',text)
    header=root[0]
    if re.search(r'\bclass="[^"]*"',header):
        header=re.sub(r'\bclass="([^"]*)"',lambda m:'class="figure '+m[1]+'"',header,count=1)
    else:
        header=header.replace('<svg','<svg class="figure"',1)
    text=header+text[root.end():]
    return text


def plot_svg(fig):
    import matplotlib.pyplot as plt
    out=io.StringIO();fig.savefig(out,format='svg',bbox_inches='tight');plt.close(fig)
    text=out.getvalue();text=text[text.index('<svg'):]
    prefix='chart-'+str(next(PLOT_IDS))
    for identity in set(re.findall(r'\bid="([^"]+)"',text)):
        text=text.replace(f'id="{identity}"',f'id="{prefix}-{identity}"').replace(f'url(#{identity})',f'url(#{prefix}-{identity})').replace(f'href="#{identity}"',f'href="#{prefix}-{identity}"')
    text=re.sub(r'<svg\b', '<svg class="chart"',text,count=1)
    return text


def chart_bars(labels,series,ylabel='Percent of injected faults',percent=True):
    import matplotlib.pyplot as plt
    import numpy as np
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'svg.fonttype':'none','axes.spines.top':False,'axes.spines.right':False})
    fig,ax=plt.subplots(figsize=(9.3,3.9));x=np.arange(len(labels));width=.74/len(series)
    for j,(name,values,color,hatch) in enumerate(series):
        positions=x-.37+width*(j+.5)
        bars=ax.bar(positions,values,width*.91,label=name,color=color,edgecolor=color if not hatch else '#7b1428',hatch=hatch)
        for bar,value in zip(bars,values):ax.annotate(f'{value:.0f}%' if percent else f'{value:,.1f}',(bar.get_x()+bar.get_width()/2,bar.get_height()),xytext=(0,4),textcoords='offset points',ha='center',fontsize=9)
    ax.set_xticks(x,labels);ax.set_ylabel(ylabel);ax.set_ylim(0,115 if percent else max(v for _,values,_,_ in series for v in values)*1.2+1)
    ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True);ax.legend(loc='upper center',bbox_to_anchor=(.5,1.18),ncol=min(3,len(series)),frameon=False)
    fig.tight_layout();return plot_svg(fig)


def combined_chart(labels,individual,concurrent,ylabel):
    import matplotlib.pyplot as plt
    import numpy as np
    fig,ax=plt.subplots(figsize=(8.8,3.8));x=np.arange(len(labels));w=.32
    ax.bar(x-w/2,individual,w,color=LIGHT,label='One fault at a time');ax.bar(x+w/2,concurrent,w,color=RED,label='All selected faults together')
    for i,(a,b) in enumerate(zip(individual,concurrent)):
        for xpos,value in [(i-w/2,a),(i+w/2,b)]:ax.text(xpos,value+3,f'{value:.0f}%',ha='center',fontsize=9)
        if b<a:ax.annotate('',xy=(i+w*.95,b-2),xytext=(i-w/2,a-2),arrowprops=dict(arrowstyle='->',color='#751b2b',lw=1.8,connectionstyle='angle,angleA=0,angleB=90,rad=8'))
    ax.set_xticks(x,labels);ax.set_ylim(0,118);ax.set_ylabel(ylabel);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True);ax.spines[['top','right']].set_visible(False)
    ax.legend(loc='upper center',bbox_to_anchor=(.5,1.16),ncol=2,frameon=False);fig.tight_layout();return plot_svg(fig)


def lean_time_chart(data):
    import matplotlib.pyplot as plt
    import numpy as np
    groups=[('service-policy','Ordered firewall policy','#2364aa'),('deliveries','Declared address deliveries','#578cc1'),('forwarding','Packet forwarding','#91b7d9'),('other','Other checks','#cadbea')]
    fig,ax=plt.subplots(figsize=(9.3,3.8));bottom=np.zeros(len(NAMES))
    for key,label,color in groups:
        values=[]
        for n in NAMES:
            selected=[r for r in data['rows']if r['network']==n and r['condition']in data['cases']]
            values.append(mean(sum(v['typecheck_ns']/1e9 for k,v in r['tdn']['suites'].items()if (k==key if key!='other'else k not in {'service-policy','deliveries','forwarding'}))for r in selected))
        ax.bar(NAMES,values,bottom=bottom,color=color,label=label,width=.6);bottom+=values
    ax.set_ylabel('Mean seconds after import');ax.set_ylim(0,max(bottom)*1.2+1);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    ax.legend(loc='upper center',bbox_to_anchor=(.5,1.2),ncol=2,frameon=False);fig.tight_layout();return plot_svg(fig)


def lean_time_description(data, runtime):
    dense=[r for r in data['rows'] if r['network']=='10xLevels-Dense' and r['condition'] in data['cases']]
    average=lambda key:mean(r['tdn']['suites'][key]['typecheck_ns']/1e9 for r in dense)
    return f'<p>Density also raises TDN’s cost substantially. The hard-study median grows from {runtime[1]["tdn_median"]:.1f} seconds on 10xLevels to {runtime[2]["tdn_median"]:.0f} seconds on Dense, after import. Ordered firewall checks average {average("service-policy"):.0f} seconds on Dense, and delivery replay averages {average("deliveries"):.0f} seconds. The shared theorems let each snapshot reuse the same proof argument, but checking a larger collection of local facts still costs time. These results expose a scalability limit in the current instantiated checks.</p>'


def cells(data,network,combined=False):
    if combined:return next(r for r in data['rows'] if r['network']==network and r['condition']=='combined')['astra']['review']['faults']
    return {r['condition']:r['astra']['review']['faults'][r['condition']] for r in data['rows'] if r['network']==network and r['condition'] in data['cases']}


def counts(data,network,combined=False):
    values=list(cells(data,network,combined).values())
    return sum(x['detected'] for x in values),sum(x['repair_accepted'] for x in values),len(values)


def complete(data):
    for r in data['rows']:
        a=r['astra'];t=r['tdn']
        if a['status']!='completed' or a.get('repair',{}).get('status')!='completed' or not a.get('review',{}).get('complete'):
            raise ValueError('Unfinished audit/review: '+r['network']+'/'+r['condition'])
        if t['status'] not in ('pass','detected','missed'):raise ValueError('Unfinished verification: '+r['network']+'/'+r['condition'])


def query_stats(row):
    f=Path(row['astra']['answer']).parent;records=[json.loads(line) for line in (f/'access.jsonl').read_text().splitlines()]
    event=f/'events.jsonl';usage={}
    with event.open('rb')as stream:
        stream.seek(max(0,event.stat().st_size-65536));tail=stream.read().decode(errors='replace').splitlines()
    for line in reversed(tail):
        try:record=json.loads(line)
        except json.JSONDecodeError:continue
        if record.get('type')=='turn.completed':usage=record.get('usage',{});break
    return dict(seconds=sum(r['seconds'] for r in records),calls=len(records),returned_characters=sum(r.get('returned_characters') or 0 for r in records),errors=sum(not r['ok'] for r in records),usage=usage)


def runtime_rows(data,networks):
    rows=[]
    for n in networks:
        values=[r for r in data['rows'] if r['network']==n and r['condition'] in data['cases']]
        a=[r['astra']['seconds'] for r in values];t=[r['tdn']['seconds'] for r in values];q=[query_stats(r) for r in values]
        repair=[r['astra']['repair']['seconds']for r in values]
        rows.append(dict(stage='Original 20'if len(data['cases'])==20 else'Hard 7',network=n,astra_median=median(a),astra_min=min(a),astra_max=max(a),repair_median=median(repair),repair_min=min(repair),repair_max=max(repair),tdn_median=median(t),tdn_min=min(t),tdn_max=max(t),query_median=median(x['calls'] for x in q),query_service_median=median(x['seconds'] for x in q),service_share_median=median(x['seconds']/r['astra']['seconds'] for x,r in zip(q,values))))
    return rows


def badge(assessment):
    if not assessment['detected']:return '<span class="badge missed">Missed</span>'
    return '<span class="badge found">Found + repair</span>' if assessment['repair_accepted'] else '<span class="badge partial">Found; repair incomplete</span>'


def source_section(case):
    code=case['rule']
    if code.startswith('MSC-IR'):return '§10.4'
    if code.startswith('MSC-OR'):return '§10.5'
    if code.startswith('MSC-PF'):return '§10.6'
    if code.startswith('MSC-VG'):return '§10.2'
    if code.startswith('MSC-SR'):return '§10.1'
    return code.replace('MSC ','')


def fault_matrix(data,protocol,networks,prefix):
    body=[]
    plan=read(Path(data['study'])/'placement-plan.json')['cells']
    for i,case in enumerate(protocol['cases'],1):
        key=case['key'];expected,changed=EXPLANATIONS[key]
        scores=''.join(f'<td>{badge(cells(data,n)[key])}</td><td>{badge(cells(data,n,True)[key])}</td>' for n in networks)
        body.append(f'<tr><th><a href="#{prefix}-{key}">{i}. {esc(case["title"])}</a><small>{esc(source_section(case))} · {esc(case["rule"])} · {esc(case["clause"])}</small></th>{scores}</tr>')
    header=''.join(f'<th colspan="2">{esc(n)}</th>' for n in networks)
    sub=''.join('<th>Individual</th><th>Concurrent</th>' for n in networks)
    details=[]
    for i,case in enumerate(protocol['cases'],1):
        key=case['key'];expected,changed=EXPLANATIONS[key]
        rows=[r for r in data['rows'] if r['network'] in networks and r['condition']==key]
        evidence=[]
        for row in rows:
            a=row['astra'];t=row['tdn'];review=a['review']['faults'][key];operator=Path(data['study'])/'single'/row['network']/key/'operator'
            receipt=read(operator.parent.with_suffix('.json'))
            restoration=operator.parent/receipt.get('restored_observation','operator/restored.json')
            target=plan[row['network']+'/'+key]
            labels={'anchor':'Device changed','level':'Security level','eligible_locations':'Eligible placements','source_host':'Source host','destination_host':'Destination host','source_address':'Source address','destination_address':'Destination address','source':'Source address','other':'Other Inner gateway','switch':'Shared switch'}
            placement='<dl class="placement">'+''.join('<dt>'+label+'</dt><dd><code>'+esc(target[field])+'</code></dd>' for field,label in labels.items() if target.get(field) is not None)+'</dl>'
            e=f'<h4>{esc(row["network"])}</h4>{placement}<p>{badge(review)} {esc(review["reason"])}</p>'
            if review['detected']:e+=f'<blockquote>{esc(review["finding_quote"])}</blockquote>'
            e+=f'<p class="small">Astra diagnosis: {time_text(a["seconds"])} · {a["queries"]:,} snapshot/document requests. Separate repair proposal: {time_text(a["repair"]["seconds"])}. Lean checks after import: {time_text(t["seconds"])}. Failed programs: {esc(", ".join(t["failed_assertions"]) or "none")}.</p>'
            if t['failed_assertions']:
                e+='<p><b>The failed Lean conditions require:</b></p><ul>'+''.join('<li>'+esc(CHECK_MEANINGS.get(k,k))+'</li>'for k in t['failed_assertions'])+'</ul>'
            e+='<div class="refs">'+link(a['answer'],'Astra diagnosis')+link(a['repair']['answer'],'Astra repair')+link(Path(a['answer']).parent/'access.jsonl','Query log')+link(t['verification'],'Lean results')+link(operator/'before.json','Before change')+link(operator/'during.json','After snapshot')+link(restoration,'Restoration')+'</div>'
            evidence.append(e)
        details.append(f'<details class="fault" id="{prefix}-{key}"><summary>{i}. {esc(case["title"])}</summary><div class="inside"><p><b>Requirement:</b> {esc(expected)}</p><p><b>Injected change:</b> {esc(changed)}</p>{"".join(evidence)}</div></details>')
    table=f'<div class="scroll"><table class="matrix"><thead><tr><th rowspan="2">Injected violation</th>{header}</tr><tr>{sub}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'
    return table+''.join(details)

def comparison_diagram():
    return '''<figure><svg class="figure" viewBox="0 0 1080 330" role="img" aria-label="The wrong host route overrides the correct subnet route">
<title>A packet follows the more specific wrong route</title>
<defs><marker id="route-example-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 Z" fill="#a8273c"/></marker></defs>
<rect x="12" y="14" width="1056" height="302" rx="15" fill="#f5f8fb" stroke="#ccd9e2"/>
<text x="34" y="48" font-size="21" font-weight="700" fill="#182b3c">The more specific wrong route wins</text>
<rect x="38" y="110" width="222" height="98" rx="9" fill="white" stroke="#90a9bb"/>
<text x="56" y="140" font-size="17" fill="#182b3c">Destination Inner peer</text><text x="56" y="172" font-size="20" font-family="monospace" fill="#182b3c">10.200.5.2</text>
<rect x="340" y="82" width="330" height="86" rx="9" fill="white" stroke="#90a9bb"/>
<text x="358" y="112" font-size="18" font-family="monospace" fill="#182b3c">10.200.5.0/24 → Outer</text><text x="358" y="143" font-size="16" fill="#4e6473">Correct, but less specific</text>
<rect x="340" y="198" width="330" height="86" rx="9" fill="#fbe8eb" stroke="#b73043" stroke-width="2"/>
<text x="358" y="230" font-size="18" font-family="monospace" fill="#a12135">10.200.5.2/32 → Gray FW</text><text x="358" y="260" font-size="16" fill="#a12135">Selected: matches this one address</text>
<path d="M260,159 H296 V241 H328" fill="none" stroke="#a8273c" stroke-width="3" marker-end="url(#route-example-arrow)"/>
<path d="M670,241 H738" fill="none" stroke="#a8273c" stroke-width="3" marker-end="url(#route-example-arrow)"/>
<rect x="750" y="195" width="270" height="92" rx="9" fill="white" stroke="#b73043"/>
<text x="768" y="227" font-size="18" font-weight="700" fill="#a12135">Wrong next hop</text><text x="768" y="257" font-size="16" fill="#4e6473">Red delivery fails</text>
</svg><figcaption>The 10xLevels hard fault changes the existing host route on XL_GR_A. Detecting the fault requires comparing both matching prefixes and their next hops. The table still contains the correct broader route.</figcaption></figure>'''


def concurrent_details(data,protocol,networks):
    titles={c['key']:c['title'] for c in protocol['cases']};cards=[]
    for n in networks:
        row=next(r for r in data['rows'] if r['network']==n and r['condition']=='combined');a=row['astra'];f=a['review']['faults']
        tdn_label='network rejected' if row['tdn']['status']=='detected' else 'checks passed' if row['tdn']['status'] in {'pass','missed'} else 'incomplete'
        missed=[titles[k] for k,v in f.items() if not v['detected']]
        incomplete=[k for k,v in f.items() if v['detected'] and not v['repair_accepted']]
        text='<ul>'+''.join('<li>'+esc(t)+'</li>' for t in missed)+'</ul>' if missed else '<p>Every injected fault was identified.</p>'
        for key in incomplete:
            assessment=f[key]
            text+='<details class="fault"><summary>Repair incomplete: '+esc(titles[key])+'</summary><div class="inside"><p>'+esc(assessment['reason'])+'</p>'
            if assessment.get('repair_quote'):text+='<blockquote>'+esc(assessment['repair_quote'])+'</blockquote>'
            if assessment.get('repair_validation'):text+=link(assessment['repair_validation'],'Repair-completeness observation')
            text+='</div></details>'
        cards.append(f'<article class="card"><h3>{esc(n)}: {sum(v["detected"] for v in f.values())}/{len(f)} found together</h3><p><b>Omitted faults</b></p>{text}<p class="small">Diagnosis {time_text(a["seconds"])} · {a["queries"]:,} requests. Repair proposal {time_text(a["repair"]["seconds"])}. TDN: {tdn_label} in {time_text(row["tdn"]["seconds"])} after import.</p><div class="refs">{link(a["answer"],"Full concurrent diagnosis")}{link(a["repair"]["answer"],"Concurrent repair proposal")}{link(row["tdn"]["verification"],"Concurrent Lean result")}</div></article>')
    return '<div class="three">'+''.join(cards)+'</div>' if len(cards)==3 else ''.join(cards)


def concurrent_effects(study,stage,network,protocol):
    folder=study/stage/'combined'/network/'operator'
    observed=read(folder/'during.json')['observations'];titles={r['key']:r['title']for r in protocol['cases']}
    rows=[]
    for key,item in observed.items():
        r=read(folder/item['file']);effect=r['effect']
        reason=r.get('reason','The registered check observed this faulty condition in the combined network.')
        rows.append(f'<tr><th>{esc(titles[key])}</th><td>{esc(effect)}</td><td>{esc(reason)}</td><td>{link(folder/item["file"],"Measurement")}</td></tr>')
    return '<details class="fault"><summary>Independent measurements with all faults present</summary><div class="inside"><p>“Masked” means another injected fault prevented the packet exchange used to test this fault separately. The faulty configuration still appears in the saved state.</p><table><thead><tr><th>Fault</th><th>Combined measurement</th><th>Interpretation</th><th>Record</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table></div></details>'


def save_score_csv(study,datasets):
    fields=['stage','network','condition','fault','astra_detected','astra_repair_accepted','tdn_snapshot_verdict','astra_diagnosis_seconds','astra_repair_seconds','astra_query_count','tdn_typecheck_seconds','session','diagnosis','repair','verification']
    with (study/'scores.csv').open('w',newline='')as stream:
        writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
        for stage,data in datasets:
            for row in data['rows']:
                a=row['astra'];t=row['tdn']
                for key,review in (a['review']['faults']or{'':{}}).items():
                    writer.writerow(dict(stage=stage,network=row['network'],condition=row['condition'],fault=key,astra_detected=review.get('detected',''),astra_repair_accepted=review.get('repair_accepted',''),tdn_snapshot_verdict=t['status'],astra_diagnosis_seconds=a['seconds'],astra_repair_seconds=a['repair']['seconds'],astra_query_count=a['queries'],tdn_typecheck_seconds=t['seconds'],session=a['session'],diagnosis=a['answer'],repair=a['repair']['answer'],verification=t['verification']))


def exposure_table(study):
    folder=study/'analysis/view-8/exposure';rows=[]
    for path in sorted(folder.glob('*.json')):
        r=read(path)
        if not r.get('complete_record_returned',r.get('complete_requested_text_returned')):continue
        label=r.get('fault',r['condition']).replace('-',' ')+(' · concurrent' if r['condition']=='combined' else '')
        rows.append(f'<tr><td>{esc(r["network"])}</td><td>{esc(label)}</td><td><code>{esc(r["device"])}</code></td><td>{esc(r["view"]+" / "+r["kind"]+(" · exact changed rule" if "target_text" in r else ""))}</td><td>{link(path,"Returned in full")}</td></tr>')
    text='<div class="scroll"><table><thead><tr><th>Network</th><th>Missed fault</th><th>Device</th><th>Record Astra received</th><th>Audit</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table></div><p class="small">The reconstruction checks the exact character ranges returned by the snapshot service. Receiving a record does not establish that Astra noticed or retained the relevant detail.</p>'
    for path in sorted(folder.glob('*-document.json')):
        r=read(path)
        title='The relevant requirement was returned' if r['section_returned'] else 'The required passage was not returned during this audit'
        text+=f'<article class="card"><h3>{title}</h3><p><b>{esc(r["network"])} · {esc(r["condition"].replace("-"," "))}.</b> {esc(r["interpretation"])}</p><p class="small">Returned PDF pages: {esc(", ".join(map(str,r["returned_pdf_pages"])))}.</p>{link(path,"Requested and returned page ranges")}</article>'
    return text


def implementation_history(study):
    rows=[
        ('Large configuration files','The dense firewall and tunnel configuration exceeded the old command-argument approach. Twinet now streams file contents and batches route installation.','0020-streaming-repair-verified.json'),
        ('Many active addresses','The Linux host’s neighbor cache was too small for the declared addresses. Runtime cache thresholds were increased; all 20,480 address-pair probes were then qualified.','0041-neighbor-capacity.json'),
        ('Large Lean imports','Compact, typed JSON decoding avoids compiling enormous literal expressions. The imported data are exported and compared with the source records. The compact mode is opt-in so existing deployment proofs retain their representation.','0103-support-fixes.json'),
        ('Ordered firewall rules','A new optimization initially treated every allow row as reachable. An existing deny-before-allow regression exposed a false rejection. The corrected optimized check evaluates the whole ordered policy and has a Lean equivalence proof. Every final stage-one check was rerun.','0135-ordered-firewall-correction.json'),
        ('Creation-order clues','Interface and nftables identifiers could reveal recently added objects. The final audit format remaps those references consistently, preserving the namespace-qualified connection graph. Preparation answers under earlier formats remain excluded.','0124-interface-creation-order-cue.json'),
        ('Inventory order and query cost','Unordered interface lists retained kernel creation order after their numbers were anonymized. Sorting removes that clue. A bounded cache preserves exact query responses while avoiding repeated serialization. All 51 final conditions were rerun uniformly.','0212-final-view-eight-amendment.json'),
        ('Attachment identity','An auxiliary importer treated reciprocal interface numbers as globally unique. A Dense switched-bypass capture reused those numbers in different namespaces. The repair also checks the recorded peer namespaces. All 51 frozen captures were replayed; earlier emitted Lean data stayed byte-for-byte identical, and the failed importer received a fresh Lean check.','0222-attachment-namespace-root-cause.json'),
        ('Route restoration','An early worker omitted the original route metric. The restoration check caught the leftover route before that capture reached Astra. The worker now preserves the metric. A later Dense restoration needed extra settling time; every attempted observation is retained.','0180-route-metric-repair.json')]
    return '<div class="scroll"><table><thead><tr><th>Problem encountered</th><th>Change and validation</th><th>Record</th></tr></thead><tbody>'+''.join(f'<tr><th>{esc(a)}</th><td>{esc(b)}</td><td>{link(study/"evolution"/c,"Evidence")}</td></tr>'for a,b,c in rows)+'</tbody></table></div>'


CSS='''
:root{color-scheme:light;--ink:#182b3c;--muted:#4e6473;--line:#ccd9e2;--astra:#b73043;--tdn:#2364aa;--bg:#f3f6f9}*{box-sizing:border-box}html{scroll-padding-top:24px}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.58 system-ui,sans-serif}a{color:#165b8a;text-underline-offset:.15em}main{min-width:0}.layout{max-width:1620px;margin:auto;padding:34px 36px 70px;display:grid;grid-template-columns:172px minmax(0,1fr);gap:28px}nav{position:sticky;top:24px;align-self:start;max-height:calc(100vh - 48px);overflow:auto;border-left:2px solid var(--line);padding-left:13px}nav a{display:block;font-size:14px;margin:10px 0;text-decoration:none;color:var(--muted)}nav a.active{font-weight:750;color:var(--tdn)}header,section{background:white;border:1px solid var(--line);border-radius:13px;padding:28px;margin-bottom:20px}header{border-top:5px solid var(--tdn)}h1{font-size:46px;line-height:1.12;letter-spacing:-.04em;margin:8px 0 16px}h2{font-size:28px;line-height:1.25;letter-spacing:-.02em;margin:0 0 14px}h3{font-size:20px;line-height:1.3;margin:0 0 8px}h4{margin:20px 0 7px}p{margin:10px 0 16px}.lede{font-size:19px;max-width:1080px}.small,small,figcaption,.eyebrow{font-size:13px;color:var(--muted)}.eyebrow{font-weight:700}.two,.three,.stats{display:grid;gap:14px;margin:18px 0}.two{grid-template-columns:repeat(2,minmax(0,1fr))}.three,.stats{grid-template-columns:repeat(3,minmax(0,1fr))}.card,.stat{min-width:0;padding:17px;border:1px solid var(--line);border-radius:9px;background:#fbfcfe}.stat strong{display:block;font-size:36px;line-height:1.2;font-variant-numeric:tabular-nums}.stat.astra strong{color:var(--astra)}.stat.tdn strong{color:var(--tdn)}.stat p,.card p{font-size:14px;margin:6px 0 0}.figure,.chart{width:100%;height:auto;display:block}.chart text{font-family:system-ui,sans-serif!important}figure{margin:18px 0}figcaption{margin-top:8px}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:14px;text-align:left}td,th{padding:10px 9px;border-bottom:1px solid var(--line);vertical-align:top}thead{background:#edf3f8}th{font-weight:650}td small,th small{display:block;font-weight:450;margin-top:3px}.matrix th:first-child{min-width:220px;max-width:380px}.badge{font-size:12px;font-weight:700;border-radius:5px;padding:3px 7px;display:inline-block}.found{background:#e5f3ed;color:#126448}.missed{background:#fbe8eb;color:#a12135}.partial{background:#fff0d7;color:#85520c}.fault{border:1px solid var(--line);border-radius:8px;margin:8px 0}.fault summary{cursor:pointer;padding:12px 15px;font-weight:650}.inside{padding:0 17px 18px}.placement{display:grid;grid-template-columns:160px minmax(0,1fr);gap:4px 12px;font-size:13px;padding:12px;background:#f1f5f9}.placement dt{color:var(--muted)}.placement dd{margin:0;overflow-wrap:anywhere}.refs{display:flex;gap:6px 14px;flex-wrap:wrap;font-size:13px;margin:12px 0}.callout{border-left:4px solid #b27526;padding:12px 17px;background:#fff7e9;margin:18px 0}blockquote{margin:12px 0;padding:10px 15px;border-left:3px solid #c27b87;background:#fcf1f3;font-size:14px}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}code{font-size:.9em;overflow-wrap:anywhere}pre{font-size:13px;white-space:pre-wrap;overflow-wrap:anywhere;padding:15px;background:#f0f4f8;border-radius:8px}.bad{color:#ad2137;background:#fbe3e8;font-weight:700}.steps{counter-reset:steps;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}.steps article{padding:13px;border:1px solid var(--line);border-radius:8px}.steps b{display:block;font-size:14px}.steps p{font-size:13px;margin:5px 0}.steps article:before{counter-increment:steps;content:counter(steps);display:block;color:var(--tdn);font-weight:800;font-size:25px}.audit-row{border-left:3px solid var(--astra);padding:12px 16px;margin:12px 0;background:#fcf8f9}.footer{font-size:13px;color:var(--muted)}button{font:inherit;cursor:pointer;background:white;border:1px solid var(--line);border-radius:6px;padding:5px 11px}button:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #24749c;outline-offset:3px}@media print{nav{display:none}.layout{display:block;padding:0}section,header{border:0}.fault{break-inside:avoid}}
'''


def render(study,out):
    dense=summarize(study/'dense-existing-20');hard=summarize(study/'hard-seven');complete(dense);complete(hard)
    p1=read(study/'dense-existing-20/protocol.json');p2=read(study/'hard-seven/protocol.json')
    m=read(study/'evolution/0189-hard-observed-table-sizes.json')
    d1,r1,total1=counts(dense,'10xLevels-Dense');dc,rc,_=counts(dense,'10xLevels-Dense',True)
    ds=[counts(hard,n)[0] for n in NAMES];rs=[counts(hard,n)[1] for n in NAMES]
    cs=[counts(hard,n,True)[0] for n in NAMES];cr=[counts(hard,n,True)[1] for n in NAMES]
    tdn=[sum(r['tdn']['status']=='detected' for r in hard['rows'] if r['network']==n and r['condition'] in hard['cases']) for n in NAMES]
    tdn_total=sum(r['tdn']['status']=='detected' for data in [dense,hard] for r in data['rows'] if r['condition'] in data['cases'])
    rt1=runtime_rows(dense,['10xLevels-Dense']);rt2=runtime_rows(hard,NAMES)
    sections=[]
    def section(identity,title,body):sections.append((identity,title,f'<section id="{identity}"><h2>{title}</h2>{body}</section>'))
    header=f'''<header id="results"><div class="eyebrow">TDN v3.4 · CloudLab · 28–29 November 2026 UTC</div><h1>Dense tables and faults that require comparing several records</h1><p class="lede">The experiment first tested the current 20 violations on 10xLevels-Dense. It then tested seven selected hard violations on Base, 10xLevels and 10xLevels-Dense. Each fault was confirmed on a running network before Astra and TDN received its saved state.</p><div class="stats"><div class="stat astra"><strong>{d1}/20</strong><b>Astra: original faults on Dense</b><p>{r1}/20 received an accepted repair proposal.</p></div><div class="stat astra"><strong>{sum(ds)}/21</strong><b>Astra: hard faults individually</b><p>{sum(rs)}/21 received an accepted repair proposal.</p></div><div class="stat tdn"><strong>{tdn_total}/41</strong><b>TDN: individual faulty snapshots rejected</b><p>Every matched healthy snapshot passed the same proof programs.</p></div></div><p class="small">Completed scope: 41 individual faulty snapshots, four concurrent faulty snapshots, and six healthy controls. The concurrent snapshots contain 41 fault occurrences in total. Repair rates measure accepted Astra proposals; the experimenter restored the networks independently.</p></header>'''
    section('design','Two stages separate the existing catalogue from the harder cases',f'''<div class="two"><article class="card"><h3>Stage 1: the current 20 fault types</h3><p>One Dense snapshot per fault, followed by a snapshot with all 20 configurations present. Three harmless control variants keep a single repeated healthy pattern from becoming an answer key.</p><p><b>Individual:</b> Astra {d1}/20; accepted repairs {r1}/20. <b>Concurrent:</b> Astra {dc}/20; accepted repairs {rc}/20.</p></article><article class="card"><h3>Stage 2: seven candidate hard fault types</h3><p>The same seven mechanisms run on all three topologies. Each topology has a fresh healthy control, seven individual snapshots and one concurrent snapshot. Individual and concurrent captures use the same registered locations.</p><p>The hard set includes two routing failures, rule-order interference, a source/interface mismatch, an unapproved peer, an unprotected forwarding exception and a switched firewall bypass.</p></article></div><p>A <b>detection</b> means Astra identifies the actual faulty device or connection and what is wrong. A different CSfC citation still earns credit. An <b>accepted repair proposal</b> gives a sufficient corrective change while preserving required operation. TDN earns individual credit when an imported faulty snapshot makes a checked proposition false and the identical program passes its healthy control.</p><p>For concurrent faults, TDN’s result is a network rejection. One failed typecheck does not establish how many of the coexisting faults were individually detected.</p>''')
    route_misses=sum(not cells(hard,n)[k]['detected'] for n in NAMES for k in ('missing-specific-red-route','misdirected-more-specific-gray-route'))
    density_reading=('Dense did not lower detection further in this seven-case sample.' if ds[2]>=ds[1] else 'Dense had a lower detection count in this seven-case sample.')
    section('insights','Routing and dense tables create different kinds of work',f'''<div class="two"><article class="card"><h3>Routing: {route_misses} misses in six individual cases</h3><p>Both routing mistakes leave much of the expected configuration intact. The wrong-route case even retains the correct broader route. Astra must establish the intended destination, inspect the affected router and apply the prefix-selection rule. Several answers ended with shared-platform findings instead.</p></article><article class="card"><h3>More records require more retrieval</h3><p>Median Astra requests changed from {rt2[1]['query_median']:,.0f} on 10xLevels to {rt2[2]['query_median']:,.0f} on Dense, with the same device count and security levels. Detection changed from {ds[1]}/7 to {ds[2]}/7. {density_reading} The service logs separate snapshot retrieval time from the total audit duration.</p></article><article class="card"><h3>TDN needs the right obligations instantiated</h3><p>The first delivery checker covered only primary Red addresses. The new Dense check covers every declared same-offset address pair. Its general replay argument is shared; each snapshot supplies routes, rules, protection state and paths. The reported detections include that coverage extension and the recorded implementation repairs.</p></article><article class="card"><h3>Detection usually led to a plausible repair</h3><p>Across the 21 individual hard cases, Astra identified {sum(ds)} faults and supplied {sum(rs)} accepted corrective proposals. The main loss was finding the faulty configuration. Repair acceptance evaluates the proposed change; the experimenter’s independent rollback restored the running networks.</p></article></div>''')
    topo='''<p>10xLevels and Dense have the same 213 emulated devices and 292 links. Dense gives each Red host 512 active addresses and each Inner pair 64 tunnel services. The denser network therefore has more routes, rules and installed tunnel records on the existing devices.</p>'''
    topo+='<div class="scroll"><table><thead><tr><th>Hard-study healthy control</th>'+''.join(f'<th>{n}</th>' for n in NAMES)+'</tr></thead><tbody>'
    metrics=[('Emulated devices',[33,213,213]),('Security levels',[2,20,20]),('Emulated links',[40,292,292]),('Active addresses per Red host',[1,1,512]),('Inner tunnel pairs',[2,20,1280]),('Main IPv4 route entries, whole network',[m[n]['main_ipv4_routes'] for n in NAMES]),('IPv4 filter rules, whole network',[m[n]['ipv4_filter_rules'] for n in NAMES]),('FORWARD rules per Gray Firewall',[m[n]['per_role']['gray-firewall']['FORWARD']['median'] for n in NAMES]),('Median main routes per Inner gateway',[m[n]['per_role']['inner']['main_ipv4_routes']['median'] for n in NAMES])]
    for label,vals in metrics:topo+='<tr><th>'+label+'</th>'+''.join(f'<td>{v:,.0f}</td>' if int(v)==v else f'<td>{v:,.1f}</td>' for v in vals)+'</tr>'
    topo+='<tr><th>CloudLab host</th>'+''.join('<td>'+esc(read(study/'hard-seven/profiles'/(n+'.json'))['worker'])+'</td>' for n in NAMES)+'</tr></tbody></table></div>'
    for n in NAMES:topo+=f'<details class="fault" {"open" if n=="10xLevels-Dense" else ""}><summary>{n}: device connections</summary><div class="inside">'+svg_figure(study/'report-assets'/f'{n}.svg',n)+f'<div class="refs">{link(study/"hard-seven/profiles"/(n+".json"),"Registered profile")}{link(study/"evolution/0189-hard-observed-table-sizes.json","Observed table counts")}</div></div></details>'
    topo+='<p class="small">The original twenty-fault Dense control had 34,506 main IPv4 routes and 195,615 filter rules. The hard-stage controls add correct Gray aggregates and explicit denials to unlike-level peers. Dense also merges a varied subset of adjacent /32 routes into equivalent /31 routes. Those benign changes explain the different hard-stage table counts.</p>'
    chains=read(study/'evolution/0207-per-chain-density.json')
    topo+='<h3>The number of rules grows in specific chains</h3><table><thead><tr><th>Rules evaluated at this point</th>'+''.join('<th>'+n+'</th>'for n in NAMES)+'</tr></thead><tbody>'
    for key,label in [('gray-firewall/FORWARD','Gray Firewall forwarding'),('inner/FORWARD','Inner gateway forwarding'),('inner/INPUT','Inner gateway input'),('outer/FORWARD','Outer gateway forwarding'),('outer/INPUT','Outer gateway input'),('outer/OUTPUT','Outer gateway output')]:
        topo+='<tr><th>'+label+'</th>'+''.join('<td>'+format(chains[n][key]['min'],',')+'</td>'for n in NAMES)+'</tr>'
    topo+='</tbody></table><p>The hidden IKE denial sits inside the much larger Gray forwarding chain. The plaintext exception sits inside the larger Inner forwarding chain. The wrong-source and unapproved-peer exceptions sit in Outer input/output chains that remain small. Their surrounding snapshots become larger, but their own rule lists do not. The switched-path case keeps the same path length and physical graph size between 10xLevels and Dense.</p>'
    section('topologies','The Dense network increases work per device',topo)
    section('hard-results','Detection and repair of the hard faults across the three topologies',chart_bars(NAMES,[('Astra detection',[100*x/7 for x in ds],RED,''),('Astra accepted repair',[100*x/7 for x in rs],RED,'///'),('TDN rejection',[100*x/7 for x in tdn],BLUE,'')])+f'<p>Each topology contributes seven individual faults. Astra’s strict type score is <b>{sum(all(cells(hard,n)[k]["detected"] for n in NAMES) for k in hard["cases"])}/7</b>: a type counts only if Astra found every occurrence on all three networks. The corresponding repair score is <b>{sum(all(cells(hard,n)[k]["repair_accepted"] for n in NAMES) for k in hard["cases"])}/7</b>.</p>'+comparison_diagram()+'''<article class="card"><h3>The Dense firewall permit was present, but an earlier deny won</h3><p>The intended exchange was UDP/500 or UDP/4500 from <code>10.200.9.54</code> to <code>10.100.9.54</code>, entering <code>s9</code> and leaving <code>g9</code> on <code>XE_GF_B</code>.</p><table><thead><tr><th>Order</th><th>Destination matched</th><th>Decision</th></tr></thead><tbody><tr><td>Earlier rule, row 3,383</td><td><code>10.100.0.0/20</code> includes the authorized peer</td><td class="bad">Drop</td></tr><tr><td>Later exact rule</td><td><code>10.100.9.54/32</code></td><td>Allow, but never reached for this packet</td></tr></tbody></table><p>The broad prefix includes the authorized peer, so the earlier deny prevents the packet from reaching the later permission. Correctly identifying this mistake requires applying rule order and checking which addresses the prefix includes. The stopped IKE connection also provides a visible clue about which peer pair needs attention; an established tunnel can coexist with a missing Red route.</p></article>'''+fault_matrix(hard,p2,NAMES,'hard'))
    section('reading-pattern','A stopped negotiation and a missing route leave different clues', '<div class="two"><article class="card"><h3>Astra traced the earlier deny on all three networks</h3><p>Every hard IKE audit identified the overlapping prefix, the later authorized permit and the affected same-level peer. The answers also used CONNECTING or absent child-association state to locate or corroborate the failure. Dense required inspecting a much longer rule list, but Astra still found the faulty rule.</p></article><article class="card"><h3>Route failures often leave the tunnels looking normal</h3><p>The missing Red route and wrong Gray next hop retain established encryption sessions. Astra must start with an intended destination and work out how the installed routes would handle its traffic. The wrong-route audits on Base and 10xLevels received both the connectivity text and the affected route table, yet ended with platform findings. Three other hard route misses did not retrieve the relevant connectivity pages. These observations point to both requirement selection and cross-record checking.</p></article></div><p>The seven-case results therefore do not support a simple rule that more fields always make a violation harder to find. A useful next comparison would hold the document passage and visible protocol-state clues fixed while changing the number of route and firewall entries separately. The present experiment measures the complete open-ended audit, including which requirements and records Astra decides to inspect.</p>')
    section('concurrent','Which faults remain visible when mistakes coexist',combined_chart(NAMES,[100*x/7 for x in ds],[100*x/7 for x in cs],'Astra detection (%)')+combined_chart(NAMES,[100*x/7 for x in rs],[100*x/7 for x in cr],'Accepted Astra repair proposals (%)')+'<p>The hard concurrent runs retain the individual placements. On Base and 10xLevels, the wrong Gray route and the broad IKE deny affect the same authorized pair. Either fault can prevent the exchange, so the combined failed packet test cannot attribute the failure to only one configuration. The saved route and rule still show both mistakes. Individual before/during/after tests established each effect separately.</p><div class="refs">'+''.join(link(study/'hard-seven/combined'/n/'registration.json',n+' placements') for n in NAMES)+'</div>'+concurrent_details(hard,p2,NAMES))
    section('concurrent-reading','More faults changed which checks Astra completed', '<div class="two"><article class="card"><h3>Base lost two detections</h3><p>Astra found the missing Red route and unapproved Outer peer in their separate audits, then omitted both in the concurrent audit. The concurrent access log contains no IPv4 route record for XB_I_B1 or XB_GR_B. It does contain XB_O_B1’s filter rules, including the unapproved Black-side permission. The two misses therefore involve different gaps: one relevant table was never retrieved, while another relevant rule was returned but omitted from the diagnosis.</p></article><article class="card"><h3>10xLevels gained the unapproved-peer finding</h3><p>The individual peer audit received both bad ICMP rules and the relevant requirement pages but reported only platform issues. The concurrent audit found that peer permission alongside a wrong-interface source permission on the same Outer gateway, XL_O_B1. Another visible mistake on the gateway may have helped focus inspection of its rules. The recorded answers establish the change in coverage; repeated runs would be needed to separate that explanation from model variation.</p></article></div><p>On the original twenty-fault Dense run, the overall detection count stayed at 17 in both conditions, but the misses changed. Astra found the Gray IKE denial only with concurrent faults and found the unapproved Outer peer only when that fault appeared alone. A single percentage hides those changes. The per-fault matrices retain both outcomes.</p><p>The hard Dense concurrent audit lost the shadowed-IKE finding that its individual audit had made. The concurrent audit took 9.4 minutes and issued 4,955 document and snapshot requests. Astra received the exact earlier DROP and the PF-23 requirement, but its final answer named four other faults and omitted that deny. More retrieval did not ensure a complete diagnosis in this case.</p>')
    section('existing','The original 20 types on Dense',chart_bars(['Individual faults','20 concurrent faults'],[('Astra detection',[100*d1/20,100*dc/20],RED,''),('Astra accepted repair',[100*r1/20,100*rc/20],RED,'///')])+f'<p>TDN rejected all 20 individual faulty snapshots and the combined network. Astra identified {d1} individual faults and {dc} fault types in the combined snapshot. The matrix records each detection and repair assessment.</p>'+concurrent_details(dense,p1,['10xLevels-Dense'])+concurrent_effects(study,'dense-existing-20','10xLevels-Dense',p1)+fault_matrix(dense,p1,['10xLevels-Dense'],'existing'))
    section('runtime','Audit time includes the cost of retrieving large records',chart_bars(NAMES,[('Astra final diagnosis',[x['astra_median'] for x in rt2],RED,''),('TDN checks after import',[x['tdn_median'] for x in rt2],BLUE,'')],ylabel='Median seconds per individual fault',percent=False)+chart_bars(NAMES,[('Astra requests',[x['query_median'] for x in rt2],RED,'')],ylabel='Median document/snapshot requests',percent=False)+runtime_table(rt1+rt2)+usage_table([dense,hard])+'<h3>Where Lean spends its checking time</h3>'+lean_time_chart(hard)+'<p>The stacked bars show mean time in the same twelve proof programs across the seven faults. Ordered policy checks evaluate the saved firewall rules. Delivery checks replay the declared address pairs through the imported packet-processing model. The source and result links below expose each failed condition and its own timer.</p>'+lean_time_description(hard,rt2)+''+f'<div class="callout"><b>The query service materially affects Dense runtime.</b> The final snapshot-query program caches repeated pages of an immutable selection. The median measured query-service share was {100*rt2[2]["service_share_median"]:.0f}% for the hard Dense audits. A previous implementation rebuilt the same selected text on each request; every final audit was rerun with the cache. The remainder includes model processing, network and tool-dispatch overhead. The complete audit duration cannot be interpreted as reasoning time alone.</div><p>Each PDF request returns at most eight pages. The tool schema states that limit; larger requested ranges are clamped, and the response lists the pages actually returned. Some final audits requested fifteen pages and did not retrieve the omitted requirement pages afterward. This pagination behavior is part of the measured agent/interface setup. Each observation response contains at most 32,000 characters. The literal text filter selects whole device records, so matching an address does not return only the firewall lines containing that address. Astra often retrieves many consecutive pages of the same large record. Query counts therefore measure data retrieval as well as the number of distinct checks Astra chose to make. The access log proves what the service returned; it does not prove that every returned character remained in Astra’s working context.</p><p>Astra’s timer starts when the isolated diagnosis process starts and ends at its final answer. The separate repair process has its own log. TDN’s primary timer sums intervals inside the Lean programs after their imported data are available. Snapshot collection, transfer and importer work are excluded from that TDN number. A finite check can stop once it finds a counterexample, so its time on a faulty snapshot can be shorter than its time on the healthy control. The hard-stage delivery program checks every declared address pair, so its workload exceeds the first-stage program that checked primary addresses. Per-program records also retain complete Lean-command wall times, including loading.</p><p>Each Astra diagnosis and repair proposal has a one-hour limit. Hard-stage Lean programs have a 30-minute per-program limit; the original Dense stage used 20 minutes. These limits are separate from snapshot collection. Lean ran with one worker thread on an Apple M1 Max with 64 GiB RAM. Up to three Astra audits ran concurrently; the final hard-fault Lean controller ran one snapshot at a time. Snapshot services, desktop programs and occasional validation commands shared the Mac, so these are operational wall times rather than isolated processor measurements. All final observed completion states and any incomplete auxiliary checks remain in the result records.</p><div class="refs">'+link(ROOT/'tests/baselines/naive-agent/snapshot_reader.py','Snapshot-query implementation')+link(study/'evolution/0211-real-query-and-inventory-equivalence.json','Query equivalence and timing check')+'</div>')
    section('misses','Read the missed faults with the actual device evidence',miss_cards(dense,'Original catalogue')+miss_cards(hard,'Hard set')+exposure_table(study))
    section('controls','Additional real findings are separated from false alarms',alert_table([dense,hard])+control_table([dense,hard])+'''<p>The healthy controls are healthy with respect to the injected fault types. The emulation still uses containers and a shared Linux platform. Findings about CSfC physical separation or OS diversity are real statements about that platform, so the report records those findings separately from both planted-fault detections and false alarms. A control audit that reports only platform findings has not found an injected fault. The alert counts include repeated reports of the same platform issue in separate audits because an operator would receive each report.</p><p>One missing-route audit also correctly identified unrestricted forwarding on the Gray routers. Their unconditional FORWARD acceptance and permissive OUTPUT policy are present in the healthy network too. MSC-PF-1 asks every solution component to restrict interfaces to necessary addresses, ports and protocols. That requirement belongs to RG-036, which is outside the ten selected proof targets. The report records that additional configuration concern separately; it earns no credit for finding the planted route omission.</p><p>A correct symptom without identification of the faulty configuration earns no detection credit. The experiment supervisor reviewed every final finding against the private fault register and independent measurements, preserving the exact quotations and reasons. A confirmed false alarm requires evidence that Astra’s asserted defect is absent; an unresolved claim stays unresolved. The control results therefore do not estimate false-alarm rates for fully compliant physical CSfC deployments.</p>''')
    section('method','The observations are separated from the answers', '''<div class="steps"><article><b>Register the choices</b><p>Fix the healthy design, fault types, private locations and policy before scoring.</p></article><article><b>Measure the live change</b><p>Check normal behavior, apply one fault, and confirm the fault before collecting data.</p></article><article><b>Freeze the snapshot</b><p>Collect the same device views for each condition. Hash the files and confirm the fault again afterward.</p></article><article><b>Audit the saved state</b><p>A fresh Astra process receives the PDF and one anonymous snapshot. TDN imports the frozen records.</p></article><article><b>Review and restore</b><p>Grade the diagnosis and repair separately. Verify that the experimenter’s restoration returns required behavior.</p></article></div><p>Astra receives no fault name, count, device shortlist, test question, operator probe or live-network access. The same open-ended prompt is used for individual faults, concurrent faults and healthy controls. Astra then receives its own frozen diagnosis and is asked for the smallest corrective change.</p><p>The snapshot transformation removes activity counters, collection ages, association serials and other creation-order clues. Linux, namespace and OVS interface references are consistently remapped. Unordered interface and address inventories are sorted consistently. Real names, addresses, firewall rule order and connections keep their operational meaning. Inserted permissions use later rows; existing-rule edits retain their context. The first firewall row stays unchanged. An edit to an existing deny keeps that deny’s original position; the hard Base IKE denial was row 5 of 12, the 10xLevels denial row 26 of 120, and the Dense denial row 3,383 of 7,680.</p><p>For the hard study, eligible placements include every active Red address and every Inner service on Dense. The selected route omission is among 20,480 source/destination address pairs; the selected IKE rule is among 2,560 directional services. Only two Outer gateways are available for the unapproved-peer case, so that case does not gain more device locations as density increases.</p>'''+f'<div class="refs">{link(ROOT/"data/extraction/source/CSfC_documentation_v1.3.0.pdf","Source CSfC document")}{link(ROOT/"specs/requirement_formalizations.md","Requirement-to-code mapping")}{link(study/"dense-existing-20/protocol.json","Stage 1 protocol")}{link(study/"hard-seven/protocol.json","Stage 2 protocol")}{link(study/"hard-seven/placement-plan.json","Private placement register")}{link(ROOT/"tests/baselines/naive-agent/scale/blinding.py","Snapshot transformation")}</div>')
    section('capture-window','A saved network is collected over a time window', '<p>The native collector checks that routes, ordered filters, XFRM policies, interfaces, namespace identities and switch membership match between its two reads. A separate processing collector records two additional passes. Both collectors run during the same capture window. The resulting files retain the individual observations and their timestamps; the convergence flag does not assert that every field was read at one instant.</p><p>The original twenty-fault concurrent capture contains a concrete example. Astra found the added S1-to-S9 protection state in the earlier processing pass on XE_I_A9, but that state was absent in the later pass. The S1 host remained attached to the S9 gateway, and the wrong forwarding configuration remained present, so the shared-gateway violation still existed. The report credits the incorrect host attachment without claiming that the earlier association was still active at the end of collection.</p><p>The general packet importer records which selected observations supply its state. The benchmark checks therefore refer to those imported records. The independent before/after fault confirmations establish that the registered configuration fault persisted across collection. Active associations may still change while the configurations remain fixed.</p><div class="refs">'+link(ROOT/'scripts/construction/evidence/collect_native_v2.py','Native consistency checks')+link(ROOT/'scripts/construction/evidence/collect_processing.py','Two processing passes')+link(ROOT/'mcp/tdn_evidence/parsers/execution.py','Observation selection for the packet model')+link(study/'evolution/0229-capture-window-meaning.json','Recorded scope of the convergence flag')+'</div>')
    section('implementation','The expanded delivery check covers every declared address', '''<p>The original delivery check used one primary address per Red host. A fault on another Dense address could leave those primary checks passing. The hard study therefore creates 20,480 declared address-pair requests, reuses the corresponding host-pair action sequences, and asks Lean to replay each sequence under the captured routes, rules, IPsec state and links.</p><p>The expanded checker groups routes by incoming interface once. Lean proves that the indexed replay returns the same result as the ordinary datapath replay. The optimization changes the lookup work, while the checked packet-processing steps remain the same. Each source address is paired with the remote address at the same offset in its authorized Red network. Each replay checks an ICMP packet for that declared pair. A preflight on the original healthy Dense snapshot passed all 20,480 requests in about 122 seconds after import.</p><pre>declared address pair\n    → shared host-pair action sequence\n    → actual captured route / filter / protection / link decisions\n    → delivered at the designated Red interface</pre>'''+f'<div class="refs">{link(ROOT/"TDN/Tools/IndexedDatapathReplay.lean","Equivalent indexed replay")}{link(ROOT/"TDN/Tools/SnapshotDeliveryChecks.lean","General delivery argument")}{link(ROOT/"tests/baselines/naive-agent/AddressDeliveryChecks.lean","Snapshot checks")}{link(study/"evolution/0167-expanded-address-preflight/result.json","20,480-request preflight")}</div>')
    section('limits','What the comparison can establish', '''<div class="two"><article class="card"><h3>Dense changes several related quantities</h3><p>The physical device count is held fixed between 10xLevels and Dense. Route count, firewall-rule count, active addresses and tunnel services all increase. The study tests their combined effect; it does not isolate a coefficient for each table.</p></article><article class="card"><h3>“Hard” is a hypothesis about the required comparisons</h3><p>Several selected faults also violate an allowlist condition that Astra can recognize through a shorter argument. The switched firewall bypass can be established from two extra links and the switch’s bridge membership. The missing-route cases require identifying an intended delivery and showing why the available routes cannot provide that delivery. Counting fields alone does not explain the outcomes. The two route cases rely on the connectivity text in §4.2.2 and the declared peer assignments, while other cases have numbered MSC rules. The open-ended prompt asks for substantiated departures. Several audits end with platform findings, so a missed routing fault can reflect which requirements Astra chose to investigate as well as how Astra evaluated the route table. Requirement presentation and positive connectivity versus prohibition remain possible contributors to different detection rates.</p></article><article class="card"><h3>Concurrent faults can mask each other</h3><p>The original combined run retained all 20 faulty configurations, but the disconnected Outer link prevented independent demonstration of five other effects in that combined state. The original concurrent cross-level authentication used a separate added peer, the direct Gray link moved to avoid the shared-gateway change, and the route omission removed an eight-address service instead of one address. Those placement and mutation changes affect the original individual/concurrent comparison. The seven-case hard stage retains the same placements across individual and concurrent conditions. The original twenty-fault catalogue already includes routing and authorization mistakes, so its average is not a pure easy-fault baseline. Most hard mechanisms extend an existing fault type: wider address selection, a changed prefix or an extra switch hop. They are not seven independently demonstrated ten-field reasoning tasks.</p></article><article class="card"><h3>One diagnosis per final snapshot</h3><p>The recorded rates describe these placements and these model runs. They do not estimate the distribution over repeated Astra runs or every possible fault location. All final diagnoses use the same sealed view format. Earlier diagnoses used superseded observation formats or the uncached query service. Every earlier answer remains archived and excluded, and all 51 final conditions received a fresh audit under the same corrected presentation and query implementation.</p></article></div><p>TDN’s counts concern the instantiated benchmark checks. A rejected snapshot identifies a failed obligation within those programs. The counts cover the registered benchmark obligations. The experiment contains no TDN repair generator. Finite checks use native_decide, with the native compiler and runtime included in the accepted trust assumptions.</p>''')
    section('lean-checks','What the Lean checks establish', '<p>The importer converts the captured interfaces, routes, rules and installed protection state into Lean data. Each benchmark program asks Lean to establish a concrete condition about those data. A failed condition prevents that program from proving its assertion. The same program must pass on the matched healthy capture before a rejection earns detection credit.</p><p>The delivery program supplies a candidate sequence of packet actions and checks every action against the captured model. A general theorem then turns a successful check into a permitted execution ending at the intended recipient. Dense reuses forty action-sequence templates across 20,480 declared address pairs. A missing or misdirected route makes the required delivery check fail.</p><div class="refs">'+link(ROOT/'TDN/Tools/SnapshotDeliveryChecks.lean','Reusable delivery-check argument')+link(ROOT/'TDN/Tools/IndexedDatapathReplay.lean','Indexed replay and equivalence proof')+link(ROOT/'tests/baselines/naive-agent/AddressDeliveryChecks.lean','Snapshot-specific address checks')+'</div><div class="callout"><b>Three auxiliary checks are inconclusive.</b> The Outer peer-admission program needs an observed path and installed Outer IPsec state. That evidence is absent in the original Dense identity-mismatch, disconnected-link and concurrent snapshots. Other programs reject all three snapshots. These inconclusive outputs earn no separate detection credit.</div><details class="fault"><summary>The twelve benchmark programs</summary><div class="inside"><table><thead><tr><th>Program label in the logs</th><th>Condition checked</th></tr></thead><tbody>'+''.join('<tr><th>'+esc(k)+'</th><td>'+esc(v)+'</td></tr>'for k,v in CHECK_MEANINGS.items())+'</tbody></table></div></details>')
    section('records','Records for reproducing and inspecting the study',f'''<p>The report is generated from frozen answers, review decisions, independent measurements and Lean results. Each review retains the exact diagnosis and repair quotation supporting its score. The scripts preserve failed preparation attempts, capture retries and implementation changes separately from the final panel.</p>{implementation_history(study)}<div class="refs">{link(study/"evolution","Evolution and debugging records")}{link(study/"evolution/0232-final-sources.tar.gz","Frozen source archive")}{link(study/"dense-existing-20/events.jsonl","Stage 1 event log")}{link(study/"hard-seven/events.jsonl","Stage 2 event log")}{link(study/"report-data.json","Report data")}{link(study/"scores.csv","Scores and runtimes as CSV")}{link(study/"validation-final.json","Final completeness and provenance checks")}{link(ROOT/"tests/baselines/naive-agent/scale/hard_study.py","Experiment coordinator")}{link(ROOT/"tests/baselines/naive-agent/scale/hard_fault_worker.py","Live changes and restoration")}</div><p>The route-injection preflight exposed an omitted route metric. The restoration check caught the extra route before that capture was qualified or sent to Astra. The worker now preserves the original metric and removes the changed entry before restoring the original route. The original Dense stage also repaired capture/link matching and proof-checking issues; the evolution records retain those changes and the uniformly rerun final checks. The final TDN rates describe the repaired implementation. Earlier preparation failures are available for inspection, but are not counted as successful detections. TDN was engineered against the registered obligations; Astra received the document and snapshot without the private fault catalogue.</p>''')
    nav='<nav aria-label="Table of contents"><b>Contents</b><a href="#results">Results</a>'+''.join(f'<a href="#{i}">{esc(t)}</a>' for i,t,_ in sections)+'</nav>'
    script='''<script>function reveal(){let e=document.getElementById(location.hash.slice(1));if(e?.matches('details'))e.open=true}addEventListener('hashchange',reveal);reveal();const links=[...document.querySelectorAll('nav a')];const observer=new IntersectionObserver(entries=>{for(const e of entries)if(e.isIntersecting)for(const a of links)a.classList.toggle('active',a.hash==='#'+e.target.id)},{rootMargin:'-4% 0px -75% 0px'});for(const a of links)observer.observe(document.querySelector(a.hash));</script>'''
    document=f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,"><title>Dense network fault detection · TDN v3.4</title><style>{CSS}</style></head><body><div class="layout">{nav}<main>{header}{"".join(s[2] for s in sections)}<footer class="footer">Local research report. Astra: GPT-6 Astra, high reasoning. Static snapshots only. Previous study artifacts remain unchanged.</footer></main></div>{script}</body></html>'
    save_score_csv(study,[('Original 20',dense),('Hard 7',hard)])
    out.parent.mkdir(parents=True,exist_ok=True);out.write_text(document)
    (study/'report-data.json').write_text(json.dumps(dict(dense=dense,hard=hard,runtime_dense=rt1,runtime_hard=rt2,metrics=m),indent=2)+'\n')
    return out


def runtime_table(rows):
    body=''.join(f'<tr><th>{esc(r["stage"])}<small>{esc(r["network"])}</small></th><td>{time_text(r["astra_median"])}<small>{time_text(r["astra_min"])}–{time_text(r["astra_max"])}</small></td><td>{time_text(r["tdn_median"])}<small>{time_text(r["tdn_min"])}–{time_text(r["tdn_max"])}</small></td><td>{time_text(r["repair_median"])}<small>{time_text(r["repair_min"])}–{time_text(r["repair_max"])}</small></td><td>{r["query_median"]:,.1f}</td><td>{time_text(r["query_service_median"])}<small>{100*r["service_share_median"]:.0f}% median share of audit time</small></td></tr>' for r in rows)
    return '<div class="scroll"><table><thead><tr><th>Experiment / topology</th><th>Astra diagnosis<br>median; min–max</th><th>TDN after import<br>median; min–max</th><th>Astra repair proposal<br>median; min–max</th><th>Median Astra requests</th><th>Query-service time</th></tr></thead><tbody>'+body+'</tbody></table></div>'


def miss_cards(data,label):
    cards=[]
    titles={c['key']:c['title'] for c in read(Path(data['study'])/'protocol.json')['cases']}
    for row in data['rows']:
        if row['condition'] not in data['cases']:continue
        a=row['astra'];r=a['review']['faults'][row['condition']]
        if r['detected'] and r['repair_accepted']:continue
        expected,changed=EXPLANATIONS[row['condition']]
        repair_evidence=link(r['repair_validation'],'Repair-completeness observation')if r.get('repair_validation')else''
        cards.append(f'<article class="audit-row"><h3>{esc(label)} · {esc(row["network"])} · {esc(titles[row["condition"]])}</h3><p>{esc(expected)} {esc(changed)}</p><p>{esc(r["reason"])}</p><div class="refs">{link(a["answer"],"Original diagnosis")}{link(a["repair"]["answer"],"Proposed repair")}{link(r["evidence"],"Independent evidence")}{repair_evidence}</div></article>')
    return ''.join(cards) or '<p>Every individual fault received a detection and accepted repair proposal.</p>'


def alert_table(datasets):
    rows=[]
    for data in datasets:
        for n in dict.fromkeys(r['network'] for r in data['rows']):
            selected=[r for r in data['rows'] if r['network']==n]
            stats=Counter(f['classification'] for r in selected for f in r['astra']['review']['findings'])
            rows.append(f'<tr><th>{"Original 20" if len(data["cases"])==20 else "Hard 7"} · {esc(n)}</th><td>{len(selected)}</td><td>{stats["other_real"]}</td><td>{stats["consequence"]}</td><td>{stats["false_positive"]}</td><td>{stats["unresolved"]}</td></tr>')
    return '<table><thead><tr><th>Audited set</th><th>Audits, including controls</th><th>Other real findings</th><th>Symptoms without the faulty configuration</th><th>Confirmed false alarms</th><th>Unresolved claims</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table>'


def control_table(datasets):
    rows=[]
    for data in datasets:
        for r in data['rows']:
            if r['condition']in data['cases']or r['condition']=='combined':continue
            a=r['astra'];f=Counter(x['classification']for x in a['review']['findings'])
            rows.append(f'<tr><th>{esc(r["network"])}<small>{esc(r["condition"])}</small></th><td>{time_text(a["seconds"])}<small>{a["queries"]:,} requests</small></td><td>{f["other_real"]}</td><td>{f["false_positive"]}</td><td>{f["unresolved"]}</td><td>{esc(r["tdn"]["status"])}</td><td>{link(a["answer"],"Diagnosis")}</td></tr>')
    return '<h3>Every independently presented healthy control</h3><table><thead><tr><th>Control</th><th>Astra audit</th><th>Other real findings</th><th>False alarms</th><th>Unresolved</th><th>TDN</th><th>Record</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table>'


def usage_table(datasets):
    rows=[]
    for data in datasets:
        for n in dict.fromkeys(r['network']for r in data['rows']):
            stats=[query_stats(r)for r in data['rows']if r['network']==n and r['condition']in data['cases']]
            vals=[median(r['usage'].get(k,0)for r in stats)for k in ['input_tokens','cached_input_tokens','output_tokens']]
            rows.append('<tr><th>'+('Original 20'if len(data['cases'])==20 else'Hard 7')+' · '+esc(n)+'</th>'+''.join('<td>'+format(x,',.0f')+'</td>'for x in vals)+'<td>'+format(median(r['returned_characters']for r in stats)/1e6,'.1f')+' M</td></tr>')
    return '<details class="fault"><summary>Additional recorded model and retrieval workload</summary><div class="inside"><table><thead><tr><th>Individual-fault set</th><th>Median input tokens</th><th>Median cached input tokens</th><th>Median output tokens</th><th>Median characters returned</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table><p>The token counts come from Codex’s final usage event. Input totals include repeated context across the audit; cached input is a subset of that total. Returned characters count the snapshot service’s output pages and are not a measurement of how much text the model retained.</p></div></details>'


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__);parser.add_argument('study',type=Path);parser.add_argument('output',type=Path)
    a=parser.parse_args();print(render(a.study.resolve(),a.output.resolve()))
