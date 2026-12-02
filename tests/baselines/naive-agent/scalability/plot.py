"""Export measured CloudLab runtimes and scatter plots with box-plot overlays."""

from argparse import ArgumentParser
from collections import Counter
import csv
import html
import json
from pathlib import Path
import shutil
import statistics

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import FuncFormatter
import numpy as np

NETWORKS = ['Base', '10xDevices', '10xLevels', '10xLevels-Dense']
COLORS = dict(zip(NETWORKS, ['#2265aa', '#b66c26', '#16857d', '#7b56aa']))
CHECK_NAMES = {
    'architecture': 'Device assignments and architectural separation',
    'attachments': 'Gateway and firewall interface attachments',
    'deliveries': 'Delivery to every declared Red address',
    'firewall': 'Outer Firewall traffic restrictions',
    'forwarding': 'Protection layers during packet forwarding',
    'gray-connectivity': 'Gray connections and required firewall traversal',
    'headers': 'Packet-header restrictions',
    'modes': 'Required IPsec tunnel mode',
    'outer-identities': 'Configured and presented Outer peer identities',
    'outer-peer-admission': 'Outer forwarding permissions for Inner peers',
    'service-policy': 'Firewall permissions for authorized services and peers',
    'topology': 'Required paths and firewall placement',
}


def read(path):
    return json.loads(path.read_bytes())


def fmt(value):
    if value < .01:
        return f'{value:.3f}'
    if value >= 1000:
        return f'{value:,.0f}'
    return f'{value:.2f}' if value < 10 else f'{value:.1f}'


def draw(ax, rows, xfield=None, xlabel='', categorical=False, logx=False):
    all_y = [r['verification_seconds'] for r in rows]
    logy = max(all_y) / min(all_y) >= 15
    for index, name in enumerate(NETWORKS):
        members = [r for r in rows if r['network'] == name]
        y = [r['verification_seconds'] for r in members]
        xs = [index] * len(y) if categorical else [r['metrics'][xfield] for r in members]
        center = float(np.median(xs))
        if categorical:
            points_x = center + np.random.default_rng(20261130 + index).uniform(-.13, .13, len(y))
            width = .52
        else:
            points_x = xs
            spread = max(r['metrics'][xfield] for r in rows) - min(r['metrics'][xfield] for r in rows)
            width = center * .23 if logx else max(spread * .045, 1)
        color = COLORS[name]
        ax.boxplot([y], positions=[center], widths=[width], patch_artist=True,
                   manage_ticks=False, showfliers=False,
                   boxprops=dict(facecolor=color, alpha=.19, edgecolor=color, linewidth=1.4),
                   whiskerprops=dict(color=color, linewidth=1.3),
                   capprops=dict(color=color, linewidth=1.3),
                   medianprops=dict(color='#152b3c', linewidth=2.0))
        ax.scatter(points_x, y, s=24, color=color, alpha=.72, edgecolors='white', linewidths=.35, zorder=3)
    if categorical:
        ax.set_xticks(range(4), ['Base', '10xDevices', '10xLevels', '10xLevels-\nDense'])
        ax.set_xlim(-.6, 3.6)
    elif logx:
        ax.set_xscale('log')
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:,.0f}'))
    else:
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:,.0f}'))
    if logy:
        ax.set_yscale('log')
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:,.0f}' if v >= 1 else f'{v:g}'))
    ax.set_xlabel(xlabel, labelpad=10)
    ax.set_ylabel('Verification time (seconds)' + (' · log scale' if logy else ''), labelpad=10)
    ax.grid(axis='y', alpha=.2)
    ax.spines[['top', 'right']].set_visible(False)
    ax.set_axisbelow(True)
    ax.margins(y=.15, x=.1)


def figures(rows, folder):
    folder.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({'font.family': 'sans-serif', 'font.sans-serif': ['DejaVu Sans', 'Arial', 'Helvetica', 'sans-serif'],
                         'font.size': 11, 'axes.labelsize': 12,
                         'axes.titlesize': 14, 'svg.fonttype': 'none', 'pdf.fonttype': 42,
                         'axes.edgecolor': '#80909e', 'text.color': '#182b3c', 'axes.labelcolor': '#182b3c'})
    definitions = [('devices', 'devices', 'Number of devices'),
                   ('connections', 'connections', 'Number of observed connections'),
                   ('topologies', None, 'Topology')]
    handles = [Line2D([0], [0], marker='o', linestyle='', color=COLORS[n], label=n) for n in NETWORKS]
    for slug, field, label in definitions:
        fig, ax = plt.subplots(figsize=(9, 5.8), constrained_layout=True)
        draw(ax, rows, field, label, categorical=field is None)
        fig.legend(handles=handles, loc='outside upper center', ncol=4, frameon=False, fontsize=10)
        for extension in ('svg', 'pdf', 'png'):
            fig.savefig(folder / (slug + '.' + extension), dpi=180)
        plt.close(fig)
    fig, axes = plt.subplots(1, 2, figsize=(14, 5.6), constrained_layout=True)
    draw(axes[0], rows, 'firewall_rules', 'Number of firewall rules · log scale', logx=True)
    draw(axes[1], rows, 'route_entries', 'Number of routing-table entries · log scale', logx=True)
    axes[0].set_title('Firewall rules')
    axes[1].set_title('Routing-table entries')
    fig.legend(handles=handles, loc='outside upper center', ncol=4, frameon=False, fontsize=10)
    for extension in ('svg', 'pdf', 'png'):
        fig.savefig(folder / ('rules-and-routes.' + extension), dpi=180)
    plt.close(fig)
    fig, ax = plt.subplots(figsize=(9, 5.8), constrained_layout=True)
    draw(ax, rows, 'rule_route_entries', 'Firewall rules + routing-table entries · log scale', logx=True)
    fig.legend(handles=handles, loc='outside upper center', ncol=4, frameon=False, fontsize=10)
    for extension in ('svg', 'pdf', 'png'):
        fig.savefig(folder / ('rules-plus-routes.' + extension), dpi=180)
    plt.close(fig)
    fig, axes = plt.subplots(2, 2, figsize=(14, 10), constrained_layout=True)
    panels = [
        ('devices', 'Number of devices', False, False),
        ('connections', 'Number of observed connections', False, False),
        ('rule_route_entries', 'Firewall rules + routing-table entries · log scale', False, True),
        (None, 'Topology', True, False),
    ]
    for ax, (field, label, categorical, logx) in zip(axes.flat, panels):
        draw(ax, rows, field, label, categorical=categorical, logx=logx)
    fig.legend(handles=handles, loc='outside upper center', ncol=4, frameon=False, fontsize=11)
    for extension in ('svg', 'pdf', 'png'):
        fig.savefig(folder / ('overview.' + extension), dpi=180)
    plt.close(fig)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('study', type=Path)
    parser.add_argument('--epoch', default='measured')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    study = args.study.resolve()
    if read(study / "final-validation.json")["status"] != "pass":
        raise ValueError("Validate the completed measurements before plotting")
    records = [read(p) for p in (study / args.epoch).glob('*/case.json')]
    rows = [r for r in records if not r['control']]
    if Counter(r['network'] for r in rows) != Counter({n: 27 for n in NETWORKS}):
        raise ValueError('All 108 verification measurements are required')
    if not all(r['complete'] and len(r['suites']) == 12 and r['verification_seconds'] is not None for r in rows):
        raise ValueError('A verification is incomplete')
    rows.sort(key=lambda r: (NETWORKS.index(r['network']), r['number']))
    metric_records = []
    for row in rows:
        prepared_case = read(study / 'prepared-cases' / (row['id'] + '.json'))
        snapshot = read(Path(prepared_case['snapshot']) / 'native/snapshot.json')
        physical = sum(link['status'] == 'observed' and link['relation'] == 'veth' for link in snapshot['links'])
        row['metrics']['connections'] = physical
        row['metrics']['observed_relations'] = len(snapshot['links'])
        delivery = read(study / 'prepared' / row['id'] / 'deliveries/evidence.json')
        row['metrics']['delivery_requests'] = len(delivery['requests'])
        row['metrics']['model_route_records'] = len(delivery['routes'])
        row['metrics']['model_interfaces'] = len(delivery['ports'])
        metric_records.append(dict(id=row['id'], snapshot_sha256=prepared_case['metrics']['snapshot_sha256'],
                                   connections=physical, all_relations=len(snapshot['links'])))
    dest = study / 'results'
    dest.mkdir(exist_ok=True)
    (dest / 'connection-counts.json').write_text(json.dumps(metric_records, indent=2)+'\n')
    columns = ['topology', 'violation_number', 'violation', 'verdict', 'devices', 'connections',
               'firewall_rules', 'route_entries', 'rule_route_entries', 'main_ipv4_routes',
               'local_ipv4_routes', 'delivery_requests', 'model_route_records', 'model_interfaces',
               'verification_seconds', 'whole_process_seconds', 'started_utc', 'ended_utc']
    with (dest / 'measurements.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(topology=row['network'], violation_number=row['number'], violation=row['key'],
                verdict=row['verdict'], **{k: row['metrics'][k] for k in columns[4:11]},
                delivery_requests=row['metrics']['delivery_requests'],
                model_route_records=row['metrics']['model_route_records'], model_interfaces=row['metrics']['model_interfaces'],
                verification_seconds=row['verification_seconds'], whole_process_seconds=row['process_seconds'],
                started_utc=row['started_utc'], ended_utc=row['ended_utc']))
    with (dest / 'check-times.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['topology', 'violation_number', 'check', 'status', 'seconds'])
        for row in rows:
            for name, result in sorted(row['suites'].items()):
                writer.writerow([row['network'], row['number'], name, result['status'], result['typecheck_ns']/1e9])
    summary = {}
    for name in NETWORKS:
        subset = [r for r in rows if r['network'] == name]
        values = [r['verification_seconds'] for r in subset]
        summary[name] = dict(n=len(subset), median=statistics.median(values), mean=statistics.mean(values),
                             min=min(values), max=max(values), q1=float(np.percentile(values,25)), q3=float(np.percentile(values,75)),
                             whole_process_median=statistics.median(r['process_seconds'] for r in subset),
                             verdicts=dict(Counter(r['verdict'] for r in subset)),
                             check_medians={key: statistics.median(r['suites'][key]['typecheck_ns']/1e9 for r in subset)
                                            for key in subset[0]['suites']},
                             sizes={key: [min(r['metrics'][key] for r in subset), max(r['metrics'][key] for r in subset)]
                                    for key in ('devices','connections','firewall_rules','route_entries','delivery_requests')})
    (dest / 'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    for filename in ('protocol.json', 'final-validation.json', 'input-audit.json', 'measured-machine.json'):
        shutil.copyfile(study / filename, dest / filename)
    figures(rows, dest / 'figures')
    assets = args.output.parent / (args.output.stem + '-assets')
    assets.mkdir(parents=True, exist_ok=True)
    shutil.copytree(dest, assets, dirs_exist_ok=True)
    prefix = assets.name
    table = ''.join('<tr><th>'+html.escape(n)+'</th><td>27</td><td>'+fmt(summary[n]['median'])+'</td><td>'+fmt(summary[n]['q1'])+'–'+fmt(summary[n]['q3'])+'</td><td>'+fmt(summary[n]['min'])+'–'+fmt(summary[n]['max'])+'</td><td>'+fmt(summary[n]['whole_process_median'])+'</td></tr>' for n in NETWORKS)
    size_table = ''.join('<tr><th>'+n+'</th>'+''.join('<td>'+('–'.join(f'{v:,}' for v in bounds) if bounds[0]!=bounds[1] else f'{bounds[0]:,}')+'</td>' for bounds in summary[n]['sizes'].values())+'</tr>' for n in NETWORKS)
    chart_specs = [('devices','Devices'),('connections','Connections'),('rules-plus-routes','Firewall rules + routing entries'),('topologies','Four topologies')]
    density_ratio = summary['10xLevels-Dense']['median'] / summary['10xLevels']['median']
    charts = ''.join('<section id="'+slug+'"><h2>'+title+'</h2><img class="chart" src="'+prefix+'/figures/'+slug+'.svg" alt="Scatter plot with box plot overlay: '+title+' and verification time"><p class="downloads">'+''.join('<a href="'+prefix+'/figures/'+slug+'.'+ext+'">'+ext.upper()+'</a> ' for ext in ('png','svg','pdf'))+'</p>'+('<details><summary>Show firewall rules and routing entries separately</summary><img class="chart" src="'+prefix+'/figures/rules-and-routes.svg" alt="Separate firewall-rule and routing-entry comparisons"></details>' if slug=='rules-plus-routes' else '')+'</section>' for slug,title in chart_specs)
    controls = [r for r in records if r['control']]
    total_seconds = sum(r['verification_seconds'] for r in rows)
    total_duration = f'{int(total_seconds // 3600)} h {int(total_seconds % 3600 // 60)} min'
    verdicts = dict(Counter(r['verdict'] for r in rows))
    slowest = max(rows, key=lambda r:r['verification_seconds'])
    suite_rows = ''.join('<tr><th>'+CHECK_NAMES[name]+'<br><code>'+name+'</code></th>'+''.join('<td>'+fmt(summary[n]['check_medians'][name])+'</td>' for n in NETWORKS)+'</tr>' for name in sorted(rows[0]['suites']))
    html_text = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="data:,"><title>TDN scalability · CloudLab measurements</title><style>
:root{color-scheme:light;--ink:#182b3c;--muted:#4e6473;--line:#ccd9e2;--blue:#2364aa;--bg:#f3f6f9}*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:22px}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,sans-serif}a{color:#165b8a;text-underline-offset:.17em;overflow-wrap:anywhere}.layout{max-width:1580px;margin:auto;padding:30px 30px 70px;display:grid;grid-template-columns:165px minmax(0,1fr);gap:25px}main{min-width:0}nav{position:sticky;top:24px;align-self:start;border-left:2px solid var(--line);padding-left:14px}nav a{display:block;color:var(--muted);font-size:14px;text-decoration:none;margin:10px 0}header,section{background:white;border:1px solid var(--line);border-radius:14px;padding:27px;margin-bottom:22px;min-width:0}header{border-top:5px solid var(--blue)}h1{font-size:40px;line-height:1.15;letter-spacing:-.025em;margin:8px 0 18px}h2{font-size:26px;line-height:1.25;margin:0 0 15px}h3{font-size:19px}.lede{font-size:19px}.small,.downloads{font-size:13px;color:var(--muted)}.chart{width:100%;height:auto;display:block}.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.stat{background:#f3f7fb;border-radius:9px;padding:17px}.stat strong{display:block;font-size:31px;color:var(--blue)}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px;text-align:left}th,td{padding:11px 9px;border-bottom:1px solid var(--line);vertical-align:top}thead{background:#edf3f8}tbody td{font-variant-numeric:tabular-nums}.notice{border-left:4px solid var(--blue);background:#edf5fb;padding:13px 17px;margin:20px 0}code{font-family:ui-monospace,monospace;font-size:.9em;overflow-wrap:anywhere}button,input,select{font:inherit;border:1px solid var(--line);border-radius:6px;padding:7px 10px;background:white}.filter{display:flex;gap:12px;margin:15px 0;flex-wrap:wrap}details{border:1px solid var(--line);border-radius:8px;padding:14px;margin:12px 0}.downloads a{margin-right:12px}.footer{font-size:13px;color:var(--muted)}@media print{nav{display:none}.layout{display:block}section{break-inside:avoid}}</style></head><body><div class="layout"><nav><a href="#summary">Results</a><a href="#method">Timing method</a><a href="#sizes">Network sizes</a>'''+''.join('<a href="#'+s+'">'+t+'</a>' for s,t in chart_specs)+'''<a href="#checks">Time by check</a><a href="#records">108 measurements</a><a href="#reproduce">Reproduce</a></nav><main>'''
    html_text += '<header id="summary"><p class="small">TDN v3.5 · Lean 4.34.1 · CloudLab pc49</p><h1>TDN verification across four network sizes</h1><p class="lede">All 108 violation snapshots were verified sequentially on the same CloudLab CPU. Each point below is the time to run twelve groups of TDN checks for one snapshot.</p><div class="stats"><div class="stat"><strong>108</strong>27 violations × 4 topologies</div><div class="stat"><strong>1 thread</strong>One Lean process at a time</div><div class="stat"><strong>'+total_duration+'</strong>Total measured verification time</div></div><div class="scroll"><table><thead><tr><th>Topology</th><th>Snapshots</th><th>Median verification (s)</th><th>Middle half (s)</th><th>Min–max (s)</th><th>Median whole process (s)</th></tr></thead><tbody>'+table+'</tbody></table></div><p>At the same 213-device size, Dense’s median verification time is '+fmt(density_ratio)+' times the 10xLevels median.</p><p>Boxes show the middle half of the 27 snapshot times. The line inside each box is the median. Whiskers extend to measurements within 1.5 times the box height; the scatter layer retains every measurement. Each box summarizes one topology and is centered at that topology’s median size on the numeric axes. These distributions cover different violations, with one measured execution per snapshot.</p><p class="downloads"><a href="'+prefix+'/measurements.csv">All measurements · CSV</a><a href="'+prefix+'/check-times.csv">Per-check times · CSV</a><a href="'+prefix+'/summary.json">Summary · JSON</a></p></header>'
    html_text += '<section id="method"><h2>Verification starts after the evidence has loaded</h2><p>Each snapshot runs the same twelve proof programs in one Lean process. A monotonic clock records the beginning and end of each program’s proof checks. The plotted time adds those twelve intervals. The measurement includes proof elaboration and <code>native_decide</code> evaluation. Snapshot collection, Python parsing, JSON loading before each timer and the one-time library build are excluded. Large imported records can be evaluated again while Lean checks a proof. That work is included in the proof-check interval.</p><p>The whole-process column includes Lean startup, evidence loading and the twelve checks. Every program runs even after a violation is detected. An individual check can finish sooner when it encounters a counterexample early. The measurement process uses logical CPU 2 with one Lean worker. The emulated devices on pc49 were moved off CPU 2 and its hardware-thread sibling, CPU 18, for the measurements.</p><p>The CloudLab machine has an Intel Xeon E5-2667 v2 processor and 251 GiB of memory. The benchmark records the exact source files, native-library hashes, commands, CPU affinity, timestamps and Lean messages. '+str(len(controls))+' matched healthy snapshots passed before their corresponding violation snapshots were measured.</p><div class="notice">The study uses the existing 27 Dense snapshots, as requested. Seven additional 10xDevices snapshots were collected because the earlier seven-violation study had not included that topology. Each added violation was confirmed before and after collection, then reversed and checked again.</div><p>Several benchmark exporters still used field names from the earlier theory. Those exporters were updated to the current schema before measuring. The shared native library also precompiles the existing JSON decoders and the delivery and firewall-query record decoders. Every measured case uses that same library. The seven supplemental 10xDevices inputs also retain the diagnostic-ping permissions registered before capture. An omitted copy of those approvals initially caused a healthy-input rejection; the policy inputs were repaired before measurement. The saved raw snapshots remain unchanged. Import errors and setup runs are retained separately and excluded from the plotted measurements.</p></section>'
    html_text += '<section id="sizes"><h2>Each point uses the size of its own snapshot</h2><div class="scroll"><table><thead><tr><th>Topology</th><th>Devices</th><th>Connections</th><th>Firewall rules</th><th>Routing entries</th><th>Checked address pairs</th></tr></thead><tbody>'+size_table+'</tbody></table></div><p>A connection is an observed pair of linked device interfaces, counted once. Firewall counts include ordered rules in the captured IPv4 and IPv6 filter chains. Routing counts include IPv4 and IPv6 entries from every captured routing table, including local-address entries. Default firewall policies are not counted as rules.</p><p>Dense also declares many more Red addresses, so its delivery checks cover more address pairs. The table reports that additional work explicitly. The configurations change device count, table size and the number of delivery checks together. The plots measure the verification work for each complete configuration.</p><p class="downloads"><a href="'+prefix+'/figures/rules-plus-routes.svg">Combined rule + route count</a></p></section>'+charts
    html_text += '<section id="checks"><h2>Which checks account for the runtime?</h2><p>The table gives the median time for each group of checks in seconds. The longest measured snapshot was <code>'+html.escape(slowest['key'])+'</code> on '+slowest['network']+', at '+fmt(slowest['verification_seconds'])+' seconds.</p><div class="scroll"><table><thead><tr><th>Group of checks</th>'+''.join('<th>'+n+'</th>' for n in NETWORKS)+'</tr></thead><tbody>'+suite_rows+'</tbody></table></div><p>Every faulty snapshot was rejected. The overall verdict counts are '+html.escape(', '.join(f'{n} {v}' for v,n in verdicts.items()))+'. A check can explicitly return inconclusive when an installed tunnel or another required observation is absent. An inconclusive check is timed and recorded; a separate failed assertion can still reject the snapshot.</p></section>'
    ledger = ''.join('<tr data-network="'+r['network']+'"><td>'+r['network']+'</td><td>'+str(r['number'])+'</td><td>'+html.escape(r['key'].replace('-', ' '))+'</td><td>'+fmt(r['verification_seconds'])+'</td><td>'+fmt(r['process_seconds'])+'</td><td>'+r['verdict']+'</td><td><a href="vscode://file'+str(study/args.epoch/r['id']/'case.json')+'">Record</a></td></tr>' for r in rows)
    html_text += '<section id="records"><h2>Inspect every measurement</h2><div class="filter"><select id="network"><option value="">All topologies</option>'+''.join('<option>'+n+'</option>' for n in NETWORKS)+'</select><input id="search" placeholder="Find a violation" aria-label="Find a violation"></div><div class="scroll"><table id="ledger"><thead><tr><th>Topology</th><th>No.</th><th>Violation</th><th>Verification (s)</th><th>Process (s)</th><th>Verdict</th><th>Logs</th></tr></thead><tbody>'+ledger+'</tbody></table></div></section>'
    script_root = Path(__file__).resolve().parent
    html_text += '<section id="reproduce"><h2>Inputs, commands and logs are retained</h2><p>The study directory contains the complete input inventory, protocol, immutable source archive, seven new captures, prepared Lean records and remote results. Each measured case retains the actual combined Lean program and all Lean diagnostic messages.</p><p><a href="vscode://file'+str(study)+'/protocol.json">Measurement protocol</a> · <a href="vscode://file'+str(study)+'/inventory.json">Snapshot inventory</a> · <a href="vscode://file'+str(study)+'/events.jsonl">Execution order and timestamps</a></p><p><a href="vscode://file'+str(script_root/'prepare.py')+'">Input preparation</a> · <a href="vscode://file'+str(script_root/'run.py')+'">Serial runner</a> · <a href="vscode://file'+str(script_root/'bundle.py')+'">Lean timing</a> · <a href="vscode://file'+str(script_root/'plot.py')+'">Plot generation</a></p><p class="footer">The page follows the existing TDN benchmark report’s light theme. Figures are available as PNG, SVG and PDF.</p></section></main></div><script>const select=document.querySelector("#network"),search=document.querySelector("#search");function filter(){for(const row of document.querySelectorAll("#ledger tbody tr")){row.hidden=Boolean(select.value&&row.dataset.network!==select.value)||!row.textContent.toLowerCase().includes(search.value.toLowerCase())}}select.addEventListener("change",filter);search.addEventListener("input",filter);</script></body></html>'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(html_text)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
