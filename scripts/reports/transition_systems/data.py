"""Source-backed content for the visual transition-system report."""
from copy import deepcopy

SYSTEMS = {}
GROUPS = [
    ('device', 'Device forwarding', 'tunnel'),
    ('deployment', 'Deployment & scope', 'standard'),
    ('overlay', 'Red · Gray · Black', 'overlay'),
    ('fragments', 'Fragmentation', 'distributed'),
    ('bytes', 'Packet bytes', 'bytes'),
    ('replies', 'Replies & history', 'replies'),
    ('events', 'Event checks', 'protection'),
    ('scheduler', 'Cover traffic', 'scheduler'),
]
COLORS = {
    'tunnel': '#2563a6', 'standard': '#8b5bb1', 'scope': '#78844b',
    'transit': '#617285', 'sourceguard': '#af7043', 'boundary': '#528677',
    'overlay': '#9b525c', 'stutter': '#75826c', 'segmented': '#a77823',
    'distributed': '#b46339', 'buffer': '#718c25', 'authenticated': '#368476',
    'bytes': '#237d96', 'bytepath': '#568384', 'tbytes': '#4c68a7',
    'tbytepath': '#8d5c9b', 'replies': '#ab587e', 'retained': '#896b56',
    'replybytes': '#985390', 'replypath': '#7156a6', 'scheduler': '#9c771b',
    'protection': '#4e8859', 'delivery': '#427f7a', 'guard': '#b25b48',
    'admission': '#66718c', 'generic': '#69788b', 'model': '#69788b',
}


def ref(name):
    return name if name.startswith('TDN.') else 'TDN.' + name


def field(label, value, origin=None, source=None, children=None):
    return dict(label=label, value=value, origin=origin, source=ref(source) if source else None, children=children or [])


def node(id, label, sub='', x=0, y=0, w=190, h=78, origin=None, fields=None, source=None, target=None):
    return dict(id=id, label=label, sub=sub, x=x, y=y, w=w, h=h, origin=origin,
                fields=fields or [], source=ref(source) if source else None, target=target)


def edge(id, a, b, label, source, explanation, before='', after='', route=None, labelPos=None, fields=None):
    return dict(id=id, a=a, b=b, label=label, source=ref(source), explanation=explanation,
                before=before, after=after, route=route, labelPos=labelPos, fields=fields or [])


def system(id, group, title, symbol, sentence, state_name, state_source, fields, nodes, edges, **extra):
    SYSTEMS[id] = dict(id=id, group=group, title=title, symbol=symbol, source=ref(symbol),
                       sentence=sentence, stateName=state_name, stateSource=ref(state_source),
                       fields=fields, nodes=nodes, edges=edges, color=COLORS[id], **extra)
    return SYSTEMS[id]


def two_nodes(left='Before', right='After', left_sub='state', right_sub='state′', origin=None):
    return [node('before', left, left_sub, 65, 120, 270, 136, origin),
            node('after', right, right_sub, 705, 120, 270, 136, origin)]


def rule(id, label, source, explanation, before, after, fields=None):
    return edge(id, 'before', 'after', label, source, explanation, before, after, fields=fields)

DEVICE_STATE = 'MultiProtocolForwarding.TunnelForwardingState'
DEVICE_FIELDS = [
    field('iface', 'Current interface', 'tunnel'),
    field('datapathStage', 'Processing stage', 'tunnel', 'DataPlaneForwarding.DatapathStage'),
    field('frame', 'Packet and saved headers', 'tunnel', 'LayeredFrame.TunnelFrame', [
        field('payload · originDomain', 'Payload ID and source domain', 'tunnel'),
        field('body', 'Nested encapsulation', 'tunnel', 'LayeredFrame.EncapStack'),
        field('outerHeader · innerHeaders', 'Visible and saved IP headers', 'tunnel'),
    ]),
    field('ingressIface', 'Arrival interface', 'tunnel'),
    field('authenticatedInboundPolicies', 'Matched inbound policies', 'tunnel'),
    field('conntrackState', 'Connection tracking label', 'tunnel'),
    field('isInitialEntry', 'Initial-entry flag', 'tunnel'),
]
DEVICE_NODES = {
    'received': ('Received', '.received'), 'ingress': ('IP input', '.ingress'),
    'routed': ('Route chosen', '.routed'), 'filtered': ('Filter passed', '.filtered'),
    'encapsulated': ('ESP added', '.encapsulated'), 'egressReady': ('Ready to send', '.egressReady'),
    'localOutput': ('Local output', '.localOutput'), 'outputRouted': ('Route chosen', '.outputRouted'),
    'localInput': ('Local input', '.localInput'), 'delivered': ('Delivered', '.delivered'),
    'dropped': ('Dropped', '.dropped'),
}


def dn(id, x, y, label=None, sub=None):
    a, b = DEVICE_NODES.get(id, (id, ''))
    return node(id, label or a, sub or b, x, y, 188, 74, 'tunnel', source=DEVICE_STATE)


def de(id, a, b, label, source, why, changed, route=None, lp=None):
    return edge(id, a, b, label, source, why, DEVICE_NODES.get(a, (a, a))[1],
                DEVICE_NODES.get(b, (b, b))[1], route, lp, changed)

DEVICE_EDGES = [
    de('receive', 'received', 'ingress', 'Receive IP', 'DeviceDatapath.receive',
       'A visible IP header is present. Record the arrival interface and select a configured connection-tracking label.',
       ['datapathStage', 'ingressIface', 'authenticatedInboundPolicies', 'conntrackState', 'isInitialEntry']),
    de('esp-in', 'received', 'ingress', 'Decrypt ESP', 'IpsecXfrm.steps',
       'The received ESP tuple, inbound policy and installed SA match. Restore the inner packet and record the authenticated policy.',
       ['datapathStage', 'frame', 'ingressIface', 'authenticatedInboundPolicies', 'conntrackState', 'isInitialEntry']),
    de('route-transit', 'ingress', 'routed', 'Route', 'IpRouting.steps',
       'A best route matches the visible destination and the hop limit exceeds one. Header processing, when enabled, decrements the visible hop limit.',
       ['iface', 'datapathStage', 'frame', 'isInitialEntry']),
    de('forward-filter', 'routed', 'filtered', 'FORWARD', 'NetfilterAcl.steps',
       'The FORWARD chain or its default verdict allows the packet.', ['datapathStage', 'isInitialEntry']),
    de('esp-out', 'filtered', 'encapsulated', 'Encrypt ESP', 'IpsecXfrm.steps',
       'An outbound policy and an installed SA match. Add an ESP layer before routing the outer packet.', ['datapathStage', 'frame', 'isInitialEntry']),
    de('bypass', 'filtered', 'egressReady', 'Bypass ESP', 'IpsecXfrm.steps',
       'Outbound policy lookup returns no matching policy.', ['datapathStage', 'isInitialEntry']),
    de('route-outer', 'encapsulated', 'egressReady', 'Route outer IP', 'IpRouting.steps',
       'Select a best route for the outer destination.', ['iface', 'datapathStage', 'isInitialEntry']),
    de('wire', 'egressReady', 'received', 'Transmit on link', 'L2Bridge.transmit',
       'A physical link connects the interfaces. The wire checks admit the frame; link paths also require a matching Ethernet encoding.',
       ['iface', 'datapathStage', 'authenticatedInboundPolicies', 'isInitialEntry']),
    de('input-filter', 'ingress', 'localInput', 'INPUT', 'NetfilterAcl.steps',
       'The destination is local and the INPUT chain allows the packet.', ['datapathStage', 'isInitialEntry']),
    de('deliver-ip', 'localInput', 'delivered', 'Deliver IP', 'DeviceDatapath.deliver',
       'A plain IP datagram reaches a security-domain interface and passes the delivery check.', ['datapathStage', 'isInitialEntry']),
    de('route-local', 'localOutput', 'outputRouted', 'Route local IP', 'IpRouting.steps',
       'Select a best route for the locally originated packet.', ['iface', 'datapathStage', 'isInitialEntry']),
    de('output-filter', 'outputRouted', 'filtered', 'OUTPUT', 'NetfilterAcl.steps',
       'The OUTPUT chain or its default verdict allows the packet.', ['datapathStage', 'isInitialEntry']),
    de('bridge-in', 'received', 'egressReady', 'Bridge', 'L2Bridge.steps',
       'A bridge entry selects the outgoing interface. Both link-admission checks pass.', ['iface', 'datapathStage', 'isInitialEntry']),
    de('bridge-out', 'egressReady', 'egressReady', 'Bridge again', 'L2Bridge.steps',
       'Another bridge entry selects an outgoing interface and both link-admission checks pass.', ['iface', 'isInitialEntry']),
    de('l2-out', 'egressReady', 'localOutput', 'Encapsulate L2', 'L2Tunnel.steps',
       'The frame is at a configured virtual interface. Wrap the frame in the Layer 2 tunnel and move to the routing interface.',
       ['iface', 'datapathStage', 'frame', 'ingressIface', 'authenticatedInboundPolicies', 'isInitialEntry']),
    de('l2-in', 'localInput', 'received', 'Decapsulate L2', 'L2Tunnel.steps',
       'The tunnel endpoint and session match. Restore the inner Ethernet frame at the virtual interface.',
       ['iface', 'datapathStage', 'frame', 'authenticatedInboundPolicies', 'isInitialEntry']),
    de('deliver-eth', 'received', 'delivered', 'Deliver Ethernet', 'DeviceDatapath.deliver',
       'A plain Ethernet frame reaches a security-domain interface and passes the delivery check.', ['datapathStage', 'isInitialEntry']),
    de('mac-encrypt', 'tx-control', 'tx-common', 'Encrypt MACsec', 'MacsecSecY.tx',
       'The enabled controlled port selects a transmit association with full encryption. Move the protected frame to the common port.', ['iface', 'frame', 'isInitialEntry']),
    de('mac-protect', 'tx-control', 'tx-common', 'Protect with options', 'MacsecSecY.tx',
       'The transmit association and port settings select MACsec protection with explicit encryption and confidentiality-offset options.', ['iface', 'frame', 'isInitialEntry']),
    de('mac-pass', 'tx-control', 'tx-common', 'Pass unprotected', 'MacsecSecY.tx',
       'The enabled port has protection disabled. Move the frame from the controlled port to the common port.', ['iface', 'isInitialEntry']),
    de('mac-decrypt', 'rx-common', 'rx-control', 'Decrypt MACsec', 'MacsecSecY.rx',
       'The SCI and association number match an installed receive association, and the incoming link check passes. Clear the inbound-policy record.', ['iface', 'frame', 'authenticatedInboundPolicies', 'isInitialEntry']),
    de('mac-validate', 'rx-common', 'rx-control', 'Validate MACsec', 'MacsecSecY.rx',
       'An installed receive association matches the protected frame with options, and the incoming link check passes. Clear the inbound-policy record.', ['iface', 'frame', 'authenticatedInboundPolicies', 'isInitialEntry']),
    de('mac-unchecked', 'rx-common', 'rx-control', 'Pass non-strict', 'MacsecSecY.rx',
       'The port uses non-strict validation. Move to the controlled port and clear the inbound-policy record; the frame stays unchanged.', ['iface', 'authenticatedInboundPolicies', 'isInitialEntry']),
    de('drop', 'any', 'dropped', 'Drop', 'DeviceDatapath.Step.drop',
       'The device relation permits dropping from every stage, including delivered and dropped states.', ['datapathStage', 'isInitialEntry']),
]

def device_facet(id, title, nodes, edges, routes=None, note=''):
    chosen = [deepcopy(e) for e in DEVICE_EDGES if e['id'] in edges]
    chosen.sort(key=lambda e: edges.index(e['id']))
    for e in chosen:
        if routes and e['id'] in routes:
            e['route'], e['labelPos'] = routes[e['id']]
    return dict(id=id,title=title,nodes=nodes,edges=chosen,note=note)

FACETS = [
 device_facet('ip', 'IP forwarding', [dn('received',35,70),dn('ingress',295,70),dn('routed',555,70),dn('filtered',815,70),dn('encapsulated',815,315),dn('egressReady',295,315)],
 ['receive','esp-in','route-transit','forward-filter','esp-out','route-outer','bypass','wire'], {
 'receive': ('M223 90 L295 90',[259,48]), 'esp-in':('M223 126 L295 126',[259,166]),
 'route-transit':('M483 107 L555 107',[519,48]),'forward-filter':('M743 107 L815 107',[779,48]),
 'esp-out':('M909 144 L909 315',[909,238]),'route-outer':('M815 352 L483 352',[648,332]),
 'bypass':('M860 144 C860 235 390 235 390 315',[618,230]),
 'wire':('M295 352 L129 352 L129 144',[130,269])}, 'Each box groups states by datapathStage. The interface and packet can also change.'),
 device_facet('local', 'Local input & output', [dn('received',35,65),dn('ingress',295,65),dn('localInput',555,65),dn('delivered',815,65),dn('localOutput',165,300),dn('outputRouted',425,300),dn('filtered',685,300)],
 ['receive','input-filter','deliver-ip','route-local','output-filter'], note='The filtered state continues through the IP forwarding diagram. Drop is available from every stage.'),
 device_facet('l2', 'Layer 2 & tunnels', [dn('received',35,70),dn('egressReady',425,70),dn('localOutput',815,70),dn('localInput',35,315),dn('delivered',425,315)],
 ['bridge-in','bridge-out','l2-out','l2-in','deliver-eth'], {
 'bridge-in':('M223 107 L425 107',[324,86]),'bridge-out':('M465 70 C465 6 565 6 565 70',[515,16]),
 'l2-out':('M613 107 L815 107',[714,86]),'l2-in':('M129 315 L129 144',[130,242]),
 'deliver-eth':('M223 129 C350 175 355 310 425 340',[346,243])},
 'Local output and input connect to the IP diagrams. Physical transmission appears in IP forwarding.'),
 device_facet('mac', 'MACsec ports', [dn('tx-control',65,90,'Controlled port','.egressReady'),dn('tx-common',725,90,'Common port','.egressReady'),dn('rx-common',65,315,'Common port','.received'),dn('rx-control',725,315,'Controlled port','.received')],
 ['mac-encrypt','mac-protect','mac-pass','mac-decrypt','mac-validate','mac-unchecked'], {
 'mac-encrypt':('M253 100 C360 20 620 20 725 100',[490,45]),
 'mac-protect':('M253 127 L725 127',[490,113]),
 'mac-pass':('M253 154 C360 230 620 230 725 154',[490,208]),
 'mac-decrypt':('M253 325 C360 247 620 247 725 325',[490,270]),
 'mac-validate':('M253 352 L725 352',[490,338]),
 'mac-unchecked':('M253 379 C360 457 620 457 725 379',[490,433])},
 'MACsec changes the interface and sometimes the frame. The processing stage stays the same.'),
 device_facet('drop','Drop',[node('any','Any stage','Including delivered or dropped',95,160,285,100,'tunnel',source=DEVICE_STATE),dn('dropped',740,173)],['drop']),
]
system('tunnel','device','The packet moves through processing stages','DeviceDatapath.lts',
       'Routing, filtering, IPsec, MACsec and Layer 2 forwarding update one shared packet state.',
       'TunnelForwardingState',DEVICE_STATE,DEVICE_FIELDS,[],[],facets=FACETS)

standard_fields = [field('deviceState','TunnelForwardingState','tunnel',DEVICE_STATE,DEVICE_FIELDS),
                   field('ifacePresent','Current interface belongs to ifaces','standard'),
                   field('source','Optional request + encoded datagram','standard')]
system('standard','deployment','A deployment records accepted device steps','Requirements.StandardDataPlaneBridge.lts',
       'The bridge keeps the source record while the embedded device state advances.',
       'StandardDataPlaneBridge.State','Requirements.StandardDataPlaneBridge.State',standard_fields,
       two_nodes('Before','After','deviceState = s','deviceState = s′','standard'),[
       rule('accepted','Accepted device step','Requirements.StandardDataPlaneBridge.lts',
            'The operation joins the recorded endpoints, preserves source, and satisfies the device step plus the required decryption and validation key checks.',
            'deviceState: s\nsource: r','deviceState: s′\nsource: r',['deviceState','ifacePresent'])],
       refs=[ref('Compliance.DeviceExecutionBinding.AcceptedStep'),ref('Requirements.StandardDataPlaneBridge.model'),ref('Compliance.ForwardingModel')])

system('scope','deployment','Keep both ends of a step inside a scope','SubgraphScopedTraces.within',
       'The caller chooses the state predicate that defines the scope.', 'S','SubgraphScopedTraces.within',
       [field('S','State from the supplied transition system','generic')],
       two_nodes('In scope','In scope','scope(s)','scope(s′)','generic'),[
       rule('inside','Underlying step','SubgraphScopedTraces.within','Both endpoints satisfy scope, and the supplied transition system admits the action.','s in scope','s′ in scope')])

for id,title,symbol,why in [
 ('transit','Keep the actions allowed for Black transit','MultiProtocolForwarding.BlackTransit.transit',
  'The IPsec-only device admits the step. TransitAction keeps receive, route, filter, bypass, transmit, bridge and drop actions.'),
 ('sourceguard','Check the source after each device step','GuardedResponseNetwork.network',
  'The IPsec-only device admits the step. If the resulting state has a visible IP header at an active stage, the source guards for its ingress owner must allow the packet.'),
 ('boundary','Follow steps inside one encryption component','Requirements.mixedTunnelBoundary',
  'The device admits the step, and both interfaces belong to the chosen component. Entry and exit predicates identify longer paths across the component.')]:
    system(id,'deployment',title,symbol, 'The view keeps the device state and restricts which steps are allowed.',
           'TunnelForwardingState',DEVICE_STATE,DEVICE_FIELDS,two_nodes('Device state','Device state','s','s′','tunnel'),[
           rule('restricted','Device step + check',symbol,why,'s','s′')],
           refs=[ref('MultiProtocolForwarding.BlackTransit.TransitAction')] if id=='transit' else
                [ref('GuardedResponseNetwork.RequiresIpsecPolicyMatch')] if id=='sourceguard' else [ref('SubgraphScopedTraces.within')])

OVERLAY_FIELDS=[field('zone','Red / Gray / Black / deviceLocal','overlay'),field('location','Current node','overlay'),
                field('level','Classification and controls','overlay','SecurityLevel'),field('tunnelStack','Outer tunnel first','overlay','TunnelHeader')]
overlay_nodes=[node('red','Red','No tunnel',45,175,220,110,'overlay',fields=['[]']),
               node('gray','Gray','One tunnel',410,175,220,110,'overlay',fields=['[i]']),
               node('black','Black','Two tunnels',775,175,220,110,'overlay',fields=['[o, i]'])]
overlay_edges=[
 edge('inner-encrypt','red','gray','Inner encrypt','TwoLayerOverlay.Step.innerEncrypt','An inner peer exists and the source security level matches. Push the inner tunnel.','Red · []','Gray · [inner]','M265 195 L410 195',[338,171],['zone','tunnelStack']),
 edge('inner-decrypt','gray','red','Inner decrypt','TwoLayerOverlay.Step.innerDecrypt','The packet is at the inner tunnel destination; the inner peer and destination level match.','Gray · [i]','Red · []','M410 265 L265 265',[338,303],['zone','tunnelStack']),
 edge('outer-encrypt','gray','black','Outer encrypt','TwoLayerOverlay.Step.outerEncrypt','An outer peer exists and the inner/outer protocol pairing is allowed.','Gray · [i]','Black · [outer, i]','M630 195 L775 195',[703,171],['zone','tunnelStack']),
 edge('outer-decrypt','black','gray','Outer decrypt','TwoLayerOverlay.Step.outerDecrypt','The top tunnel is an outer tunnel. The packet is at its destination and the outer peer matches.','Black · [o, i]','Gray · [i]','M775 265 L630 265',[703,303],['zone','tunnelStack']),
 edge('gray-transit','gray','gray','Gray transit','TwoLayerOverlay.Step.grayTransit','A link connects locations a and b. Keep the tunnel stack and security level.','location: a','location: b','M455 175 C395 35 640 35 575 175',[520,63],['location']),
 edge('black-transit','black','black','Black transit','TwoLayerOverlay.Step.blackTransit','A link connects locations a and b. Keep both tunnels and the security level.','location: a','location: b','M820 175 C760 35 1005 35 940 175',[885,63],['location']),
]
system('overlay','overlay','Add protection before crossing each zone','TwoLayerOverlay.Step',
       'Encryption changes the tunnel stack; transit changes the location. The security level stays fixed.',
       'TwoLayerOverlay.State','TwoLayerOverlay.State',OVERLAY_FIELDS,overlay_nodes,overlay_edges,
       note='i and o denote stored tunnel headers. The zone value deviceLocal has no transition rule.',
       refs=[ref('TwoLayerOverlay.MapsToOverlayStep'),ref('TwoLayerOverlay.underlay_path_maps_to_overlay_path')])

system('stutter','fragments','Hide a step that leaves the logical state unchanged','Fragmentation.stuttering',
       'An unlabelled step keeps the same state; a labelled step follows the supplied system.',
       'S','Fragmentation.stuttering',[field('S','Underlying logical state','generic')],
       [node('s','Logical state','s',100,160,240,105,'generic'),node('t','Logical state','s′',700,160,240,105,'generic')],[
       edge('idle','s','s','Idle · none','Fragmentation.stuttering','The action is none, so before and after are equal.','s','s','M155 160 C110 30 330 30 285 160',[220,52]),
       edge('move','s','t','Underlying action','Fragmentation.stuttering','The supplied system admits the labelled step.','s','s′')])

fragment_fields=[field('header','Datagram header','segmented','Fragmentation.PayloadFragment'),field('offset','Byte offset','segmented'),field('bytes','Fragment contents','segmented')]
for id, symbol, state, sentence in [
 ('segmented','Fragmentation.segmented','Fragmentation.SegmentedState','All pieces share one logical packet position.'),
 ('distributed','Fragmentation.distributed','Fragmentation.DistributedState','Each piece carries its own logical position, so one fragment can move at a time.')]:
    dist=id=='distributed'
    prefix='Fragmentation.DistributedStep' if dist else 'Fragmentation.SegmentedStep'
    fields=([field('whole','One logical state','generic'),field('pieces','List of position + fragment',id,state,[field('position','Underlying logical state','generic'),field('fragment','Header · offset · bytes',id,'Fragmentation.PayloadFragment')])]
            if dist else [field('logical','Underlying logical state','generic'),field('fragments','None, or a list of pieces',id,'Fragmentation.SegmentedState',fragment_fields)])
    nodes=[node('whole','Whole packet','logical state s',70,160,270,110,id,fields=['No stored pieces']),node('pieces','Fragmented', 'One position per piece' if dist else 'One shared position',700,160,270,110,id,fields=['(s₁, f₁)  (s₂, f₂) …' if dist else 's · [f₁, f₂, …]'])]
    edges=[
     edge('packet','whole','whole','Move packet',prefix+'.packet','The underlying transition system admits the packet move.','s','s′','M120 160 C65 25 345 25 290 160',[205,51],['logical' if not dist else 'whole']),
     edge('split','whole','pieces','Fragment',prefix+'.fragment','The pieces have matching headers and contiguous offsets, and concatenate to the encoded packet bytes.','Whole at s','Pieces at s','M340 185 L700 185',[520,163],['fragments' if not dist else 'pieces']),
     edge('move','pieces','pieces','Move one piece' if dist else 'Move all pieces',prefix+('.movePiece' if dist else '.moveFragments'),'The underlying move preserves the encoded header and bytes. '+('Only the selected piece changes position.' if dist else 'The shared logical position advances.'),'(s, piece)' if dist else 's · pieces','(s′, piece)' if dist else 's′ · pieces','M750 160 C695 25 975 25 920 160',[835,51],['pieces' if dist else 'logical']),
     edge('join','pieces','whole','Reassemble',prefix+'.reassemble',('All pieces are at the same logical state. ' if dist else '')+'ValidPieces checks the header, offsets and reconstructed bytes.','Valid pieces at s','Whole at s','M700 250 L340 250',[520,292],['fragments' if not dist else 'whole'])]
    system(id,'fragments','Fragments move '+('independently' if dist else 'together'),symbol,sentence,state.split('.')[-1],state,fields,nodes,edges,
           refs=[ref('Fragmentation.ValidPieces')])

system('buffer','fragments','Collect the fragments available for reassembly','ReassemblyOrigins.lts',
       'The state is the received-fragment list. The separate assemble function reads that list.',
       'List PayloadFragment','ReassemblyOrigins.lts',[field('fragments','Ordered list of received pieces','buffer','Fragmentation.PayloadFragment',fragment_fields)],
       two_nodes('Buffer','Buffer after a step','[f₁, f₂, …]','[ … ]','buffer'),[
       rule('receive','Receive','ReassemblyOrigins.BufferStep.receive','The caller’s piece-admission predicate accepts the new fragment.','[f₁, f₂]','[f₁, f₂, f₃]',['fragments']),
       rule('discard','Discard','ReassemblyOrigins.BufferStep.discard','Every retained fragment already occurs in the old buffer. This membership check permits reordering and repeated occurrences.','[f₁, f₂]','Retained fragments',['fragments']),
       rule('clear','Clear','ReassemblyOrigins.BufferStep.clear','Clear the fragment list.','[f₁, f₂]','[]',['fragments'])],refs=[ref('ReassemblyOrigins.assemble')])

system('authenticated','fragments','Accept a message after assembly and authentication','AuthenticatedReassembly.lts',
       'The state keeps published messages, received fragments, and accepted plaintext results.',
       'ReassemblyState','AuthenticatedReassembly.ReassemblyState',[
       field('published','Messages available to authenticate against','authenticated'),field('fragments','Received wire fragments','authenticated'),field('accepted','Decoded messages','authenticated')],
       two_nodes('Before','After','published · fragments · accepted','Updated record','authenticated'),[
       rule('publish','Publish','AuthenticatedReassembly.ReassemblyStep.publish','The producer predicate accepts the message.','published = P','published = P ++ [message]',['published']),
       rule('receive','Receive','AuthenticatedReassembly.ReassemblyStep.receive','Append a wire fragment to the buffer.','fragments = F','fragments = F ++ [fragment]',['fragments']),
       rule('discard','Discard','AuthenticatedReassembly.ReassemblyStep.discard','Retain an ordered sublist of fragments.','fragments = F','fragments = retained',['fragments']),
       rule('clear','Clear','AuthenticatedReassembly.ReassemblyStep.clear','Clear only the fragment buffer.','fragments = F','fragments = []',['fragments']),
       rule('accept','Accept','AuthenticatedReassembly.ReassemblyStep.accept','Assembly succeeds and the authentication predicate accepts the decoded result against the published messages.','fragments = F\naccepted = A','fragments = []\naccepted = A ++ [decoded]',['fragments','accepted'])],refs=[ref('ReassemblyOrigins.assemble')])

BYTE_FIELDS=[field('packets','List of PacketBytes records','bytes','ByteFlows.PacketBytes',[
    field('state','Underlying network state','generic'),field('bytes','Payload byte list','bytes')])]
BYTE_RULES=[
 rule('inject','Inject','ByteFlows.ByteFlowStep.inject','Every new byte satisfies the caller’s origin predicate at the chosen state.','Packets P','P ++ [(s, [a,b,c])]',['packets']),
 rule('network','Network move','ByteFlows.ByteFlowStep.network','One packet takes a step in the supplied network; its bytes and the other packets stay in place.','P + [(s, bytes)] + Q','P + [(s′, bytes)] + Q',['state']),
 rule('split','Split','ByteFlows.ByteFlowStep.split','The chunks concatenate to the original byte list. Each chunk inherits the same network state.','[(s, [a,b,c,d])]','[(s,[a,b]), (s,[c,d])]',['packets','bytes']),
 rule('assemble','Assemble','ByteFlows.ByteFlowStep.assemble','A nonempty group of packets is compatible with the resulting network state. Concatenate their bytes.','[(s₁,[a,b]), (s₂,[c,d])]','[(s′, [a,b,c,d])]',['packets','state','bytes']),
 rule('copy','Copy bytes','ByteFlows.ByteFlowStep.copy','The packet is present and each selected byte occurs in its byte list. Append a new record at the same state.','P containing (s, bytes)','P ++ [(s, selected)]',['packets']),
 rule('discard','Discard packets','ByteFlows.ByteFlowStep.discard','Retain an ordered sublist of packet records.','Packets P','Retained records',['packets']),
 rule('permute','Reorder packets','ByteFlows.ByteFlowStep.permute','Reorder the same packet records.','[p₁, p₂, p₃]','[p₃, p₁, p₂]',['packets'])]
system('bytes','bytes','Track a collection of packets and their bytes','ByteFlows.lts',
       'Each packet pairs a network state with a byte list. One step changes the collection.',
       'List (PacketBytes S B)','ByteFlows.PacketBytes',BYTE_FIELDS,
       two_nodes('Packet collection','Packet collection','Before','After','bytes'),BYTE_RULES)

system('bytepath','bytes','Follow one byte through network and assembly steps','PayloadByteOriginPath.lts',
       'The state is the underlying network state. The chosen byte is a parameter of the origin proof.',
       'S','PayloadByteOriginPath.lts',[field('S','Underlying network state','generic')],two_nodes('Network state','Network state','s','s′','generic'),[
       rule('network','Network move','PayloadByteOriginPath.ByteOriginStep.network','The supplied network admits the action.','s','s′'),
       rule('assemble','Assembly move','PayloadByteOriginPath.ByteOriginStep.assemble','The caller’s assembly relation connects the two network states.','s','s′')],refs=[ref('PayloadByteOriginPath.every_byte_has_source_path')])

REPLY_FIELDS=[field('network','Underlying state','generic'),field('generated','Source state + kind + reply header','replies'),field('routed','Source + kind + header + output interface','replies'),field('consumed','No stored packet','replies')]
reply_nodes=[node('network','Network','network(s)',65,80,240,100,'generic'),node('generated','Reply generated','source · kind · header',410,80,240,100,'replies'),node('routed','Reply routed','source · kind · header · iface',755,80,240,100,'replies'),node('any','Any reply state','network / generated / routed / consumed',150,335,380,76,'replies'),node('consumed','Consumed','No packet',755,335,240,76,'replies')]
reply_edges=[
 edge('network','network','network','Network move','KernelResponses.ReplyStep.network','The supplied network admits a step. Keep the network constructor around the new state.','network(s)','network(s′)','M110 80 C70 0 300 0 260 80',[185,20]),
 edge('generate','network','generated','Generate','KernelResponses.ReplyStep.generate','Generation is enabled at the source and the reply header uses ICMP or ICMPv6.','network(source)','generated(source, kind, header)'),
 edge('route','generated','routed','Route','KernelResponses.ReplyStep.route','The configured reply-routing relation selects an output interface.','generated(source, kind, header)','routed(source, kind, header, iface)'),
 edge('emit','routed','network','Emit','KernelResponses.ReplyStep.emit','The OUTPUT rules allow the reply and the selected interface is not loopback. The configured emit function constructs the next network state.','routed(source, kind, header, iface)','network(emit(source, header, iface))','M875 180 L875 260 L185 260 L185 180',[530,285]),
 edge('consume','any','consumed','Consume','KernelResponses.ReplyStep.consume','Any reply state can become consumed, including an already consumed state.','Any ReplyState','consumed')]
system('replies','replies','Generate a reply, choose its route, then emit it','KernelResponses.lts',
       'Reply states retain the original packet state while the device prepares the reply.',
       'ReplyState S','KernelResponses.ReplyState',REPLY_FIELDS,reply_nodes,reply_edges)

system('retained','replies','Keep earlier states available for later replies','HistoricalResponses.lts',
       'A network step saves the old state. Selecting a saved state makes that state current again.',
       'ReplyHistoryState S','HistoricalResponses.ReplyHistoryState',[
       field('current','Current underlying state','generic'),field('retained','List of saved underlying states','generic')],
       two_nodes('Before','After','current · retained','current′ · retained′','retained'),[
       rule('network','Network move','HistoricalResponses.ReplyHistoryStep.network','Take an underlying step and prepend the old current state to the retained list.','current: s\nretained: H','current: s′\nretained: s :: H',['current','retained']),
       rule('select','Select retained','HistoricalResponses.ReplyHistoryStep.select','The selected state occurs in the retained list. The list stays unchanged.','current: s\nretained: H','current: saved\nretained: H',['current'])])


def specialize(id, base, group, title, symbol, sentence, fields, state_name, state_source, note):
    s=deepcopy(SYSTEMS[base])
    s.update(id=id,group=group,title=title,symbol=symbol,source=ref(symbol),sentence=sentence,
             fields=fields,stateName=state_name,stateSource=ref(state_source),color=COLORS[id],base=base,note=note)
    SYSTEMS[id]=s
    return s

specialize('tbytes','bytes','bytes','Carry packet bytes through the device datapath','MultiProtocolForwarding.ByteFlow.lts',
           'The packet-collection rules use DeviceDatapath for each network move.',
           [field('packets','List of PacketBytes records','bytes','ByteFlows.PacketBytes',[
               field('state','TunnelForwardingState','tunnel',DEVICE_STATE),field('bytes','Payload bytes','bytes')])],
           'List (PacketBytes TunnelForwardingState B)','ByteFlows.PacketBytes',
           'Assembly requires received states at the same interface, an unprotected input body, and a plain IP or Ethernet output body.')
specialize('tbytepath','bytepath','bytes','Follow one byte through nested tunnels','MultiProtocolForwarding.payloadByteOriginPath',
           'Network moves use DeviceDatapath; assembly moves use PlainByteAssembly.',DEVICE_FIELDS,
           'TunnelForwardingState',DEVICE_STATE,
           'Assembly requires received states at the same interface, an unprotected input body, and a plain output body.')
for n in SYSTEMS['tbytepath']['nodes']: n['origin']='tunnel'
specialize('replybytes','bytes','replies','Track packet bytes while replies are generated','ResponseByteFlows.lts',
           'The packet collection uses KernelResponses for its network moves.',
           [field('packets','List of PacketBytes records','bytes','ByteFlows.PacketBytes',[
               field('state','ReplyState S','replies','KernelResponses.ReplyState'),field('bytes','Payload bytes','bytes')])],
           'List (PacketBytes (ReplyState S) B)','ByteFlows.PacketBytes',
           'Injection and assembly are permitted only in network reply states.')
specialize('replypath','bytepath','replies','Follow one byte through IP forwarding and replies','ByteProtectionEvents.lts',
           'Network moves use KernelResponses over the IPsec-only device configuration.',REPLY_FIELDS,
           'ReplyState TunnelForwardingState','KernelResponses.ReplyState',
           'Assembly connects network reply states through PlainByteAssembly.')
for n in SYSTEMS['replypath']['nodes']: n['origin']='replies'; n['sub']='ReplyState'

for id,symbol,prefix,delivery in [('protection','Requirements.Msc.ProtectionLayerStep.lts','Requirements.Msc.ProtectionLayerStep',False),('delivery','Requirements.Msc.DeliveryLayerStep.lts','Requirements.Msc.DeliveryLayerStep',True)]:
    es=[
      edge('encrypt','layers','push','Encrypt',prefix+'.encrypt','Prepend the event’s tunnel ID to the tracked stack.','layers','tunnel :: layers','M335 173 L705 173',[520,150],['layers']),
      edge('decrypt','push','layers','Decrypt',prefix+'.decrypt','The event names the tunnel at the top of the tracked stack. Remove that tunnel.','tunnel :: layers','layers','M705 248 L335 248',[520,290],['layers']),
      edge('transmit','layers','layers','Transmit',prefix+'.transmit','The transmitted event reports exactly the current tracked stack.','layers','layers','M120 145 C65 25 335 25 280 145',[200,52]),
      edge('receive','push','push','Receive',prefix+'.receive','The received event reports exactly the current tracked stack.','layers','layers','M760 145 C705 25 975 25 920 145',[840,52]),
      edge('neutral','layers','layers','Other events',prefix+'.neutral',('Events other than encrypt, decrypt, transmit, receive and deliver leave the stack unchanged.' if delivery else 'Events other than encrypt, decrypt, transmit and receive leave the stack unchanged.'),'layers','layers','M120 265 C65 410 335 410 280 265',[200,385]),
    ]
    if delivery: es.append(edge('deliver','push','push','Deliver',prefix+'.deliver','The delivery event reports exactly the tracked stack.','layers','layers','M760 265 C705 410 975 410 920 265',[840,385]))
    system(id,'events','Check the tunnel stack '+('at delivery' if delivery else 'in the event history'),symbol,
           'For one selected payload, encryption pushes a tunnel and decryption removes the top tunnel.',
           'List String',prefix,[field('layers','Tunnel IDs, outermost first',id)],
           [node('layers','Current layers','layers',65,145,270,120,id,fields=['[ … ]']),node('push','One more layer','tunnel :: layers',705,145,270,120,id,fields=['[tunnel, …]'])],es,
           note='Receive, transmit and other-event loops apply to every stack. '+('Delivery also checks the reported stack.' if delivery else 'Delivery is one of the events that leave this stack unchanged.'))

system('guard','events','Remember whether inbound decryption is still due','Requirements.Msc.inboundProtectionGuard',
       'A selected receive creates a pending obligation. A matching decryption can clear the obligation.',
       'Option PendingInboundProtection','Requirements.Msc.PendingInboundProtection',[
       field('none','No pending obligation','guard'),field('some','Component + received tunnel IDs','guard')],
       [node('none','Nothing pending','none',65,160,270,115,'guard'),node('some','Decryption pending','some { component, layers }',705,160,270,115,'guard')],[
       edge('receive','none','some','Selected receive','Requirements.Msc.InboundProtectionGuardStep.receiveProtected','The target function selects a component for the received payload and interface.','none','some(component, layers)','M335 185 L705 185',[520,162]),
       edge('decrypt','some','none','Matching decrypt','Requirements.Msc.InboundProtectionGuardStep.decrypt','The configured tunnel has the chosen layer and receiver, and appears in the pending layers.','some(component, layers)','none','M705 250 L335 250',[520,293]),
       edge('transmit','none','none','Transmit','Requirements.Msc.InboundProtectionGuardStep.transmit','Transmission is admitted only with no pending obligation.','none','none','M120 160 C65 25 335 25 280 160',[200,50]),
       edge('other','some','some','Other events','Requirements.Msc.InboundProtectionGuardStep.neutral','Events other than receive and transmit can leave the obligation unchanged. A decryption may also take this neutral rule.','pending','pending','M760 160 C705 25 975 25 920 160',[840,50]),
       edge('receive-other','some','some','Unselected receive','Requirements.Msc.InboundProtectionGuardStep.receiveOther','The target function selects no component. Keep the current obligation.','pending','pending','M760 275 C705 415 975 415 920 275',[840,389]),
       ],note='The other-event and unselected-receive rules apply to both pending states.')

system('admission','events','Require a matching earlier event before admission','Admission.lts',
       'The caller chooses which events need a prerequisite and which earlier events satisfy that requirement.',
       'List Event','Admission.lts',[field('history','Recorded events, newest first','admission')],
       two_nodes('History','History after admission','H','event :: H','admission'),[
       rule('record','Record event','Admission.AdmissionStep.record','If trigger(event) holds, an earlier event in H must satisfy prerequisite(prior, event).','H','event :: H',['history'])])

system('scheduler','scheduler','Attempt one padded transmission at each due tick','CoverTraffic.lts',
       'Arrivals update the queue. A due tick records an attempt and schedules the next deadline.',
       'SchedulerState','CoverTraffic.SchedulerState',[
       field('queue','Packets waiting to send','scheduler'),field('attempts','Time · size · success for each attempt','scheduler','CoverTraffic.Attempt'),
       field('deadlineNs','Next permitted tick time','scheduler'),field('sequence','Record sequence number','scheduler')],
       two_nodes('Before','After','queue · attempts · deadline · sequence','Updated scheduler','scheduler'),[
       rule('arrival','Packet arrival','CoverTraffic.SchedulerStep.arrive','Enqueue a nonempty packet if the packet fits and the queue has room. Otherwise the queue stays unchanged.','queue: Q','queue: enqueue(Q, packet)',['queue']),
       rule('tick','Due tick','CoverTraffic.SchedulerStep.tick','The deadline has passed, completion is no earlier than the tick, and the next sequence number fits in 64 bits. Remove the queue head even if the attempt fails; an empty queue produces a cover record.','Q · A · deadline · seq','tail(Q) · attempt :: A\nnextDeadline · seq + 1',['queue','attempts','deadlineNs','sequence'])],
       refs=[ref('CoverTraffic.nextDeadline'),ref('CoverTraffic.paddedBytes')])

SOURCE_FILES = {
 'DeviceDatapath':'TDN/Models/DeviceDatapath.lean',
 'IpRouting.steps':'TDN/Models/Datapath/IpStages.lean',
 'NetfilterAcl.steps':'TDN/Models/Datapath/IpStages.lean',
 'IpsecXfrm.steps':'TDN/Models/Datapath/IpStages.lean',
 'L2Bridge':'TDN/Models/Datapath/L2Bridge.lean',
 'L2Tunnel':'TDN/Models/Datapath/L2Tunnel.lean',
 'MacsecSecY':'TDN/Models/Datapath/MacsecSecY.lean',
 'MultiProtocolForwarding.TunnelForwardingState':'TDN/Models/Datapath/State.lean',
 'MultiProtocolForwarding.ipsecOnly':'TDN/Models/MultiProtocolEncapPreservation.lean',
 'DataPlaneForwarding.DatapathStage':'TDN/Models/IpForwardingTables.lean',
 'LayeredFrame':'TDN/Models/NestedTunnelFrame.lean',
 'Requirements.StandardDataPlaneBridge':'TDN/Requirements/StandardDataPlaneBridge.lean',
 'Compliance':'TDN/Models/ForwardingModel.lean',
 'SubgraphScopedTraces':'TDN/Models/SubgraphScopedTraces.lean',
 'MultiProtocolForwarding.BlackTransit':'TDN/Models/BlackTransitPayloadOpacity.lean',
 'GuardedResponseNetwork':'TDN/Models/SourceGuardedAutoReplyNetwork.lean',
 'Requirements.mixedTunnelBoundary':'TDN/Requirements/HybridIpsecMacsecTunnelBoundaries.lean',
 'TwoLayerOverlay':'TDN/Requirements/TwoLayerOverlayArchitecture.lean',
 'SecurityLevel':'TDN/Requirements/TwoLayerOverlayArchitecture.lean',
 'TunnelHeader':'TDN/Requirements/TwoLayerOverlayArchitecture.lean',
 'Fragmentation':'TDN/Models/DatagramFragmentationAndSimulation.lean',
 'Fragmentation.Distributed':'TDN/Models/MultiPathFragmentForwarding.lean',
 'Fragmentation.distributed':'TDN/Models/MultiPathFragmentForwarding.lean',
 'ReassemblyOrigins':'TDN/Models/ReassemblyBufferDomainSafety.lean',
 'AuthenticatedReassembly':'TDN/Models/AuthenticatedCiphertextReassembly.lean',
 'ByteFlows':'TDN/Models/MultiPacketByteFlows.lean',
 'PayloadByteOriginPath':'TDN/Models/PayloadByteOriginPath.lean',
 'MultiProtocolForwarding.ByteFlow':'TDN/Models/MultiProtocolByteFlows.lean',
 'MultiProtocolForwarding.payloadByteOriginPath':'TDN/Models/MultiProtocolByteFlows.lean',
 'MultiProtocolForwarding.PlainByteAssembly':'TDN/Models/MultiProtocolByteFlows.lean',
 'KernelResponses':'TDN/Models/KernelGeneratedReplies.lean',
 'HistoricalResponses':'TDN/Models/DelayedPacketReplySafety.lean',
 'ResponseByteFlows':'TDN/Models/ByteFlowsWithKernelReplies.lean',
 'ByteProtectionEvents':'TDN/Models/BytePathEncryptionEvents.lean',
 'Requirements.Msc.Protection':'TDN/Requirements/ProtectionLayerEventTrace.lean',
 'Requirements.Msc.Delivery':'TDN/Requirements/DeliveredPayloadLayers.lean',
 'Requirements.Msc.delivery_layer_step_tracks_protection':'TDN/Requirements/DeliveredPayloadLayers.lean',
 'Requirements.Msc.PendingInboundProtection':'TDN/Requirements/InboundProtectionEventGuard.lean',
 'Requirements.Msc.Inbound':'TDN/Requirements/InboundProtectionEventGuard.lean',
 'Requirements.Msc.inbound':'TDN/Requirements/InboundProtectionEventGuard.lean',
 'Admission':'TDN/Models/PrerequisiteEventHistory.lean',
 'CoverTraffic':'TDN/Models/ConstantRateCoverTraffic.lean',
}

LABELS = {
 'tunnel':'Device datapath','standard':'Standard bridge','scope':'Scope restriction','transit':'Black transit',
 'sourceguard':'Source guard','boundary':'Tunnel boundary','overlay':'Two-layer overlay',
 'stutter':'Stuttering','segmented':'Shared position','distributed':'Independent fragments',
 'buffer':'Fragment buffer','authenticated':'Authenticated assembly','bytes':'Packet collection',
 'bytepath':'One-byte path','tbytes':'Device packet collection','tbytepath':'Device byte path',
 'replies':'Kernel replies','retained':'Saved states','replybytes':'Reply packet collection','replypath':'Reply byte path',
 'protection':'Protection layers','delivery':'Delivery layers','guard':'Inbound guard','admission':'Prerequisite history',
 'scheduler':'Cover scheduler','model':'ForwardingModel','components':'Protocol components','underlay':'Detailed transition system',
 'valid':'ValidPieces','generic':'Supplied transition system',
}
MAPS={}


def mn(id,x,y,w=235,h=100,sub=None,source=None):
    sys=SYSTEMS.get(id)
    return node(id,LABELS.get(id,id),sub or (sys['symbol'].replace('Requirements.','').replace('MultiProtocolForwarding.','') if sys else ''),
                x,y,w,h,id if id in COLORS else 'generic',source=source or (sys['symbol'] if sys else None),target=id if sys else None)


def me(id,a,b,label,source,why,route=None,lp=None,dashed=False):
    e=edge(id,a,b,label,source,why,route=route,labelPos=lp)
    e['dashed']=dashed
    return e


def mapof(id,title,sentence,nodes,edges,height=490):
    MAPS[id]=dict(id=id,title=title,sentence=sentence,nodes=nodes,edges=edges,height=height)

mapof('overview','One device state connects the protocol rules',
      'The standard bridge turns accepted device operations into a forwarding model and its event history.',[
      mn('components',40,60,sub='Route · filter · ESP\nMACsec · bridge · L2 tunnel',source='DeviceDatapath.nextStates'),
      mn('tunnel',405,60,sub='Shared packet state'),mn('standard',770,60,sub='Device state + source record'),
      mn('protection',405,330,sub='Track the payload’s tunnel layers'),
      mn('model',770,330,sub='lts + initial + events',source='Compliance.ForwardingModel'),
      mn('boundary',40,330,sub='Device steps inside a component')],[
      me('components-device','components','tunnel','Supply steps','DeviceDatapath.nextStates','The device combines the successor lists from the protocol components with receive, deliver and drop.'),
      me('device-bridge','tunnel','standard','Accepted steps','Compliance.DeviceExecutionBinding.AcceptedStep','The bridge admits device steps with the required IPsec and MACsec key checks.'),
      me('bridge-model','standard','model','Supplies lts','Requirements.StandardDataPlaneBridge.model','ForwardingModel stores the transition system supplied by the standard bridge. Its state type is the bridge state.','M887 160 L887 330',[887,255]),
      me('model-events','model','protection','Provides events','Requirements.Msc.deployment_events_follow_layers','For an aligned model and an allowed execution, the proof follows the selected payload’s events through the protection-layer transition system.','M770 380 L640 380',[705,356],True),
      me('device-boundary','tunnel','boundary','Restrict to a component','Requirements.mixedTunnelBoundary','Keep only device steps whose before and after interfaces belong to the chosen component.','M465 160 C465 245 157 245 157 330',[300,262])])

mapof('deployment','Keep the same state; add a condition to the step',
      'These views reuse the device’s packet state. Scope restriction also works with any supplied transition system.',[
      mn('tunnel',35,200,sub='TunnelForwardingState'),mn('transit',420,40,sub='Allowed transit actions'),
      mn('sourceguard',420,220,sub='Source check on the result'),mn('boundary',420,400,sub='Both interfaces in one component'),
      mn('scope',800,400,sub='Predicate at both endpoints')],[
      me('transit','tunnel','transit','Filter actions','MultiProtocolForwarding.BlackTransit.transit','Uses DeviceDatapath with ipsecOnly and keeps actions selected by TransitAction.','M270 225 C340 225 340 90 420 90',[335,134]),
      me('guard','tunnel','sourceguard','Check source','GuardedResponseNetwork.network','Uses DeviceDatapath with ipsecOnly and checks RequiresIpsecPolicyMatch on the result.'),
      me('boundary','tunnel','boundary','Keep component','Requirements.mixedTunnelBoundary','Both endpoints must have the selected component as interface owner.','M270 275 C340 275 340 450 420 450',[335,378]),
      me('scope','scope','boundary','Supplies restriction','Requirements.mixedTunnelBoundary','mixedTunnelBoundary instantiates within with the component-ownership predicate.','M800 450 L655 450',[727,378])],540)

mapof('overlay','A detailed path needs a checked mapping to the overlay',
      'The caller supplies the state mapping and proves that every detailed step maps to an overlay step.',[
      mn('underlay',80,150,310,130,sub='Caller-supplied state and step',source='TwoLayerOverlay.MapsToOverlayStep'),
      mn('overlay',690,150,310,130,sub='Zone · location · level · tunnels')],[
      me('mapping','underlay','overlay','Checked state mapping','TwoLayerOverlay.MapsToOverlayStep','MapsToOverlayStep is a premise: each supplied detailed step must map to an allowed overlay step. The path theorem lifts that premise to finite paths.',dashed=True)])

mapof('fragments','Reuse the packet step while adding fragment state',
      'Fragmentation reuses an underlying network. Authenticated assembly reuses the fragment-assembly function.',[
      mn('valid',30,55,sub='Header · offsets · byte contents',source='Fragmentation.ValidPieces'),
      mn('segmented',415,55,sub='One shared logical position'),mn('stutter',800,55,sub='Logical state only'),
      mn('distributed',415,235,sub='One logical position per piece'),
      mn('buffer',30,415,sub='Received fragment list'),mn('authenticated',655,415,sub='Published + fragments + accepted')],[
      me('shared','valid','segmented','Checks pieces','Fragmentation.SegmentedStep','Splitting and reassembly both require ValidPieces.'),
      me('independent','valid','distributed','Checks pieces','Fragmentation.DistributedStep','Independent fragment motion uses the same ValidPieces predicate.','M147 155 L147 285 L415 285',[275,263]),
      me('projection','segmented','stutter','Forget pieces','Fragmentation.segmented_projection_checked','Project to the logical state. Split and reassembly become idle steps, while movement remains a network action.',dashed=True),
      me('assembly','buffer','authenticated','Reuses assemble','AuthenticatedReassembly.ReassemblyStep.accept','The authenticated system calls ReassemblyOrigins.assemble, then checks authentication before appending a decoded result.')],560)

mapof('bytes','A byte collection reuses whichever network you supply',
      'The one-byte path theorem explains where each byte in a reachable packet collection came from.',[
      mn('bytes',40,60,sub='Generic packet collection'),mn('bytepath',770,60,sub='Underlying state + assembly moves'),
      mn('tunnel',40,350,sub='Concrete network steps'),mn('tbytes',405,350,sub='PacketBytes of device states'),
      mn('tbytepath',770,350,sub='Device states along one byte path')],[
      me('origin','bytes','bytepath','Every byte has a source path','PayloadByteOriginPath.every_byte_has_source_path','Starting with an empty collection, every byte still present has a path from an admitted source through network and assembly moves.',dashed=True),
      me('collection','bytes','tbytes','Instantiate','MultiProtocolForwarding.ByteFlow.lts','ByteFlow.lts supplies DeviceDatapath and PlainByteAssembly to the generic collection rules.','M157 160 C157 245 522 245 522 350',[345,265]),
      me('network','tunnel','tbytes','Network moves','MultiProtocolForwarding.ByteFlow.lts','Each selected packet follows DeviceDatapath for a network action.'),
      me('path','bytepath','tbytepath','Instantiate','MultiProtocolForwarding.payloadByteOriginPath','The concrete byte path supplies DeviceDatapath and PlainByteAssembly to PayloadByteOriginPath.','M887 160 L887 350',[887,264])])

mapof('replies','Reply generation extends the supplied network state',
      'Saved states, packet collections and byte paths can reuse the reply transition system.',[
      mn('generic',35,65,sub='State S · action A',source='KernelResponses.lts'),
      mn('replies',405,65,sub='network / generated / routed / consumed'),
      mn('retained',35,350,sub='current + retained states'),
      mn('replybytes',405,350,sub='PacketBytes of reply states'),
      mn('replypath',775,350,sub='One byte through IP replies')],[
      me('wrap','generic','replies','Adds reply states','KernelResponses.lts','Ordinary network steps are lifted into network states; generation, routing, emission and consumption add reply transitions.','M270 115 L405 115',[337,43]),
      me('save','generic','retained','Adds history','HistoricalResponses.lts','Each network move saves the old state. A select step restores a saved state as current.','M152 165 L152 350',[152,267]),
      me('delayed','retained','replies','Can supply saved states','HistoricalResponses.all_historical_responses_preserve_safety','The historical-reply construction puts KernelResponses over HistoricalResponses, so a reply can use a selected earlier state.','M270 382 C335 382 335 115 405 115',[337,264],True),
      me('packets','replies','replybytes','Supplies network moves','ResponseByteFlows.lts','ResponseByteFlows instantiates ByteFlows with KernelResponses.','M522 165 L522 350',[522,267]),
      me('byte','replies','replypath','Supplies reply moves','ByteProtectionEvents.lts','ByteProtectionEvents uses KernelResponses over the IPsec-only datapath, together with the generic byte-path relation.','M640 115 L892 115 L892 350',[892,267])])

mapof('events','Read the events emitted by a forwarding model',
      'The selected payload’s events drive separate checks on tunnel layers and pending inbound decryption.',[
      mn('model',35,195,sub='events : Action → List NetworkEvent',source='Compliance.ForwardingModel'),
      mn('protection',420,35,sub='Tracked tunnel stack'),mn('delivery',420,345,sub='Stack + delivery-event check'),
      mn('guard',800,195,sub='Optional pending obligation')],[
      me('layers','model','protection','Track layers','Requirements.Msc.deployment_events_follow_layers','For an aligned execution from an allowed start, the selected payload events follow ProtectionLayerStep.','M270 220 C335 220 335 85 420 85',[335,135],True),
      me('delivered','model','delivery','Check delivery','Requirements.Msc.deployment_events_follow_delivery_layers','For a covered execution from an allowed start, the selected payload events follow DeliveryLayerStep.','M270 270 C335 270 335 395 420 395',[335,370],True),
      me('projection','delivery','protection','Same stack; fewer checks','Requirements.Msc.delivery_layer_step_tracks_protection','Every DeliveryLayerStep is a ProtectionLayerStep with the same event and endpoints.','M537 345 L537 135',[537,253],True),
      me('inbound','model','guard','Check inbound decryption','Requirements.Msc.deployment_events_follow_inbound_guard','Under the device inbound-check hypotheses, the payload’s events follow the pending-decryption guard.','M152 295 L152 485 L917 485 L917 295',[770,471],True)],530)

SOURCE_FILES.update({
 'Requirements.Msc.deployment_events_follow_layers':'TDN/Requirements/DeviceProtectionLayerEvents.lean',
 'Requirements.Msc.deployment_events_follow_delivery_layers':'TDN/Requirements/DeliveredPayloadLayers.lean',
 'Requirements.Msc.deployment_events_follow_inbound_guard':'TDN/Requirements/DeviceInboundProtectionGuard.lean',
})

DATA=dict(groups=[dict(id=id,label=label,initial=initial) for id,label,initial in GROUPS],
          systems=SYSTEMS,maps=MAPS,colors=COLORS,labels=LABELS)
