import TDN.Models.Datapath.State

namespace TDN.IpRouting
open MultiProtocolForwarding LayeredFrame

def routed (c : TunnelForwardingModel) (s : TunnelForwardingState) (header : PacketPolicy.Packet)
    (stage : DataPlaneForwarding.DatapathStage) (frame : TunnelFrame) : Outcomes :=
  (lookupRoute c.ip.routes s.iface header).map fun route =>
    (.route, {s with isInitialEntry := false, iface := route.egress, datapathStage := stage, frame := frame})

def steps (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes :=
  match c.visibleHeader s.frame with
  | none => []
  | some header =>
    match s.datapathStage with
    | .ingress =>
      if (forwardHeader header).isNone then []
      else routed c s header .routed (c.forwardedFrame s.frame)
    | .localOutput => routed c s header .outputRouted s.frame
    | .encapsulated => routed c s header .egressReady s.frame
    | _ => []

end TDN.IpRouting

namespace TDN.NetfilterAcl
open MultiProtocolForwarding DataPlaneForwarding

def accept (c : TunnelForwardingModel) (s : TunnelForwardingState) (header : PacketPolicy.Packet)
    (hook : IpFilterHook) (action : TunnelForwardingAction) (stage : DatapathStage) : Outcomes :=
  if hook.evalHook c.ip s.iface (policyHeader c s header) = .allow then [(action, s.advance stage)] else []

def steps (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes :=
  match c.visibleHeader s.frame with
  | none => []
  | some header =>
    match s.datapathStage with
    | .routed => accept c s header .forward .forwardFilter .filtered
    | .outputRouted => accept c s header .output .outputFilter .filtered
    | .ingress => if c.ip.localAddress s.iface header.destination then accept c s header .input .inputFilter .localInput else []
    | _ => []

end TDN.NetfilterAcl

namespace TDN.IpsecXfrm
open MultiProtocolForwarding LayeredFrame

def steps (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes := Id.run do
  match s.datapathStage with
  | .filtered =>
    let some header := c.visibleHeader s.frame | return []
    if c.ip.canBypassIpsec s.iface header then
      return [(.forwardWithoutEncap, s.advance .egressReady)]
    return (outbound c.ip s.iface header).map fun (policy, sa) =>
      (.encryptIPsec, {(s.advance .encapsulated) with frame := c.ipsecFrame s.iface s.frame (policy.saTuple sa)})
  | .received =>
    let .ipsec wire inner := s.frame.body | return []
    let some header := inner.visibleHeader | return []
    return do
      let (policy, sa) ← inbound c.ip s.iface header
      guard (wire == policy.saTuple sa)
      let tracking ← c.trackingStates
      return (.decryptIPsec, { (s.advance .ingress) with
        ingressIface := s.iface,
        frame := c.restoredFrame s.frame inner, authenticatedInboundPolicies := [policy.id], conntrackState := tracking})
  | _ => return []

end TDN.IpsecXfrm
