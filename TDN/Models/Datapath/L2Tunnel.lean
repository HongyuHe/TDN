import TDN.Models.Datapath.State

namespace TDN.L2Tunnel
open MultiProtocolForwarding LayeredFrame

def steps (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes := do
  let endpoint ← c.l2Tunnels
  match s.datapathStage with
  | .egressReady =>
    guard (s.iface == endpoint.virtualIface)
    return (.encapsulate, { (s.advance .localOutput) with
      iface := endpoint.routingIface,
      ingressIface := endpoint.routingIface, authenticatedInboundPolicies := [],
      frame := c.l2TunnelFrame endpoint.routingIface s.frame endpoint.transmit})
  | .localInput =>
    guard (c.ip.owner s.iface == c.ip.owner endpoint.routingIface)
    let t := endpoint.transmit
    let inner ← (unwrapL2Tunnel t.source t.destination t.destinationPort t.sourcePort
      endpoint.localSession s.frame.body t.protocol t.networkProtocol).toList
    return (.decapsulate, { (s.advance .received) with
      iface := endpoint.virtualIface,
      authenticatedInboundPolicies := [], frame := c.restoredFrame s.frame inner})
  | _ => []

end TDN.L2Tunnel
