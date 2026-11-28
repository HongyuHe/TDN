import TDN.Models.Datapath.State

namespace TDN.L2Bridge
open MultiProtocolForwarding

def steps (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes := do
  guard (s.datapathStage == .received || s.datapathStage == .egressReady)
  let (source, target) ← c.ip.bridges
  guard (source == s.iface && c.bridgeAllowed source target s.frame)
  return (.bridge, {(s.advance .egressReady) with iface := target})

def transmit (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes := do
  guard (s.datapathStage == .egressReady)
  let (source, target) ← c.ip.links
  guard (source == s.iface && c.wireAllowed source target s.frame)
  return (.linkTransmit, {(s.advance .received) with iface := target, authenticatedInboundPolicies := []})

end TDN.L2Bridge
