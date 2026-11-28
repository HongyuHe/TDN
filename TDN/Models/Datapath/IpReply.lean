import TDN.Models.Datapath.State

namespace TDN.MultiProtocolForwarding

def TunnelForwardingState.clearReply (source : TunnelForwardingState) (header : PacketPolicy.Packet)
    (output : Nat) : TunnelForwardingState where
  iface := output
  datapathStage := .egressReady
  frame := {payload := source.frame.payload, originDomain := source.frame.originDomain, body := .datagram header}
  ingressIface := output
  authenticatedInboundPolicies := []
  conntrackState := "new"

end TDN.MultiProtocolForwarding
