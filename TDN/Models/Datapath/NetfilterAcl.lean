import TDN.Models.IpForwardingTables

namespace TDN.DataPlaneForwarding

inductive IpFilterHook where
  | forward | input | output
  deriving DecidableEq

def IpFilterHook.evalHook (hook : IpFilterHook) (tables : DataPlaneModel)
    (iface : Nat) (packet : PacketPolicy.Packet) : Filter.Verdict :=
  let (rules, fallback) := match hook with
    | .forward => (tables.forwardRules iface, tables.forwardDefaultPolicy iface)
    | .input => (tables.inputRules iface, tables.inputDefaultPolicy iface)
    | .output => (tables.outputRules iface, tables.outputDefaultPolicy iface)
  Filter.evaluate (rules.map PacketPolicy.PacketAclRule.toFilter) fallback packet

@[simp] abbrev IpFilterHook.accepts (hook : IpFilterHook) (tables : DataPlaneModel)
    (iface : Nat) (packet : PacketPolicy.Packet) := hook.evalHook tables iface packet = .allow

@[simp] def DataPlaneModel.aclPacket (tables : DataPlaneModel) (iface : Nat)
    (packet : PacketPolicy.Packet) (inbound : List Nat) : PacketPolicy.Packet :=
  { packet with
    egress := tables.interfaceName iface, matchedInboundPolicyIds := inbound,
    matchedOutboundPolicyIds := (lookupSpdPolicies (tables.egressPolicies iface) packet).map IpsecPolicy.id }

end TDN.DataPlaneForwarding
