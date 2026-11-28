import TDN.Models.Datapath.NetfilterAcl

namespace TDN.DataPlaneForwarding

structure IngressPacket where
  packet : PacketPolicy.Packet
  ingressIface : Nat

def policyPacket (c : DataPlaneModel) (iface : Nat) (f : IngressPacket) (authenticated : List Nat) :
    PacketPolicy.Packet :=
  c.aclPacket iface f.packet authenticated

def encapStackAfterIngress (expectedEncapStack : Nat → List Nat) (entry : Nat) (authenticated : List Nat) :
    List Nat :=
  if authenticated = [] then expectedEncapStack entry else (expectedEncapStack entry).tail

def LocalAuthentication (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat) (entry : Nat) (authenticated : List Nat) : Prop :=
  authenticated = [] ∨ ∃ a ∈ c.ingressPolicies entry, authenticated = [a.id] ∧
    ∃ rest, expectedEncapStack entry = a.tag :: rest

def RoutedFrame (c : DataPlaneModel) (iface : Nat) (frame : IngressPacket) : Prop :=
  ∃ r, SelectedFibRoute c.routes r frame.packet ∧
    r.ingress = frame.ingressIface ∧ r.egress = iface

structure IpEncapConditions (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat) : Prop where
  routeOwner : ∀ r ∈ c.routes, c.owner r.egress = c.owner r.ingress
  forward : ∀ iface (frame : IngressPacket) authenticated,
    RoutedFrame c iface frame →
    frame.packet.ingress = c.interfaceName frame.ingressIface →
    LocalAuthentication c expectedEncapStack frame.ingressIface authenticated →
    c.owner iface = c.owner frame.ingressIface →
    TDN.PacketPolicy.AclAllows (c.forwardRules iface) (c.forwardDefaultPolicy iface)
      (policyPacket c iface frame authenticated) →
    (lookupSpdPolicies (c.egressPolicies iface) frame.packet = [] →
      encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface) ∧
    (∀ a ∈ lookupSpdPolicies (c.egressPolicies iface) frame.packet,
      a.tag :: encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface)
  output : ∀ iface (frame : IngressPacket), RoutedFrame c iface frame → c.canOriginateTraffic frame.ingressIface →
    frame.packet.ingress = c.interfaceName frame.ingressIface →
    c.owner iface = c.owner frame.ingressIface →
    TDN.PacketPolicy.AclAllows (c.outputRules iface) (c.outputDefaultPolicy iface) (policyPacket c iface frame []) →
    (lookupSpdPolicies (c.egressPolicies iface) frame.packet = [] →
      encapStackAfterIngress expectedEncapStack frame.ingressIface [] = expectedEncapStack iface) ∧
    (∀ a ∈ lookupSpdPolicies (c.egressPolicies iface) frame.packet,
      a.tag :: encapStackAfterIngress expectedEncapStack frame.ingressIface [] = expectedEncapStack iface)
  routeOuterPacket : ∀ iface a, a ∈ c.egressPolicies iface → (expectedEncapStack iface).head? = some a.tag → ∀ header : PacketPolicy.Packet, header.destination = a.receiver → ∀ r,
    SelectedFibRoute c.routes r header → r.ingress = iface →
    expectedEncapStack iface = expectedEncapStack r.egress

structure PerHopEncapConditions (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat) : Prop
    extends IpEncapConditions c expectedEncapStack where
  link : ∀ a b, c.link a b → expectedEncapStack a = expectedEncapStack b
  bridge : ∀ a b authenticated, c.bridge a b →
    LocalAuthentication c expectedEncapStack a authenticated →
    encapStackAfterIngress expectedEncapStack a authenticated = expectedEncapStack b

structure LocalDomainConditions (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (allowed : Nat → Prop) : Prop where
  routeOwner : ∀ r ∈ c.routes, c.owner r.egress = c.owner r.ingress
  link : ∀ a b, c.link a b → allowed a → expectedEncapStack a = expectedEncapStack b ∧ allowed b
  bridge : ∀ a b authenticated, c.bridge a b →
    LocalAuthentication c expectedEncapStack a authenticated → allowed a →
    encapStackAfterIngress expectedEncapStack a authenticated = expectedEncapStack b ∧ allowed b
  forward : ∀ iface (frame : IngressPacket) authenticated,
    frame.packet.ingress = c.interfaceName frame.ingressIface →
    LocalAuthentication c expectedEncapStack frame.ingressIface authenticated →
    c.owner iface = c.owner frame.ingressIface → allowed frame.ingressIface →
    TDN.PacketPolicy.AclAllows (c.forwardRules iface) (c.forwardDefaultPolicy iface) (policyPacket c iface frame authenticated) →
    ((lookupSpdPolicies (c.egressPolicies iface) frame.packet = [] →
      encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface) ∧
    (∀ a ∈ lookupSpdPolicies (c.egressPolicies iface) frame.packet,
      a.tag :: encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface)) ∧ allowed iface
  output : ∀ iface (frame : IngressPacket), c.canOriginateTraffic frame.ingressIface →
    frame.packet.ingress = c.interfaceName frame.ingressIface →
    c.owner iface = c.owner frame.ingressIface → allowed frame.ingressIface →
    TDN.PacketPolicy.AclAllows (c.outputRules iface) (c.outputDefaultPolicy iface) (policyPacket c iface frame []) →
    ((lookupSpdPolicies (c.egressPolicies iface) frame.packet = [] →
      encapStackAfterIngress expectedEncapStack frame.ingressIface [] = expectedEncapStack iface) ∧
    (∀ a ∈ lookupSpdPolicies (c.egressPolicies iface) frame.packet,
      a.tag :: encapStackAfterIngress expectedEncapStack frame.ingressIface [] = expectedEncapStack iface)) ∧ allowed iface
  routeOuterPacket : ∀ iface a, a ∈ c.egressPolicies iface → (expectedEncapStack iface).head? = some a.tag →
    allowed iface → ∀ header : PacketPolicy.Packet, header.destination = a.receiver → ∀ r,
    SelectedFibRoute c.routes r header → r.ingress = iface →
    expectedEncapStack iface = expectedEncapStack r.egress ∧ allowed r.egress

theorem outbound_policy_atom_selects_operation (c : DataPlaneModel) (iface : Nat) (f : IngressPacket)
    (authenticated : List Nat) {rule : PacketPolicy.PacketAclRule} {id : Nat}
    (atom : .outboundPolicy id ∈ rule.matchConditions)
    (matched : rule.toFilter.accepts (policyPacket c iface f authenticated) = true) :
    ∃ a ∈ c.egressPolicies iface, a.id = id ∧ a.matches f.packet = true := by
  have present : id ∈ (lookupSpdPolicies (c.egressPolicies iface) f.packet).map IpsecPolicy.id :=
    PacketPolicy.matching_condition matched atom
  obtain ⟨a, selected, same⟩ := List.mem_map.mp present
  obtain ⟨installed, matched⟩ := matched_policy_is_configured selected
  exact ⟨a, installed, same, matched⟩

lemma outbound_policy_atom_excludes_plain (c : DataPlaneModel) (iface : Nat) (f : IngressPacket)
    (authenticated : List Nat) {rule : PacketPolicy.PacketAclRule} {id : Nat}
    (atom : .outboundPolicy id ∈ rule.matchConditions)
    (matched : rule.toFilter.accepts (policyPacket c iface f authenticated) = true) :
    lookupSpdPolicies (c.egressPolicies iface) f.packet ≠ [] := by
  have present : id ∈ (lookupSpdPolicies (c.egressPolicies iface) f.packet).map IpsecPolicy.id :=
    PacketPolicy.matching_condition matched atom
  intro empty
  simp [empty] at present

end TDN.DataPlaneForwarding
