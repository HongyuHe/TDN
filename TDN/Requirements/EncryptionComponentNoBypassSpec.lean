import TDN.Requirements.HybridIpsecMacsecTunnelBoundaries

namespace TDN.Requirements
open DataPlaneForwarding MultiProtocolForwarding

theorem tunnel_boundary_from_local_stack_checks (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (inside outside : List Nat) (tag component : Nat)
    (conditions : PerHopEncapConditions c expectedEncapStack)
    (inboundTags : ∀ iface, c.owner iface = component → ∀ a ∈ c.ingressPolicies iface, a.tag = tag)
    (insideCheck : ∀ iface ∈ inside, tag ∉ expectedEncapStack iface)
    (outsideCheck : ∀ iface ∈ outside, tag ∈ expectedEncapStack iface) :
    BoundaryNoBypass (mixedTunnelBoundary (ipsecOnly c) expectedEncapStack inside outside tag component) := by
  apply multi_protocol_tunnel_boundary_from_local_checks _ _ _ _ _ _ (ipsec_only_local_conditions conditions)
  · simp [L2TunnelInputCheck, ipsecOnly]
  · exact inboundTags
  · simp [ipsecOnly]
  · exact insideCheck
  · exact outsideCheck

theorem inner_tunnel_requirements_from_local_checks
    (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat) (inside outside : List Nat) (component : Nat)
    (conditions : PerHopEncapConditions c expectedEncapStack)
    (inboundTags : ∀ iface, c.owner iface = component → ∀ a ∈ c.ingressPolicies iface, a.tag = 1)
    (insideCheck : ∀ iface ∈ inside, 1 ∉ expectedEncapStack iface)
    (outsideCheck : ∀ iface ∈ outside, 1 ∈ expectedEncapStack iface)
    (components : List EncryptionComponentConfiguration)
    (outboundMACObjective inboundMACObjective : Bool)
    (settings : ∀ item ∈ components,
      (item.protocol = .ipsec → item.isEspTunnelMode = true ∧ item.hasAssociatedIPTunnel = true) ∧
      (outboundMACObjective = true → item.outboundMACPolicy = true) ∧
      (inboundMACObjective = true → item.inboundMACPolicy = true)) :
    state_level_inner_no_bypass
      (mixedTunnelBoundary (ipsecOnly c) expectedEncapStack inside outside 1 component)
      components outboundMACObjective inboundMACObjective :=
  ⟨tunnel_boundary_from_local_stack_checks c expectedEncapStack inside outside 1 component
    conditions inboundTags insideCheck outsideCheck, settings⟩

theorem outer_tunnel_requirements_from_local_checks
    (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat) (inside outside : List Nat) (component : Nat)
    (conditions : PerHopEncapConditions c expectedEncapStack)
    (inboundTags : ∀ iface, c.owner iface = component → ∀ a ∈ c.ingressPolicies iface, a.tag = 2)
    (insideCheck : ∀ iface ∈ inside, 2 ∉ expectedEncapStack iface ∧ 1 ∈ expectedEncapStack iface)
    (outsideCheck : ∀ iface ∈ outside, 2 ∈ expectedEncapStack iface)
    (components : List EncryptionComponentConfiguration)
    (outboundMACObjective inboundMACObjective : Bool)
    (settings : ∀ item ∈ components,
      (item.protocol = .ipsec → item.isEspTunnelMode = true) ∧
      (outboundMACObjective = true → item.outboundMACPolicy = true) ∧
      (inboundMACObjective = true → item.inboundMACPolicy = true)) :
    state_level_outer_no_bypass
      (mixedTunnelBoundary (ipsecOnly c) expectedEncapStack inside outside 2 component)
      components outboundMACObjective inboundMACObjective
      (mixedTunnelBoundary (ipsecOnly c) expectedEncapStack inside outside 2 component).outboundEntry
      (fun state => 1 ∈ state.frame.body.protectionLayers) := by
  refine ⟨tunnel_boundary_from_local_stack_checks c expectedEncapStack inside outside 2 component
    conditions inboundTags (fun iface member => (insideCheck iface member).1) outsideCheck, ?_, settings⟩
  intro state entry
  obtain ⟨datapathStage, member, shape⟩ := entry
  have atEntry : state.frame.body.protectionLayers = expectedEncapStack state.iface := by
    simpa only [datapathStage] using shape.2
  rw [atEntry]
  exact (insideCheck state.iface member).2

end TDN.Requirements
