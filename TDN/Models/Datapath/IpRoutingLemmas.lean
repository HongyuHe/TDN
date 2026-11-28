import TDN.Models.Datapath.IpStages

namespace TDN.IpRouting
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_transit {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet} (route : DataPlaneForwarding.FibRoute)
      (datapathStage : s.datapathStage = .ingress) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧ route.ingress = s.iface)
    (enough : 1 < header.hopLimit) :
    (.route, { s with isInitialEntry := false, iface := route.egress, datapathStage := .routed, frame := c.forwardedFrame s.frame }) ∈ steps c s := by
  simp [IpRouting.steps, datapathStage, visible, IpRouting.routed]
  exact ⟨by simp [IpRouting.forwardHeader, (show 1 < _ from enough)], route, permission, rfl⟩

theorem mem_local_output {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet} (route : DataPlaneForwarding.FibRoute)
      (datapathStage : s.datapathStage = .localOutput) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧ route.ingress = s.iface)
     :
    (.route, ({ s with isInitialEntry := false, iface := route.egress, datapathStage := .outputRouted })) ∈ steps c s := by
  simp [IpRouting.steps, datapathStage, visible, IpRouting.routed]
  exact ⟨route,permission,rfl⟩

theorem mem_outer {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet} (route : DataPlaneForwarding.FibRoute)
      (datapathStage : s.datapathStage = .encapsulated) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧ route.ingress = s.iface)
     :
    (.route, ({ s with isInitialEntry := false, iface := route.egress, datapathStage := .egressReady })) ∈ steps c s := by
  simp [IpRouting.steps, datapathStage, visible, IpRouting.routed]
  exact ⟨route,permission,rfl⟩


theorem cases_steps {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ IpRouting.steps c s)
    (routeDecision : ∀ {header : PacketPolicy.Packet} (route : DataPlaneForwarding.FibRoute)
      (datapathStage : s.datapathStage = .ingress) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧ route.ingress = s.iface), a = .route → t = { s with isInitialEntry := false, iface := route.egress, datapathStage := .routed, frame := c.forwardedFrame s.frame } → goal)
    (routeLocalOutputDecision : ∀ {header : PacketPolicy.Packet} (route : DataPlaneForwarding.FibRoute)
      (datapathStage : s.datapathStage = .localOutput) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧ route.ingress = s.iface), a = .route → t = ({ s with isInitialEntry := false, iface := route.egress, datapathStage := .outputRouted }) → goal)
    (routeOuterPacketDecision : ∀ {header : PacketPolicy.Packet} (route : DataPlaneForwarding.FibRoute)
      (datapathStage : s.datapathStage = .encapsulated) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.SelectedFibRoute c.ip.routes route header ∧ route.ingress = s.iface), a = .route → t = ({ s with isInitialEntry := false, iface := route.egress, datapathStage := .egressReady }) → goal) : goal := by
  cases visible : c.visibleHeader s.frame with
  | none => simp [IpRouting.steps, visible] at h
  | some header =>
    cases stage : s.datapathStage <;> simp [IpRouting.steps, visible, stage, IpRouting.routed] at h
    case ingress =>
      obtain ⟨_, r, ⟨chosen, entry⟩, rfl, rfl⟩ := h
      exact routeDecision r stage visible ⟨chosen, entry⟩ rfl rfl
    case localOutput =>
      obtain ⟨r, ⟨chosen, entry⟩, rfl, rfl⟩ := h
      exact routeLocalOutputDecision r stage visible ⟨chosen, entry⟩ rfl rfl
    case encapsulated =>
      obtain ⟨r, ⟨chosen, entry⟩, rfl, rfl⟩ := h
      exact routeOuterPacketDecision r stage visible ⟨chosen, entry⟩ rfl rfl


end TDN.IpRouting
