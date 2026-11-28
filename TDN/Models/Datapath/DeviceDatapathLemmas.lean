import TDN.Models.DeviceDatapath

namespace TDN.DeviceDatapath
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_receive {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .received) (visible : c.visibleHeader s.frame = some header)
      (tracking : String)
    (valid : tracking ∈ c.trackingStates) :
    (.receive, { s with isInitialEntry := false, datapathStage := .ingress, ingressIface := s.iface, authenticatedInboundPolicies := [], conntrackState := tracking }) ∈ receive c s := by
  simp [receive, visible, datapathStage, guard, TunnelForwardingState.advance]
  exact valid

theorem mem_deliver {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet} (domain : Nat)
      (datapathStage : s.datapathStage = .localInput) (plain : s.frame.body = .datagram header)
      (recipient : c.ip.ifaceSecurityDomain s.iface = some domain)
    (allowed : c.deliveryAllowed s.iface s.frame) :
    (.deliver, { s with isInitialEntry := false, datapathStage := .delivered }) ∈ deliver c s := by
  simp [deliver, datapathStage, plain, recipient, guard, TunnelForwardingState.advance]
  exact allowed

theorem mem_deliver_ethernet {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (header : EthernetHeader) (domain : Nat)
      (datapathStage : s.datapathStage = .received) (plain : s.frame.body = .ethernet header)
      (recipient : c.ip.ifaceSecurityDomain s.iface = some domain)
    (allowed : c.deliveryAllowed s.iface s.frame) :
    (.deliver, { s with isInitialEntry := false, datapathStage := .delivered }) ∈ deliver c s := by
  simp [deliver, datapathStage, plain, recipient, guard, TunnelForwardingState.advance]
  exact allowed


theorem cases_receive {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ receive c s)
    (receive : ∀ {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .received) (visible : c.visibleHeader s.frame = some header)
      (tracking : String), a = .receive → t = { s with isInitialEntry := false, datapathStage := .ingress, ingressIface := s.iface, authenticatedInboundPolicies := [], conntrackState := tracking } → goal) : goal := by
  cases visible : c.visibleHeader s.frame with
  | none => simp [DeviceDatapath.receive, visible, guard] at h
  | some header =>
    cases stage : s.datapathStage <;> simp [DeviceDatapath.receive, visible, stage, guard] at h
    obtain ⟨tracking, _, rfl, rfl⟩ := h
    exact receive stage visible tracking rfl rfl


theorem cases_deliver {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ deliver c s)
    (deliver : ∀ {header : PacketPolicy.Packet} (domain : Nat)
      (datapathStage : s.datapathStage = .localInput) (plain : s.frame.body = .datagram header)
      (recipient : c.ip.ifaceSecurityDomain s.iface = some domain), a = .deliver → t = { s with isInitialEntry := false, datapathStage := .delivered } → goal)
    (deliverEthernet : ∀ (header : EthernetHeader) (domain : Nat)
      (datapathStage : s.datapathStage = .received) (plain : s.frame.body = .ethernet header)
      (recipient : c.ip.ifaceSecurityDomain s.iface = some domain), a = .deliver → t = { s with isInitialEntry := false, datapathStage := .delivered } → goal) : goal := by
  cases recipient : c.ip.ifaceSecurityDomain s.iface with
  | none => simp [DeviceDatapath.deliver, recipient, guard] at h
  | some domain =>
    cases stage : s.datapathStage <;> cases body : s.frame.body <;>
      simp [DeviceDatapath.deliver, recipient, guard, stage, body] at h
    all_goals obtain ⟨_,rfl,rfl⟩ := h
    · exact deliverEthernet _ domain stage body recipient rfl rfl
    · exact deliver domain stage body recipient rfl rfl


end TDN.DeviceDatapath
