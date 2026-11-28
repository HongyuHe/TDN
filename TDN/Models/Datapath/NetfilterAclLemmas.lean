import TDN.Models.Datapath.IpStages

namespace TDN.NetfilterAcl
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_forward {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .routed) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.IpFilterHook.forward.accepts c.ip s.iface (policyHeader c s header))
     :
    (.forwardFilter, ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .filtered })) ∈ steps c s := by
  simp [NetfilterAcl.steps, NetfilterAcl.accept, datapathStage, visible, TunnelForwardingState.advance]
  exact permission

theorem mem_output {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .outputRouted) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.IpFilterHook.output.accepts c.ip s.iface (policyHeader c s header))
     :
    (.outputFilter, ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .filtered })) ∈ steps c s := by
  simp [NetfilterAcl.steps, NetfilterAcl.accept, datapathStage, visible, TunnelForwardingState.advance]
  exact permission

theorem mem_input {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .ingress) (visible : c.visibleHeader s.frame = some header)
      (permission : c.ip.localAddress s.iface (policyHeader c s header).destination ∧ DataPlaneForwarding.IpFilterHook.input.accepts c.ip s.iface (policyHeader c s header))
     :
    (.inputFilter, ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .localInput })) ∈ steps c s := by
  simp [NetfilterAcl.steps, NetfilterAcl.accept, datapathStage, visible, TunnelForwardingState.advance]
  exact permission


theorem cases_steps {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ NetfilterAcl.steps c s)
    (forwardFilterDecision : ∀ {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .routed) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.IpFilterHook.forward.accepts c.ip s.iface (policyHeader c s header)), a = .forwardFilter → t = ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .filtered }) → goal)
    (outputFilterDecision : ∀ {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .outputRouted) (visible : c.visibleHeader s.frame = some header)
      (permission : DataPlaneForwarding.IpFilterHook.output.accepts c.ip s.iface (policyHeader c s header)), a = .outputFilter → t = ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .filtered }) → goal)
    (inputFilterDecision : ∀ {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .ingress) (visible : c.visibleHeader s.frame = some header)
      (permission : c.ip.localAddress s.iface (policyHeader c s header).destination ∧ DataPlaneForwarding.IpFilterHook.input.accepts c.ip s.iface (policyHeader c s header)), a = .inputFilter → t = ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .localInput }) → goal) : goal := by
  cases visible : c.visibleHeader s.frame with
  | none => simp [NetfilterAcl.steps, visible] at h
  | some header =>
    cases stage : s.datapathStage <;> simp [NetfilterAcl.steps, NetfilterAcl.accept, stage, visible] at h
    case ingress =>
      obtain ⟨localAddr, permitted, rfl, rfl⟩ := h
      exact inputFilterDecision stage visible ⟨localAddr, permitted⟩ rfl rfl
    case routed =>
      obtain ⟨permitted, rfl, rfl⟩ := h
      exact forwardFilterDecision stage visible permitted rfl rfl
    case outputRouted =>
      obtain ⟨permitted, rfl, rfl⟩ := h
      exact outputFilterDecision stage visible permitted rfl rfl


end TDN.NetfilterAcl
