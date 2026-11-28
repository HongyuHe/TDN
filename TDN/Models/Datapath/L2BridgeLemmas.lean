import TDN.Models.Datapath.L2Bridge

namespace TDN.L2Bridge
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_transmit {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (next : Nat) (datapathStage : s.datapathStage = .egressReady)
      (linked : c.physicalLink s.iface next)
    (wire : c.wireAllowed s.iface next s.frame) :
    (.linkTransmit, { s with isInitialEntry := false, iface := next, datapathStage := .received, authenticatedInboundPolicies := [] }) ∈ transmit c s := by
  simp [L2Bridge.transmit, datapathStage, guard, List.mem_flatMap, TunnelForwardingState.advance]
  exact ⟨linked, wire⟩

theorem mem_bridge {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (next : Nat) (datapathStage : s.datapathStage = .received)
      (member : c.bridge s.iface next)
    (both : c.LinkAdmitted s.iface false s.frame ∧ c.LinkAdmitted next true s.frame) :
    (.bridge, { s with isInitialEntry := false, iface := next, datapathStage := .egressReady }) ∈ steps c s := by
  simp [L2Bridge.steps, datapathStage, guard, List.mem_flatMap, TunnelForwardingState.advance]
  exact ⟨member, decide_eq_true both⟩

theorem mem_bridge_output {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (next : Nat) (datapathStage : s.datapathStage = .egressReady)
      (member : c.bridge s.iface next)
    (both : c.LinkAdmitted s.iface false s.frame ∧ c.LinkAdmitted next true s.frame) :
    (.bridge, { s with isInitialEntry := false, iface := next, datapathStage := .egressReady }) ∈ steps c s := by
  simp [L2Bridge.steps, datapathStage, guard, List.mem_flatMap, TunnelForwardingState.advance]
  exact ⟨member, decide_eq_true both⟩


theorem cases_steps {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ L2Bridge.steps c s)
    (bridge : ∀ (next : Nat) (datapathStage : s.datapathStage = .received)
      (member : c.bridge s.iface next), a = .bridge → t = { s with isInitialEntry := false, iface := next, datapathStage := .egressReady } → goal)
    (bridgeOutput : ∀ (next : Nat) (datapathStage : s.datapathStage = .egressReady)
      (member : c.bridge s.iface next), a = .bridge → t = { s with isInitialEntry := false, iface := next, datapathStage := .egressReady } → goal) : goal := by
  cases stage : s.datapathStage <;> simp [L2Bridge.steps, stage, guard, List.mem_flatMap] at h
  all_goals obtain ⟨next, linked, _, rfl, rfl⟩ := h
  · exact bridge next stage linked rfl rfl
  · exact bridgeOutput next stage linked rfl rfl


theorem cases_transmit {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ L2Bridge.transmit c s)
    (linkTransmit : ∀ (next : Nat) (datapathStage : s.datapathStage = .egressReady)
      (linked : c.physicalLink s.iface next), a = .linkTransmit → t = { s with isInitialEntry := false, iface := next, datapathStage := .received, authenticatedInboundPolicies := [] } → goal) : goal := by
  cases stage : s.datapathStage <;> simp [L2Bridge.transmit, stage, guard, List.mem_flatMap] at h
  obtain ⟨next, linked, _, rfl, rfl⟩ := h
  exact linkTransmit next stage linked rfl rfl


end TDN.L2Bridge
