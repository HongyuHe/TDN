import TDN.Models.Datapath.L2Tunnel

namespace TDN.L2Tunnel
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_encapsulate {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : L2TunnelIface)
      (configured : iface ∈ c.l2Tunnels) (datapathStage : s.datapathStage = .egressReady)
      (virtualIface : s.iface = iface.virtualIface)
     :
    (.encapsulate, { s with isInitialEntry := false, iface := iface.routingIface, datapathStage := .localOutput, ingressIface := iface.routingIface, authenticatedInboundPolicies := [], frame := c.l2TunnelFrame iface.routingIface s.frame iface.transmit }) ∈ steps c s := by
  simp [L2Tunnel.steps, datapathStage, guard, List.mem_flatMap, TunnelForwardingState.advance]
  exact ⟨iface,configured,virtualIface,by simp⟩

theorem mem_decapsulate {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (iface : L2TunnelIface) (body : EncapStack)
      (configured : iface ∈ c.l2Tunnels) (datapathStage : s.datapathStage = .localInput)
      (owner : c.ip.owner s.iface = c.ip.owner iface.routingIface)
      (unwrapped : unwrapL2Tunnel iface.transmit.source iface.transmit.destination
        iface.transmit.destinationPort iface.transmit.sourcePort iface.localSession s.frame.body iface.transmit.protocol iface.transmit.networkProtocol = some body)
     :
    (.decapsulate, { s with isInitialEntry := false, iface := iface.virtualIface, datapathStage := .received, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] }) ∈ steps c s := by
  simp [L2Tunnel.steps, datapathStage, guard, List.mem_flatMap, TunnelForwardingState.advance]
  exact ⟨iface,configured,owner,body,unwrapped,by simp⟩


theorem cases_steps {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ L2Tunnel.steps c s)
    (encapsulate : ∀ (iface : L2TunnelIface)
      (configured : iface ∈ c.l2Tunnels) (datapathStage : s.datapathStage = .egressReady)
      (virtualIface : s.iface = iface.virtualIface), a = .encapsulate → t = { s with isInitialEntry := false, iface := iface.routingIface, datapathStage := .localOutput, ingressIface := iface.routingIface, authenticatedInboundPolicies := [], frame := c.l2TunnelFrame iface.routingIface s.frame iface.transmit } → goal)
    (decapsulate : ∀ (iface : L2TunnelIface) (body : EncapStack)
      (configured : iface ∈ c.l2Tunnels) (datapathStage : s.datapathStage = .localInput)
      (owner : c.ip.owner s.iface = c.ip.owner iface.routingIface)
      (unwrapped : unwrapL2Tunnel iface.transmit.source iface.transmit.destination
        iface.transmit.destinationPort iface.transmit.sourcePort iface.localSession s.frame.body iface.transmit.protocol iface.transmit.networkProtocol = some body), a = .decapsulate → t = { s with isInitialEntry := false, iface := iface.virtualIface, datapathStage := .received, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [] } → goal) : goal := by
  cases stage : s.datapathStage <;> simp [L2Tunnel.steps, stage, guard, List.mem_flatMap] at h
  case egressReady =>
    obtain ⟨endpoint, configured, atPort, rfl, rfl⟩ := h
    exact encapsulate endpoint configured stage atPort rfl rfl
  case localInput =>
    obtain ⟨endpoint, configured, owner, inner, decoded, rfl, rfl⟩ := h
    exact decapsulate endpoint inner configured stage owner decoded rfl rfl


end TDN.L2Tunnel
