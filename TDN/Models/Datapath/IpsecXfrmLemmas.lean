import TDN.Models.Datapath.IpStages

namespace TDN.IpsecXfrm
open MultiProtocolForwarding LayeredFrame

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl
@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

theorem mem_encrypt {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet}
      (policy : DataPlaneForwarding.IpsecPolicy) (association : DataPlaneForwarding.InstalledSa)
      (datapathStage : s.datapathStage = .filtered) (visible : c.visibleHeader s.frame = some header)
      (permission : policy ∈ DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header ∧ association ∈ c.ip.egressSAs s.iface ∧ DataPlaneForwarding.saMatchesPolicy association policy)
     :
    (.encryptIPsec, { s with isInitialEntry := false, iface := s.iface, datapathStage := .encapsulated, frame := c.ipsecFrame s.iface s.frame (policy.saTuple association) }) ∈ steps c s := by
  have active : ¬ c.ip.canBypassIpsec _ _ := fun empty => by
    have member := permission.1
    rw [empty] at member
    exact List.not_mem_nil member
  simp [IpsecXfrm.steps, datapathStage, visible, active, TunnelForwardingState.advance]
  exact ⟨policy,association,permission,rfl⟩

theorem mem_bypass {c : TunnelForwardingModel} {s : TunnelForwardingState}
    {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .filtered) (visible : c.visibleHeader s.frame = some header)
      (permission : c.ip.canBypassIpsec s.iface header)
     :
    (.forwardWithoutEncap, ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .egressReady })) ∈ steps c s := by
  simp [IpsecXfrm.steps, datapathStage, visible, permission, TunnelForwardingState.advance]

theorem mem_decrypt {c : TunnelForwardingModel} {s : TunnelForwardingState}
    (policy : DataPlaneForwarding.IpsecPolicy)
      (association : DataPlaneForwarding.InstalledSa) (body : EncapStack) (header : PacketPolicy.Packet)
      (datapathStage : s.datapathStage = .received)
      (encrypted : s.frame.body = .ipsec (policy.saTuple association) body)
      (visible : body.visibleHeader = some header)
      (permission : policy ∈ c.ip.ingressPolicies s.iface ∧ association ∈ c.ip.ingressSAs s.iface ∧ DataPlaneForwarding.saMatchesPolicy association policy ∧ policy.matches header = true) (tracking : String)
    (valid : tracking ∈ c.trackingStates) :
    (.decryptIPsec, { s with isInitialEntry := false, iface := s.iface, datapathStage := .ingress, ingressIface := s.iface, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [policy.id], conntrackState := tracking }) ∈ steps c s := by
  simp [IpsecXfrm.steps, datapathStage, encrypted, visible, guard, List.mem_flatMap, TunnelForwardingState.advance]
  exact ⟨policy, association, permission, rfl, valid, rfl⟩


theorem cases_steps {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} {goal : Prop}
    (h : (a,t) ∈ IpsecXfrm.steps c s)
    (encryptIPsecDecision : ∀ {header : PacketPolicy.Packet}
      (policy : DataPlaneForwarding.IpsecPolicy) (association : DataPlaneForwarding.InstalledSa)
      (datapathStage : s.datapathStage = .filtered) (visible : c.visibleHeader s.frame = some header)
      (permission : policy ∈ DataPlaneForwarding.lookupSpdPolicies (c.ip.egressPolicies s.iface) header ∧ association ∈ c.ip.egressSAs s.iface ∧ DataPlaneForwarding.saMatchesPolicy association policy), a = .encryptIPsec → t = { s with isInitialEntry := false, iface := s.iface, datapathStage := .encapsulated, frame := c.ipsecFrame s.iface s.frame (policy.saTuple association) } → goal)
    (forwardWithoutEncapDecision : ∀ {header : PacketPolicy.Packet}
      (datapathStage : s.datapathStage = .filtered) (visible : c.visibleHeader s.frame = some header)
      (permission : c.ip.canBypassIpsec s.iface header), a = .forwardWithoutEncap → t = ({ s with isInitialEntry := false, iface := s.iface, datapathStage := .egressReady }) → goal)
    (decryptIPsecDecision : ∀ (policy : DataPlaneForwarding.IpsecPolicy)
      (association : DataPlaneForwarding.InstalledSa) (body : EncapStack) (header : PacketPolicy.Packet)
      (datapathStage : s.datapathStage = .received)
      (encrypted : s.frame.body = .ipsec (policy.saTuple association) body)
      (visible : body.visibleHeader = some header)
      (permission : policy ∈ c.ip.ingressPolicies s.iface ∧ association ∈ c.ip.ingressSAs s.iface ∧ DataPlaneForwarding.saMatchesPolicy association policy ∧ policy.matches header = true) (tracking : String), a = .decryptIPsec → t = { s with isInitialEntry := false, iface := s.iface, datapathStage := .ingress, ingressIface := s.iface, frame := c.restoredFrame s.frame body, authenticatedInboundPolicies := [policy.id], conntrackState := tracking } → goal) : goal := by
  cases stage : s.datapathStage <;> simp [IpsecXfrm.steps, stage] at h
  case filtered =>
    cases visible : c.visibleHeader s.frame <;> simp [visible] at h
    rename_i header
    split at h
    · simp at h
      obtain ⟨rfl,rfl⟩ := h
      exact forwardWithoutEncapDecision stage visible (by assumption) rfl rfl
    · simp at h
      obtain ⟨policy, sa, ⟨selected, installed, bound⟩, rfl, rfl⟩ := h
      exact encryptIPsecDecision policy sa stage visible ⟨selected, installed, bound⟩ rfl rfl
  case received =>
    cases body : s.frame.body <;> simp [body] at h
    rename_i wire inner
    cases visible : inner.visibleHeader <;> simp [visible, guard, List.mem_flatMap] at h
    obtain ⟨policy, sa, ⟨configured, installed, bound, matched⟩, identity, tracking, _, rfl, rfl⟩ := h
    exact decryptIPsecDecision policy sa inner _ stage (identity ▸ body) visible ⟨configured, installed, bound, matched⟩ tracking rfl rfl


end TDN.IpsecXfrm
