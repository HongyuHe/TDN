import TDN.Models.IpEnclaveForwarding

namespace TDN.MultiProtocolForwarding.BlackTransit
open LayeredFrame DataPlaneForwarding

@[local simp] private theorem no_list_result {α : Type} : (failure : List α) = [] := rfl

@[local simp] private theorem guard_witness (p : Prop) [Decidable p] :
    (∃ n : Unit, n ∈ (if p then [()] else [])) ↔ p := by
  by_cases h : p <;> simp [h]

def opaqueBody (inside : EncapStack) : EncapStack → EncapStack
  | .ipsec sa _ => .ipsec sa inside
  | other => other

@[simp] private lemma visible_opaque (inside body : EncapStack) :
    (opaqueBody inside body).visibleHeader = body.visibleHeader := by cases body <;> rfl

def withHiddenContent (payload domain : Nat) (inside : EncapStack) (s : TunnelForwardingState) : TunnelForwardingState :=
  {s with frame := {s.frame with payload := payload, originDomain := domain, body := opaqueBody inside s.frame.body}}

def TransitAction : TunnelForwardingAction → Bool
  | .receive | .route | .forwardFilter | .inputFilter | .outputFilter | .forwardWithoutEncap | .linkTransmit | .bridge | .drop => true
  | _ => false

def transit (c : DataPlaneModel) : Cslib.LTS TunnelForwardingState TunnelForwardingAction where
  Tr s a t := DeviceDatapath.Step (ipsecOnly c) s a t ∧ TransitAction a = true

private def masked (p d : Nat) (inside : EncapStack) (o : TunnelForwardingAction × TunnelForwardingState) :=
  (o.1, withHiddenContent p d inside o.2)

@[simp] private lemma mask_visible (c : DataPlaneModel) (p d : Nat) (inside : EncapStack) (s : TunnelForwardingState) :
    (ipsecOnly c).visibleHeader (withHiddenContent p d inside s).frame = (ipsecOnly c).visibleHeader s.frame := by
  simp [ipsecOnly, TunnelForwardingModel.visibleHeader, withHiddenContent]

@[simp] private lemma mask_policy (c : DataPlaneModel) (p d : Nat) (inside : EncapStack) (s : TunnelForwardingState) (header : PacketPolicy.Packet) :
    policyHeader (ipsecOnly c) (withHiddenContent p d inside s) header = policyHeader (ipsecOnly c) s header := by
  simp [policyHeader, ipsecOnly, withHiddenContent]

@[simp] private lemma mask_stage (p d : Nat) (inner : EncapStack) (s : TunnelForwardingState) :
    (withHiddenContent p d inner s).datapathStage = s.datapathStage := rfl

@[simp] private lemma mask_iface (p d : Nat) (inner : EncapStack) (s : TunnelForwardingState) :
    (withHiddenContent p d inner s).iface = s.iface := rfl

private lemma mask_receive (c : DataPlaneModel) (p d : Nat) (inside : EncapStack) (s : TunnelForwardingState) :
    DeviceDatapath.receive (ipsecOnly c) (withHiddenContent p d inside s) =
      (DeviceDatapath.receive (ipsecOnly c) s).map (masked p d inside) := by
  simp only [DeviceDatapath.receive, mask_visible, mask_stage, mask_iface]
  cases h : (s.datapathStage == .received && ((ipsecOnly c).visibleHeader s.frame).isSome) <;>
    simp [guard, masked, withHiddenContent, TunnelForwardingState.advance, h, Function.comp_def] <;> rfl

private lemma mask_routing (c : DataPlaneModel) (p d : Nat) (inside : EncapStack) (s : TunnelForwardingState) :
    IpRouting.steps (ipsecOnly c) (withHiddenContent p d inside s) =
      (IpRouting.steps (ipsecOnly c) s).map (masked p d inside) := by
  simp only [IpRouting.steps, mask_visible, mask_stage]
  cases h : (ipsecOnly c).visibleHeader s.frame <;> cases stage : s.datapathStage <;>
    simp [IpRouting.routed, masked, withHiddenContent, TunnelForwardingModel.forwardedFrame, ipsecOnly, Function.comp_def]
  split <;> simp [List.map_map, Function.comp_def, masked, withHiddenContent]


private lemma mask_filter (c : DataPlaneModel) (p d : Nat) (inside : EncapStack) (s : TunnelForwardingState) :
    NetfilterAcl.steps (ipsecOnly c) (withHiddenContent p d inside s) =
      (NetfilterAcl.steps (ipsecOnly c) s).map (masked p d inside) := by
  simp only [NetfilterAcl.steps, mask_visible, mask_stage, mask_iface, NetfilterAcl.accept, mask_policy]
  cases h : (ipsecOnly c).visibleHeader s.frame <;> cases stage : s.datapathStage <;> simp
  all_goals repeat' split <;> try rfl

@[simp] private lemma no_link_admission (c : DataPlaneModel) (i : Nat) (outbound : Bool) (frame : TunnelFrame) :
    ¬ (ipsecOnly c).LinkAdmitted i outbound frame := by
  simp [TunnelForwardingModel.LinkAdmitted, ipsecOnly]

private lemma same_wire (c : DataPlaneModel) (i j : Nat) (a b : TunnelFrame) :
    (ipsecOnly c).wireAllowed i j a = (ipsecOnly c).wireAllowed i j b := by
  simp [TunnelForwardingModel.wireAllowed, no_link_admission, ipsecOnly, TunnelForwardingModel.LinkAdmitted]

private lemma transit_ipsec (c : DataPlaneModel) (p d : Nat) (inner : EncapStack)
    {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (h : (a,t) ∈ IpsecXfrm.steps (ipsecOnly c) s) (transitAction : TransitAction a = true) :
    DeviceDatapath.Step (ipsecOnly c) (withHiddenContent p d inner s) a (withHiddenContent p d inner t) := by
  cases stage : s.datapathStage <;> simp [IpsecXfrm.steps, stage] at h
  case received =>
    cases current : s.frame.body <;> simp [current] at h
    case ipsec wire body =>
      cases seen : body.visibleHeader <;> simp [seen] at h
      obtain ⟨_, _, _, _, _, _, rfl, rfl⟩ := h
      contradiction
  case filtered =>
    cases seen : (ipsecOnly c).visibleHeader s.frame <;> simp [seen] at h
    case some header =>
      by_cases bypass : (ipsecOnly c).ip.canBypassIpsec s.iface header
      · simp [bypass] at h
        obtain ⟨rfl, rfl⟩ := h
        apply DeviceDatapath.Step.ipsec
        simp only [IpsecXfrm.steps, mask_stage, mask_visible, mask_iface, stage, seen]
        simp [bypass, withHiddenContent, TunnelForwardingState.advance]
      · simp [bypass] at h
        obtain ⟨_, _, _, rfl, rfl⟩ := h
        contradiction

theorem transit_step_preserves_hidden_content (c : DataPlaneModel) (p d : Nat) (inner : EncapStack)
    {s t : TunnelForwardingState} {a : TunnelForwardingAction} (h : (transit c).Tr s a t) :
    DeviceDatapath.Step (ipsecOnly c) (withHiddenContent p d inner s) a (withHiddenContent p d inner t) := by
  obtain ⟨hop, permitted⟩ := h
  cases hop with
  | receive choices =>
    apply DeviceDatapath.Step.receive
    rw [mask_receive]
    exact List.mem_map_of_mem (f := masked p d inner) choices
  | routing choices =>
    apply DeviceDatapath.Step.routing
    rw [mask_routing]
    exact List.mem_map_of_mem (f := masked p d inner) choices
  | filter choices =>
    apply DeviceDatapath.Step.filter
    rw [mask_filter]
    exact List.mem_map_of_mem (f := masked p d inner) choices
  | ipsec choices => exact transit_ipsec c p d inner choices permitted
  | macsec choices => cases st : s.datapathStage <;> simp [MacsecSecY.steps, st, ipsecOnly] at choices
  | tunnel choices => simp [L2Tunnel.steps, ipsecOnly] at choices
  | bridge choices =>
    simp [L2Bridge.steps, TunnelForwardingModel.bridgeAllowed, guard, ipsecOnly, TunnelForwardingModel.LinkAdmitted] at choices
  | link choices =>
    simp [L2Bridge.transmit, guard] at choices
    obtain ⟨stage, _, target, connected, wire, rfl, rfl, rfl⟩ := choices
    apply DeviceDatapath.Step.link
    simp [L2Bridge.transmit, mask_stage, mask_iface, stage, guard]
    exact ⟨_, target, (same_wire c _ _ _ _).trans connected, wire, rfl⟩
  | deliver choices =>
    cases st : s.datapathStage <;> cases shape : s.frame.body <;>
      simp [DeviceDatapath.deliver, guard, st, shape] at choices <;> simp_all [TransitAction]
  | drop => exact DeviceDatapath.Step.drop

theorem transit_path_preserves_hidden_content (c : DataPlaneModel) (payload domain : Nat)
    (inside : EncapStack) {start finish : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : (transit c).MTr start actions finish) :
    (DeviceDatapath.lts (ipsecOnly c)).MTr (withHiddenContent payload domain inside start) actions
      (withHiddenContent payload domain inside finish) := by
  induction run with
  | refl => exact .refl
  | stepL step _ rest => exact .stepL (transit_step_preserves_hidden_content c payload domain inside step) rest

theorem recovered_content_follows_checked_transit (c : DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) (conditions : LocalDomainConditions c stack allowed)
    (payload domain : Nat) (inside : EncapStack) {start finish : TunnelForwardingState}
    {actions : List TunnelForwardingAction} (run : (transit c).MTr start actions finish)
    (initial : EnclaveInvariant c stack allowed (withHiddenContent payload domain inside start)) :
    EnclaveInvariant c stack allowed (withHiddenContent payload domain inside finish) :=
  execution_preserves_enclave_invariant c stack allowed conditions
    (transit_path_preserves_hidden_content c payload domain inside run) initial

end TDN.MultiProtocolForwarding.BlackTransit
