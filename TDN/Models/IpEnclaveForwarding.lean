import TDN.Models.Datapath.IpInterfaceConditions
import TDN.Models.MultiProtocolEncapPreservation

namespace TDN.MultiProtocolForwarding

open LayeredFrame
open DataPlaneForwarding (DataPlaneModel InstalledSa IpsecPolicy LocalDomainConditions)

def EnclaveProcessing (tables : DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) (s : TunnelForwardingState) : Prop :=
  Processing (ipsecOnly tables) stack s ∧ allowed s.ingressIface

def EnclaveInvariant (tables : DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) (s : TunnelForwardingState) : Prop :=
  match s.datapathStage with
  | .received | .egressReady => s.frame.body.protectionLayers = stack s.iface ∧ allowed s.iface
  | .ingress | .localInput => EnclaveProcessing tables stack allowed s ∧ s.ingressIface = s.iface
  | .localOutput | .outputRouted =>
      EnclaveProcessing tables stack allowed s ∧ tables.canOriginateTraffic s.ingressIface ∧
      s.authenticatedInboundPolicies = []
  | .routed => EnclaveProcessing tables stack allowed s
  | .filtered => EnclaveProcessing tables stack allowed s ∧ ∃ header,
      s.frame.body.visibleHeader = some header ∧ AcceptedHook (ipsecOnly tables) s header
  | .encapsulated => (s.frame.body.protectionLayers = stack s.iface ∧ allowed s.iface) ∧
      ∃ policy ∈ tables.egressPolicies s.iface, ∃ association body,
        DataPlaneForwarding.saMatchesPolicy association policy ∧
        s.frame.body = .ipsec (policy.saTuple association) body
  | .delivered => allowed s.iface ∧
      ∀ header, s.frame.body = .datagram header → EnclaveProcessing tables stack allowed s ∧ s.ingressIface = s.iface
  | .dropped => True

private lemma accepted_enclave_hook {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) (s : TunnelForwardingState) (header : PacketPolicy.Packet)
    (processing : EnclaveProcessing tables stack allowed s) (accepts : AcceptedHook (ipsecOnly tables) s header) :
    ((DataPlaneForwarding.lookupSpdPolicies (tables.egressPolicies s.iface) header = [] →
      DataPlaneForwarding.encapStackAfterIngress stack s.ingressIface s.authenticatedInboundPolicies = stack s.iface) ∧
    (∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies (tables.egressPolicies s.iface) header,
      policy.tag :: DataPlaneForwarding.encapStackAfterIngress stack s.ingressIface s.authenticatedInboundPolicies =
        stack s.iface)) ∧ allowed s.iface := by
  let input := ipFrame (ipsecOnly tables) s header
  rcases accepts with forward | ⟨empty, origin, output⟩
  · exact checks.forward s.iface input s.authenticatedInboundPolicies rfl processing.1.2.1
      processing.1.2.2 processing.2 forward
  · have source : tables.canOriginateTraffic input.ingressIface := by
      simpa [input, ipFrame, LocalHeader, ipsecOnly] using origin
    have accepted : PacketPolicy.AclAllows (tables.outputRules s.iface) (tables.outputDefaultPolicy s.iface)
        (DataPlaneForwarding.policyPacket tables s.iface input []) := by
      rw [← empty]
      exact output
    rw [empty]
    exact checks.output s.iface input source rfl processing.1.2.2 processing.2 accepted

lemma _root_.TDN.DeviceDatapath.receive_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ DeviceDatapath.receive (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using DeviceDatapath.cases_receive
  case receive _ stage visible tracking =>
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨⟨⟨valid.1, Or.inl rfl, rfl⟩, valid.2⟩, rfl⟩

lemma _root_.TDN.IpRouting.steps_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ IpRouting.steps (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using IpRouting.cases_steps
  case routeDecision _ r stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨⟨valid.1.1.1, valid.1.1.2.1, (checks.routeOwner r selected.1).trans
      ((congrArg tables.owner entry).trans valid.1.1.2.2)⟩, valid.1.2⟩
  case routeLocalOutputDecision _ r stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨⟨⟨valid.1.1.1, valid.1.1.2.1, (checks.routeOwner r selected.1).trans
      ((congrArg tables.owner entry).trans valid.1.1.2.2)⟩, valid.1.2⟩, valid.2⟩
  case routeOuterPacketDecision header r stage visible permission =>
    obtain ⟨selected, entry⟩ := permission
    simp only [EnclaveInvariant, stage] at valid
    obtain ⟨⟨layers, permitted⟩, policy, member, association, body, bound, shape⟩ := valid
    have seen : s.frame.body.visibleHeader = some header := visible
    have dst : header.destination = policy.receiver := by
      simp only [shape, EncapStack.visibleHeader, Option.some.injEq] at seen
      rw [← seen]
      exact bound.2.2.1
    have top : (stack s.iface).head? = some policy.tag := by rw [← layers, shape]; rfl
    obtain ⟨same, next⟩ := checks.routeOuterPacket _ policy member top permitted header dst r selected entry
    exact ⟨layers.trans same, next⟩

lemma _root_.TDN.NetfilterAcl.steps_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ NetfilterAcl.steps (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using NetfilterAcl.cases_steps
  case forwardFilterDecision header stage visible permission =>
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨valid, header, visible, Or.inl permission⟩
  case outputFilterDecision header stage visible permission =>
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨valid.1, header, visible, Or.inr ⟨valid.2.2, Or.inl valid.2.1, permission⟩⟩
  case inputFilterDecision _ stage visible permission =>
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨⟨⟨valid.1.1.1, valid.1.1.2.1, valid.1.1.2.2⟩, valid.1.2⟩, valid.2⟩

lemma _root_.TDN.IpsecXfrm.steps_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ IpsecXfrm.steps (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using IpsecXfrm.cases_steps
  case encryptIPsecDecision header policy association stage visible permission =>
    obtain ⟨selected, _, bound⟩ := permission
    simp only [EnclaveInvariant, stage] at valid
    obtain ⟨processing, previous, observed, accepted⟩ := valid
    have same : previous = header := Option.some.inj (observed.symm.trans visible)
    subst previous
    have effect := accepted_enclave_hook checks s header processing accepted
    exact ⟨⟨(congrArg (List.cons policy.tag) processing.1.1).trans (effect.1.2 policy selected), effect.2⟩,
      policy, (DataPlaneForwarding.matched_policy_is_configured selected).1, association, s.frame.body, bound, rfl⟩
  case forwardWithoutEncapDecision header stage visible permission =>
    simp only [EnclaveInvariant, stage] at valid
    obtain ⟨processing, previous, observed, accepted⟩ := valid
    have same : previous = header := Option.some.inj (observed.symm.trans visible)
    subst previous
    have effect := accepted_enclave_hook checks s header processing accepted
    exact ⟨processing.1.1.trans (effect.1.1 permission), effect.2⟩
  case decryptIPsecDecision policy association body header stage encrypted visible permission tracking =>
    obtain ⟨configured, _, _, _⟩ := permission
    simp only [EnclaveInvariant, stage] at valid
    have layers : policy.tag :: body.protectionLayers = stack s.iface := by
      simpa only [encrypted, EncapStack.protectionLayers, DataPlaneForwarding.IpsecPolicy.saTuple] using valid.1
    exact ⟨⟨⟨congrArg List.tail layers, Or.inr ⟨policy, configured, rfl, body.protectionLayers, layers.symm⟩,
      rfl⟩, valid.2⟩, rfl⟩

lemma _root_.TDN.MacsecSecY.steps_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ MacsecSecY.steps (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using MacsecSecY.cases_steps
  case encryptMACsec _ _ member _ _ _ => simp [ipsecOnly] at member
  case protectMACsec _ _ member _ _ _ _ _ _ => simp [ipsecOnly] at member
  case decryptMACsec _ _ _ _ member _ _ _ _ _ => simp [ipsecOnly] at member
  case validateMACsec _ _ _ _ _ _ member _ _ _ _ _ => simp [ipsecOnly] at member
  case uncheckedMACsec _ member _ _ _ => simp [ipsecOnly] at member
  case unprotectedMACsec _ member _ _ _ _ => simp [ipsecOnly] at member

lemma _root_.TDN.L2Tunnel.steps_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ L2Tunnel.steps (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using L2Tunnel.cases_steps
  case encapsulate _ member _ _ => simp [ipsecOnly] at member
  case decapsulate _ _ member _ _ _ => simp [ipsecOnly] at member

lemma _root_.TDN.L2Bridge.steps_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ L2Bridge.steps (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using L2Bridge.cases_steps
  case bridge next stage connected | bridgeOutput next stage connected =>
    simp only [EnclaveInvariant, stage] at valid
    obtain ⟨same, permitted⟩ := checks.bridge _ next [] connected (Or.inl rfl) valid.2
    exact ⟨valid.1.trans same, permitted⟩

lemma _root_.TDN.L2Bridge.transmit_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ L2Bridge.transmit (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using L2Bridge.cases_transmit
  case linkTransmit next stage linked =>
    simp only [EnclaveInvariant, stage] at valid
    obtain ⟨same, permitted⟩ := checks.link _ _ linked valid.2
    exact ⟨valid.1.trans same, permitted⟩

lemma _root_.TDN.DeviceDatapath.deliver_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (execution : (a, t) ∈ DeviceDatapath.deliver (ipsecOnly tables) s) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases_component execution using DeviceDatapath.cases_deliver
  case deliver _ domain stage plain recipient =>
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨valid.2 ▸ valid.1.2, fun _ _ => valid⟩
  case deliverEthernet header domain stage plain recipient =>
    simp only [EnclaveInvariant, stage] at valid
    exact ⟨valid.2, fun _ impossible => by simp [plain] at impossible⟩

lemma step_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (step : DeviceDatapath.Step (ipsecOnly tables) s a t) (valid : EnclaveInvariant tables stack allowed s) :
    EnclaveInvariant tables stack allowed t := by
  cases step with
  | receive member => exact DeviceDatapath.receive_preserves_enclave checks member valid
  | routing member => exact IpRouting.steps_preserves_enclave checks member valid
  | filter member => exact NetfilterAcl.steps_preserves_enclave checks member valid
  | ipsec member => exact IpsecXfrm.steps_preserves_enclave checks member valid
  | macsec member => exact MacsecSecY.steps_preserves_enclave checks member valid
  | tunnel member => exact L2Tunnel.steps_preserves_enclave checks member valid
  | bridge member => exact L2Bridge.steps_preserves_enclave checks member valid
  | link member => exact L2Bridge.transmit_preserves_enclave checks member valid
  | deliver member => exact DeviceDatapath.deliver_preserves_enclave checks member valid
  | drop =>
    trivial

lemma ipsec_step_preserves_enclave {tables : DataPlaneModel} {stack : Nat → List Nat} {allowed : Nat → Prop}
    (checks : LocalDomainConditions tables stack allowed) {s t : TunnelForwardingState} {a : TunnelForwardingAction}
    (step : DeviceDatapath.Step (ipsecOnly tables) s a t) :
    EnclaveInvariant tables stack allowed s → EnclaveInvariant tables stack allowed t :=
  step_preserves_enclave checks (step)

theorem initial_enclave_invariant (tables : DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) {s : TunnelForwardingState}
    (origin : (s.datapathStage = .localOutput ∧ ∃ header, s.frame.body = .datagram header) ∨
      (s.datapathStage = .egressReady ∧ ∃ header, s.frame.body = .ethernet header))
    (entry : s.ingressIface = s.iface) (clear : s.authenticatedInboundPolicies = [])
    (source : stack s.iface = [] ∧ tables.canOriginateTraffic s.iface ∧ allowed s.iface) :
    EnclaveInvariant tables stack allowed s := by
  rcases origin with ⟨stage, header, datagram⟩ | ⟨stage, header, ethernet⟩
  · simp [EnclaveInvariant, EnclaveProcessing, Processing, DataPlaneForwarding.LocalAuthentication,
    DataPlaneForwarding.encapStackAfterIngress, stage, entry, clear, datagram, EncapStack.protectionLayers,
    source.1, source.2.1, source.2.2, ipsecOnly]
  · simp [EnclaveInvariant, stage, ethernet, EncapStack.protectionLayers, source.1, source.2.2]

theorem execution_preserves_enclave_invariant (tables : DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) (checks : LocalDomainConditions tables stack allowed)
    {s t : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : ForwardsAlongTrace (ipsecOnly tables) s actions t)
    (initial : EnclaveInvariant tables stack allowed s) : EnclaveInvariant tables stack allowed t :=
  Cslib.LTS.mtrInv_of_trInv (lts := DeviceDatapath.lts (ipsecOnly tables))
    (p := EnclaveInvariant tables stack allowed)
    (fun _ _ _ step => ipsec_step_preserves_enclave checks step) _ _ _ run initial

theorem ipsec_delivery_stays_in_enclave (tables : DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) (checks : LocalDomainConditions tables stack allowed)
    {s t : TunnelForwardingState} {actions : List TunnelForwardingAction}
    (run : ForwardsAlongTrace (ipsecOnly tables) s actions t)
    (origin : (s.datapathStage = .localOutput ∧ ∃ header, s.frame.body = .datagram header) ∨
      (s.datapathStage = .egressReady ∧ ∃ header, s.frame.body = .ethernet header))
    (entry : s.ingressIface = s.iface) (clear : s.authenticatedInboundPolicies = [])
    (source : stack s.iface = [] ∧ tables.canOriginateTraffic s.iface ∧ allowed s.iface)
    (finished : t.datapathStage = .delivered) : allowed t.iface := by
  have initial := initial_enclave_invariant tables stack allowed origin entry clear source
  have final := execution_preserves_enclave_invariant tables stack allowed checks run initial
  simp only [EnclaveInvariant, finished] at final
  exact final.1

end TDN.MultiProtocolForwarding
