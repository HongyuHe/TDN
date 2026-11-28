import TDN.Requirements.IpsecFlowTunnelNames
import TDN.Models.ExecutableAclMatchers

namespace TDN.Requirements.Msc
open Compliance LayeredFrame MultiProtocolForwarding DataPlaneForwarding

structure IpsecFlowEndpoints where
  flow : Flow
  originDomain : Nat
  sourceInnerOwner : Nat
  sourceHostOwner : Nat
  destinationInnerOwner : Nat
  destinationHostOwner : Nat
  innerSaTuple : EspSaTuple
  outerSaTuple : EspSaTuple
  remoteLow : Nat
  remoteHigh : Nat

def IpsecFlowEndpoints.SourceSide (selected : IpsecFlowEndpoints) (owner : Nat) : Prop :=
  owner = selected.sourceInnerOwner ∨ owner = selected.sourceHostOwner

def IpsecFlowEndpoints.DestinationSide (selected : IpsecFlowEndpoints) (owner : Nat) : Prop :=
  owner = selected.destinationInnerOwner ∨ owner = selected.destinationHostOwner

def IpsecFlowEndpoints.RemoteHeader (selected : IpsecFlowEndpoints) : Option PacketPolicy.Packet → Prop
  | none => False
  | some header => selected.remoteLow ≤ header.destination ∧ header.destination ≤ selected.remoteHigh

def IpsecFlowEndpoints.AllowsEspSa (selected : IpsecFlowEndpoints) (saTuple : EspSaTuple) : Prop :=
  saTuple = selected.innerSaTuple ∨ saTuple = selected.outerSaTuple

def IpsecFlowEndpoints.PlainAllowed (selected : IpsecFlowEndpoints) (owner : Nat → Nat)
    (iface : Nat) (body : EncapStack) : Prop :=
  selected.SourceSide (owner iface) ∨
    (selected.DestinationSide (owner iface) ∧ selected.RemoteHeader body.originalHeader)

def IpsecFlowEndpoints.OutgoingPolicy (selected : IpsecFlowEndpoints) (owner : Nat)
    (expectedEncapStack : List Nat) (policy : IpsecPolicy) (association : InstalledSa) : Prop :=
  (policy.tag = 1 ∧ expectedEncapStack = [1] ∧
    (selected.SourceSide owner → policy.saTuple association = selected.innerSaTuple ∧
      selected.remoteLow ≤ policy.destinationLow ∧ policy.destinationHigh ≤ selected.remoteHigh) ∧
    (selected.DestinationSide owner →
      policy.destinationHigh < selected.remoteLow ∨ selected.remoteHigh < policy.destinationLow)) ∨
  (policy.tag = 2 ∧ expectedEncapStack = [2, 1] ∧
    (policy.matches (mkOuterHeader selected.innerSaTuple.sender selected.innerSaTuple.receiver "esp" 0 0) = true →
      policy.saTuple association = selected.outerSaTuple))

def IpsecFlowEndpoints.IncomingPolicy (selected : IpsecFlowEndpoints) (owner : Nat)
    (expectedEncapStack : List Nat) (policy : IpsecPolicy) (association : InstalledSa) : Prop :=
  (policy.tag = 1 ∧ expectedEncapStack = [1] ∧
    (policy.saTuple association = selected.innerSaTuple → selected.DestinationSide owner)) ∨
  (policy.tag = 2 ∧ expectedEncapStack = [2, 1])

structure IpsecFlowPolicyChecks {S A : Type} (binding : DeviceExecutionBinding S A)
    (selected : IpsecFlowEndpoints) (expectedEncapStack : Nat → List Nat) : Prop where
  innerTag : selected.innerSaTuple.tag = 1
  outerTag : selected.outerSaTuple.tag = 2
  innerName : binding.ipsecTunnel selected.innerSaTuple = selected.flow.innerTunnel
  outerName : binding.ipsecTunnel selected.outerSaTuple = selected.flow.outerTunnel
  outgoing : ∀ iface policy association,
    policy ∈ binding.configuration.ip.egressPolicies iface →
    association ∈ binding.configuration.ip.egressSAs iface → saMatchesPolicy association policy →
    (expectedEncapStack iface).head? = some policy.tag → selected.OutgoingPolicy (binding.configuration.ip.owner iface) (expectedEncapStack iface) policy association
  incoming : ∀ iface policy association,
    policy ∈ binding.configuration.ip.ingressPolicies iface →
    association ∈ binding.configuration.ip.ingressSAs iface → saMatchesPolicy association policy →
    (expectedEncapStack iface).head? = some policy.tag → selected.IncomingPolicy (binding.configuration.ip.owner iface) (expectedEncapStack iface) policy association

lemma plain_ipsec_flow_visible_header {S A : Type} (binding : DeviceExecutionBinding S A)
    (selected : IpsecFlowEndpoints) (processing : HeaderProcessing)
    (mode : binding.configuration.headerProcessing = some processing)
    (frame : LayeredFrame.TunnelFrame) (header : PacketPolicy.Packet)
    (coherent : frame.HeadersWellFormed) (visible : binding.configuration.visibleHeader frame = some header)
    (valid : FlowIPsecBody binding selected.flow selected.RemoteHeader selected.AllowsEspSa frame.body)
    (empty : frame.body.protectionLayers = []) :
    ∃ original, frame.body.originalHeader = some original ∧ HeaderIdentity header original := by
  have actual : frame.visibleHeader = some header := by simpa only [TunnelForwardingModel.visibleHeader, mode] using visible
  obtain ⟨nominal, nominalVisible, identity⟩ := LayeredFrame.TunnelFrame.well_formed_visible coherent header actual
  cases body : frame.body with
  | datagram packet =>
    have same : packet = nominal := by simpa only [body, EncapStack.visibleHeader, Option.some.injEq] using nominalVisible
    exact ⟨packet, rfl, same ▸ identity⟩
  | ethernet packet => simp only [body, EncapStack.visibleHeader, reduceCtorEq] at nominalVisible
  | ipsec saTuple contents => simp only [body, EncapStack.protectionLayers, List.cons_ne_nil] at empty
  | macsecEncrypted | macsecWithOptions | l2Tunnel => simp only [body, FlowIPsecBody] at valid

lemma ipsec_flow_outgoing_policy_named {S A : Type} (binding : DeviceExecutionBinding S A)
    (selected : IpsecFlowEndpoints) (expectedEncapStack : Nat → List Nat)
    (checks : IpsecFlowPolicyChecks binding selected expectedEncapStack)
    (processing : HeaderProcessing) (mode : binding.configuration.headerProcessing = some processing)
    (iface : Nat) (frame : LayeredFrame.TunnelFrame) (header : PacketPolicy.Packet) (policy : IpsecPolicy) (association : InstalledSa)
    (coherent : frame.HeadersWellFormed) (visible : binding.configuration.visibleHeader frame = some header)
    (matched : policy ∈ lookupSpdPolicies (binding.configuration.ip.egressPolicies iface) header)
    (installed : association ∈ binding.configuration.ip.egressSAs iface) (bound : saMatchesPolicy association policy)
    (valid : FlowIPsecBody binding selected.flow selected.RemoteHeader selected.AllowsEspSa frame.body)
    (plain : frame.body.protectionLayers = [] → selected.PlainAllowed binding.configuration.ip.owner iface frame.body)
    (stack : policy.tag :: frame.body.protectionLayers = expectedEncapStack iface) :
    FlowEspSa binding selected.flow selected.RemoteHeader (policy.saTuple association) selected.AllowsEspSa frame.body := by
  have configured := matched_policy_is_configured matched
  rcases checks.outgoing iface policy association configured.1 installed bound
    (by rw [← stack]; rfl) with inner | outer
  · have empty : frame.body.protectionLayers = [] := by
      rw [inner.1, inner.2.1] at stack
      exact (List.cons.inj stack).2
    obtain ⟨original, originalHeader, identity⟩ := plain_ipsec_flow_visible_header binding selected processing mode
      frame header coherent visible valid empty
    have ranges := configured.2
    simp only [IpsecPolicy.matches, decide_eq_true_eq] at ranges
    have destination := identity.destination
    have sourceSide : selected.SourceSide (binding.configuration.ip.owner iface) := by
      rcases plain empty with source | ⟨destinationSide, remote⟩
      · exact source
      · have disjoint := inner.2.2.2 destinationSide
        simp only [originalHeader, IpsecFlowEndpoints.RemoteHeader] at remote
        rcases disjoint with before | after <;> omega
    obtain ⟨saTuple, lower, upper⟩ := inner.2.2.1 sourceSide
    refine ⟨Or.inl saTuple, Or.inl ⟨inner.1, ?_, ?_⟩⟩
    · simpa only [saTuple] using checks.innerName
    · simp only [originalHeader, IpsecFlowEndpoints.RemoteHeader]
      omega
  · have layers : frame.body.protectionLayers = [1] := by
      rw [outer.1, outer.2.1] at stack
      exact (List.cons.inj stack).2
    have saTuple : ∃ contents, frame.body = .ipsec selected.innerSaTuple contents := by
      cases body : frame.body with
      | datagram | ethernet => simp [body, EncapStack.protectionLayers] at layers
      | ipsec association contents =>
        have tag : association.tag = 1 := by
          have shaped : association.tag :: contents.protectionLayers = [1] := by simpa only [body, EncapStack.protectionLayers] using layers
          exact (List.cons.inj shaped).1
        have currentValid : FlowIPsecBody binding selected.flow selected.RemoteHeader selected.AllowsEspSa (.ipsec association contents) := by simpa only [body] using valid
        have validSa := currentValid.1.1
        rcases validSa with same | same
        · exact ⟨contents, by simpa only [same] using body⟩
        · have impossible : association.tag = 2 := same ▸ checks.outerTag
          omega
      | macsecEncrypted | macsecWithOptions | l2Tunnel => simp only [body, FlowIPsecBody] at valid
    obtain ⟨contents, body⟩ := saTuple
    have actual : frame.visibleHeader = some header := by simpa only [TunnelForwardingModel.visibleHeader, mode] using visible
    obtain ⟨nominal, nominalVisible, identity⟩ := LayeredFrame.TunnelFrame.well_formed_visible coherent header actual
    have same : mkOuterHeader selected.innerSaTuple.sender selected.innerSaTuple.receiver "esp" 0 0 = nominal := by
      simpa only [body, EncapStack.visibleHeader, Option.some.injEq] using nominalVisible
    have nominalMatched : policy.matches (mkOuterHeader selected.innerSaTuple.sender selected.innerSaTuple.receiver "esp" 0 0) = true := by
      simpa only [IpsecPolicy.matches, identity.source, identity.destination, ← same] using configured.2
    have selectedSa := outer.2.2 nominalMatched
    exact ⟨Or.inr selectedSa, Or.inr ⟨outer.1, by simpa only [selectedSa] using checks.outerName⟩⟩

lemma ipsec_flow_incoming_plain_destination {S A : Type} (binding : DeviceExecutionBinding S A)
    (selected : IpsecFlowEndpoints) (expectedEncapStack : Nat → List Nat)
    (checks : IpsecFlowPolicyChecks binding selected expectedEncapStack)
    (iface : Nat) (policy : IpsecPolicy) (association : InstalledSa) (body : EncapStack)
    (configured : policy ∈ binding.configuration.ip.ingressPolicies iface)
    (installed : association ∈ binding.configuration.ip.ingressSAs iface) (bound : saMatchesPolicy association policy)
    (valid : FlowIPsecBody binding selected.flow selected.RemoteHeader selected.AllowsEspSa (.ipsec (policy.saTuple association) body))
    (stack : policy.tag :: body.protectionLayers = expectedEncapStack iface) (empty : body.protectionLayers = []) :
    selected.PlainAllowed binding.configuration.ip.owner iface body := by
  rcases checks.incoming iface policy association configured installed bound
    (by rw [← stack]; rfl) with inner | outer
  · have saTuple : policy.saTuple association = selected.innerSaTuple := by
      rcases valid.1.1 with selectedInner | selectedOuter
      · exact selectedInner
      · have tag := congrArg EspSaTuple.tag selectedOuter
        simp [IpsecPolicy.saTuple, inner.1, checks.outerTag] at tag
    have remote : selected.RemoteHeader body.originalHeader := by
      rcases valid.1.2 with innerValid | outerValid
      · exact innerValid.2.2
      · simp [IpsecPolicy.saTuple, inner.1] at outerValid
    exact Or.inr ⟨inner.2.2 saTuple, remote⟩
  · simp [empty, outer.1, outer.2] at stack

end TDN.Requirements.Msc
