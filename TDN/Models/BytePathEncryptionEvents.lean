import TDN.Models.PayloadByteOriginPath
import TDN.Models.ByteFlowsWithKernelReplies
import TDN.Models.PlaintextReassemblyPreservesEnclave
import TDN.Models.SingleEnclaveDeviceReplies
import TDN.Models.MultiProtocolEncryptionEvents

namespace TDN.ByteProtectionEvents
open DataPlaneForwarding

def encapLayerIds : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState → List Nat
  | .network state | .generated state _ _ | .routed state _ _ _ => state.frame.body.protectionLayers
  | .consumed => []

def lts (c : DataPlaneForwarding.DataPlaneModel) (strict uniformOwners : List Nat) :=
  PayloadByteOriginPath.lts
    (KernelResponses.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (UniformDomainResponses.responseConfig c strict uniformOwners))
    (ResponseByteFlows.assembly MultiProtocolForwarding.PlainByteAssembly)

def EncryptionEvent (c : DataPlaneForwarding.DataPlaneModel) (tag : Nat)
    (left : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
    (action : Option (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))
    (right : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  ∃ before after, left = .network before ∧ right = .network after ∧
    action = some (.network .encryptIPsec) ∧ DeviceDatapath.Step (MultiProtocolForwarding.ipsecOnly c) before .encryptIPsec after ∧
    after.frame.body.protectionLayers = tag :: before.frame.body.protectionLayers

lemma added_tag_is_actual_encryption (c : DataPlaneForwarding.DataPlaneModel) (strict uniformOwners : List Nat)
    {before after : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState}
    {action : Option (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)} {tag : Nat}
    (step : (lts c strict uniformOwners).Tr before action after)
    (absent : tag ∉ encapLayerIds before) (present : tag ∈ encapLayerIds after) :
    EncryptionEvent c tag before action after := by
  cases step with
  | network operation =>
    cases operation with
    | network step =>
      obtain ⟨label, added⟩ := MultiProtocolForwarding.missing_layer_requires_encryption step absent present
      rcases label with rfl | rfl
      · exact ⟨_, _, rfl, rfl, rfl, step, added⟩
      · cases_datapath step
        case encryptMACsec _ _ none _ _ _ => simp [MultiProtocolForwarding.ipsecOnly] at none
    | generate => exact False.elim (absent present)
    | route => exact False.elim (absent present)
    | emit => simp [encapLayerIds, UniformDomainResponses.responseConfig, MultiProtocolForwarding.TunnelForwardingState.clearReply, LayeredFrame.EncapStack.protectionLayers] at present
    | consume => simp [encapLayerIds] at present
  | assemble compatible =>
    cases before <;> cases after <;>
      simp only [ResponseByteFlows.assembly] at compatible <;> try contradiction
    obtain ⟨h, shape⟩ | ⟨h, shape⟩ := compatible.2.2.2.2 <;>
      simp [encapLayerIds, shape, LayeredFrame.EncapStack.protectionLayers] at present

theorem trace_tag_addition_has_encryption (c : DataPlaneForwarding.DataPlaneModel) (strict uniformOwners : List Nat)
    (tag : Nat) {before after : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState}
    {actions : List (Option (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (lts c strict uniformOwners).MTr before actions after)
    (absent : tag ∉ encapLayerIds before) (present : tag ∈ encapLayerIds after) :
    TraceEvents.Contains (lts c strict uniformOwners) before actions after
      (EncryptionEvent c tag) := by
  have event := TraceEvents.changing_predicate_has_event
    (lts c strict uniformOwners) (fun state => tag ∉ encapLayerIds state) run absent (fun no => no present)
  apply TraceEvents.map_event _ event
  intro left action right step changed
  exact added_tag_is_actual_encryption c strict uniformOwners step changed.1
    (Classical.not_not.mp changed.2)

lemma domain_lineage_preservation (c : DataPlaneForwarding.DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (allowed : Nat → Prop) (strict uniformOwners : List Nat)
    (conditions : LocalDomainConditions c expectedEncapStack allowed)
    (guards : ∀ iface, c.owner iface ∈ strict →
      c.outputDefaultPolicy iface = .deny ∧ ∀ rule ∈ c.outputRules iface,
        rule.verdict = .allow → KernelResponses.SafeResponseRule rule)
    (uniform : ∀ owner ∈ uniformOwners, UniformDomainResponses.Uniform c expectedEncapStack allowed owner) :
    (lts c strict uniformOwners).TrInv
      (KernelResponses.ProvenanceInvariant (UniformDomainResponses.responseConfig c strict uniformOwners)
        (MultiProtocolForwarding.EnclaveInvariant c expectedEncapStack allowed)) := by
  apply PayloadByteOriginPath.local_checks_preserve_lineage
  · exact KernelResponses.local_reply_checks_preserve_network_safety
      (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (UniformDomainResponses.responseConfig c strict uniformOwners)
      (MultiProtocolForwarding.EnclaveInvariant c expectedEncapStack allowed)
      (fun _ _ _ step safe => MultiProtocolForwarding.ipsec_step_preserves_enclave conditions step safe)
      (UniformDomainResponses.reply_preserves_domain c expectedEncapStack allowed strict uniformOwners
        conditions guards uniform)
  · intro before after compatible safe
    cases before <;> cases after <;>
      simp only [ResponseByteFlows.assembly] at compatible <;> try contradiction
    exact MultiProtocolForwarding.plain_assembly_preserves_enclave c expectedEncapStack allowed compatible safe

end TDN.ByteProtectionEvents
