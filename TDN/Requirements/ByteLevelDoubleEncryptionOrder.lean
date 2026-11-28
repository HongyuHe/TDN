import TDN.Models.BytePathEncryptionEvents
import TDN.Requirements.ByteLevelReplyEnclaveIsolation

namespace TDN.Requirements
open DataPlaneForwarding

def BytePathOrderedEncryptions (c : DataPlaneForwarding.DataPlaneModel) (strict uniformOwners : List Nat)
    (innerTag outerTag : Nat) (before : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
    (actions : List (Option (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)))
    (after : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  ∃ earlier later left action right,
    actions = earlier ++ action :: later ∧
    (ByteProtectionEvents.lts c strict uniformOwners).MTr before earlier left ∧
    (ByteProtectionEvents.lts c strict uniformOwners).Tr left action right ∧
    (ByteProtectionEvents.lts c strict uniformOwners).MTr right later after ∧
    ByteProtectionEvents.EncryptionEvent c outerTag left action right ∧
    TraceEvents.Contains (ByteProtectionEvents.lts c strict uniformOwners) before earlier left
      (ByteProtectionEvents.EncryptionEvent c innerTag)

theorem byte_path_nested_layers_require_ordered_encryptions
    (c : DataPlaneForwarding.DataPlaneModel) (expectedEncapStack : Nat → List Nat) (allowed : Nat → Prop)
    (strict uniformOwners : List Nat)
    (conditions : LocalDomainConditions c expectedEncapStack allowed)
    (guards : GatewayResponseGuards c strict)
    (uniform : ∀ owner ∈ uniformOwners, UniformDomainResponses.Uniform c expectedEncapStack allowed owner)
    (innerTag outerTag : Nat)
    (placement : ∀ iface, (expectedEncapStack iface).head? = some outerTag →
      expectedEncapStack iface = [outerTag, innerTag])
    {before after : KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState}
    {actions : List (Option (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ByteProtectionEvents.lts c strict uniformOwners).MTr before actions after)
    (initial : KernelResponses.ProvenanceInvariant
      (UniformDomainResponses.responseConfig c strict uniformOwners)
      (MultiProtocolForwarding.EnclaveInvariant c expectedEncapStack allowed) before)
    (empty : ByteProtectionEvents.encapLayerIds before = [])
    (present : outerTag ∈ ByteProtectionEvents.encapLayerIds after) :
    BytePathOrderedEncryptions c strict uniformOwners innerTag outerTag before actions after := by
  obtain ⟨earlier, later, left, action, right, sequence, first, step, last, outerEvent⟩ :=
    ByteProtectionEvents.trace_tag_addition_has_encryption c strict uniformOwners outerTag run
      (by simp [empty]) present
  obtain ⟨encBefore, encAfter, rfl, rfl, label, operation, added⟩ := outerEvent
  have preservation := ByteProtectionEvents.domain_lineage_preservation
    c expectedEncapStack allowed strict uniformOwners conditions guards uniform
  have safe := Cslib.LTS.mtrInv_of_trInv preservation before _ (.network encAfter)
    (first.stepR (ByteProtectionEvents.lts c strict uniformOwners) step) initial
  change MultiProtocolForwarding.EnclaveInvariant c expectedEncapStack allowed encAfter at safe
  have datapathStage : encAfter.datapathStage = .encapsulated := by cases_datapath operation <;> rfl
  simp only [MultiProtocolForwarding.EnclaveInvariant, datapathStage] at safe
  have head : (expectedEncapStack encAfter.iface).head? = some outerTag := by
    rw [← safe.1.1, added]
    rfl
  have inner : encBefore.frame.body.protectionLayers = [innerTag] :=
    (List.cons.inj (added.symm.trans (safe.1.1.trans (placement encAfter.iface head)))).2
  refine ⟨earlier, later, .network encBefore, action, .network encAfter,
    sequence, first, step, last, ⟨encBefore, encAfter, rfl, rfl, label, operation, added⟩, ?_⟩
  exact ByteProtectionEvents.trace_tag_addition_has_encryption c strict uniformOwners innerTag
    first (by simp [empty]) (by simp [ByteProtectionEvents.encapLayerIds, inner])

theorem every_black_byte_has_ordered_encryption_path {Byte : Type}
    (c : DataPlaneForwarding.DataPlaneModel) (sources domains strict uniformOwners blackIfaces : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (conditions : ∀ d ∈ domains, LocalDomainConditions c (expectedEncapStack d) (allowed d))
    (sourceCoverage : ∀ iface ∈ sources, ∀ d, c.ifaceSecurityDomain iface = some d → d ∈ domains)
    (sourceChecks : ∀ d ∈ domains, ∀ iface ∈ sources,
      c.ifaceSecurityDomain iface = some d → expectedEncapStack d iface = [] ∧ c.canOriginateTraffic iface ∧ allowed d iface)
    (guards : GatewayResponseGuards c strict)
    (uniform : ∀ d ∈ domains, ∀ owner ∈ uniformOwners,
      UniformDomainResponses.Uniform c (expectedEncapStack d) (allowed d) owner)
    (innerTag : Nat → Nat) (outerTag : Nat)
    (blackChecks : ∀ d ∈ domains, ∀ iface ∈ blackIfaces, expectedEncapStack d iface = [outerTag, innerTag d])
    (placement : ∀ d ∈ domains, ∀ iface, (expectedEncapStack d iface).head? = some outerTag →
      expectedEncapStack d iface = [outerTag, innerTag d])
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c))
      (UniformDomainResponses.responseConfig c strict uniformOwners)
      (RedByteOrigin c sources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (finish : MultiProtocolForwarding.TunnelForwardingState) (bytes : List (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (packetPresent : ⟨.network finish, bytes⟩ ∈ after)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ blackIfaces)
    (byte : ReassemblyOrigins.ByteOrigin Byte Nat Nat) (bytePresent : byte ∈ bytes) :
    ∃ start labels, RedByteOrigin c sources start byte ∧
      BytePathOrderedEncryptions c strict uniformOwners (innerTag byte.domain) outerTag
        (.network start) labels (.network finish) := by
  have safe := bytes_with_plaintext_assembly_and_component_responses_keep_domains
    c sources domains strict uniformOwners expectedEncapStack allowed conditions sourceCoverage sourceChecks
    guards uniform run ⟨.network finish, bytes⟩ packetPresent byte bytePresent
  change ByteDomainInvariant c domains expectedEncapStack allowed byte finish at safe
  obtain ⟨supported, finalSafe⟩ := safe
  simp only [MultiProtocolForwarding.EnclaveInvariant, ready] at finalSafe
  have path := PayloadByteOriginPath.every_byte_has_source_path
    (KernelResponses.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c))
      (UniformDomainResponses.responseConfig c strict uniformOwners))
    (ResponseByteFlows.source (RedByteOrigin c sources))
    (ResponseByteFlows.assembly MultiProtocolForwarding.PlainByteAssembly) run
      ⟨.network finish, bytes⟩ packetPresent byte bytePresent
  obtain ⟨start, labels, origin, history⟩ := path
  cases start <;> simp only [ResponseByteFlows.source] at origin <;> try contradiction
  rename_i start
  refine ⟨start, labels, origin, byte_path_nested_layers_require_ordered_encryptions
    c (expectedEncapStack byte.domain) (allowed byte.domain) strict uniformOwners
    (conditions byte.domain supported) guards (uniform byte.domain supported)
    (innerTag byte.domain) outerTag (placement byte.domain supported) history ?_ ?_ ?_⟩
  · exact red_origin_preserves_enclave c (expectedEncapStack byte.domain) (allowed byte.domain)
      sources byte.domain (sourceChecks byte.domain supported) origin.1 origin.2.1
  · change start.frame.body.protectionLayers = []
    exact multi_protocol_red_origin_has_no_layers sources origin.1
  · change outerTag ∈ finish.frame.body.protectionLayers
    rw [finalSafe.1, blackChecks byte.domain supported finish.iface black]
    simp

end TDN.Requirements
