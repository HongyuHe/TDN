import TDN.Models.ByteFlowsWithKernelReplies
import TDN.Requirements.ByteLevelEnclaveIsolation
import TDN.Requirements.MscKernelReplyIsolation
import TDN.Models.SingleEnclaveDeviceReplies

namespace TDN.Requirements

theorem bytes_with_plaintext_assembly_and_gateway_responses_keep_domains {Byte : Type}
    (c : DataPlaneForwarding.DataPlaneModel) (sources domains gateways : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (conditions : ∀ d ∈ domains, DataPlaneForwarding.LocalDomainConditions c (expectedEncapStack d) (allowed d))
    (sourceCoverage : ∀ iface ∈ sources, ∀ d,
      c.ifaceSecurityDomain iface = some d → d ∈ domains)
    (sourceChecks : ∀ d ∈ domains, ∀ iface ∈ sources,
      c.ifaceSecurityDomain iface = some d →
      expectedEncapStack d iface = [] ∧ c.canOriginateTraffic iface ∧ allowed d iface)
    (guards : GatewayResponseGuards c gateways)
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (nativeKernelResponses c gateways)
      (RedByteOrigin c sources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after) :
    ByteFlows.Safe (fun byte => KernelResponses.Invariant (nativeKernelResponses c gateways)
      (ByteDomainInvariant c domains expectedEncapStack allowed byte)) after := by
  refine ResponseByteFlows.all_fragment_and_response_histories_preserve_bytes
    (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (nativeKernelResponses c gateways)
    (RedByteOrigin c sources) MultiProtocolForwarding.PlainByteAssembly
    (ByteDomainInvariant c domains expectedEncapStack allowed) ?_ ?_ ?_ ?_ run
  · intro state byte origin
    have supported := sourceCoverage state.iface origin.1.1 byte.domain origin.2.1
    exact ⟨supported, red_origin_preserves_enclave c (expectedEncapStack byte.domain) (allowed byte.domain)
      sources byte.domain (sourceChecks byte.domain supported) origin.1 origin.2.1⟩
  · intro byte before action after step safe
    exact ⟨safe.1, MultiProtocolForwarding.ipsec_step_preserves_enclave
      (conditions byte.domain safe.1) step safe.2⟩
  · intro before after byte compatible safe
    exact ⟨safe.1, MultiProtocolForwarding.plain_assembly_preserves_enclave c
      (expectedEncapStack byte.domain) (allowed byte.domain) compatible safe.2⟩
  · intro state enabled iface
    exact guards state.iface enabled

theorem bytes_with_plaintext_assembly_and_component_responses_keep_domains {Byte : Type}
    (c : DataPlaneForwarding.DataPlaneModel) (sources domains gateways uniformOwners : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (conditions : ∀ d ∈ domains, DataPlaneForwarding.LocalDomainConditions c (expectedEncapStack d) (allowed d))
    (sourceCoverage : ∀ iface ∈ sources, ∀ d,
      c.ifaceSecurityDomain iface = some d → d ∈ domains)
    (sourceChecks : ∀ d ∈ domains, ∀ iface ∈ sources,
      c.ifaceSecurityDomain iface = some d →
      expectedEncapStack d iface = [] ∧ c.canOriginateTraffic iface ∧ allowed d iface)
    (guards : GatewayResponseGuards c gateways)
    (uniform : ∀ d ∈ domains, ∀ owner ∈ uniformOwners,
      UniformDomainResponses.Uniform c (expectedEncapStack d) (allowed d) owner)
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (UniformDomainResponses.responseConfig c gateways uniformOwners)
      (RedByteOrigin c sources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after) :
    ByteFlows.Safe (fun byte => KernelResponses.ProvenanceInvariant (UniformDomainResponses.responseConfig c gateways uniformOwners)
      (ByteDomainInvariant c domains expectedEncapStack allowed byte)) after := by
  refine ResponseByteFlows.all_fragment_and_permitted_response_histories_preserve_bytes
    (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (UniformDomainResponses.responseConfig c gateways uniformOwners)
    (RedByteOrigin c sources) MultiProtocolForwarding.PlainByteAssembly
    (ByteDomainInvariant c domains expectedEncapStack allowed) ?_ ?_ ?_ ?_ run
  · intro state byte origin
    have supported := sourceCoverage state.iface origin.1.1 byte.domain origin.2.1
    exact ⟨supported, red_origin_preserves_enclave c (expectedEncapStack byte.domain) (allowed byte.domain)
      sources byte.domain (sourceChecks byte.domain supported) origin.1 origin.2.1⟩
  · intro byte before action after step safe
    exact ⟨safe.1, MultiProtocolForwarding.ipsec_step_preserves_enclave
      (conditions byte.domain safe.1) step safe.2⟩
  · intro before after byte compatible safe
    exact ⟨safe.1, MultiProtocolForwarding.plain_assembly_preserves_enclave c
      (expectedEncapStack byte.domain) (allowed byte.domain) compatible safe.2⟩
  · intro byte state header iface safe enabled protocol selected accepted external
    exact ⟨safe.1, UniformDomainResponses.reply_preserves_domain c (expectedEncapStack byte.domain)
      (allowed byte.domain) gateways uniformOwners (conditions byte.domain safe.1) guards
      (uniform byte.domain safe.1) state header iface safe.2 enabled protocol selected accepted external⟩

end TDN.Requirements
