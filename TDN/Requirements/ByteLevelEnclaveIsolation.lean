import TDN.Models.PlaintextReassemblyPreservesEnclave
import TDN.Requirements.PacketEnclaveIsolation
import TDN.Models.ReassemblyBufferDomainSafety

namespace TDN.Requirements

lemma red_origin_preserves_enclave (c : DataPlaneForwarding.DataPlaneModel) (stack : Nat → List Nat)
    (allowed : Nat → Prop) (sources : List Nat) (domain : Nat)
    (sourcesChecked : ∀ iface ∈ sources, c.ifaceSecurityDomain iface = some domain →
      stack iface = [] ∧ c.canOriginateTraffic iface ∧ allowed iface)
    {start : MultiProtocolForwarding.TunnelForwardingState} (origin : MultiProtocolRedOrigin sources start)
    (assigned : c.ifaceSecurityDomain start.iface = some domain) :
    MultiProtocolForwarding.EnclaveInvariant c stack allowed start := by
  obtain ⟨member, entry, clear, shape⟩ := origin
  exact MultiProtocolForwarding.initial_enclave_invariant c stack allowed shape entry clear
    (sourcesChecked _ member assigned)

def RedByteOrigin {Byte : Type} (c : DataPlaneForwarding.DataPlaneModel) (sources : List Nat)
    (state : MultiProtocolForwarding.TunnelForwardingState) (byte : ReassemblyOrigins.ByteOrigin Byte Nat Nat) : Prop :=
  MultiProtocolRedOrigin sources state ∧
  c.ifaceSecurityDomain state.iface = some byte.domain ∧ byte.packet = state.frame.payload

def ByteDomainInvariant {Byte : Type} (c : DataPlaneForwarding.DataPlaneModel) (domains : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (byte : ReassemblyOrigins.ByteOrigin Byte Nat Nat) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  byte.domain ∈ domains ∧ MultiProtocolForwarding.EnclaveInvariant c (expectedEncapStack byte.domain) (allowed byte.domain) state

theorem all_packet_and_plaintext_assembly_histories_preserve_domains {Byte : Type}
    (c : DataPlaneForwarding.DataPlaneModel) (sources domains : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (conditions : ∀ d ∈ domains, DataPlaneForwarding.LocalDomainConditions c (expectedEncapStack d) (allowed d))
    (sourceCoverage : ∀ iface ∈ sources, ∀ d,
      c.ifaceSecurityDomain iface = some d → d ∈ domains)
    (sourceChecks : ∀ d ∈ domains, ∀ iface ∈ sources,
      c.ifaceSecurityDomain iface = some d →
      expectedEncapStack d iface = [] ∧ c.canOriginateTraffic iface ∧ allowed d iface)
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (RedByteOrigin c sources)
      MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after) :
    ByteFlows.Safe (ByteDomainInvariant c domains expectedEncapStack allowed) after := by
  refine ByteFlows.all_traces_preserve_byte_properties (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c))
    (RedByteOrigin c sources) MultiProtocolForwarding.PlainByteAssembly
    (ByteDomainInvariant c domains expectedEncapStack allowed) ?_ ?_ ?_ run ?_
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
  · simp [ByteFlows.Safe]

theorem assembled_packet_delivery_preserves_each_byte_domain {Byte : Type}
    (c : DataPlaneForwarding.DataPlaneModel) (sources domains : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (conditions : ∀ d ∈ domains, DataPlaneForwarding.LocalDomainConditions c (expectedEncapStack d) (allowed d))
    (sourceCoverage : ∀ iface ∈ sources, ∀ d,
      c.ifaceSecurityDomain iface = some d → d ∈ domains)
    (sourceChecks : ∀ d ∈ domains, ∀ iface ∈ sources,
      c.ifaceSecurityDomain iface = some d →
      expectedEncapStack d iface = [] ∧ c.canOriginateTraffic iface ∧ allowed d iface)
    (recipientChecks : ∀ d ∈ domains, ∀ iface, allowed d iface →
      c.ifaceSecurityDomain iface = none ∨ c.ifaceSecurityDomain iface = some d)
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (RedByteOrigin c sources)
      MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (present : packet ∈ after) (delivered : packet.state.datapathStage = .delivered)
    (destinationDomain : Nat) (recipient : c.ifaceSecurityDomain packet.state.iface = some destinationDomain) :
    ∀ byte ∈ packet.bytes, byte.domain = destinationDomain := by
  have allSafe := all_packet_and_plaintext_assembly_histories_preserve_domains
    c sources domains expectedEncapStack allowed conditions sourceCoverage sourceChecks run
  intro byte contains
  obtain ⟨supported, safe⟩ := allSafe packet present byte contains
  simp only [MultiProtocolForwarding.EnclaveInvariant, delivered] at safe
  rcases recipientChecks byte.domain supported packet.state.iface safe.1 with absent | same
  · simp [recipient] at absent
  · exact Option.some.inj (same.symm.trans recipient)

theorem assembled_packet_at_black_keeps_each_byte_protected {Byte : Type}
    (c : DataPlaneForwarding.DataPlaneModel) (sources domains blackIfaces : List Nat)
    (expectedEncapStack : Nat → Nat → List Nat) (allowed : Nat → Nat → Prop)
    (innerTag : Nat → Nat) (outerTag : Nat)
    (conditions : ∀ d ∈ domains, DataPlaneForwarding.LocalDomainConditions c (expectedEncapStack d) (allowed d))
    (sourceCoverage : ∀ iface ∈ sources, ∀ d,
      c.ifaceSecurityDomain iface = some d → d ∈ domains)
    (sourceChecks : ∀ d ∈ domains, ∀ iface ∈ sources,
      c.ifaceSecurityDomain iface = some d →
      expectedEncapStack d iface = [] ∧ c.canOriginateTraffic iface ∧ allowed d iface)
    (blackChecks : ∀ d ∈ domains, ∀ iface ∈ blackIfaces,
      expectedEncapStack d iface = [outerTag, innerTag d])
    {after : List (ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (ByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (RedByteOrigin c sources)
      MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (packet : ByteFlows.PacketBytes MultiProtocolForwarding.TunnelForwardingState (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (present : packet ∈ after) (ready : packet.state.datapathStage = .egressReady)
    (black : packet.state.iface ∈ blackIfaces) :
    ∀ byte ∈ packet.bytes, packet.state.frame.body.protectionLayers = [outerTag, innerTag byte.domain] := by
  have allSafe := all_packet_and_plaintext_assembly_histories_preserve_domains
    c sources domains expectedEncapStack allowed conditions sourceCoverage sourceChecks run
  intro byte contains
  obtain ⟨supported, safe⟩ := allSafe packet present byte contains
  simp only [MultiProtocolForwarding.EnclaveInvariant, ready] at safe
  exact safe.1.trans (blackChecks byte.domain supported packet.state.iface black)

end TDN.Requirements
