import TDN.Requirements.ByteLevelReplyEnclaveIsolation
import TDN.Deployments.SnapshotByteEnclaveIsolation
import TDN.Deployments.SnapshotDeviceResponseIsolation

namespace TDN.Deployments.ProfileShared_EnclaveIsolation
open DataPlaneForwarding

theorem all_assembled_gateway_response_bytes_keep_domains {Byte : Type}
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly config))
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways)
      (Requirements.RedByteOrigin config redSources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after) :
    ByteFlows.Safe (fun byte => KernelResponses.Invariant
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways)
      (Requirements.ByteDomainInvariant config domains byteLayout byteAllowed byte)) after :=
  Requirements.bytes_with_plaintext_assembly_and_gateway_responses_keep_domains
    config redSources domains TDN.Deployments.ProfileShared_DataPlane.responseGateways byteLayout byteAllowed
    all_byte_domain_conditions all_byte_source_domains all_byte_source_checks
    tagged_gateway_response_guards run

theorem assembled_gateway_response_delivery_keeps_full_labels {Byte : Type}
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly config))
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways)
      (Requirements.RedByteOrigin config redSources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (finish : MultiProtocolForwarding.TunnelForwardingState) (bytes : List (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (present : ⟨.network finish, bytes⟩ ∈ after)
    (delivered : finish.datapathStage = .delivered)
    (destinationDomain : Nat) (recipient : config.ifaceSecurityDomain finish.iface = some destinationDomain) :
    ∀ byte ∈ bytes, fullLevel byte.domain = fullLevel destinationDomain := by
  intro byte member
  have preserved := all_assembled_gateway_response_bytes_keep_domains run
    ⟨.network finish, bytes⟩ present byte member
  change Requirements.ByteDomainInvariant config domains byteLayout byteAllowed byte finish at preserved
  obtain ⟨supported, safe⟩ := preserved
  simp only [MultiProtocolForwarding.EnclaveInvariant, delivered] at safe
  have permitted : byteAllowed byte.domain finish.iface := safe.1
  rcases all_byte_recipient_checks byte.domain supported finish.iface permitted with absent | same
  · simp [recipient] at absent
  · exact congrArg fullLevel (Option.some.inj (same.symm.trans recipient))

theorem assembled_gateway_response_black_bytes_keep_both_layers {Byte : Type}
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly config))
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileShared_DataPlane.responseGateways)
      (Requirements.RedByteOrigin config redSources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (finish : MultiProtocolForwarding.TunnelForwardingState) (bytes : List (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (present : ⟨.network finish, bytes⟩ ∈ after)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ TDN.Deployments.ProfileShared_DataPlane.blackIfaces) :
    ∀ byte ∈ bytes, finish.frame.body.protectionLayers = [2, byte.domain + 10] := by
  intro byte member
  have preserved := all_assembled_gateway_response_bytes_keep_domains run
    ⟨.network finish, bytes⟩ present byte member
  change Requirements.ByteDomainInvariant config domains byteLayout byteAllowed byte finish at preserved
  obtain ⟨supported, safe⟩ := preserved
  simp only [MultiProtocolForwarding.EnclaveInvariant, ready] at safe
  exact safe.1.trans (all_byte_black_checks byte.domain supported finish.iface black)

end TDN.Deployments.ProfileShared_EnclaveIsolation

namespace TDN.Deployments.ProfileBaseline_EnclaveIsolation
open DataPlaneForwarding

theorem all_assembled_gateway_response_bytes_keep_domains {Byte : Type}
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly config))
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileBaseline_DataPlane.responseGateways)
      (Requirements.RedByteOrigin config redSources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after) :
    ByteFlows.Safe (fun byte => KernelResponses.Invariant
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileBaseline_DataPlane.responseGateways)
      (Requirements.ByteDomainInvariant config domains byteLayout byteAllowed byte)) after :=
  Requirements.bytes_with_plaintext_assembly_and_gateway_responses_keep_domains
    config redSources domains TDN.Deployments.ProfileBaseline_DataPlane.responseGateways byteLayout byteAllowed
    all_byte_domain_conditions all_byte_source_domains all_byte_source_checks
    tagged_gateway_response_guards run

theorem assembled_gateway_response_delivery_keeps_full_labels {Byte : Type}
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly config))
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileBaseline_DataPlane.responseGateways)
      (Requirements.RedByteOrigin config redSources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (finish : MultiProtocolForwarding.TunnelForwardingState) (bytes : List (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (present : ⟨.network finish, bytes⟩ ∈ after)
    (delivered : finish.datapathStage = .delivered)
    (destinationDomain : Nat) (recipient : config.ifaceSecurityDomain finish.iface = some destinationDomain) :
    ∀ byte ∈ bytes, fullLevel byte.domain = fullLevel destinationDomain := by
  intro byte member
  have preserved := all_assembled_gateway_response_bytes_keep_domains run
    ⟨.network finish, bytes⟩ present byte member
  change Requirements.ByteDomainInvariant config domains byteLayout byteAllowed byte finish at preserved
  obtain ⟨supported, safe⟩ := preserved
  simp only [MultiProtocolForwarding.EnclaveInvariant, delivered] at safe
  have permitted : byteAllowed byte.domain finish.iface := safe.1
  rcases all_byte_recipient_checks byte.domain supported finish.iface permitted with absent | same
  · simp [recipient] at absent
  · exact congrArg fullLevel (Option.some.inj (same.symm.trans recipient))

theorem assembled_gateway_response_black_bytes_keep_both_layers {Byte : Type}
    {after : List (ByteFlows.PacketBytes (KernelResponses.ReplyState MultiProtocolForwarding.TunnelForwardingState)
      (ReassemblyOrigins.ByteOrigin Byte Nat Nat))}
    {actions : List (ByteFlows.ByteFlowAction (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction))}
    (run : (ResponseByteFlows.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly config))
      (Requirements.nativeKernelResponses config TDN.Deployments.ProfileBaseline_DataPlane.responseGateways)
      (Requirements.RedByteOrigin config redSources) MultiProtocolForwarding.PlainByteAssembly).MTr [] actions after)
    (finish : MultiProtocolForwarding.TunnelForwardingState) (bytes : List (ReassemblyOrigins.ByteOrigin Byte Nat Nat))
    (present : ⟨.network finish, bytes⟩ ∈ after)
    (ready : finish.datapathStage = .egressReady) (black : finish.iface ∈ TDN.Deployments.ProfileBaseline_DataPlane.blackIfaces) :
    ∀ byte ∈ bytes, finish.frame.body.protectionLayers = [2, byte.domain + 10] := by
  intro byte member
  have preserved := all_assembled_gateway_response_bytes_keep_domains run
    ⟨.network finish, bytes⟩ present byte member
  change Requirements.ByteDomainInvariant config domains byteLayout byteAllowed byte finish at preserved
  obtain ⟨supported, safe⟩ := preserved
  simp only [MultiProtocolForwarding.EnclaveInvariant, ready] at safe
  exact safe.1.trans (all_byte_black_checks byte.domain supported finish.iface black)

end TDN.Deployments.ProfileBaseline_EnclaveIsolation
