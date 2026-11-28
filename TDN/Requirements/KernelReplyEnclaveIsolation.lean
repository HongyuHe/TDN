import TDN.Models.BlockedRepliesReduceToForwarding
import TDN.Requirements.MscKernelReplyIsolation
import TDN.Requirements.PacketEnclaveIsolation

namespace TDN.Requirements

theorem same_domain_delivery_with_strict_gateway_responses
    (c : DataPlaneForwarding.DataPlaneModel) (sources gateways : List Nat)
    (delivery : enclave_delivery_on_ipsec_network c sources)
    (guards : GatewayResponseGuards c gateways)
    {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)}
    {sourceDomain destinationDomain : Nat}
    (origin : MultiProtocolRedOrigin sources start)
    (sourceLevel : c.ifaceSecurityDomain start.iface = some sourceDomain)
    (run : (KernelResponses.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c))
      (nativeKernelResponses c gateways)).MTr (.network start) actions (.network finish))
    (delivered : finish.datapathStage = .delivered)
    (recipientLevel : c.ifaceSecurityDomain finish.iface = some destinationDomain) :
    sourceDomain = destinationDomain := by
  have checked : ∀ source, (nativeKernelResponses c gateways).generates source → ∀ iface,
      (nativeKernelResponses c gateways).outputDefaultPolicy source iface = .deny ∧
      ∀ rule ∈ (nativeKernelResponses c gateways).outputRules source iface,
        rule.verdict = .allow → KernelResponses.SafeResponseRule rule := by
    intro source enabled iface
    exact guards source.iface enabled
  obtain ⟨labels, underlying⟩ :=
    KernelResponses.strict_response_result_has_network_forwarding
      (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (nativeKernelResponses c gateways) checked run
  exact delivery start finish labels sourceDomain destinationDomain
    origin sourceLevel underlying delivered recipientLevel

end TDN.Requirements
