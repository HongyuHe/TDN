import TDN.Models.KernelGeneratedReplies
import TDN.Models.Datapath.IpReply
import TDN.Models.MultiProtocolEncapPreservation

namespace TDN.Requirements

def nativeKernelResponses (c : DataPlaneForwarding.DataPlaneModel) (gatewayDevices : List Nat) :
    KernelResponses.ReplyConfig MultiProtocolForwarding.TunnelForwardingState where
  generates state := c.owner state.iface ∈ gatewayDevices
  selectedRoute state header iface := ∃ route,
    DataPlaneForwarding.SelectedFibRoute c.routes route header ∧ route.ingress = state.iface ∧ route.egress = iface
  outputRules state _ := c.outputRules state.iface
  outputDefaultPolicy state _ := c.outputDefaultPolicy state.iface
  interfaceName := c.interfaceName
  emit := MultiProtocolForwarding.TunnelForwardingState.clearReply

def GatewayResponseGuards (c : DataPlaneForwarding.DataPlaneModel) (gatewayDevices : List Nat) : Prop :=
  ∀ iface, c.owner iface ∈ gatewayDevices →
    c.outputDefaultPolicy iface = .deny ∧
    ∀ rule ∈ c.outputRules iface, rule.verdict = .allow → KernelResponses.SafeResponseRule rule

theorem device_packet_stack_with_kernel_response_guards
    (c : DataPlaneForwarding.DataPlaneModel) (expectedEncapStack : Nat → List Nat) (gatewayDevices : List Nat)
    (conditions : DataPlaneForwarding.PerHopEncapConditions c expectedEncapStack)
    (guards : GatewayResponseGuards c gatewayDevices)
    {before after : MultiProtocolForwarding.TunnelForwardingState} {actions : List (KernelResponses.ReplyAction MultiProtocolForwarding.TunnelForwardingAction)}
    (run : (KernelResponses.lts (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (nativeKernelResponses c gatewayDevices)).MTr
      (.network before) actions (.network after))
    (initial : MultiProtocolForwarding.EncapStackConsistent (MultiProtocolForwarding.ipsecOnly c) expectedEncapStack before) :
    MultiProtocolForwarding.EncapStackConsistent (MultiProtocolForwarding.ipsecOnly c) expectedEncapStack after := by
  apply KernelResponses.network_observations_remain_safe_with_kernel_responses
    (DeviceDatapath.lts (MultiProtocolForwarding.ipsecOnly c)) (nativeKernelResponses c gatewayDevices)
    (MultiProtocolForwarding.EncapStackConsistent (MultiProtocolForwarding.ipsecOnly c) expectedEncapStack)
    (fun _ _ _ step valid => MultiProtocolForwarding.step_preserves_stack (MultiProtocolForwarding.ipsec_only_local_conditions conditions) (step) valid)
    ?_ run initial
  intro source enabled iface
  exact guards source.iface enabled

end TDN.Requirements
