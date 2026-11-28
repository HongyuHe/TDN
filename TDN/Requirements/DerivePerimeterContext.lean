import TDN.Requirements.MapInterfaceToDeviceOwner
import TDN.Requirements.NormalizePerimeterAclRules

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding

lemma device_inbound_context_has_interface_name (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (interface : Interface)
    (context : PacketProcessing.Context)
    (atHook : context.AtHook inventory.configuration)
    (location : net.ContextLocation inventory interface .inbound context) :
    inventory.ifaceName context.entry.iface = interface.id := by
  obtain ⟨_, _, _, _, _, side⟩ := location
  cases hook : context.hook with
  | input =>
    simp only [hook] at side
    simp only [PacketProcessing.Context.AtHook, hook] at atHook
    have ifaces := ingress_has_native_ifaces atHook.2.1
    exact (congrArg inventory.ifaceName ifaces.2.1.symm).trans side.1
  | forward =>
    simp only [hook] at side
    simp only [PacketProcessing.Context.AtHook, hook] at atHook
    obtain ⟨_, entered, _, ingress, _, route, _⟩ := atHook
    have incoming := ingress_has_native_ifaces ingress
    have final := route_from_ingress_preserves_local_state incoming.2.2 route
    exact (congrArg inventory.ifaceName
      (incoming.2.1.symm.trans final.2.1.symm)).trans side
  | output => simp [hook] at side
  | link => simp [hook] at side

lemma device_outbound_context_has_interface_name (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (interface : Interface)
    (context : PacketProcessing.Context)
    (location : net.ContextLocation inventory interface .outbound context) :
    inventory.ifaceName context.state.iface = interface.id := by
  obtain ⟨_, _, _, _, _, side⟩ := location
  cases hook : context.hook <;> simp_all

lemma supported_native_context_has_packet_hook (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (direction : Direction) (context : PacketProcessing.Context)
    (supported : net.SupportedAt interface direction context
      (net.Observe (context.Packet inventory.configuration))) :
    context.AtHook inventory.configuration ∧
      net.ContextLocation inventory interface direction context ∧
      HookDirection context.hook direction := by
  obtain ⟨actual, same, _, applies, atHook, location, _⟩ := supported
  have identity : actual = inventory := same.symm.trans present
  clear same
  subst actual
  exact ⟨atHook, location, applies.1⟩

lemma admitted_native_packet_has_protocol_or_annotation (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : String)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface →
      ∀ policy ∈ net.policies, policy.interface = interface →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          DeviceProtocolRule (inventory.configuration.ip.interfaceName iface) policy.direction rule)
    (direction : Direction) (traffic : Traffic)
    (accepted : net.PermitsOnInterface interface direction traffic) :
    IPsecPacket traffic.packet ∨
      if direction = .inbound then traffic.packet.matchedInboundPolicyIds ≠ []
      else traffic.packet.matchedOutboundPolicyIds ≠ [] := by
  have fallback : ∀ policy ∈ net.policies, policy.interface = interface →
      policy.defaultVerdict = .deny := by
    obtain ⟨_, _, ⟨actual, same, iface, member, name, _⟩, _⟩ := accepted
    have identity : actual = inventory := same.symm.trans present
    clear same
    subst actual
    intro policy memberPolicy sameName
    exact (checks iface member name policy memberPolicy sameName).1
  obtain ⟨iface, member, name, hook, context, policy, policyMember, policyName,
    policyDirection, _, rule, ruleMember, allow, matched⟩ :=
    routed_acceptance_has_local_matching_rule net inventory present interface direction traffic routed fallback accepted
  have guarded := (checks iface member name policy policyMember policyName).2 rule ruleMember allow
  rw [policyDirection] at guarded
  exact matching_native_protocol_rule _ direction hook rule guarded traffic.packet context matched

end TDN.Requirements.Msc
