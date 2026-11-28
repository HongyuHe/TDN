import TDN.Requirements.OuterFirewallForwardAcl
import TDN.Requirements.PerimeterControlProtocolRules

namespace TDN.Requirements.Msc
open Compliance

def FirewallControlBoundaryRule (net : MscNetwork) (controls : List BoundaryControlFlow)
    (device outer : String) (internal : Bool) (name : String)
    (direction : Direction) (hook : PacketProcessing.Hook) (rule : PacketPolicy.PacketAclRule) : Prop :=
  FirewallBoundaryRule net outer internal name direction rule ∨
    BoundaryControlRule controls device name direction hook rule

instance (net : MscNetwork) (controls : List BoundaryControlFlow) (device outer : String)
    (internal : Bool) (name : String) (direction : Direction)
    (hook : PacketProcessing.Hook) (rule : PacketPolicy.PacketAclRule) :
    Decidable (FirewallControlBoundaryRule net controls device outer internal name direction hook rule) := by
  unfold FirewallControlBoundaryRule
  infer_instance

theorem firewall_control_admission_from_local_rule_checks (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (controls : List BoundaryControlFlow)
    (approval : net.policyApproved = BoundaryControlApproval controls)
    (observations : BoundaryControlObservationChecks net controls)
    (interface : Interface) (outer : String) (internal : Bool)
    (firewallRole : net.IsDevice interface.device .outerFirewall)
    (outerRole : net.IsLayer outer .outer)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          FirewallControlBoundaryRule net controls interface.device outer internal
            (inventory.configuration.ip.interfaceName iface) policy.direction policy.hook rule)
    (direction : Direction) (traffic : Traffic) (accepted : net.PermitsOnInterface interface.id direction traffic) :
    (IPsecPacket traffic.packet ∧
      (direction = .inbound →
        if internal then LocalOuterAddress net interface.device outer traffic.packet.source
        else LocalOuterAddress net interface.device outer traffic.packet.destination)) ∨
      ApprovedControl net interface.device traffic := by
  have fallback : ∀ policy ∈ net.policies, policy.interface = interface.id →
      policy.defaultVerdict = .deny := by
    obtain ⟨_, _, ⟨actual, same, iface, member, name, _⟩, _⟩ := accepted
    have identity : actual = inventory := same.symm.trans present
    clear same
    subst actual
    intro policy memberPolicy sameName
    exact (checks iface member name policy memberPolicy sameName).1
  obtain ⟨iface, member, name, hook, context, policy, policyMember, policyName,
    policyDirection, policyHook, rule, ruleMember, allow, matched⟩ :=
    routed_acceptance_has_local_matching_rule net inventory present interface.id direction traffic routed fallback accepted
  have guarded := (checks iface member name policy policyMember policyName).2 rule ruleMember allow
  rw [policyDirection, policyHook] at guarded
  rcases guarded with guarded | control
  ·
    rcases guarded with misses | ⟨protocol, address⟩
    · exact False.elim (hook_mismatch_cannot_match _ direction hook traffic.packet context rule misses matched)
    · exact Or.inl ⟨ipsec_rule_has_ipsec_packet rule traffic.packet protocol matched,
        fun inbound => matching_firewall_address_guard net interface.device outer internal
          firewallRole outerRole rule (address inbound) traffic.packet matched⟩

  · obtain ⟨_, supported, _⟩ := accepted
    exact Or.inr (matching_boundary_control_rule_is_approved net controls approval observations
      interface.device _ direction hook traffic supported context rule control matched)

end TDN.Requirements.Msc
