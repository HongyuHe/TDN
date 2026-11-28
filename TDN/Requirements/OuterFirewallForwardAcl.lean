import TDN.Requirements.DerivePerimeterContext

namespace TDN.Requirements.Msc
open Compliance

def FirewallAddressGuard (net : MscNetwork) (outer : String) (internal : Bool)
    (rule : PacketPolicy.PacketAclRule) : Prop :=
  ∃ interface ∈ net.interfaces, interface.device = outer ∧ interface.zone = .black ∧
    ∃ address, interface.address = some address ∧
      (if internal then .sourceRange address address ∈ rule.matchConditions
        else .destinationRange address address ∈ rule.matchConditions)

instance (net : MscNetwork) (outer : String) (internal : Bool) (rule : PacketPolicy.PacketAclRule) :
    Decidable (FirewallAddressGuard net outer internal rule) := by
  unfold FirewallAddressGuard
  letI : DecidablePred (fun interface : Interface =>
      match interface.address with
      | none => False
      | some address => if internal then .sourceRange address address ∈ rule.matchConditions
        else .destinationRange address address ∈ rule.matchConditions) := fun interface => by
    cases assigned : interface.address <;> simp only [assigned] <;> infer_instance
  exact decidable_of_iff
    (∃ interface ∈ net.interfaces, interface.device = outer ∧ interface.zone = .black ∧
      match interface.address with
      | none => False
      | some address => if internal then .sourceRange address address ∈ rule.matchConditions
        else .destinationRange address address ∈ rule.matchConditions) (by
      constructor
      · rintro ⟨interface, member, owner, zone, matched⟩
        cases address : interface.address with
        | none => simp [address] at matched
        | some value => exact ⟨interface, member, owner, zone, value, address, by simpa [address] using matched⟩
      · rintro ⟨interface, member, owner, zone, value, address, atom⟩
        exact ⟨interface, member, owner, zone, by simpa [address] using atom⟩)

def FirewallBoundaryRule (net : MscNetwork) (outer : String) (internal : Bool)
    (name : String) (direction : Direction) (rule : PacketPolicy.PacketAclRule) : Prop :=
  RuleMissesHook name direction rule ∨
    IPsecRule rule ∧ (direction = .inbound → FirewallAddressGuard net outer internal rule)

instance (net : MscNetwork) (outer : String) (internal : Bool)
    (name : String) (direction : Direction) (rule : PacketPolicy.PacketAclRule) :
    Decidable (FirewallBoundaryRule net outer internal name direction rule) := by
  unfold FirewallBoundaryRule
  infer_instance

lemma matching_firewall_address_guard (net : MscNetwork) (firewall outer : String) (internal : Bool)
    (firewallRole : net.IsDevice firewall .outerFirewall) (outerRole : net.IsLayer outer .outer)
    (rule : PacketPolicy.PacketAclRule) (guard : FirewallAddressGuard net outer internal rule)
    (packet : PacketPolicy.Packet) (matched : rule.toFilter.accepts packet = true) :
    if internal then LocalOuterAddress net firewall outer packet.source
      else LocalOuterAddress net firewall outer packet.destination := by
  obtain ⟨interface, member, owner, black, address, assigned, atom⟩ := guard
  cases internal
  · have interval := PacketPolicy.matching_condition matched atom
    change address ≤ packet.destination ∧ packet.destination ≤ address at interval
    exact ⟨firewallRole, outerRole, interface, member, owner, black,
      (by
        have same : packet.destination = address := by omega
        simpa only [same] using assigned)⟩
  · have interval := PacketPolicy.matching_condition matched atom
    change address ≤ packet.source ∧ packet.source ≤ address at interval
    exact ⟨firewallRole, outerRole, interface, member, owner, black,
      (by
        have same : packet.source = address := by omega
        simpa only [same] using assigned)⟩

theorem firewall_admission_from_local_rule_checks (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (outer : String) (internal : Bool)
    (firewallRole : net.IsDevice interface.device .outerFirewall)
    (outerRole : net.IsLayer outer .outer)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ ∀ rule ∈ policy.rules, rule.verdict = .allow →
          FirewallBoundaryRule net outer internal (inventory.configuration.ip.interfaceName iface)
            policy.direction rule)
    (direction : Direction) (traffic : Traffic) (accepted : net.PermitsOnInterface interface.id direction traffic) :
    IPsecPacket traffic.packet ∧
      (direction = .inbound →
        if internal then LocalOuterAddress net interface.device outer traffic.packet.source
        else LocalOuterAddress net interface.device outer traffic.packet.destination) := by
  have fallback : ∀ policy ∈ net.policies, policy.interface = interface.id →
      policy.defaultVerdict = .deny := by
    obtain ⟨_, _, ⟨actual, same, iface, member, name, _⟩, _⟩ := accepted
    have identity : actual = inventory := same.symm.trans present
    clear same
    subst actual
    intro policy memberPolicy sameName
    exact (checks iface member name policy memberPolicy sameName).1
  obtain ⟨iface, member, name, hook, context, policy, policyMember, policyName,
    policyDirection, _, rule, ruleMember, allow, matched⟩ :=
    routed_acceptance_has_local_matching_rule net inventory present interface.id direction traffic routed fallback accepted
  have guarded := (checks iface member name policy policyMember policyName).2 rule ruleMember allow
  rw [policyDirection] at guarded
  rcases guarded with misses | ⟨protocol, address⟩
  · exact False.elim (hook_mismatch_cannot_match _ direction hook traffic.packet context rule misses matched)
  · exact ⟨ipsec_rule_has_ipsec_packet rule traffic.packet protocol matched,
      fun inbound => matching_firewall_address_guard net interface.device outer internal
        firewallRole outerRole rule (address inbound) traffic.packet matched⟩

end TDN.Requirements.Msc
