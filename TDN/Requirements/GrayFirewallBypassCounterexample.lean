import TDN.Requirements.MscRequirements

namespace TDN.Requirements.Msc
open Compliance

def gray_firewall_allowlist_before_forward_source_check (net : MscNetwork) (grayFirewallRequired : Bool) : Prop :=
  net.AddressInventoryWellFormed ∧
  (grayFirewallRequired = true → net.ProcessingWellFormed ∧ net.UDPBindingsWellFormed ∧
    ∀ interface ∈ net.interfaces,
      net.IsDevice interface.device .grayFirewall → net.PolicyCoverage interface ∧
        (∀ direction traffic, net.PermitsOnInterface interface.id direction traffic →
          GrayFirewallRestrictions net interface direction traffic ∧
          GrayPolicyAllowance net interface traffic) ∧
        ∀ direction hook traffic, net.PacketEligibleAt interface direction hook traffic →
          GrayFirewallRestrictions net interface direction traffic →
          GrayPolicyAllowance net interface traffic →
          net.PermitsAtHook interface.id direction hook traffic) ∧
  ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
    ∀ direction traffic, DifferentClassificationVPNs net traffic →
      ¬ net.PermitsOnInterface interface.id direction traffic

lemma missing_required_gray_allowance_refutes_complete_spec (net : MscNetwork)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (role : net.IsDevice interface.device .grayFirewall)
    (direction : Direction) (hook : PacketProcessing.Hook) (traffic : Traffic)
    (eligible : net.PacketEligibleAt interface direction hook traffic)
    (restrictions : GrayFirewallRestrictions net interface direction traffic)
    (allowed : GrayPolicyAllowance net interface traffic)
    (denied : ¬ net.PermitsAtHook interface.id direction hook traffic) :
    ¬ gray_firewall_allowlist_before_forward_source_check net true := by
  intro specification
  unfold gray_firewall_allowlist_before_forward_source_check at specification
  have required := specification.2.1 rfl
  have checked := required.2.2 interface member role
  exact denied (checked.2.2 direction hook traffic eligible restrictions allowed)

end TDN.Requirements.Msc
