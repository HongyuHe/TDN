import TDN.Requirements.PerimeterControlProtocolRules

namespace TDN.Requirements.Msc
open Compliance

def GrayControlInventoryDisjoint (net : MscNetwork) (controls : List BoundaryControlFlow) : Prop :=
  ∀ interface ∈ net.interfaces, net.IsDevice interface.device .grayFirewall →
    ∀ control ∈ controls, control.device ≠ interface.device

instance (net : MscNetwork) (controls : List BoundaryControlFlow) :
    Decidable (GrayControlInventoryDisjoint net controls) := by
  have (interface : Interface) : Decidable (net.IsDevice interface.device .grayFirewall) := by
    unfold MscNetwork.IsDevice
    infer_instance
  unfold GrayControlInventoryDisjoint
  infer_instance

lemma declared_control_inventory_has_no_gray_firewall_approval (net : MscNetwork)
    (controls : List BoundaryControlFlow) (approval : net.policyApproved = BoundaryControlApproval controls)
    (disjoint : GrayControlInventoryDisjoint net controls)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (role : net.IsDevice interface.device .grayFirewall) (traffic : Traffic) :
    ¬ net.policyApproved interface.device traffic := by
  intro approved
  rw [approval] at approved
  obtain ⟨control, controlMember, matched⟩ := approved
  exact disjoint interface member role control controlMember matched.1

end TDN.Requirements.Msc
