import TDN.Models.Datapath.IpInterfaceConditions
import Lean.Elab.Tactic.Omega

namespace TDN.DataPlaneForwarding

def IfaceCompatible (rule : PacketPolicy.PacketAclRule) (ingress egress : String) : Prop :=
  ∀ atom ∈ rule.matchConditions, match atom with
    | .ingress name => name = ingress
    | .egress name => name = egress
    | _ => True

def ImpossibleAuthentication (rule : PacketPolicy.PacketAclRule) (authenticated : List Nat) : Prop :=
  ∃ atom ∈ rule.matchConditions, match atom with
    | .inboundPolicy id => id ∉ authenticated
    | _ => False

def HasOutboundGuard (rule : PacketPolicy.PacketAclRule) : Prop :=
  ∃ atom ∈ rule.matchConditions, match atom with
    | .outboundPolicy _ => True
    | _ => False

def ExcludesSelector (rule : PacketPolicy.PacketAclRule) (association : IpsecPolicy) : Prop :=
  ∃ atom ∈ rule.matchConditions, match atom with
    | .sourceRange low high => high < association.sourceLow ∨ association.sourceHigh < low
    | .destinationRange low high =>
        high < association.destinationLow ∨ association.destinationHigh < low
    | _ => False

instance (r : PacketPolicy.PacketAclRule) (i o : String) : Decidable (IfaceCompatible r i o) := by
  unfold IfaceCompatible
  letI (a : PacketPolicy.MatchCondition) : Decidable (match a with
    | .ingress n => n = i | .egress n => n = o | _ => True) := by cases a <;> infer_instance
  infer_instance

instance (r : PacketPolicy.PacketAclRule) (auth : List Nat) :
    Decidable (ImpossibleAuthentication r auth) := by
  unfold ImpossibleAuthentication
  letI (a : PacketPolicy.MatchCondition) : Decidable (match a with
    | .inboundPolicy n => n ∉ auth | _ => False) := by cases a <;> infer_instance
  infer_instance

instance (r : PacketPolicy.PacketAclRule) : Decidable (HasOutboundGuard r) := by
  unfold HasOutboundGuard
  letI (a : PacketPolicy.MatchCondition) : Decidable (match a with
    | .outboundPolicy _ => True | _ => False) := by cases a <;> infer_instance
  infer_instance

instance (r : PacketPolicy.PacketAclRule) (p : IpsecPolicy) : Decidable (ExcludesSelector r p) := by
  unfold ExcludesSelector
  letI (a : PacketPolicy.MatchCondition) : Decidable (match a with
    | .sourceRange l h => h < p.sourceLow ∨ p.sourceHigh < l
    | .destinationRange l h => h < p.destinationLow ∨ p.destinationHigh < l
    | _ => False) := by cases a <;> infer_instance
  infer_instance

lemma matched_ifaces_compatible {rule : PacketPolicy.PacketAclRule} {packet : PacketPolicy.Packet}
    (matched : rule.toFilter.accepts packet = true) :
    IfaceCompatible rule packet.ingress packet.egress := by
  intro atom member
  have holds := PacketPolicy.matching_condition matched member
  cases atom <;> simp_all [PacketPolicy.MatchCondition.matchesPacket]

lemma matching_authentication_possible {rule : PacketPolicy.PacketAclRule}
    {packet : PacketPolicy.Packet} (matched : rule.toFilter.accepts packet = true) :
    ¬ ImpossibleAuthentication rule packet.matchedInboundPolicyIds := by
  rintro ⟨atom, member, impossible⟩
  have holds := PacketPolicy.matching_condition matched member
  cases atom <;> simp_all [PacketPolicy.MatchCondition.matchesPacket]

lemma excluded_selector_cannot_match {rule : PacketPolicy.PacketAclRule}
    {packet : PacketPolicy.Packet} {association : IpsecPolicy}
    (excluded : ExcludesSelector rule association)
    (matched : rule.toFilter.accepts packet = true) :
    association.matches packet = false := by
  obtain ⟨atom, member, disjoint⟩ := excluded
  have holds := PacketPolicy.matching_condition matched member
  unfold IpsecPolicy.matches
  apply decide_eq_false
  cases atom <;> simp only at disjoint <;> try contradiction
  all_goals simp only [PacketPolicy.MatchCondition.matchesPacket] at holds; omega

def RuleStackCheck (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (entry iface : Nat) (authenticated : List Nat) (rule : PacketPolicy.PacketAclRule) : Prop :=
  ¬ IfaceCompatible rule (c.interfaceName entry) (c.interfaceName iface) ∨
  ImpossibleAuthentication rule authenticated ∨
  ((HasOutboundGuard rule ∨ encapStackAfterIngress expectedEncapStack entry authenticated = expectedEncapStack iface) ∧
    ∀ association ∈ c.egressPolicies iface, ExcludesSelector rule association ∨
      association.tag :: encapStackAfterIngress expectedEncapStack entry authenticated = expectedEncapStack iface)

lemma checked_rule_stack_effect {c : DataPlaneModel} {expectedEncapStack : Nat → List Nat}
    {iface : Nat} {frame : IngressPacket} {authenticated : List Nat} {rule : PacketPolicy.PacketAclRule}
    (ingress : frame.packet.ingress = c.interfaceName frame.ingressIface)
    (checked : RuleStackCheck c expectedEncapStack frame.ingressIface iface authenticated rule)
    (matched : rule.toFilter.accepts (policyPacket c iface frame authenticated) = true) :
    (lookupSpdPolicies (c.egressPolicies iface) frame.packet = [] →
      encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface) ∧
    (∀ association ∈ lookupSpdPolicies (c.egressPolicies iface) frame.packet,
      association.tag :: encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface) := by
  have ifaces := matched_ifaces_compatible matched
  have auth := matching_authentication_possible matched
  rcases checked with incompatible | impossible | ⟨plain, encryption⟩
  · exact False.elim (incompatible (by simpa [policyPacket, DataPlaneModel.aclPacket, ingress] using ifaces))
  · exact False.elim (auth impossible)
  · constructor
    · intro empty
      rcases plain with guard | same
      · obtain ⟨atom, member, kind⟩ := guard
        cases atom <;> simp only at kind <;> try contradiction
        exact False.elim (outbound_policy_atom_excludes_plain c iface frame authenticated member matched empty)
      · exact same
    · intro association selected
      obtain ⟨configured, selector⟩ := matched_policy_is_configured selected
      rcases encryption association configured with excluded | same
      · have impossible := excluded_selector_cannot_match excluded matched
        have sameMatch : association.matches (policyPacket c iface frame authenticated) =
            association.matches frame.packet := rfl
        rw [sameMatch, selector] at impossible
        contradiction
      · exact same

theorem checked_hook_stack_effect (c : DataPlaneModel) (expectedEncapStack : Nat → List Nat)
    (rules : List PacketPolicy.PacketAclRule) (iface : Nat) (frame : IngressPacket) (authenticated : List Nat)
    (ingress : frame.packet.ingress = c.interfaceName frame.ingressIface)
    (checked : ∀ rule ∈ rules, rule.verdict = .allow →
      RuleStackCheck c expectedEncapStack frame.ingressIface iface authenticated rule)
    (accepted : TDN.PacketPolicy.AclAllows rules .deny (policyPacket c iface frame authenticated)) :
    (lookupSpdPolicies (c.egressPolicies iface) frame.packet = [] →
      encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface) ∧
    (∀ association ∈ lookupSpdPolicies (c.egressPolicies iface) frame.packet,
      association.tag :: encapStackAfterIngress expectedEncapStack frame.ingressIface authenticated = expectedEncapStack iface) := by
  obtain ⟨filtered, member, matched, allow⟩ :=
    Filter.allowed_has_matching_allow _ _ accepted
  obtain ⟨rule, inRules, rfl⟩ := List.mem_map.mp member
  exact checked_rule_stack_effect ingress (checked rule inRules allow) matched

end TDN.DataPlaneForwarding
