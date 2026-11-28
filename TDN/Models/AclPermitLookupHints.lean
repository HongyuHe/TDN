import TDN.Models.IndexedLookupTree
import TDN.Models.AclFlowCoverageMasks

/-! An AclPermitLookup identifies an allow rule and a condition that excludes the traffic from each earlier deny rule. -/
namespace TDN.PacketPolicy
open LookupHints

structure AclRuleIndex where
  earlierRules : List PacketAclRule
  allowed : LookupTree PacketAclRule
  deriving DecidableEq

structure AclPermitLookup where
  ruleIndex : List Bool
  rejectedAtoms : List Nat
  deriving DecidableEq

def AclRuleIndex.rules (index : AclRuleIndex) : List PacketAclRule := index.earlierRules ++ index.allowed.values

def AclRuleIndex.Valid (index : AclRuleIndex) : Prop :=
  ∀ rule ∈ index.allowed.values, rule.verdict = .allow

instance (index : AclRuleIndex) : Decidable index.Valid := by unfold AclRuleIndex.Valid; infer_instance

def checkAclPrefix (mask : AclFlowSelector) : List PacketAclRule → List Nat → Bool
  | [], [] => true
  | rule :: rest, index :: indices =>
      (decide (rule.verdict = .allow) ||
        ((rule.matchConditions[index]?).map (fun atom => decide (mask.Rejects atom))).getD false) &&
        checkAclPrefix mask rest indices
  | _, _ => false

lemma checked_acl_prefix_is_safe (mask : AclFlowSelector) (rules : List PacketAclRule) (indices : List Nat)
    (checked : checkAclPrefix mask rules indices = true) :
    ∀ rule ∈ rules, rule.verdict = .allow ∨ ∃ atom ∈ rule.matchConditions, mask.Rejects atom := by
  induction rules generalizing indices with
  | nil => simp
  | cons rule rest ih =>
    cases indices with
    | nil => simp [checkAclPrefix] at checked
    | cons index indices =>
      have parts := Bool.and_eq_true_iff.mp checked
      have head : rule.verdict = .allow ∨ ∃ atom ∈ rule.matchConditions, mask.Rejects atom := by
        rcases Bool.or_eq_true_iff.mp parts.1 with allowed | rejected
        · exact Or.inl (of_decide_eq_true allowed)
        · cases found : rule.matchConditions[index]? with
          | none => simp [found] at rejected
          | some atom =>
            exact Or.inr ⟨atom, List.mem_of_getElem? found, of_decide_eq_true (by simpa [found] using rejected)⟩
      simpa only [List.forall_mem_cons] using And.intro head (ih indices parts.2)

lemma allow_only_rules_permit (mask : AclFlowSelector) (rules : List PacketAclRule)
    (allowed : ∀ rule ∈ rules, rule.verdict = .allow)
    (hint : ∃ rule ∈ rules, ∀ atom ∈ rule.matchConditions, mask.Allows atom) :
    mask.IsPermittedByAclChain rules := by
  induction rules with
  | nil => simp at hint
  | cons first rest ih =>
    obtain ⟨rule, member, covers⟩ := hint
    rcases List.mem_cons.mp member with same | later
    · subst rule
      exact Or.inl ⟨allowed first (by simp), covers⟩
    · exact Or.inr ⟨Or.inl (allowed first (by simp)),
        ih (fun item member => allowed item (List.mem_cons_of_mem _ member)) ⟨rule, later, covers⟩⟩

lemma safe_prefix_preserves_permit (mask : AclFlowSelector) (earlierRules rest : List PacketAclRule)
    (safe : ∀ rule ∈ earlierRules, rule.verdict = .allow ∨ ∃ atom ∈ rule.matchConditions, mask.Rejects atom)
    (permit : mask.IsPermittedByAclChain rest) : mask.IsPermittedByAclChain (earlierRules ++ rest) := by
  induction earlierRules with
  | nil => exact permit
  | cons first restPrefix ih =>
    exact Or.inr ⟨safe first (by simp),
      ih (fun item member => safe item (List.mem_cons_of_mem _ member))⟩

def checkAclPermit (index : AclRuleIndex) (mask : AclFlowSelector) (hint : AclPermitLookup) : Bool :=
  checkAclPrefix mask index.earlierRules hint.rejectedAtoms &&
    match index.allowed.lookup hint.ruleIndex with
    | none => false
    | some rule => decide (∀ atom ∈ rule.matchConditions, mask.Allows atom)

theorem checked_acl_hint_proves_permit (index : AclRuleIndex) (valid : index.Valid)
    (mask : AclFlowSelector) (hint : AclPermitLookup)
    (checked : checkAclPermit index mask hint = true) : mask.IsPermittedByAclChain index.rules := by
  have parts := Bool.and_eq_true_iff.mp checked
  apply safe_prefix_preserves_permit _ _ _ (checked_acl_prefix_is_safe _ _ _ parts.1)
  apply allow_only_rules_permit _ _ valid
  cases found : index.allowed.lookup hint.ruleIndex with
  | none => simp [found] at parts
  | some rule =>
    exact ⟨rule, index.allowed.lookup_mem _ _ found, of_decide_eq_true (by simpa [found] using parts.2)⟩

end TDN.PacketPolicy
