import TDN.Models.FindStepInForwardingTrace

namespace TDN.SubgraphScopedTraces

def within {S A : Type} (lts : Cslib.LTS S A) (scope : S → Prop) : Cslib.LTS S A where
  Tr := fun before action after => lts.Tr before action after ∧ scope before ∧ scope after

theorem project_trace {S A : Type} (lts : Cslib.LTS S A) (scope : S → Prop)
    {before after : S} {actions : List A}
    (run : (within lts scope).MTr before actions after) :
    lts.MTr before actions after := by
  induction run with
  | refl => exact .refl
  | stepL step rest ih => exact .stepL step.1 ih

theorem actual_event_in_scope {S A : Type} (lts : Cslib.LTS S A) (scope : S → Prop)
    {before after : S} {actions : List A} {event : S → A → S → Prop}
    (found : TraceEvents.Contains (within lts scope) before actions after event) :
    TraceEvents.Contains lts before actions after
      (fun left action right => event left action right ∧ scope left ∧ scope right) := by
  obtain ⟨earlier, later, left, action, right, sequence, first, step, last, event⟩ := found
  exact ⟨earlier, later, left, action, right, sequence, project_trace lts scope first,
    step.1, project_trace lts scope last, event, step.2⟩

end TDN.SubgraphScopedTraces
