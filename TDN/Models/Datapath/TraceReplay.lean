import TDN.Models.DeviceDatapath

namespace TDN.DeviceDatapath
open MultiProtocolForwarding

def replay (c : TunnelForwardingModel) (s : TunnelForwardingState) :
    List (TunnelForwardingAction × Nat) → List TunnelForwardingState
  | [] => [s]
  | (action, iface) :: remaining => (nextStates c s).flatMap fun (a, t) =>
    if a = action ∧ t.iface = iface then replay c t remaining else []

theorem replay_is_execution {c : TunnelForwardingModel} {s t : TunnelForwardingState}
    {path : List (TunnelForwardingAction × Nat)} (found : t ∈ replay c s path) :
    (lts c).MTr s (path.map Prod.fst) t := by
  induction path generalizing s with
  | nil =>
    simp [replay] at found
    subst t
    exact .refl
  | cons head rest ih =>
    obtain ⟨action, iface⟩ := head
    obtain ⟨⟨a, mid⟩, chosen, further⟩ := List.mem_flatMap.mp found
    by_cases h : a = action ∧ mid.iface = iface
    · obtain ⟨rfl, hi⟩ := h
      exact .stepL (mem_nextStates_iff.mp chosen) (ih (by simpa [hi] using further))
    · simp [h] at further

end TDN.DeviceDatapath

namespace TDN.RecordedPath

def lastState {S A : Type} (start : S) : List (A × S) → S
  | [] => start
  | (_, next) :: rest => lastState next rest

def check {S A : Type} (net : Cslib.LTS S A) [∀ s a t, Decidable (net.Tr s a t)]
    (start : S) : List (A × S) → Bool
  | [] => true
  | (action, next) :: rest => decide (net.Tr start action next) && check net next rest

theorem execution_of_check {S A : Type} {net : Cslib.LTS S A} [∀ s a t, Decidable (net.Tr s a t)]
    {start : S} {path : List (A × S)} (checked : check net start path = true) :
    net.MTr start (path.map Prod.fst) (lastState start path) := by
  induction path generalizing start with
  | nil => exact .refl
  | cons head rest ih =>
    obtain ⟨action, next⟩ := head
    simp only [check, Bool.and_eq_true, decide_eq_true_eq] at checked
    exact .stepL checked.1 (ih checked.2)

end TDN.RecordedPath

namespace TDN.DeviceDatapath
open MultiProtocolForwarding

def replaySelected {Q : Type} (c : TunnelForwardingModel)
    (selects : Q → TunnelForwardingAction × TunnelForwardingState → Bool) (start : TunnelForwardingState) :
    List Q → Option (List (TunnelForwardingAction × TunnelForwardingState))
  | [] => some []
  | query :: tail => do
    let selected ← (nextStates c start).find? (selects query)
    return selected :: (← replaySelected c selects selected.2 tail)

theorem selected_replay_is_execution {Q : Type} {c : TunnelForwardingModel}
    {selects : Q → TunnelForwardingAction × TunnelForwardingState → Bool}
    {start : TunnelForwardingState} {queries : List Q} {steps : List (TunnelForwardingAction × TunnelForwardingState)}
    (found : replaySelected c selects start queries = some steps) :
    (lts c).MTr start (steps.map Prod.fst) (RecordedPath.lastState start steps) := by
  induction queries generalizing start steps with
  | nil => simp [replaySelected] at found; subst steps; exact .refl
  | cons q qs ih =>
    cases first : (nextStates c start).find? (selects q) with
    | none => simp [replaySelected, first] at found
    | some pair =>
      cases rest : replaySelected c selects pair.2 qs with
      | none => simp [replaySelected, first, rest] at found
      | some tail =>
        simp [replaySelected, first, rest] at found
        subst steps
        exact .stepL (mem_nextStates_iff.mp (List.mem_of_find?_eq_some first)) (ih rest)

end TDN.DeviceDatapath
