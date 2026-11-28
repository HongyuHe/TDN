import TDN.Models.IndexedLookupTree
import TDN.Models.IpForwardingTables

/-! A FibRouteLookup lists the best routes for one destination. Lean checks every winner and every tie against the captured forwarding table. -/
namespace TDN.DataPlaneForwarding
open LookupHints

structure FibRouteLookup where
  destination : Nat
  winners : NatIndex (List Bool)
  retained : LookupTree FibRoute
  coverage : LookupTree (List Bool)
  origins : LookupTree (List Bool)
  deriving Repr, DecidableEq

def FibRouteLookup.best (hint : FibRouteLookup) (routes : LookupTree FibRoute)
    (ingress : Nat) : Option FibRoute :=
  (hint.winners.lookup ingress).bind routes.lookup

def FibRouteLookup.Covers (hint : FibRouteLookup) (routes : LookupTree FibRoute)
    (route : FibRoute) (index : List Bool) : Prop :=
  route.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ route.destPrefixHigh →
    ∃ best, hint.best routes route.ingress = some best ∧
      best.ingress = route.ingress ∧
      best.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ best.destPrefixHigh ∧
      routePriorityAllows best route ∧
      (routePriorityAllows route best → hint.retained.lookup index = some route)

instance (hint : FibRouteLookup) (routes : LookupTree FibRoute)
    (route : FibRoute) (index : List Bool) : Decidable (hint.Covers routes route index) := by
  unfold FibRouteLookup.Covers
  infer_instance

def FibRouteLookup.Retains (hint : FibRouteLookup) (routes : LookupTree FibRoute)
    (route : FibRoute) (index : List Bool) : Prop :=
  routes.lookup index = some route ∧
    route.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ route.destPrefixHigh ∧
    ∃ best, hint.best routes route.ingress = some best ∧ routePriorityAllows route best

instance (hint : FibRouteLookup) (routes : LookupTree FibRoute)
    (route : FibRoute) (index : List Bool) : Decidable (hint.Retains routes route index) := by
  unfold FibRouteLookup.Retains
  infer_instance

def FibRouteLookup.check (routes : LookupTree FibRoute) (hint : FibRouteLookup) : Bool :=
  routes.checkWith (fun route index => decide (hint.Covers routes route index)) hint.coverage &&
    hint.retained.checkWith (fun route index => decide (hint.Retains routes route index)) hint.origins

lemma route_hint_covers (routes : LookupTree FibRoute) (hint : FibRouteLookup)
    (checked : hint.check routes = true) :
    ∀ route ∈ routes.values,
      route.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ route.destPrefixHigh →
      ∃ best, hint.best routes route.ingress = some best ∧ best.ingress = route.ingress ∧
        best.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ best.destPrefixHigh ∧
        routePriorityAllows best route ∧
        (routePriorityAllows route best → route ∈ hint.retained.values) := by
  have checks := (Bool.and_eq_true_iff.mp checked).1
  intro target member
  refine LookupTree.check_with_sound _ (fun route =>
    route.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ route.destPrefixHigh →
      ∃ best, hint.best routes route.ingress = some best ∧ best.ingress = route.ingress ∧
        best.destPrefixLow ≤ hint.destination ∧ hint.destination ≤ best.destPrefixHigh ∧
        routePriorityAllows best route ∧
        (routePriorityAllows route best → route ∈ hint.retained.values))
    ?_ routes hint.coverage checks target member
  intro route index check matched
  obtain ⟨best, found, ingress, lower, upper, priority, retained⟩ := (of_decide_eq_true check) matched
  exact ⟨best, found, ingress, lower, upper, priority, fun rank => hint.retained.lookup_mem index route (retained rank)⟩

theorem checked_route_hint_selects_exact_routes (routes : LookupTree FibRoute)
    (hint : FibRouteLookup) (checked : hint.check routes = true)
    (route : FibRoute) (packet : PacketPolicy.Packet)
    (destination : packet.destination = hint.destination) :
    SelectedFibRoute routes.values route packet ↔ route ∈ hint.retained.values := by
  have coverage := route_hint_covers routes hint checked
  have retained : ∀ candidate ∈ hint.retained.values,
      SelectedFibRoute routes.values candidate packet := by
    intro target member
    refine LookupTree.check_with_sound _ (fun candidate => SelectedFibRoute routes.values candidate packet) ?_ hint.retained hint.origins
      (Bool.and_eq_true_iff.mp checked).2 target member
    intro candidate index check
    obtain ⟨original, lower, upper, best, found, rank⟩ := of_decide_eq_true check
    refine ⟨routes.lookup_mem index candidate original, ?_, ?_⟩
    · change candidate.destPrefixLow ≤ packet.destination ∧ packet.destination ≤ candidate.destPrefixHigh
      simpa only [destination] using And.intro lower upper
    · intro other member ingress matchOther
      obtain ⟨otherBest, otherFound, _, _, _, otherRank, _⟩ := coverage other member (destination ▸ matchOther)
      rw [ingress, found] at otherFound
      cases Option.some.inj otherFound
      exact route_priority_transitive candidate best other rank otherRank
  constructor
  · intro selected
    obtain ⟨best, found, ingress, lower, upper, _, includes⟩ := coverage route selected.1 (destination ▸ selected.2.1)
    have bestMember : best ∈ routes.values := by
      unfold FibRouteLookup.best at found
      cases h : hint.winners.lookup route.ingress with
      | none => simp [h] at found
      | some path => exact routes.lookup_mem path best (by simpa [h] using found)
    apply includes
    exact selected.2.2 best bestMember ingress (by
      change best.destPrefixLow ≤ packet.destination ∧ packet.destination ≤ best.destPrefixHigh
      simpa only [destination] using And.intro lower upper)
  · exact retained route

end TDN.DataPlaneForwarding
