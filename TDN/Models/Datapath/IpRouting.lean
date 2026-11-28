import TDN.Models.IpForwardingTables

namespace TDN.IpRouting
open DataPlaneForwarding

instance (routes : List FibRoute) (route : FibRoute) (packet : PacketPolicy.Packet) :
    Decidable (SelectedFibRoute routes route packet) := by
  unfold SelectedFibRoute FibRoute.matches
  infer_instance

private lemma priority_total (a b : FibRoute) :
    routePriorityAllows a b ∨ routePriorityAllows b a := by
  unfold routePriorityAllows
  omega

private def bestRoute (candidate : FibRoute) : List FibRoute → FibRoute
  | [] => candidate
  | next :: rest => bestRoute (if routePriorityAllows next candidate then next else candidate) rest

private lemma bestRoute_spec (candidate : FibRoute) (rest : List FibRoute) :
    bestRoute candidate rest ∈ candidate :: rest ∧
      ∀ r ∈ candidate :: rest, routePriorityAllows (bestRoute candidate rest) r := by
  induction rest generalizing candidate with
  | nil => simp [bestRoute, routePriorityAllows]
  | cons next tail ih =>
    by_cases h : routePriorityAllows next candidate
    · simp only [bestRoute, h, ↓reduceIte]
      obtain ⟨member, best⟩ := ih next
      refine ⟨List.mem_cons_of_mem _ member, ?_⟩
      intro r hr
      rcases List.mem_cons.mp hr with rfl | remaining
      · exact route_priority_transitive _ _ _ (best next (by simp)) h
      · exact best r remaining
    · simp only [bestRoute, h, ↓reduceIte]
      obtain ⟨member, best⟩ := ih candidate
      refine ⟨?_, ?_⟩
      · simpa [or_assoc] using (List.mem_cons.mp member).imp_right (Or.inr (a := _))
      · intro r hr
        rcases List.mem_cons.mp hr with rfl | remaining
        · exact best _ (by simp)
        rcases List.mem_cons.mp remaining with rfl | tailMember
        · exact route_priority_transitive _ _ _ (best candidate (by simp)) ((priority_total _ _).resolve_left h)
        · exact best r (List.mem_cons_of_mem _ tailMember)

private def winners : List FibRoute → List FibRoute
  | [] => []
  | first :: rest =>
    let best := bestRoute first rest
    (first :: rest).filter (fun r => decide (routePriorityAllows r best))

private lemma mem_winners {candidates : List FibRoute} {r : FibRoute} :
    r ∈ winners candidates ↔ r ∈ candidates ∧ ∀ other ∈ candidates, routePriorityAllows r other := by
  cases candidates with
  | nil => simp [winners]
  | cons first rest =>
    rw [winners, List.mem_filter]
    obtain ⟨member, best⟩ := bestRoute_spec first rest
    simp only [decide_eq_true_eq]
    exact and_congr_right fun _ =>
      ⟨fun h x hx => route_priority_transitive _ _ _ h (best x hx), fun h => h _ member⟩

def lookupRoute (routes : List FibRoute) (iface : Nat) (packet : PacketPolicy.Packet) : List FibRoute :=
  winners (routes.filter fun r => r.ingress == iface && decide (r.destPrefixLow ≤ packet.destination ∧
    packet.destination ≤ r.destPrefixHigh))

@[simp] theorem mem_lookupRoute {routes : List FibRoute} {iface : Nat} {packet : PacketPolicy.Packet}
    {route : FibRoute} : route ∈ lookupRoute routes iface packet ↔
    SelectedFibRoute routes route packet ∧ route.ingress = iface := by
  simp only [lookupRoute, mem_winners, List.mem_filter, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
  constructor
  · rintro ⟨⟨member, ingress, hits⟩, best⟩
    exact ⟨⟨member, hits, fun other hm hi hm' => best other ⟨hm, hi.trans ingress, hm'⟩⟩, ingress⟩
  · rintro ⟨⟨member, hits, best⟩, ingress⟩
    exact ⟨⟨member, ingress, hits⟩, fun other ⟨hm, hi, hm'⟩ => best other hm (hi.trans ingress.symm) hm'⟩

def forwardHeader (header : PacketPolicy.Packet) : Option PacketPolicy.Packet :=
  if 1 < header.hopLimit then some { header with hopLimit := header.hopLimit - 1 } else none

@[simp] theorem forwardHeader_isSome (header : PacketPolicy.Packet) :
    (forwardHeader header).isSome = true ↔ 1 < header.hopLimit := by
  unfold forwardHeader
  split <;> simp_all

end TDN.IpRouting
