import Cslib.Foundations.Semantics.LTS.Simulation
import TDN.Models.IpsecAndAclRuleModel
import TDN.Models.UnifiedIpv4Ipv6AddressKey

namespace TDN.DataPlaneForwarding

structure EspSaTuple where
  tag : Nat
  spi : Nat
  sender : Nat
  receiver : Nat
  deriving DecidableEq, Repr

inductive DatapathStage where
  | received | ingress | localOutput | routed | outputRouted
  | filtered | encapsulated | egressReady | localInput | delivered | dropped
  deriving DecidableEq, Repr

structure IpsecPolicy where
  id : Nat
  tag : Nat
  sender : Nat
  receiver : Nat
  sourceLow : Nat
  sourceHigh : Nat
  destinationLow : Nat
  destinationHigh : Nat
  priority : Nat
  requiredSpi : Option Nat := none
  deriving DecidableEq, Repr

structure InstalledSa where
  reqid : Nat
  spi : Nat
  sender : Nat
  receiver : Nat
  deriving DecidableEq, Repr

def saMatchesPolicy (state : InstalledSa) (policy : IpsecPolicy) : Prop :=
  state.reqid = policy.id ∧ state.sender = policy.sender ∧
  state.receiver = policy.receiver ∧
  (policy.requiredSpi = none ∨ policy.requiredSpi = some state.spi)

def IpsecPolicy.saTuple (a : IpsecPolicy) (state : InstalledSa) : EspSaTuple :=
  ⟨a.tag, state.spi, state.sender, state.receiver⟩

def IpsecPolicy.matches (a : IpsecPolicy) (p : PacketPolicy.Packet) : Bool :=
  decide (a.sourceLow ≤ p.source ∧ p.source ≤ a.sourceHigh ∧
    a.destinationLow ≤ p.destination ∧ p.destination ≤ a.destinationHigh)

def lookupSpdPolicies (associations : List IpsecPolicy) (p : PacketPolicy.Packet) :
    List IpsecPolicy :=
  associations.filter fun a => a.matches p &&
    associations.all (fun b => !b.matches p || decide (a.priority ≤ b.priority))

structure FibRoute where
  ingress : Nat
  egress : Nat
  destPrefixLow : Nat
  destPrefixHigh : Nat
  prefixLength : Nat
  metric : Nat
  tablePriority : Nat
  deriving DecidableEq, Repr

def FibRoute.matches (r : FibRoute) (p : PacketPolicy.Packet) : Prop :=
  r.destPrefixLow ≤ p.destination ∧ p.destination ≤ r.destPrefixHigh

def SelectedFibRoute (routes : List FibRoute) (r : FibRoute) (p : PacketPolicy.Packet) : Prop :=
  r ∈ routes ∧ r.matches p ∧ ∀ other ∈ routes, other.ingress = r.ingress →
    other.matches p → r.tablePriority ≤ other.tablePriority ∧
      (other.tablePriority = r.tablePriority → other.prefixLength ≤ r.prefixLength ∧
        (other.prefixLength = r.prefixLength → r.metric ≤ other.metric))

def routePriorityAllows (route other : FibRoute) : Prop :=
  route.tablePriority ≤ other.tablePriority ∧
    (other.tablePriority = route.tablePriority → other.prefixLength ≤ route.prefixLength ∧
      (other.prefixLength = route.prefixLength → route.metric ≤ other.metric))

instance (route other : FibRoute) : Decidable (routePriorityAllows route other) := by
  unfold routePriorityAllows
  infer_instance

lemma route_priority_transitive (first second third : FibRoute)
    (a : routePriorityAllows first second) (b : routePriorityAllows second third) :
    routePriorityAllows first third := by
  unfold routePriorityAllows at *
  obtain ⟨aTable, ap⟩ := a
  obtain ⟨bt, bp⟩ := b
  refine ⟨by omega, ?_⟩
  intro table
  have t1 : second.tablePriority = first.tablePriority := by omega
  have t2 : third.tablePriority = second.tablePriority := by omega
  obtain ⟨al, am⟩ := ap t1
  obtain ⟨bl, bm⟩ := bp t2
  exact ⟨by omega, fun length => by
    have p1 : second.prefixLength = first.prefixLength := by omega
    have p2 : third.prefixLength = second.prefixLength := by omega
    have := am p1
    have := bm p2
    omega⟩

structure DataPlaneModel where
  routes : List FibRoute
  forwardRules : Nat → List PacketPolicy.PacketAclRule
  inputRules : Nat → List PacketPolicy.PacketAclRule
  outputRules : Nat → List PacketPolicy.PacketAclRule
  forwardDefaultPolicy : Nat → Filter.Verdict
  inputDefaultPolicy : Nat → Filter.Verdict
  outputDefaultPolicy : Nat → Filter.Verdict
  egressPolicies : Nat → List IpsecPolicy
  ingressPolicies : Nat → List IpsecPolicy
  egressSAs : Nat → List InstalledSa
  ingressSAs : Nat → List InstalledSa
  interfaceName : Nat → String
  owner : Nat → Nat
  links : List (Nat × Nat)
  bridges : List (Nat × Nat)
  localAddress : Nat → Nat → Prop
  ifaceSecurityDomain : Nat → Option Nat
  canOriginateTraffic : Nat → Prop
  decideLocalAddress : DecidableRel localAddress := by intro iface address; infer_instance

attribute [instance] DataPlaneModel.decideLocalAddress

@[simp] abbrev DataPlaneModel.link (tables : DataPlaneModel) (source target : Nat) : Prop :=
  (source, target) ∈ tables.links

@[simp] abbrev DataPlaneModel.bridge (tables : DataPlaneModel) (source target : Nat) : Prop :=
  (source, target) ∈ tables.bridges

lemma matched_policy_is_configured {associations : List IpsecPolicy} {p : PacketPolicy.Packet}
    {a : IpsecPolicy} (selected : a ∈ lookupSpdPolicies associations p) :
    a ∈ associations ∧ a.matches p = true := by
  obtain ⟨member, matched⟩ := List.mem_filter.mp selected
  refine ⟨member, ?_⟩
  have both := Bool.and_eq_true_iff.mp matched
  exact both.1

end TDN.DataPlaneForwarding
