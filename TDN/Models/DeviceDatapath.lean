import TDN.Models.Datapath.IpStages
import TDN.Models.Datapath.L2Bridge
import TDN.Models.Datapath.L2Tunnel
import TDN.Models.Datapath.MacsecSecY

namespace TDN.DeviceDatapath
open MultiProtocolForwarding LayeredFrame

def receive (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes := do
  guard (s.datapathStage == .received && (c.visibleHeader s.frame).isSome)
  let tracking ← c.trackingStates
  return (.receive, { (s.advance .ingress) with
    ingressIface := s.iface,
    authenticatedInboundPolicies := [], conntrackState := tracking})

def deliver (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes := do
  guard ((c.ip.ifaceSecurityDomain s.iface).isSome && c.deliveryAllowed s.iface s.frame)
  match s.datapathStage, s.frame.body with
  | .localInput, .datagram _ | .received, .ethernet _ => return (.deliver, s.advance .delivered)
  | _, _ => []

def nextStates (c : TunnelForwardingModel) (s : TunnelForwardingState) : Outcomes :=
  receive c s ++ IpRouting.steps c s ++ NetfilterAcl.steps c s ++ IpsecXfrm.steps c s ++
  MacsecSecY.steps c s ++ L2Tunnel.steps c s ++ L2Bridge.steps c s ++ L2Bridge.transmit c s ++
  deliver c s ++ [(.drop, s.advance .dropped)]

inductive Step (c : TunnelForwardingModel) (s : TunnelForwardingState) :
    TunnelForwardingAction → TunnelForwardingState → Prop where
  | receive {a t} : (a,t) ∈ receive c s → Step c s a t
  | routing {a t} : (a,t) ∈ IpRouting.steps c s → Step c s a t
  | filter {a t} : (a,t) ∈ NetfilterAcl.steps c s → Step c s a t
  | ipsec {a t} : (a,t) ∈ IpsecXfrm.steps c s → Step c s a t
  | macsec {a t} : (a,t) ∈ MacsecSecY.steps c s → Step c s a t
  | tunnel {a t} : (a,t) ∈ L2Tunnel.steps c s → Step c s a t
  | bridge {a t} : (a,t) ∈ L2Bridge.steps c s → Step c s a t
  | link {a t} : (a,t) ∈ L2Bridge.transmit c s → Step c s a t
  | deliver {a t} : (a,t) ∈ deliver c s → Step c s a t
  | drop : Step c s .drop (s.advance .dropped)

theorem mem_nextStates_iff {c : TunnelForwardingModel} {s t : TunnelForwardingState} {a : TunnelForwardingAction} :
    (a,t) ∈ nextStates c s ↔ Step c s a t := by
  simp only [nextStates, List.mem_append, List.mem_singleton, Prod.mk.injEq, or_assoc]
  constructor
  · rintro (h | h | h | h | h | h | h | h | h | ⟨rfl, rfl⟩)
    exacts [.receive h, .routing h, .filter h, .ipsec h, .macsec h, .tunnel h,
      .bridge h, .link h, .deliver h, .drop]
  · intro step
    cases step <;> simp_all

def lts (c : TunnelForwardingModel) : Cslib.LTS TunnelForwardingState TunnelForwardingAction :=
  ⟨Step c⟩

instance {c s a t} : Decidable (Step c s a t) :=
  decidable_of_iff ((a, t) ∈ nextStates c s) mem_nextStates_iff

instance (c : TunnelForwardingModel) (s : TunnelForwardingState) (a : TunnelForwardingAction) (t : TunnelForwardingState) :
    Decidable ((lts c).Tr s a t) := inferInstanceAs (Decidable (Step c s a t))

end TDN.DeviceDatapath
