import TDN.Tools.Datapath

open TDN MultiProtocolForwarding LayeredFrame DataPlaneForwarding
open TDN.Tools.Datapath (routeExample)

namespace DatapathRegression

private def start := routeExample.state
private def env := routeExample.model
private def packet := (mkOuterHeader 167772161 167772162 "udp" 5000 5001)
private def atTtl (ttl : Nat) : TunnelForwardingState :=
  {start with frame := {start.frame with body := .datagram {packet with hopLimit := ttl}}}

example : IpRouting.steps env (atTtl 1) = [] := by native_decide

example : (IpRouting.steps env (atTtl 2)).map (fun (_, state) =>
    (state.iface, state.datapathStage, state.frame.outerHeader.map (·.hopLimit))) =
    [(1, .routed, some 1)] := by native_decide

example : (IpRouting.steps env (atTtl 2)).flatMap (fun (_, state) =>
    IpRouting.steps env {state with iface := 0, datapathStage := .ingress}) = [] := by native_decide

example : (match TDN.Tools.Datapath.run "route"
    (Lean.toJson {routeExample with headers := none}) with
      | .error _ => true
      | .ok _ => false) = true := by native_decide

example (s t : TunnelForwardingState) (a : TunnelForwardingAction) :
    (a, t) ∈ DeviceDatapath.nextStates env s ↔ (DeviceDatapath.lts env).Tr s a t :=
  DeviceDatapath.mem_nextStates_iff

private def defaultRoute : FibRoute := ⟨0, 3, 0, 4294967295, 0, 1, 0⟩
private def moreSpecific : FibRoute := ⟨0, 1, 167772160, 167772415, 24, 10, 0⟩

example : (IpRouting.lookupRoute [defaultRoute, moreSpecific, {moreSpecific with egress := 2},
      {moreSpecific with egress := 4, metric := 11}] 0 packet).map (·.egress) = [1, 2] := by native_decide

example : (IpRouting.lookupRoute [{defaultRoute with tablePriority := 1},
      {moreSpecific with tablePriority := 2}] 0 packet).map (·.egress) = [3] := by native_decide

example : NetfilterAcl.steps env (start.advance .routed) = [] := by native_decide

example : DeviceDatapath.receive {env with trackingStates := []} (start.advance .received) = [] := by native_decide

private def policy : IpsecPolicy := ⟨17, 1, 100, 200, 0, 4294967295, 0, 4294967295, 0, some 257⟩
private def sa : InstalledSa := ⟨17, 257, 100, 200⟩

example : IpsecXfrm.steps {env with ip := {env.ip with
    egressPolicies := fun _ => [policy], egressSAs := fun _ => [{sa with spi := 258}]}}
    (start.advance .filtered) = [] := by native_decide

private def endpoint : L2TunnelIface := ⟨0, 1, ⟨200, 100, 1702, 1701, 62, "l2tpv3", "udp"⟩, 61⟩
private def encapsulated (session : Nat) : TunnelForwardingState :=
  {(start.advance .localInput) with frame := {start.frame with
    body := .l2Tunnel ⟨100, 200, 1701, 1702, session, "l2tpv3", "udp"⟩ (.datagram packet)}}

example : L2Tunnel.steps {env with l2Tunnels := [endpoint]} (encapsulated 62) = [] := by native_decide

example : (L2Tunnel.steps {env with l2Tunnels := [endpoint]} (encapsulated 61)).map Prod.fst = [.decapsulate] :=
  by native_decide

private def receivePort : MultiProtocolForwarding.MacsecSecY :=
  ⟨1, 0, ⟨true, true, true, 0⟩, none, [], true⟩

example : TDN.MacsecSecY.steps {env with macsecPorts := [receivePort]} (start.advance .received) = [] :=
  by native_decide

example : (TDN.MacsecSecY.steps {env with macsecPorts := [{receivePort with isStrictValidation := false}]}
    (start.advance .received)).map Prod.fst = [.forwardWithoutEncap] := by native_decide

example : L2Bridge.steps {env with ip := {env.ip with bridges := [(0, 1)]}} (start.advance .received) = [] :=
  by native_decide

private def replayInput (path : List (TunnelForwardingAction × Nat)) : Lean.Json :=
  Lean.Json.mkObj [("input", Lean.toJson routeExample), ("path", Lean.toJson path)]

example : (match TDN.Tools.Datapath.run "replay" (replayInput []) with
    | .ok result => result.compress
    | .error _ => "error") = (Lean.toJson [routeExample.state]).compress := by native_decide

example : (match TDN.Tools.Datapath.run "replay" (replayInput [(.route, 1), (.route, 1)]) with
    | .ok result => result.compress
    | .error _ => "error") = "[]" := by native_decide

end DatapathRegression
