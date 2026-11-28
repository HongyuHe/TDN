import TDN.Import.DatapathInput
import TDN.Models.Datapath.TraceReplay

open Lean TDN TDN.MultiProtocolForwarding TDN.LayeredFrame TDN.DataPlaneForwarding TDN.Import.Datapath

namespace TDN.Tools.Datapath

def routeExample : Input :=
  let packet := { mkOuterHeader 167772161 167772162 "udp" 5000 5001 with hopLimit := 2 }
  { state := { iface := 0, datapathStage := .ingress, ingressIface := 0,
               authenticatedInboundPolicies := [], conntrackState := "new",
               frame := {payload := 0, originDomain := 0, body := .datagram packet} }
    devices := [{}]
    ifaces := [{name := "eth0"}, {name := "eth1"}]
    routes := [⟨0, 1, 167772160, 167772415, 24, 10, 0⟩]
    headers := some ⟨[64, 64], [64, 64]⟩ }

def run (component : String) (input : Json) : Except String Json := do
  let record ← if component == "replay" then input.getObjVal? "input" else pure input
  let i ← Input.parse record
  if component == "normalize" then return toJson i
  if i.headers.isNone then
    throw "Executable packet processing requires headers with IPsec and Layer 2 tunnel hop limits"
  if component == "replay" then
    let path : List (TunnelForwardingAction × Nat) ← input.getObjValAs? _ "path"
    return toJson (DeviceDatapath.replay i.model i.state path)
  let outputs ← match component with
    | "step" => pure (DeviceDatapath.nextStates i.model i.state)
    | "route" => pure (IpRouting.steps i.model i.state)
    | "acl" => pure (NetfilterAcl.steps i.model i.state)
    | "ipsec" => pure (IpsecXfrm.steps i.model i.state)
    | "macsec" => pure (MacsecSecY.steps i.model i.state)
    | "tunnel" => pure (L2Tunnel.steps i.model i.state)
    | "bridge" => pure (L2Bridge.steps i.model i.state)
    | "wire" => pure (L2Bridge.transmit i.model i.state)
    | _ => throw "Expected step, route, acl, ipsec, macsec, tunnel, bridge, wire, or replay"
  return toJson outputs

end TDN.Tools.Datapath

def main (args : List String) : IO UInt32 := do
  if args = ["--example"] then
    IO.println (toJson TDN.Tools.Datapath.routeExample).compress
    return 0
  let [component] := args | IO.eprintln "Usage: datapath COMPONENT < cases.jsonl"; return 2
  let input ← IO.getStdin
  let output ← IO.getStdout
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    match (Json.parse line).bind (TDN.Tools.Datapath.run component) with
    | .error e => IO.eprintln e; return 1
    | .ok results =>
      output.putStrLn results.compress
      output.flush
  return 0
