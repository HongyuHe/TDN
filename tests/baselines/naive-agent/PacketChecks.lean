import TDN.Import.SnapshotLoader
import TDN.Models.IpHeaderAclGuards
import TDN.Models.Datapath.IpsecXfrm

/-! Experiment driver for the existing ordered-filter and IPsec-policy models. -/
namespace TDN.Baseline
open Lean PacketPolicy DataPlaneForwarding

deriving instance FromJson, ToJson for Filter.Verdict
deriving instance FromJson, ToJson for MatchCondition
deriving instance FromJson, ToJson for Packet
deriving instance FromJson, ToJson for PacketAclRule
deriving instance FromJson, ToJson for IpsecPolicy

instance (inside outside : String) (packet : Packet) :
    Decidable (ProtectedForward inside outside packet) := by
  have finite (values : List Nat) : (∃ value, value ∈ values) ↔ values ≠ [] := by
    cases values <;> simp
  exact decidable_of_iff
    ((packet.ingress = inside ∧ packet.egress = outside ∧ packet.matchedOutboundPolicyIds ≠ []) ∨
      (packet.ingress = outside ∧ packet.egress = inside ∧ packet.matchedInboundPolicyIds ≠ []))
    (by simp only [ProtectedForward, finite])

structure Sample where
  id : String
  network : String
  device : String
  chain : String
  requirement : String
  kind : String
  rules : List PacketAclRule
  defaultPolicy : Filter.Verdict
  packet : Packet
  inside : String
  outside : String
  egressPolicies : List IpsecPolicy
  deriving FromJson, ToJson

def accepted (sample : Sample) : Bool :=
  decide (Filter.evaluate (sample.rules.map PacketAclRule.toFilter) sample.defaultPolicy sample.packet = .allow)

def violation (sample : Sample) : Bool :=
  accepted sample && match sample.kind with
  | "unprotected_forward" =>
      !decide (ProtectedForward sample.inside sample.outside sample.packet) &&
      !(sample.egressPolicies.any (fun policy => decide (policy.matches sample.packet)))
  | "ipv4_protocol" => !decide (sample.packet.protocol ∈ ["tcp", "udp", "esp", "icmp"])
  | "external_multicast" => decide (3758096384 ≤ sample.packet.destination ∧
      sample.packet.destination ≤ 4026531839)
  | _ => false

end TDN.Baseline

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "Pass the JSON sample file")
  let json ← match Lean.Json.parse (← IO.FS.readFile path) with
    | .ok value => pure value
    | .error error => throw (IO.userError error)
  let samples ← match (Lean.fromJson? json : Except String (List TDN.Baseline.Sample)) with
    | .ok value => pure value
    | .error error => throw (IO.userError error)
  let rows := samples.map fun sample => Lean.Json.mkObj [
    ("id", Lean.toJson sample.id), ("network", Lean.toJson sample.network),
    ("device", Lean.toJson sample.device), ("requirement", Lean.toJson sample.requirement),
    ("accepted", Lean.toJson (TDN.Baseline.accepted sample)),
    ("violation", Lean.toJson (TDN.Baseline.violation sample))]
  IO.println (Lean.toJson rows).compress
