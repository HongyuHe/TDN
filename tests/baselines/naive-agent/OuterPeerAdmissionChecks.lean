import TDN.Import.SnapshotLoader
import TDN.Models.Datapath.InterfaceTables
import TDN.Requirements.OuterGrayIkeAdmission

namespace TDN.Benchmark.OuterPeerAdmission
open DataPlaneForwarding Requirements.Msc.OuterGrayIke

structure PeerPair where
  grayIface : Option Nat
  blackIface : Option Nat
  localInner : Nat
  remoteInner : Nat
  mtu : Option Nat

load_network_records devices : List DeviceData from "evidence.json" ["devices"]
load_network_records ifaces : List IfaceData from "evidence.json" ["ports"]
load_network_records peerPairs : List PeerPair from "evidence.json" ["peerPairs"]

def model := dataPlaneModelFromRecords devices ifaces [] [] []

def PeerPair.flow (pair : PeerPair) : Option PeerFlow := do
  return ⟨pair.localInner, pair.remoteInner, ← pair.grayIface, ← pair.blackIface, ← pair.mtu⟩

def flows := peerPairs.filterMap PeerPair.flow

def transports : List IkeTransport := [.udp500, .udp4500]

def outbound := flows.flatMap fun flow => transports.map (flow.outboundAdmission model)

def inbound := flows.flatMap fun flow =>
  let incoming : PeerFlow :=
    { source := flow.destination, destination := flow.source, ingress := flow.egress,
      egress := flow.ingress, mtu := flow.mtu }
  transports.flatMap (incoming.inboundAdmissions model)

set_option Elab.async false
run_cmd do Lean.logInfo m!"TDN_BEGIN {← IO.monoNanosNow}"

lemma authorized_ike_can_leave_the_gray_interface : Admission.denied ∉ outbound := by native_decide

lemma authorized_ike_can_return_to_the_gray_interface : Admission.denied ∉ inbound := by native_decide

run_cmd do Lean.logInfo m!"TDN_END {← IO.monoNanosNow}"

run_cmd do
  let decisions := outbound ++ inbound
  let unresolved := decisions.count .undetermined
  Lean.logInfo m!"TDN_PEER_ADMISSION connected={flows.length}/{peerPairs.length} unresolved={unresolved} denied={decisions.count .denied}"
  if decisions.isEmpty || (unresolved > 0 && !decisions.contains .denied) then
    throwError "TDN_INCONCLUSIVE Outer peer admission requires an observed path, installed IPsec state and a conclusive firewall result."

end TDN.Benchmark.OuterPeerAdmission
