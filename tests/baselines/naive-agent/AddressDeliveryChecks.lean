import TDN.Import.SnapshotLoader
import TDN.Models.TableDrivenDataPlane
import TDN.Tools.SnapshotDeliveryChecks

namespace TDN.Benchmark.AddressDelivery
open DataPlaneForwarding MultiProtocolForwarding SnapshotDelivery

set_option Elab.async false
set_option maxRecDepth 100000

load_network_records devices : List DeviceData from "evidence.json" ["devices"]
load_network_records ifaces : List IfaceData from "evidence.json" ["ports"]
load_network_records routes : List FibRoute from "evidence.json" ["routes"]
load_network_records links : List (Nat × Nat) from "evidence.json" ["links"]
load_network_records switches : List (Nat × Nat) from "evidence.json" ["bridges"]
load_network_records templates : Array Path from "evidence.json" ["templates"]
load_network_records requests : List AddressRequest from "evidence.json" ["requests"]
load_network_records bridgePolicies : List (Nat × LinkAdmission.IfacePolicy) from "evidence.json" ["bridgePolicies"]
load_network_records gatewayHopLimits : List (Nat × Nat) from "evidence.json" ["gatewayHopLimits"]
load_network_records wirePairs : List WirePair from "evidence.json" ["wirePairs"]

def ip : IpForwardingTables := DataPlaneForwarding.dataPlaneModelFromRecords devices ifaces routes links switches

def executionModel : DatapathConfig where
  ip := ip
  macsecPorts := []
  l2Tunnels := []
  linkPolicies := bridgePolicies
  linkEncoding := encodeWitness wirePairs
  headerProcessing := some ⟨fun iface => (gatewayHopLimits.lookup (ip.owner iface)).getD 0, fun _ => 0⟩

instance : DecidablePred executionModel.ip.canOriginateTraffic := by
  intro iface
  unfold executionModel ip DataPlaneForwarding.dataPlaneModelFromRecords
  infer_instance

def routeIndex := IndexedDatapath.routeBuckets ifaces.length ip.routes

run_cmd do Lean.logInfo m!"TDN_BEGIN {← IO.monoNanosNow}"

lemma registered_addresses_are_nonempty : requests ≠ [] := by native_decide

lemma all_registered_addresses_deliver :
    ∀ request ∈ requests, checkRequest executionModel routeIndex templates request = true := by native_decide

theorem captured_delivery_for_every_registered_address (request : AddressRequest) (member : request ∈ requests) :
    ∃ path finish actions, addressPath templates request = some path ∧
      (DeviceDatapath.lts executionModel).MTr path.start actions finish ∧
      endpointsMatch executionModel.ip path finish = true :=
  checked_request_is_delivery (all_registered_addresses_deliver request member)

run_cmd do Lean.logInfo m!"TDN_END {← IO.monoNanosNow}"

end TDN.Benchmark.AddressDelivery
