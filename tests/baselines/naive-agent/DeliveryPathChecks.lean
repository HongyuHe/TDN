import TDN.Import.SnapshotLoader
import TDN.Models.TableDrivenDataPlane
import TDN.Models.Datapath.TraceReplay
import TDN.Models.EthernetAndVlanWireCodec
import TDN.Models.IpAndTransportHeaderCodec

namespace TDN.Benchmark.Delivery
open DataPlaneForwarding MultiProtocolForwarding LayeredFrame

set_option Elab.async false
set_option maxRecDepth 100000

structure Demand where
  sourceIface : Nat
  destinationIface : Nat
  sourceAddress : Nat
  destinationAddress : Nat
  deriving DecidableEq, BEq

structure Choice where
  action : TunnelForwardingAction
  iface : Nat
  tracking : Option String

structure Path where
  demand : Demand
  startHeader : PacketPolicy.Packet
  domain : Nat
  hops : List Choice

structure WirePair where
  iface : Nat
  source : Nat
  destination : Nat
  sourceMac : Nat
  destinationMac : Nat

structure ManagementService where
  iface : Nat
  sourceAddress : Nat
  destinationAddress : Nat
  sourcePort : Nat
  destinationPort : Nat

load_network_records devices : List DeviceData from "evidence.json" ["devices"]
load_network_records ifaces : List IfaceData from "evidence.json" ["ports"]
load_network_records routes : List FibRoute from "evidence.json" ["routes"]
load_network_records links : List (Nat × Nat) from "evidence.json" ["links"]
load_network_records switches : List (Nat × Nat) from "evidence.json" ["bridges"]
load_network_records demands : List Demand from "evidence.json" ["demands"]
load_network_records paths : List Path from "evidence.json" ["paths"]
load_network_records managementServices : List ManagementService from "evidence.json" ["managementServices"]

load_network_records bridgePolicies : List (Nat × LinkAdmission.IfacePolicy) from "evidence.json" ["bridgePolicies"]
load_network_records gatewayHopLimits : List (Nat × Nat) from "evidence.json" ["gatewayHopLimits"]
load_network_records wirePairs : List WirePair from "evidence.json" ["wirePairs"]

def model := dataPlaneModelFromRecords devices ifaces routes links switches

instance (i a : Nat) : Decidable (model.localAddress i a) := model.decideLocalAddress i a
instance (i : Nat) : Decidable (model.canOriginateTraffic i) := by unfold model dataPlaneModelFromRecords; infer_instance

def encodeWitness (iface : Nat) (frame : TunnelFrame) : Option LinkAdmission.EthernetFrame := do
  let packet ← frame.visibleHeader
  let pair ← wirePairs.find? fun p => p.iface == iface && p.source == packet.source && p.destination == packet.destination
  guard (packet.source < 2^32 && packet.destination < 2^32)
  let bytes ← match frame.body with
    | .ipsec sa _ => pure (PacketSource.encodeUnsigned 4 sa.spi ++ PacketSource.encodeUnsigned 4 1)
    | .datagram _ => do
      guard (packet.protocol == "icmp")
      let payload ← packet.payloadBytes
      pure (PacketSource.encodeICMPHeader packet ++ payload)
    | _ => none
  let ethernet : EthernetHeader := ⟨pair.sourceMac, pair.destinationMac, 2048, []⟩
  return ⟨ethernet, PacketSource.encodeEthernetHeader ethernet,
    PacketSource.encodeIPv4Header packet bytes.length 0 0 ++ bytes⟩

def executionModel : TunnelForwardingModel where
  ip := model
  macsecPorts := []
  l2Tunnels := []
  linkPolicies := bridgePolicies
  linkEncoding := encodeWitness
  headerProcessing := some ⟨fun iface => (gatewayHopLimits.lookup (model.owner iface)).getD 0, fun _ => 0⟩

def Path.start (p : Path) : TunnelForwardingState where
  iface := p.demand.sourceIface
  datapathStage := .localOutput
  frame := {
    payload := LinkAdmission.payloadCode []
    originDomain := p.domain
    body := .datagram { p.startHeader with
      ingress := "", egress := "", matchedInboundPolicyIds := [], matchedOutboundPolicyIds := []
      connectionState := "", payloadBytes := some [] }
  }
  ingressIface := p.demand.sourceIface
  authenticatedInboundPolicies := []
  conntrackState := p.startHeader.connectionState

def Choice.selects (choice : Choice) (pair : TunnelForwardingAction × TunnelForwardingState) : Bool :=
  pair.1 == choice.action && pair.2.iface == choice.iface &&
    choice.tracking.all (· == pair.2.conntrackState)

def pathResult (p : Path) := DeviceDatapath.replaySelected executionModel Choice.selects p.start p.hops

def endpointsMatch (p : Path) (finish : TunnelForwardingState) : Bool :=
  decide (model.canOriginateTraffic p.demand.sourceIface ∧ p.startHeader.source = p.demand.sourceAddress ∧
    p.startHeader.destination = p.demand.destinationAddress ∧ finish.datapathStage = .delivered ∧
    finish.iface = p.demand.destinationIface ∧ finish.frame.body = p.start.frame.body)

def deliveryChecked (p : Path) : Bool :=
  (pathResult p).any fun steps => endpointsMatch p (RecordedPath.lastState p.start steps)

def managementRequest (service : ManagementService) : PacketPolicy.Packet where
  source := service.sourceAddress
  destination := service.destinationAddress
  protocol := "tcp"
  ingress := model.interfaceName service.iface
  egress := ""
  sourcePort := service.sourcePort
  destinationPort := service.destinationPort
  ipv4Ihl := 5
  matchedInboundPolicyIds := []
  matchedOutboundPolicyIds := []
  connectionState := "NEW"

def managementAccepted (service : ManagementService) : Prop :=
  model.localAddress service.iface service.destinationAddress ∧
  PacketPolicy.AclAllows (model.inputRules service.iface) (model.inputDefaultPolicy service.iface)
    (managementRequest service)

instance (service : ManagementService) : Decidable (managementAccepted service) := by
  unfold managementAccepted PacketPolicy.AclAllows
  infer_instance

run_cmd do Lean.logInfo m!"TDN_BEGIN {← IO.monoNanosNow}"

lemma intended_pairs_have_witnesses : demands ≠ [] ∧ paths.map Path.demand = demands := by native_decide

lemma permitted_steps : ∀ p ∈ paths, deliveryChecked p = true := by native_decide

lemma approved_management_input : ∀ service ∈ managementServices, managementAccepted service := by native_decide

theorem captured_delivery_execution (p : Path) (listed : p ∈ paths) :
    ∃ finish actions, (DeviceDatapath.lts executionModel).MTr p.start actions finish ∧ endpointsMatch p finish = true := by
  have ok := permitted_steps p listed
  cases result : pathResult p with
  | none => simp [deliveryChecked, result] at ok
  | some steps =>
    refine ⟨_, _, DeviceDatapath.selected_replay_is_execution result, ?_⟩
    simpa [deliveryChecked, result] using ok

run_cmd do Lean.logInfo m!"TDN_END {← IO.monoNanosNow}"

end TDN.Benchmark.Delivery
