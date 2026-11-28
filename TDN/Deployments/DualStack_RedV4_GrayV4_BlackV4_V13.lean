import TDN.Requirements.MultiProtocolPacketDefinitions
import TDN.Import.SnapshotLoader
import TDN.Models.RouteAwareAclChecks
import TDN.Models.TunnelSaOriginAttribution

namespace TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13

open DataPlaneForwarding

set_option maxRecDepth 1000000

load_network_records devices : List DeviceData from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.devices"]

load_network_records ifaces : List IfaceData from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.ifaces"]

load_network_records routes : List FibRoute from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.routes"]

load_network_records links : List (Nat × Nat) from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.links"]

load_network_records switches : List (Nat × Nat) from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.switches"]

def config : DataPlaneModel := dataPlaneModelFromRecords devices ifaces routes links switches
def expectedEncapStack : Nat → List Nat := expectedEncapStackFromRecords ifaces

lemma forward_checks : TableDrivenRoutedForwardChecks devices ifaces routes := by
  unfold TableDrivenRoutedForwardChecks devices ifaces routes
  native_decide
lemma peer_tag_checks : TableDrivenPeerTagAgreement devices := by
  unfold TableDrivenPeerTagAgreement devices saMatchesPolicy SameWireAssociation
  native_decide
lemma peer_tags_justified_by_wire_s_as : PeerTagAgreement config :=
  table_driven_peer_tag_agreement_sound devices ifaces routes links switches peer_tag_checks

lemma route_owner_checks : ∀ r ∈ routes,
    (ifaceAt ifaces r.egress).owner = (ifaceAt ifaces r.ingress).owner := by
  unfold routes ifaces
  native_decide
lemma link_checks : ∀ edge ∈ links,
    (ifaceAt ifaces edge.1).stack = (ifaceAt ifaces edge.2).stack := by
  unfold links ifaces
  native_decide
lemma switch_checks : ∀ edge ∈ switches,
    (ifaceAt ifaces edge.1).stack = (ifaceAt ifaces edge.2).stack ∧
    (deviceAt devices (ifaceAt ifaces edge.1).owner).ingressPolicies = [] := by
  unfold switches ifaces devices
  native_decide
lemma forward_default_checks : ∀ device ∈ ({} : DeviceData) :: devices,
    device.forwardDefaultPolicy = .deny := by
  unfold devices
  native_decide
lemma output_checks : TableDrivenOutputChecks devices ifaces := by
  unfold TableDrivenOutputChecks devices ifaces
  native_decide
lemma outer_route_checks : TableDrivenOuterRoutes devices ifaces routes := by
  unfold TableDrivenOuterRoutes devices ifaces routes
  native_decide
lemma local_stack_conditions : PerHopEncapConditions config expectedEncapStack :=
  local_stack_conditions_of_routed_finite_checks devices ifaces routes links switches
    route_owner_checks link_checks switch_checks forward_default_checks forward_checks
    output_checks outer_route_checks

def forwardingModel := MultiProtocolForwarding.ipsecOnly config

lemma forwarding_conditions : MultiProtocolForwarding.LocalConditions forwardingModel expectedEncapStack :=
  MultiProtocolForwarding.ipsec_only_local_conditions local_stack_conditions

theorem every_transmission_has_iface_stack
    {start finish : MultiProtocolForwarding.TunnelForwardingState}
    {actions : List MultiProtocolForwarding.TunnelForwardingAction}
    (run : MultiProtocolForwarding.ForwardsAlongTrace forwardingModel start actions finish)
    (initial : MultiProtocolForwarding.EncapStackConsistent forwardingModel expectedEncapStack start)
    (ready : finish.datapathStage = .egressReady) :
    finish.frame.body.protectionLayers = expectedEncapStack finish.iface := by
  have invariant := MultiProtocolForwarding.all_traces_preserve_stack _ _ forwarding_conditions run initial
  simpa only [ready] using invariant.2

load_network_records redSources : List Nat from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.redSources"]

load_network_records blackIfaces : List Nat from "../../data/evidence/DualStack_RedV4_GrayV4_BlackV4_V13.json" ["TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13.blackIfaces"]

lemma sources_checked : ∀ p ∈ redSources, expectedEncapStack p = [] ∧ config.canOriginateTraffic p := by
  unfold redSources expectedEncapStack config expectedEncapStackFromRecords dataPlaneModelFromRecords ifaces; native_decide
lemma black_ifaces_checked : ∀ p ∈ blackIfaces, expectedEncapStack p = [2, 1] := by
  unfold blackIfaces expectedEncapStack expectedEncapStackFromRecords ifaces; native_decide
theorem snapshot_ipv4_ipv6_esp_packet_stack :
    Requirements.red_payload_has_two_layers_at_black_egress forwardingModel redSources blackIfaces :=
  Requirements.black_egress_layers_of_checked_interfaces forwarding_conditions sources_checked black_ifaces_checked

end TDN.Deployments.DualStack_RedV4_GrayV4_BlackV4_V13
