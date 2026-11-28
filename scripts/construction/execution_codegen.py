"""Render literal finite execution data and apply the shared operational proofs."""
from import_snapshot import lean_list, tuple_list


def render(namespace, devices, ports, routes, links, switches, sources, black_ports, theorem_name, *, route_checks=True):
    head = [
        "import TDN.Requirements.MultiProtocolPacketDefinitions", "import TDN.Models.RouteAwareAclChecks", "import TDN.Models.TunnelSaOriginAttribution", "",
        "namespace TDN.Deployments." + namespace, "", "open DataPlaneForwarding", "",
        "set_option maxRecDepth 1000000", "",
        "def devices : List DeviceData := " + lean_list(devices),
        "def ifaces : List IfaceData := " + lean_list(ports),
        "def routes : List FibRoute := " + tuple_list(routes),
        "def links : List (Nat × Nat) := " + tuple_list(links),
        "def switches : List (Nat × Nat) := " + tuple_list(switches),
        "def config : DataPlaneModel := dataPlaneModelFromRecords devices ifaces routes links switches",
        "def expectedEncapStack : Nat → List Nat := expectedEncapStackFromRecords ifaces"
    ]
    if route_checks:
        check = "TableDrivenRoutedForwardChecks devices ifaces routes"
        implication = "local_stack_conditions_of_routed_finite_checks"
    else:
        check = "TableDrivenForwardChecks devices ifaces"
        implication = "local_stack_conditions_of_finite_checks"
    checks = f"""
lemma forward_checks : {check} := by
  native_decide

""" + """lemma peer_tag_checks : TableDrivenPeerTagAgreement devices := by
  native_decide

lemma peer_tags_justified_by_wire_s_as : PeerTagAgreement config :=
  table_driven_peer_tag_agreement_sound devices ifaces routes links switches peer_tag_checks

lemma route_owner_checks : ∀ r ∈ routes,
    (ifaceAt ifaces r.egress).owner = (ifaceAt ifaces r.ingress).owner := by
  native_decide

lemma link_checks : ∀ edge ∈ links,
    (ifaceAt ifaces edge.1).stack = (ifaceAt ifaces edge.2).stack := by
  native_decide

lemma switch_checks : ∀ edge ∈ switches,
    (ifaceAt ifaces edge.1).stack = (ifaceAt ifaces edge.2).stack ∧
    (deviceAt devices (ifaceAt ifaces edge.1).owner).ingressPolicies = [] := by
  native_decide

lemma forward_default_checks : ∀ device ∈ ({} : DeviceData) :: devices,
    device.forwardDefaultPolicy = .deny := by
  native_decide

lemma output_checks : TableDrivenOutputChecks devices ifaces := by
  native_decide

lemma outer_route_checks : TableDrivenOuterRoutes devices ifaces routes := by
  native_decide

lemma local_stack_conditions : PerHopEncapConditions config expectedEncapStack :=
  """ + implication + """ devices ifaces routes links switches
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
"""
    tail = [
        "def redSources : List Nat := " + lean_list([str(x) for x in sources]),
        "def blackIfaces : List Nat := " + lean_list([str(x) for x in black_ports]),
        "lemma sources_checked : ∀ p ∈ redSources, expectedEncapStack p = [] ∧ config.canOriginateTraffic p := by",
        "  unfold config dataPlaneModelFromRecords; native_decide",
        "lemma black_ifaces_checked : ∀ p ∈ blackIfaces, expectedEncapStack p = [2, 1] := by",
        "  native_decide",
        "theorem " + theorem_name + " :",
        "    Requirements.red_payload_has_two_layers_at_black_egress forwardingModel redSources blackIfaces :=",
        "  Requirements.black_egress_layers_of_checked_interfaces forwarding_conditions sources_checked black_ifaces_checked",
        "", "end TDN.Deployments." + namespace, ""
    ]
    return "\n".join(head) + "\n" + checks + "\n" + "\n".join(tail)
