import TDN.Requirements.VerifiedGrayFirewallWaypointing

namespace TDN.Deployments.SnapshotProof_GrayFirewall
open Compliance Requirements Requirements.Msc Requirements.DeriveEndpointInputOutputRules

def low : SecurityLevel := ⟨"secret", ∅, ∅, ∅⟩
def high : SecurityLevel := ⟨"top-secret", ∅, ∅, ∅⟩

def devices : List Device :=
  [⟨"node-IA", "A", .vpn, some .inner, low, true⟩,
   ⟨"node-IB", "B", .vpn, some .inner, low, true⟩,
   ⟨"node-IC", "C", .vpn, some .inner, high, true⟩,
   ⟨"node-G", "A", .grayFirewall, none, high, true⟩,
   ⟨"node-O", "A", .vpn, some .outer, high, true⟩,
   ⟨"node-M", "A", .workstation, none, high, true⟩]

def interface (name owner : String) (address : Nat) (management : Bool := false) : Interface :=
  { id := name, device := owner, zone := .gray, address := some address,
    isPhysical := true, isManagementNetwork := management }

def interfaces : List Interface :=
  [interface "port-IA" "node-IA" 10, interface "port-IB" "node-IB" 20,
   interface "port-IC" "node-IC" 40, interface "port-G" "node-G" 90,
   interface "port-O" "node-O" 80, interface "port-M" "node-M" 100 true]

def rules : List PacketPolicy.PacketAclRule :=
  [⟨[.sourceRange 10 10, .destinationRange 20 20, .protocol "esp"], .allow⟩,
   ⟨[.sourceRange 20 20, .destinationRange 10 10, .protocol "esp"], .allow⟩,
   ⟨[.sourceRange 100 100, .destinationRange 80 80, .protocol "tcp"], .allow⟩]

def ifaceName (iface : Nat) : String :=
  if iface = 0 then "port-IA" else if iface = 1 then "port-IB" else if iface = 2 then "port-IC" else if iface = 3 then "port-G" else if iface = 4 then "port-O" else "port-M"

def componentName (iface : Nat) : String :=
  if iface = 0 then "node-IA" else if iface = 1 then "node-IB" else if iface = 2 then "node-IC" else if iface = 3 then "node-G" else if iface = 4 then "node-O" else "node-M"

def inventory (base : PacketProcessing.Inventory) : PacketProcessing.Inventory :=
  { base with
    ifaces := [0, 1, 2, 3, 4, 5]
    ifaceName := ifaceName
    componentName := componentName
    configuration := { base.configuration with
      ip := { base.configuration.ip with
        bridges := [],
        owner := fun iface => iface, interfaceName := ifaceName,
        inputRules := fun _ => rules, outputRules := fun _ => rules, forwardRules := fun _ => rules,
        inputDefaultPolicy := fun _ => .deny, outputDefaultPolicy := fun _ => .deny, forwardDefaultPolicy := fun _ => .deny }
      macsecPorts := [], l2Tunnels := [], linkPolicies := [] }
    mkaPeers := [] }

def deployment (base : MscNetwork) (processing : PacketProcessing.Inventory) : MscNetwork :=
  (MscNetwork.ofRecords devices interfaces
    { base.snapshot.toSnapshotObservations with
      services := [],
      udpBindings := [],
      managementExchanges := [],
      managementHistory := [],
      processing := (inventory processing) }
    { base.architecture.toMscPolicy with
      intendedPeer := fun source destination =>
      (source = "node-IA" ∧ destination = "node-IB") ∨
      (source = "node-IB" ∧ destination = "node-IA") })

def edges : List (String × String) :=
  [("node-IA", "node-G"), ("node-G", "node-IA"),
   ("node-IB", "node-G"), ("node-G", "node-IB"),
   ("node-IC", "node-G"), ("node-G", "node-IC"),
   ("node-M", "node-G"), ("node-G", "node-M"),
   ("node-G", "node-O"), ("node-O", "node-G")]

def topology : GrayTopology :=
  { edge := fun first second => (first, second) ∈ edges
    localCA := fun _ => False
    highest := high
    dominates := fun first second => first = high ∧ (second = low ∨ second = high) }

def pairs : List EndpointPair :=
  [⟨.internet, "node-IA", "node-IB", 10, 20⟩,
   ⟨.internet, "node-IB", "node-IA", 20, 10⟩,
   ⟨.internet, "node-M", "node-O", 100, 80⟩]

def paths : List GrayPathWitness :=
  [⟨"node-G", "node-IA", "node-O", ["node-IA", "node-G"], ["node-G", "node-O"]⟩]

theorem complete_model_rg013 (base : MscNetwork) (processing : PacketProcessing.Inventory)
    (wellFormed : (deployment base processing).WellFormed)
    (physicalFact : base.authority.protectsAsClassified "node-G") :
    gray_firewall_path_coverage (deployment base processing).architecture topology := by
  apply gray_firewall_path_coverage_from_edge_inventory_and_rule_atoms
    (deployment base processing) wellFormed topology (inventory processing) rfl
    (by rfl) (by rfl) (by intro node impossible; exact False.elim impossible) ?_
    edges (by intro _ _; rfl) ?_ ?_ ?_ ?_ ?_ pairs ?_ ?_ paths ?_ ?_
  · change ∀ device ∈ devices, device.layer = some .inner → device.kind ≠ .grayFirewall
    native_decide
  · change ∀ edge ∈ edges,
      ¬ (∃ device ∈ devices, device.id = edge.1 ∧ device.kind = .grayFirewall) →
      ¬ (∃ device ∈ devices, device.id = edge.2 ∧ device.kind = .grayFirewall) →
      ((devices.find? fun device => device.id == edge.1).map Device.level) =
        ((devices.find? fun device => device.id == edge.2).map Device.level)
    native_decide
  · intro device member manager
    simp only [deployment, MscNetwork.ofRecords, MscNetwork.devices, MscNetwork.interfaces, devices,
        List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp_all [GrayManagement, topology, deployment, MscNetwork.grayWorkstation, MscNetwork.IsDevice, devices, low, high]
  · intro device member inner
    simp only [deployment, MscNetwork.ofRecords, MscNetwork.devices, MscNetwork.interfaces, devices,
        List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl <;> simp_all [topology]
  · intro device member kind
    simp only [deployment, MscNetwork.ofRecords, MscNetwork.devices, MscNetwork.interfaces, devices,
        List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl <;> simp_all [deployment]
  · intro first firstMember second secondMember firstInner secondInner different
    exact ⟨⟨"node-G", "A", .grayFirewall, none, high, true⟩, by simp [deployment, devices], rfl⟩
  · simp [pairs, EndpointPair.Bound, AddressView.read, deployment, interfaces, interface,
      GrayEndpointRelation, SameLevelComponents, GrayManagement, MscNetwork.grayWorkstation, MscNetwork.IsDevice,
      MscNetwork.deviceLevel?, SecurityArchitecture.deviceById?, topology, MscNetwork.IsLayer,
      devices]
  · intro iface member _
    simp only [deployment, MscNetwork.ofRecords, MscNetwork.devices, MscNetwork.interfaces, interfaces,
        List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [admissionPrograms, deployment, MscNetwork.policies, nativePolicies, nativePoliciesAt,
          PacketProcessing.Inventory.ifaceIndex, ifaceName, inventory, interfaces, ProgramRuleChecks,
      rules, RuleEndpointGuard, pairs, AddressView.RuleGuard, DeriveDataPlaneFromDeviceRecords.RuleIPGuard,
      DeriveDataPlaneFromDeviceRecords.IPProtocolAtom, EthernetTypeAtom, interface, LinkAdmission.lookup]
  · simp [paths, GrayPathWitness.Checked, deployment, MscNetwork.IsDevice, MscNetwork.IsLayer, devices, topology, edges, List.isChainFromTo_pair_iff]
  · intro device member kind
    simp only [deployment, MscNetwork.ofRecords, MscNetwork.devices, MscNetwork.interfaces, devices,
        List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp_all [paths]

end TDN.Deployments.SnapshotProof_GrayFirewall

namespace TDN.Deployments.SnapshotProof_GrayFirewall
open Compliance Requirements Requirements.Msc Requirements.DeriveEndpointInputOutputRules

def packet : PacketPolicy.Packet :=
  { source := 10, destination := 20, protocol := "esp", ingress := "port-G", egress := "port-G",
    sourcePort := 0, destinationPort := 0, ipv4Ihl := 5, matchedInboundPolicyIds := [],
    matchedOutboundPolicyIds := [], connectionState := "new" }

lemma same_level_inner_traffic_is_admitted (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    (deployment base processing).PermitsOnInterface "port-G" .inbound
      ((deployment base processing).Observe packet) := by
  refine ⟨.forward, ⟨rfl, ?_⟩, ?_, ?_⟩
  · change (deployment base processing).ManagementMetadataBound packet
    simp [MscNetwork.ManagementMetadataBound, packet, PacketClass, PacketService, PacketIKE,
      PacketMKA, PacketARP]
  · refine ⟨inventory processing, rfl, 3, by simp [inventory], rfl,
      interface "port-G" "node-G" 90, by simp [deployment, interfaces], rfl, rfl, ?_⟩
    simp [PacketAtHook, HookDirection, inventory, ifaceName, packet, MscNetwork.Observe]
  · simp [deployment, MscNetwork.policies, nativePolicies, nativePoliciesAt,
      PacketProcessing.Inventory.ifaceIndex, ifaceName, inventory, interfaces, interface,
      InterfacePolicy.PermitsTraffic, PacketPolicy.AclAllows, rules,
      PacketPolicy.PacketAclRule.toFilter, Filter.evaluate, packet, MscNetwork.Observe, PacketPolicy.MatchCondition.matchesPacket]

lemma wrong_level_inner_traffic_is_rejected (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    ¬ (deployment base processing).PermitsOnInterface "port-G" .inbound
      ((deployment base processing).Observe {packet with destination := 40}) := by
  rintro ⟨hook, _, _, admitted⟩
  cases hook with
  | link =>
    exact DeriveDataPlaneFromDeviceRecords.routed_iface_has_no_link_operation (deployment base processing)
      (inventory processing) rfl "port-G"
      (by intro _ _ _; simp [DeriveDataPlaneFromDeviceRecords.RoutedIface, inventory]) .inbound _ admitted
  | input | output | forward =>
    simp [deployment, MscNetwork.policies, nativePolicies, nativePoliciesAt,
        PacketProcessing.Inventory.ifaceIndex, ifaceName, inventory, interfaces, interface,
        InterfacePolicy.PermitsTraffic, PacketPolicy.AclAllows, rules,
      PacketPolicy.PacketAclRule.toFilter, Filter.evaluate, packet, MscNetwork.Observe,
      PacketPolicy.MatchCondition.matchesPacket] at admitted

lemma lower_level_workstation_traffic_is_rejected (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    ¬ (deployment base processing).PermitsOnInterface "port-G" .outbound
      ((deployment base processing).Observe {packet with source := 100, destination := 10}) := by
  rintro ⟨hook, _, _, admitted⟩
  cases hook with
  | link =>
    exact DeriveDataPlaneFromDeviceRecords.routed_iface_has_no_link_operation (deployment base processing)
      (inventory processing) rfl "port-G"
      (by intro _ _ _; simp [DeriveDataPlaneFromDeviceRecords.RoutedIface, inventory]) .outbound _ admitted
  | input | output | forward =>
    simp [deployment, MscNetwork.policies, nativePolicies, nativePoliciesAt,
        PacketProcessing.Inventory.ifaceIndex, ifaceName, inventory, interfaces, interface,
        InterfacePolicy.PermitsTraffic, PacketPolicy.AclAllows, rules,
      PacketPolicy.PacketAclRule.toFilter, Filter.evaluate, packet, MscNetwork.Observe,
      PacketPolicy.MatchCondition.matchesPacket] at admitted

lemma cross_level_path_really_exists :
    Relation.ReflTransGen topology.edge "node-IA" "node-IC" := by
  apply List.IsChainFromTo.reflTransGen (chain := ["node-IA", "node-G", "node-IC"])
  apply List.IsChainFromTo.cons (b := "node-G")
  · simp [topology, edges]
  · simp [List.isChainFromTo_pair_iff, topology, edges]

lemma direct_cross_level_bypass_fails_local_edge_check (base : MscNetwork)
    (processing : PacketProcessing.Inventory) :
    let net := deployment base processing
    ¬ (∀ edge ∈ edges ++ [("node-IA", "node-IC")],
      ¬ net.IsDevice edge.1 .grayFirewall → ¬ net.IsDevice edge.2 .grayFirewall →
      net.deviceLevel? edge.1 = net.deviceLevel? edge.2) := by
  dsimp only
  intro checked
  have impossible := checked ("node-IA", "node-IC") (by simp)
    (by simp [MscNetwork.IsDevice, deployment, devices])
    (by simp [MscNetwork.IsDevice, deployment, devices])
  change some low = some high at impossible
  exact (by decide : low ≠ high) (Option.some.inj impossible)

end TDN.Deployments.SnapshotProof_GrayFirewall
