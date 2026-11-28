import TDN.Requirements.EthernetAndVlanHeaderFiltering
import TDN.Deployments.DevicePipelineInventoryChecks

namespace TDN.Deployments.SnapshotProof_HeaderFiltering
open Compliance Requirements Requirements.Msc Requirements.DeriveDataPlaneFromDeviceRecords

def level : SecurityLevel := ⟨"secret", ∅, ∅, ∅⟩

def deployment (base : MscNetwork) (processing : PacketProcessing.Inventory) : MscNetwork :=
  (MscNetwork.ofRecords [⟨"router", "site", .vpn, some .outer, level, true⟩] ((DevicePipelineInventoryChecks.deployment base processing).interfaces)
    { (DevicePipelineInventoryChecks.deployment base processing).snapshot.toSnapshotObservations with
      services := [],
      managementExchanges := [],
      managementHistory := [],
      dropIPv4Options := fun _ => false }
    (DevicePipelineInventoryChecks.deployment base processing).architecture.toMscPolicy)

theorem routed_ipv4_rg038 (base : MscNetwork) (processing : PacketProcessing.Inventory)
    (wellFormed : (deployment base processing).WellFormed) :
    ip_header_and_multicast_filtering (deployment base processing).architecture := by
  apply ip_and_link_header_filtering_from_inventory_and_rule_atoms (deployment base processing) wellFormed
    (DevicePipelineInventoryChecks.inventory processing)
  · rfl
  · rfl
  · rfl
  · rfl
  · funext iface address
    simp [deployment, DevicePipelineInventoryChecks.deployment, DevicePipelineInventoryChecks.inventory,
      nativeLocalAddress, DevicePipelineInventoryChecks.interfaces, Interface.HasLocalAddress, InterfaceInventory.HasLocalAddress, Interface.inventory]
  · rfl
  · rfl
  · simp [LinkPolicyRecordChecks, MscNetwork.LinkPath, PacketProcessing.Inventory.LinkPath, DevicePipelineInventoryChecks.inventory]
  · simp [LinkHeaderPolicyChecks, DevicePipelineInventoryChecks.inventory, LinkAdmission.lookup]
  · intro interface member endpoint endpointMember
    simp [DevicePipelineInventoryChecks.inventory] at endpointMember

def packet : PacketPolicy.Packet :=
  { source := 10, destination := 20, protocol := "esp", ingress := "out", egress := "",
    sourcePort := 0, destinationPort := 0, ipv4Ihl := 5, matchedInboundPolicyIds := [],
    matchedOutboundPolicyIds := [], connectionState := "new" }

lemma permitted_esp_is_accepted (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    (deployment base processing).PermitsOnInterface "out" .inbound
      ((deployment base processing).Observe packet) := by
  refine ⟨.input, ⟨rfl, ?_⟩, ?_, ?_⟩
  · change (deployment base processing).ManagementMetadataBound packet
    simp [MscNetwork.ManagementMetadataBound, PacketClass, PacketService, PacketIKE,
      PacketMKA, PacketARP, packet]
  · refine ⟨DevicePipelineInventoryChecks.inventory processing, rfl, 1,
      by simp [DevicePipelineInventoryChecks.inventory], rfl,
      { id := "out", device := "router", zone := .black, address := some 20,
        isPhysical := true, isManagementNetwork := false, mtu := some 1500 },
      by simp [deployment, DevicePipelineInventoryChecks.deployment, DevicePipelineInventoryChecks.interfaces],
      rfl, rfl, ?_⟩
    simp [PacketAtHook, HookDirection, DevicePipelineInventoryChecks.inventory,
      DevicePipelineInventoryChecks.name, packet, MscNetwork.Observe]
  · simp [deployment, DevicePipelineInventoryChecks.deployment, MscNetwork.policies, nativePolicies,
      nativePoliciesAt, PacketProcessing.Inventory.ifaceIndex, DevicePipelineInventoryChecks.name,
      DevicePipelineInventoryChecks.inventory,
      DevicePipelineInventoryChecks.interfaces, DevicePipelineInventoryChecks.rules,
      InterfacePolicy.PermitsTraffic, PacketPolicy.AclAllows, PacketPolicy.PacketAclRule.toFilter, Filter.evaluate,
      PacketPolicy.MatchCondition.matchesPacket, MscNetwork.Observe, packet]

lemma gre_is_rejected (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    ¬ (deployment base processing).PermitsOnInterface "out" .inbound
      ((deployment base processing).Observe { packet with protocol := "gre" }) := by
  rintro ⟨hook, _, _, accepts⟩
  cases hook with
  | link =>
    exact routed_iface_has_no_link_operation (deployment base processing)
      (DevicePipelineInventoryChecks.inventory processing) rfl "out"
      (by intro iface _ _; simp [RoutedIface, DevicePipelineInventoryChecks.inventory]) .inbound _ accepts
  | input | output | forward =>
    simp [deployment, DevicePipelineInventoryChecks.deployment, MscNetwork.policies, nativePolicies,
        nativePoliciesAt, PacketProcessing.Inventory.ifaceIndex, DevicePipelineInventoryChecks.name,
        DevicePipelineInventoryChecks.inventory,
      DevicePipelineInventoryChecks.interfaces, DevicePipelineInventoryChecks.rules,
      InterfacePolicy.PermitsTraffic, PacketPolicy.AclAllows, PacketPolicy.PacketAclRule.toFilter, Filter.evaluate,
      PacketPolicy.MatchCondition.matchesPacket, MscNetwork.Observe, packet] at accepts

lemma multicast_range_fails_guard :
    ¬ RuleUnicastGuard
      ⟨[.sourceRange 0 100, .destinationRange (224 * 2^24) (239 * 2^24), .protocol "esp"], .allow⟩ := by
  native_decide
lemma unknown_protocol_fails_guard :
    ¬ RuleHeaderGuard ⟨[.sourceRange 0 100, .destinationRange 0 100, .protocol "gre"], .allow⟩ := by
  native_decide
def ipv6Rule : PacketPolicy.PacketAclRule :=
  ⟨[.sourceRange (2^128) (2^128 + 100), .destinationRange (2^128) (2^128 + 100),
    .protocol "ipv6", .ipv6NextHeaders [50, 6, 17, 58]], .allow⟩

lemma ipv6_rule_checked : RuleHeaderGuard ipv6Rule ∧ RuleUnicastGuard ipv6Rule := by native_decide

lemma unapproved_ipv6_header_fails_guard :
    ¬ RuleHeaderGuard
      ⟨[.sourceRange (2^128) (2^128 + 100), .destinationRange (2^128) (2^128 + 100),
        .protocol "ipv6", .ipv6NextHeaders [50, 43]], .allow⟩ := by
  native_decide
lemma selected_options_need_actual_atom (base : MscNetwork) (processing : PacketProcessing.Inventory) :
    let net := deployment base processing
    headerPoliciesChecked (MscNetwork.ofRecords net.devices net.interfaces
      { net.snapshot.toSnapshotObservations with dropIPv4Options := fun _ => true } net.architecture.toMscPolicy) = false := by
  rfl

end TDN.Deployments.SnapshotProof_HeaderFiltering
