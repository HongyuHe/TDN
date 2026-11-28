import TDN.Deployments.OuterToGray_ForwardingTestVectors
import TDN.Requirements.ExtractAllowedIpProtocols

namespace TDN.Deployments.Perimeter_EncapsulationTestVectors
open Compliance Requirements Requirements.Msc MultiProtocolForwarding OuterToGray_DeviceModel

structure ProtectedForwardCase where
  forward : ForwardCase
  policy : DataPlaneForwarding.IpsecPolicy
  association : DataPlaneForwarding.InstalledSa
  routeOuterPacket : DataPlaneForwarding.FibRoute
  wirePort : Nat

def ProtectedForwardCase.filtered (sample : ProtectedForwardCase) (records : Records) :
    MultiProtocolForwarding.TunnelForwardingState :=
  { sample.forward.routed records with isInitialEntry := false, datapathStage := .filtered }

def ProtectedForwardCase.encrypted (sample : ProtectedForwardCase) (records : Records) :
    MultiProtocolForwarding.TunnelForwardingState :=
  { sample.filtered records with
    isInitialEntry := false, datapathStage := .encapsulated,
    frame := records.configuration.ipsecFrame sample.forward.route.egress
      (sample.filtered records).frame (sample.policy.saTuple sample.association) }

def ProtectedForwardCase.egressReady (sample : ProtectedForwardCase) (records : Records) :
    MultiProtocolForwarding.TunnelForwardingState :=
  { sample.encrypted records with isInitialEntry := false, iface := sample.routeOuterPacket.egress, datapathStage := .egressReady }

def ProtectedForwardCase.wired (sample : ProtectedForwardCase) (records : Records) :
    MultiProtocolForwarding.TunnelForwardingState :=
  { sample.egressReady records with
    isInitialEntry := false
    iface := sample.wirePort
    datapathStage := .received
    authenticatedInboundPolicies := [] }

def ProtectedForwardCase.header (sample : ProtectedForwardCase) : PacketPolicy.Packet :=
  { LayeredFrame.mkOuterHeader sample.policy.sender sample.policy.receiver "esp" 0 0 with hopLimit := 64 }

def ProtectedForwardCase.packet (sample : ProtectedForwardCase) (records : Records) : PacketPolicy.Packet :=
  BoundaryPacket records.configuration sample.routeOuterPacket.egress true sample.header

def ProtectedForwardCase.Checks (sample : ProtectedForwardCase) (records : Records)
    (deployment : MscNetwork) : Prop :=
  sample.forward.interface ∈ records.interfaces ∧
  sample.forward.interface.HookApplies .forward .outbound ∧
  sample.forward.route.ingress = sample.forward.entryIface ∧
  DataPlaneForwarding.SelectedFibRoute records.routes sample.forward.route sample.forward.header ∧
  1 < sample.forward.header.hopLimit ∧ sample.forward.header.hopLimit ≤ 255 ∧
  deployment.ContextLocation records.inventory sample.forward.interface .outbound
    (sample.forward.context records) ∧
  (sample.forward.context records).raw.PreHookValid (sample.forward.packet records) .forward ∧
  PacketPolicy.AclAllows (records.configuration.ip.forwardRules sample.forward.route.egress)
    (records.configuration.ip.forwardDefaultPolicy sample.forward.route.egress) (sample.forward.packet records) ∧
  (∀ policy ∈ records.projectedPolicies, policy.interface = sample.forward.interface.id →
    policy.direction = .outbound → policy.hook = .forward →
      policy.PermitsTraffic (deployment.Observe (sample.forward.packet records))) ∧
  sample.policy ∈ DataPlaneForwarding.lookupSpdPolicies
    (records.configuration.ip.egressPolicies sample.forward.route.egress) (sample.forward.context records).header ∧
  sample.association ∈ records.configuration.ip.egressSAs sample.forward.route.egress ∧
  DataPlaneForwarding.saMatchesPolicy sample.association sample.policy ∧
  sample.routeOuterPacket.ingress = sample.forward.route.egress ∧
  DataPlaneForwarding.SelectedFibRoute records.routes sample.routeOuterPacket sample.header ∧
  records.configuration.physicalLink sample.routeOuterPacket.egress sample.wirePort ∧
  sample.routeOuterPacket.egress ∈ records.inventory.ifaces ∧
  records.ifaceName sample.routeOuterPacket.egress = sample.forward.interface.id ∧
  records.configuration.wireAllowed sample.routeOuterPacket.egress sample.wirePort (sample.egressReady records).frame = true

set_option synthInstance.maxSize 2048 in
instance (sample : ProtectedForwardCase) (records : Records) (deployment : MscNetwork) :
    Decidable (sample.Checks records deployment) := by
  letI : DecidableRel records.configuration.physicalLink := by
    intro first second
    change Decidable ((first, second) ∈ records.links)
    infer_instance
  unfold ProtectedForwardCase.Checks MscNetwork.ContextLocation Interface.HookApplies HookDirection
    InterfacePolicy.PermitsTraffic PacketPolicy.AclAllows DataPlaneForwarding.saMatchesPolicy
  dsimp only [ForwardCase.context]
  infer_instance

lemma encrypted_header_is_visible (sample : ProtectedForwardCase) (records : Records)
    (bound : DataPlaneForwarding.saMatchesPolicy sample.association sample.policy) :
    records.configuration.visibleHeader (sample.encrypted records).frame = some sample.header := by
  simp [ProtectedForwardCase.encrypted, ProtectedForwardCase.header, Records.configuration,
    TunnelForwardingModel.visibleHeader, TunnelForwardingModel.ipsecFrame, LayeredFrame.TunnelFrame.visibleHeader,
    LayeredFrame.TunnelFrame.pushHeader, LayeredFrame.EncapStack.visibleHeader, DataPlaneForwarding.IpsecPolicy.saTuple,
    bound.2.1, bound.2.2.1]

lemma fresh_observed_packet_is_supported (deployment : MscNetwork) (packet : PacketPolicy.Packet)
    (fresh : packet.connectionState = "new") :
    deployment.Supported (deployment.Observe packet) := by
  refine ⟨rfl, ?_⟩
  intro _ established
  change packet.connectionState = "established" at established
  rw [fresh] at established
  exact False.elim ((by native_decide : ("new" : String) ≠ "established") established)

theorem checked_case_reaches_configured_wire_header (sample : ProtectedForwardCase)
    (records : Records) (deployment : MscNetwork) (present : deployment.processing = records.inventory)
    (interfaces : deployment.interfaces = records.interfaces)
    (policies : deployment.policies = records.projectedPolicies)
    (unique : InterfaceIDsUnique records.interfaces)
    (checks : sample.Checks records deployment) :
    DeviceDatapath.Step records.configuration (sample.forward.routed records)
        .forwardFilter (sample.filtered records) ∧
      DeviceDatapath.Step records.configuration (sample.filtered records)
        .encryptIPsec (sample.encrypted records) ∧
      DeviceDatapath.Step records.configuration (sample.encrypted records)
        .route (sample.egressReady records) ∧
      DeviceDatapath.Step records.configuration (sample.egressReady records)
        .linkTransmit (sample.wired records) ∧
      deployment.DeviceBoundaryAccepts sample.forward.interface.id .outbound
        (deployment.Observe (sample.packet records)) := by
  obtain ⟨member, applies, entry, selected, ttl, bounded, location, raw, nativeAllow, permits,
    policySelected, installed, bound, outerEntry, outerSelected, linked, finalIface, finalName, wireAllowed⟩ := checks
  have received : DeviceDatapath.Step records.configuration sample.forward.entry
      .receive sample.forward.entered := .receive (DeviceDatapath.mem_receive rfl rfl "new" (List.Mem.head _))
  have routed : DeviceDatapath.Step records.configuration sample.forward.entered
      .route (sample.forward.routed records) := .routing (IpRouting.mem_transit sample.forward.route rfl rfl ⟨selected, entry⟩ ttl)
  have supported : deployment.SupportedAt sample.forward.interface .outbound
      (sample.forward.context records)
      (deployment.Observe (sample.forward.packet records)) := by
    refine ⟨records.inventory, present, interfaces.symm ▸ member, applies, ?_, location, raw, rfl,
      fresh_observed_packet_is_supported deployment _ rfl⟩
    refine ⟨rfl, sample.forward.entered, sample.forward.route, Or.inl received, ?_,
      routed, rfl, rfl, ?_, entry, rfl⟩
    · intro incoming visible
      have same : incoming = sample.forward.header := Option.some.inj visible.symm
      subst incoming
      exact ttl
    · exact (selected_route_depends_on_destination records.routes sample.forward.route
        sample.forward.header (sample.forward.context records).header rfl).mp selected
  have admitted : deployment.PermitsAtHook sample.forward.interface.id .outbound .forward
      (deployment.Observe (sample.forward.packet records)) := by
    refine ⟨fresh_observed_packet_is_supported deployment _ rfl,
      eligible_routed_packet_has_hook_context _ _ _ _ _ supported, ?_⟩
    have registered := hook_context_registers_interface deployment
      (eligible_routed_packet_has_hook_context _ _ _ _ _ supported)
    rw [present] at registered
    obtain ⟨policy, policyMember, name, direction, hook, only⟩ :=
      device_policies_cover_hooks records.inventory records.interfaces records.ifaceIndex unique
        sample.forward.interface member registered .outbound .forward applies
    refine ⟨policy, policies.symm ▸ policyMember, name, direction, hook, ?_,
      permits policy policyMember name direction hook⟩
    intro other otherMember otherName otherDirection otherHook
    apply only other
    · change other ∈ records.projectedPolicies
      rw [← policies]
      exact otherMember
    · exact otherName
    · exact otherDirection
    · exact otherHook
  have filtered : DeviceDatapath.Step records.configuration (sample.forward.routed records)
      .forwardFilter (sample.filtered records) :=
    .filter (NetfilterAcl.mem_forward rfl rfl nativeAllow)
  have encrypted : DeviceDatapath.Step records.configuration (sample.filtered records)
      .encryptIPsec (sample.encrypted records) :=
    .ipsec (IpsecXfrm.mem_encrypt sample.policy sample.association rfl rfl ⟨policySelected, installed, bound⟩)
  have outerRouted : DeviceDatapath.Step records.configuration (sample.encrypted records)
      .route (sample.egressReady records) :=
    .routing (IpRouting.mem_outer sample.routeOuterPacket rfl (encrypted_header_is_visible sample records bound)
      ⟨outerSelected, outerEntry⟩)
  have wired : DeviceDatapath.Step records.configuration (sample.egressReady records)
      .linkTransmit (sample.wired records) := .link (L2Bridge.mem_transmit sample.wirePort rfl linked wireAllowed)
  refine ⟨filtered, encrypted, outerRouted, wired, records.inventory, present,
    sample.forward.interface, interfaces.symm ▸ member, sample.forward.context records, supported, admitted,
    ?_, sample.routeOuterPacket.egress, finalIface, finalName, ?_,
    ?_⟩
  · exact ⟨⟨rfl, bounded⟩, rfl⟩
  · exact .outbound (sample.filtered records) (sample.egressReady records) (sample.wired records)
      (Or.inl ⟨rfl, filtered⟩)
      (.next (by simp [ProtectedForwardCase.filtered]) encrypted
        (.next (by simp [ProtectedForwardCase.encrypted]) outerRouted (.ready rfl)))
      wired sample.header (encrypted_header_is_visible sample records bound)
  · refine ⟨rfl, ?_⟩
    intro management established
    exact False.elim (ipsec_service_is_not_management (sample.packet records) (Or.inl rfl) management)

end TDN.Deployments.Perimeter_EncapsulationTestVectors
