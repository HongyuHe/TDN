import TDN.Requirements.PerimeterDeviceAclChecks
import TDN.Requirements.AllZoneCrossingLinksCovered

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding

lemma routed_boundary_admission_is_native (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (device : Device) (interface : Interface) (crypto : CryptographicBoundary device interface)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (direction : Direction) (traffic : Traffic)
    (admitted : net.BoundaryAdmission device interface direction traffic) :
    net.DeviceBoundaryAccepts interface.id direction traffic := by
  simp only [MscNetwork.BoundaryAdmission, crypto, ↓reduceIte] at admitted
  rcases admitted with native | link | physical
  · exact native
  · exact False.elim (DeriveDataPlaneFromDeviceRecords.routed_iface_has_no_link_operation net inventory present
      interface.id routed direction traffic link.2.2)
  · exact False.elim (routed_iface_has_no_physical_boundary_admission net inventory present
      interface.id routed direction traffic physical)

theorem device_boundary_interface_filtering_from_checks (net : MscNetwork) (wellFormed : net.WellFormed)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (processing : HeaderProcessing) (mode : inventory.configuration.headerProcessing = some processing)
    (bounds : HeaderBounds processing) (required : Bool)
    (internal : String → Bool) (localOuter : String → String)
    (endpoints : List RedServiceEndpoint) (peers : List BoundaryPeer)
    (controls : List BoundaryControlFlow)
    (approval : net.policyApproved = BoundaryControlApproval controls)
    (observations : BoundaryControlObservationChecks net controls)
    (address : net.AddressInventoryWellFormed) (coherent : net.ProcessingWellFormed)
    (udp : net.UDPBindingsWellFormed) (indices : policyIndicesChecked net = true)
    (endpointBound : ∀ endpoint ∈ endpoints, endpoint.Bound net)
    (peerBound : ∀ record ∈ peers, record.Bound net)
    (peerPolicies : ∀ iface ∈ inventory.ifaces, ∀ policy ∈ inventory.configuration.ip.egressPolicies iface,
      ∃ record ∈ peers, record.source = inventory.componentName (inventory.configuration.ip.owner iface) ∧
        policy.receiver = record.destinationAddress)
    (roles : ∀ device ∈ net.devices,
      (device.layer = some .outer → device.kind = .vpn) ∧
      (device.kind = .outerFirewall → device.layer = none))
    (routed : ∀ interface ∈ net.interfaces, ∀ device ∈ net.devices, interface.device = device.id →
      ((device.layer = some .outer ∧ interface.zone = .black) ∨
        (device.layer = some .inner ∧ interface.zone = .gray) ∨
        (device.layer = some .inner ∧ interface.zone = .red) ∨
        (device.kind = .outerFirewall ∧ required = true)) →
      ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
        DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ interface ∈ net.interfaces, ∀ device ∈ net.devices, interface.device = device.id →
      BoundaryInterfaceChecks net inventory required internal localOuter endpoints peers controls interface device) :
    boundary_interface_filtering net.architecture required internal localOuter := by
  unfold boundary_interface_filtering
  refine ⟨wellFormed, address, coherent, udp, ?_⟩
  intro interface member _ device deviceMember _ owner assessed
  obtain ⟨protocolChecks, peerChecks, redChecks, firewallChecks⟩ :=
    checks interface member device deviceMember owner
  have ifaceRouted : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface :=
    routed interface member device deviceMember owner assessed
  refine ⟨routed_interface_has_boundary_policy_coverage net inventory present interface
    (policy_coverage_from_checked_indices net indices interface member) ifaceRouted, ?_⟩
  intro direction traffic admitted
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro outer black
    have crypto : CryptographicBoundary device interface := Or.inl ⟨outer, black⟩
    have native := routed_boundary_admission_is_native net inventory present device interface crypto
      ifaceRouted direction traffic admitted
    have protocol := admitted_native_boundary_has_ipsec_protocol net inventory present processing mode bounds
      interface.id ifaceRouted (protocolChecks crypto) direction traffic native
    have vpn := (roles device deviceMember).1 outer
    refine ⟨fun _ => Or.inl (Or.inl protocol), ?_, ?_⟩
    · intro macsec
      rw [vpn] at macsec
      cases macsec
    · intro outbound
      subst direction
      have peer := admitted_native_boundary_has_intended_peer net inventory present processing mode
        coherent address interface member peers peerBound peerPolicies ifaceRouted (peerChecks ⟨outer, black⟩)
        traffic native
      exact Or.inl (owner ▸ peer)
  · intro inner gray
    have crypto : CryptographicBoundary device interface := Or.inr ⟨inner, gray⟩
    have native := routed_boundary_admission_is_native net inventory present device interface crypto
      ifaceRouted direction traffic admitted
    have protocol := admitted_native_boundary_has_ipsec_protocol net inventory present processing mode bounds
      interface.id ifaceRouted (protocolChecks crypto) direction traffic native
    exact Or.inl (Or.inl (Or.inl (Or.inl protocol)))
  · intro inner red
    have nonCrypto : ¬ CryptographicBoundary device interface := by
      simp [CryptographicBoundary, inner, red]
    have raw : net.PermitsOnInterface interface.id direction traffic := by
      simpa only [MscNetwork.BoundaryAdmission, nonCrypto, ↓reduceIte] using admitted
    have service := red_admission_from_local_rule_checks net inventory present interface endpoints
      endpointBound ifaceRouted (redChecks ⟨inner, red⟩) direction traffic raw
    simpa only [owner] using service
  · intro firewall requiredTrue
    have noLayer := (roles device deviceMember).2 firewall
    have nonCrypto : ¬ CryptographicBoundary device interface := by
      simp [CryptographicBoundary, noLayer]
    have raw : net.PermitsOnInterface interface.id direction traffic := by
      simpa only [MscNetwork.BoundaryAdmission, nonCrypto, ↓reduceIte] using admitted
    obtain ⟨outerRole, checked⟩ := firewallChecks ⟨firewall, requiredTrue⟩
    have firewallRole : net.IsDevice interface.device .outerFirewall :=
      ⟨device, deviceMember, owner.symm, firewall⟩
    have result := firewall_control_admission_from_local_rule_checks net inventory present controls approval observations interface
      (localOuter device.id) (internal interface.id) firewallRole outerRole ifaceRouted checked direction traffic raw
    rcases result with tunnel | control
    · refine ⟨Or.inl (Or.inl (Or.inl (Or.inl tunnel.1))), ?_⟩
      intro inbound _
      simpa only [owner] using tunnel.2 inbound
    · refine ⟨Or.inr (owner ▸ control), ?_⟩
      intro inbound unapproved
      exact False.elim (unapproved (owner ▸ control))

end TDN.Requirements.Msc
