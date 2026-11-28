import TDN.Requirements.PerimeterInterfaceSlice
import TDN.Requirements.DeriveDataPlaneFromDeviceRecords

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding

lemma recorded_link_path_is_native (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface : Nat) (path : net.LinkPath inventory iface) : inventory.configuration.LinkPath iface := by
  rcases path with mac | bridge | l2Tunnel
  · exact Or.inl mac
  · obtain ⟨next, _, connected⟩ := bridge
    exact Or.inr (Or.inl ⟨next, connected⟩)
  · exact Or.inr (Or.inr l2Tunnel)

lemma physical_boundary_packet_has_actual_hook (configuration : TunnelForwardingModel) (iface : Nat)
    (direction : Direction) (encoded : LinkAdmission.EthernetFrame) :
    PacketAtHook (configuration.ip.interfaceName iface) direction .link
      (PhysicalBoundaryPacket configuration iface direction encoded) := by
  cases direction <;> simp [PacketAtHook, HookDirection, PhysicalBoundaryPacket,
    LinkAdmission.EthernetFrame.Packet]

lemma admitted_native_wire_has_outbound_physical_observation (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (before after : MultiProtocolForwarding.TunnelForwardingState)
    (ifaceMember : before.iface ∈ inventory.ifaces)
    (path : net.LinkPath inventory before.iface)
    (name : inventory.ifaceName before.iface = interface.id)
    (nativeName : inventory.configuration.ip.interfaceName before.iface = interface.id)
    (owner : interface.device = inventory.componentName
      (inventory.configuration.ip.owner before.iface))
    (wire : DeviceDatapath.Step inventory.configuration before .linkTransmit after)
    (supported : ∀ encoded,
      inventory.configuration.linkEncoding before.iface before.frame = some encoded →
      encoded.Describes before.frame →
      net.Supported (net.Observe (PhysicalBoundaryPacket inventory.configuration before.iface .outbound encoded))) :
    ∃ encoded,
      inventory.configuration.linkEncoding before.iface before.frame = some encoded ∧
      encoded.Describes before.frame ∧
      net.PhysicalBoundaryAccepts interface.id .outbound
        (net.Observe (PhysicalBoundaryPacket inventory.configuration before.iface .outbound encoded)) := by
  have admission := of_decide_eq_true wire.wire_allowed
  obtain ⟨encoded, encoding, describes, allowed⟩ :=
    admission.1 (recorded_link_path_is_native net inventory before.iface path)
  refine ⟨encoded, encoding, describes, inventory, present, before.iface, ifaceMember,
    path, name, nativeName, interface, member, rfl, owner, encoded,
    .outbound before after encoded wire describes, rfl, supported encoded encoding describes, ?_⟩
  simpa [PhysicalBoundaryPacket, MscNetwork.Observe] using allowed

lemma admitted_native_wire_has_inbound_physical_observation (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (before after : MultiProtocolForwarding.TunnelForwardingState)
    (ifaceMember : after.iface ∈ inventory.ifaces)
    (path : net.LinkPath inventory after.iface)
    (name : inventory.ifaceName after.iface = interface.id)
    (nativeName : inventory.configuration.ip.interfaceName after.iface = interface.id)
    (owner : interface.device = inventory.componentName
      (inventory.configuration.ip.owner after.iface))
    (wire : DeviceDatapath.Step inventory.configuration before .linkTransmit after)
    (supported : ∀ encoded,
      inventory.configuration.linkEncoding after.iface after.frame = some encoded →
      encoded.Describes after.frame →
      net.Supported (net.Observe (PhysicalBoundaryPacket inventory.configuration after.iface .inbound encoded))) :
    ∃ encoded,
      inventory.configuration.linkEncoding after.iface after.frame = some encoded ∧
      encoded.Describes after.frame ∧
      net.PhysicalBoundaryAccepts interface.id .inbound
        (net.Observe (PhysicalBoundaryPacket inventory.configuration after.iface .inbound encoded)) := by
  have admission := of_decide_eq_true wire.wire_allowed
  have sameFrame : after.frame = before.frame := by cases_datapath wire; rfl
  obtain ⟨encoded, encoding, describes, allowed⟩ :=
    admission.2.1 (recorded_link_path_is_native net inventory after.iface path)
  rw [← sameFrame] at encoding describes
  refine ⟨encoded, encoding, describes, inventory, present, after.iface, ifaceMember,
    path, name, nativeName, interface, member, rfl, owner, encoded,
    .inbound before after encoded wire describes, rfl, supported encoded encoding describes, ?_⟩
  simpa [PhysicalBoundaryPacket, MscNetwork.Observe] using allowed

lemma routed_iface_has_no_physical_boundary_admission (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : String)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (direction : Direction) (traffic : Traffic) :
    ¬ net.PhysicalBoundaryAccepts interface direction traffic := by
  rintro ⟨actual, same, iface, member, path, name, _⟩
  have identity : actual = inventory := same.symm.trans present
  clear same
  subst actual
  obtain ⟨macs, bridges, l2Tunnels, _⟩ := routed iface member name
  rcases path with ⟨mac, configured, physical⟩ | ⟨next, nextMember, connected⟩ |
      ⟨l2Tunnel, configured, virtual⟩
  · exact macs mac configured physical
  · rcases connected with incoming | outgoing
    · exact (bridges next nextMember).1 incoming
    · exact (bridges next nextMember).2 outgoing
  · exact l2Tunnels l2Tunnel configured virtual

lemma admitted_physical_boundary_has_actual_directional_program (net : MscNetwork)
    (interface : String) (direction : Direction) (traffic : Traffic)
    (admitted : net.PhysicalBoundaryAccepts interface direction traffic) :
    ∃ inventory, net.processing = inventory ∧
      ∃ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface ∧
        ∃ record ∈ net.interfaces, record.id = interface ∧
          record.device = inventory.componentName (inventory.configuration.ip.owner iface) ∧
          ∃ encoded, PhysicalBoundaryView inventory.configuration direction iface encoded ∧
            traffic.packet = PhysicalBoundaryPacket inventory.configuration iface direction encoded ∧
            LinkAdmission.Admitted inventory.configuration.linkPolicies iface
              (direction = .outbound) traffic.packet := by
  obtain ⟨inventory, present, iface, member, _, name, _, record, recordMember,
    recordName, owner, encoded, view, packet, _, allowed⟩ := admitted
  exact ⟨inventory, present, iface, member, name, record, recordMember, recordName,
    owner, encoded, view, packet, allowed⟩

end TDN.Requirements.Msc

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding

lemma physical_view_records_actual_native_wire (configuration : TunnelForwardingModel)
    (direction : Direction) (iface : Nat) (encoded : LinkAdmission.EthernetFrame)
    (view : PhysicalBoundaryView configuration direction iface encoded) :
    ∃ before after, DeviceDatapath.Step configuration before .linkTransmit after ∧
      if direction = .outbound then iface = before.iface ∧ encoded.Describes before.frame
      else iface = after.iface ∧ encoded.Describes after.frame := by
  cases view with
  | outbound before after encoded wire describes => exact ⟨before, after, wire, rfl, describes⟩
  | inbound before after encoded wire describes => exact ⟨before, after, wire, rfl, describes⟩

lemma protection_disabled_native_transmit_has_physical_view (configuration : TunnelForwardingModel)
    (iface : MacsecSecY) (configured : iface ∈ configuration.macsecPorts)
    (before : MultiProtocolForwarding.TunnelForwardingState) (ready : before.datapathStage = .egressReady)
    (logical : before.iface = iface.controlledPort)
    (enabled : iface.settings.controlledPortEnabled = true)
    (disabled : iface.settings.protectFrames = false)
    (peer : Nat) (linked : configuration.physicalLink iface.commonPort peer)
    (encoded : LinkAdmission.EthernetFrame) (describes : encoded.Describes before.frame)
    (admitted : configuration.wireAllowed iface.commonPort peer before.frame = true) :
    ∃ physical received,
      DeviceDatapath.Step configuration before .forwardWithoutEncap physical ∧
      DeviceDatapath.Step configuration physical .linkTransmit received ∧
      physical.iface = iface.commonPort ∧ physical.frame = before.frame ∧
      PhysicalBoundaryView configuration .outbound iface.commonPort encoded := by
  let physical : MultiProtocolForwarding.TunnelForwardingState :=
    { before with isInitialEntry := false, iface := iface.commonPort }
  let received : MultiProtocolForwarding.TunnelForwardingState :=
    { physical with isInitialEntry := false, iface := peer, datapathStage := .received, authenticatedInboundPolicies := [] }
  have transform : DeviceDatapath.Step configuration before .forwardWithoutEncap physical :=
    .macsec (MacsecSecY.mem_unprotected iface configured ready logical enabled disabled)
  have wire : DeviceDatapath.Step configuration physical .linkTransmit received :=
    .link (L2Bridge.mem_transmit peer ready linked admitted)
  exact ⟨physical, received, transform, wire, rfl, rfl,
    .outbound physical received encoded wire describes⟩

lemma protected_native_transmit_has_physical_view (configuration : TunnelForwardingModel)
    (iface : MacsecSecY) (association : LayeredFrame.MacsecAssociation)
    (configured : iface ∈ configuration.macsecPorts)
    (before : MultiProtocolForwarding.TunnelForwardingState) (ready : before.datapathStage = .egressReady)
    (logical : before.iface = iface.controlledPort)
    (emits : fullMACsecTransmit iface association before.frame.body)
    (peer : Nat) (linked : configuration.physicalLink iface.commonPort peer)
    (encoded : LinkAdmission.EthernetFrame)
    (describes : encoded.Describes (configuration.encryptedMacsecFrame before.frame association))
    (admitted : configuration.wireAllowed iface.commonPort peer (configuration.encryptedMacsecFrame before.frame association) = true) :
    ∃ physical received,
      DeviceDatapath.Step configuration before .encryptMACsec physical ∧
      DeviceDatapath.Step configuration physical .linkTransmit received ∧
      physical.iface = iface.commonPort ∧
      physical.frame.body = .macsecEncrypted association before.frame.body ∧
      PhysicalBoundaryView configuration .outbound iface.commonPort encoded := by
  let physical : MultiProtocolForwarding.TunnelForwardingState :=
    { before with
      isInitialEntry := false
      iface := iface.commonPort
      frame := configuration.encryptedMacsecFrame before.frame association }
  let received : MultiProtocolForwarding.TunnelForwardingState :=
    { physical with isInitialEntry := false, iface := peer, datapathStage := .received, authenticatedInboundPolicies := [] }
  have transform : DeviceDatapath.Step configuration before .encryptMACsec physical :=
    .macsec (MacsecSecY.mem_encrypt iface association configured ready logical emits)
  have wire : DeviceDatapath.Step configuration physical .linkTransmit received :=
    .link (L2Bridge.mem_transmit peer ready linked admitted)
  exact ⟨physical, received, transform, wire, rfl,
    TunnelForwardingModel.macsec_frame_body configuration before.frame association,
    .outbound physical received encoded wire describes⟩

end TDN.Requirements.Msc

namespace TDN.Requirements.Msc
open Compliance

lemma routed_iface_has_no_recorded_link_path (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (iface : Nat)
    (routed : DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface) : ¬ net.LinkPath inventory iface := by
  intro path
  rcases path with ⟨mac, member, physical⟩ | ⟨next, member, connected⟩ |
      ⟨l2Tunnel, member, virtual⟩
  · exact routed.1 mac member physical
  · rcases connected with incoming | outgoing
    · exact (routed.2.1 next member).1 incoming
    · exact (routed.2.1 next member).2 outgoing
  · exact routed.2.2.1 l2Tunnel member virtual

lemma routed_interface_has_boundary_policy_coverage (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (coverage : net.PolicyCoverage interface)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface) : net.BoundaryPolicyCoverage interface := by
  refine ⟨coverage, ?_⟩
  intro actual same iface member name path
  have identity : actual = inventory := same.symm.trans present
  clear same
  subst actual
  exact False.elim (routed_iface_has_no_recorded_link_path net inventory iface
    (routed iface member name) path)

lemma previous_boundary_acceptance_is_retained (net : MscNetwork) (interface : String)
    (direction : Direction) (traffic : Traffic)
    (previous : net.DeviceBoundaryAccepts interface direction traffic ∨
      net.PermitsAtHook interface direction .link traffic) : net.BoundaryAccepts interface direction traffic := by
  rcases previous with native | link
  · exact Or.inl native
  · exact Or.inr (Or.inl link)

lemma boundary_acceptance_without_physical_observation_is_unchanged (net : MscNetwork)
    (interface : String) (direction : Direction) (traffic : Traffic)
    (absent : ¬ net.PhysicalBoundaryAccepts interface direction traffic) :
    net.BoundaryAccepts interface direction traffic ↔
      net.DeviceBoundaryAccepts interface direction traffic ∨ net.PermitsAtHook interface direction .link traffic := by
  constructor
  · rintro (native | link | physical)
    · exact Or.inl native
    · exact Or.inr link
    · exact False.elim (absent physical)
  · exact previous_boundary_acceptance_is_retained net interface direction traffic

end TDN.Requirements.Msc

namespace TDN.Requirements.Msc
open Compliance

lemma physical_macsec_boundary_admission_is_link_admission (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : String)
    (parents : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface →
      ∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = iface)
    (direction : Direction) (traffic : Traffic)
    (admitted : net.PhysicalBoundaryAccepts interface direction traffic) :
    net.PermitsAtHook interface direction .link traffic := by
  obtain ⟨actual, same, iface, member, path, name, nativeName, record, recordMember,
    recordName, owner, encoded, view, packet, supported, allowed⟩ := admitted
  have identity : actual = inventory := same.symm.trans present
  clear same
  subst actual
  obtain ⟨mac, macMember, physical⟩ := parents iface member name
  have ethernet : PacketIsEthernet traffic.packet := by
    rw [packet]
    exact ⟨rfl, rfl⟩
  refine ⟨supported, ?_, ?_⟩
  · refine ⟨inventory, present, iface, member, name, record, recordMember, recordName, owner, ?_⟩
    rw [packet]
    exact physical_boundary_packet_has_actual_hook inventory.configuration iface direction encoded
  · refine ⟨⟨inventory, present, iface, member, name, Or.inl ⟨ethernet, ?_⟩⟩,
      inventory, present, iface, member, name, allowed⟩
    exact Or.inr (Or.inr ⟨mac, macMember, physical⟩)

lemma rejected_physical_program_excludes_boundary_admission (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : String) (direction : Direction) (traffic : Traffic)
    (rejects : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface →
      ¬ LinkAdmission.Admitted inventory.configuration.linkPolicies iface
        (direction = .outbound) traffic.packet) :
    ¬ net.PhysicalBoundaryAccepts interface direction traffic := by
  rintro ⟨actual, same, iface, member, _, name, _, _, _, _, _, _, _, _, _, allowed⟩
  have identity : actual = inventory := same.symm.trans present
  clear same
  subst actual
  exact rejects iface member name allowed

end TDN.Requirements.Msc
