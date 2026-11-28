import TDN.Requirements.PerimeterTunnelPeerAllowlist

namespace TDN.Requirements.Msc
open Compliance MultiProtocolForwarding

lemma processing_named_iface_has_interface_owner (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (coherent : net.snapshot.ProcessingWellFormed) (interface : Interface) (member : interface ∈ net.interfaces)
    (iface : Nat) (ifaceMember : iface ∈ inventory.ifaces) (name : inventory.ifaceName iface = interface.id) :
    inventory.componentName (inventory.configuration.ip.owner iface) = interface.device := by
  subst inventory
  obtain ⟨other, otherMember, otherName, owner⟩ :=
    coherent.ifaceIndices interface.inventory (net.interface_mem_snapshot member)
  have same := coherent.uniqueIfaceNames iface ifaceMember other otherMember (name.trans otherName.symm)
  exact same.symm ▸ owner

lemma processing_routes_preserve_owners {inventory : PacketProcessing.Inventory} {interfaces : List InterfaceInventory}
    (coherent : inventory.WellFormed interfaces) : RouteOwnersWellFormed inventory.configuration :=
  fun route member => (coherent.routeOwners route member).2.2

theorem admitted_native_boundary_has_intended_peer (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (processing : HeaderProcessing) (mode : inventory.configuration.headerProcessing = some processing)
    (coherent : net.ProcessingWellFormed) (addressCoherent : net.AddressInventoryWellFormed)
    (interface : Interface) (member : interface ∈ net.interfaces)
    (peers : List BoundaryPeer) (bound : ∀ record ∈ peers, record.Bound net)
    (policies : ∀ iface ∈ inventory.ifaces, ∀ policy ∈ inventory.configuration.ip.egressPolicies iface,
      ∃ record ∈ peers, record.source = inventory.componentName (inventory.configuration.ip.owner iface) ∧
        policy.receiver = record.destinationAddress)
    (routed : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      DeriveDataPlaneFromDeviceRecords.RoutedIface inventory iface)
    (checks : ∀ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface.id →
      ∀ policy ∈ net.policies, policy.interface = interface.id →
        policy.defaultVerdict = .deny ∧ (policy.direction = .outbound →
          ∀ rule ∈ policy.rules, rule.verdict = .allow →
            OutboundPeerRule interface.device (inventory.configuration.ip.interfaceName iface) peers rule))
    (traffic : Traffic) (accepted : net.DeviceBoundaryAccepts interface.id .outbound traffic) :
    net.IntendedPacketPeer interface.device traffic := by
  obtain ⟨actual, same, filtering, filteringMember, context, supported, admitted,
    coherentFrame, iface, ifaceMember, ifaceName, view, trafficSupported⟩ := accepted
  have identity : actual = inventory := same.symm.trans present
  clear same
  subst actual
  obtain ⟨atHook, location, hookDirection⟩ :=
    supported_native_context_has_packet_hook net inventory present filtering .outbound context supported
  have preserved := boundary_view_preserves_owner inventory.configuration
    (present ▸ processing_routes_preserve_owners coherent.1) context atHook .outbound
    iface traffic.packet view
  have owner : inventory.componentName (inventory.configuration.ip.owner context.state.iface) =
      interface.device :=
    (congrArg inventory.componentName preserved.symm).trans
      (processing_named_iface_has_interface_owner net inventory present coherent.1 interface member
        iface ifaceMember ifaceName)
  have selected : ∀ policy ∈ inventory.configuration.ip.egressPolicies context.state.iface,
      ∃ record ∈ peers, record.source = interface.device ∧ policy.receiver = record.destinationAddress := by
    intro policy policyMember
    obtain ⟨record, recordMember, source, destination⟩ :=
      policies context.state.iface location.2.1 policy policyMember
    exact ⟨record, recordMember, source.trans owner, destination⟩
  have visible : inventory.configuration.visibleHeader context.state.frame = some context.header := by
    simpa [TunnelForwardingModel.visibleHeader, mode] using atHook.1
  apply outbound_boundary_peer_from_raw_destination_or_required_transform net addressCoherent
    inventory.configuration context interface.device peers bound selected iface traffic.packet traffic
    trafficSupported rfl visible view
  intro sameIface
  have localName := device_outbound_context_has_interface_name net inventory filtering context location
  have name : filtering.id = interface.id :=
    localName.symm.trans ((congrArg inventory.ifaceName sameIface.symm).trans ifaceName)
  have raw := admitted_native_packet_has_peer_or_outbound_annotation net inventory present interface peers
    routed checks (net.Observe (context.Packet inventory.configuration))
      ⟨context.hook, name ▸ admitted⟩
  rcases raw with ⟨record, recordMember, source, destination, protocol⟩ | required
  · refine Or.inl ⟨record, recordMember, source, ?_, ?_⟩
    · cases hook : context.hook <;>
        simpa [MscNetwork.Observe, PacketProcessing.Context.Packet, hook, policyHeader] using destination
    · cases hook : context.hook <;>
        simpa [MscNetwork.Observe, PacketProcessing.Context.Packet, hook, policyHeader] using protocol
  · exact Or.inr required

end TDN.Requirements.Msc
