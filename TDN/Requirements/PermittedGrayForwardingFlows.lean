import TDN.Requirements.MscComplianceSchema

namespace TDN.Compliance

def MscNetwork.ForwardIngressSourceAllowed (net : MscNetwork) (device : String)
    (packet : PacketPolicy.Packet) : Prop :=
  let inventory := net.processing
    ∃ iface ∈ inventory.ifaces,
      ∃ interface ∈ net.interfaces,
        inventory.ifaceName iface = interface.id ∧ interface.device = device ∧
        inventory.componentName (inventory.configuration.ip.owner iface) = device ∧
        inventory.configuration.ip.interfaceName iface = packet.ingress ∧
        net.reachableSource interface.id packet.source

instance instDecidableForwardIngressSourceAllowed (net : MscNetwork) (device : String)
    (packet : PacketPolicy.Packet) [∀ interface, DecidablePred (net.reachableSource interface)] :
    Decidable (net.ForwardIngressSourceAllowed device packet) := by
  unfold MscNetwork.ForwardIngressSourceAllowed
  infer_instance

def MscNetwork.GrayForwardPermission (net : MscNetwork) (interface : Interface)
    (hook : PacketProcessing.Hook) (traffic : Traffic) : Prop :=
  hook = .forward → net.ForwardIngressSourceAllowed interface.device traffic.packet

lemma forward_ingress_source_allowed_from_recorded_interface (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (iface : Nat) (member : iface ∈ inventory.ifaces)
    (interface : Interface) (interfaceMember : interface ∈ net.interfaces)
    (device : String) (name : inventory.ifaceName iface = interface.id)
    (owner : interface.device = device)
    (nativeOwner : inventory.componentName (inventory.configuration.ip.owner iface) = device)
    (packet : PacketPolicy.Packet)
    (ingress : inventory.configuration.ip.interfaceName iface = packet.ingress)
    (source : net.reachableSource interface.id packet.source) :
    net.ForwardIngressSourceAllowed device packet := by
  rw [MscNetwork.ForwardIngressSourceAllowed, present]
  exact ⟨iface, member, interface, interfaceMember, name, owner, nativeOwner, ingress, source⟩

lemma forward_permission_preserves_nonforward_cases (net : MscNetwork) (interface : Interface)
    (hook : PacketProcessing.Hook) (notForward : hook ≠ .forward) (traffic : Traffic) :
    net.GrayForwardPermission interface hook traffic := by
  intro forward
  exact False.elim (notForward forward)

lemma forward_permission_records_the_actual_incoming_source_check (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (interface : Interface) (traffic : Traffic)
    (permission : net.GrayForwardPermission interface .forward traffic) :
    ∃ iface ∈ inventory.ifaces, ∃ incoming ∈ net.interfaces,
      inventory.ifaceName iface = incoming.id ∧ incoming.device = interface.device ∧
      inventory.componentName (inventory.configuration.ip.owner iface) = interface.device ∧
      inventory.configuration.ip.interfaceName iface = traffic.packet.ingress ∧
      net.reachableSource incoming.id traffic.packet.source := by
  have source := permission rfl
  simpa only [MscNetwork.ForwardIngressSourceAllowed, present] using source


lemma forward_context_records_incoming_iface_and_filter_header
    (configuration : MultiProtocolForwarding.TunnelForwardingModel) (context : PacketProcessing.Context)
    (hook : context.hook = .forward) :
    (context.Packet configuration).ingress =
        configuration.ip.interfaceName context.state.ingressIface ∧
      (context.Packet configuration).source = context.header.source := by
  simp [PacketProcessing.Context.Packet, hook, MultiProtocolForwarding.policyHeader]

lemma forward_source_check_uses_visible_filter_header (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (context : PacketProcessing.Context) (hook : context.hook = .forward)
    (member : context.state.ingressIface ∈ inventory.ifaces)
    (interface : Interface) (interfaceMember : interface ∈ net.interfaces)
    (device : String) (name : inventory.ifaceName context.state.ingressIface = interface.id)
    (owner : interface.device = device)
    (nativeOwner : inventory.componentName
      (inventory.configuration.ip.owner context.state.ingressIface) = device)
    (source : net.reachableSource interface.id context.header.source) :
    net.ForwardIngressSourceAllowed device (context.Packet inventory.configuration) := by
  apply forward_ingress_source_allowed_from_recorded_interface net inventory present
    context.state.ingressIface member interface interfaceMember device name owner nativeOwner
  · exact (forward_context_records_incoming_iface_and_filter_header inventory.configuration context hook).1.symm
  · simpa only [(forward_context_records_incoming_iface_and_filter_header inventory.configuration context hook).2] using source

end TDN.Compliance
