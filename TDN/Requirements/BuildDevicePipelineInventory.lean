import TDN.Requirements.BuildDeviceAndIfaceInventory

namespace TDN.Requirements
open Compliance

def InterfaceMtuCheck (interface : Interface) : Prop :=
  ∃ mtu, interface.mtu = some mtu ∧ 0 < mtu

instance (interface : Interface) : Decidable (InterfaceMtuCheck interface) := by
  unfold InterfaceMtuCheck
  cases value : interface.mtu with
  | none => exact isFalse (by simp)
  | some mtu => exact decidable_of_iff (0 < mtu) (by simp)

def DevicePipelineInventoryChecks (net : MscNetwork) (inventory : PacketProcessing.Inventory) : Prop :=
  (∀ endpoint ∈ inventory.mkaPeers,
    endpoint.sourceIface ∈ inventory.ifaces ∧ endpoint.destinationIface ∈ inventory.ifaces ∧
    (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.sourceIface) ∧
    (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.destinationIface) ∧
    ∃ interface ∈ net.interfaces, interface.id = inventory.ifaceName endpoint.sourceIface ∧
      interface.macAddress = some (endpoint.actorSCI / 65536)) ∧
  (∀ tunnel ∈ net.tunnels, tunnel.protocol = .macsec →
    ∃ endpoint ∈ inventory.mkaPeers, endpoint.tunnel = tunnel.id ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.sourceIface) = tunnel.sender ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.destinationIface) = tunnel.receiver) ∧
  (∀ iface ∈ inventory.ifaces, ∃ interface ∈ net.interfaces,
    interface.id = inventory.ifaceName iface ∧
    interface.device = inventory.componentName (inventory.configuration.ip.owner iface)) ∧
  (∀ interface ∈ net.interfaces, ∃ iface ∈ inventory.ifaces,
    inventory.ifaceName iface = interface.id ∧
    inventory.componentName (inventory.configuration.ip.owner iface) = interface.device) ∧
  (∀ first ∈ inventory.ifaces, ∀ second ∈ inventory.ifaces,
    inventory.ifaceName first = inventory.ifaceName second → first = second) ∧
  (∀ interface ∈ net.interfaces, InterfaceMtuCheck interface) ∧
  (∀ iface ∈ inventory.ifaces, ∀ policy ∈ inventory.configuration.ip.egressPolicies iface,
    ∃ size ∈ inventory.ipsecSizes, size.iface = iface ∧ size.policy = policy) ∧
  (∀ size ∈ inventory.ipsecSizes, size.Valid ∧ size.iface ∈ inventory.ifaces ∧
    size.policy ∈ inventory.configuration.ip.egressPolicies size.iface) ∧
  (∀ route ∈ inventory.configuration.ip.routes,
    route.ingress ∈ inventory.ifaces ∧ route.egress ∈ inventory.ifaces ∧
    inventory.configuration.ip.owner route.ingress = inventory.configuration.ip.owner route.egress) ∧
  (∀ first ∈ inventory.ifaces, ∀ second ∈ inventory.ifaces,
    inventory.configuration.ip.owner first = inventory.configuration.ip.owner second →
    inventory.configuration.ip.forwardRules first = inventory.configuration.ip.forwardRules second ∧
    inventory.configuration.ip.forwardDefaultPolicy first = inventory.configuration.ip.forwardDefaultPolicy second) ∧
  ∀ interface ∈ net.interfaces, interface.address.isSome = true →
      DeviceProgramAtoms inventory (inventory.ifaceIndex interface.id)

instance (net : MscNetwork) (inventory : PacketProcessing.Inventory) :
    Decidable (DevicePipelineInventoryChecks net inventory) := by
  unfold DevicePipelineInventoryChecks
  exact instDecidableAnd

def processingInventoryChecked (net : MscNetwork) (inventory : PacketProcessing.Inventory) : Bool :=
  decide (DevicePipelineInventoryChecks net inventory)

def nativeLocalAddress (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface address : Nat) : Prop :=
  ∃ interface ∈ net.interfaces,
    interface.device = inventory.componentName (inventory.configuration.ip.owner iface) ∧
    interface.HasLocalAddress address

theorem processing_coherence_from_record_checks (net : MscNetwork)
    (inventory : PacketProcessing.Inventory) (present : net.processing = inventory)
    (checked : processingInventoryChecked net inventory = true)
    (lengthDefinition : (fun packet payload =>
      inventory.configuration.l3PacketBytes (.datagram packet) payload) =
        (fun packet _ => packet.l3PacketBytes))
    (localAddressDefinition : inventory.configuration.ip.localAddress = nativeLocalAddress net inventory) :
    net.ProcessingWellFormed := by
  subst inventory
  obtain ⟨mkaPeers, macsecTunnels, ifaceBindings, interfaceBindings, names,
    mtus, sizeCoverage, sizes, routes, forwardRules, policies⟩ :
      DevicePipelineInventoryChecks net net.processing := of_decide_eq_true checked
  refine ⟨?_, macsecTunnels⟩
  refine { mkaPeers := ?_, ifaceRecords := ?_, ifaceIndices := ?_, uniqueIfaceNames := names,
           datagramLength := ?_, interfaceMtus := ?_, egressSizeCoverage := sizeCoverage,
           ipsecSizeRecords := sizes, routeOwners := routes, localAddresses := ?_,
           forwardChains := forwardRules, hookAtoms := ?_ }
  · simpa only [net.exists_snapshot_interface_iff, Interface.inventory, MscNetwork.processing] using mkaPeers
  · simpa only [net.exists_snapshot_interface_iff, Interface.inventory, MscNetwork.processing] using ifaceBindings
  · intro raw member
    obtain ⟨iface, present, rfl⟩ := net.interface_from_snapshot member
    exact interfaceBindings iface present
  · intro packet payload
    exact congrFun (congrFun lengthDefinition packet) payload
  · intro raw member
    obtain ⟨iface, present, rfl⟩ := net.interface_from_snapshot member
    exact mtus iface present
  · intro iface _ address
    rw [localAddressDefinition, net.exists_snapshot_interface_iff]
    rfl
  · intro raw member
    obtain ⟨iface, present, rfl⟩ := net.interface_from_snapshot member
    exact policies iface present

def udpBindingsChecked (net : MscNetwork) : Bool := decide net.UDPBindingsWellFormed

lemma udp_bindings_coherent_from_check (net : MscNetwork)
    (checked : udpBindingsChecked net = true) : net.UDPBindingsWellFormed :=
  of_decide_eq_true checked

end TDN.Requirements
