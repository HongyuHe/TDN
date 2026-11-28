import TDN.Models.RawPacketDecodeAndHooks

namespace TDN.Compliance

structure DeviceInventory where
  id : String
  site : String
  kind : String
  deriving DecidableEq

structure InterfaceInventory where
  id : String
  device : String
  address : Option Nat
  namespaceAddresses : List Nat := []
  macAddress : Option Nat := none
  isPhysical : Bool
  isCipherSideData : Bool := false
  mtu : Option Nat := none
  deriving DecidableEq

def InterfaceInventory.HasLocalAddress (iface : InterfaceInventory) (address : Nat) : Prop :=
  iface.address = some address ∨ address ∈ iface.namespaceAddresses

instance (iface : InterfaceInventory) (address : Nat) : Decidable (iface.HasLocalAddress address) := by
  unfold InterfaceInventory.HasLocalAddress
  infer_instance

inductive ServiceKind where
  | logging | authentication | administration | time | control | application
  deriving DecidableEq

structure ServiceRegistration where
  device : String
  protocol : String
  port : Nat
  kind : ServiceKind
  deriving DecidableEq

def ServiceKind.name : ServiceKind → String
  | .logging => "logging"
  | .authentication => "authentication"
  | .administration => "administration"
  | .time => "time"
  | .control => "control"
  | .application => "application"

structure ManagementPacketObservation where
  observer : String
  order : Nat
  sourceComponent : String
  sourceInterface : String
  packet : PacketPolicy.Packet
  rawReference : String
  deriving DecidableEq

structure ManagementExchange where
  id : String
  responder : String
  request : ManagementPacketObservation
  established : ManagementPacketObservation
  deriving DecidableEq

inductive ManagementServiceFunction where
  | administration | certification | revocation | authentication | keyGeneration | monitoring
  | timeSynchronization | nameResolution | other (service : String)
  deriving DecidableEq

structure ManagementServiceInstance where
  id : String
  device : String
  function : ManagementServiceFunction
  network : String
  interface : String
  process : String
  deriving DecidableEq

structure SnapshotObservations where
  processing : PacketProcessing.Inventory
  udpBindings : List PacketProcessing.UDPBinding := []
  l2TunnelBindings : List PacketProcessing.L2TunnelBinding := []
  dropIPv4Options : String → Bool := fun _ => false
  services : List ServiceRegistration := []
  managementServices : List ManagementServiceInstance := []
  managementHistory : List ManagementPacketObservation := []
  managementExchanges : List ManagementExchange := []
  storedVPNKey : String → String → Prop
  isCertificateAuthenticated : String → Bool
  isPreSharedCAKAuthenticated : String → Bool

structure NetworkSnapshot extends SnapshotObservations where
  devices : List DeviceInventory
  interfaces : List InterfaceInventory

def NetworkSnapshot.physicalLink (snap : NetworkSnapshot) (first second : String) : Prop :=
  ∃ edge : Nat × Nat, snap.processing.configuration.physicalLink edge.1 edge.2 ∧
    snap.processing.ifaceName edge.1 = first ∧ snap.processing.ifaceName edge.2 = second

end TDN.Compliance

namespace TDN.PacketProcessing

def Inventory.LinkPath (inventory : PacketProcessing.Inventory)
    (iface : Nat) : Prop :=
  (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = iface) ∨
  (∃ next ∈ inventory.ifaces,
    inventory.configuration.bridge iface next ∨ inventory.configuration.bridge next iface) ∨
  (∃ l2Tunnel ∈ inventory.configuration.l2Tunnels, l2Tunnel.virtualIface = iface)

def Inventory.ifaceIndex (inventory : PacketProcessing.Inventory) (id : String) : Nat :=
  (inventory.ifaces.find? fun i => inventory.ifaceName i == id).getD inventory.ifaces.length

lemma Inventory.ifaceIndex_valid (inventory : Inventory) (id : String)
    (registered : ∃ i ∈ inventory.ifaces, inventory.ifaceName i = id) :
    inventory.ifaceIndex id ∈ inventory.ifaces ∧ inventory.ifaceName (inventory.ifaceIndex id) = id := by
  unfold Inventory.ifaceIndex
  cases found : inventory.ifaces.find? (fun i => inventory.ifaceName i == id) with
  | some i =>
    have matched := List.find?_some (p := fun i => inventory.ifaceName i == id) found
    exact ⟨List.mem_of_find?_eq_some found, beq_iff_eq.mp matched⟩
  | none =>
    obtain ⟨i, present, name⟩ := registered
    exact False.elim (List.find?_eq_none.mp found i present (by simp [name]))

end TDN.PacketProcessing

namespace TDN.Compliance

def AtomAtHook (hook : PacketProcessing.Hook) : PacketPolicy.MatchCondition → Prop
  | .egress _ | .outboundPolicy _ => hook ≠ .input
  | .ingress _ | .inboundPolicy _ => hook ≠ .output
  | _ => True

instance (hook : PacketProcessing.Hook) (atom : PacketPolicy.MatchCondition) :
    Decidable (AtomAtHook hook atom) := by
  cases atom <;> unfold AtomAtHook <;> infer_instance

def DeviceProgramAtoms (inventory : PacketProcessing.Inventory) (iface : Nat) : Prop :=
  (∀ rule ∈ inventory.configuration.ip.inputRules iface, ∀ atom ∈ rule.matchConditions, AtomAtHook .input atom) ∧
  (∀ rule ∈ inventory.configuration.ip.outputRules iface, ∀ atom ∈ rule.matchConditions, AtomAtHook .output atom) ∧
  (∀ rule ∈ inventory.configuration.ip.forwardRules iface, ∀ atom ∈ rule.matchConditions, AtomAtHook .forward atom)

instance (inventory : PacketProcessing.Inventory) (iface : Nat) :
    Decidable (DeviceProgramAtoms inventory iface) := by
  unfold DeviceProgramAtoms
  infer_instance

end TDN.Compliance

namespace TDN.PacketProcessing
open Compliance

structure Inventory.WellFormed (inventory : Inventory) (interfaces : List InterfaceInventory) : Prop where
  mkaPeers : ∀ endpoint ∈ inventory.mkaPeers,
    endpoint.sourceIface ∈ inventory.ifaces ∧ endpoint.destinationIface ∈ inventory.ifaces ∧
    (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.sourceIface) ∧
    (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.destinationIface) ∧
    ∃ iface ∈ interfaces, iface.id = inventory.ifaceName endpoint.sourceIface ∧
      iface.macAddress = some (endpoint.actorSCI / 65536)
  ifaceRecords : ∀ i ∈ inventory.ifaces, ∃ iface ∈ interfaces,
    iface.id = inventory.ifaceName i ∧
    iface.device = inventory.componentName (inventory.configuration.ip.owner i)
  ifaceIndices : ∀ iface ∈ interfaces, ∃ i ∈ inventory.ifaces,
    inventory.ifaceName i = iface.id ∧
    inventory.componentName (inventory.configuration.ip.owner i) = iface.device
  uniqueIfaceNames : ∀ first ∈ inventory.ifaces, ∀ second ∈ inventory.ifaces,
    inventory.ifaceName first = inventory.ifaceName second → first = second
  datagramLength : ∀ packet payload, inventory.configuration.l3PacketBytes (.datagram packet) payload = packet.l3PacketBytes
  interfaceMtus : ∀ iface ∈ interfaces, ∃ mtu, iface.mtu = some mtu ∧ 0 < mtu
  egressSizeCoverage : ∀ iface ∈ inventory.ifaces, ∀ policy ∈ inventory.configuration.ip.egressPolicies iface,
    ∃ size ∈ inventory.ipsecSizes, size.iface = iface ∧ size.policy = policy
  ipsecSizeRecords : ∀ size ∈ inventory.ipsecSizes, size.Valid ∧ size.iface ∈ inventory.ifaces ∧
    size.policy ∈ inventory.configuration.ip.egressPolicies size.iface
  routeOwners : ∀ route ∈ inventory.configuration.ip.routes,
    route.ingress ∈ inventory.ifaces ∧ route.egress ∈ inventory.ifaces ∧
    inventory.configuration.ip.owner route.ingress = inventory.configuration.ip.owner route.egress
  localAddresses : ∀ i ∈ inventory.ifaces, ∀ address,
    inventory.configuration.ip.localAddress i address ↔ ∃ iface ∈ interfaces,
      iface.device = inventory.componentName (inventory.configuration.ip.owner i) ∧ iface.HasLocalAddress address
  forwardChains : ∀ first ∈ inventory.ifaces, ∀ second ∈ inventory.ifaces,
    inventory.configuration.ip.owner first = inventory.configuration.ip.owner second →
    inventory.configuration.ip.forwardRules first = inventory.configuration.ip.forwardRules second ∧
    inventory.configuration.ip.forwardDefaultPolicy first = inventory.configuration.ip.forwardDefaultPolicy second
  hookAtoms : ∀ iface ∈ interfaces, iface.address.isSome = true →
    DeviceProgramAtoms inventory (inventory.ifaceIndex iface.id)

end TDN.PacketProcessing

namespace TDN.Compliance

abbrev NetworkSnapshot.ProcessingWellFormed (snap : NetworkSnapshot) := snap.processing.WellFormed snap.interfaces

def NetworkSnapshot.UDPBindingsWellFormed (snap : NetworkSnapshot) : Prop :=
  (∀ binding ∈ snap.udpBindings, binding.WellFormed ∧
    (∃ source ∈ snap.devices, source.id = binding.sourceComponent) ∧
    (∃ destination ∈ snap.devices, destination.id = binding.destinationComponent) ∧
    (∃ interface ∈ snap.interfaces, interface.device = binding.sourceComponent ∧
      interface.address = some binding.sourceOriginalAddress) ∧
    (∃ interface ∈ snap.interfaces, interface.device = binding.destinationComponent ∧
      interface.address = some binding.destinationOriginalAddress)) ∧
  (∀ first ∈ snap.udpBindings, ∀ second ∈ snap.udpBindings,
    first.id = second.id → first = second)

instance (snap : NetworkSnapshot) : Decidable snap.UDPBindingsWellFormed := by
  unfold NetworkSnapshot.UDPBindingsWellFormed
  infer_instance

def NetworkSnapshot.L2TunnelBindingRecorded (snap : NetworkSnapshot) (binding : PacketProcessing.L2TunnelBinding) : Prop :=
  let inventory := snap.processing
  binding.encoding.Valid ∧ binding.encoding.protocol = binding.endpoint.protocol ∧
  binding.encoding.networkProtocol = binding.endpoint.networkProtocol ∧
  (binding.endpoint.peerSession, binding.encoding.header binding.endpoint.peerSession) ∈ binding.encoding.headers ∧
  binding.endpoint.peerSession < 2^32 ∧
  (∃ sender ∈ inventory.configuration.l2Tunnels, sender.transmit = binding.endpoint ∧
    inventory.componentName (inventory.configuration.ip.owner sender.routingIface) = binding.sourceEncapsulator) ∧
  ∃ receiver ∈ inventory.configuration.l2Tunnels,
    inventory.componentName (inventory.configuration.ip.owner receiver.routingIface) = binding.destinationEncapsulator ∧
    receiver.transmit.source = binding.endpoint.destination ∧
    receiver.transmit.destination = binding.endpoint.source ∧
    receiver.transmit.sourcePort = binding.endpoint.destinationPort ∧
    receiver.transmit.destinationPort = binding.endpoint.sourcePort ∧
    receiver.localSession = binding.endpoint.peerSession ∧
    receiver.transmit.protocol = binding.endpoint.protocol ∧
    receiver.transmit.networkProtocol = binding.endpoint.networkProtocol

def NetworkSnapshot.LinkPoliciesComplete (snap : NetworkSnapshot) : Prop :=
  let inventory := snap.processing
  (∀ iface ∈ inventory.ifaces, inventory.LinkPath iface →
    ∃ policy, LinkAdmission.lookup inventory.configuration.linkPolicies iface = some policy) ∧
  (∀ entry ∈ inventory.configuration.linkPolicies, entry.1 ∈ inventory.ifaces ∧
    inventory.LinkPath entry.1) ∧
  (∀ first ∈ inventory.configuration.linkPolicies,
    ∀ second ∈ inventory.configuration.linkPolicies, first.1 = second.1 → first = second)

end TDN.Compliance
