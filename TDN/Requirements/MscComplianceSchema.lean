import TDN.Requirements.SecurityArchitecture
import TDN.Requirements.TwoLayerOverlayArchitecture
import TDN.Models.IpsecAndAclRuleModel
import TDN.Models.Waypointing
import TDN.Models.MultiProtocolForwarding
import TDN.Models.EndpointTransmitSpec
import TDN.Models.RawPacketDecodeAndHooks
import Cslib.Foundations.Semantics.LTS.Basic

namespace TDN.Compliance

def MscNetwork.InterfaceLinksWellFormed (net : MscNetwork) : Prop :=
  ∀ first second, net.physicalLink first second →
    (∃ interface ∈ net.interfaces, interface.id = first) ∧
    (∃ interface ∈ net.interfaces, interface.id = second)

def MscNetwork.DeviceAdjacent (net : MscNetwork) (first second : String) : Prop :=
  ∃ source ∈ net.interfaces, ∃ destination ∈ net.interfaces,
    source.device = first ∧ destination.device = second ∧
    net.physicalLink source.id destination.id

def MscNetwork.RedAttachmentsWellFormed (net : MscNetwork) : Prop :=
  (∀ attachment ∈ net.redNetworkAttachments,
    (∃ network ∈ net.networks, network.id = attachment.network) ∧
    ∃ interface ∈ net.interfaces, interface.id = attachment.interface ∧
      interface.zone = .red ∧ interface.isManagementNetwork = false ∧
      ∃ device ∈ net.devices, device.id = interface.device) ∧
  (∀ first ∈ net.redNetworkAttachments, ∀ second ∈ net.redNetworkAttachments,
    first.interface = second.interface → first.network = second.network)

def MscNetwork.RedAttachmentDevice (net : MscNetwork) (network component : String) : Prop :=
  ∃ attachment ∈ net.redNetworkAttachments, attachment.network = network ∧
    ∃ interface ∈ net.interfaces, interface.id = attachment.interface ∧
      interface.device = component

def MscNetwork.OwnedGrayAttachment (net : MscNetwork)
    (first second : String) (secondIface : String) : Prop :=
  ∃ source ∈ net.interfaces, ∃ destination ∈ net.interfaces,
    source.device = first ∧ source.zone = .gray ∧
    destination.device = second ∧ destination.zone = .gray ∧
    destination.id = secondIface ∧ net.physicalLink source.id destination.id

def MscNetwork.OwnedGrayExit (net : MscNetwork)
    (first : String) (firstIface : String) (second : String) : Prop :=
  ∃ source ∈ net.interfaces, ∃ destination ∈ net.interfaces,
    source.device = first ∧ source.zone = .gray ∧ source.id = firstIface ∧
    destination.device = second ∧ destination.zone = .gray ∧
    net.physicalLink source.id destination.id

def InDeviceScope (scope : Option String) (component : String) : Prop :=
  scope = none ∨ scope = some component

def MscNetwork.KeyInScope (net : MscNetwork) (key : String) (deviceScope : Option String := none) : Prop :=
  deviceScope = none ∨ ∃ tunnel ∈ net.tunnels, tunnel.keyContext = key ∧
    (InDeviceScope deviceScope tunnel.sender ∨ InDeviceScope deviceScope tunnel.receiver)

def MscNetwork.IsDevice (net : MscNetwork) (id : String) (kind : DeviceKind) : Prop :=
  ∃ device ∈ net.devices, device.id = id ∧ device.kind = kind

def MscNetwork.IsLayer (net : MscNetwork) (id : String) (layer : EncryptionLayer) : Prop :=
  ∃ device ∈ net.devices, device.id = id ∧ device.layer = some layer

def MscNetwork.grayWorkstation (net : MscNetwork) (id : String) : Prop :=
  net.IsDevice id .workstation ∧
    ∃ iface ∈ net.interfaces, iface.device = id ∧ iface.zone = .gray ∧ iface.isManagementNetwork = true

def MscNetwork.GrayService (net : MscNetwork) (id : String) (kind : DeviceKind) : Prop :=
  net.IsDevice id kind ∧ ∃ iface ∈ net.interfaces, iface.device = id ∧ iface.zone = .gray

def MscNetwork.deviceLevel? (net : MscNetwork) (id : String) : Option SecurityLevel :=
  (net.architecture.deviceById? id).map Device.level

theorem MscNetwork.deviceLevel?_of_mem (net : MscNetwork) (wellFormed : net.WellFormed)
    (device : Device) (member : device ∈ net.devices) : net.deviceLevel? device.id = some device.level := by
  unfold deviceLevel? SecurityArchitecture.deviceById?
  change (net.devices.find? (fun entry => entry.id == device.id)).map Device.level = some device.level
  cases found : net.devices.find? (fun entry => entry.id == device.id) with
  | none => exact False.elim ((List.find?_eq_none.mp found) device member (by simp))
  | some entry =>
    have sameId : entry.id = device.id := eq_of_beq (List.find?_some (p := fun d : Device => d.id == device.id) found)
    rw [wellFormed.2.1 entry (List.mem_of_find?_eq_some found) device member sameId]
    rfl

def MscNetwork.TransitGray (net : MscNetwork) (component : String) : Prop :=
  (∃ device ∈ net.devices, device.id = component ∧ device.layer = none ∧
    device.isInfrastructure = false ∧
    device.kind ∈ [.transitGrayRouter, .transitGraySwitch]) ∧
  (∃ interface ∈ net.interfaces, interface.device = component ∧ interface.zone = .gray) ∧
  ∀ interface ∈ net.interfaces, interface.device = component →
    interface.zone = .gray ∨ interface.zone = .deviceLocal

def Interface.PacketAddress (interface : Interface) (packet : PacketPolicy.Packet) : Option Nat :=
  if packet.protocol = "ethernet" ∧ packet.etherType.isSome = true
    then interface.macAddress else interface.address

def MscNetwork.IPSameLevelInner (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ source ∈ net.devices, ∃ destination ∈ net.devices,
    source.layer = some .inner ∧ destination.layer = some .inner ∧
    source.level = destination.level ∧ net.intendedPeer source.id destination.id ∧
    traffic.sourceDevice = some source.id ∧ traffic.destinationDevice = some destination.id ∧
    (∃ interface ∈ net.interfaces, interface.device = source.id ∧ interface.zone = .gray ∧
      interface.PacketAddress traffic.packet = some traffic.packet.source) ∧
    ∃ interface ∈ net.interfaces, interface.device = destination.id ∧ interface.zone = .gray ∧
      interface.PacketAddress traffic.packet = some traffic.packet.destination

def PacketIsEthernet (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = "ethernet" ∧ packet.etherType.isSome = true

def PacketIKEHeader (bytes : List UInt8) : Prop :=
  PacketPolicy.IKEHeader bytes

def PacketIKE (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = "udp" ∧
  ((packet.sourcePort = 500 ∨ packet.destinationPort = 500) ∧ PacketIKEHeader (packet.payloadBytes.getD []) ∨
    (packet.sourcePort = 4500 ∨ packet.destinationPort = 4500) ∧
      (packet.payloadBytes.getD []).take 4 = [0, 0, 0, 0] ∧ PacketIKEHeader ((packet.payloadBytes.getD []).drop 4))

def PacketUDPESP (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = "udp" ∧ (packet.sourcePort = 4500 ∨ packet.destinationPort = 4500) ∧
  8 ≤ (packet.payloadBytes.getD []).length ∧ (packet.payloadBytes.getD []).take 4 ≠ [0, 0, 0, 0]

def PacketMKA (packet : PacketPolicy.Packet) : Prop :=
  PacketIsEthernet packet ∧ packet.etherType = some 34958 ∧
  4 ≤ (packet.payloadBytes.getD []).length ∧ (packet.payloadBytes.getD [])[1]? = some 5 ∧
  ((packet.payloadBytes.getD [])[2]?.getD 0).toNat * 256 + ((packet.payloadBytes.getD [])[3]?.getD 0).toNat =
    (packet.payloadBytes.getD []).length - 4

def PacketMACsec (packet : PacketPolicy.Packet) : Prop :=
  PacketIsEthernet packet ∧ packet.etherType = some 35045

def IPsecProtocol (traffic : Traffic) : Prop :=
  traffic.packet.protocol = "esp" ∨ PacketIKE traffic.packet ∨ PacketUDPESP traffic.packet

def TunnelProtocol (traffic : Traffic) : Prop :=
  IPsecProtocol traffic ∨ PacketMKA traffic.packet ∨ PacketMACsec traffic.packet

instance (packet : PacketPolicy.Packet) : Decidable (PacketIsEthernet packet) := by
  unfold PacketIsEthernet
  infer_instance

instance (bytes : List UInt8) : Decidable (PacketIKEHeader bytes) := by
  unfold PacketIKEHeader
  infer_instance

instance (packet : PacketPolicy.Packet) : Decidable (PacketIKE packet) := by
  unfold PacketIKE
  infer_instance

instance (packet : PacketPolicy.Packet) : Decidable (PacketUDPESP packet) := by
  unfold PacketUDPESP
  infer_instance

instance (packet : PacketPolicy.Packet) : Decidable (PacketMKA packet) := by
  unfold PacketMKA
  infer_instance

instance (packet : PacketPolicy.Packet) : Decidable (PacketMACsec packet) := by
  unfold PacketMACsec
  infer_instance

def PacketIPVersion (packet : PacketPolicy.Packet) : Option Nat :=
  if packet.protocol ∈ ["macsec", "mka", "arp", "ethernet"] then none
  else if packet.source < 2^32 ∧ packet.destination < 2^32 then some 4
  else if 2^128 ≤ packet.source ∧ packet.source < 2^129 ∧
    2^128 ≤ packet.destination ∧ packet.destination < 2^129 then some 6
  else none

def PacketIPProtocol (packet : PacketPolicy.Packet) : Nat :=
  if PacketIPVersion packet = some 6 then packet.ipv6NextHeader else
    match packet.protocol with
    | "tcp" => 6
    | "udp" => 17
    | "esp" => 50
    | "ospf" => 89
    | "icmp" => 1
    | other => other.toNat?.getD 0

def PacketMulticast (packet : PacketPolicy.Packet) : Bool :=
  match PacketIPVersion packet with
  | some 4 => decide (224 * 2^24 ≤ packet.destination ∧ packet.destination < 240 * 2^24)
  | some 6 => decide (255 * 2^120 ≤ packet.destination - 2^128)
  | _ => decide (packet.destination / 2^40 % 2 = 1)

def PacketPortService (packet : PacketPolicy.Packet) : String :=
  if packet.protocol = "tcp" ∧ (packet.sourcePort = 80 ∨ packet.destinationPort = 80) then "http"
  else if packet.protocol = "udp" ∧
    (packet.destinationPort = 514 ∨ packet.sourcePort = 514) then "logging"
  else if packet.protocol = "tcp" ∧ (packet.sourcePort ∈ [514, 601, 6514] ∨
    packet.destinationPort ∈ [514, 601, 6514]) then "logging"
  else if packet.protocol = "udp" ∧
    (packet.destinationPort ∈ [1812, 1813] ∨ packet.sourcePort ∈ [1812, 1813]) then "authentication"
  else if packet.protocol = "tcp" ∧
    (packet.destinationPort ∈ [22, 443] ∨ packet.sourcePort ∈ [22, 443]) then "administration"
  else if packet.protocol = "udp" ∧
    (packet.destinationPort = 123 ∨ packet.sourcePort = 123) then "time"
  else if packet.protocol ∈ ["udp", "tcp"] ∧
    (packet.destinationPort = 53 ∨ packet.sourcePort = 53) then "dns"
  else if packet.protocol = "udp" ∧
    (packet.destinationPort ∈ [67, 68] ∨ packet.sourcePort ∈ [67, 68]) then "dhcp"
  else packet.protocol

def PacketService (packet : PacketPolicy.Packet) : String :=
  if PacketIKE packet then "ike"
  else if PacketUDPESP packet then "esp"
  else PacketPortService packet

def PacketARP (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = "arp" ∨ (PacketIsEthernet packet ∧ packet.etherType = some 2054)

instance (packet : PacketPolicy.Packet) : Decidable (PacketARP packet) := by
  unfold PacketARP
  infer_instance

def MscNetwork.UDPModePacket (net : MscNetwork) (mode : PacketProcessing.UDPMode)
    (packet : PacketPolicy.Packet) : Prop :=
  ∃ binding ∈ net.udpBindings, binding.mode = mode ∧ binding.WellFormed ∧ binding.Framing packet

def MscNetwork.NATKeepalive (net : MscNetwork) (packet : PacketPolicy.Packet) : Prop :=
  net.UDPModePacket .keepalive packet

def MscNetwork.ConfiguredUDPProtocol (net : MscNetwork) (packet : PacketPolicy.Packet) : Prop :=
  net.UDPModePacket .ike packet ∨ net.UDPModePacket .ikeNATT packet ∨
    net.UDPModePacket .espNATT packet


def PacketClass (packet : PacketPolicy.Packet) : TrafficClass :=
  if PacketService packet ∈ ["logging", "authentication", "administration"]
    then .management
  else if PacketService packet ∈ ["time", "dns", "dhcp"] ∨ PacketIKE packet ∨ PacketMKA packet ∨ PacketARP packet ∨
    packet.protocol ∈ ["icmp", "icmpv6", "ndp", "ospf"] then .control
  else .protectedData

def MscNetwork.AddressOwner (net : MscNetwork) (address : Nat) : Option String :=
  (net.interfaces.find? (fun interface => interface.address == some address)).map Interface.device

def MscNetwork.PacketOwner (net : MscNetwork) (packet : PacketPolicy.Packet)
    (address : Nat) : Option String :=
  (net.interfaces.find? (fun interface =>
    interface.PacketAddress packet == some address)).map Interface.device

def ManagementPacketObservation.SourceBound (observation : ManagementPacketObservation)
    (net : MscNetwork) : Prop :=
  observation.rawReference ≠ "" ∧
  ∃ interface ∈ net.interfaces,
    interface.id = observation.sourceInterface ∧
    interface.device = observation.sourceComponent ∧
    interface.isManagementNetwork = true ∧
    interface.PacketAddress observation.packet = some observation.packet.source

def ManagementExchange.OriginalTuple (exchange : ManagementExchange)
    (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = exchange.request.packet.protocol ∧
  packet.source = exchange.request.packet.source ∧
  packet.destination = exchange.request.packet.destination ∧
  packet.sourcePort = exchange.request.packet.sourcePort ∧
  packet.destinationPort = exchange.request.packet.destinationPort

def ManagementExchange.ReverseTuple (exchange : ManagementExchange)
    (packet : PacketPolicy.Packet) : Prop :=
  packet.protocol = exchange.request.packet.protocol ∧
  packet.source = exchange.request.packet.destination ∧
  packet.destination = exchange.request.packet.source ∧
  packet.sourcePort = exchange.request.packet.destinationPort ∧
  packet.destinationPort = exchange.request.packet.sourcePort

def ManagementExchange.Valid (exchange : ManagementExchange) (net : MscNetwork) : Prop :=
  exchange.id ≠ "" ∧
  exchange.request ∈ net.managementHistory ∧ exchange.established ∈ net.managementHistory ∧
  exchange.request.SourceBound net ∧ exchange.established.SourceBound net ∧
  exchange.request.observer = exchange.established.observer ∧
  exchange.request.order < exchange.established.order ∧
  exchange.request.packet.connectionId = some exchange.id ∧
  exchange.established.packet.connectionId = some exchange.id ∧
  exchange.request.packet.connectionState = "new" ∧
  exchange.established.packet.connectionState = "established" ∧
  PacketClass exchange.request.packet = .management ∧
  net.PacketOwner exchange.request.packet exchange.request.packet.destination = some exchange.responder ∧
  exchange.established.sourceComponent = exchange.responder ∧
  exchange.ReverseTuple exchange.established.packet

def ManagementExchange.Matches (exchange : ManagementExchange) (packet : PacketPolicy.Packet) : Prop :=
  packet.connectionId = some exchange.id ∧
  ((exchange.OriginalTuple packet ∧ packet.connectionState ∈ ["new", "established"]) ∨
    (exchange.ReverseTuple packet ∧ packet.connectionState = "established"))

instance (observation : ManagementPacketObservation) (net : MscNetwork) :
    Decidable (observation.SourceBound net) := by
  unfold ManagementPacketObservation.SourceBound
  infer_instance

instance (exchange : ManagementExchange) (packet : PacketPolicy.Packet) :
    Decidable (exchange.OriginalTuple packet) := by
  unfold ManagementExchange.OriginalTuple
  infer_instance

instance (exchange : ManagementExchange) (packet : PacketPolicy.Packet) :
    Decidable (exchange.ReverseTuple packet) := by
  unfold ManagementExchange.ReverseTuple
  infer_instance

instance (exchange : ManagementExchange) (net : MscNetwork) :
    Decidable (exchange.Valid net) := by
  unfold ManagementExchange.Valid
  infer_instance

instance (exchange : ManagementExchange) (packet : PacketPolicy.Packet) :
    Decidable (exchange.Matches packet) := by
  unfold ManagementExchange.Matches
  infer_instance

def MscNetwork.ManagementExchangeFor (net : MscNetwork) (packet : PacketPolicy.Packet) :
    Option ManagementExchange :=
  net.managementExchanges.find? (fun exchange => decide (exchange.Valid net ∧ exchange.Matches packet))

def MscNetwork.ManagementMetadataBound (net : MscNetwork) (packet : PacketPolicy.Packet) : Prop :=
  PacketClass packet = .management → packet.connectionState = "established" →
    ∃ exchange ∈ net.managementExchanges, exchange.Valid net ∧ exchange.Matches packet

def MscNetwork.ManagementSessionsWellFormed (net : MscNetwork) : Prop :=
  (∀ exchange ∈ net.managementExchanges, exchange.Valid net) ∧
  (∀ first ∈ net.managementExchanges, ∀ second ∈ net.managementExchanges,
    first.id = second.id → first = second) ∧
  (∀ first ∈ net.managementHistory, ∀ second ∈ net.managementHistory,
    first.observer = second.observer → first.order = second.order → first = second)

def MscNetwork.Initiator (net : MscNetwork) (packet : PacketPolicy.Packet) : String :=
  match net.ManagementExchangeFor packet with
  | some exchange => exchange.request.sourceComponent
  | none => if packet.connectionState ∈ ["new", ""] then
      (net.PacketOwner packet packet.source).getD "external" else "external"

def MscNetwork.RegisteredService (net : MscNetwork) (packet : PacketPolicy.Packet) : Option ServiceKind :=
  ((net.services.find? (fun service => service.protocol == packet.protocol &&
    ((net.PacketOwner packet packet.destination == some service.device && packet.destinationPort == service.port) ||
      (net.PacketOwner packet packet.source == some service.device && packet.sourcePort == service.port)))).map
        ServiceRegistration.kind)

def MscNetwork.ObservedService (net : MscNetwork) (packet : PacketPolicy.Packet) : String :=
  if PacketIKE packet then "ike" else if PacketUDPESP packet then "esp" else
  match net.RegisteredService packet with
  | some .application | some .control => PacketService packet
  | some kind => kind.name
  | none => PacketService packet

def MscNetwork.ObservedClass (net : MscNetwork) (packet : PacketPolicy.Packet) : TrafficClass :=
  if PacketIKE packet then .control else if PacketUDPESP packet then .protectedData else
  if net.udpBindings.any (fun binding => decide (binding.mode = .keepalive ∧ binding.WellFormed ∧ binding.Framing packet))
    then .control else
  match net.RegisteredService packet with
  | some .control | some .time => .control
  | some .application => .protectedData
  | some _ => .management
  | none =>
      if PacketClass packet = .control then .control
      else if net.devices.any (fun device => device.kind == .workstation &&
        (net.PacketOwner packet packet.source == some device.id ||
          net.PacketOwner packet packet.destination == some device.id)) then .management
      else PacketClass packet

def MscNetwork.RevocationEndpoint (net : MscNetwork) (packet : PacketPolicy.Packet) : Bool :=
  net.devices.any (fun device =>
    (net.PacketOwner packet packet.destination == some device.id ||
      net.PacketOwner packet packet.source == some device.id) &&
    device.kind == .revocationService && device.layer == some .inner)

def MscNetwork.Observe (net : MscNetwork) (packet : PacketPolicy.Packet) : Traffic :=
  { packet := packet
    ipVersion := PacketIPVersion packet
    ipProtocol := PacketIPProtocol packet
    isMulticast := PacketMulticast packet
    trafficClass := if net.RevocationEndpoint packet then .protectedData else net.ObservedClass packet
    sourceDevice := net.PacketOwner packet packet.source
    destinationDevice := net.PacketOwner packet packet.destination
    originator := net.Initiator packet
    service := net.ObservedService packet
    isInnerRevocation := net.RevocationEndpoint packet
    isRemoteRequest := decide (net.PacketOwner packet packet.source ≠ net.PacketOwner packet packet.destination) }

def MscNetwork.Supported (net : MscNetwork) (traffic : Traffic) : Prop :=
  traffic = net.Observe traffic.packet ∧ net.ManagementMetadataBound traffic.packet

def MscNetwork.AddressInventoryWellFormed (net : MscNetwork) : Prop :=
  net.ManagementSessionsWellFormed ∧
  (∀ first ∈ net.interfaces, ∀ second ∈ net.interfaces, ∀ address,
    first.macAddress = some address → second.macAddress = some address → first.device = second.device) ∧
  (∀ first ∈ net.interfaces, ∀ second ∈ net.interfaces, ∀ address,
    first.address = some address → second.address = some address → first.device = second.device) ∧
  (∀ service ∈ net.services, ∃ device ∈ net.devices, device.id = service.device) ∧
  (∀ first ∈ net.services, ∀ second ∈ net.services,
    first.device = second.device → first.protocol = second.protocol →
    first.port = second.port → first.kind = second.kind)

def MscNetwork.GrayManagementTunnel (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ tunnel ∈ net.tunnels, tunnel.id ∈ net.grayManagementTunnels ∧
    net.intendedPeer tunnel.sender tunnel.receiver ∧
    traffic.sourceDevice = some tunnel.sender ∧ traffic.destinationDevice = some tunnel.receiver ∧
    ((tunnel.protocol = .ipsec ∧
      (IPsecProtocol traffic ∨ net.ConfiguredUDPProtocol traffic.packet)) ∨
     (tunnel.protocol = .macsec ∧ (PacketMKA traffic.packet ∨ PacketMACsec traffic.packet)))


def MscNetwork.IPsecTraffic (net : MscNetwork) (traffic : Traffic) : Prop :=
  IPsecProtocol traffic ∨ net.ConfiguredUDPProtocol traffic.packet

def MscNetwork.TunnelTraffic (net : MscNetwork) (traffic : Traffic) : Prop :=
  net.IPsecTraffic traffic ∨ PacketMKA traffic.packet ∨ PacketMACsec traffic.packet

def MACsecPayload (association : LayeredFrame.MacsecAssociation) (bytes : List UInt8) : Prop :=
  22 ≤ bytes.length ∧ PacketSource.field bytes 0 1 % 4 = association.associationNumber ∧
  (if PacketSource.field bytes 0 1 / 32 % 2 = 1 then
    30 ≤ bytes.length ∧ PacketSource.field bytes 6 8 = association.sci
  else True)

def MKAPayloadSCI (association : LayeredFrame.MacsecAssociation) (bytes : List UInt8) : Prop :=
  36 ≤ bytes.length ∧ bytes[1]? = some 5 ∧
    PacketSource.field bytes 2 2 = bytes.length - 4 ∧
    PacketSource.field bytes 8 8 = association.sci

def MscNetwork.AssociationPeers (net : MscNetwork) (association : LayeredFrame.MacsecAssociation)
    (source destination : String) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ sender ∈ inventory.configuration.macsecPorts, sender.transmitAssociation = some association ∧
      inventory.componentName (inventory.configuration.ip.owner sender.commonPort) = source ∧
      ∃ receiver ∈ inventory.configuration.macsecPorts,
        inventory.componentName (inventory.configuration.ip.owner receiver.commonPort) = destination ∧
        ∃ installed ∈ receiver.receiveAssociations,
          LayeredFrame.SameMACWireIdentity association installed ∧
          ∃ tunnel ∈ net.tunnels, tunnel.id = inventory.macsecTunnel association ∧
            tunnel.protocol = .macsec ∧ tunnel.sender = source ∧ tunnel.receiver = destination

def MscNetwork.LinkInnerPair (net : MscNetwork) (traffic : Traffic) (source destination : String) : Prop :=
  ∃ association bytes, net.AssociationPeers association source destination ∧
    traffic.packet.payloadBytes = some bytes ∧
    ((PacketMACsec traffic.packet ∧ MACsecPayload association bytes ∧
      (PacketSource.field bytes 0 1 / 32 % 2 = 0 →
        traffic.packet.source = association.sci / 65536)) ∨
     (PacketMKA traffic.packet ∧ MKAPayloadSCI association bytes ∧
       traffic.packet.source = association.sci / 65536))

def SecurityArchitecture.L2TunnelEndpointsOnGray {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (binding : PacketProcessing.L2TunnelBinding) : Prop :=
  (∃ interface ∈ arch.interfaceLabels.val, interface.device = binding.sourceEncapsulator ∧
    interface.zone = .gray ∧ interface.address = some binding.endpoint.source) ∧
  ∃ interface ∈ arch.interfaceLabels.val, interface.device = binding.destinationEncapsulator ∧
    interface.zone = .gray ∧ interface.address = some binding.endpoint.destination

def MscNetwork.L2TunnelBindingWellFormed (net : MscNetwork) (binding : PacketProcessing.L2TunnelBinding) : Prop :=
  net.snapshot.L2TunnelBindingRecorded binding ∧ net.architecture.L2TunnelEndpointsOnGray binding

def MscNetwork.MKAActorPeers (net : MscNetwork) (sci : Nat) (source destination : String) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ endpoint ∈ inventory.mkaPeers, endpoint.actorSCI = sci ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.sourceIface) = source ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.destinationIface) = destination ∧
      ∃ tunnel ∈ net.tunnels, tunnel.id = endpoint.tunnel ∧ tunnel.layer = .inner ∧
        tunnel.protocol = .macsec ∧ tunnel.sender = source ∧ tunnel.receiver = destination

def MscNetwork.MKAInnerPair (net : MscNetwork) (traffic : Traffic) (source destination : String) : Prop :=
  ∃ sci bytes, net.MKAActorPeers sci source destination ∧
    traffic.packet.payloadBytes = some bytes ∧ PacketMKA traffic.packet ∧
    traffic.packet.source = sci / 65536 ∧
    PacketSource.field bytes 8 8 = sci ∧ 36 ≤ bytes.length

def MscNetwork.L2TunnelInnerPair (net : MscNetwork) (traffic : Traffic)
    (source destination : String) : Prop :=
  ∃ binding ∈ net.l2TunnelBindings, net.L2TunnelBindingWellFormed binding ∧
    (binding.sourceEncapsulator = source ∨
      ∃ interface, net.OwnedGrayAttachment source binding.sourceEncapsulator interface) ∧
    (binding.destinationEncapsulator = destination ∨
      ∃ interface, net.OwnedGrayAttachment binding.destinationEncapsulator destination interface) ∧
    traffic.packet.protocol = binding.endpoint.networkProtocol ∧
    traffic.packet.source = binding.endpoint.source ∧
    traffic.packet.destination = binding.endpoint.destination ∧
    traffic.packet.sourcePort = binding.endpoint.sourcePort ∧
    traffic.packet.destinationPort = binding.endpoint.destinationPort ∧
    ∃ ethernet header payload,
      PacketSource.EthernetHeaderMatches ethernet header ∧
      traffic.packet.payloadBytes = some (binding.encoding.header binding.endpoint.peerSession ++ header ++ payload) ∧
      binding.encoding.session (binding.encoding.header binding.endpoint.peerSession ++ header ++ payload) =
        some binding.endpoint.peerSession ∧
      ((net.AssociationPeers binding.association source destination ∧
        ethernet.etherType = 35045 ∧ MACsecPayload binding.association payload ∧
        (PacketSource.field payload 0 1 / 32 % 2 = 0 →
          ethernet.source = binding.association.sci / 65536)) ∨
       (net.MKAActorPeers binding.association.sci source destination ∧
        ethernet.etherType = 34958 ∧ MKAPayloadSCI binding.association payload ∧
        ethernet.source = binding.association.sci / 65536))

def MscNetwork.InnerPair (net : MscNetwork) (traffic : Traffic) (source destination : String) : Prop :=
  (traffic.sourceDevice = some source ∧ traffic.destinationDevice = some destination ∧
    (∃ interface ∈ net.interfaces, interface.device = source ∧ interface.zone = .gray ∧
      interface.PacketAddress traffic.packet = some traffic.packet.source) ∧
    ∃ interface ∈ net.interfaces, interface.device = destination ∧ interface.zone = .gray ∧
      interface.PacketAddress traffic.packet = some traffic.packet.destination) ∨
  net.LinkInnerPair traffic source destination ∨ net.MKAInnerPair traffic source destination ∨
    net.L2TunnelInnerPair traffic source destination

def MscNetwork.SameLevelInner (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ source ∈ net.devices, ∃ destination ∈ net.devices,
    source.layer = some .inner ∧ destination.layer = some .inner ∧
    source.level = destination.level ∧ net.intendedPeer source.id destination.id ∧
    net.InnerPair traffic source.id destination.id

def MscNetwork.AppropriateInnerTunnel (net : MscNetwork) (traffic : Traffic) : Prop :=
  ∃ tunnel ∈ net.tunnels, tunnel.layer = .inner ∧ net.InnerPair traffic tunnel.sender tunnel.receiver ∧
    ((tunnel.protocol = .ipsec ∧ net.IPsecTraffic traffic) ∨
      (tunnel.protocol = .macsec ∧
        (PacketMACsec traffic.packet ∨ PacketMKA traffic.packet ∨
          net.L2TunnelInnerPair traffic tunnel.sender tunnel.receiver)))


def MscNetwork.PermittedTunnelTraffic (net : MscNetwork) (traffic : Traffic) : Prop :=
  net.TunnelTraffic traffic ∨ ∃ source destination, net.L2TunnelInnerPair traffic source destination


def MscNetwork.IntendedPacketPeer (net : MscNetwork) (device : String) (traffic : Traffic) : Prop :=
  (∃ destination, traffic.destinationDevice = some destination ∧ net.intendedPeer device destination) ∨
  ∃ binding ∈ net.udpBindings, binding.WellFormed ∧ binding.Framing traffic.packet ∧
    binding.sourceComponent = device ∧ net.intendedPeer device binding.destinationComponent


def MscNetwork.IntendedMKAPeerAt (net : MscNetwork) (interface device : String)
    (traffic : Traffic) : Prop :=
  let inventory := net.processing
    ∃ endpoint ∈ inventory.mkaPeers,
      endpoint.sourceIface ∈ inventory.ifaces ∧ endpoint.destinationIface ∈ inventory.ifaces ∧
      inventory.ifaceName endpoint.sourceIface = interface ∧ traffic.packet.egress = interface ∧
      inventory.componentName (inventory.configuration.ip.owner endpoint.sourceIface) = device ∧
      (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.sourceIface) ∧
      (∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = endpoint.destinationIface) ∧
      (∃ source ∈ net.interfaces, source.id = interface ∧ source.device = device ∧
        source.zone = .black ∧ source.macAddress = some (endpoint.actorSCI / 65536)) ∧
      (∃ sender ∈ net.devices, sender.id = device ∧ sender.kind = .macsec ∧ sender.layer = some .outer) ∧
      ∃ receiver ∈ net.devices, receiver.kind = .macsec ∧ receiver.layer = some .outer ∧
        inventory.componentName (inventory.configuration.ip.owner endpoint.destinationIface) = receiver.id ∧
        (∃ destination ∈ net.interfaces,
          destination.id = inventory.ifaceName endpoint.destinationIface ∧
          destination.device = receiver.id ∧ destination.zone = .black) ∧
        (∃ tunnel ∈ net.tunnels, tunnel.id = endpoint.tunnel ∧ tunnel.layer = .outer ∧
          tunnel.protocol = .macsec ∧ tunnel.sender = device ∧ tunnel.receiver = receiver.id) ∧
        net.intendedPeer device receiver.id ∧ traffic.packet.MKAFraming endpoint.actorSCI ∧
        traffic.packet.destination = 1652522221571 ∧
        traffic.packet.payloadBytes.bind (fun bytes => bytes[0]?) = some 3 ∧
        traffic.trafficClass = .control ∧ net.policyApproved device traffic

def MscNetwork.IntendedPacketPeerAt (net : MscNetwork) (interface device : String)
    (traffic : Traffic) : Prop :=
  net.IntendedPacketPeer device traffic ∨ net.IntendedMKAPeerAt interface device traffic


@[simp] abbrev MscNetwork.LinkPath (_net : MscNetwork) (inventory : PacketProcessing.Inventory) := inventory.LinkPath

def MscNetwork.LinkTransit (_net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface : Nat) (direction : Direction) : Prop :=
  (∃ next ∈ inventory.ifaces,
    if direction = .inbound then inventory.configuration.bridge iface next
    else inventory.configuration.bridge next iface) ∨
  (∃ l2Tunnel ∈ inventory.configuration.l2Tunnels, l2Tunnel.virtualIface = iface) ∨
  ∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = iface

def MscNetwork.LinkCapable (net : MscNetwork) (interface : String) (direction : Direction)
    (traffic : Traffic) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface ∧
      ((PacketIsEthernet traffic.packet ∧ net.LinkTransit inventory iface direction) ∨
       (PacketMKA traffic.packet ∧
        ∃ endpoint ∈ inventory.mkaPeers,
          (if direction = .outbound then endpoint.sourceIface = iface
            else endpoint.destinationIface = iface) ∧
          ∃ bytes, traffic.packet.payloadBytes = some bytes ∧ 36 ≤ bytes.length ∧
            PacketSource.field bytes 8 8 = endpoint.actorSCI ∧
            traffic.packet.source = endpoint.actorSCI / 65536) ∨
       (PacketMACsec traffic.packet ∧
        ∃ mac ∈ inventory.configuration.macsecPorts, mac.commonPort = iface ∧
          ∃ association bytes, traffic.packet.payloadBytes = some bytes ∧
            MACsecPayload association bytes ∧
            (PacketSource.field bytes 0 1 / 32 % 2 = 0 →
              traffic.packet.source = association.sci / 65536) ∧
            if direction = .outbound then
              mac.transmitAssociation = some association ∧
                mac.settings.controlledPortEnabled = true ∧
                mac.settings.protectFrames = true ∧ mac.settings.encryptFrames = true ∧
                mac.settings.confidentialityOffset = 0
            else association ∈ mac.receiveAssociations ∧ mac.isStrictValidation = true))

def MscNetwork.LinkOperation (net : MscNetwork) (interface : String) (direction : Direction)
    (traffic : Traffic) : Prop :=
  net.LinkCapable interface direction traffic ∧
  ∃ inventory, net.processing = inventory ∧
    ∃ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface ∧
      LinkAdmission.Admitted inventory.configuration.linkPolicies iface
        (direction = .outbound) traffic.packet

def HookDirection (hook : PacketProcessing.Hook) (direction : Direction) : Prop :=
  (hook = .input ∧ direction = .inbound) ∨
  (hook = .output ∧ direction = .outbound) ∨ hook = .forward ∨ hook = .link

def Interface.HookApplies (interface : Interface) (hook : PacketProcessing.Hook)
    (direction : Direction) : Prop :=
  HookDirection hook direction ∧
  hook ≠ .link ∧ interface.address.isSome = true

def MscNetwork.PolicyCoverage (net : MscNetwork) (interface : Interface) : Prop :=
  ∀ direction hook, interface.HookApplies hook direction → ∃ policy ∈ net.policies,
    policy.interface = interface.id ∧ policy.direction = direction ∧ policy.hook = hook ∧
    ∀ other ∈ net.policies, other.interface = interface.id → other.direction = direction →
      other.hook = hook → other = policy

def PacketAtHook (name : String) (direction : Direction) (hook : PacketProcessing.Hook)
    (packet : PacketPolicy.Packet) : Prop :=
  HookDirection hook direction ∧
  match hook with
  | .input => packet.ingress = name ∧ packet.egress = "" ∧ packet.matchedOutboundPolicyIds = []
  | .output => packet.egress = name ∧ packet.ingress = "" ∧ packet.matchedInboundPolicyIds = []
  | .forward => if direction = .inbound then packet.ingress = name else packet.egress = name
  | .link =>
      (if direction = .inbound then packet.ingress = name ∧ packet.egress = ""
       else packet.egress = name ∧ packet.ingress = "") ∧
      packet.matchedInboundPolicyIds = [] ∧ packet.matchedOutboundPolicyIds = []

def MscNetwork.HookContext (net : MscNetwork) (interface : String) (direction : Direction)
    (hook : PacketProcessing.Hook) (packet : PacketPolicy.Packet) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ iface ∈ inventory.ifaces, inventory.ifaceName iface = interface ∧
      ∃ record ∈ net.interfaces, record.id = interface ∧
        record.device = inventory.componentName (inventory.configuration.ip.owner iface) ∧
        PacketAtHook (inventory.configuration.ip.interfaceName iface) direction hook packet

def MscNetwork.PermitsAtHook (net : MscNetwork) (interface : String) (direction : Direction)
    (hook : PacketProcessing.Hook) (traffic : Traffic) : Prop :=
  net.Supported traffic ∧ net.HookContext interface direction hook traffic.packet ∧
  if hook = .link then net.LinkOperation interface direction traffic else
  ∃ policy ∈ net.policies,
    policy.interface = interface ∧ policy.direction = direction ∧ policy.hook = hook ∧
    (∀ other ∈ net.policies, other.interface = interface → other.direction = direction →
      other.hook = hook → other = policy) ∧ policy.PermitsTraffic traffic

def MscNetwork.PermitsOnInterface (net : MscNetwork) (interface : String) (direction : Direction)
    (traffic : Traffic) : Prop :=
  ∃ hook, net.PermitsAtHook interface direction hook traffic

def SecurityArchitecture.MacsecPeersRecorded {snap : NetworkSnapshot} (arch : SecurityArchitecture snap) : Prop :=
  ∀ tunnel ∈ arch.tunnels, tunnel.protocol = .macsec →
    ∃ endpoint ∈ snap.processing.mkaPeers, endpoint.tunnel = tunnel.id ∧
      snap.processing.componentName (snap.processing.configuration.ip.owner endpoint.sourceIface) = tunnel.sender ∧
      snap.processing.componentName (snap.processing.configuration.ip.owner endpoint.destinationIface) = tunnel.receiver

def MscNetwork.ProcessingWellFormed (net : MscNetwork) : Prop :=
  net.snapshot.ProcessingWellFormed ∧ net.architecture.MacsecPeersRecorded

abbrev MscNetwork.LinkPoliciesComplete (net : MscNetwork) := net.snapshot.LinkPoliciesComplete

def MscNetwork.LocalSourceAddress (net : MscNetwork) (component : String)
    (packet : PacketPolicy.Packet) : Prop :=
  (∃ interface ∈ net.interfaces, interface.device = component ∧
    interface.HasLocalAddress packet.source) ∨
  (packet.source = 0 ∧ packet.protocol = "udp" ∧
    packet.sourcePort = 68 ∧ packet.destinationPort = 67) ∨
  (packet.source = 2^128 ∧ packet.protocol = "icmpv6" ∧ packet.icmpType = 135)

def MscNetwork.LocalBodySource (net : MscNetwork) (component iface : String)
    (body : LayeredFrame.EncapStack) : Prop :=
  ∃ interface ∈ net.interfaces, interface.id = iface ∧ interface.device = component ∧
    match body with
    | .datagram header => net.LocalSourceAddress component header
    | .ethernet header => interface.macAddress = some header.source
    | _ => False

def MscNetwork.ContextLocation (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (interface : Interface) (direction : Direction) (context : PacketProcessing.Context) : Prop :=
  context.entry.iface ∈ inventory.ifaces ∧ context.state.iface ∈ inventory.ifaces ∧
  context.state.ingressIface ∈ inventory.ifaces ∧
  inventory.componentName (inventory.configuration.ip.owner context.state.iface) = interface.device ∧
  inventory.configuration.ip.owner context.state.ingressIface =
    inventory.configuration.ip.owner context.state.iface ∧
  (match context.hook, direction with
   | .input, .inbound =>
       inventory.ifaceName context.state.ingressIface = interface.id ∧
       ∃ endpoint ∈ net.interfaces, endpoint.device = interface.device ∧
         endpoint.address = some context.header.destination
   | .forward, .inbound => inventory.ifaceName context.state.ingressIface = interface.id
   | .forward, .outbound => inventory.ifaceName context.state.iface = interface.id
   | .output, .outbound =>
       inventory.ifaceName context.state.iface = interface.id ∧
       net.LocalSourceAddress interface.device context.header
   | _, _ => False)

def MscNetwork.SupportedAt (net : MscNetwork) (interface : Interface) (direction : Direction)
    (context : PacketProcessing.Context) (traffic : Traffic) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    interface ∈ net.interfaces ∧ interface.HookApplies context.hook direction ∧
    context.AtHook inventory.configuration ∧ net.ContextLocation inventory interface direction context ∧
    context.raw.PreHookValid (context.Packet inventory.configuration) context.hook ∧
    traffic.packet = context.Packet inventory.configuration ∧ net.Supported traffic

def MscNetwork.SupportedLinkAt (net : MscNetwork) (interface : Interface) (direction : Direction)
    (context : PacketProcessing.LinkContext) (traffic : Traffic) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    context.iface ∈ inventory.ifaces ∧ context.peerIface ∈ inventory.ifaces ∧
    interface ∈ net.interfaces ∧ interface.macAddress.isSome = true ∧
    net.LinkPath inventory context.iface ∧
    inventory.ifaceName context.iface = interface.id ∧
    inventory.componentName (inventory.configuration.ip.owner context.iface) = interface.device ∧
    (if direction = .inbound then
      inventory.configuration.physicalLink context.peerIface context.iface
    else inventory.configuration.physicalLink context.iface context.peerIface) ∧
    traffic.packet = context.packet ∧ context.raw.PreHookValid context.packet .link ∧
    context.packet.protocol = "ethernet" ∧ net.Supported traffic ∧
    PacketAtHook (inventory.configuration.ip.interfaceName context.iface) direction .link context.packet

def MscNetwork.IfaceMtu (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface mtu : Nat) : Prop :=
  ∃ interface ∈ net.interfaces, interface.id = inventory.ifaceName iface ∧ interface.mtu = some mtu

def MscNetwork.ContextSizeEligible (net : MscNetwork) (context : PacketProcessing.Context) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ bytes, (context.Packet inventory.configuration).l3PacketBytes = some bytes ∧
      (context.hook = .input ∨ context.hook = .forward →
        ∃ mtu, net.IfaceMtu inventory context.state.ingressIface mtu ∧ bytes ≤ mtu) ∧
      (context.hook = .output ∨ context.hook = .forward →
        ∃ mtu, net.IfaceMtu inventory context.state.iface mtu ∧ bytes ≤ mtu ∧
          ∀ policy ∈ DataPlaneForwarding.lookupSpdPolicies
              (inventory.configuration.ip.egressPolicies context.state.iface) context.header,
            ∃ size ∈ inventory.ipsecSizes, size.Valid ∧ size.iface = context.state.iface ∧ size.policy = policy ∧
              size.EncodedSize bytes ≤ mtu)

def MscNetwork.LinkSizeEligible (net : MscNetwork) (context : PacketProcessing.LinkContext) : Prop :=
  ∃ inventory, net.processing = inventory ∧
    ∃ mtu, net.IfaceMtu inventory context.iface mtu ∧
      ∃ header rawHeader payload, context.raw = .ethernet header rawHeader payload ∧
        payload.length ≤ mtu

def DeviceIngressAttachment (inventory : PacketProcessing.Inventory) (iface : Nat) : Prop :=
  (∃ peer ∈ inventory.ifaces, inventory.configuration.physicalLink peer iface) ∨
  (∃ mac ∈ inventory.configuration.macsecPorts, mac.controlledPort = iface) ∨
  ∃ l2Tunnel ∈ inventory.configuration.l2Tunnels, l2Tunnel.virtualIface = iface

def MscNetwork.DeviceArrivalEligible (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  DeviceIngressAttachment inventory state.iface ∨
    ∃ header, state.frame.visibleHeader = some header ∧
      net.LocalSourceAddress (inventory.componentName (inventory.configuration.ip.owner state.iface)) header

def MscNetwork.InboundIPsecBoundary (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface : Nat) : Prop :=
  ∃ interface ∈ net.interfaces, interface.id = inventory.ifaceName iface ∧
    ∃ device ∈ net.devices, device.id = interface.device ∧ device.kind = .vpn ∧
      ((device.layer = some .outer ∧ interface.zone = .black) ∨
        (device.layer = some .inner ∧ interface.zone = .gray))

def MscNetwork.InboundIPsecRequired (net : MscNetwork) (inventory : PacketProcessing.Inventory)
    (iface : Nat) (header : PacketPolicy.Packet) : Prop :=
  net.InboundIPsecBoundary inventory iface ∨
    ∃ policy ∈ inventory.configuration.ip.ingressPolicies iface, policy.matches header = true

def MscNetwork.ContextIngressEligible (net : MscNetwork) (context : PacketProcessing.Context)
    (traffic : Traffic) : Prop :=
  ∃ inventory, net.processing = inventory ∧ context.entry.frame.HeadersWellFormed ∧
    (context.hook = .forward → net.DeviceArrivalEligible inventory context.entry) ∧
    (context.hook = .forward → net.InboundIPsecRequired inventory context.entry.iface context.header →
      (∃ entered, DeviceDatapath.Step inventory.configuration context.entry .decryptIPsec entered ∧
        DeviceDatapath.Step inventory.configuration entered .route context.state ∧
        PacketProcessing.InputAdmitted inventory.configuration context.entry) ∨
      (traffic.trafficClass = .control ∧
        net.policyApproved (inventory.componentName
          (inventory.configuration.ip.owner context.entry.iface)) traffic ∧
        inventory.configuration.ip.localAddress context.entry.iface traffic.packet.destination))

def MscNetwork.PacketEligibleAt (net : MscNetwork) (interface : Interface) (direction : Direction)
    (hook : PacketProcessing.Hook) (traffic : Traffic) : Prop :=
  (∃ context, context.hook = hook ∧ net.SupportedAt interface direction context traffic ∧
    net.ContextSizeEligible context ∧ net.ContextIngressEligible context traffic) ∨
  (hook = .link ∧ ∃ context, net.SupportedLinkAt interface direction context traffic ∧ net.LinkSizeEligible context)

def MscNetwork.HeaderEligible (net : MscNetwork) (interface : Interface) (traffic : Traffic) : Prop :=
  ∀ device ∈ net.devices, device.id = interface.device →
    (device.kind = .vpn → traffic.ipVersion = some 4 → traffic.ipProtocol ∈ [6, 17, 50, 1]) ∧
    (device.kind = .vpn → traffic.ipVersion = some 6 →
      traffic.packet.ipv6NextHeader ∈ [50, 6, 17, 58]) ∧
    (device.kind = .vpn → device.layer = some .outer → traffic.ipVersion = some 4 →
      net.dropIPv4Options device.id = true → traffic.packet.ipv4Ihl = 5) ∧
    (device.layer = some .outer → interface.zone = .black → traffic.isMulticast = false)

abbrev MscNetwork.UDPBindingsWellFormed (net : MscNetwork) := net.snapshot.UDPBindingsWellFormed

def ForwardingModel.ProtectedPayload {S A : Type} (model : ForwardingModel S A)
    (net : MscNetwork) (payload : PayloadId) : Prop :=
  ∃ network ∈ net.networks, model.deviceDataPlane.origin payload.originDomain = .protectedNetwork network.id

def ForwardingModel.GenuineControl {S A : Type} (model : ForwardingModel S A)
    (payload : PayloadId) : Prop :=
  ∃ component protocol, model.deviceDataPlane.origin payload.originDomain = .control component protocol

def DeviceExecutionBinding.SourceBody {S A : Type} (_binding : DeviceExecutionBinding S A)
    (body : LayeredFrame.EncapStack) : Prop :=
  (∃ header, body = .datagram header) ∨ (∃ header, body = .ethernet header)

def BodyControlProtocol (net : MscNetwork) (body : LayeredFrame.EncapStack) (protocol : String) : Prop :=
  (∃ header, body = .datagram header ∧ protocol = header.protocol ∧
    (net.Observe header).trafficClass = .control) ∨
  (∃ header, body = .ethernet header ∧
    ((header.etherType = 34958 ∧ protocol = "eapol") ∨
      (header.etherType = 2054 ∧ protocol = "arp")))

def BodyManagement (net : MscNetwork) (body : LayeredFrame.EncapStack) : Prop :=
  ∃ header, body = .datagram header ∧ (net.Observe header).trafficClass = .management

def DeviceExecutionBinding.SourceRequestAllowed {S A : Type}
    (binding : DeviceExecutionBinding S A) (net : MscNetwork) (request : PacketSource.Request) : Prop :=
  binding.SourceBody request.body ∧ request.PayloadMatches ∧
  match binding.origin request.originDomain with
  | .protectedNetwork network => binding.ingressEnclave request.iface = some network ∧
      ∃ red ∈ net.networks, red.id = network
  | .management component => BodyManagement net request.body ∧
      binding.componentName (binding.configuration.ip.owner request.iface) = component ∧
      net.LocalBodySource component (binding.ifaceName request.iface) request.body
  | .control component protocol => BodyControlProtocol net request.body protocol ∧
      binding.componentName (binding.configuration.ip.owner request.iface) = component ∧
      net.LocalBodySource component (binding.ifaceName request.iface) request.body

def DeviceExecutionBinding.SourceDatagram {S A : Type}
    (binding : DeviceExecutionBinding S A) (net : MscNetwork)
    (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  ∃ request datagrams datagram,
    binding.SourceRequestAllowed net request ∧
    binding.sourceProcessing.process request = .emitted datagrams ∧ datagram ∈ datagrams ∧
    datagram.ValidFor request (binding.sourceProcessing.sourceMtu request.iface) ∧
state = binding.SourceState request datagram

def DeviceExecutionBinding.SourceInitial {S A : Type} (binding : DeviceExecutionBinding S A)
    (net : MscNetwork) (state : MultiProtocolForwarding.TunnelForwardingState) : Prop :=
  state.isInitialEntry = true ∧ binding.SourceBody state.frame.body ∧
  binding.SourceDatagram net state ∧
  match binding.origin state.frame.originDomain with
  | .protectedNetwork network => state.datapathStage = .received ∧
      binding.ingressEnclave state.iface = some network ∧
      ∃ red ∈ net.networks, red.id = network
  | .management component =>
      state.datapathStage = SourceOutputPhase state.frame.body ∧ BodyManagement net state.frame.body ∧
      binding.componentName (binding.configuration.ip.owner state.iface) = component ∧
      net.LocalBodySource component (binding.ifaceName state.iface) state.frame.body
  | .control component protocol =>
      state.datapathStage = SourceOutputPhase state.frame.body ∧ BodyControlProtocol net state.frame.body protocol ∧
      binding.componentName (binding.configuration.ip.owner state.iface) = component ∧
      net.LocalBodySource component (binding.ifaceName state.iface) state.frame.body

def MscNetwork.sourceScope {S A : Type} (net : MscNetwork) (binding : DeviceExecutionBinding S A) :
    SourceScope RedNetworkIdentity :=
  ⟨binding.SourceRequestAllowed net, binding.SourceInitial net, net.networks,
    fun domain network => binding.origin domain = .protectedNetwork network.id⟩

abbrev ForwardingModel.SourceCoverage {S A : Type} (model : ForwardingModel S A) (net : MscNetwork) :=
  model.CoversSources (net.sourceScope model.deviceDataPlane)

structure SecurityArchitecture.AlignedWith {S A : Type} {snap : NetworkSnapshot}
    (arch : SecurityArchitecture snap) (model : ForwardingModel S A) : Prop where
  mkaPeers : arch.MacsecPeersRecorded
  l2TunnelEndpoints : ∀ l2Tunnel ∈ snap.l2TunnelBindings, arch.L2TunnelEndpointsOnGray l2Tunnel
  redNetworks : arch.networks ≠ []
  peers : ∀ tunnel ∈ arch.tunnels, arch.intendedPeer tunnel.sender tunnel.receiver
  sourceEntries : ∀ iface network, model.deviceDataPlane.ingressEnclave iface = some network ↔
    ∃ interface ∈ arch.interfaceLabels.val, interface.id = model.deviceDataPlane.ifaceName iface ∧
      interface.zone = .red ∧ interface.isManagementNetwork = false ∧ ∃ red ∈ arch.networks, red.id = network ∧
        interface.device ∈ red.innerComponents
  macsecTunnels : ∀ iface ∈ model.deviceDataPlane.configuration.macsecPorts, ∀ association,
    iface.transmitAssociation = some association →
    ∃ tunnel ∈ arch.tunnels, tunnel.id = model.deviceDataPlane.macsecTunnel association ∧
      tunnel.protocol = .macsec ∧
      tunnel.keyContext = model.deviceDataPlane.keyName association.keyGeneration ∧
      tunnel.sender = model.deviceDataPlane.componentName
        (model.deviceDataPlane.configuration.ip.owner iface.commonPort) ∧
      ∀ peer ∈ model.deviceDataPlane.configuration.macsecPorts,
        (∃ installed ∈ peer.receiveAssociations,
          LayeredFrame.SameMACWireIdentity association installed) →
        tunnel.receiver = model.deviceDataPlane.componentName
          (model.deviceDataPlane.configuration.ip.owner peer.commonPort)
  ipsecTunnels : ∀ iface association policy,
    (association ∈ model.deviceDataPlane.configuration.ip.egressSAs iface ∧
      policy ∈ model.deviceDataPlane.configuration.ip.egressPolicies iface ∨
      association ∈ model.deviceDataPlane.configuration.ip.ingressSAs iface ∧
      policy ∈ model.deviceDataPlane.configuration.ip.ingressPolicies iface) →
    DataPlaneForwarding.saMatchesPolicy association policy →
    ∃ tunnel ∈ arch.tunnels, tunnel.id = model.deviceDataPlane.ipsecTunnel (policy.saTuple association) ∧
      tunnel.protocol = .ipsec ∧
      (MscNetwork.mk snap arch).AddressOwner association.sender = some tunnel.sender ∧
      (MscNetwork.mk snap arch).AddressOwner association.receiver = some tunnel.receiver

structure ForwardingModel.AlignWith {S A : Type} (model : ForwardingModel S A)
    (net : MscNetwork) : Prop where
  snapshot : model.CoversSnapshot net.snapshot (net.sourceScope model.deviceDataPlane)
  alignment : net.architecture.AlignedWith model

namespace ForwardingModel.AlignWith
variable {S A : Type} {model : ForwardingModel S A} {net : MscNetwork}

lemma faithful (h : model.AlignWith net) : model.Faithful := h.snapshot.faithful
lemma deviceSteps (h : model.AlignWith net) : model.DeviceStepCoverage := h.snapshot.deviceSteps
lemma sources (h : model.AlignWith net) : model.SourceCoverage net := h.snapshot.sourceCoverage
lemma validHistory (h : model.AlignWith net) : model.history.Valid := h.snapshot.validHistory

end ForwardingModel.AlignWith
end TDN.Compliance
