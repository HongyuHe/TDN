import TDN.Models.ForwardingModel
import TDN.Requirements.TwoLayerOverlayArchitecture

/-! Each architecture decorates the device and interface rows of one snapshot.
Removing the labels must recover the snapshot lists exactly, including their order.
The two equalities are checked when the architecture is constructed. -/

namespace TDN.Compliance

inductive DeviceKind where
  | vpn | macsec | grayFirewall | outerFirewall | innerFirewall | encapsulator
  | workstation | certificationAuthority | revocationService | authenticationServer
  | keyGenerationSolution | siem | crossDomain | intrusionPrevention | screeningRouter
  | transitGrayRouter | transitGraySwitch | other
  deriving DecidableEq

structure Device where
  id : String
  site : String
  kind : DeviceKind
  layer : Option EncryptionLayer
  level : SecurityLevel
  isInfrastructure : Bool
  deriving DecidableEq

structure Interface where
  id : String
  device : String
  zone : Zone
  address : Option Nat
  namespaceAddresses : List Nat := []
  macAddress : Option Nat := none
  isPhysical : Bool
  isCipherSideData : Bool := false
  isManagementNetwork : Bool
  mtu : Option Nat := none
  deriving DecidableEq

def Interface.inventory (iface : Interface) : InterfaceInventory :=
  ⟨iface.id, iface.device, iface.address, iface.namespaceAddresses, iface.macAddress,
    iface.isPhysical, iface.isCipherSideData, iface.mtu⟩

def Interface.HasLocalAddress (interface : Interface) (address : Nat) : Prop :=
  interface.inventory.HasLocalAddress address

instance (interface : Interface) (address : Nat) : Decidable (interface.HasLocalAddress address) := by
  unfold Interface.HasLocalAddress InterfaceInventory.HasLocalAddress
  infer_instance

def Device.inventory (device : Device) : DeviceInventory :=
  ⟨device.id, device.site, match device.kind with
    | .vpn => "vpn"
    | .macsec => "macsec"
    | .grayFirewall => "grayFirewall"
    | .outerFirewall => "outerFirewall"
    | .innerFirewall => "innerFirewall"
    | .encapsulator => "encapsulator"
    | .workstation => "workstation"
    | .certificationAuthority => "certificationAuthority"
    | .revocationService => "revocationService"
    | .authenticationServer => "authenticationServer"
    | .keyGenerationSolution => "keyGenerationSolution"
    | .siem => "siem"
    | .crossDomain => "crossDomain"
    | .intrusionPrevention => "intrusionPrevention"
    | .screeningRouter => "screeningRouter"
    | .transitGrayRouter => "ordinaryGrayRouter"
    | .transitGraySwitch => "ordinaryGraySwitch"
    | .other => "other"
  ⟩

inductive Direction where
  | inbound | outbound
  deriving DecidableEq

structure Traffic where
  packet : PacketPolicy.Packet
  ipVersion : Option Nat
  ipProtocol : Nat
  isMulticast : Bool
  trafficClass : TrafficClass
  sourceDevice : Option String
  destinationDevice : Option String
  originator : String
  service : String
  isInnerRevocation : Bool
  isRemoteRequest : Bool

structure InterfacePolicy where
  interface : String
  direction : Direction
  rules : List PacketPolicy.PacketAclRule
  defaultVerdict : Filter.Verdict
  hook : PacketProcessing.Hook := .forward

def InterfacePolicy.PermitsTraffic (policy : InterfacePolicy) (traffic : Traffic) : Prop :=
  PacketPolicy.AclAllows policy.rules policy.defaultVerdict traffic.packet

structure Tunnel where
  id : String
  layer : EncryptionLayer
  protocol : EncryptionProtocol
  sender : String
  receiver : String
  keyContext : String
  isEspTunnelMode : Bool
  hasAssociatedIPTunnel : Bool
  deriving DecidableEq

structure AuthorityFacts where
  nsaApprovedGenerator : String → Prop
  aoApprovedEncapsulation : String → Prop
  aoApprovedTransitSolution : String → Prop
  protectsAsClassified : String → Prop
  certificateCNSACompliant : String → Prop
  authenticationConformsToNIST80063 : String → Prop
  securityAdministrator : String → Prop

structure RedNetworkAttachment where
  network : String
  interface : String
  deriving DecidableEq

structure MscPolicy where
  grayManagementTunnels : List String := []
  tunnels : List Tunnel
  networks : List RedNetworkIdentity
  redNetworkAttachments : List RedNetworkAttachment := []
  centralManagementSite : Option String
  networkAttachment : String → String → Zone → Prop
  keyManagementCA : String → String → Prop
  keyManagementGenerator : String → String → Prop
  innerUsesOuter : String → String → Prop
  intendedPeer : String → String → Prop
  policyApproved : String → Traffic → Prop
  aoApproved : String → Traffic → Prop
  reachableSource : String → Nat → Prop
  redService : String → Nat → Nat → Prop
  grayManagementService : String → Traffic → Prop
  standaloneEncapsulator : String → Prop
  authority : AuthorityFacts

structure SecurityArchitecture (snap : NetworkSnapshot) extends MscPolicy where
  deviceLabels : { rows : List Device // rows.map Device.inventory = snap.devices }
  interfaceLabels : { rows : List Interface // rows.map Interface.inventory = snap.interfaces }

def SecurityArchitecture.deviceById? {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (id : String) : Option Device :=
  arch.deviceLabels.val.find? fun device => device.id == id

def SecurityArchitecture.ifaceById? {snap : NetworkSnapshot} (arch : SecurityArchitecture snap)
    (id : String) : Option Interface :=
  arch.interfaceLabels.val.find? fun iface => iface.id == id

def ArchitectureReferences (deviceIds : List String) (networks : List RedNetworkIdentity)
    (tunnels : List Tunnel) : Prop :=
  (∀ network ∈ networks, ∀ component ∈ network.innerComponents, component ∈ deviceIds) ∧
  ∀ tunnel ∈ tunnels, tunnel.sender ∈ deviceIds ∧ tunnel.receiver ∈ deviceIds

instance (ids networks tunnels) : Decidable (ArchitectureReferences ids networks tunnels) := by
  unfold ArchitectureReferences
  infer_instance

structure MscNetwork where
  snapshot : NetworkSnapshot
  architecture : SecurityArchitecture snapshot

namespace MscNetwork

@[simp] abbrev devices (net : MscNetwork) := net.architecture.deviceLabels.val
@[simp] abbrev interfaces (net : MscNetwork) := net.architecture.interfaceLabels.val
@[simp] abbrev processing (net : MscNetwork) := net.snapshot.processing
@[simp] abbrev udpBindings (net : MscNetwork) := net.snapshot.udpBindings
@[simp] abbrev l2TunnelBindings (net : MscNetwork) := net.snapshot.l2TunnelBindings
@[simp] abbrev dropIPv4Options (net : MscNetwork) := net.snapshot.dropIPv4Options
@[simp] abbrev services (net : MscNetwork) := net.snapshot.services
@[simp] abbrev managementServices (net : MscNetwork) := net.snapshot.managementServices
@[simp] abbrev managementHistory (net : MscNetwork) := net.snapshot.managementHistory
@[simp] abbrev managementExchanges (net : MscNetwork) := net.snapshot.managementExchanges
@[simp] abbrev storedVPNKey (net : MscNetwork) := net.snapshot.storedVPNKey
@[simp] abbrev isCertificateAuthenticated (net : MscNetwork) := net.snapshot.isCertificateAuthenticated
@[simp] abbrev isPreSharedCAKAuthenticated (net : MscNetwork) := net.snapshot.isPreSharedCAKAuthenticated
@[simp] abbrev grayManagementTunnels (net : MscNetwork) := net.architecture.grayManagementTunnels
@[simp] abbrev tunnels (net : MscNetwork) := net.architecture.tunnels
@[simp] abbrev networks (net : MscNetwork) := net.architecture.networks
@[simp] abbrev redNetworkAttachments (net : MscNetwork) := net.architecture.redNetworkAttachments
@[simp] abbrev centralManagementSite (net : MscNetwork) := net.architecture.centralManagementSite
@[simp] abbrev networkAttachment (net : MscNetwork) := net.architecture.networkAttachment
@[simp] abbrev keyManagementCA (net : MscNetwork) := net.architecture.keyManagementCA
@[simp] abbrev keyManagementGenerator (net : MscNetwork) := net.architecture.keyManagementGenerator
@[simp] abbrev innerUsesOuter (net : MscNetwork) := net.architecture.innerUsesOuter
@[simp] abbrev intendedPeer (net : MscNetwork) := net.architecture.intendedPeer
@[simp] abbrev policyApproved (net : MscNetwork) := net.architecture.policyApproved
@[simp] abbrev aoApproved (net : MscNetwork) := net.architecture.aoApproved
@[simp] abbrev reachableSource (net : MscNetwork) := net.architecture.reachableSource
@[simp] abbrev redService (net : MscNetwork) := net.architecture.redService
@[simp] abbrev grayManagementService (net : MscNetwork) := net.architecture.grayManagementService
@[simp] abbrev standaloneEncapsulator (net : MscNetwork) := net.architecture.standaloneEncapsulator
@[simp] abbrev authority (net : MscNetwork) := net.architecture.authority
@[simp] abbrev physicalLink (net : MscNetwork) := net.snapshot.physicalLink

def WellFormed (net : MscNetwork) : Prop :=
  ArchitectureReferences (net.snapshot.devices.map DeviceInventory.id) net.networks net.tunnels ∧
  (∀ a ∈ net.devices, ∀ b ∈ net.devices, a.id = b.id → a = b) ∧
  (∀ a ∈ net.interfaces, ∀ b ∈ net.interfaces, a.id = b.id → a = b) ∧
  ∀ a ∈ net.tunnels, ∀ b ∈ net.tunnels, a.id = b.id → a = b

instance (net : MscNetwork) : Decidable net.WellFormed := by
  unfold WellFormed
  infer_instance

@[simp] abbrev ofRecords (devices : List Device) (interfaces : List Interface)
    (observed : SnapshotObservations) (policy : MscPolicy) : MscNetwork :=
  let snap : NetworkSnapshot := { observed with
    devices := devices.map Device.inventory, interfaces := interfaces.map Interface.inventory }
  ⟨snap, { policy with deviceLabels := ⟨devices, rfl⟩, interfaceLabels := ⟨interfaces, rfl⟩ }⟩

@[simp] lemma devices_ofRecords (ds ifs obs policy) :
    (ofRecords ds ifs obs policy).devices = ds := rfl

@[simp] lemma interfaces_ofRecords (ds ifs obs policy) :
    (ofRecords ds ifs obs policy).interfaces = ifs := rfl

lemma interface_mem_snapshot (net : MscNetwork) {iface : Interface} (h : iface ∈ net.interfaces) :
    iface.inventory ∈ net.snapshot.interfaces := by
  rw [← net.architecture.interfaceLabels.property]
  exact List.mem_map_of_mem h

lemma interface_from_snapshot (net : MscNetwork) {raw : InterfaceInventory} (h : raw ∈ net.snapshot.interfaces) :
    ∃ iface ∈ net.interfaces, iface.inventory = raw := by
  rw [← net.architecture.interfaceLabels.property] at h
  exact List.mem_map.mp h

lemma exists_snapshot_interface_iff (net : MscNetwork) (p : InterfaceInventory → Prop) :
    (∃ raw ∈ net.snapshot.interfaces, p raw) ↔ ∃ iface ∈ net.interfaces, p iface.inventory := by
  constructor
  · rintro ⟨raw, member, value⟩
    obtain ⟨iface, present, rfl⟩ := net.interface_from_snapshot member
    exact ⟨iface, present, value⟩
  · rintro ⟨iface, member, value⟩
    exact ⟨iface.inventory, net.interface_mem_snapshot member, value⟩

end MscNetwork
end TDN.Compliance

namespace TDN.Requirements
open Compliance

def nativePoliciesAt (inventory : PacketProcessing.Inventory) (interface : Interface)
    (iface : Nat) : List InterfacePolicy :=
  if interface.address.isSome = true ∧ iface ∈ inventory.ifaces ∧ inventory.ifaceName iface = interface.id then
    [⟨interface.id, .inbound, inventory.configuration.ip.inputRules iface,
       inventory.configuration.ip.inputDefaultPolicy iface, .input⟩,
     ⟨interface.id, .outbound, inventory.configuration.ip.outputRules iface,
       inventory.configuration.ip.outputDefaultPolicy iface, .output⟩,
     ⟨interface.id, .inbound, inventory.configuration.ip.forwardRules iface,
       inventory.configuration.ip.forwardDefaultPolicy iface, .forward⟩,
     ⟨interface.id, .outbound, inventory.configuration.ip.forwardRules iface,
       inventory.configuration.ip.forwardDefaultPolicy iface, .forward⟩]
  else []

def nativePolicies (inventory : PacketProcessing.Inventory) (interfaces : List Interface)
    (ifaceOf : Interface → Nat) : List InterfacePolicy :=
  interfaces.flatMap fun interface => nativePoliciesAt inventory interface (ifaceOf interface)

end TDN.Requirements

namespace TDN.Compliance

def MscNetwork.policies (net : MscNetwork) : List InterfacePolicy :=
  Requirements.nativePolicies net.processing net.interfaces (fun i => net.processing.ifaceIndex i.id)

end TDN.Compliance
